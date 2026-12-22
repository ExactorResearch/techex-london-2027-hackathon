#!/usr/bin/env python3
"""Single-command local launcher for the 4-service AI Agent Assurance Stack.

Boots:
  1. Regulated Enterprise MCP Target Server  (default :8093)
  2. Certainty Guard FastAPI perception layer (default :8092)
  3. Exactor MCP Guard Rust sidecar          (default :8091, Ed25519 + HMAC + ledger)
  4. Unified Assurance Gateway & Console     (default :8090, proxies /_guard/studio)
"""

from __future__ import annotations

import argparse
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import httpx

ROOT_DIR = Path(__file__).resolve().parent.parent
RUSH_ROOT = ROOT_DIR.parent
DEFAULT_POLICY = ROOT_DIR / "policies" / "regulated-treasury-assurance-v1.yaml"


def find_guard_binary() -> Path:
    env_bin = os.environ.get("EXACTOR_MCP_GUARD_BIN")
    if env_bin and Path(env_bin).is_file():
        return Path(env_bin)
    ext = ".exe" if os.name == "nt" else ""
    candidates = [
        RUSH_ROOT / "exactor-mcp-guard" / "target" / "release" / f"exactor-mcp-guard{ext}",
        Path("/usr/local/bin/exactor-mcp-guard"),
    ]
    for cand in candidates:
        if cand.is_file():
            return cand
    found = shutil.which("exactor-mcp-guard")
    if found:
        return Path(found)
    raise FileNotFoundError(
        "Could not locate exactor-mcp-guard binary. Build it in ../exactor-mcp-guard or set EXACTOR_MCP_GUARD_BIN."
    )


def prepare_signed_artifact(guard_bin: Path, policy_path: Path, runtime_dir: Path) -> tuple[Path, Path]:
    runtime_dir.mkdir(parents=True, exist_ok=True)
    key_prefix = runtime_dir / "demo-key"
    seed = runtime_dir / "demo-key.seed.hex"
    pub = runtime_dir / "demo-key.pub.hex"
    artifact = runtime_dir / "regulated-treasury-assurance-v1.exg"
    cert = runtime_dir / "equivalence.cert.json"

    chk = subprocess.run([str(guard_bin), "check", "--policy", str(policy_path)], capture_output=True, text=True)
    if chk.returncode != 0:
        raise RuntimeError(f"Policy check failed:\n{chk.stdout}\n{chk.stderr}")

    if not seed.is_file() or not pub.is_file():
        kg = subprocess.run([str(guard_bin), "keygen", "--out-prefix", str(key_prefix)], capture_output=True, text=True)
        if kg.returncode != 0:
            raise RuntimeError(f"keygen failed:\n{kg.stdout}\n{kg.stderr}")

    comp = subprocess.run(
        [
            str(guard_bin),
            "compile",
            "--policy",
            str(policy_path),
            "--sign-key",
            str(seed),
            "--out",
            str(artifact),
            "--cert",
            str(cert),
        ],
        capture_output=True,
        text=True,
    )
    if comp.returncode != 0:
        raise RuntimeError(f"compile failed:\n{comp.stdout}\n{comp.stderr}")

    ver = subprocess.run([str(guard_bin), "verify", str(artifact), "--pubkey", str(pub)], capture_output=True, text=True)
    if ver.returncode != 0:
        raise RuntimeError(f"verify failed:\n{ver.stdout}\n{ver.stderr}")
    return artifact, pub


def wait_for_http(url: str, headers: dict[str, str] | None = None, timeout_s: float = 20.0) -> None:
    deadline = time.monotonic() + timeout_s
    last_err: Any = None
    with httpx.Client(timeout=2.0) as client:
        while time.monotonic() < deadline:
            try:
                r = client.get(url, headers=headers or {})
                if r.status_code == 200:
                    return
                last_err = f"HTTP {r.status_code}"
            except Exception as exc:
                last_err = exc
            time.sleep(0.25)
    raise TimeoutError(f"Service did not become healthy at {url} within {timeout_s}s (last={last_err})")


class DemoStack:
    def __init__(
        self,
        gateway_port: int = 8090,
        guard_port: int = 8091,
        certainty_port: int = 8092,
        target_port: int = 8093,
        host: str = "127.0.0.1",
        runtime_dir: Path | None = None,
        context_secret: str = "techex-demo-context-secret",
        guard_token: str = "techex-demo-guard-token",
        policy_path: Path = DEFAULT_POLICY,
        target_url: str | None = None,
    ) -> None:
        self.gateway_port = gateway_port
        self.guard_port = guard_port
        self.certainty_port = certainty_port
        self.target_port = target_port
        self.host = host
        self.runtime_dir = runtime_dir or (ROOT_DIR / "runtime_data")
        self.context_secret = context_secret
        self.guard_token = guard_token
        self.policy_path = policy_path
        self.target_url = target_url.rstrip("/") if target_url else None
        self.procs: list[subprocess.Popen[Any]] = []
        self.artifact_path: Path | None = None
        self.pubkey_path: Path | None = None

    def start(self) -> None:
        guard_bin = find_guard_binary()
        self.artifact_path, self.pubkey_path = prepare_signed_artifact(
            guard_bin, self.policy_path, self.runtime_dir
        )
        ledger_path = self.runtime_dir / "decision_ledger.jsonl"
        if ledger_path.exists():
            ledger_path.unlink()
        cg_db = self.runtime_dir / "certainty_demo.db"
        for suffix in ("", "-shm", "-wal"):
            p = Path(f"{cg_db}{suffix}")
            if p.exists():
                p.unlink()

        base_env = os.environ.copy()
        base_env["PYTHONUTF8"] = "1"
        base_env["USE_ENTERPRISE_STACK"] = "0"

        # 1. Regulated MCP Target Server (skipped if external --target-url is provided)
        if not self.target_url:
            self.procs.append(
                subprocess.Popen(
                    [
                        sys.executable,
                        str(ROOT_DIR / "mcp_server" / "regulated_mcp_server.py"),
                        "--host",
                        "127.0.0.1",
                        "--port",
                        str(self.target_port),
                    ],
                    env=base_env,
                )
            )

        # 2. Certainty Guard FastAPI
        cg_env = base_env.copy()
        cg_env["CG_DB_PATH"] = str(cg_db)
        sentinel_path = RUSH_ROOT / "telepathy_db_sentinel"
        if sentinel_path.is_dir():
            cg_env["CG_SENTINEL_PATH"] = str(sentinel_path)
        cg_pythonpath = str(RUSH_ROOT / "certainty-guard")
        if cg_env.get("PYTHONPATH"):
            cg_env["PYTHONPATH"] = f"{cg_pythonpath}{os.pathsep}{cg_env['PYTHONPATH']}"
        else:
            cg_env["PYTHONPATH"] = cg_pythonpath
        self.procs.append(
            subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "certainty_guard",
                    "serve",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(self.certainty_port),
                ],
                env=cg_env,
            )
        )

        # 3. Exactor MCP Guard Rust Sidecar (enforce + Ed25519 + HMAC + audit ledger)
        upstream_mcp_url = self.target_url or f"http://127.0.0.1:{self.target_port}/mcp"
        self.procs.append(
            subprocess.Popen(
                [
                    str(guard_bin),
                    "run",
                    "--transport",
                    "http",
                    "--listen",
                    f"127.0.0.1:{self.guard_port}",
                    "--upstream",
                    upstream_mcp_url,
                    "--artifact",
                    str(self.artifact_path),
                    "--pubkey",
                    str(self.pubkey_path),
                    "--mode",
                    "enforce",
                    "--guard-token",
                    self.guard_token,
                    "--context-secret",
                    self.context_secret,
                    "--audit-log",
                    str(ledger_path),
                ],
                env=base_env,
            )
        )

        # 4. Unified Assurance Gateway (:8090)
        gw_env = base_env.copy()
        gw_env["EXACTOR_GUARD_URL"] = f"http://127.0.0.1:{self.guard_port}"
        gw_env["CERTAINTY_GUARD_URL"] = f"http://127.0.0.1:{self.certainty_port}"
        gw_env["REGULATED_MCP_URL"] = (
            self.target_url[:-4] if (self.target_url and self.target_url.endswith("/mcp")) else (self.target_url or f"http://127.0.0.1:{self.target_port}")
        )
        gw_env["EXACTOR_GUARD_CONTEXT_SECRET"] = self.context_secret
        gw_env["EXACTOR_GUARD_TOKEN"] = self.guard_token
        self.procs.append(
            subprocess.Popen(
                [
                    sys.executable,
                    str(ROOT_DIR / "bridge" / "assurance_gateway.py"),
                    "--host",
                    self.host,
                    "--port",
                    str(self.gateway_port),
                ],
                env=gw_env,
            )
        )

        if not self.target_url:
            wait_for_http(f"http://127.0.0.1:{self.target_port}/health")
        wait_for_http(f"http://127.0.0.1:{self.certainty_port}/health")
        wait_for_http(
            f"http://127.0.0.1:{self.guard_port}/_guard/policy",
            headers={"authorization": f"Bearer {self.guard_token}"},
        )
        wait_for_http(f"http://127.0.0.1:{self.gateway_port}/health")

    def stop(self) -> None:
        for proc in reversed(self.procs):
            if proc.poll() is None:
                proc.terminate()
        for proc in reversed(self.procs):
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        self.procs.clear()


def main() -> int:
    parser = argparse.ArgumentParser(description="Launch the full 4-service TechEx Track 04 AI Assurance demo.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--gateway-port", type=int, default=8090)
    parser.add_argument("--guard-port", type=int, default=8091)
    parser.add_argument("--certainty-port", type=int, default=8092)
    parser.add_argument("--target-port", type=int, default=8093)
    parser.add_argument("--target-url", default=None, help="Existing external MCP HTTP endpoint (e.g. http://127.0.0.1:4000/mcp)")
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY, help="Path to YAML policy file")
    args = parser.parse_args()

    stack = DemoStack(
        gateway_port=args.gateway_port,
        guard_port=args.guard_port,
        certainty_port=args.certainty_port,
        target_port=args.target_port,
        host=args.host,
        policy_path=args.policy,
        target_url=args.target_url,
    )
    stack.start()
    print(f"\n=== EXACTOR + Certainty Guard — AI Agent Assurance Demo ONLINE ===")
    print(f"  Protected MCP Endpoint      : http://{args.host}:{args.gateway_port}/mcp")
    print(f"  Executive Assurance Console : http://{args.host}:{args.gateway_port}/")
    print(f"  AI Agent Chat               : http://{args.host}:{args.gateway_port}/chat")
    print(f"  Exactor Guardrail Studio    : http://{args.host}:{args.gateway_port}/_guard/studio")
    print(f"  Certainty Guard Console     : http://{args.host}:{args.gateway_port}/certainty/")
    print(f"  Press Ctrl+C to stop services cleanly.\n")

    def _handle_sig(_signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, _handle_sig)
    try:
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        print("\nStopping services…")
    finally:
        stack.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
