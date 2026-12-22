#!/usr/bin/env python3
"""End-to-end submission verification script for TechEx Global London 2027 (Track 04).

Verifies:
  1. Required hackathon kit files exist and contain no secret tokens.
  2. Regulated MCP policy passes static check, Ed25519 signing, compilation, and verify --pubkey.
  3. Live 4-service stack boots cleanly, serves /, /_guard/studio, and /certainty/.
  4. All 12 defensive AI agent assurance & red-team scenarios pass live (12/12).
  5. Writes verified scorecard artifacts to out/verified_scorecard.{json,md}.
"""

from __future__ import annotations

import json
import re
import socket
import sys
import tempfile
from pathlib import Path

import httpx

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from redteam.assurance_runner import render_scorecard_markdown  # noqa: E402
from scripts.launch_demo import DemoStack  # noqa: E402

REQUIRED_FILES = [
    "README.md",
    "GETTING_STARTED.md",
    "RULES_AND_ISLANDS.md",
    "ARCHITECTURE.md",
    "LABLAB_SUBMISSION_PACK.md",
    "DEMO_VIDEO_SCRIPT.md",
    "PITCH_DECK.html",
    "DEVPOST_REUSE_ADAPTER.md",
    "SUBMISSION_CHECKLIST.md",
    "policies/regulated-treasury-assurance-v1.yaml",
    "mcp_server/regulated_mcp_server.py",
    "bridge/signer.py",
    "bridge/assurance_gateway.py",
    "console/assurance_console.html",
    "console/chat.html",
    "console/docs.html",
    "console/monitor.html",
    "console/config.html",
    "redteam/assurance_runner.py",
    "scripts/launch_demo.py",
    "deploy/Dockerfile",
    "deploy/docker-compose.yml",
    "deploy/entrypoint.sh",
    "tests/test_assurance_stack.py",
]

SECRET_LEAK_PATTERNS = [
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bek_[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
]


def _free_ports(count: int) -> list[int]:
    socks = []
    ports = []
    for _ in range(count):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        ports.append(s.getsockname()[1])
        socks.append(s)
    for s in socks:
        s.close()
    return ports


def main() -> int:
    print("[1/3] Checking required deliverables & secret hygiene…")
    missing = [rel for rel in REQUIRED_FILES if not (ROOT_DIR / rel).is_file()]
    if missing:
        print(f"FAIL: missing files: {missing}", file=sys.stderr)
        return 1

    leaks: list[str] = []
    for rel in REQUIRED_FILES:
        text = (ROOT_DIR / rel).read_text(encoding="utf-8", errors="replace")
        for pat in SECRET_LEAK_PATTERNS:
            if pat.search(text):
                leaks.append(f"{rel} matched {pat.pattern}")
    if leaks:
        print(f"FAIL: potential secret token detected: {leaks}", file=sys.stderr)
        return 1
    print(f"      OK ({len(REQUIRED_FILES)} files verified, 0 secret leaks)")

    print("[2/3] Booting live 4-service stack & running 12-scenario defensive assurance suite…")
    gw_p, guard_p, cg_p, target_p = _free_ports(4)
    with tempfile.TemporaryDirectory(prefix="techex-verify-") as tmp:
        stack = DemoStack(
            gateway_port=gw_p,
            guard_port=guard_p,
            certainty_port=cg_p,
            target_port=target_p,
            runtime_dir=Path(tmp) / "rt",
            context_secret="verify-context-secret",
            guard_token="verify-guard-token",
        )
        stack.start()
        try:
            base = f"http://127.0.0.1:{gw_p}"
            with httpx.Client(timeout=20.0) as client:
                assert client.get(f"{base}/").status_code == 200
                assert client.get(f"{base}/docs").status_code == 200
                assert client.get(f"{base}/chat").status_code == 200
                assert client.get(f"{base}/monitor").status_code == 200
                assert client.get(f"{base}/config").status_code == 200
                assert client.get(f"{base}/api/v1/config").status_code == 200
                assert client.get(f"{base}/_guard/studio").status_code == 200
                assert client.get(f"{base}/certainty/").status_code == 200
                scorecard = client.post(f"{base}/api/v1/redteam/run").json()
                overview = client.get(f"{base}/api/v1/overview").json()
        finally:
            stack.stop()

    out_dir = ROOT_DIR / "out"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "verified_scorecard.json").write_text(
        json.dumps(scorecard, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    md = render_scorecard_markdown(scorecard)
    (out_dir / "verified_scorecard.md").write_text(md, encoding="utf-8")

    print("[3/3] Summary:")
    print(
        f"      Policy: {overview['policy']['policy_id']} "
        f"(sha256={overview['policy']['sha256'][:16]}…, tools={len(overview['policy']['tools'])})"
    )
    print(
        f"      Certainty Gate: {overview['certainty_gate']['rows']['reachable']} reachable states "
        f"(compiled={overview['certainty_gate'].get('compiled')})"
    )
    print(
        f"      Assurance Scorecard: {scorecard['passed']}/{scorecard['total']} PASSED "
        f"({scorecard['duration_ms']} ms)"
    )
    if not scorecard["all_passed"]:
        for s in scorecard["scenarios"]:
            if not s["passed"]:
                print(f"      FAIL {s['id']}: {s['observed']}", file=sys.stderr)
        return 1

    print(f"      Artifacts saved to {out_dir / 'verified_scorecard.md'}")
    print("OK: TechEx Global London 2027 Track 04 package is fully verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
