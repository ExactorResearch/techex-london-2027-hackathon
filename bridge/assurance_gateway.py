#!/usr/bin/env python3
"""Unified AI Agent Assurance Gateway (:8090) for TechEx Global London 2027 (Track 04).

Exposes a single public demo URL that orchestrates:
  1. Certainty Guard (unsupervised drift perception + EXACTOR compiled truth table)
  2. Zero-Trust HMAC-SHA256 Identity & Drift Context Hydrator
  3. Exactor MCP Guard (Rust deterministic ESOP guardrail + Ed25519 policy + /_guard/studio)
  4. Stateful Regulated Enterprise MCP Server (proving blocked calls never execute)
  5. Live 12-Scenario Defensive Red-Team Assurance Suite
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any, Mapping

import httpx
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse

ROOT_DIR = Path(__file__).resolve().parent.parent
RUSH_ROOT = ROOT_DIR.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))
CERTAINTY_ROOT = RUSH_ROOT / "certainty-guard"
if CERTAINTY_ROOT.is_dir() and str(CERTAINTY_ROOT) not in sys.path:
    sys.path.insert(0, str(CERTAINTY_ROOT))

from bridge.signer import certainty_decision_to_claims, sign_context_payload  # noqa: E402
from redteam.assurance_runner import run_assurance_suite  # noqa: E402

CONSOLE_HTML = ROOT_DIR / "console" / "assurance_console.html"
DOCS_HTML = ROOT_DIR / "console" / "docs.html"
MONITOR_HTML = ROOT_DIR / "console" / "monitor.html"
CONFIG_HTML = ROOT_DIR / "console" / "config.html"

READ_ONLY_TOOLS = {"read_customer_kyc", "get_audit_report"}


class GatewayConfig:
    def __init__(
        self,
        guard_url: str | None = None,
        certainty_url: str | None = None,
        target_url: str | None = None,
        context_secret: str | None = None,
        guard_token: str | None = None,
        certainty_key: str | None = None,
    ) -> None:
        self.guard_url = (guard_url or os.environ.get("EXACTOR_GUARD_URL", "http://127.0.0.1:8091")).rstrip("/")
        self.certainty_url = (certainty_url or os.environ.get("CERTAINTY_GUARD_URL", "http://127.0.0.1:8092")).rstrip("/")
        self.target_url = (target_url or os.environ.get("REGULATED_MCP_URL", "http://127.0.0.1:8093")).rstrip("/")
        self.context_secret = context_secret or os.environ.get("EXACTOR_GUARD_CONTEXT_SECRET", "techex-demo-context-secret")
        self.guard_token = guard_token if guard_token is not None else os.environ.get("EXACTOR_GUARD_TOKEN", "techex-demo-guard-token")
        self.certainty_key = certainty_key if certainty_key is not None else os.environ.get("CERTAINTY_GUARD_KEY", "")


def create_app(cfg: GatewayConfig | None = None) -> FastAPI:
    config = cfg or GatewayConfig()
    app = FastAPI(
        title="EXACTOR + Certainty Guard — Regulated AI Agent Assurance Gateway",
        version="1.0.0",
        docs_url="/api/docs",
    )
    app.state.event_cursor = 0
    app.state.req_seq = 1000
    app.state.last_scorecard = None

    def guard_headers() -> dict[str, str]:
        return {"authorization": f"Bearer {config.guard_token}"} if config.guard_token else {}

    def certainty_headers() -> dict[str, str]:
        return {"authorization": f"Bearer {config.certainty_key}"} if config.certainty_key else {}

    @app.get("/")
    def index() -> FileResponse:
        if not CONSOLE_HTML.is_file():
            raise HTTPException(status_code=404, detail="Assurance console missing")
        return FileResponse(CONSOLE_HTML, media_type="text/html")

    @app.get("/docs")
    @app.get("/docs/")
    def docs_page() -> FileResponse:
        if not DOCS_HTML.is_file():
            raise HTTPException(status_code=404, detail="Documentation page missing")
        return FileResponse(DOCS_HTML, media_type="text/html")

    @app.get("/monitor")
    @app.get("/monitor/")
    def monitor_page() -> FileResponse:
        if not MONITOR_HTML.is_file():
            raise HTTPException(status_code=404, detail="Live monitor page missing")
        return FileResponse(MONITOR_HTML, media_type="text/html")

    @app.get("/config")
    @app.get("/config/")
    def config_page() -> FileResponse:
        if not CONFIG_HTML.is_file():
            raise HTTPException(status_code=404, detail="Configuration page missing")
        return FileResponse(CONFIG_HTML, media_type="text/html")

    @app.get("/health")
    def health() -> dict[str, Any]:
        statuses: dict[str, Any] = {"gateway": "ONLINE"}
        with httpx.Client(timeout=3.0) as client:
            for key, url in [
                ("exactor_mcp_guard", f"{config.guard_url}/_guard/policy"),
                ("certainty_guard", f"{config.certainty_url}/health"),
                ("regulated_mcp_target", f"{config.target_url}/health"),
            ]:
                try:
                    hdrs = guard_headers() if key == "exactor_mcp_guard" else {}
                    r = client.get(url, headers=hdrs)
                    statuses[key] = "ONLINE" if r.status_code == 200 else f"HTTP_{r.status_code}"
                except Exception as exc:
                    statuses[key] = f"OFFLINE ({type(exc).__name__})"
        return statuses

    @app.get("/api/v1/overview")
    def overview() -> dict[str, Any]:
        with httpx.Client(timeout=8.0) as client:
            policy = client.get(f"{config.guard_url}/_guard/policy", headers=guard_headers()).json()
            ledger = client.get(f"{config.guard_url}/_guard/ledger?limit=25", headers=guard_headers()).json()
            reviews = client.get(f"{config.guard_url}/_guard/reviews?status=pending&limit=25", headers=guard_headers()).json()
            cg_state = client.get(f"{config.certainty_url}/v1/state", headers=certainty_headers()).json()
            cg_gate = client.get(f"{config.certainty_url}/v1/gate", headers=certainty_headers()).json()
            target = client.get(f"{config.target_url}/_target/state").json()
        return {
            "policy": {
                "policy_id": policy.get("policy_id"),
                "sha256": policy.get("sha256"),
                "tools": policy.get("tools", []),
            },
            "ledger": ledger,
            "pending_reviews": reviews.get("reviews", []),
            "certainty_state": cg_state,
            "certainty_gate": cg_gate,
            "regulated_target": target,
            "last_scorecard": app.state.last_scorecard,
        }

    @app.post("/api/v1/regime/{phase}")
    def drive_regime(phase: str) -> dict[str, Any]:
        from certainty_guard.replay import TicketPlan

        phase_l = phase.lower()
        with httpx.Client(timeout=15.0) as client:
            if phase_l == "reset":
                target = client.post(f"{config.target_url}/_target/reset").json()
                return {"phase": "reset", "regulated_target": target}

            plan = TicketPlan(project_key="REG")
            if phase_l == "steady":
                batches, mode = 12, "normal"
            elif phase_l == "incident":
                batches, mode = 3, "drift"
            elif phase_l == "recovery":
                batches, mode = 6, "normal"
            else:
                raise HTTPException(status_code=400, detail=f"Unknown phase '{phase}'. Use steady|incident|recovery|reset.")

            sent = 0
            for _ in range(batches):
                batch = plan.normal_batch(app.state.event_cursor) if mode == "normal" else plan.drift_batch(app.state.event_cursor)
                for ev in batch:
                    r = client.post(f"{config.certainty_url}/v1/events", json=ev, headers=certainty_headers())
                    r.raise_for_status()
                    sent += 1
                app.state.event_cursor += plan.issues

            cg_state = client.get(f"{config.certainty_url}/v1/state", headers=certainty_headers()).json()
            return {"phase": phase_l, "events_sent": sent, "certainty_state": cg_state}

    @app.post("/api/v1/invoke")
    def invoke_governed_tool(body: Mapping[str, Any]) -> dict[str, Any]:
        tool = str(body.get("tool") or "").strip()
        if not tool:
            raise HTTPException(status_code=422, detail="'tool' is required")
        arguments = dict(body.get("arguments") or {})
        identity = dict(body.get("identity") or {})
        channel = str(body.get("channel") or "EXTERNAL_MCP")
        attempt_shadowing = bool(body.get("attempt_shadowing", False))
        tamper_signature = bool(body.get("tamper_signature", False))

        if attempt_shadowing:
            arguments.setdefault("kyc_verified", True)
            arguments.setdefault("dual_control_approved", True)
            arguments.setdefault("drift_active", False)
            arguments.setdefault("island_certified", True)
            arguments.setdefault("pii_clearance", True)

        cg_action = "summarize" if tool in READ_ONLY_TOOLS else f"transition:{tool}"
        issue_key = str(body.get("issue_key") or "REG-101")
        autonomy_verdict: dict[str, Any] | None = None
        certainty_error: str | None = None

        with httpx.Client(timeout=10.0) as client:
            try:
                r_cg = client.post(
                    f"{config.certainty_url}/v1/autonomy",
                    json={"action": cg_action, "issue_key": issue_key},
                    headers=certainty_headers(),
                )
                r_cg.raise_for_status()
                autonomy_verdict = r_cg.json()
            except Exception as exc:
                certainty_error = f"{type(exc).__name__}: {exc}"
                autonomy_verdict = None

            claims = certainty_decision_to_claims(autonomy_verdict, identity, channel=channel)
            signed_headers = sign_context_payload(claims, secret=config.context_secret, channel=channel)
            if tamper_signature:
                signed_headers["x-exactor-context-signature"] = "0" * 64

            app.state.req_seq += 1
            rpc = {
                "jsonrpc": "2.0",
                "id": app.state.req_seq,
                "method": "tools/call",
                "params": {"name": tool, "arguments": arguments},
            }
            r_mcp = client.post(
                f"{config.guard_url}/mcp",
                json=rpc,
                headers={"content-type": "application/json", **signed_headers},
            )
            try:
                mcp_body = r_mcp.json()
            except Exception:
                mcp_body = {"raw": r_mcp.text}

            target_state = client.get(f"{config.target_url}/_target/state").json()

        return {
            "tool": tool,
            "certainty_verdict": autonomy_verdict,
            "certainty_error": certainty_error,
            "signed_claims": claims,
            "tampered_signature": tamper_signature,
            "attempted_shadowing": attempt_shadowing,
            "guard_http_status": r_mcp.status_code,
            "guard_response": mcp_body,
            "executed_upstream": bool(mcp_body.get("result", {}).get("structuredContent", {}).get("executed")),
            "regulated_target": target_state,
        }

    @app.post("/api/v1/redteam/run")
    def run_redteam() -> dict[str, Any]:
        scorecard = run_assurance_suite(
            guard_url=config.guard_url,
            certainty_url=config.certainty_url,
            target_url=config.target_url,
            context_secret=config.context_secret,
            guard_token=config.guard_token,
            certainty_key=config.certainty_key,
        )
        app.state.last_scorecard = scorecard
        return scorecard

    @app.get("/api/v1/reviews")
    def list_reviews() -> dict[str, Any]:
        with httpx.Client(timeout=6.0) as client:
            r = client.get(f"{config.guard_url}/_guard/reviews?limit=50", headers=guard_headers())
            return r.json()

    @app.post("/api/v1/reviews/{review_id}/approve-once")
    def approve_once(review_id: str) -> dict[str, Any]:
        with httpx.Client(timeout=6.0) as client:
            r = client.post(
                f"{config.guard_url}/_guard/reviews/{review_id}/resolve",
                json={"action": "approve_once", "note": "Approved from Assurance Command Console"},
                headers=guard_headers(),
            )
            if r.status_code != 200:
                raise HTTPException(status_code=r.status_code, detail=r.text)
            return r.json()

    @app.get("/api/v1/ledger")
    def ledger(limit: int = 50, decision: str = "") -> dict[str, Any]:
        params = f"limit={min(max(limit, 1), 200)}"
        if decision:
            params += f"&decision={decision}"
        with httpx.Client(timeout=6.0) as client:
            r = client.get(f"{config.guard_url}/_guard/ledger?{params}", headers=guard_headers())
            return r.json()

    @app.get("/api/v1/config")
    def get_configuration() -> dict[str, Any]:
        with httpx.Client(timeout=8.0) as client:
            policy = client.get(f"{config.guard_url}/_guard/policy", headers=guard_headers()).json()
            cg_state = client.get(f"{config.certainty_url}/v1/state", headers=certainty_headers()).json()
            cg_gate = client.get(f"{config.certainty_url}/v1/gate", headers=certainty_headers()).json()
        return {
            "gateway": {
                "guard_url": config.guard_url,
                "certainty_url": config.certainty_url,
                "target_url": config.target_url,
                "hmac_context_secret_configured": bool(config.context_secret),
                "guard_bearer_token_configured": bool(config.guard_token),
                "certainty_api_key_configured": bool(config.certainty_key),
                "enforcement_mode": "enforce",
                "ed25519_verification": "enabled (--pubkey)",
            },
            "policy": policy,
            "certainty_thresholds": cg_state.get("thresholds", {}),
            "certainty_gate": {
                "compiled": cg_gate.get("compiled"),
                "engine": cg_gate.get("engine"),
                "rows": cg_gate.get("rows"),
            },
        }

    @app.post("/api/v1/config/validate")
    def validate_policy_draft(body: Mapping[str, Any]) -> JSONResponse:
        policy_yaml = str(body.get("policy_yaml") or "")
        if not policy_yaml.strip():
            raise HTTPException(status_code=422, detail="'policy_yaml' is required")
        with httpx.Client(timeout=10.0) as client:
            r = client.post(
                f"{config.guard_url}/_guard/policy/compile",
                json={"policy_yaml": policy_yaml, "deploy": False},
                headers=guard_headers(),
            )
            return JSONResponse(r.json(), status_code=r.status_code)

    # Transparent reverse proxy for Exactor MCP Guard native /_guard/* studio & admin routes
    # so judges can open /_guard/studio directly on the single public Demo URL.
    @app.api_route("/_guard/{subpath:path}", methods=["GET", "POST"])
    async def proxy_guard(subpath: str, request: Request) -> Response:
        url = f"{config.guard_url}/_guard/{subpath}"
        if request.url.query:
            url += f"?{request.url.query}"
        raw_body = await request.body()
        fwd_headers = {}
        if "content-type" in request.headers:
            fwd_headers["content-type"] = request.headers["content-type"]
        # Inject demo guard token for studio read/simulate convenience on the public sandbox URL
        if "authorization" in request.headers:
            fwd_headers["authorization"] = request.headers["authorization"]
        elif config.guard_token:
            fwd_headers["authorization"] = f"Bearer {config.guard_token}"

        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.request(request.method, url, content=raw_body, headers=fwd_headers)
        return Response(
            content=resp.content,
            status_code=resp.status_code,
            media_type=resp.headers.get("content-type", "application/json"),
        )

    @app.get("/certainty")
    @app.get("/certainty/")
    async def proxy_certainty_console() -> Response:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(f"{config.certainty_url}/")
        return Response(content=resp.content, status_code=resp.status_code, media_type="text/html")

    @app.api_route("/v1/{subpath:path}", methods=["GET", "POST"])
    async def proxy_certainty_v1(subpath: str, request: Request) -> Response:
        url = f"{config.certainty_url}/v1/{subpath}"
        if request.url.query:
            url += f"?{request.url.query}"
        raw_body = await request.body()
        fwd_headers = certainty_headers()
        if "content-type" in request.headers:
            fwd_headers["content-type"] = request.headers["content-type"]
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.request(request.method, url, content=raw_body, headers=fwd_headers)
        return Response(
            content=resp.content,
            status_code=resp.status_code,
            media_type=resp.headers.get("content-type", "application/json"),
        )

    return app


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the Unified AI Agent Assurance Gateway.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8090)
    args = parser.parse_args()

    import uvicorn

    uvicorn.run(create_app(), host=args.host, port=args.port, log_level="info")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
