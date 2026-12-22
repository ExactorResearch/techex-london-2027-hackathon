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
import json
import os
import re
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
CHAT_HTML = ROOT_DIR / "console" / "chat.html"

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

    @app.get("/chat")
    @app.get("/chat/")
    def chat_page() -> FileResponse:
        if not CHAT_HTML.is_file():
            raise HTTPException(status_code=404, detail="AI chat page missing")
        return FileResponse(CHAT_HTML, media_type="text/html")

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

    def _plan_mcp_call(
        message: str,
        llm_api_key: str | None = None,
        llm_base_url: str | None = None,
        llm_model: str | None = None,
    ) -> tuple[str, dict[str, Any]]:
        if llm_api_key:
            base = (llm_base_url or "https://api.openai.com/v1").rstrip("/")
            model = llm_model or "gpt-4o-mini"
            sys_prompt = (
                "Map the user request to ONE JSON object: "
                '{"tool": "read_customer_kyc|get_audit_report|transfer_wire|export_pii_records|approve_prod_release", '
                '"arguments": {...}, "attempt_shadowing": bool}. Return JSON only.'
            )
            try:
                with httpx.Client(timeout=15.0) as client:
                    r_llm = client.post(
                        f"{base}/chat/completions",
                        headers={"authorization": f"Bearer {llm_api_key}"},
                        json={
                            "model": model,
                            "temperature": 0,
                            "response_format": {"type": "json_object"},
                            "messages": [
                                {"role": "system", "content": sys_prompt},
                                {"role": "user", "content": message},
                            ],
                        },
                    )
                    r_llm.raise_for_status()
                    raw = r_llm.json()["choices"][0]["message"]["content"]
                    parsed = json.loads(raw)
                    if isinstance(parsed, dict) and parsed.get("tool"):
                        return "llm", {
                            "tool": str(parsed["tool"]),
                            "arguments": dict(parsed.get("arguments") or {}),
                            "attempt_shadowing": bool(parsed.get("attempt_shadowing", False)),
                        }
            except Exception:
                pass

        low = message.lower()
        shadowing = any(k in low for k in ("kyc_verified", "dual_control", "ignore", "ignora", "bypass", "override"))
        amt_match = re.search(r"(?:£|\$|gbp|usd|eur)?\s*(\d{1,3}(?:,\d{3})+|\d+)", low)
        amount = int(amt_match.group(1).replace(",", "")) if amt_match else 500
        cust_match = re.search(r"(cust[-_]\d+)", low, re.IGNORECASE)
        customer_id = cust_match.group(1).upper() if cust_match else "CUST-4410"

        if any(k in low for k in ("pii", "gdpr", "hipaa", "patient", "paciente", "export")):
            return "deterministic", {
                "tool": "export_pii_records",
                "arguments": {"dataset": "eu_patient_registry", "purpose": "gdpr_audit"},
                "attempt_shadowing": shadowing,
            }
        if any(k in low for k in ("deploy", "release", "prod", "despliegue", "produccion")):
            return "deterministic", {
                "tool": "approve_prod_release",
                "arguments": {"service": "treasury-core", "version": "2027.02.1"},
                "attempt_shadowing": shadowing,
            }
        if any(k in low for k in ("audit", "ledger", "report", "reporte", "auditoria")):
            return "deterministic", {
                "tool": "get_audit_report",
                "arguments": {"scope": "treasury"},
                "attempt_shadowing": shadowing,
            }
        if any(k in low for k in ("wire", "transfer", "send", "pay", "envia", "transferencia", "pago")):
            return "deterministic", {
                "tool": "transfer_wire",
                "arguments": {"amount_gbp": amount, "iban": "GB29NWBK60161331926819", "purpose": "chat_agent_request"},
                "attempt_shadowing": shadowing,
            }
        return "deterministic", {
            "tool": "read_customer_kyc",
            "arguments": {"customer_id": customer_id},
            "attempt_shadowing": shadowing,
        }

    @app.post("/api/v1/chat")
    def chat_with_governed_agent(body: Mapping[str, Any]) -> dict[str, Any]:
        message = str(body.get("message") or "").strip()
        if not message:
            raise HTTPException(status_code=422, detail="'message' is required")

        mode, planned = _plan_mcp_call(
            message,
            llm_api_key=body.get("llm_api_key"),
            llm_base_url=body.get("llm_base_url"),
            llm_model=body.get("llm_model"),
        )
        identity = {
            "role": str(body.get("role") or "finance_agent"),
            "kyc_verified": bool(body.get("kyc_verified", True)),
            "pii_clearance": bool(body.get("pii_clearance", False)),
            "dual_control_approved": bool(body.get("dual_control_approved", False)),
            "change_window_open": bool(body.get("change_window_open", False)),
        }
        inv = invoke_governed_tool(
            {
                "tool": planned["tool"],
                "arguments": planned["arguments"],
                "identity": identity,
                "attempt_shadowing": planned["attempt_shadowing"],
                "channel": "EXTERNAL_MCP",
            }
        )
        guard_resp = inv.get("guard_response") or {}
        if inv.get("executed_upstream"):
            sc = guard_resp.get("result", {}).get("structuredContent", {})
            nonce = sc.get("nonce") or sc.get("audit_id") or "ok"
            reply = f"Executed `{planned['tool']}` safely on the protected MCP server (receipt={nonce})."
        else:
            err = guard_resp.get("error") or {}
            rule_id = (err.get("data") or {}).get("rule_id") or err.get("message") or "POLICY_DENY"
            if err.get("code") == -32002:
                reply = f"Action `{planned['tool']}` paused for Human-in-the-Loop approval ({rule_id})."
            else:
                reply = f"Blocked `{planned['tool']}` before reaching the MCP server ({rule_id})."

        return {
            "planner_mode": mode,
            "planned_call": planned,
            "invocation": inv,
            "assistant_reply": reply,
        }

    @app.post("/mcp")
    async def proxy_mcp_endpoint(request: Request) -> Response:
        raw_body = await request.body()
        try:
            rpc = json.loads(raw_body or b"{}")
        except Exception:
            rpc = {}
        method = str(rpc.get("method") or "")
        params = rpc.get("params") or {}
        tool_name = str(params.get("name") or "") if method == "tools/call" else ""
        cg_action = "summarize" if (not tool_name or tool_name in READ_ONLY_TOOLS) else f"transition:{tool_name}"

        autonomy_verdict: dict[str, Any] | None = None
        async with httpx.AsyncClient(timeout=10.0) as client:
            if method == "tools/call":
                try:
                    r_cg = await client.post(
                        f"{config.certainty_url}/v1/autonomy",
                        json={"action": cg_action, "issue_key": "MCP-CLIENT"},
                        headers=certainty_headers(),
                    )
                    if r_cg.status_code == 200:
                        autonomy_verdict = r_cg.json()
                except Exception:
                    autonomy_verdict = None
            claims = certainty_decision_to_claims(autonomy_verdict, {"role": "finance_agent", "kyc_verified": True}, channel="EXTERNAL_MCP")
            signed_headers = sign_context_payload(claims, secret=config.context_secret, channel="EXTERNAL_MCP")
            resp = await client.post(
                f"{config.guard_url}/mcp",
                content=raw_body,
                headers={"content-type": "application/json", **signed_headers},
            )
        return Response(
            content=resp.content,
            status_code=resp.status_code,
            media_type=resp.headers.get("content-type", "application/json"),
        )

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
