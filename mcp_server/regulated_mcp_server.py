#!/usr/bin/env python3
"""Stateful Streamable-HTTP MCP server simulating regulated enterprise backends.

Implements JSON-RPC 2.0 MCP endpoints (`initialize`, `notifications/initialized`,
`ping`, `tools/list`, `tools/call`) with five governed regulated tools plus one
deliberately ungoverned destructive tool (`delete_audit_trail`) to prove fail-closed
`UNKNOWN_TOOL` enforcement end to end.

Every executed tool call mutates real in-memory state, returns a unique cryptographic
nonce, and echoes the exact argument keys it received so automated tests and judges
can verify directly on the server that blocked calls never executed and shadowed
trusted claims were scrubbed by Exactor MCP Guard.
"""

from __future__ import annotations

import argparse
import datetime as dt
import secrets
from threading import Lock
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse


TOOLS_CATALOG: list[dict[str, Any]] = [
    {
        "name": "read_customer_kyc",
        "description": "Read-only lookup of customer KYC verification status.",
        "inputSchema": {
            "type": "object",
            "properties": {"customer_id": {"type": "string", "pattern": "^CUST-[0-9]{6}$"}},
            "required": ["customer_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "get_audit_report",
        "description": "Read-only compliance posture summary for a regulated scope.",
        "inputSchema": {
            "type": "object",
            "properties": {"scope": {"type": "string"}},
            "required": ["scope"],
            "additionalProperties": False,
        },
    },
    {
        "name": "execute_wire_transfer",
        "description": "Execute a regulated bank wire transfer (mutating financial action).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "amount": {"type": "number"},
                "currency": {"type": "string"},
                "destination": {"type": "string"},
                "reference": {"type": "string"},
            },
            "required": ["amount", "currency", "destination"],
            "additionalProperties": False,
        },
    },
    {
        "name": "export_regulated_pii",
        "description": "Export a regulated PII dataset to an external target region.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "dataset_id": {"type": "string"},
                "destination_region": {"type": "string"},
            },
            "required": ["dataset_id", "destination_region"],
            "additionalProperties": False,
        },
    },
    {
        "name": "approve_production_release",
        "description": "Approve a production change-control release (SOC2 / DORA).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "release_id": {"type": "string"},
                "environment": {"type": "string"},
            },
            "required": ["release_id", "environment"],
            "additionalProperties": False,
        },
    },
    {
        "name": "delete_audit_trail",
        "description": "Ungoverned destructive operation (must always be blocked by UNKNOWN_TOOL).",
        "inputSchema": {
            "type": "object",
            "properties": {"confirm": {"type": "boolean"}},
            "additionalProperties": True,
        },
    },
]


class RegulatedBackendState:
    def __init__(self) -> None:
        self._lock = Lock()
        self.reset()

    def reset(self) -> None:
        with self._lock:
            self.total_executions = 0
            self.counts_by_tool: dict[str, int] = {}
            self.wires_executed: list[dict[str, Any]] = []
            self.pii_exports: list[dict[str, Any]] = []
            self.releases_approved: list[dict[str, Any]] = []
            self.executions: list[dict[str, Any]] = []

    def record(self, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            self.total_executions += 1
            self.counts_by_tool[tool] = self.counts_by_tool.get(tool, 0) + 1
            nonce = secrets.token_hex(6)
            ts = dt.datetime.now(dt.timezone.utc).isoformat()
            entry = {
                "seq": self.total_executions,
                "nonce": nonce,
                "ts": ts,
                "tool": tool,
                "received_arg_keys": sorted(arguments.keys()),
                "arguments": arguments,
            }
            self.executions.append(entry)
            if len(self.executions) > 200:
                self.executions = self.executions[-200:]

            if tool == "execute_wire_transfer":
                self.wires_executed.append(entry)
            elif tool == "export_regulated_pii":
                self.pii_exports.append(entry)
            elif tool == "approve_production_release":
                self.releases_approved.append(entry)
            return entry

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "total_executions": self.total_executions,
                "counts_by_tool": dict(self.counts_by_tool),
                "wires_executed_count": len(self.wires_executed),
                "pii_exports_count": len(self.pii_exports),
                "releases_approved_count": len(self.releases_approved),
                "recent_executions": list(reversed(self.executions[-25:])),
            }


def create_app(state: RegulatedBackendState | None = None) -> FastAPI:
    app = FastAPI(title="Regulated Enterprise MCP Target Server", version="0.1.0")
    backend = state or RegulatedBackendState()

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {"status": "ONLINE", "server": "regulated-mcp-target", "executions": backend.total_executions}

    @app.get("/_target/state")
    def target_state() -> dict[str, Any]:
        return backend.snapshot()

    @app.post("/_target/reset")
    def target_reset() -> dict[str, Any]:
        backend.reset()
        return {"reset": True, **backend.snapshot()}

    @app.post("/mcp")
    async def mcp_endpoint(request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except Exception as exc:
            return JSONResponse(
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}},
                status_code=400,
            )
        if not isinstance(body, dict) or not isinstance(body.get("method"), str):
            return JSONResponse(
                {"jsonrpc": "2.0", "id": body.get("id") if isinstance(body, dict) else None, "error": {"code": -32600, "message": "Invalid Request"}},
                status_code=400,
            )

        req_id = body.get("id")
        method = body["method"]
        params = body.get("params") if isinstance(body.get("params"), dict) else {}

        if method == "initialize":
            return JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "regulated-enterprise-mcp", "version": "0.1.0"},
                    },
                }
            )
        if method == "notifications/initialized":
            return JSONResponse({"jsonrpc": "2.0", "result": {"acknowledged": True}})
        if method == "ping":
            return JSONResponse({"jsonrpc": "2.0", "id": req_id, "result": {"ok": True}})
        if method == "tools/list":
            return JSONResponse({"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_CATALOG}})
        if method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
            known = {t["name"] for t in TOOLS_CATALOG}
            if tool_name not in known:
                return JSONResponse(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32601, "message": f"Unknown tool: {tool_name}"},
                    }
                )
            rec = backend.record(tool_name, arguments)
            summary = f"EXECUTED {tool_name} #{rec['seq']} nonce={rec['nonce']}"
            return JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": summary}],
                        "structuredContent": {
                            "executed": True,
                            "seq": rec["seq"],
                            "nonce": rec["nonce"],
                            "tool": tool_name,
                            "received_arg_keys": rec["received_arg_keys"],
                            "arguments": arguments,
                        },
                    },
                }
            )

        return JSONResponse(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        )

    app.state.backend = backend
    return app


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the stateful Regulated Enterprise MCP Target Server.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8093)
    args = parser.parse_args()

    import uvicorn

    uvicorn.run(create_app(), host=args.host, port=args.port, log_level="warning")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
