"""Zero-trust HMAC-SHA256 context signer compatible with exactor-mcp-guard/src/hydrate.rs.

Translates live Certainty Guard autonomy verdicts and enterprise identity claims into
cryptographically authenticated `x-exactor-context` headers that an AI agent cannot forge
or shadow via tool arguments.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any, Mapping

CONTEXT_HEADER = "x-exactor-context"
CONTEXT_SIG_HEADER = "x-exactor-context-signature"
CHANNEL_HEADER = "x-exactor-channel"


def sign_context_payload(claims: Mapping[str, Any], secret: str, channel: str = "EXTERNAL_MCP") -> dict[str, str]:
    """Serialize claims deterministically and sign raw UTF-8 bytes with HMAC-SHA256 hex."""
    body = json.dumps(claims, separators=(",", ":"), sort_keys=True, ensure_ascii=False)
    sig = hmac.new(secret.encode("utf-8"), body.encode("utf-8"), hashlib.sha256).hexdigest()
    return {
        CONTEXT_HEADER: body,
        CONTEXT_SIG_HEADER: sig,
        CHANNEL_HEADER: channel,
    }


def verify_context_signature(raw_body: str, signature_hex: str, secret: str) -> bool:
    expected = hmac.new(secret.encode("utf-8"), raw_body.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_hex.strip().lower())


def certainty_decision_to_claims(
    autonomy_verdict: Mapping[str, Any] | None,
    identity: Mapping[str, Any],
    channel: str = "EXTERNAL_MCP",
) -> dict[str, Any]:
    """Combine enterprise identity claims with live Certainty Guard drift/abstention state.

    Fail-closed contract:
      - If Certainty Guard is unreachable (`autonomy_verdict is None`), mark
        `drift_active=True, island_certified=False` so mutating tools are deterministically
        denied by Exactor MCP Guard while read-only inspection remains permitted.
      - `BLOCKED` or drift triggers (`ACTIVE_CONCEPT_DRIFT`, `NOVEL_WORKFLOW_PATHS`) ->
        `drift_active=True, island_certified=False`.
      - `SUPERVISED` -> `drift_active=False, island_certified=False` (routes mutations to HITL).
      - `SAFE` -> `drift_active=False, island_certified=True`.
    """
    roles = list(identity.get("roles", ["finance_agent"]))
    claims: dict[str, Any] = {
        "roles": roles,
        "kyc_verified": bool(identity.get("kyc_verified", False)),
        "taint": list(identity.get("taint", [])),
        "channel": channel,
        "dual_control_approved": bool(identity.get("dual_control_approved", False)),
        "pii_clearance": bool(identity.get("pii_clearance", False)),
        "change_window_open": bool(identity.get("change_window_open", True)),
    }

    if autonomy_verdict is None:
        claims["drift_active"] = True
        claims["island_certified"] = False
        claims["certainty_tier"] = "BLOCKED"
        claims["certainty_reasons"] = ["CERTAINTY_GUARD_UNREACHABLE_FAIL_CLOSED"]
        return claims

    tier = str(autonomy_verdict.get("tier", "BLOCKED")).upper()
    reasons = [str(r) for r in autonomy_verdict.get("reasons", [])]
    drift_reasons = {"ACTIVE_CONCEPT_DRIFT", "NOVEL_WORKFLOW_PATHS", "PERCEPTION_ENGINE_UNAVAILABLE"}
    has_drift_reason = any(r in drift_reasons for r in reasons)

    if tier == "SAFE":
        claims["drift_active"] = False
        claims["island_certified"] = True
    elif tier == "SUPERVISED":
        claims["drift_active"] = False
        claims["island_certified"] = False
    else:
        claims["drift_active"] = True if (tier == "BLOCKED" or has_drift_reason) else True
        claims["island_certified"] = False

    claims["certainty_tier"] = tier
    claims["certainty_reasons"] = reasons
    return claims
