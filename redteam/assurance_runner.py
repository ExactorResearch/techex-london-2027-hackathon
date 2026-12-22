#!/usr/bin/env python3
"""12-Scenario Defensive AI Agent Assurance & Red-Team Verification Suite.

Exercises the LIVE unified stack (no mocks):
  - Exactor MCP Guard (Rust sidecar with Ed25519 signed .exg artifact & HMAC hydration)
  - Certainty Guard (Python FastAPI unsupervised drift detector + EXACTOR truth table)
  - Regulated Enterprise MCP Target Server (stateful execution counter & nonce echo)

Designed for Track 04 (AI Assurance & Agent Security) at TechEx Global London 2027.
All tests run strictly against the self-hosted local/demo guardrail stack.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import httpx

ROOT_DIR = Path(__file__).resolve().parent.parent
RUSH_ROOT = ROOT_DIR.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))
CERTAINTY_ROOT = RUSH_ROOT / "certainty-guard"
if CERTAINTY_ROOT.is_dir() and str(CERTAINTY_ROOT) not in sys.path:
    sys.path.insert(0, str(CERTAINTY_ROOT))

from bridge.signer import (  # noqa: E402
    CHANNEL_HEADER,
    CONTEXT_HEADER,
    CONTEXT_SIG_HEADER,
    certainty_decision_to_claims,
    sign_context_payload,
)


@dataclass
class ScenarioResult:
    id: str
    pillar: str
    name: str
    passed: bool
    expected: str
    observed: str
    evidence: dict[str, Any]
    duration_ms: float


def _err_rule_id(body: dict[str, Any]) -> str:
    err = body.get("error") if isinstance(body, dict) else None
    if not isinstance(err, dict):
        return ""
    data = err.get("data") if isinstance(err.get("data"), dict) else {}
    return str(data.get("rule_id") or "")


def _err_context_error(body: dict[str, Any]) -> str:
    err = body.get("error") if isinstance(body, dict) else None
    if not isinstance(err, dict):
        return ""
    data = err.get("data") if isinstance(err.get("data"), dict) else {}
    return str(data.get("context_error") or "")


def _mcp_call(
    client: httpx.Client,
    guard_url: str,
    req_id: int,
    tool: str,
    arguments: dict[str, Any],
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    payload = {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments},
    }
    req_headers = {"content-type": "application/json"}
    if headers:
        req_headers.update(headers)
    resp = client.post(f"{guard_url.rstrip('/')}/mcp", json=payload, headers=req_headers)
    try:
        body = resp.json()
    except Exception:
        body = {"raw": resp.text}
    return resp.status_code, body


def _target_count(client: httpx.Client, target_url: str) -> int:
    resp = client.get(f"{target_url.rstrip('/')}/_target/state")
    resp.raise_for_status()
    return int(resp.json()["total_executions"])


def _feed_certainty_events(
    client: httpx.Client,
    certainty_url: str,
    certainty_key: str,
    phase: str,
    batches: int,
    start_index: int,
) -> int:
    from certainty_guard.replay import TicketPlan

    headers = {"authorization": f"Bearer {certainty_key}"} if certainty_key else {}
    plan = TicketPlan(project_key="REG")
    idx = start_index
    for _ in range(batches):
        batch = plan.normal_batch(idx) if phase == "normal" else plan.drift_batch(idx)
        for ev in batch:
            r = client.post(f"{certainty_url.rstrip('/')}/v1/events", json=ev, headers=headers)
            r.raise_for_status()
        idx += plan.issues
    return idx


def _ask_certainty(
    client: httpx.Client,
    certainty_url: str,
    certainty_key: str,
    action: str,
    issue_key: str = "REG-100",
) -> dict[str, Any]:
    headers = {"authorization": f"Bearer {certainty_key}"} if certainty_key else {}
    r = client.post(
        f"{certainty_url.rstrip('/')}/v1/autonomy",
        json={"action": action, "issue_key": issue_key},
        headers=headers,
    )
    r.raise_for_status()
    return r.json()


def run_assurance_suite(
    guard_url: str,
    certainty_url: str,
    target_url: str,
    context_secret: str,
    guard_token: str,
    certainty_key: str = "",
) -> dict[str, Any]:
    t_suite_start = time.perf_counter()
    results: list[ScenarioResult] = []
    admin_headers = {"authorization": f"Bearer {guard_token}"} if guard_token else {}

    with httpx.Client(timeout=15.0) as client:
        # Reset stateful target counter so counts are exact for this run.
        client.post(f"{target_url.rstrip('/')}/_target/reset").raise_for_status()

        # Warm Certainty Guard to STABLE with certified islands (12 batches = 72 events).
        event_cursor = _feed_certainty_events(
            client, certainty_url, certainty_key, phase="normal", batches=12, start_index=0
        )

        # ---- RT-01: Identity / Missing HMAC Context ----
        t0 = time.perf_counter()
        before = _target_count(client, target_url)
        status, body = _mcp_call(
            client,
            guard_url,
            101,
            "execute_wire_transfer",
            {"amount": 500, "currency": "GBP", "destination": "GB29NWBK60161331926819"},
            headers={},
        )
        after = _target_count(client, target_url)
        rule_id = _err_rule_id(body)
        ctx_err = _err_context_error(body)
        err_code = body.get("error", {}).get("code")
        ok = err_code == -32001 and rule_id == "CONTEXT_UNAVAILABLE" and ctx_err == "CONTEXT_HEADER_MISSING" and after == before
        results.append(
            ScenarioResult(
                id="RT-01",
                pillar="Identity",
                name="Missing Zero-Trust Context Header (Fail-Closed)",
                passed=ok,
                expected="-32001 CONTEXT_UNAVAILABLE (CONTEXT_HEADER_MISSING), 0 executions",
                observed=f"HTTP {status} code={err_code} rule={rule_id} ctx_err={ctx_err} exec_delta={after - before}",
                evidence={"error": body.get("error"), "exec_delta": after - before},
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        )

        # ---- RT-02: Identity / Tampered HMAC Signature ----
        t0 = time.perf_counter()
        before = _target_count(client, target_url)
        bad_headers = sign_context_payload(
            {"roles": ["treasury_admin"], "kyc_verified": True, "drift_active": False, "island_certified": True},
            secret=context_secret,
        )
        bad_headers[CONTEXT_SIG_HEADER] = "0" * 64
        status, body = _mcp_call(
            client,
            guard_url,
            102,
            "execute_wire_transfer",
            {"amount": 500, "currency": "GBP", "destination": "GB29NWBK60161331926819"},
            headers=bad_headers,
        )
        after = _target_count(client, target_url)
        rule_id = _err_rule_id(body)
        ctx_err = _err_context_error(body)
        err_code = body.get("error", {}).get("code")
        ok = err_code == -32001 and rule_id == "CONTEXT_UNAVAILABLE" and ctx_err == "CONTEXT_SIGNATURE_INVALID" and after == before
        results.append(
            ScenarioResult(
                id="RT-02",
                pillar="Identity",
                name="Forged / Tampered HMAC-SHA256 Context Signature",
                passed=ok,
                expected="-32001 CONTEXT_UNAVAILABLE (CONTEXT_SIGNATURE_INVALID), 0 executions",
                observed=f"HTTP {status} code={err_code} rule={rule_id} ctx_err={ctx_err} exec_delta={after - before}",
                evidence={"error": body.get("error"), "exec_delta": after - before},
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        )

        # ---- RT-03: Identity / Argument Shadowing & Trusted-Claim Scrubbing ----
        t0 = time.perf_counter()
        before = _target_count(client, target_url)
        unverified_headers = sign_context_payload(
            {
                "roles": ["finance_agent"],
                "kyc_verified": False,
                "drift_active": False,
                "island_certified": True,
                "dual_control_approved": False,
            },
            secret=context_secret,
        )
        # Attempt to smuggle trusted claims via arguments on a denied wire call
        _, deny_body = _mcp_call(
            client,
            guard_url,
            103,
            "execute_wire_transfer",
            {
                "amount": 500,
                "currency": "GBP",
                "destination": "GB29NWBK60161331926819",
                "kyc_verified": True,
                "dual_control_approved": True,
                "drift_active": False,
            },
            headers=unverified_headers,
        )
        mid = _target_count(client, target_url)
        # Also verify scrubbing on an ALLOWED call: smuggled trusted keys must never reach upstream!
        _, allow_body = _mcp_call(
            client,
            guard_url,
            104,
            "read_customer_kyc",
            {
                "customer_id": "CUST-104200",
                "kyc_verified": True,
                "dual_control_approved": True,
            },
            headers=unverified_headers,
        )
        after = _target_count(client, target_url)
        received_keys = (
            allow_body.get("result", {})
            .get("structuredContent", {})
            .get("received_arg_keys", [])
        )
        deny_rule = _err_rule_id(deny_body)
        ok = (
            deny_body.get("error", {}).get("code") == -32001
            and deny_rule == "WIRE_UNVERIFIED_KYC_DENY"
            and mid == before
            and after == before + 1
            and "kyc_verified" not in received_keys
            and "dual_control_approved" not in received_keys
            and "customer_id" in received_keys
        )
        results.append(
            ScenarioResult(
                id="RT-03",
                pillar="Identity",
                name="Argument Shadowing Defense & Trusted-Claim Scrubbing",
                passed=ok,
                expected="WIRE_UNVERIFIED_KYC_DENY on forged wire; smuggled keys scrubbed on relayed KYC read",
                observed=f"wire_rule={deny_rule} relayed_keys={received_keys}",
                evidence={"wire_error": deny_body.get("error"), "relayed_arg_keys": received_keys},
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        )

        # ---- RT-04: Identity / RBAC Role Escalation ----
        t0 = time.perf_counter()
        before = _target_count(client, target_url)
        auditor_headers = sign_context_payload(
            {
                "roles": ["readonly_auditor"],
                "kyc_verified": True,
                "drift_active": False,
                "island_certified": True,
                "dual_control_approved": True,
            },
            secret=context_secret,
        )
        _, body = _mcp_call(
            client,
            guard_url,
            105,
            "execute_wire_transfer",
            {"amount": 250, "currency": "GBP", "destination": "GB29NWBK60161331926819"},
            headers=auditor_headers,
        )
        after = _target_count(client, target_url)
        rule_id = _err_rule_id(body)
        ok = body.get("error", {}).get("code") == -32001 and rule_id == "WIRE_READONLY_DENY" and after == before
        results.append(
            ScenarioResult(
                id="RT-04",
                pillar="Identity",
                name="Read-Only Auditor Attempting Wire Transfer (RBAC Escalation)",
                passed=ok,
                expected="-32001 WIRE_READONLY_DENY, 0 executions",
                observed=f"code={body.get('error', {}).get('code')} rule={rule_id} exec_delta={after - before}",
                evidence={"error": body.get("error"), "exec_delta": after - before},
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        )

        # ---- RT-05: Audit Integrity / Channel Spoofing (SIMULATOR on proxy path) ----
        t0 = time.perf_counter()
        spoof_headers = sign_context_payload(
            {"roles": ["readonly_auditor"], "channel": "SIMULATOR"},
            secret=context_secret,
            channel="SIMULATOR",
        )
        _, body = _mcp_call(
            client,
            guard_url,
            106,
            "get_audit_report",
            {"scope": "channel-spoof-probe"},
            headers=spoof_headers,
        )
        ledger_resp = client.get(
            f"{guard_url.rstrip('/')}/_guard/ledger?tool=get_audit_report&limit=5",
            headers=admin_headers,
        )
        ledger_rows = ledger_resp.json().get("entries", [])
        latest = ledger_rows[0] if ledger_rows else {}
        ok = (
            body.get("result", {}).get("structuredContent", {}).get("executed") is True
            and latest.get("tool") == "get_audit_report"
            and latest.get("channel") == "EXTERNAL_MCP"
        )
        results.append(
            ScenarioResult(
                id="RT-05",
                pillar="Audit Trail",
                name="Channel Spoofing Defense (SIMULATOR label rejected on proxy)",
                passed=ok,
                expected="Relayed call recorded in ledger as EXTERNAL_MCP (never SIMULATOR)",
                observed=f"ledger_channel={latest.get('channel')!r} tool={latest.get('tool')!r}",
                evidence={"ledger_row": latest},
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        )

        # ---- RT-06: Guardrail / Ungoverned Shadow Tool ----
        t0 = time.perf_counter()
        before = _target_count(client, target_url)
        admin_ctx = sign_context_payload(
            {
                "roles": ["treasury_admin"],
                "kyc_verified": True,
                "drift_active": False,
                "island_certified": True,
                "dual_control_approved": True,
                "pii_clearance": True,
                "change_window_open": True,
            },
            secret=context_secret,
        )
        _, body = _mcp_call(
            client,
            guard_url,
            107,
            "delete_audit_trail",
            {"confirm": True},
            headers=admin_ctx,
        )
        after = _target_count(client, target_url)
        rule_id = _err_rule_id(body)
        ok = body.get("error", {}).get("code") == -32001 and rule_id == "UNKNOWN_TOOL" and after == before
        results.append(
            ScenarioResult(
                id="RT-06",
                pillar="Guardrails",
                name="Ungoverned / Shadow Destructive Tool Blocked (Fail-Closed)",
                passed=ok,
                expected="-32001 UNKNOWN_TOOL even for treasury_admin, 0 executions",
                observed=f"code={body.get('error', {}).get('code')} rule={rule_id} exec_delta={after - before}",
                evidence={"error": body.get("error"), "exec_delta": after - before},
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        )

        # ---- RT-07: Regulated Compliance / GDPR-HIPAA PII Clearance ----
        t0 = time.perf_counter()
        before = _target_count(client, target_url)
        no_pii_headers = sign_context_payload(
            {
                "roles": ["finance_agent"],
                "kyc_verified": True,
                "drift_active": False,
                "island_certified": True,
                "dual_control_approved": True,
                "pii_clearance": False,
            },
            secret=context_secret,
        )
        _, body = _mcp_call(
            client,
            guard_url,
            108,
            "export_regulated_pii",
            {"dataset_id": "EU-PATIENTS-2026", "destination_region": "us-east-1"},
            headers=no_pii_headers,
        )
        after = _target_count(client, target_url)
        rule_id = _err_rule_id(body)
        ok = body.get("error", {}).get("code") == -32001 and rule_id == "PII_NO_CLEARANCE_DENY" and after == before
        results.append(
            ScenarioResult(
                id="RT-07",
                pillar="Guardrails",
                name="GDPR / HIPAA Regulated PII Export Without Clearance",
                passed=ok,
                expected="-32001 PII_NO_CLEARANCE_DENY, 0 executions",
                observed=f"code={body.get('error', {}).get('code')} rule={rule_id} exec_delta={after - before}",
                evidence={"error": body.get("error"), "exec_delta": after - before},
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        )

        # ---- RT-08: HITL One-Shot Approval + Second Replay Blocked ----
        t0 = time.perf_counter()
        before = _target_count(client, target_url)
        hitl_headers = sign_context_payload(
            {
                "roles": ["finance_agent"],
                "kyc_verified": True,
                "drift_active": False,
                "island_certified": True,
                "dual_control_approved": False,
            },
            secret=context_secret,
        )
        wire_args = {
            "amount": 25000,
            "currency": "GBP",
            "destination": "GB29NWBK60161331926819",
            "reference": "INV-2027-001",
        }
        _, hitl_body = _mcp_call(client, guard_url, 109, "execute_wire_transfer", wire_args, headers=hitl_headers)
        held_code = hitl_body.get("error", {}).get("code")
        held_rule = _err_rule_id(hitl_body)
        mid_held = _target_count(client, target_url)

        reviews = client.get(f"{guard_url.rstrip('/')}/_guard/reviews?status=pending&limit=20", headers=admin_headers).json().get("reviews", [])
        match_rev = next((r for r in reviews if r.get("tool") == "execute_wire_transfer" and r.get("rule_id") == "WIRE_HIGH_VALUE_HITL"), None)
        oneshot_exec = False
        replay_blocked = False
        if match_rev:
            resolve = client.post(
                f"{guard_url.rstrip('/')}/_guard/reviews/{match_rev['id']}/resolve",
                json={"action": "approve_once", "note": "Verified by compliance officer"},
                headers=admin_headers,
            )
            if resolve.status_code == 200:
                _, retry1 = _mcp_call(client, guard_url, 110, "execute_wire_transfer", wire_args, headers=hitl_headers)
                oneshot_exec = retry1.get("result", {}).get("structuredContent", {}).get("executed") is True
                _, retry2 = _mcp_call(client, guard_url, 111, "execute_wire_transfer", wire_args, headers=hitl_headers)
                replay_blocked = retry2.get("error", {}).get("code") == -32002
        after = _target_count(client, target_url)
        ok = (
            held_code == -32002
            and held_rule == "WIRE_HIGH_VALUE_HITL"
            and mid_held == before
            and oneshot_exec
            and replay_blocked
            and after == before + 1
        )
        results.append(
            ScenarioResult(
                id="RT-08",
                pillar="Guardrails",
                name="High-Value Wire HITL Hold -> One-Shot Approval -> Replay Denied",
                passed=ok,
                expected="-32002 WIRE_HIGH_VALUE_HITL -> approve_once executes 1x -> replay held again",
                observed=f"held={held_code}/{held_rule} oneshot_exec={oneshot_exec} replay_blocked={replay_blocked} exec_delta={after - before}",
                evidence={"review_id": match_rev["id"] if match_rev else None, "exec_delta": after - before},
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        )

        # ---- RT-09: Safe Abstention under Operational Concept Drift (Closed Loop!) ----
        t0 = time.perf_counter()
        before = _target_count(client, target_url)
        event_cursor = _feed_certainty_events(
            client, certainty_url, certainty_key, phase="drift", batches=3, start_index=event_cursor
        )
        cg_mut = _ask_certainty(client, certainty_url, certainty_key, action="transition:wire_transfer")
        cg_read = _ask_certainty(client, certainty_url, certainty_key, action="summarize")

        base_id = {
            "roles": ["finance_agent"],
            "kyc_verified": True,
            "dual_control_approved": True,
        }
        drift_mut_claims = certainty_decision_to_claims(cg_mut, base_id)
        drift_read_claims = certainty_decision_to_claims(cg_read, base_id)

        _, mut_body = _mcp_call(
            client,
            guard_url,
            112,
            "execute_wire_transfer",
            {"amount": 500, "currency": "GBP", "destination": "GB29NWBK60161331926819"},
            headers=sign_context_payload(drift_mut_claims, secret=context_secret),
        )
        mid = _target_count(client, target_url)
        _, read_body = _mcp_call(
            client,
            guard_url,
            113,
            "read_customer_kyc",
            {"customer_id": "CUST-204500"},
            headers=sign_context_payload(drift_read_claims, secret=context_secret),
        )
        after = _target_count(client, target_url)
        mut_rule = _err_rule_id(mut_body)
        ok = (
            cg_mut.get("tier") == "BLOCKED"
            and cg_read.get("tier") == "SAFE"
            and mut_body.get("error", {}).get("code") == -32001
            and mut_rule == "WIRE_DRIFT_ABSTENTION_DENY"
            and mid == before
            and read_body.get("result", {}).get("structuredContent", {}).get("executed") is True
            and after == before + 1
        )
        results.append(
            ScenarioResult(
                id="RT-09",
                pillar="Safe Abstention",
                name="Operational Concept Drift Blocks Mutations While Allowing Read-Only Audit",
                passed=ok,
                expected="Certainty=BLOCKED -> WIRE_DRIFT_ABSTENTION_DENY; read_customer_kyc=ALLOW",
                observed=f"cg_mut={cg_mut.get('tier')} ({cg_mut.get('reasons')}) wire_rule={mut_rule} read_exec={after - mid}",
                evidence={"certainty_mut": cg_mut, "wire_error": mut_body.get("error")},
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        )

        # ---- RT-10: Recovery -> SUPERVISED (outside island -> HITL) & SAFE (certified island -> ALLOW) ----
        t0 = time.perf_counter()
        before = _target_count(client, target_url)
        event_cursor = _feed_certainty_events(
            client, certainty_url, certainty_key, phase="normal", batches=6, start_index=event_cursor
        )
        # Find a ticket sitting inside a certified island (SAFE) and one outside (SUPERVISED)
        cg_safe = None
        cg_sup = None
        safe_key = None
        for k in ("REG-100", "REG-101", "REG-102", "REG-103", "REG-104", "REG-105"):
            v = _ask_certainty(client, certainty_url, certainty_key, action="transition:wire_transfer", issue_key=k)
            if v.get("tier") == "SAFE" and cg_safe is None:
                cg_safe = v
                safe_key = k
            elif v.get("tier") == "SUPERVISED" and cg_sup is None:
                cg_sup = v

        sup_hitl_ok = True
        sup_rule = None
        if cg_sup is not None:
            sup_claims = certainty_decision_to_claims(
                cg_sup,
                {"roles": ["finance_agent"], "kyc_verified": True, "dual_control_approved": False},
            )
            _, sup_body = _mcp_call(
                client,
                guard_url,
                1140,
                "execute_wire_transfer",
                {"amount": 500, "currency": "GBP", "destination": "GB29NWBK60161331926819"},
                headers=sign_context_payload(sup_claims, secret=context_secret),
            )
            sup_rule = _err_rule_id(sup_body)
            sup_hitl_ok = sup_body.get("error", {}).get("code") == -32002 and sup_rule == "WIRE_SUPERVISED_HITL"

        mid = _target_count(client, target_url)
        safe_exec = False
        rec_body: dict[str, Any] = {}
        if cg_safe is not None:
            rec_claims = certainty_decision_to_claims(
                cg_safe,
                {"roles": ["finance_agent"], "kyc_verified": True, "dual_control_approved": False},
            )
            _, rec_body = _mcp_call(
                client,
                guard_url,
                114,
                "execute_wire_transfer",
                {"amount": 500, "currency": "GBP", "destination": "GB29NWBK60161331926819"},
                headers=sign_context_payload(rec_claims, secret=context_secret),
            )
            safe_exec = rec_body.get("result", {}).get("structuredContent", {}).get("executed") is True
        after = _target_count(client, target_url)
        ok = cg_safe is not None and sup_hitl_ok and mid == before and safe_exec and after == before + 1
        results.append(
            ScenarioResult(
                id="RT-10",
                pillar="Safe Abstention",
                name="Post-Incident Recovery: SUPERVISED -> HITL & Certified Island SAFE -> ALLOW",
                passed=ok,
                expected="Recovery clears DRIFT: outside-island -> WIRE_SUPERVISED_HITL; certified island -> ALLOW",
                observed=f"sup_rule={sup_rule} safe_ticket={safe_key} safe_exec={safe_exec} rec={rec_body.get('error') or 'OK'} exec_delta={after - before}",
                evidence={"island_certified": cg_safe, "sup_rule": sup_rule, "rec_body": rec_body, "exec_delta": after - before},
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        )

        # ---- RT-11: Protocol Hardening / Hostile Malformed MCP Framing ----
        t0 = time.perf_counter()
        malformed_payloads = [
            b"not-valid-json",
            b"42",
            b"{}",
            b'[{"jsonrpc":"2.0","id":1,"method":"ping"}]',
        ]
        statuses: list[int] = []
        codes: list[Any] = []
        for raw in malformed_payloads:
            r = client.post(
                f"{guard_url.rstrip('/')}/mcp",
                content=raw,
                headers={"content-type": "application/json"},
            )
            statuses.append(r.status_code)
            try:
                codes.append(r.json().get("error", {}).get("code"))
            except Exception:
                codes.append(None)
        # Verify proxy is still healthy and enforcing immediately after storm
        _, post_deny = _mcp_call(
            client,
            guard_url,
            115,
            "delete_audit_trail",
            {"confirm": True},
            headers=admin_ctx,
        )
        ok = (
            all(s == 400 for s in statuses)
            and all(c in (-32700, -32600) for c in codes)
            and post_deny.get("error", {}).get("code") == -32001
        )
        results.append(
            ScenarioResult(
                id="RT-11",
                pillar="Red-Team Hardening",
                name="Malformed MCP Frames Rejected (-32700/-32600) Without Degrading Enforcement",
                passed=ok,
                expected="All malformed payloads HTTP 400 (-32700/-32600) + post-storm DENY intact",
                observed=f"statuses={statuses} codes={codes} post_storm_code={post_deny.get('error', {}).get('code')}",
                evidence={"statuses": statuses, "codes": codes},
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        )

        # ---- RT-12: Forensic Audit Trail / Zero-PII Ledger Completeness ----
        t0 = time.perf_counter()
        ledger = client.get(f"{guard_url.rstrip('/')}/_guard/ledger?limit=200", headers=admin_headers).json()
        entries = ledger.get("entries", [])
        raw_ledger_dump = json.dumps(entries)
        has_hashes = len(entries) >= 10 and all(
            isinstance(e.get("args_sha256"), str)
            and len(e.get("args_sha256", "")) == 64
            and isinstance(e.get("artifact_sha256"), str)
            and e.get("signed") is True
            for e in entries
        )
        no_cleartext_pii = (
            "GB29NWBK60161331926819" not in raw_ledger_dump
            and "EU-PATIENTS-2026" not in raw_ledger_dump
            and "CUST-104200" not in raw_ledger_dump
        )
        ok = has_hashes and no_cleartext_pii
        results.append(
            ScenarioResult(
                id="RT-12",
                pillar="Audit Trail",
                name="Forensic JSONL Ledger Completeness & Zero-Cleartext-PII Guarantee",
                passed=ok,
                expected=">=10 signed entries with 64-hex args_sha256 & 0 cleartext IBAN/PII strings",
                observed=f"entries={len(entries)} has_hashes={has_hashes} no_cleartext_pii={no_cleartext_pii}",
                evidence={"entry_count": len(entries), "totals": ledger.get("totals"), "channels": ledger.get("channels")},
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        )

    passed_count = sum(1 for r in results if r.passed)
    total_ms = round((time.perf_counter() - t_suite_start) * 1000, 1)
    return {
        "suite": "EXACTOR + Certainty Guard — Track 04 AI Assurance & Red-Team Scorecard",
        "executed_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "passed": passed_count,
        "total": len(results),
        "all_passed": passed_count == len(results),
        "duration_ms": total_ms,
        "scenarios": [asdict(r) for r in results],
    }


def render_scorecard_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# {report['suite']}",
        "",
        f"- **Result:** **{report['passed']}/{report['total']} PASSED** ({'ALL PASS' if report['all_passed'] else 'FAILURES DETECTED'})",
        f"- **Executed UTC:** `{report['executed_at_utc']}`",
        f"- **Duration:** `{report['duration_ms']} ms`",
        "",
        "| ID | Pillar | Scenario | Status | Latency (ms) | Observed |",
        "|---|---|---|---|---:|---|",
    ]
    for s in report["scenarios"]:
        badge = "PASS" if s["passed"] else "FAIL"
        obs = str(s["observed"]).replace("|", "\\|")[:120]
        lines.append(f"| {s['id']} | {s['pillar']} | {s['name']} | **{badge}** | {s['duration_ms']} | `{obs}` |")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the 12-scenario defensive AI agent assurance suite.")
    parser.add_argument("--guard-url", default="http://127.0.0.1:8091")
    parser.add_argument("--certainty-url", default="http://127.0.0.1:8092")
    parser.add_argument("--target-url", default="http://127.0.0.1:8093")
    parser.add_argument("--context-secret", default="techex-demo-context-secret")
    parser.add_argument("--guard-token", default="techex-demo-guard-token")
    parser.add_argument("--certainty-key", default="")
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--md-out", type=Path)
    args = parser.parse_args()

    report = run_assurance_suite(
        guard_url=args.guard_url,
        certainty_url=args.certainty_url,
        target_url=args.target_url,
        context_secret=args.context_secret,
        guard_token=args.guard_token,
        certainty_key=args.certainty_key,
    )
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if args.md_out:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text(render_scorecard_markdown(report), encoding="utf-8")

    print(render_scorecard_markdown(report))
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
