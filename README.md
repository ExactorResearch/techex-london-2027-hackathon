# EXACTOR + Certainty Guard — Zero-Drift Regulated AI Agent Assurance Gateway

**Track 04: AI Assurance & Agent Security** · **TechEx Global London Hackathon 2027** (`lablab.build` / NativelyAI)  
*Deterministic algebraic guardrails, zero-trust HMAC identity hydration, behavioral drift abstention, tamper-evident audit trails, and live 12-scenario defensive red-teaming for autonomous AI agents in regulated industries.*

> **New here? Run your first test in 3 minutes → [GETTING_STARTED.md](GETTING_STARTED.md)**  
> **Deep-dive on Rules, ESOP Proofs, Islands of Certainty & HQ Key Management → [RULES_AND_ISLANDS.md](RULES_AND_ISLANDS.md)**  
> - **Docker (zero local setup):** `docker compose -f deploy/docker-compose.yml up --build` → open `http://127.0.0.1:8090/`  
> - **Local (Python + Rust):** `python scripts/launch_demo.py` → open `http://127.0.0.1:8090/`  
> - **1-Command Automated Proof:** `python scripts/verify_submission.py` (`12/12 PASSED`)

---

## The Problem: Why LLM-as-a-Judge Fails in Regulated Industries

Financial institutions (DORA, SOX, AML), healthcare providers (HIPAA, GDPR), and critical-infrastructure operators (SOC2, EU AI Act Arts. 9, 12, 14) cannot govern autonomous Model Context Protocol (MCP) agents with another probabilistic LLM prompt:

1. **Non-deterministic guardrails drift silently:** An LLM judge cannot mathematically prove that a policy has no contradictions, shadowed rules, or fail-open edge cases.
2. **Agent arguments are untrusted input:** If a tool guardrail trusts fields supplied by the model (e.g. `{"kyc_verified": true, "dual_control_approved": true}`), prompt injection turns into privilege escalation.
3. **Static rules ignore operational regime shifts:** Even a perfectly authorized agent should stop executing high-impact mutations when the underlying operational workflow breaks away from learned normal behavior (concept drift / ongoing incident).
4. **Compliance auditors demand forensic proof without PII leakage:** Regulators want reproducible receipts proving *why* an action was allowed, held, or blocked — without dumping cleartext IBANs or patient identifiers into audit logs.

---

## Our Solution: Dual-Layer Deterministic + Perceptual Assurance

We couple two open-source foundational engines (`exactor-mcp-guard` in Rust and `certainty-guard` in Python) through a **Zero-Trust Regulated Assurance Gateway** built specifically for Track 04:

```mermaid
flowchart LR
    A["AI Agent / MCP Client"] --> GW["Unified Assurance Gateway (:8090)\nExecutive Console + Red-Team Runner"]
    GW -->|"1. Live autonomy query"| CG["Layer 1: Certainty Guard (Python)\nUnsupervised Drift + EXACTOR Gate Proof"]
    CG -->|"SAFE / SUPERVISED / BLOCKED"| SIGN["Zero-Trust HMAC-SHA256 Signer\nx-exactor-context + signature"]
    SIGN -->|"2. Signed claims + MCP tools/call"| EX["Layer 2: Exactor MCP Guard (Rust)\nEd25519 .exg + ESOP Cone + /_guard/studio"]
    EX -->|"ALLOW only (scrubbed args)"| MCP["Regulated Enterprise MCP Server (:8093)\nWire / PII / Prod Release / KYC"]
    EX -->|"HITL (-32002)"| REV["Human-in-the-Loop Review Queue\nOne-Shot Approval (No Replay)"]
    EX -->|"Every verdict"| LED["Forensic JSONL Audit Ledger\nSHA-256 args · Zero Cleartext PII"]
```

### Coverage of All Four Track 04 Pillars

| Track 04 Requirement | Implemented Capability | Live Proof Surface |
|---|---|---|
| **Guardrails** | 16-rule regulated policy (`regulated-treasury-assurance-v1.yaml`) checked for UNSAT conflicts, compiled into a minimized Boolean ESOP cone cover (`equivalence: PASSED over 100 states`), signed with Ed25519, enforced fail-closed in Rust (`ALLOW` / `HITL` / `DENY`). | `/_guard/studio` + `policies/regulated-treasury-assurance-v1.yaml` |
| **Identity** | Out-of-band HMAC-SHA256 authenticated claims (`x-exactor-context` + `x-exactor-context-signature`), strict RBAC (`readonly_auditor` vs `finance_agent` vs `treasury_admin`), argument shadowing defense, and automatic trusted-claim scrubbing before upstream relay. | `bridge/signer.py` + RT-01..RT-04 |
| **Audit Trails** | Append-only JSONL forensic ledger (`GET /_guard/ledger`) storing `args_sha256` (zero cleartext PII), `artifact_sha256`, `ed25519_sig`, `eval_ns`, `channel` (blocking `SIMULATOR` spoofing), `scrubbed`, `bypass`, plus Certainty Guard's SQLite WAL ledger and EXACTOR-compiled 288-state truth table (`GET /v1/gate`). | `/_guard/ledger` + `/v1/gate` + RT-05, RT-12 |
| **Safe Abstention & Red-Teaming** | Closed-loop operational drift detection (`Certainty Guard` detects compression collapse & novel workflow transitions → bridge signs `drift_active=true` → `Exactor MCP Guard` blocks mutations via `WIRE_DRIFT_ABSTENTION_DENY` while keeping read-only audits `ALLOW`) + automated **12-scenario defensive assurance battery** verified against a real stateful MCP server. | `redteam/assurance_runner.py` + Executive Console `/` |

---

## Quick Start (Local — Zero Mocks, 4 Real Services)

### Prerequisites
- Python 3.11+ (`fastapi`, `uvicorn`, `httpx`, `pyyaml`, `scikit-learn`, `numpy`)
- Compiled `exactor-mcp-guard` binary (automatically detected from `../exactor-mcp-guard/target/release/` or via `EXACTOR_MCP_GUARD_BIN`)

### 1. Launch the Full Live Stack (1 Command)
```bash
python scripts/launch_demo.py
```
Then open:
- **Executive Assurance Command Console (3-Stage Progressive Journey):** `http://127.0.0.1:8090/`
- **Live Online Monitor (Real-Time Telemetry & Forensic Ledger):** `http://127.0.0.1:8090/monitor`
- **Configuration & Dry-Run Policy Validator:** `http://127.0.0.1:8090/config`
- **Interactive Documentation & 4-Stage User Manual:** `http://127.0.0.1:8090/docs`
- **Exactor Guardrail Studio (native Rust UI + live ledger):** `http://127.0.0.1:8090/_guard/studio`
- **Certainty Guard Live Perception Console:** `http://127.0.0.1:8090/certainty/`

### 2. Run the 12-Scenario Defensive Red-Team & Assurance Suite
```bash
python -m pytest tests/test_assurance_stack.py -v
```
Or run the standalone scorecard generator against a running stack:
```bash
python redteam/assurance_runner.py --md-out out/scorecard.md --json-out out/scorecard.json
```

### 3. Deploy Public Demo URL via Docker (Fly.io / Render / Railway / VPS)
```bash
docker compose -f deploy/docker-compose.yml up --build
```
Everything (Rust `exactor-mcp-guard` compiled from source + Python `certainty-guard` + stateful Regulated MCP Server + Unified Gateway & `/_guard/studio`) runs inside one container behind port `8090`.

---

## Transparency & Disclosure of Foundational Engines

In full compliance with `lablab.build` and Devpost guidelines:
- **Foundational Open-Source Engines (pre-existing):** [`exactor-mcp-guard`](../exactor-mcp-guard) (Rust deterministic MCP proxy & Guardrail Studio) and [`certainty-guard`](../certainty-guard) (Python unsupervised workflow drift perception & EXACTOR truth-table auditor).
- **New Integration Built for TechEx Global London 2027 (Track 04):** The regulated-industry multi-domain policy (`policies/regulated-treasury-assurance-v1.yaml`), zero-trust drift-to-HMAC context bridge (`bridge/signer.py`, `bridge/assurance_gateway.py`), stateful regulated MCP server (`mcp_server/regulated_mcp_server.py`), 12-scenario defensive red-team verification suite (`redteam/assurance_runner.py`), unified Stitch Material 3 UI (`console/assurance_console.html`, `console/monitor.html`, `console/config.html`, `console/docs.html`), single-command launcher, and multi-stage cloud Docker deployment (`deploy/`).

---

## License

MIT / Apache-2.0 — 100% self-hosted sovereign data plane (no traffic proxying through external vendor servers).
