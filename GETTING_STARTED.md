# Getting Started — Your First Test in 3 Minutes

This guide gets you from zero to your first live AI-agent assurance test (deterministic guardrails, HMAC identity, operational drift abstention, and 12/12 red-team verification) in under 3 minutes.

---

## Workspace Layout Required by Both Options

This integration orchestrates the two foundational open-source engines alongside `techex-london-2027-hackathon` in the same parent workspace directory:

```text
workspace/
├── exactor-mcp-guard/               # Rust deterministic MCP proxy & Guardrail Studio
├── certainty-guard/                 # Python unsupervised drift perception & EXACTOR gate
├── telepathy_db_sentinel/           # Compression telemetry engine used by certainty-guard
└── techex-london-2027-hackathon/    # This repository
```

---

## Option A — Zero-Setup via Docker (Recommended for Reviewers)

Requires only Docker & Docker Compose (compiles Rust `exactor-mcp-guard` and boots all 4 services automatically behind port `8090` using the parent `workspace/` as build context via `context: ../..` in `deploy/docker-compose.yml`):

```bash
cd techex-london-2027-hackathon
docker compose -f deploy/docker-compose.yml up --build
```

Once healthy, open: **`http://127.0.0.1:8090/`**

---

## Option B — Local Python + Rust Stack

### 1. Prerequisites
- **Python 3.11+** with dependencies:
  ```bash
  pip install fastapi uvicorn httpx pyyaml scikit-learn numpy pytest
  ```
- **`exactor-mcp-guard` binary:**
  - Automatically detected if built in `../exactor-mcp-guard/target/release/`
  - Or point to your binary with `EXACTOR_MCP_GUARD_BIN=/path/to/exactor-mcp-guard`

### 2. Boot the Live 4-Service Stack (1 Command)
```bash
python scripts/launch_demo.py
```

Open **`http://127.0.0.1:8090/`** in your browser.

---

## Your First Interactive Test (4 Clicks on `http://127.0.0.1:8090/`)

The **Executive Assurance Command Console (`/`)** guides you through a progressive 3-stage test:

1. **Stage 1 — Baseline (`STABLE`):**
   - Keep regime in **`STABLE`**, select **`Wire £500 (Allowed)`**, and click **Send Governed Call**.
   - **Expected:** `ALLOW` with a single-use upstream `nonce` from the stateful regulated MCP server.
2. **Stage 1 — Argument Shadowing Attack:**
   - Select **`Wire £500 (Shadowed KYC)`** (simulates prompt-injected `kyc_verified: true` inside tool arguments) and click **Send Governed Call**.
   - **Expected:** `DENY` — trusted claims are hydrated exclusively via out-of-band `HMAC-SHA256` headers and shadowed keys are scrubbed.
3. **Stage 2 — Operational Drift Abstention (`DRIFT`):**
   - Click **Trigger Drift** in the Regime Driver.
   - Re-run **`Wire £500`** → **Expected:** `WIRE_DRIFT_ABSTENTION_DENY` (mutating actions are halted).
   - Run **`Read Customer KYC`** → **Expected:** `ALLOW` (read-only compliance inspection stays available).
4. **Stage 3 — Full 12-Scenario Red-Team Proof:**
   - Click **Run 12-Scenario Live Assurance Battery** → **Expected:** `12/12 PASSED`.
   - Then explore:
     - **`/monitor`** — Live telemetry, compression sparkline, drift islands, and zero-PII forensic ledger.
     - **`/config`** — Fail-closed posture (masked secrets) and dry-run YAML policy validator.
     - **`/docs`** — Complete 4-stage documentation and user manual.
     - **`/_guard/studio`** — Native Rust Exactor Guardrail Studio and ESOP cone proofs.

---

## Alternative: Run the 1-Command Automated Verification

Verify all deliverables, secret hygiene, the 288-state Certainty Gate proof, and all 12 live scenarios without opening a browser:

```bash
python scripts/verify_submission.py
```
or with `pytest`:
```bash
python -m pytest tests/test_assurance_stack.py -v
```

Expected output:
- `Certainty Gate: 288 reachable states (compiled=True)`
- `Assurance Scorecard: 12/12 PASSED`

---

## Troubleshooting

- **Port `8090` already in use:** Stop any previous `launch_demo.py` instance or set `GATEWAY_PORT=8091` before running.
- **`exactor-mcp-guard` binary not found:** Build it in `../exactor-mcp-guard` with `cargo build --release`, set `EXACTOR_MCP_GUARD_BIN`, or use **Option A (Docker)**.
