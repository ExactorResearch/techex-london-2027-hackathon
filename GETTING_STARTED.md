# Getting Started — Protect Your MCP Server in 3 Minutes

## What Is This & Why Does It Exist?

When an AI agent connects to your tools via **MCP (Model Context Protocol)**, it can invoke sensitive backend actions—such as sending wire transfers, exporting regulated PII, or deploying to production. **Without a deterministic security layer in front of the MCP server, prompt injection or operational anomalies can trick the agent into executing unauthorized mutations.**

This project is an **AI Assurance Security Proxy for MCP Servers**. It sits between your **AI Agent** and your **MCP Server** (`Agent → Assurance Gateway → Your MCP Server`) and protects every `tools/call` before it reaches your backend:

```text
  AI Agent (untrusted)
       │  JSON-RPC tools/call (e.g. transfer_wire, export_pii)
       ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │  EXACTOR + Certainty Guard (:8090) — MCP Protection Layer           │
  │  1. Verifies real caller identity out-of-band (HMAC-SHA256)         │
  │  2. Scrubs forged/shadowed claims from agent arguments              │
  │  3. Checks live operational drift (freezes mutations if unsafe)     │
  │  4. Enforces Ed25519-signed Boolean policy (ALLOW / HITL / DENY)    │
  │  5. Logs every verdict in a zero-PII SHA-256 audit ledger           │
  └─────────────────────────────────────────────────────────────────────┘
       │  Only verified, scrubbed ALLOW calls pass through
       ▼
  Protected MCP Server (never exposed directly to the agent)
```

**Goal of this 3-minute guide:** boot the proxy in front of a live regulated MCP server and watch it **allow valid calls, block a prompt-injected argument attack, halt mutations under drift, and pass a 12-attack red-team suite**.

---

## Workspace Layout Required by Both Options

This integration orchestrates the two foundational open-source engines alongside `techex-london-2027-hackathon` in the same parent workspace directory:

```text
workspace/
├── exactor-mcp-guard/               # Rust deterministic MCP proxy & Guardrail Studio
├── certainty-guard/                 # Python unsupervised drift perception & EXACTOR gate
├── telepathy_db_sentinel/           # Compression telemetry engine used by certainty-guard
└── techex-london-2027-hackathon/    # This repository (Gateway + Protected MCP Server + UI)
```

---

## Step 1 — Boot the MCP Protection Stack

### Option A — Zero-Setup via Docker (Recommended for Reviewers)

Requires only Docker & Docker Compose (compiles Rust `exactor-mcp-guard` and boots all 4 services automatically behind port `8090` using `context: ../..` in `deploy/docker-compose.yml`):

```bash
cd techex-london-2027-hackathon
docker compose -f deploy/docker-compose.yml up --build
```

### Option B — Local Python + Rust Stack

1. **Prerequisites:**
   - **Python 3.11+**: `pip install fastapi uvicorn httpx pyyaml scikit-learn numpy pytest`
   - **`exactor-mcp-guard` binary:** auto-detected in `../exactor-mcp-guard/target/release/`, or set `EXACTOR_MCP_GUARD_BIN=/path/to/exactor-mcp-guard`.
2. **Start all 4 services (Gateway + Certainty Guard + Exactor MCP Guard + Protected MCP Server):**
   ```bash
   python scripts/launch_demo.py
   ```

Once running, open **`http://127.0.0.1:8090/`** in your browser.

---

## Step 2 — Run Your First MCP Protection Test (4 Clicks)

On **`http://127.0.0.1:8090/`**, you act as an AI agent sending MCP tool calls through the protection gateway:

1. **Verify a legitimate MCP call passes (`STABLE`):**
   - Keep regime in **`STABLE`**, select **`Wire £500 (Allowed)`**, and click **Send Governed Call**.
   - **What happened:** The gateway verified real HMAC identity claims and forwarded the MCP call to the backend (`ALLOW` + single-use `nonce`).
2. **Simulate an AI agent forging permissions (`Argument Shadowing`):**
   - Select **`Wire £500 (Shadowed KYC)`** (simulates an agent trying to sneak `kyc_verified: true` inside its JSON tool arguments) and click **Send Governed Call**.
   - **What happened:** The MCP proxy ignored the untrusted argument, scrubbed the forged field, and blocked the call (`DENY`).
3. **Simulate an operational anomaly (`DRIFT` Safe Abstention):**
   - Click **Trigger Drift** in the Regime Driver.
   - Re-run **`Wire £500`** → **`WIRE_DRIFT_ABSTENTION_DENY`** (mutating MCP tools are frozen automatically).
   - Run **`Read Customer KYC`** → **`ALLOW`** (read-only MCP inspection stays available).
4. **Prove full MCP protection with 12 automated attacks:**
   - Click **Run 12-Scenario Live Assurance Battery** → **`12/12 PASSED`**.
   - Then inspect the rest of the protection plane:
     - **`/chat`** — Interactive AI Agent Chat (test natural-language prompts, prompt-injection, or plug in an external LLM / MCP client on `http://127.0.0.1:8090/mcp`).
     - **`/monitor`** — Real-time MCP protection telemetry, drift islands, and zero-PII forensic ledger.
     - **`/config`** — Fail-closed proxy posture (masked secrets) and dry-run YAML policy validator.
     - **`/docs`** — Complete 4-stage documentation and user manual.
     - **`/_guard/studio`** — Native Rust Exactor Guardrail Studio and ESOP cone proofs.

---

## Alternative: Run the 1-Command Automated MCP Security Suite

Verify all deliverables, secret hygiene, the 288-state Certainty Gate proof, and all 12 live MCP attack/protection scenarios from the terminal:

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

## Already Have an Existing MCP Server? Connect It in 4 Steps

You do **not** need to rewrite your MCP server. Keep it on a private port and put this gateway in front of it:

```text
AI Agent / Client ──► Gateway (:8090/mcp) ──► Exactor MCP Guard (:8091/mcp) ──► Your MCP (:8093/mcp)
```

1. **Declare your tools in YAML:** Adapt `policies/regulated-treasury-assurance-v1.yaml` with your MCP tool names (`ALLOW` / `HITL` / `DENY`) and validate drafts in `/config`. Undeclared tools fail closed (`UNKNOWN_TOOL`).
2. **Compile & sign with Ed25519:** `exactor-mcp-guard` compiles the YAML into a signed `.exg` artifact (see `prepare_signed_artifact` in `scripts/launch_demo.py`).
3. **Launch in 1 command pointing `--target-url` to your MCP server:**
   ```bash
   python scripts/launch_demo.py --target-url http://127.0.0.1:<YOUR_MCP_PORT>/mcp --policy policies/regulated-treasury-assurance-v1.yaml
   ```
   *(Replace `--policy` with your own YAML and list your read-only tools in `READ_ONLY_TOOLS` inside `bridge/assurance_gateway.py`.)*
4. **Point your AI client to `http://127.0.0.1:8090/mcp`:** Connect Cursor, Claude Desktop, VS Code, or your agent SDK to the protected gateway instead of your private MCP port.

---

## Troubleshooting

- **Port `8090` already in use:** Stop any previous `launch_demo.py` instance or set `GATEWAY_PORT=8091` before running.
- **`exactor-mcp-guard` binary not found:** Build it in `../exactor-mcp-guard` with `cargo build --release`, set `EXACTOR_MCP_GUARD_BIN`, or use **Option A (Docker)**.
