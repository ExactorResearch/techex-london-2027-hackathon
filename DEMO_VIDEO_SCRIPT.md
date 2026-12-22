# Demo Video Script — TechEx Global London Hackathon 2027 (Track 04)

- **Target Duration:** **3 minutes 45 seconds** (comfortably under the 5-minute `lablab.build` / Devpost cap — fast, visual, zero filler).
- **Recording Setup:** 1920×1080 screen capture at 110% browser zoom, dark mode, clean voiceover (English — recommended for London/global judges, or clear English subtitles).
- **Pre-Flight Before Recording:**
  1. Run `python scripts/launch_demo.py` (or open your deployed public HTTPS Demo URL).
  2. Have three browser tabs ready:
     - Tab 1: Executive Assurance Command Console (`http://127.0.0.1:8090/`)
     - Tab 2: Exactor Guardrail Studio (`http://127.0.0.1:8090/_guard/studio`)
     - Tab 3: Certainty Guard Console (`http://127.0.0.1:8090/certainty/`)
  3. Keep terminal window ready to show `exactor-mcp-guard verify` (optional 10-second proof).

---

## Shot-by-Shot Script (3:45 Total)

### [0:00 – 0:30] Hook & Regulated Enterprise Problem (Slide 1–2 of `PITCH_DECK.html`)
- **On Screen:** Slide 1 (Title) → Slide 2 (The 4 failure modes of LLM-as-a-Judge for MCP agents).
- **Voiceover:**
  > "Autonomous AI agents are now calling financial, clinical, and cloud tools through MCP — the Model Context Protocol. Yet most teams still guard them with another probabilistic LLM prompt. In regulated industries under EU AI Act, DORA, SOC2, or HIPAA, you cannot pass an audit with a black-box guess. We built the **EXACTOR + Certainty Guard Assurance Gateway**: a self-hosted, two-layer assurance plane that delivers mathematical guardrails, cryptographic identity, live drift abstention, tamper-evident zero-PII audit trails, and automated red-teaming."

### [0:30 – 1:05] Architecture & Formal Policy Proof (Slide 3 + Terminal / Console Top Strip)
- **On Screen:** Architecture diagram (`Slide 3`), then switch to **Tab 1** (`http://127.0.0.1:8090/`) showing the top KPI bar (`Signed Policy: regulated-treasury-assurance-v1`, SHA-256, `EXACTOR Gate: 288 states · 0 mismatches`).
- **Voiceover:**
  > "Here is how the two layers work together with zero mocks. First, our regulated policy covers five tools—from read-only KYC checks to wire transfers, GDPR PII exports, and production releases. Before deployment, **Exactor MCP Guard** statically proves there are zero rule contradictions, compiles the rules into a minimized Boolean ESOP cone cover verified over 100% of reachable states, and signs the `.exg` artifact with Ed25519. Second, **Certainty Guard** watches live workflow telemetry and compiles its own 9-input autonomy gate with EXACTOR—288 reachable states, zero mismatches."

### [1:05 – 2:00] Live Closed-Loop Demo: Steady → Drift Abstention → Recovery (Tab 1)
- **On Screen:** On Tab 1:
  1. Click **`1. Warm Up → STABLE (72 events)`** → KPI badge turns green **`STABLE`**.
  2. In Panel 2, select `execute_wire_transfer`, role `finance_agent`, amount `500`, `kyc_verified` ON → click **Execute** → badge turns green **`ALLOW / EXECUTED`** and **Upstream MCP Executions** increments to `1` (with real server nonce!).
  3. Now check **`Smuggle forged claims in args`** and uncheck **`kyc_verified`** → click **Execute** → badge turns red **`DENY BLOCKED`** (`WIRE_UNVERIFIED_KYC_DENY`), upstream counter stays `1`!
  4. Now click **`2. Inject Operational DRIFT (18 events)`** → KPI badge flips red **`DRIFT`** (`compression drop -30.6%, z=-3.05, 4 novel paths`).
  5. Re-check `kyc_verified`, click **Execute** on the exact same £500 wire → badge turns red **`DENY BLOCKED`** (`WIRE_DRIFT_ABSTENTION_DENY`), upstream counter stays `1`!
  6. Switch tool to `read_customer_kyc` (read-only) → click **Execute** → green **`ALLOW / EXECUTED`**!
- **Voiceover:**
  > "Watch the closed loop live. Under normal operation, a verified £500 wire succeeds and hits our stateful MCP server with a real execution nonce. If a prompt-injected agent tries to smuggle `kyc_verified: true` inside its tool arguments, our out-of-band HMAC-SHA256 hydrator ignores the forged field, blocks the wire, and scrubs trusted keys before anything reaches upstream. Now watch what happens when an unannounced operational incident hits: Certainty Guard detects a 30.6% semantic compression collapse and novel workflow paths, flips to DRIFT, and signs `drift_active=true` into the HMAC context. Immediately, our Rust guardrail deterministically blocks the exact same £500 wire—while read-only KYC inspection keeps working so compliance teams can investigate."

### [2:00 – 2:45] Live 12-Scenario Defensive Red-Team Battery & HITL One-Shot (Tab 1)
- **On Screen:**
  1. Scroll to Panel 3 and click **`Run 12-Scenario Live Assurance Battery`**.
  2. Watch the table populate with **`12/12 PASSED`** across Identity, Guardrails, Safe Abstention, Red-Team Hardening, and Audit Trail.
  3. Point briefly to `RT-08` (HITL > £10,000 wire held → human `Approve Once` → executes once → second replay blocked!) and `RT-12` (Forensic ledger with `args_sha256` and **zero cleartext IBAN/PII**).
- **Voiceover:**
  > "For Track 04 red-teaming, judges can click one button to execute 12 live adversarial assurance checks against the running Rust proxy, Python perception engine, and stateful MCP server: missing context, forged HMAC signatures, argument shadowing, RBAC escalation, channel spoofing, shadow destructive tools, GDPR PII clearance, single-use HITL approvals that reject replays, operational drift abstention, recovery, malformed JSON-RPC framing, and forensic ledger integrity. All 12 pass live in under 2 seconds, verified directly against the upstream server counter."

### [2:45 – 3:25] Native Exactor Guardrail Studio & Forensic Ledger (Tab 2: `/_guard/studio`)
- **On Screen:** Switch to **Tab 2** (`/_guard/studio`). Click one preset scenario in Guardrail Studio to show the exact Boolean cone breakdown, `input_mask_hex`, `engine_latency_us`, and scroll to the **Decision Ledger** showing real `/mcp` verdicts with `args_sha256` and `SIMULATOR` isolation.
- **Voiceover:**
  > "Operators also get **Exactor Guardrail Studio** built right into the Rust binary—zero external dependencies. Compliance engineers can simulate policy drafts, inspect the exact Boolean literals and bitmask each decision evaluated in microseconds, and audit every production verdict in the live decision ledger without ever exposing cleartext customer PII."

### [3:25 – 3:45] Enterprise Readiness & Close (Slide 10 of `PITCH_DECK.html`)
- **On Screen:** Slide 10 (Sovereign Deployment + GitHub Repo + Public Demo URL).
- **Voiceover:**
  > "Everything runs 100% self-hosted inside the enterprise boundary—as a standalone Rust binary, Kubernetes sidecar, or single Docker container—with zero data leaving your infrastructure. Try the live console, inspect our 12/12 assurance suite on GitHub, and ship regulated AI agents with mathematical certainty. Thank you."
