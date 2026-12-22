# TechEx Global London Hackathon 2027 — Submission Pack (`lablab.build`)

- **Event:** TechEx Global London Hackathon 2027 (NativelyAI + TechEx Global, Olympia London + 100% Online)
- **URL:** https://lablab.build/ai-hackathons/techex-global-london-hackathon
- **Selected Track:** **Track 04: AI Assurance & Agent Security** (*Cyber Security & Cloud*)
- **Online Build Window:** January 26 – February 3, 2027
- **Final Submission Deadline:** **Thursday, February 4, 2027 at 16:00 CET (12:00 PM Chile time)**
- **Eligibility:** 100% eligible online from Chile; online teams compete for the exact same prize pool + TechEx Connect enterprise buyer exposure.

---

## 1. Copy-Paste Form Fields (`lablab.build`)

### Project Title
`EXACTOR + Certainty Guard: Zero-Drift Assurance Gateway for Regulated AI Agents`

### Tagline (≤ 120 characters)
`Algebraic MCP guardrails, zero-trust HMAC identity, operational drift abstention, and zero-PII audit trails.`

### Track
`Track 04: AI Assurance & Agent Security`

### Short Description (2–3 sentences)
Enterprises in banking, healthcare, and regulated infrastructure cannot rely on probabilistic "LLM-as-a-judge" prompts to govern autonomous Model Context Protocol (MCP) agents. We built a self-hosted, dual-layer assurance gateway combining **Certainty Guard** (unsupervised operational drift perception) with **Exactor MCP Guard** (a Rust deterministic Boolean ESOP guardrail with Ed25519-signed policies, HMAC-SHA256 identity hydration, a HITL review queue, and a zero-PII forensic ledger). Judges can test live operational drift abstention, inspect `/_guard/studio`, and run an automated **12-scenario defensive red-team suite** directly against a real stateful regulated MCP server.

### Long Description (Problem · Solution · Impact · Tech Stack)

#### The Problem
Autonomous AI agents connected via the **Model Context Protocol (MCP)** are moving from read-only copilots into high-stakes enterprise actions: wire transfers, regulated PII exports, and production change approvals. Current security approaches fail regulated buyers for four reasons:
1. **Probabilistic guardrails cannot be audited:** Prompt-based judges cannot mathematically prove the absence of dead rules, precedence conflicts, or fail-open loopholes.
2. **Untrusted agent arguments enable privilege escalation:** Without out-of-band cryptographic identity hydration, a prompt-injected agent can smuggle `kyc_verified: true` or `dual_control_approved: true` directly into tool arguments.
3. **Static policies are blind to live operational incidents:** When a business workflow suffers sudden regime shift / concept drift, an agent with valid static tokens keeps mutating production systems blindly.
4. **Compliance logs risk leaking PII:** Storing raw tool arguments creates secondary GDPR/HIPAA exposure, while omitting proofs fails EU AI Act Art. 12 and DORA audits.

#### Our Solution
We architected a **sovereign, two-layer AI Agent Assurance Gateway** tailored to all four pillars of Track 04:
- **Guardrails (Deterministic Algebra in Rust):** Declarative policies (`regulated-treasury-assurance-v1.yaml`, 16 rules across 5 regulated tools) are statically checked for contradictions, compiled into a minimized Boolean ESOP cone cover with an exhaustive equivalence certificate (`PASSED over 100 states`), and signed offline with **Ed25519**. Every decision (`ALLOW`, `HITL`, `DENY`) executes in microseconds with fail-closed defaults.
- **Identity (Zero-Trust HMAC-SHA256 Hydration & Scrubbing):** Role claims (`readonly_auditor`, `finance_agent`, `compliance_officer`, `treasury_admin`), KYC status, PII clearance, dual-control flags, and live drift signals arrive out-of-band in `x-exactor-context` signed with `HMAC-SHA256`. Any agent attempt to shadow trusted claims in tool arguments is ignored for evaluation and **scrubbed** before forwarding upstream.
- **Safe Abstention under Drift (Unsupervised Perception):** **Certainty Guard** monitors operational streams via semantic compression collapse (`z-score`) and novel workflow transition tracking—and compiles its own 9-input autonomy gate via EXACTOR (`288` reachable states, `0` mismatches). When operational drift fires, the bridge cryptographically signs `drift_active=true`, causing `Exactor MCP Guard` to deterministically block mutating tools (`WIRE_DRIFT_ABSTENTION_DENY`) while keeping read-only compliance inspection (`read_customer_kyc`, `get_audit_report`) available.
- **Audit Trails & Defensive Red-Teaming:** Every verdict is recorded in an append-only JSONL forensic ledger (`/_guard/ledger`) storing `args_sha256` (zero cleartext IBAN/PII), `artifact_sha256`, `ed25519_sig`, and `eval_ns`, paired with an embedded **Guardrail Studio** (`/_guard/studio`) and a live **12-scenario defensive red-team battery** (`12/12 PASS`) proven against a stateful MCP target server.

#### Regulated-Industry Relevance & TechEx Connect Buyer Value
- **Banking / FinTech (EU DORA, SOX, AML):** Enforces dual-control HITL above 10,000 GBP, blocks unverified KYC transfers, halts autonomous wires during operational incidents, and issues single-use non-replayable approvals.
- **Healthcare / Life Sciences (GDPR, HIPAA):** Gates regulated PII exports on explicit clearance + dual control while guaranteeing zero cleartext PII ever enters the forensic audit ledger.
- **Enterprise Cloud / DevOps (SOC2, EU AI Act Arts. 9, 12, 14):** Enforces change-window release gates, blocks ungoverned shadow tools (`UNKNOWN_TOOL`), and runs 100% self-hosted inside the customer's VPC (zero traffic leaves the boundary).

#### Technology Stack
- **Data Plane Guardrail:** Rust (`exactor-mcp-guard`, Axum, Ed25519-dalek, HMAC-SHA256, ESOP Boolean cone minimizer, embedded Guardrail Studio)
- **Perception & Safe Abstention:** Python / FastAPI (`certainty-guard`, `TelepathyDB-Sentinel`, SQLite WAL, EXACTOR truth-table compiler)
- **Unified Gateway, Stateful MCP Target & Red-Team Suite:** Python 3.12 / FastAPI / `httpx` / JSON-RPC 2.0 Streamable-HTTP MCP
- **Deployment:** Multi-stage Docker (`deploy/Dockerfile`, `docker-compose.yml`) exposing a single public HTTPS demo URL.

---

## 2. TechEx Connect Enterprise Buyer Pitch (30-Second Elevator Version)

> "Most AI governance tools put another LLM in front of your agent and hope it behaves. In regulated banking and healthcare, compliance teams can't sign off on hope. Our gateway combines **unsupervised operational drift detection** with a **Rust mathematical guardrail** that compiles your authorization policy into an Ed25519-signed Boolean circuit, verifies out-of-band HMAC identity, enforces single-use human approvals, and logs every decision with zero cleartext PII — 100% self-hosted inside your own infrastructure, at microsecond latency."

---

## 3. Alignment Against `lablab.build` Judging Criteria

| Judging Criterion | Concrete Evidence to Highlight in Video & Deck |
|---|---|
| **Application of Technology / Technical Complexity** | Real compiled Rust proxy + real Python perception layer + real stateful MCP server (zero mocks); Ed25519 detached signatures; HMAC-SHA256 zero-trust hydration; minimized ESOP cone equivalence (`PASSED over 100 states`); EXACTOR compiled 288-state autonomy gate (`0` mismatches). |
| **Business Value / Enterprise Impact** | Direct 1:1 mapping to EU AI Act (Arts. 9, 12, 14), DORA, SOC2, GDPR/HIPAA; self-hosted sovereign architecture eliminates data-residency blockers for enterprise CISO buyers at TechEx Connect. |
| **Originality / Creativity** | Closed-loop fusion of *unsupervised behavioral drift* (`Certainty Guard`) feeding *cryptographically signed boolean inputs* into an *algebraic MCP circuit* (`Exactor MCP Guard`) — solving both static policy bugs and runtime operational drift in one architecture. |
| **Presentation Quality** | Live single-URL Command Console + embedded `/_guard/studio` + 1-click live 12/12 red-team verification scorecard + crisp 10-slide PDF deck + sub-4-minute live demo video. |
