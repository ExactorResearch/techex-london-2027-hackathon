# Technical Architecture — EXACTOR + Certainty Guard Assurance Gateway

## 1. Design Principle: Separate Perception from Enforcement

Autonomous agents operating in regulated enterprises face two fundamentally different failure modes that cannot be solved by a single layer:

1. **Compliance & Authorization Invariants (Deterministic):**
   - *"A `readonly_auditor` must never execute a wire transfer."*
   - *"A wire transfer > 10,000 GBP without `dual_control_approved` must pause for human approval (HITL)."*
   - *"An agent must never forge `kyc_verified=true` inside tool arguments."*
   - *"An undeclared shadow tool must always fail closed (`UNKNOWN_TOOL -> DENY`)."*
   - **Solved by:** `exactor-mcp-guard` (Rust), compiling YAML policies into an Ed25519-signed `.exg` artifact with a minimized Boolean ESOP cone cover and an exhaustive equivalence proof (`PASSED over 100 states` for `regulated-treasury-assurance-v1`).

2. **Operational Regime Shifts / Concept Drift (Unsupervised Perception):**
   - *"Even if the agent holds valid credentials and KYC passed, the operational workflow just broke into an anomalous incident regime (stalled tickets, priority spikes, never-seen transitions). Abstain from mutating actions until the workflow stabilizes inside a certified island of certainty."*
   - **Solved by:** `certainty-guard` (Python + `TelepathyDB-Sentinel` + EXACTOR gate audit), computing semantic compression collapse (`z-score`) and novel workflow transitions without hard-coded threshold rules, and compiling its own 9-input autonomy gate (`288` reachable states, `0` mismatches) into human-auditable Boolean clauses.

---

## 2. Closed-Loop Control & Data Plane Architecture

```mermaid
sequenceDiagram
    participant Agent as AI Agent / MCP Client
    participant GW as Assurance Gateway (:8090)
    participant CG as Certainty Guard (:8092)
    participant EX as Exactor MCP Guard (:8091)
    participant UP as Regulated MCP Server (:8093)

    Agent->>GW: tools/call (e.g. execute_wire_transfer)
    GW->>CG: POST /v1/autonomy {action, issue_key}
    alt Certainty Guard reachable
        CG-->>GW: tier (SAFE | SUPERVISED | BLOCKED) + drift evidence
    else Certainty Guard unreachable
        GW->>GW: Fail-closed fallback -> drift_active=true, island_certified=false
    end
    GW->>GW: Sign x-exactor-context with HMAC-SHA256 (roles + KYC + drift claims)
    GW->>EX: POST /mcp (JSON-RPC 2.0 + HMAC headers)
    EX->>EX: Verify Ed25519 .exg + Verify HMAC + Scrub trusted keys from args
    EX->>EX: Evaluate minimized Boolean ESOP cone (microseconds)
    EX->>EX: Append zero-PII receipt (args_sha256, eval_ns) to JSONL ledger
    alt ALLOW
        EX->>UP: Forward scrubbed tools/call
        UP-->>EX: Executed result + cryptographic nonce
        EX-->>GW: JSON-RPC result
    else HITL (-32002)
        EX->>EX: Enqueue in Review Queue (bound to artifact_sha256 + args hash)
        EX-->>GW: -32002 HITL challenge + signed proof receipt
    else DENY (-32001)
        EX-->>GW: -32001 DENY + rule_id + signed proof receipt (0 upstream calls)
    end
```

---

## 3. Cryptographic & Formal Security Invariants

| Invariant | Mechanism | Verified By |
|---|---|---|
| **Zero Policy Contradictions** | Static SAT/cone consistency check (`exactor-mcp-guard check`) detects dead rules, identical-condition conflicts, and shadowed precedence before deployment. | `CHECK_EXIT=0` (`CONSISTENT`, 16 rules, 0 conflicts) |
| **Zero Compilation Drift** | Exhaustive state-space equivalence check compares compiled ESOP cubes against policy AST across all reachable cone assignments. | `equivalence: PASSED over 100 states` (`minimized_cone_cube_cover`) |
| **Artifact Integrity** | Detached Ed25519 signature over `.exg` SHA-256 content hash; sidecar refuses to boot or hot-reload unsigned/tampered policies under `--pubkey`. | `verify --pubkey` (`VALID`) |
| **Zero-Trust Identity Hydration** | Claims arrive out-of-band in `x-exactor-context` authenticated by `x-exactor-context-signature` (HMAC-SHA256). Missing/invalid signatures fail closed (`CONTEXT_UNAVAILABLE`). | `RT-01`, `RT-02` |
| **Anti-Shadowing & Scrubbing** | Trusted variables declared in `trusted_context` never fall back to tool arguments and are stripped from relayed arguments before reaching the upstream MCP server. | `RT-03` |
| **One-Shot HITL Non-Replayability** | One-shot approvals bind to `SHA-256(artifact_sha256 || 0x00 || canonical(tool, args))` and are consumed atomically on first retry; a second replay is blocked again. | `RT-08` |
| **Closed-Loop Drift Abstention** | When `Certainty Guard` detects `DRIFT` (`COMPRESSION_COLLAPSE` / `PATH_NOVELTY`), `drift_active=true` forces deterministic `WIRE_DRIFT_ABSTENTION_DENY` on mutating tools while read-only compliance tools stay `ALLOW`. | `RT-09`, `RT-10` |
| **Zero-PII Forensic Ledger** | Only `args_sha256` (64-hex SHA-256 digest) is written to the JSONL audit ledger — never cleartext IBANs, customer IDs, or dataset names. | `RT-05`, `RT-12` |
| **Fail-Closed Protocol Framing** | Malformed JSON, scalars, empty objects, batch arrays, non-UTF-8, and oversized frames receive strict `-32700` / `-32600` responses without crashing or desynchronizing enforcement. | `RT-11` |

---

## 4. Mapping to Regulated Enterprise Frameworks

| Regulation / Standard | Requirement | How This Architecture Satisfies It |
|---|---|---|
| **EU AI Act — Art. 9 (Risk Management)** | Continuous risk identification and mitigation across system lifecycle. | Unsupervised drift perception (`Certainty Guard`) + automated 12-scenario defensive red-team suite (`assurance_runner.py`). |
| **EU AI Act — Art. 12 (Record-Keeping)** | Automatic logging of events enabling traceability without excessive data exposure. | Tamper-evident JSONL ledger (`/_guard/ledger`) with `args_sha256`, `artifact_sha256`, `ed25519_sig`, and `eval_ns`. |
| **EU AI Act — Art. 14 (Human Oversight)** | Ability to intervene, interrupt, or require human confirmation before high-risk actions. | Explicit `HITL` tier (`-32002`), Review Queue with deterministic fix suggestions, and single-use `approve_once`. |
| **EU DORA (Digital Operational Resilience)** | ICT operational anomaly detection, change governance, and third-party containment. | Operational drift abstention (`WIRE_DRIFT_ABSTENTION_DENY`, `RELEASE_DRIFT_ABSTENTION_DENY`) + 100% self-hosted sovereign data plane. |
| **SOC2 / SOX / AML Dual Control** | Separation of duties and dual approval for high-value financial or production mutations. | `WIRE_READONLY_DENY`, `WIRE_HIGH_VALUE_HITL` (>10,000 GBP), `RELEASE_OUTSIDE_WINDOW_DENY`. |
| **GDPR / HIPAA Data Minimization** | Access clearance for PII exports and minimization of sensitive fields in logs. | `PII_NO_CLEARANCE_DENY`, `PII_DUAL_CONTROL_HITL`, and zero-cleartext-PII forensic ledger (`RT-12`). |

---

## 5. Sovereign Deployment & Commercial Model Alignment

- **100% Self-Hosted Sovereign Data Plane:** The proxy, perception layer, and audit ledger run entirely inside the enterprise VPC/Kubernetes cluster (standalone binary, reverse proxy, or sidecar). Zero customer traffic or PII leaves the organization's boundary — no external DNS CNAME or hosted traffic bastion is ever required.
- **Optional Cloud Optimization (Security Units):** Local lightweight policy compilation and edge enforcement remain free and unlimited (0 SU); only heavy Boolean synthesis jobs (>32 vars / >2K minterms) consume cloud Security Units when an enterprise opts into remote simplification.
