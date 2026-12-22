# Rules, Verification, Islands of Certainty & HQ Administration

Technical reference for how **EXACTOR MCP Guard** (`exactor-mcp-guard`) and **Certainty Guard** (`certainty-guard`) configure, mathematically verify, perceive, and administer deterministic guardrails across Headquarters (*Casa Matriz*) and Edge nodes.

---

## A. How Rules Are Configured

Policies are authored in YAML and parsed into the Rust `Policy` struct (`src/policy.rs` in `exactor-mcp-guard`). An example regulated policy is [`policies/regulated-treasury-assurance-v1.yaml`](policies/regulated-treasury-assurance-v1.yaml).

### Top-Level Policy Schema (`src/policy.rs`)

| Field | Purpose | Example (`regulated-treasury-assurance-v1.yaml`) |
|---|---|---|
| `version` | Schema version string | `"1.0"` |
| `policy_id` | Unique policy identifier | `"regulated-treasury-assurance-v1"` |
| `defaults` | Global fallback and evaluation precedence | `fail_closed: true`, `unknown_tool: DENY`, `precedence: [DENY, HITL, ALLOW]`, `context_error_action: DENY` |
| `sets` | Named value sets referenced by rules | — |
| `trusted_context` | Out-of-band authenticated context schema (`one_hot` enums and booleans) | `jwt.role` (`one_hot`) + 6 booleans |
| `session_taint` | Session-level taint flags updated across tool calls | Updated via `on_response` |
| `invariants` | Cross-claim constraints assumed/enforced by the identity provider | `mutually_exclusive` roles |
| `tools` | Tool definitions, argument `schema` constraints, and `on_response` taint hooks | 5 regulated tools |
| `rules` | Ordered/labeled decision rules (`id`, `effect`, `when`) | `DENY`, `HITL`, `ALLOW` rules |

### `defaults`

- `fail_closed: true` — any evaluation failure or missing required context fails closed.
- `unknown_tool: DENY` — any MCP tool not declared in `tools` is denied.
- `precedence: [DENY, HITL, ALLOW]` — `DENY` overrides `HITL`, and `HITL` overrides `ALLOW`.
- `context_error_action: DENY` — invalid or unverified `trusted_context` triggers `DENY`.

### `trusted_context` & `invariants`

In `policies/regulated-treasury-assurance-v1.yaml`:

- **`trusted_context`**:
  - `jwt.role` (`one_hot` enum): `readonly_auditor`, `finance_agent`, `compliance_officer`, `treasury_admin`.
  - **6 booleans**: `ctx.kyc_verified`, `ctx.drift_active`, `ctx.island_certified`, `ctx.dual_control_approved`, `ctx.pii_clearance`, `ctx.change_window_open`.
- **`invariants`**:
  - `mutually_exclusive`: `readonly_auditor` vs `treasury_admin` (`enforced_by: "oidc_single_role_claim"`).

### `tools`, `schema`, and `on_response` Taint

Each entry under `tools` defines:
- **`schema`**: Argument validation constraints. For example, `read_customer_kyc` enforces `pattern_dfa: "^CUST-[0-9]{6}$"`.
- **`on_response`**: Post-execution taint propagation using `sets_taint` and `sets_taint_when`, updating `session_taint` based on tool responses.

In `regulated-treasury-assurance-v1.yaml`, 5 tools are declared:
1. `read_customer_kyc` (`pattern_dfa: "^CUST-[0-9]{6}$"`)
2. `get_audit_report`
3. `execute_wire_transfer`
4. `export_regulated_pii`
5. `approve_production_release`

### `rules` (`id`, `effect`, `when`)

Each rule in `rules` has:
- `id`: Unique rule identifier.
- `effect`: `DENY`, `HITL`, or `ALLOW` (resolved by `defaults.precedence: [DENY, HITL, ALLOW]`).
- `when`: Boolean predicate over `trusted_context`, `session_taint`, tool identity, and schema/argument properties.

---

## B. How Rules Are Deducible & Verified

`exactor-mcp-guard` separates static analysis, algebraic compilation, equivalence proof, and cryptographic signing:

1. **Static Policy Check (`check --policy`)**:
   - Validates policy syntax, invariants, and rule satisfiability (`exactor-mcp-guard check --policy <path> [--json]`).
   - Exits with status code `1` on blocking findings (such as UNSAT conflicts).
2. **Boolean ESOP Cone Minimization (`compile`)**:
   - Compiles the policy into a minimized Boolean Exclusive-Sum-of-Products (ESOP) cone cover inside an `Artifact` (`magic: "EXG1"`).
3. **Equivalence Proof (`--cert`)**:
   - Verifies equivalence between the original policy semantics and the minimized ESOP cone representation, emitting a verification certificate (`--cert`).
4. **Ed25519 `EXG1` Signing (`src/keys.rs`, `src/artifact.rs`)**:
   - The `Artifact` (`magic: "EXG1"`) computes `sha256` over the serialized payload excluding `sha256` and `signature`.
   - `sign_hex(seed, &sha256)` signs `ascii(sha256)` using Ed25519 (`signature_scheme: "ed25519-sha256-content-hash"`), recording `certificate.ed25519_sig: "ed25519:keyid:<8hex>"`.
   - `load_artifact_trusted` and `verify_artifact_bytes_trusted` (invoked by `verify <artifact> [--pubkey]`) recompute `sha256` and verify the signature via `keys::verify_hex`.

---

## C. Islands of Certainty & Unsupervised Drift Deduction

**Certainty Guard** (`certainty-guard`) provides unsupervised behavioral perception and safe abstention without labeled training data or LLM judges.

### 1. How Islands of Certainty Are Built

- Built inside `TelepathyImmuneEngine.process_trama()` (`telepathy_db_sentinel/core/immune_engine.py`, loaded with `USE_ENTERPRISE_STACK=0` in `certainty_guard/sentinel.py`).
- Combines `tree_db` leaf clustering, `markov` transition modeling, and `analyzer.is_island(leaf_id)`.
- Queried via `engine.get_islands_of_certainty()` in `sentinel.py:islands_of()`, refreshed every 5 events (`service.py:_refresh_islands`), enriched in `reading.py:enrich_islands()`, and served at `GET /v1/state` (`server.py`).

### 2. Unsupervised Drift Deduction (`WARMUP`, `STABLE`, `DRIFT`)

Implemented across `signature.py`, `drift.py`, `autonomy.py`, and `config.py`:

- **Path Novelty Tracking (`TransitionRecorder.observe()`)**: Flags a transition as novel when `pair_support == 1` and `transition_out_count(prev_sig) > min_support`.
- **`DriftDetector` States**:
  - `WARMUP`: Fewer than `25` events (`< 25`).
  - `DRIFT`: Triggered if **either**:
    - `COMPRESSION_COLLAPSE`: `drop_pct >= 15.0` and `-ratio_z >= 3.0`
    - `PATH_NOVELTY`: `recent_novel >= 3`
  - `STABLE`: Otherwise.

### 3. Autonomy Tier Deduction (`autonomy.decide()`)

`autonomy.decide()` maps each action to `SAFE`, `SUPERVISED`, or `BLOCKED`:
- **Read-only actions** → `SAFE`
- **Unobserved actions** → `BLOCKED`
- **Mutating actions**:
  - `BLOCKED` if `DRIFT`, `anomaly_score >= 0.75`, or `recent_novel >= 3`
  - `SUPERVISED` if `WARMUP`, `not in_island`, `state_support < 5`, or `anomaly_score >= 0.45`
  - `SAFE` otherwise

### 4. 288-State EXACTOR Gate (`certainty_guard/gate_audit.py`, `GET /v1/gate`)

To prove the autonomy gate has no contradictions or blind spots:
- Enumerates all $2^9 = 512$ truth-table rows over the 9 `GATE_VARS`:
  `mutating`, `observed`, `drift`, `warmup`, `high_anomaly`, `elevated_anomaly`, `in_island`, `thin_support`, `novel_paths`.
- Filters out unreachable combinations (`drift and warmup`, `high_anomaly and not elevated_anomaly`), leaving **`288` reachable rows** and **`224` don't-care rows**.
- Calls `exactor.simplify_logic(list(GATE_VARS), minterms, dont_cares)` for each tier (`SAFE`, `SUPERVISED`, `BLOCKED`) and verifies **`0` mismatches** across all `288` reachable states.

---

## D. Full Rule Administration & Headquarters ("Casa Matriz") Workflow

In production deployments, **Headquarters (*Casa Matriz*)** owns policy authoring, verification, and private signing keys, while **Edge nodes** hold only the public verification key and enforce compiled `.exg` artifacts in-memory.

```text
HQ (Casa Matriz)                                  Edge Node
────────────────                                  ─────────
1. scan / init   ──► policy.yaml
2. check --policy                    (static UNSAT / schema check)
3. keygen        ──► hq-key.seed.hex (STAYS AT HQ)
                 └── hq-key.pub.hex  ───────────► --pubkey hq-key.pub.hex
4. compile --sign-key hq-key.seed.hex ──► policy.exg
5. verify --pubkey hq-key.pub.hex
6. POST /_guard/policy (signed .exg) ───────────► ArcSwap<Artifact> hot-swap
                                                  (POST /_guard/policy/compile
                                                   with deploy:true -> 422)
```

### Step-by-Step CLI & Runtime Lifecycle (`src/main.rs`, `src/runtime.rs`)

1. **Author / Discover Policy (`init` or `scan`)**:
   - `exactor-mcp-guard init --out <path> [--template <name>] [--force] [--list]`
   - `exactor-mcp-guard scan --url <endpoint> | -- <cmd> --policy-id <id> --out <path>`
   - *(Local sandbox)* `exactor-mcp-guard demo [--listen <addr>] [--print-policy]`
2. **Static Verification (`check`)**:
   - `exactor-mcp-guard check --policy <path> [--json]`
   - Exits `1` if any blocking findings are detected.
3. **Key Generation at HQ (`keygen`)**:
   - `exactor-mcp-guard keygen --out-prefix hq-key`
   - Produces `hq-key.seed.hex` (private signing seed — **stays at HQ / Casa Matriz**) and `hq-key.pub.hex` (public key — **deployed to Edge nodes**).
4. **Compile & Sign at HQ (`compile`)**:
   - `exactor-mcp-guard compile --policy <path> --out <artifact.exg> --cert <cert.json> --sign-key hq-key.seed.hex`
   - Also supports `--remote`, `--exactor-endpoint`, and `--exactor-token`.
5. **Verify Artifact (`verify`)**:
   - `exactor-mcp-guard verify <artifact.exg> --pubkey hq-key.pub.hex`
   - Recomputes `sha256` and validates the Ed25519 signature (`ed25519-sha256-content-hash`).
6. **Edge Enforcement & Hot-Swap (`run` & `/_guard/policy`)**:
   - Edge node starts with:
     `exactor-mcp-guard run --transport stdio|http|sse --listen <addr> --upstream <url> --artifact <artifact.exg> --pubkey hq-key.pub.hex --mode audit|enforce --guard-token <tok> --context-secret <sec> --audit-log <path>`
   - **Signed Hot-Swap (`POST /_guard/policy`)**: Pushes a verified, HQ-signed `.exg` artifact to the edge node and atomically swaps `ArcSwap<Artifact>` without downtime.
   - **Unsigned Compile+Deploy Blocked (`POST /_guard/policy/compile`)**: Accepts `{"policy_yaml", "deploy"}` and runs `compile_policy(&policy)`. When `--pubkey` is configured on the edge node, `deploy: true` is **rejected with HTTP `422`** — enforcing that edge nodes only accept artifacts signed offline at HQ via `POST /_guard/policy`. When `--pubkey` is not configured, `ArcSwap<Artifact>` is swapped and `200` is returned.
