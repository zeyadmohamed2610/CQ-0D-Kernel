# CQ-0D Portable Deterministic Decision Core (Stage B1.1.2.1)

Pure portable C17 implementation (`CQ0DDecisionCore`) with zero WDK, KMDF, FltMgr, WFP, DeepCausality, Python, ML, or dynamic-memory dependencies.

## Hardened Trust Boundaries & Lineage Contracts

### 1. Bounded Overflow Truncation & External-Verifier Reconciliation
- `CAPACITY_EXHAUSTED` tracks up to `16` rejected lifetimes in `overflow_records[]`, preferring reuse of retired (`active == false`) entries before touching active records.
- If more than `16` concurrent active lifetimes are rejected, `overflow_history_truncated = true` and `overflow_evicted_active_count` increments.
- `cq0d_context_recover_capacity` refuses ordinary capacity recovery while `overflow_history_truncated` or `overflow_evicted_active_count > 0` remains unresolved (`CQ0D_CTX_ERR_RECOVERY_PRECONDITION`).
- The C core does not ship cryptographic verification; resolving truncated overflow populations requires registering a trusted external verifier (`cq0d_context_register_overflow_verifier`, `CQ0D_VERIFIER_SIGNED_CONTROL_PLANE`) and supplying complete, verified `cq0d_overflow_reconciliation_evidence_t` bound to `active_session_id`, prior `overflow_epoch`, monotonic `verification_generation`, snapshot timestamp, exact active/rejected counts, and terminated untracked lifetimes. Unverified stores return `CQ0D_CTX_ERR_VERIFIER_UNAVAILABLE` and remain safely degraded (`capacity_degraded = true`).

### 2. Epistemic Parent Lineage & Non-Bypassable Policy (`cq0d_lineage_status_t`)
- `CQ0D_LINEAGE_ROOT_PROCESS`: `parent_presence == CQ0D_PRESENCE_MISSING` (resolved).
- `CQ0D_LINEAGE_PARENT_LINKED`: `parent_presence == CQ0D_PRESENCE_PRESENT` and parent lifetime resolved in active table (resolved).
- `CQ0D_LINEAGE_PARENT_EXITED`: supplied parent identity found in `exited_tombstones[]` (`telemetry_incomplete = true`, `CQ0D_INCOMPLETE_PARENT_LINEAGE`).
- `CQ0D_LINEAGE_PARENT_OVERFLOW_LOST`: supplied parent identity lost in overflow tracking (`CQ0D_INCOMPLETE_PARENT_LINEAGE | CQ0D_INCOMPLETE_CAPACITY_OVERFLOW`).
- `CQ0D_LINEAGE_PARENT_CONTEXT_UNAVAILABLE`: supplied parent identity is absent from active contexts, bounded tombstones (`32` entries; `tombstone_history_truncated` / `tombstone_evictions`), and overflow records — without claiming the parent never existed (`CQ0D_INCOMPLETE_PARENT_LINEAGE`).
- `CQ0D_LINEAGE_PARENT_UNKNOWN_OR_UNSUPPORTED`: non-missing, non-present `parent_presence` (`CQ0D_INCOMPLETE_PARENT_LINEAGE`).
- Unresolved lineage always fails safe to `CQ0D_REASON_ABSTAIN_INCOMPLETE_LINEAGE`, cannot be bypassed by setting `abstain_on_incomplete_telemetry = false`, and only permits override when explicit `allow_unresolved_lineage_override = true` is configured (auditable via `lineage_is_resolved` and `lineage_override_applied` in `cq0d_decision_result_t`).

### 3. Strict Recovery & Agent Session Binding
- `cq0d_context_begin_source_recovery`, `cq0d_context_recover_capacity`, and `cq0d_context_reconcile_overflow_epoch` require exact equality with `store->active_session_id` (`CQ0D_CTX_ERR_SESSION_MISMATCH` on `0` or future session, `CQ0D_CTX_ERR_SESSION_REGRESSION` on older session).
- Any session transition (`session_id > active_session_id`) aborts in-flight `CQ0D_STREAM_RECOVERING`, restores `CQ0D_STREAM_DEGRADED_GAP`, increments historical gap counters, and clears `agent_last_heartbeat_ns` / `agent_heartbeat_session_id`.

### 4. Strictly Independent, Session-Bound Agent vs Source Heartbeat Semantics
- Only `cq0d_context_record_agent_heartbeat` updates `agent_last_heartbeat_ns` and `agent_heartbeat_session_id` (`CQ0D_FRESHNESS_MISSING` on session transition until a current-session Agent heartbeat arrives).
- `cq0d_context_record_collector_heartbeat` and source event ingestion update **only** the respective `source_streams[source].last_heartbeat_ns`, never establishing or refreshing Agent liveness.
- Replay deduplication remains active across recovery states (`DEGRADED_GAP -> RECOVERING -> HEALTHY`), and `cq0d_context_store_is_valid` enforces structural and cross-field semantic invariants.
