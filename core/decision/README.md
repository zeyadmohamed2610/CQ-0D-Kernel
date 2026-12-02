# CQ-0D Portable Deterministic Decision Core (Stage B1.1.2)

Pure portable C17 implementation (`CQ0DDecisionCore`) with zero WDK, KMDF, FltMgr, WFP, DeepCausality, Python, ML, or dynamic-memory dependencies.

## Hardened Trust Boundaries & Lineage Contracts

### 1. Bounded Overflow Truncation & Reconciliation
- `CAPACITY_EXHAUSTED` tracks up to `16` rejected lifetimes in `overflow_records[]`, preferring reuse of retired (`active == false`) entries before touching active records.
- If more than `16` concurrent active lifetimes are rejected, `overflow_history_truncated = true` and `overflow_evicted_active_count` increments.
- `cq0d_context_recover_capacity` refuses ordinary capacity recovery while `overflow_history_truncated` or `overflow_evicted_active_count > 0` remains unresolved (`CQ0D_CTX_ERR_RECOVERY_PRECONDITION`).
- Resolving truncated overflow populations requires `cq0d_context_reconcile_overflow_epoch(store, active_session_id, new_overflow_epoch, verified_at_ns)` after capacity pressure drops (`active_count < capacity`). Pre-existing contaminated contexts retain `telemetry_incomplete = true`.

### 2. Explicit Parent Lineage Resolution (`cq0d_lineage_status_t`)
- `CQ0D_LINEAGE_ROOT_PROCESS`: `parent_presence == CQ0D_PRESENCE_MISSING`.
- `CQ0D_LINEAGE_PARENT_LINKED`: `parent_presence == CQ0D_PRESENCE_PRESENT` and parent lifetime resolved in active table.
- `CQ0D_LINEAGE_PARENT_EXITED`: supplied parent identity found in `exited_tombstones[]` (`telemetry_incomplete = true`, `CQ0D_INCOMPLETE_PARENT_LINEAGE`).
- `CQ0D_LINEAGE_PARENT_OVERFLOW_LOST`: supplied parent identity lost in overflow tracking (`CQ0D_INCOMPLETE_PARENT_LINEAGE | CQ0D_INCOMPLETE_CAPACITY_OVERFLOW`).
- `CQ0D_LINEAGE_PARENT_NEVER_OBSERVED`: supplied parent identity missing from active contexts and tombstones (`CQ0D_INCOMPLETE_PARENT_LINEAGE`).
- `CQ0D_LINEAGE_PARENT_UNKNOWN_OR_UNSUPPORTED`: non-missing, non-present `parent_presence` (`CQ0D_INCOMPLETE_PARENT_LINEAGE`).
- Unresolved lineage preserves supplied `parent_identity` as evidence, never fabricates a parent context, triggers `CQ0D_REASON_ABSTAIN_INCOMPLETE_LINEAGE`, and checks subsequent event parent consistency (`CQ0D_CTX_ERR_PARENT_MISMATCH`).

### 3. Strict Recovery Session Binding
- `cq0d_context_begin_source_recovery` and `cq0d_context_recover_capacity` and `cq0d_context_reconcile_overflow_epoch` require **exact equality with `store->active_session_id`** (`CQ0D_CTX_ERR_SESSION_MISMATCH` on `0` or future session, `CQ0D_CTX_ERR_SESSION_REGRESSION` on older session).
- Any session transition (`session_id > active_session_id`) aborts in-flight `CQ0D_STREAM_RECOVERING`, restores `CQ0D_STREAM_DEGRADED_GAP`, increments historical gap counters, and preserves monotonic `recovery_epoch` + `accepted_count` + `context_failure_count`.

### 4. Strictly Independent Agent vs Source Heartbeat Semantics
- Only `cq0d_context_record_agent_heartbeat` updates `agent_last_heartbeat_ns`.
- `cq0d_context_record_collector_heartbeat` and source event ingestion update **only** the respective `source_streams[source].last_heartbeat_ns`, never fabricating Agent liveness or refreshing other sources.
- Replay deduplication remains active across recovery states (`DEGRADED_GAP -> RECOVERING -> HEALTHY`).
