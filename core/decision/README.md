# CQ-0D Portable Deterministic Decision Core (Stage B1.1.2.2)

Pure portable C17 implementation (`CQ0DDecisionCore`) with zero WDK, KMDF, FltMgr, WFP, DeepCausality, Python, ML, or dynamic-memory dependencies.

## Hardened Trust Boundaries & Lineage Contracts

### 1. Bounded Overflow Truncation & External-Verifier Attestation Contract
- `CAPACITY_EXHAUSTED` tracks up to `16` rejected lifetimes in `overflow_records[]`, preferring reuse of retired (`active == false`) entries before touching active records.
- If more than `16` concurrent active lifetimes are rejected, `overflow_history_truncated = true` and `overflow_evicted_active_count` increments.
- `cq0d_context_recover_capacity` refuses ordinary capacity recovery while `overflow_history_truncated` or `overflow_evicted_active_count > 0` remains unresolved (`CQ0D_CTX_ERR_RECOVERY_PRECONDITION`).
- **No cryptographic verification in C core:** The portable C17 core performs **zero** cryptographic verification itself and does not treat caller-supplied booleans as proof. `cq0d_overflow_reconciliation_evidence_t` carries a bounded opaque `attestation_payload[256]` (`cq0d_context_store_init_with_verifier` / pre-activation `cq0d_context_register_overflow_verifier`). The external verifier callback receives `(evidence, verifier_ctx, &out_verified_claims)`, independently verifies signatures/trust roots against `verifier_ctx`, and outputs `cq0d_overflow_verified_claims_t`, which `cq0d_context_reconcile_overflow_epoch` binds to `active_session_id`, `overflow_epoch`, `verification_generation`, `active_count`, `overflow_rejections`, and termination state. Without a real external verifier, the store remains fail-closed (`CQ0D_CTX_ERR_VERIFIER_UNAVAILABLE`, `capacity_degraded = true`).
- **Verifier lifecycle & trust assumptions:** `CQ0D_VERIFIER_MOCK_TEST` is rejected in `CQ0D_PROFILE_PRODUCTION`. Runtime verifier replacement or late post-activation registration is rejected (`CQ0D_CTX_ERR_VERIFIER_LOCKED`), unregistration is forbidden while unresolved overflow exists (`CQ0D_CTX_ERR_RECOVERY_PRECONDITION`), and inconsistent `(verifier_registered, overflow_verifier, overflow_verifier_ctx)` combinations are rejected. The C core cannot defend its own RAM against arbitrary in-process memory corruption; protection of `verifier_ctx` and control-plane keys relies on host process/kernel isolation (external production verifier integration remains pending).

### 2. Epistemic Parent Lineage & Non-Bypassable Safety Overrides
- `CQ0D_LINEAGE_ROOT_PROCESS` and `CQ0D_LINEAGE_PARENT_LINKED` represent resolved lineage (`lineage_is_resolved = true`).
- `CQ0D_LINEAGE_PARENT_EXITED`, `CQ0D_LINEAGE_PARENT_OVERFLOW_LOST`, `CQ0D_LINEAGE_PARENT_CONTEXT_UNAVAILABLE` (`tombstone_history_truncated` / `tombstone_evictions`), and `CQ0D_LINEAGE_PARENT_UNKNOWN_OR_UNSUPPORTED` preserve parent identity as evidence without fabricating ancestry.
- **Non-bypassable fail-safe gates:** Setting `abstain_on_incomplete_telemetry = false` alone **cannot** bypass unresolved lineage or unresolved capacity degradation (`CQ0D_REASON_ABSTAIN_CAPACITY_OVERFLOW`). Overrides are decoupled and explicit (`allow_unresolved_lineage_override` -> `lineage_override_applied`, `allow_capacity_degradation_override` -> `capacity_degradation_override_applied`, both default `false`). Previously contaminated contexts keep `telemetry_incomplete = true`.

### 3. Strict Recovery & Agent Session Binding
- `cq0d_context_begin_source_recovery`, `cq0d_context_recover_capacity`, and `cq0d_context_reconcile_overflow_epoch` require exact equality with `store->active_session_id` (`CQ0D_CTX_ERR_SESSION_MISMATCH` on `0` or future session, `CQ0D_CTX_ERR_SESSION_REGRESSION` on older session).
- Any session transition (`session_id > active_session_id`) aborts in-flight `CQ0D_STREAM_RECOVERING`, restores `CQ0D_STREAM_DEGRADED_GAP`, increments historical gap counters, and clears `agent_last_heartbeat_ns` / `agent_heartbeat_session_id`.

### 4. Strictly Independent, Session-Bound Agent vs Source Heartbeat Semantics
- Only `cq0d_context_record_agent_heartbeat` updates `agent_last_heartbeat_ns` and `agent_heartbeat_session_id` (`CQ0D_FRESHNESS_MISSING` on session transition until a current-session Agent heartbeat arrives).
- `cq0d_context_record_collector_heartbeat` and source event ingestion update **only** the respective `source_streams[source].last_heartbeat_ns`, never establishing or refreshing Agent liveness.
- Replay deduplication remains active across recovery states (`DEGRADED_GAP -> RECOVERING -> HEALTHY`), and `cq0d_context_store_is_valid` enforces structural and cross-field semantic invariants.
