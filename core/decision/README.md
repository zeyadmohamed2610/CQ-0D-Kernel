# CQ-0D Portable Deterministic Decision Core (Stage B1.1)

Pure portable C17 implementation (`CQ0DDecisionCore`) with zero WDK, KMDF, FltMgr, WFP, DeepCausality, Python, ML, or dynamic-memory dependencies.

## Hardened Contracts (Stage B1.1)

### 1. Event Identity & Bounded Replay Protection
- Every event carries `session_id` (`> 0`), `source`, and `event_id` (`> 0`).
- **Scoping:** `event_id` is `(session_id, source)`-scoped. Duplicate checks match `(session_id, source, event_id)` against a fixed-capacity store ring (`CQ0D_REPLAY_WINDOW_CAPACITY = 128U`).
- Repeating `(session_id, source, event_id)` with either the same or a new `monotonic_seq` (including after `PROCESS_EXIT`) is rejected with `CQ0D_CTX_ERR_DUPLICATE_EVENT` without modifying counters.
- Equal numeric `event_id` values from distinct sources (`FILE_MINIFILTER` vs `NETWORK_WFP_ALE`) do not falsely collide.
- **Bounded Retention Limit:** Once accepted events exceed `128U`, `replay_window_evictions` increments and `replay_history_truncated` becomes `true`. Replay of evicted IDs under fabricated higher sequence numbers cannot be detected from the bounded ring alone; `abstain_on_replay_truncation` lets policy treat truncation conservatively as incomplete history.

### 2. Source-Scoped Sequencing & Loss Accounting
- Because Windows callbacks (`PsSetCreateProcessNotifyRoutineEx`, `PsSetLoadImageNotifyRoutine`, Minifilter IRPs, WFP ALE) execute concurrently, `monotonic_seq` is **per-source contiguous (`1, 2, 3, ...`) within `session_id`**.
- Sequence jumps (`seq > expected`) increment `sequence_gap_events` / `total_missed_sequences`, mark both the source stream and process context incomplete, and never downgrade unexplained loss into normal complete coverage.
- Monotonic `session_id` increase triggers explicit agent-restart transition (`session_restart_count++`, reset per-source sequence watermarks, mark existing active processes `telemetry_incomplete = true`). Session decrease fails with `CQ0D_CTX_ERR_SESSION_REGRESSION`.

### 3. Protected-Data Taint Policy Modes
- `CQ0D_TAINT_MODE_STICKY_LIFETIME`: Verified read taint persists for the full process lifetime.
- `CQ0D_TAINT_MODE_TIME_WINDOW_BOUNDED`: Protected read taint expires past `read_exfil_window_ns` uniformly (including unsigned secret processes), yielding `ABSTAIN` (`CQ0D_REASON_ABSTAIN_TAINT_WINDOW_EXPIRED`) when `abstain_on_expired_taint == true` or `ALLOW` (`CQ0D_REASON_ALLOW_POST_TAINT_WINDOW_EXPIRED`) when explicitly disabled.
- `CQ0D_TAINT_MODE_HYBRID_FLOOR_STICKY`: Preserves Layer 1 sticky denial for `PROTECTED_SECRET + UNSIGNED` while keeping Layer 2 behavioral taint window-bounded.

### 4. Production vs Synthetic Test Boundary
- `cq0d_event_validate` and `cq0d_context_store_init` default to `CQ0D_PROFILE_PRODUCTION`.
- Production validation and ingestion strictly reject `CQ0D_SOURCE_SYNTHETIC_HARNESS` and `CQ0D_EVIDENCE_SYNTHETIC_FIXTURE` (`CQ0D_EVENT_ERR_SYNTHETIC_IN_PRODUCTION` / `CQ0D_CTX_ERR_SYNTHETIC_REJECTED` / `CQ0D_ACTION_ABSTAIN`).
- Synthetic harnesses must opt into `CQ0D_PROFILE_SYNTHETIC_TEST` explicitly, and evaluation results set `is_synthetic_evaluation = true`.

### 5. Four-Axis Freshness Model
- Separates `process_freshness` (idle active processes remain `FRESH` unless `max_process_idle_ns > 0`), `collector_freshness` (heartbeat lag vs `collector_stale_threshold_ns`), `stream_freshness` (delayed delivery lag vs `max_event_delay_ns`), and `context_telemetry_incomplete` (sequence gaps, prior drops, truncation, or unsupported coverage).

### 6. Evidence Retention & Taint Provenance
- Rolling window `evidence_refs[CQ0D_MAX_EVIDENCE_REFS]` (`8U`) never overwrites `taint_origin_event_id`.
- Discarding older rolling refs sets `evidence_history_truncated = true` and increments `evidence_refs_discarded` / `discarded_evidence_ref_count`.

### 7. Decision Semantics & Uncalibrated Certainty
- Stage B1.1 only permits `CQ0D_MODE_AUDIT_ONLY` and `CQ0D_MODE_SHADOW`.
- `cq0d_decision_result_t` separates `proposed_action` (`ALLOW | DENY | ABSTAIN`), `would_enforce_in_active_mode`, and `enforcement_outcome` (`NOT_ENFORCED_AUDIT_ONLY`, `NOT_ENFORCED_SHADOW`, `FAIL_SAFE_ABSTAIN`), proving no OS blocking occurred.
- `confidence_is_calibrated` is always `false`; no statistical calibration claims exist (`model_generation = 0`).
