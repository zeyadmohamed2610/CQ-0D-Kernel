# CQ-0D Portable Deterministic Decision Core (Stage B1.1.1)

Pure portable C17 implementation (`CQ0DDecisionCore`) with zero WDK, KMDF, FltMgr, WFP, DeepCausality, Python, ML, or dynamic-memory dependencies.

## Hardened Stream, Recovery, Heartbeat & Ingestion Contracts

### 1. Two-Stage Ingestion Separation (Receipt vs Process Mutation)
- `cq0d_context_ingest_event_ex` separates **Stage 1 (Transport Receipt, Replay, Ordering)** from **Stage 2 (Process Context Mutation)**.
- Once a syntactically valid, in-session, non-duplicate, monotonically ordered event clears Stage 1:
  - Its source sequence watermark advances and `(replay_epoch, session_id, source, event_id)` is recorded immediately.
  - Subsequent Stage 2 failures (`NOT_FOUND`, `ALREADY_EXITED`, `PID_REUSE_CONFLICT`, `CAPACITY_EXHAUSTED`, `COUNTER_OVERFLOW`) increment `context_mutation_failures` / `context_failure_count` and return the exact failure status cleanly without falsely causing a `sequence_gap_events` miss on the next contiguous event.

### 2. Recoverable Telemetry Degradation Model
- Sequence jumps and session restarts mark the affected source `CQ0D_STREAM_DEGRADED_GAP`, preserve permanent historical counters (`historical_gap_events`, `missed_seq_count`, `sequence_gap_events`, `total_missed_sequences`), and mark overlapping active processes `telemetry_incomplete = true`.
- A single healthy event never clears degradation. Legitimate recovery requires:
  1. Explicit recovery checkpoint (`cq0d_context_begin_source_recovery`) transitioning `DEGRADED_GAP -> CQ0D_STREAM_RECOVERING` with strictly monotonic `recovery_epoch`.
  2. `stream_recovery_threshold` (`>= 2`, default `8`) strictly contiguous clean events (`consecutive_healthy_events`) with fresh source heartbeat.
- Active processes contaminated before recovery remain `telemetry_incomplete = true`; only post-recovery created processes start with complete context coverage.

### 3. Bounded Capacity Overflow Degradation & Recovery
- `CAPACITY_EXHAUSTED` preserves no silent eviction, sets `capacity_degraded = true`, marks active processes `CQ0D_INCOMPLETE_CAPACITY_OVERFLOW`, and tracks up to `16` rejected lifetimes in a bounded ring (`overflow_records[]` + `overflow_history_truncated`).
- Rejected lifetimes and active processes under `capacity_degraded == true` conservatively return `CQ0D_ACTION_ABSTAIN` (`CQ0D_REASON_ABSTAIN_CAPACITY_OVERFLOW`).
- Capacity recovery (`cq0d_context_recover_capacity`) succeeds only when `active_count < capacity` and all tracked overflow lifetimes have exited/retired, without clearing `telemetry_incomplete` on old contaminated processes.

### 4. Separated Agent vs Per-Source Heartbeats & Startup Behavior
- `agent_last_heartbeat_ns` tracks Agent liveness (`cq0d_context_record_agent_heartbeat`); `source_streams[source].last_heartbeat_ns` tracks each individual telemetry sensor independently (`cq0d_context_record_collector_heartbeat`).
- Agent heartbeats or events from source A **never** refresh source B.
- Startup before first Agent or source heartbeat reports `CQ0D_FRESHNESS_MISSING` (`CQ0D_REASON_ABSTAIN_COLLECTOR_NOT_INITIALIZED`). Synthetic sources are rejected in production.

### 5. Bounded Replay Window & Epoch Policy
- Within `CQ0D_REPLAY_WINDOW_CAPACITY` (`128`), duplicate `(replay_epoch, session_id, source, event_id)` entries are blocked even with renumbered `monotonic_seq`.
- Production default `CQ0D_REPLAY_POLICY_SEQUENCE_BOUNDED_AFTER_WINDOW` surfaces `replay_history_truncated` + `replay_window_evictions` while relying on per-source strictly monotonic `monotonic_seq` past `128` entries (preventing permanent lockout under normal event volume).
- Strict fail-closed mode `CQ0D_REPLAY_POLICY_ABSTAIN_UNTIL_EPOCH_ROTATION` abstains on truncation until explicit upstream checkpoint rotation via `cq0d_context_rotate_replay_epoch`.
