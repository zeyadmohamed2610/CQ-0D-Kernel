#ifndef CQ0D_CONTEXT_H
#define CQ0D_CONTEXT_H

#include "cq0d_event.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CQ0D_MAX_PROCESS_CONTEXTS 64U
#define CQ0D_MAX_EVIDENCE_REFS 8U
#define CQ0D_EXITED_TOMBSTONE_CAPACITY 32U
#define CQ0D_REPLAY_WINDOW_CAPACITY 128U
#define CQ0D_SOURCE_STREAM_SLOTS 6U

typedef enum cq0d_lifecycle_state {
    CQ0D_PROC_FREE = 0,
    CQ0D_PROC_ACTIVE = 1,
    CQ0D_PROC_EXITING = 2
} cq0d_lifecycle_state_t;

typedef enum cq0d_context_freshness {
    CQ0D_FRESHNESS_FRESH = 1,
    CQ0D_FRESHNESS_STALE = 2,
    CQ0D_FRESHNESS_MISSING = 3
} cq0d_context_freshness_t;

typedef enum cq0d_context_status {
    CQ0D_CTX_OK = 0,
    CQ0D_CTX_ERR_INVALID_ARG = 1,
    CQ0D_CTX_ERR_INVALID_EVENT = 2,
    CQ0D_CTX_ERR_DUPLICATE_EVENT = 3,
    CQ0D_CTX_ERR_OUT_OF_ORDER_SEQUENCE = 4,
    CQ0D_CTX_ERR_TIMESTAMP_REGRESSION = 5,
    CQ0D_CTX_ERR_CAPACITY_EXHAUSTED = 6,
    CQ0D_CTX_ERR_NOT_FOUND = 7,
    CQ0D_CTX_ERR_PID_REUSE_CONFLICT = 8,
    CQ0D_CTX_ERR_ALREADY_EXISTS = 9,
    CQ0D_CTX_ERR_ALREADY_EXITED = 10,
    CQ0D_CTX_ERR_COUNTER_OVERFLOW = 11,
    CQ0D_CTX_ERR_POLICY_GENERATION_MISMATCH = 12,
    CQ0D_CTX_ERR_SYNTHETIC_REJECTED = 13,
    CQ0D_CTX_ERR_SESSION_REGRESSION = 14,
    CQ0D_CTX_ERR_CORRUPT_STORE = 15
} cq0d_context_status_t;

typedef struct cq0d_replay_entry {
    uint64_t session_id;
    uint64_t event_id;
    cq0d_event_source_t source;
    uint32_t reserved;
} cq0d_replay_entry_t;

typedef struct cq0d_source_stream_state {
    uint64_t last_monotonic_seq;
    uint64_t last_timestamp_ns;
    uint64_t last_heartbeat_ns;
    uint64_t missed_seq_count;
    uint64_t accepted_count;
    bool initialized;
    bool has_unexplained_gap;
    uint8_t reserved[6];
} cq0d_source_stream_state_t;

/**
 * Bounded per-process behavioral context. Model state is absent in Stage B1.1
 * (model_generation remains 0U).
 * taint_origin_event_id is preserved permanently across rolling evidence_refs
 * truncation.
 */
typedef struct cq0d_process_context {
    cq0d_process_lifetime_id_t identity;
    cq0d_process_lifetime_id_t parent_identity;
    cq0d_presence_t parent_presence;
    cq0d_lifecycle_state_t lifecycle_state;
    cq0d_signer_trust_t primary_signer_trust;
    uint32_t reserved;
    uint64_t created_at_ns;
    uint64_t last_event_at_ns;
    uint64_t last_monotonic_seq;
    uint64_t last_protected_read_ns;
    uint64_t taint_origin_event_id;
    cq0d_resource_class_t highest_taint_class;
    uint32_t protected_open_count;
    uint32_t protected_read_success_count;
    uint32_t image_map_count;
    uint32_t child_process_count;
    uint32_t network_attempt_count;
    uint32_t network_authorized_count;
    uint32_t network_blocked_count;
    uint32_t inherited_evidence_flags;
    uint32_t observed_coverage_flags;
    uint32_t telemetry_gap_count;
    uint32_t evidence_ref_count;
    uint32_t total_evidence_events_seen;
    uint32_t evidence_refs_discarded;
    uint64_t evidence_refs[CQ0D_MAX_EVIDENCE_REFS];
    uint64_t state_generation;
    uint64_t policy_generation;
    uint64_t model_generation;
    bool telemetry_incomplete;
    bool evidence_history_truncated;
    uint8_t padding[6];
} cq0d_process_context_t;

typedef struct cq0d_context_store {
    uint32_t struct_size;
    uint32_t capacity;
    cq0d_ingest_profile_t profile;
    uint32_t active_count;
    uint32_t overflow_rejections;
    uint32_t duplicate_events_rejected;
    uint32_t out_of_order_events_rejected;
    uint32_t missing_context_events;
    uint32_t pid_reuse_conflicts;
    uint32_t synthetic_events_rejected;
    uint32_t sequence_gap_events;
    uint32_t session_restart_count;
    uint64_t total_missed_sequences;
    uint64_t replay_window_evictions;
    uint64_t active_session_id;
    uint64_t active_policy_generation;
    uint64_t collector_stale_threshold_ns;
    uint64_t collector_last_heartbeat_ns;
    uint64_t max_event_delay_ns;
    cq0d_source_stream_state_t source_streams[CQ0D_SOURCE_STREAM_SLOTS];
    cq0d_process_context_t slots[CQ0D_MAX_PROCESS_CONTEXTS];
    cq0d_process_lifetime_id_t exited_tombstones[CQ0D_EXITED_TOMBSTONE_CAPACITY];
    uint32_t tombstone_head;
    uint32_t tombstone_count;
    cq0d_replay_entry_t replay_window[CQ0D_REPLAY_WINDOW_CAPACITY];
    uint32_t replay_head;
    uint32_t replay_count;
    bool stream_telemetry_incomplete;
    bool replay_history_truncated;
    uint8_t padding[6];
} cq0d_context_store_t;

bool cq0d_context_store_is_valid(const cq0d_context_store_t *store);

cq0d_context_status_t cq0d_context_store_init(
    cq0d_context_store_t *store,
    uint64_t policy_generation,
    uint64_t collector_stale_threshold_ns);

cq0d_context_status_t cq0d_context_store_init_with_profile(
    cq0d_context_store_t *store,
    cq0d_ingest_profile_t profile,
    uint64_t policy_generation,
    uint64_t collector_stale_threshold_ns,
    uint64_t max_event_delay_ns);

cq0d_context_status_t cq0d_context_record_collector_heartbeat(
    cq0d_context_store_t *store,
    cq0d_event_source_t source,
    uint64_t session_id,
    uint64_t heartbeat_ns);

cq0d_context_status_t cq0d_context_ingest_event(
    cq0d_context_store_t *store,
    const cq0d_event_t *event,
    uint64_t expected_policy_generation,
    cq0d_process_context_t *out_snapshot);

const cq0d_process_context_t *cq0d_context_find_by_lifetime(
    const cq0d_context_store_t *store,
    const cq0d_process_lifetime_id_t *lifetime_id);

cq0d_context_freshness_t cq0d_context_compute_freshness(
    const cq0d_context_store_t *store,
    const cq0d_process_context_t *ctx,
    uint64_t now_ns);

cq0d_context_freshness_t cq0d_context_compute_process_freshness(
    const cq0d_context_store_t *store,
    const cq0d_process_context_t *ctx,
    uint64_t max_process_idle_ns,
    uint64_t now_ns);

cq0d_context_freshness_t cq0d_context_compute_collector_freshness(
    const cq0d_context_store_t *store,
    cq0d_event_source_t source,
    uint64_t now_ns);

cq0d_context_freshness_t cq0d_context_compute_stream_freshness(
    const cq0d_context_store_t *store,
    const cq0d_event_t *event,
    uint64_t now_ns);

#ifdef __cplusplus
}
#endif

#endif /* CQ0D_CONTEXT_H */
