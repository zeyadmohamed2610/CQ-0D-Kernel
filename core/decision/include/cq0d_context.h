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
#define CQ0D_OVERFLOW_TRACK_CAPACITY 16U
#define CQ0D_DEFAULT_RECOVERY_THRESHOLD 8U
#define CQ0D_MAX_ATTESTATION_PAYLOAD_BYTES 256U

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

typedef enum cq0d_stream_health {
    CQ0D_STREAM_UNINITIALIZED = 0,
    CQ0D_STREAM_HEALTHY = 1,
    CQ0D_STREAM_DEGRADED_GAP = 2,
    CQ0D_STREAM_RECOVERING = 3
} cq0d_stream_health_t;

/**
 * Epistemically bounded parent-lineage classification:
 * Absence from bounded active/tombstone/overflow windows yields
 * CQ0D_LINEAGE_PARENT_CONTEXT_UNAVAILABLE rather than asserting the parent was
 * never observed.
 */
typedef enum cq0d_lineage_status {
    CQ0D_LINEAGE_UNRESOLVED = 0,
    CQ0D_LINEAGE_ROOT_PROCESS = 1,
    CQ0D_LINEAGE_PARENT_LINKED = 2,
    CQ0D_LINEAGE_PARENT_EXITED = 3,
    CQ0D_LINEAGE_PARENT_CONTEXT_UNAVAILABLE = 4,
    CQ0D_LINEAGE_PARENT_OVERFLOW_LOST = 5,
    CQ0D_LINEAGE_PARENT_UNKNOWN_OR_UNSUPPORTED = 6
} cq0d_lineage_status_t;

typedef enum cq0d_reconcile_verifier_kind {
    CQ0D_VERIFIER_NONE = 0,
    CQ0D_VERIFIER_UNTRUSTED_CALLER = 1,
    CQ0D_VERIFIER_SIGNED_CONTROL_PLANE = 2,
    CQ0D_VERIFIER_MOCK_TEST = 3
} cq0d_reconcile_verifier_kind_t;

enum cq0d_incomplete_reason_bits {
    CQ0D_INCOMPLETE_NONE = 0U,
    CQ0D_INCOMPLETE_TELEMETRY_FLAG = (1U << 0),
    CQ0D_INCOMPLETE_SEQUENCE_GAP = (1U << 1),
    CQ0D_INCOMPLETE_SESSION_RESTART = (1U << 2),
    CQ0D_INCOMPLETE_CAPACITY_OVERFLOW = (1U << 3),
    CQ0D_INCOMPLETE_PARENT_LINEAGE = (1U << 4)
};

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
    CQ0D_CTX_ERR_CORRUPT_STORE = 15,
    CQ0D_CTX_ERR_RECOVERY_PRECONDITION = 16,
    CQ0D_CTX_ERR_SESSION_MISMATCH = 17,
    CQ0D_CTX_ERR_PARENT_MISMATCH = 18,
    CQ0D_CTX_ERR_VERIFIER_UNAVAILABLE = 19,
    CQ0D_CTX_ERR_VERIFIER_REJECTED = 20,
    CQ0D_CTX_ERR_VERIFIER_LOCKED = 21
} cq0d_context_status_t;

typedef struct cq0d_replay_entry {
    uint64_t replay_epoch;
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
    uint64_t historical_gap_events;
    uint64_t accepted_count;
    uint64_t context_failure_count;
    uint64_t consecutive_healthy_events;
    uint64_t recovery_target_events;
    uint64_t recovery_epoch;
    cq0d_stream_health_t health_state;
    bool initialized;
    bool has_unexplained_gap;
    bool historical_gap_recorded;
    uint8_t reserved[1];
} cq0d_source_stream_state_t;

typedef struct cq0d_overflow_record {
    cq0d_process_lifetime_id_t process_id;
    uint64_t event_id;
    uint64_t rejected_at_ns;
    cq0d_event_source_t source;
    bool active;
    uint8_t reserved[3];
} cq0d_overflow_record_t;

/**
 * Structured evidence submitted to reconcile truncated overflow populations.
 * The portable C17 core contains NO cryptographic verification logic: it passes
 * the bounded opaque attestation_payload to an externally registered verifier
 * (e.g., host control-plane crypto verifier) and enforces fail-closed bindings
 * against verifier-authenticated claims returned in out_verified_claims.
 */
typedef struct cq0d_overflow_reconciliation_evidence {
    uint32_t struct_size;
    cq0d_reconcile_verifier_kind_t verifier_kind;
    uint64_t session_id;
    uint64_t expected_prev_overflow_epoch;
    uint64_t new_overflow_epoch;
    uint64_t verification_generation;
    uint64_t snapshot_timestamp_ns;
    uint32_t expected_active_slots;
    uint32_t observed_overflow_rejections;
    uint32_t attestation_payload_len;
    uint8_t attestation_payload[CQ0D_MAX_ATTESTATION_PAYLOAD_BYTES];
    bool inventory_complete;
    bool untracked_lifetimes_terminated;
    uint8_t padding[2];
} cq0d_overflow_reconciliation_evidence_t;

/**
 * Claims independently authenticated by the external verifier callback from
 * attestation_payload + trust anchors in verifier_ctx. The core rejects
 * reconciliation if any claim disagrees with store state or submitted bindings.
 * In-process verifier_ctx integrity relies on host memory isolation.
 */
typedef struct cq0d_overflow_verified_claims {
    uint32_t struct_size;
    uint32_t reserved;
    uint64_t authenticated_session_id;
    uint64_t authenticated_prev_overflow_epoch;
    uint64_t authenticated_new_overflow_epoch;
    uint64_t authenticated_verification_generation;
    uint64_t authenticated_snapshot_timestamp_ns;
    uint32_t authenticated_active_slots;
    uint32_t authenticated_overflow_rejections;
    bool authenticated_inventory_complete;
    bool authenticated_untracked_lifetimes_terminated;
    bool cryptographic_signature_authenticated;
    uint8_t padding[5];
} cq0d_overflow_verified_claims_t;

typedef bool (*cq0d_overflow_verifier_fn)(
    const cq0d_overflow_reconciliation_evidence_t *evidence,
    void *verifier_ctx,
    cq0d_overflow_verified_claims_t *out_verified_claims);

typedef struct cq0d_ingest_receipt {
    uint32_t struct_size;
    cq0d_context_status_t context_status;
    uint64_t missed_sequences;
    bool syntax_valid;
    bool sequence_accepted;
    bool replay_recorded;
    bool gap_detected;
    bool context_updated;
    uint8_t reserved[3];
} cq0d_ingest_receipt_t;

/**
 * Bounded per-process behavioral context. Model state is absent in Stage B1.1.2.1
 * (model_generation remains 0U).
 * taint_origin_event_id is preserved permanently across rolling evidence_refs
 * truncation.
 */
typedef struct cq0d_process_context {
    cq0d_process_lifetime_id_t identity;
    cq0d_process_lifetime_id_t parent_identity;
    cq0d_presence_t parent_presence;
    cq0d_lineage_status_t lineage_status;
    cq0d_lifecycle_state_t lifecycle_state;
    cq0d_signer_trust_t primary_signer_trust;
    uint32_t incomplete_reason_flags;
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
    uint32_t stream_recovery_threshold;
    uint32_t active_count;
    uint32_t overflow_rejections;
    uint32_t overflow_evicted_active_count;
    uint32_t overflow_reconciliation_count;
    uint32_t duplicate_events_rejected;
    uint32_t out_of_order_events_rejected;
    uint32_t missing_context_events;
    uint32_t pid_reuse_conflicts;
    uint32_t synthetic_events_rejected;
    uint32_t sequence_gap_events;
    uint32_t session_restart_count;
    uint32_t context_mutation_failures;
    uint64_t total_missed_sequences;
    uint64_t stream_received_events;
    uint64_t replay_window_evictions;
    uint64_t tombstone_evictions;
    uint64_t replay_epoch;
    uint64_t overflow_epoch;
    uint64_t last_verification_generation;
    uint64_t latest_overflow_timestamp_ns;
    uint64_t overflow_untracked_events;
    uint64_t active_session_id;
    uint64_t agent_heartbeat_session_id;
    uint64_t active_policy_generation;
    uint64_t collector_stale_threshold_ns;
    uint64_t agent_last_heartbeat_ns;
    uint64_t max_event_delay_ns;
    cq0d_overflow_verifier_fn overflow_verifier;
    void *overflow_verifier_ctx;
    cq0d_source_stream_state_t source_streams[CQ0D_SOURCE_STREAM_SLOTS];
    cq0d_process_context_t slots[CQ0D_MAX_PROCESS_CONTEXTS];
    cq0d_process_lifetime_id_t exited_tombstones[CQ0D_EXITED_TOMBSTONE_CAPACITY];
    uint32_t tombstone_head;
    uint32_t tombstone_count;
    cq0d_replay_entry_t replay_window[CQ0D_REPLAY_WINDOW_CAPACITY];
    uint32_t replay_head;
    uint32_t replay_count;
    cq0d_overflow_record_t overflow_records[CQ0D_OVERFLOW_TRACK_CAPACITY];
    uint32_t overflow_head;
    uint32_t overflow_count;
    bool stream_telemetry_incomplete;
    bool replay_history_truncated;
    bool tombstone_history_truncated;
    bool capacity_degraded;
    bool overflow_history_truncated;
    bool verifier_registered;
    uint8_t padding[2];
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

cq0d_context_status_t cq0d_context_store_init_with_verifier(
    cq0d_context_store_t *store,
    cq0d_ingest_profile_t profile,
    uint64_t policy_generation,
    uint64_t collector_stale_threshold_ns,
    uint64_t max_event_delay_ns,
    cq0d_overflow_verifier_fn verifier_fn,
    void *verifier_ctx);

cq0d_context_status_t cq0d_context_register_overflow_verifier(
    cq0d_context_store_t *store,
    cq0d_overflow_verifier_fn verifier_fn,
    void *verifier_ctx);

cq0d_context_status_t cq0d_context_unregister_overflow_verifier(
    cq0d_context_store_t *store);

cq0d_context_status_t cq0d_context_record_agent_heartbeat(
    cq0d_context_store_t *store,
    uint64_t session_id,
    uint64_t heartbeat_ns);

cq0d_context_status_t cq0d_context_record_collector_heartbeat(
    cq0d_context_store_t *store,
    cq0d_event_source_t source,
    uint64_t session_id,
    uint64_t heartbeat_ns);

cq0d_context_status_t cq0d_context_begin_source_recovery(
    cq0d_context_store_t *store,
    cq0d_event_source_t source,
    uint64_t session_id,
    uint64_t recovery_epoch,
    uint64_t heartbeat_ns);

cq0d_context_status_t cq0d_context_recover_capacity(
    cq0d_context_store_t *store,
    uint64_t session_id);

cq0d_context_status_t cq0d_context_reconcile_overflow_epoch(
    cq0d_context_store_t *store,
    const cq0d_overflow_reconciliation_evidence_t *evidence);

cq0d_context_status_t cq0d_context_rotate_replay_epoch(
    cq0d_context_store_t *store,
    uint64_t new_replay_epoch);

cq0d_context_status_t cq0d_context_ingest_event(
    cq0d_context_store_t *store,
    const cq0d_event_t *event,
    uint64_t expected_policy_generation,
    cq0d_process_context_t *out_snapshot);

cq0d_context_status_t cq0d_context_ingest_event_ex(
    cq0d_context_store_t *store,
    const cq0d_event_t *event,
    uint64_t expected_policy_generation,
    cq0d_ingest_receipt_t *out_receipt,
    cq0d_process_context_t *out_snapshot);

const cq0d_process_context_t *cq0d_context_find_by_lifetime(
    const cq0d_context_store_t *store,
    const cq0d_process_lifetime_id_t *lifetime_id);

bool cq0d_context_is_lifetime_overflow_rejected(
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

cq0d_context_freshness_t cq0d_context_compute_agent_freshness(
    const cq0d_context_store_t *store,
    uint64_t now_ns);

cq0d_context_freshness_t cq0d_context_compute_source_freshness(
    const cq0d_context_store_t *store,
    cq0d_event_source_t source,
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
