#ifndef CQ0D_DECISION_H
#define CQ0D_DECISION_H

#include "cq0d_context.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum cq0d_action {
    CQ0D_ACTION_INVALID = 0,
    CQ0D_ACTION_ALLOW = 1,
    CQ0D_ACTION_DENY = 2,
    CQ0D_ACTION_ABSTAIN = 3
} cq0d_action_t;

typedef enum cq0d_decision_mode {
    CQ0D_MODE_INVALID = 0,
    CQ0D_MODE_AUDIT_ONLY = 1,
    CQ0D_MODE_SHADOW = 2
} cq0d_decision_mode_t;

/**
 * Distinguishes an evaluation's proposed verdict from actual OS execution.
 * Stage B1.1.2.1 never performs OS blocking; enforcement remains AUDIT_ONLY/SHADOW.
 */
typedef enum cq0d_enforcement_outcome {
    CQ0D_OUTCOME_INVALID = 0,
    CQ0D_OUTCOME_NOT_ENFORCED_AUDIT_ONLY = 1,
    CQ0D_OUTCOME_NOT_ENFORCED_SHADOW = 2,
    CQ0D_OUTCOME_FAIL_SAFE_ABSTAIN = 3
} cq0d_enforcement_outcome_t;

/**
 * Policy configuration for protected-resource taint lifetime & floor checks.
 */
typedef enum cq0d_taint_mode {
    CQ0D_TAINT_MODE_INVALID = 0,
    CQ0D_TAINT_MODE_STICKY_LIFETIME = 1,
    CQ0D_TAINT_MODE_TIME_WINDOW_BOUNDED = 2,
    CQ0D_TAINT_MODE_HYBRID_FLOOR_STICKY = 3
} cq0d_taint_mode_t;

typedef enum cq0d_replay_truncation_policy {
    CQ0D_REPLAY_POLICY_SEQUENCE_BOUNDED_AFTER_WINDOW = 1,
    CQ0D_REPLAY_POLICY_ABSTAIN_UNTIL_EPOCH_ROTATION = 2
} cq0d_replay_truncation_policy_t;

typedef enum cq0d_certainty_class {
    CQ0D_CERTAINTY_INVALID = 0,
    CQ0D_CERTAINTY_DETERMINISTIC_HARD_RULE = 1,
    CQ0D_CERTAINTY_DETERMINISTIC_BEHAVIOR_RULE = 2,
    CQ0D_CERTAINTY_UNCERTAIN_OR_DEGRADED = 3
} cq0d_certainty_class_t;

typedef enum cq0d_reason_code {
    CQ0D_REASON_INVALID = 0,
    CQ0D_REASON_ALLOW_BASELINE_OBSERVATION = 1,
    CQ0D_REASON_ALLOW_INTERNAL_ALLOWLIST = 2,
    CQ0D_REASON_ALLOW_OPEN_WITHOUT_READ_EVIDENCE = 3,
    CQ0D_REASON_ALLOW_POST_TAINT_WINDOW_EXPIRED = 4,
    CQ0D_REASON_DENY_HARD_BLOCKLISTED_DEST = 5,
    CQ0D_REASON_DENY_HARD_SYSTEM_CRITICAL_WRITE = 6,
    CQ0D_REASON_DENY_HARD_UNSIGNED_SECRET_NET = 7,
    CQ0D_REASON_DENY_BEHAVIOR_TAINT_TO_UNAPPROVED_NET = 8,
    CQ0D_REASON_ABSTAIN_MISSING_CONTEXT = 9,
    CQ0D_REASON_ABSTAIN_STALE_CONTEXT = 10,
    CQ0D_REASON_ABSTAIN_STALE_COLLECTOR = 11,
    CQ0D_REASON_ABSTAIN_DELAYED_EVENT_STREAM = 12,
    CQ0D_REASON_ABSTAIN_INCOMPLETE_TELEMETRY = 13,
    CQ0D_REASON_ABSTAIN_UNSUPPORTED_COVERAGE = 14,
    CQ0D_REASON_ABSTAIN_CORRUPT_OR_INVALID_INPUT = 15,
    CQ0D_REASON_ABSTAIN_POLICY_GENERATION_MISMATCH = 16,
    CQ0D_REASON_ABSTAIN_TAINT_WINDOW_EXPIRED = 17,
    CQ0D_REASON_ABSTAIN_SYNTHETIC_EVENT_IN_PROD = 18,
    CQ0D_REASON_ABSTAIN_STALE_AGENT = 19,
    CQ0D_REASON_ABSTAIN_COLLECTOR_NOT_INITIALIZED = 20,
    CQ0D_REASON_ABSTAIN_CAPACITY_OVERFLOW = 21,
    CQ0D_REASON_ABSTAIN_REPLAY_WINDOW_TRUNCATED = 22,
    CQ0D_REASON_ABSTAIN_INCOMPLETE_LINEAGE = 23
} cq0d_reason_code_t;

typedef enum cq0d_floor_verdict {
    CQ0D_FLOOR_PASS_TO_BEHAVIOR = 0,
    CQ0D_FLOOR_ALLOW = 1,
    CQ0D_FLOOR_DENY = 2
} cq0d_floor_verdict_t;

typedef enum cq0d_behavior_signal {
    CQ0D_BEHAVIOR_BENIGN = 0,
    CQ0D_BEHAVIOR_EXFIL_PATTERN = 1,
    CQ0D_BEHAVIOR_UNCERTAIN_NEEDS_CONTEXT = 2
} cq0d_behavior_signal_t;

typedef enum cq0d_decision_status {
    CQ0D_DECISION_OK = 0,
    CQ0D_DECISION_ERR_INVALID_ARG = 1,
    CQ0D_DECISION_ERR_UNSUPPORTED_MODE = 2,
    CQ0D_DECISION_ERR_INVALID_POLICY = 3,
    CQ0D_DECISION_ERR_CORRUPT_STORE = 4,
    CQ0D_DECISION_ERR_PROFILE_MISMATCH = 5
} cq0d_decision_status_t;

typedef struct cq0d_hard_policy {
    uint32_t struct_size;
    cq0d_taint_mode_t taint_mode;
    cq0d_replay_truncation_policy_t replay_truncation_policy;
    uint32_t reserved;
    uint64_t policy_generation;
    uint64_t read_exfil_window_ns;
    uint64_t max_process_idle_ns; /* 0 = idle process context does not expire by idle time alone */
    bool deny_blocklisted_destinations;
    bool deny_protected_secret_unsigned_external;
    bool deny_system_critical_modification;
    bool abstain_on_stale_or_missing_context;
    bool abstain_on_incomplete_telemetry;
    bool abstain_on_expired_taint;
    bool abstain_on_replay_truncation;
    /* Must NOT be bypassed by abstain_on_incomplete_telemetry; default false. */
    bool allow_unresolved_lineage_override;
    /* Must NOT be bypassed by abstain_on_incomplete_telemetry; default false. */
    bool allow_capacity_degradation_override;
    uint8_t padding[7];
} cq0d_hard_policy_t;

typedef struct cq0d_floor_eval {
    cq0d_floor_verdict_t verdict;
    cq0d_reason_code_t reason_code;
} cq0d_floor_eval_t;

typedef struct cq0d_behavior_eval {
    cq0d_behavior_signal_t signal;
    cq0d_reason_code_t reason_code;
    cq0d_certainty_class_t certainty_class;
    uint32_t confidence_bps; /* Explicit deterministic strength (0 or 10000), uncalibrated */
} cq0d_behavior_eval_t;

typedef struct cq0d_decision_request {
    uint32_t struct_size;
    cq0d_decision_mode_t decision_mode;
    cq0d_ingest_profile_t profile;
    uint32_t reserved;
    uint64_t policy_generation;
    uint64_t eval_now_ns;
    uint64_t evaluation_duration_ns;
    const cq0d_event_t *event;
    const cq0d_context_store_t *store;
    const cq0d_hard_policy_t *policy;
} cq0d_decision_request_t;

typedef struct cq0d_decision_result {
    uint32_t struct_size;
    cq0d_action_t proposed_action;
    cq0d_action_t action; /* Non-blocking verdict matching proposed_action */
    cq0d_enforcement_outcome_t enforcement_outcome;
    cq0d_reason_code_t reason_code;
    cq0d_decision_mode_t decision_mode;
    cq0d_enforcement_point_t enforcement_point;
    cq0d_lineage_status_t lineage_status;
    cq0d_context_freshness_t context_freshness;
    cq0d_context_freshness_t process_freshness;
    cq0d_context_freshness_t agent_freshness;
    cq0d_context_freshness_t source_freshness;
    cq0d_context_freshness_t collector_freshness;
    cq0d_context_freshness_t stream_freshness;
    cq0d_certainty_class_t certainty_class;
    uint32_t confidence_bps;
    uint32_t evidence_ref_count;
    uint32_t discarded_evidence_ref_count;
    uint64_t policy_generation;
    uint64_t model_generation;
    uint64_t taint_origin_event_id;
    uint64_t evidence_refs[CQ0D_MAX_EVIDENCE_REFS];
    uint64_t evaluation_duration_ns;
    bool would_enforce_in_active_mode;
    bool context_telemetry_incomplete;
    bool evidence_history_truncated;
    bool replay_history_truncated;
    bool tombstone_history_truncated;
    bool capacity_degraded;
    bool lineage_is_resolved;
    bool lineage_override_applied;
    bool confidence_is_calibrated; /* Always false in Stage B1.1.2.2 */
    bool is_synthetic_evaluation;
    bool capacity_degradation_override_applied;
    uint8_t reserved[5];
} cq0d_decision_result_t;

cq0d_floor_eval_t cq0d_eval_hard_policy_floor(
    const cq0d_event_t *event,
    const cq0d_process_context_t *ctx,
    const cq0d_hard_policy_t *policy);

cq0d_behavior_eval_t cq0d_eval_behavioral_state(
    const cq0d_event_t *event,
    const cq0d_process_context_t *ctx,
    const cq0d_hard_policy_t *policy,
    uint64_t eval_now_ns);

cq0d_decision_status_t cq0d_decision_evaluate(
    const cq0d_decision_request_t *request,
    cq0d_decision_result_t *out_result);

#ifdef __cplusplus
}
#endif

#endif /* CQ0D_DECISION_H */
