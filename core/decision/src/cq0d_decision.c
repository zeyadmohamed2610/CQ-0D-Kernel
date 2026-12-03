#include "cq0d_decision.h"

#include <string.h>

static bool cq0d_policy_bool_valid(const bool *flag)
{
    const uint8_t raw = *((const uint8_t *)flag);
    return (raw == 0U) || (raw == 1U);
}

static bool cq0d_policy_is_valid(const cq0d_hard_policy_t *policy)
{
    if (policy == NULL) {
        return false;
    }

    if ((policy->struct_size != (uint32_t)sizeof(*policy)) ||
        (policy->reserved != 0U) ||
        (policy->policy_generation == 0ULL) ||
        (policy->taint_mode < CQ0D_TAINT_MODE_STICKY_LIFETIME) ||
        (policy->taint_mode > CQ0D_TAINT_MODE_HYBRID_FLOOR_STICKY) ||
        ((policy->replay_truncation_policy != CQ0D_REPLAY_POLICY_SEQUENCE_BOUNDED_AFTER_WINDOW) &&
         (policy->replay_truncation_policy != CQ0D_REPLAY_POLICY_ABSTAIN_UNTIL_EPOCH_ROTATION)) ||
        (policy->padding[0] != 0U) ||
        (policy->padding[1] != 0U) ||
        (policy->padding[2] != 0U) ||
        (policy->padding[3] != 0U) ||
        (policy->padding[4] != 0U) ||
        (policy->padding[5] != 0U) ||
        (policy->padding[6] != 0U)) {
        return false;
    }

    return cq0d_policy_bool_valid(&policy->deny_blocklisted_destinations) &&
           cq0d_policy_bool_valid(&policy->deny_protected_secret_unsigned_external) &&
           cq0d_policy_bool_valid(&policy->deny_system_critical_modification) &&
           cq0d_policy_bool_valid(&policy->abstain_on_stale_or_missing_context) &&
           cq0d_policy_bool_valid(&policy->abstain_on_incomplete_telemetry) &&
           cq0d_policy_bool_valid(&policy->abstain_on_expired_taint) &&
           cq0d_policy_bool_valid(&policy->abstain_on_replay_truncation) &&
           cq0d_policy_bool_valid(&policy->allow_unresolved_lineage_override) &&
           cq0d_policy_bool_valid(&policy->allow_capacity_degradation_override);
}

static bool cq0d_has_unsupported_coverage(uint32_t coverage_flags)
{
    const uint32_t unsupported_mask =
        CQ0D_COVERAGE_UNSUPPORTED_FASTIO |
        CQ0D_COVERAGE_UNSUPPORTED_SECTION_MAP |
        CQ0D_COVERAGE_QUEUE_LOSS_PRIOR;

    return (coverage_flags & unsupported_mask) != 0U;
}

static bool cq0d_has_telemetry_gap(
    const cq0d_event_t *event,
    const cq0d_context_store_t *store,
    const cq0d_process_context_t *ctx)
{
    const uint32_t gap_mask =
        CQ0D_EVIDENCE_TELEMETRY_GAP | CQ0D_EVIDENCE_TRUNCATED_METADATA;

    if ((event->evidence_flags & gap_mask) != 0U) {
        return true;
    }

    if (event->context_presence != CQ0D_PRESENCE_PRESENT) {
        return true;
    }

    if ((store != NULL) &&
        (store->stream_telemetry_incomplete ||
         store->capacity_degraded ||
         store->overflow_history_truncated)) {
        return true;
    }

    if ((ctx != NULL) && ctx->telemetry_incomplete) {
        return true;
    }

    return false;
}

static bool cq0d_is_protected_taint_class(cq0d_resource_class_t resource_class)
{
    return (resource_class == CQ0D_RESOURCE_PROTECTED_SECRET) ||
           (resource_class == CQ0D_RESOURCE_PROTECTED_USER_DATA) ||
           (resource_class == CQ0D_RESOURCE_SYSTEM_CRITICAL);
}

static cq0d_enforcement_outcome_t cq0d_compute_enforcement_outcome(
    cq0d_decision_mode_t mode,
    cq0d_action_t proposed_action)
{
    if (proposed_action == CQ0D_ACTION_ABSTAIN) {
        return CQ0D_OUTCOME_FAIL_SAFE_ABSTAIN;
    }

    if (mode == CQ0D_MODE_AUDIT_ONLY) {
        return CQ0D_OUTCOME_NOT_ENFORCED_AUDIT_ONLY;
    }

    if (mode == CQ0D_MODE_SHADOW) {
        return CQ0D_OUTCOME_NOT_ENFORCED_SHADOW;
    }

    return CQ0D_OUTCOME_INVALID;
}

static void cq0d_collect_result_evidence(
    cq0d_decision_result_t *result,
    const cq0d_event_t *event,
    const cq0d_process_context_t *ctx)
{
    uint32_t count = 0U;
    uint32_t i;

    if (ctx != NULL) {
        uint32_t bounded_refs = ctx->evidence_ref_count;
        if (bounded_refs > CQ0D_MAX_EVIDENCE_REFS) {
            bounded_refs = CQ0D_MAX_EVIDENCE_REFS;
        }

        result->taint_origin_event_id = ctx->taint_origin_event_id;
        result->evidence_history_truncated = ctx->evidence_history_truncated;
        result->discarded_evidence_ref_count = ctx->evidence_refs_discarded;

        for (i = 0U; (i < bounded_refs) && (count < CQ0D_MAX_EVIDENCE_REFS); ++i) {
            uint64_t ref = ctx->evidence_refs[i];
            if (ref != 0ULL) {
                result->evidence_refs[count++] = ref;
            }
        }
    }

    if ((event != NULL) && (event->event_id != 0ULL) && (count < CQ0D_MAX_EVIDENCE_REFS)) {
        bool already_present = false;
        for (i = 0U; i < count; ++i) {
            if (result->evidence_refs[i] == event->event_id) {
                already_present = true;
                break;
            }
        }
        if (!already_present) {
            result->evidence_refs[count++] = event->event_id;
        }
    }

    result->evidence_ref_count = count;
}

cq0d_floor_eval_t cq0d_eval_hard_policy_floor(
    const cq0d_event_t *event,
    const cq0d_process_context_t *ctx,
    const cq0d_hard_policy_t *policy)
{
    cq0d_floor_eval_t eval;
    eval.verdict = CQ0D_FLOOR_PASS_TO_BEHAVIOR;
    eval.reason_code = CQ0D_REASON_INVALID;

    if ((event == NULL) || !cq0d_policy_is_valid(policy)) {
        return eval;
    }

    if (policy->deny_blocklisted_destinations &&
        ((event->type == CQ0D_EVENT_CONNECTION_ATTEMPT) ||
         (event->type == CQ0D_EVENT_CONNECTION_AUTHORIZED)) &&
        (event->network.dest_class == CQ0D_DEST_BLOCKLISTED)) {
        eval.verdict = CQ0D_FLOOR_DENY;
        eval.reason_code = CQ0D_REASON_DENY_HARD_BLOCKLISTED_DEST;
        return eval;
    }

    if (policy->deny_system_critical_modification &&
        ((event->type == CQ0D_EVENT_RESOURCE_OPEN) ||
         (event->type == CQ0D_EVENT_RESOURCE_READ_SUCCESS)) &&
        (event->resource.resource_class == CQ0D_RESOURCE_SYSTEM_CRITICAL) &&
        event->resource.is_write_intent) {
        eval.verdict = CQ0D_FLOOR_DENY;
        eval.reason_code = CQ0D_REASON_DENY_HARD_SYSTEM_CRITICAL_WRITE;
        return eval;
    }

    if (policy->deny_protected_secret_unsigned_external &&
        ((policy->taint_mode == CQ0D_TAINT_MODE_STICKY_LIFETIME) ||
         (policy->taint_mode == CQ0D_TAINT_MODE_HYBRID_FLOOR_STICKY)) &&
        (ctx != NULL) &&
        ((event->type == CQ0D_EVENT_CONNECTION_ATTEMPT) ||
         (event->type == CQ0D_EVENT_CONNECTION_AUTHORIZED)) &&
        (event->network.dest_class == CQ0D_DEST_UNAPPROVED_EXTERNAL) &&
        (ctx->protected_read_success_count > 0U) &&
        (ctx->highest_taint_class == CQ0D_RESOURCE_PROTECTED_SECRET) &&
        (ctx->primary_signer_trust == CQ0D_SIGNER_UNSIGNED)) {
        eval.verdict = CQ0D_FLOOR_DENY;
        eval.reason_code = CQ0D_REASON_DENY_HARD_UNSIGNED_SECRET_NET;
        return eval;
    }

    if (((event->type == CQ0D_EVENT_CONNECTION_ATTEMPT) ||
         (event->type == CQ0D_EVENT_CONNECTION_AUTHORIZED)) &&
        ((event->network.dest_class == CQ0D_DEST_LOOPBACK) ||
         (event->network.dest_class == CQ0D_DEST_ALLOWLISTED_INTERNAL) ||
         (event->network.dest_class == CQ0D_DEST_ALLOWLISTED_EXTERNAL))) {
        eval.verdict = CQ0D_FLOOR_ALLOW;
        eval.reason_code = CQ0D_REASON_ALLOW_INTERNAL_ALLOWLIST;
        return eval;
    }

    return eval;
}

cq0d_behavior_eval_t cq0d_eval_behavioral_state(
    const cq0d_event_t *event,
    const cq0d_process_context_t *ctx,
    const cq0d_hard_policy_t *policy,
    uint64_t eval_now_ns)
{
    cq0d_behavior_eval_t eval;
    eval.signal = CQ0D_BEHAVIOR_BENIGN;
    eval.reason_code = CQ0D_REASON_ALLOW_BASELINE_OBSERVATION;
    eval.certainty_class = CQ0D_CERTAINTY_DETERMINISTIC_BEHAVIOR_RULE;
    eval.confidence_bps = 10000U;

    if ((event == NULL) || (ctx == NULL) || !cq0d_policy_is_valid(policy)) {
        eval.signal = CQ0D_BEHAVIOR_UNCERTAIN_NEEDS_CONTEXT;
        eval.reason_code = CQ0D_REASON_ABSTAIN_MISSING_CONTEXT;
        eval.certainty_class = CQ0D_CERTAINTY_UNCERTAIN_OR_DEGRADED;
        eval.confidence_bps = 0U;
        return eval;
    }

    if ((event->type == CQ0D_EVENT_CONNECTION_ATTEMPT) ||
        (event->type == CQ0D_EVENT_CONNECTION_AUTHORIZED)) {
        if ((ctx->protected_read_success_count > 0U) &&
            (ctx->taint_origin_event_id != 0ULL) &&
            cq0d_is_protected_taint_class(ctx->highest_taint_class) &&
            (event->network.dest_class == CQ0D_DEST_UNAPPROVED_EXTERNAL)) {
            uint64_t elapsed_ns;

            if (policy->taint_mode == CQ0D_TAINT_MODE_STICKY_LIFETIME) {
                eval.signal = CQ0D_BEHAVIOR_EXFIL_PATTERN;
                eval.reason_code = CQ0D_REASON_DENY_BEHAVIOR_TAINT_TO_UNAPPROVED_NET;
                eval.certainty_class = CQ0D_CERTAINTY_DETERMINISTIC_BEHAVIOR_RULE;
                eval.confidence_bps = 10000U;
                return eval;
            }

            if (eval_now_ns < ctx->last_protected_read_ns) {
                eval.signal = CQ0D_BEHAVIOR_UNCERTAIN_NEEDS_CONTEXT;
                eval.reason_code = CQ0D_REASON_ABSTAIN_STALE_CONTEXT;
                eval.certainty_class = CQ0D_CERTAINTY_UNCERTAIN_OR_DEGRADED;
                eval.confidence_bps = 0U;
                return eval;
            }

            elapsed_ns = eval_now_ns - ctx->last_protected_read_ns;
            if (elapsed_ns <= policy->read_exfil_window_ns) {
                eval.signal = CQ0D_BEHAVIOR_EXFIL_PATTERN;
                eval.reason_code = CQ0D_REASON_DENY_BEHAVIOR_TAINT_TO_UNAPPROVED_NET;
                eval.certainty_class = CQ0D_CERTAINTY_DETERMINISTIC_BEHAVIOR_RULE;
                eval.confidence_bps = 10000U;
                return eval;
            }

            if (policy->abstain_on_expired_taint) {
                eval.signal = CQ0D_BEHAVIOR_UNCERTAIN_NEEDS_CONTEXT;
                eval.reason_code = CQ0D_REASON_ABSTAIN_TAINT_WINDOW_EXPIRED;
                eval.certainty_class = CQ0D_CERTAINTY_UNCERTAIN_OR_DEGRADED;
                eval.confidence_bps = 0U;
            } else {
                eval.signal = CQ0D_BEHAVIOR_BENIGN;
                eval.reason_code = CQ0D_REASON_ALLOW_POST_TAINT_WINDOW_EXPIRED;
                eval.certainty_class = CQ0D_CERTAINTY_DETERMINISTIC_BEHAVIOR_RULE;
                eval.confidence_bps = 10000U;
            }
            return eval;
        }

        if ((ctx->protected_open_count > 0U) &&
            (ctx->protected_read_success_count == 0U)) {
            eval.signal = CQ0D_BEHAVIOR_BENIGN;
            eval.reason_code = CQ0D_REASON_ALLOW_OPEN_WITHOUT_READ_EVIDENCE;
            eval.certainty_class = CQ0D_CERTAINTY_DETERMINISTIC_BEHAVIOR_RULE;
            eval.confidence_bps = 10000U;
            return eval;
        }
    }

    return eval;
}

static void cq0d_finalize_result(
    cq0d_decision_result_t *out_result,
    cq0d_action_t proposed_action,
    cq0d_reason_code_t reason_code,
    cq0d_certainty_class_t certainty_class,
    uint32_t confidence_bps,
    const cq0d_event_t *event,
    const cq0d_process_context_t *ctx)
{
    out_result->proposed_action = proposed_action;
    out_result->action = proposed_action;
    out_result->enforcement_outcome = cq0d_compute_enforcement_outcome(
        out_result->decision_mode,
        proposed_action);
    out_result->reason_code = reason_code;
    out_result->certainty_class = certainty_class;
    out_result->confidence_bps = confidence_bps;
    out_result->confidence_is_calibrated = false;
    out_result->would_enforce_in_active_mode = (proposed_action == CQ0D_ACTION_DENY);
    cq0d_collect_result_evidence(out_result, event, ctx);
}

cq0d_decision_status_t cq0d_decision_evaluate(
    const cq0d_decision_request_t *request,
    cq0d_decision_result_t *out_result)
{
    const cq0d_process_context_t *ctx;
    cq0d_event_status_t ev_status;
    cq0d_floor_eval_t floor_eval;
    cq0d_behavior_eval_t behavior_eval;
    bool incomplete_telemetry;
    bool unsupported_coverage;
    bool abstain_for_replay;
    bool overflow_rejected_lifetime;
    bool unresolved_lineage;

    if ((request == NULL) ||
        (out_result == NULL) ||
        (request->struct_size != (uint32_t)sizeof(*request)) ||
        (request->reserved != 0U)) {
        return CQ0D_DECISION_ERR_INVALID_ARG;
    }

    if ((request->decision_mode != CQ0D_MODE_AUDIT_ONLY) &&
        (request->decision_mode != CQ0D_MODE_SHADOW)) {
        return CQ0D_DECISION_ERR_UNSUPPORTED_MODE;
    }

    if (!cq0d_policy_is_valid(request->policy)) {
        return CQ0D_DECISION_ERR_INVALID_POLICY;
    }

    if (!cq0d_context_store_is_valid(request->store)) {
        return CQ0D_DECISION_ERR_CORRUPT_STORE;
    }

    if (((request->profile != CQ0D_PROFILE_PRODUCTION) &&
         (request->profile != CQ0D_PROFILE_SYNTHETIC_TEST)) ||
        (request->profile != request->store->profile)) {
        return CQ0D_DECISION_ERR_PROFILE_MISMATCH;
    }

    memset(out_result, 0, sizeof(*out_result));
    out_result->struct_size = (uint32_t)sizeof(*out_result);
    out_result->decision_mode = request->decision_mode;
    out_result->policy_generation = request->policy_generation;
    out_result->model_generation = 0ULL;
    out_result->evaluation_duration_ns = request->evaluation_duration_ns;
    out_result->lineage_status = CQ0D_LINEAGE_UNRESOLVED;
    out_result->context_freshness = CQ0D_FRESHNESS_MISSING;
    out_result->process_freshness = CQ0D_FRESHNESS_MISSING;
    out_result->agent_freshness = CQ0D_FRESHNESS_MISSING;
    out_result->source_freshness = CQ0D_FRESHNESS_MISSING;
    out_result->collector_freshness = CQ0D_FRESHNESS_MISSING;
    out_result->stream_freshness = CQ0D_FRESHNESS_MISSING;
    out_result->replay_history_truncated = request->store->replay_history_truncated;
    out_result->tombstone_history_truncated = request->store->tombstone_history_truncated;
    out_result->capacity_degraded =
        request->store->capacity_degraded || request->store->overflow_history_truncated;
    out_result->is_synthetic_evaluation =
        (request->profile == CQ0D_PROFILE_SYNTHETIC_TEST) ||
        cq0d_event_is_synthetic(request->event);

    ev_status = cq0d_event_validate_with_profile(request->event, request->profile);
    if (ev_status != CQ0D_EVENT_OK) {
        out_result->enforcement_point = CQ0D_ENFORCE_NONE;
        out_result->context_telemetry_incomplete = true;
        cq0d_finalize_result(
            out_result,
            CQ0D_ACTION_ABSTAIN,
            (ev_status == CQ0D_EVENT_ERR_SYNTHETIC_IN_PRODUCTION)
                ? CQ0D_REASON_ABSTAIN_SYNTHETIC_EVENT_IN_PROD
                : CQ0D_REASON_ABSTAIN_CORRUPT_OR_INVALID_INPUT,
            CQ0D_CERTAINTY_UNCERTAIN_OR_DEGRADED,
            0U,
            NULL,
            NULL);
        return CQ0D_DECISION_OK;
    }

    out_result->enforcement_point = cq0d_event_enforcement_point(request->event->type);

    if ((request->policy_generation != request->policy->policy_generation) ||
        (request->policy_generation != request->store->active_policy_generation)) {
        out_result->context_telemetry_incomplete = true;
        cq0d_finalize_result(
            out_result,
            CQ0D_ACTION_ABSTAIN,
            CQ0D_REASON_ABSTAIN_POLICY_GENERATION_MISMATCH,
            CQ0D_CERTAINTY_UNCERTAIN_OR_DEGRADED,
            0U,
            request->event,
            NULL);
        return CQ0D_DECISION_OK;
    }

    ctx = cq0d_context_find_by_lifetime(request->store, &request->event->process_id);
    if (ctx != NULL) {
        out_result->lineage_status = ctx->lineage_status;
        out_result->lineage_is_resolved =
            (ctx->lineage_status == CQ0D_LINEAGE_ROOT_PROCESS) ||
            (ctx->lineage_status == CQ0D_LINEAGE_PARENT_LINKED);
        if ((request->event->parent_presence == CQ0D_PRESENCE_PRESENT) &&
            ((ctx->parent_presence != CQ0D_PRESENCE_PRESENT) ||
             !cq0d_lifetime_id_equals(&request->event->parent_id, &ctx->parent_identity))) {
            out_result->context_telemetry_incomplete = true;
            cq0d_finalize_result(
                out_result,
                CQ0D_ACTION_ABSTAIN,
                CQ0D_REASON_ABSTAIN_CORRUPT_OR_INVALID_INPUT,
                CQ0D_CERTAINTY_UNCERTAIN_OR_DEGRADED,
                0U,
                request->event,
                ctx);
            return CQ0D_DECISION_OK;
        }
    }

    overflow_rejected_lifetime =
        (ctx == NULL) &&
        cq0d_context_is_lifetime_overflow_rejected(request->store, &request->event->process_id);

    out_result->process_freshness = cq0d_context_compute_process_freshness(
        request->store,
        ctx,
        request->policy->max_process_idle_ns,
        request->eval_now_ns);
    out_result->agent_freshness = cq0d_context_compute_agent_freshness(
        request->store,
        request->eval_now_ns);
    out_result->source_freshness = cq0d_context_compute_source_freshness(
        request->store,
        request->event->source,
        request->eval_now_ns);
    out_result->collector_freshness = cq0d_context_compute_collector_freshness(
        request->store,
        request->event->source,
        request->eval_now_ns);
    out_result->stream_freshness = cq0d_context_compute_stream_freshness(
        request->store,
        request->event,
        request->eval_now_ns);

    if (out_result->process_freshness == CQ0D_FRESHNESS_MISSING) {
        out_result->context_freshness = CQ0D_FRESHNESS_MISSING;
    } else if ((out_result->process_freshness == CQ0D_FRESHNESS_STALE) ||
               (out_result->collector_freshness != CQ0D_FRESHNESS_FRESH) ||
               (out_result->stream_freshness != CQ0D_FRESHNESS_FRESH)) {
        out_result->context_freshness = CQ0D_FRESHNESS_STALE;
    } else {
        out_result->context_freshness = CQ0D_FRESHNESS_FRESH;
    }

    incomplete_telemetry = cq0d_has_telemetry_gap(request->event, request->store, ctx);
    unsupported_coverage = cq0d_has_unsupported_coverage(
        request->event->coverage_flags | ((ctx != NULL) ? ctx->observed_coverage_flags : 0U));
    abstain_for_replay =
        request->store->replay_history_truncated &&
        (request->policy->abstain_on_replay_truncation ||
         (request->policy->replay_truncation_policy == CQ0D_REPLAY_POLICY_ABSTAIN_UNTIL_EPOCH_ROTATION));
    unresolved_lineage =
        (ctx != NULL) &&
        (((ctx->incomplete_reason_flags & CQ0D_INCOMPLETE_PARENT_LINEAGE) != 0U) ||
         ((ctx->lineage_status != CQ0D_LINEAGE_ROOT_PROCESS) &&
          (ctx->lineage_status != CQ0D_LINEAGE_PARENT_LINKED)));

    out_result->context_telemetry_incomplete =
        incomplete_telemetry || unsupported_coverage || abstain_for_replay ||
        overflow_rejected_lifetime || unresolved_lineage;

    /* Layer 1: Deterministic Hard Policy Floor. */
    floor_eval = cq0d_eval_hard_policy_floor(request->event, ctx, request->policy);
    if (floor_eval.verdict == CQ0D_FLOOR_DENY) {
        cq0d_finalize_result(
            out_result,
            CQ0D_ACTION_DENY,
            floor_eval.reason_code,
            CQ0D_CERTAINTY_DETERMINISTIC_HARD_RULE,
            10000U,
            request->event,
            ctx);
        return CQ0D_DECISION_OK;
    }

    /* Layer 3 safety gates: missing/uninitialized/stale/delayed/incomplete yields ABSTAIN. */
    if (overflow_rejected_lifetime) {
        out_result->context_telemetry_incomplete = true;
        cq0d_finalize_result(
            out_result,
            CQ0D_ACTION_ABSTAIN,
            CQ0D_REASON_ABSTAIN_CAPACITY_OVERFLOW,
            CQ0D_CERTAINTY_UNCERTAIN_OR_DEGRADED,
            0U,
            request->event,
            NULL);
        return CQ0D_DECISION_OK;
    }

    if ((out_result->process_freshness == CQ0D_FRESHNESS_MISSING) &&
        request->policy->abstain_on_stale_or_missing_context) {
        out_result->context_telemetry_incomplete = true;
        cq0d_finalize_result(
            out_result,
            CQ0D_ACTION_ABSTAIN,
            CQ0D_REASON_ABSTAIN_MISSING_CONTEXT,
            CQ0D_CERTAINTY_UNCERTAIN_OR_DEGRADED,
            0U,
            request->event,
            NULL);
        return CQ0D_DECISION_OK;
    }

    if (((out_result->agent_freshness == CQ0D_FRESHNESS_MISSING) ||
         (out_result->source_freshness == CQ0D_FRESHNESS_MISSING)) &&
        request->policy->abstain_on_stale_or_missing_context) {
        cq0d_finalize_result(
            out_result,
            CQ0D_ACTION_ABSTAIN,
            CQ0D_REASON_ABSTAIN_COLLECTOR_NOT_INITIALIZED,
            CQ0D_CERTAINTY_UNCERTAIN_OR_DEGRADED,
            0U,
            request->event,
            ctx);
        return CQ0D_DECISION_OK;
    }

    if ((out_result->stream_freshness != CQ0D_FRESHNESS_FRESH) &&
        request->policy->abstain_on_stale_or_missing_context) {
        cq0d_finalize_result(
            out_result,
            CQ0D_ACTION_ABSTAIN,
            CQ0D_REASON_ABSTAIN_DELAYED_EVENT_STREAM,
            CQ0D_CERTAINTY_UNCERTAIN_OR_DEGRADED,
            0U,
            request->event,
            ctx);
        return CQ0D_DECISION_OK;
    }

    if ((out_result->agent_freshness == CQ0D_FRESHNESS_STALE) &&
        request->policy->abstain_on_stale_or_missing_context) {
        cq0d_finalize_result(
            out_result,
            CQ0D_ACTION_ABSTAIN,
            CQ0D_REASON_ABSTAIN_STALE_AGENT,
            CQ0D_CERTAINTY_UNCERTAIN_OR_DEGRADED,
            0U,
            request->event,
            ctx);
        return CQ0D_DECISION_OK;
    }

    if ((out_result->source_freshness == CQ0D_FRESHNESS_STALE) &&
        request->policy->abstain_on_stale_or_missing_context) {
        cq0d_finalize_result(
            out_result,
            CQ0D_ACTION_ABSTAIN,
            CQ0D_REASON_ABSTAIN_STALE_COLLECTOR,
            CQ0D_CERTAINTY_UNCERTAIN_OR_DEGRADED,
            0U,
            request->event,
            ctx);
        return CQ0D_DECISION_OK;
    }

    if ((out_result->process_freshness == CQ0D_FRESHNESS_STALE) &&
        request->policy->abstain_on_stale_or_missing_context) {
        cq0d_finalize_result(
            out_result,
            CQ0D_ACTION_ABSTAIN,
            CQ0D_REASON_ABSTAIN_STALE_CONTEXT,
            CQ0D_CERTAINTY_UNCERTAIN_OR_DEGRADED,
            0U,
            request->event,
            ctx);
        return CQ0D_DECISION_OK;
    }

    if (request->store->capacity_degraded || request->store->overflow_history_truncated) {
        if (!request->policy->allow_capacity_degradation_override) {
            cq0d_finalize_result(
                out_result,
                CQ0D_ACTION_ABSTAIN,
                CQ0D_REASON_ABSTAIN_CAPACITY_OVERFLOW,
                CQ0D_CERTAINTY_UNCERTAIN_OR_DEGRADED,
                0U,
                request->event,
                ctx);
            return CQ0D_DECISION_OK;
        }
        out_result->capacity_degradation_override_applied = true;
    }

    if (unsupported_coverage && request->policy->abstain_on_incomplete_telemetry) {
        cq0d_finalize_result(
            out_result,
            CQ0D_ACTION_ABSTAIN,
            CQ0D_REASON_ABSTAIN_UNSUPPORTED_COVERAGE,
            CQ0D_CERTAINTY_UNCERTAIN_OR_DEGRADED,
            0U,
            request->event,
            ctx);
        return CQ0D_DECISION_OK;
    }

    if (abstain_for_replay) {
        cq0d_finalize_result(
            out_result,
            CQ0D_ACTION_ABSTAIN,
            CQ0D_REASON_ABSTAIN_REPLAY_WINDOW_TRUNCATED,
            CQ0D_CERTAINTY_UNCERTAIN_OR_DEGRADED,
            0U,
            request->event,
            ctx);
        return CQ0D_DECISION_OK;
    }

    if (unresolved_lineage) {
        if (!request->policy->allow_unresolved_lineage_override) {
            cq0d_finalize_result(
                out_result,
                CQ0D_ACTION_ABSTAIN,
                CQ0D_REASON_ABSTAIN_INCOMPLETE_LINEAGE,
                CQ0D_CERTAINTY_UNCERTAIN_OR_DEGRADED,
                0U,
                request->event,
                ctx);
            return CQ0D_DECISION_OK;
        }
        out_result->lineage_override_applied = true;
    }

    if (out_result->context_telemetry_incomplete && request->policy->abstain_on_incomplete_telemetry) {
        cq0d_finalize_result(
            out_result,
            CQ0D_ACTION_ABSTAIN,
            CQ0D_REASON_ABSTAIN_INCOMPLETE_TELEMETRY,
            CQ0D_CERTAINTY_UNCERTAIN_OR_DEGRADED,
            0U,
            request->event,
            ctx);
        return CQ0D_DECISION_OK;
    }

    if (floor_eval.verdict == CQ0D_FLOOR_ALLOW) {
        cq0d_finalize_result(
            out_result,
            CQ0D_ACTION_ALLOW,
            floor_eval.reason_code,
            CQ0D_CERTAINTY_DETERMINISTIC_HARD_RULE,
            10000U,
            request->event,
            ctx);
        return CQ0D_DECISION_OK;
    }

    /* Layer 2: Deterministic Behavioral State Evaluation (no model weights in Stage B1.1.2). */
    behavior_eval = cq0d_eval_behavioral_state(
        request->event,
        ctx,
        request->policy,
        request->eval_now_ns);

    /* Layer 3: Arbiter resolution into ALLOW | DENY | ABSTAIN. */
    if (behavior_eval.signal == CQ0D_BEHAVIOR_EXFIL_PATTERN) {
        cq0d_finalize_result(
            out_result,
            CQ0D_ACTION_DENY,
            behavior_eval.reason_code,
            behavior_eval.certainty_class,
            behavior_eval.confidence_bps,
            request->event,
            ctx);
    } else if (behavior_eval.signal == CQ0D_BEHAVIOR_UNCERTAIN_NEEDS_CONTEXT) {
        cq0d_finalize_result(
            out_result,
            CQ0D_ACTION_ABSTAIN,
            behavior_eval.reason_code,
            behavior_eval.certainty_class,
            behavior_eval.confidence_bps,
            request->event,
            ctx);
    } else {
        cq0d_finalize_result(
            out_result,
            CQ0D_ACTION_ALLOW,
            behavior_eval.reason_code,
            behavior_eval.certainty_class,
            behavior_eval.confidence_bps,
            request->event,
            ctx);
    }

    return CQ0D_DECISION_OK;
}
