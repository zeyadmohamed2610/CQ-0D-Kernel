#include "cq0d_decision.h"

#include <string.h>

static bool cq0d_has_unsupported_coverage(uint32_t coverage_flags)
{
    const uint32_t unsupported_mask =
        CQ0D_COVERAGE_UNSUPPORTED_FASTIO |
        CQ0D_COVERAGE_UNSUPPORTED_SECTION_MAP |
        CQ0D_COVERAGE_QUEUE_LOSS_PRIOR;

    return (coverage_flags & unsupported_mask) != 0U;
}

static bool cq0d_has_telemetry_gap(const cq0d_event_t *event, const cq0d_process_context_t *ctx)
{
    const uint32_t gap_mask =
        CQ0D_EVIDENCE_TELEMETRY_GAP | CQ0D_EVIDENCE_TRUNCATED_METADATA;

    if ((event->evidence_flags & gap_mask) != 0U) {
        return true;
    }

    if (event->context_presence != CQ0D_PRESENCE_PRESENT) {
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

static void cq0d_collect_result_evidence(
    cq0d_decision_result_t *result,
    const cq0d_event_t *event,
    const cq0d_process_context_t *ctx)
{
    uint32_t count = 0U;
    uint32_t i;

    if ((ctx != NULL) && (ctx->taint_origin_event_id != 0ULL)) {
        result->evidence_refs[count++] = ctx->taint_origin_event_id;
    }

    if ((event != NULL) && (event->event_id != 0ULL)) {
        bool already_added = (count > 0U) && (result->evidence_refs[0] == event->event_id);
        if (!already_added && (count < CQ0D_MAX_EVIDENCE_REFS)) {
            result->evidence_refs[count++] = event->event_id;
        }
    }

    if (ctx != NULL) {
        for (i = 0U; (i < ctx->evidence_ref_count) && (count < CQ0D_MAX_EVIDENCE_REFS); ++i) {
            uint64_t ref = ctx->evidence_refs[i];
            uint32_t j;
            bool duplicate = false;

            if (ref == 0ULL) {
                continue;
            }
            for (j = 0U; j < count; ++j) {
                if (result->evidence_refs[j] == ref) {
                    duplicate = true;
                    break;
                }
            }
            if (!duplicate) {
                result->evidence_refs[count++] = ref;
            }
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

    if ((event == NULL) || (policy == NULL)) {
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
    eval.confidence_bps = 9000U;
    eval.reserved = 0U;

    if ((event == NULL) || (ctx == NULL) || (policy == NULL)) {
        eval.signal = CQ0D_BEHAVIOR_UNCERTAIN_NEEDS_CONTEXT;
        eval.reason_code = CQ0D_REASON_ABSTAIN_MISSING_CONTEXT;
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

            if (eval_now_ns < ctx->last_protected_read_ns) {
                eval.signal = CQ0D_BEHAVIOR_UNCERTAIN_NEEDS_CONTEXT;
                eval.reason_code = CQ0D_REASON_ABSTAIN_STALE_CONTEXT;
                eval.confidence_bps = 3000U;
                return eval;
            }

            elapsed_ns = eval_now_ns - ctx->last_protected_read_ns;
            if (elapsed_ns <= policy->read_exfil_window_ns) {
                eval.signal = CQ0D_BEHAVIOR_EXFIL_PATTERN;
                eval.reason_code = CQ0D_REASON_DENY_BEHAVIOR_TAINT_TO_UNAPPROVED_NET;
                eval.confidence_bps = 8500U;
                return eval;
            }

            eval.signal = CQ0D_BEHAVIOR_UNCERTAIN_NEEDS_CONTEXT;
            eval.reason_code = CQ0D_REASON_ABSTAIN_OUTSIDE_BEHAVIOR_WINDOW;
            eval.confidence_bps = 4500U;
            return eval;
        }

        /* Explicit separation: open without verified read never triggers read taint deny. */
        if ((ctx->protected_open_count > 0U) &&
            (ctx->protected_read_success_count == 0U)) {
            eval.signal = CQ0D_BEHAVIOR_BENIGN;
            eval.reason_code = CQ0D_REASON_ALLOW_OPEN_WITHOUT_READ_EVIDENCE;
            eval.confidence_bps = 9200U;
            return eval;
        }
    }

    return eval;
}

cq0d_decision_status_t cq0d_decision_evaluate(
    const cq0d_decision_request_t *request,
    cq0d_decision_result_t *out_result)
{
    const cq0d_process_context_t *ctx;
    cq0d_context_freshness_t freshness;
    cq0d_floor_eval_t floor_eval;
    cq0d_behavior_eval_t behavior_eval;
    bool incomplete_telemetry;
    bool unsupported_coverage;

    if ((request == NULL) ||
        (out_result == NULL) ||
        (request->struct_size != (uint32_t)sizeof(*request)) ||
        (request->store == NULL) ||
        (request->store->struct_size != (uint32_t)sizeof(*request->store)) ||
        (request->policy == NULL) ||
        (request->policy->struct_size != (uint32_t)sizeof(*request->policy))) {
        return CQ0D_DECISION_ERR_INVALID_ARG;
    }

    if ((request->decision_mode != CQ0D_MODE_AUDIT_ONLY) &&
        (request->decision_mode != CQ0D_MODE_SHADOW)) {
        return CQ0D_DECISION_ERR_UNSUPPORTED_MODE;
    }

    if (request->policy->policy_generation == 0ULL) {
        return CQ0D_DECISION_ERR_INVALID_POLICY;
    }

    memset(out_result, 0, sizeof(*out_result));
    out_result->struct_size = (uint32_t)sizeof(*out_result);
    out_result->decision_mode = request->decision_mode;
    out_result->policy_generation = request->policy_generation;
    out_result->model_generation = 0ULL;
    out_result->evaluation_duration_ns = request->evaluation_duration_ns;
    out_result->context_freshness = CQ0D_FRESHNESS_MISSING;

    if (cq0d_event_validate(request->event) != CQ0D_EVENT_OK) {
        out_result->action = CQ0D_ACTION_ABSTAIN;
        out_result->reason_code = CQ0D_REASON_ABSTAIN_CORRUPT_OR_INVALID_INPUT;
        out_result->enforcement_point = CQ0D_ENFORCE_NONE;
        out_result->confidence_bps = 0U;
        out_result->context_telemetry_incomplete = true;
        return CQ0D_DECISION_OK;
    }

    out_result->enforcement_point = cq0d_event_enforcement_point(request->event->type);

    if ((request->policy_generation != request->policy->policy_generation) ||
        (request->policy_generation != request->store->active_policy_generation)) {
        out_result->action = CQ0D_ACTION_ABSTAIN;
        out_result->reason_code = CQ0D_REASON_ABSTAIN_POLICY_GENERATION_MISMATCH;
        out_result->confidence_bps = 0U;
        out_result->context_telemetry_incomplete = true;
        cq0d_collect_result_evidence(out_result, request->event, NULL);
        return CQ0D_DECISION_OK;
    }

    ctx = cq0d_context_find_by_lifetime(request->store, &request->event->process_id);
    freshness = cq0d_context_compute_freshness(request->store, ctx, request->eval_now_ns);
    out_result->context_freshness = freshness;

    incomplete_telemetry = cq0d_has_telemetry_gap(request->event, ctx);
    unsupported_coverage = cq0d_has_unsupported_coverage(
        request->event->coverage_flags | ((ctx != NULL) ? ctx->observed_coverage_flags : 0U));
    out_result->context_telemetry_incomplete = incomplete_telemetry || unsupported_coverage;

    /* Layer 1: Deterministic Hard Policy Floor. */
    floor_eval = cq0d_eval_hard_policy_floor(request->event, ctx, request->policy);
    if (floor_eval.verdict == CQ0D_FLOOR_DENY) {
        out_result->action = CQ0D_ACTION_DENY;
        out_result->reason_code = floor_eval.reason_code;
        out_result->confidence_bps = 10000U;
        out_result->would_enforce_in_active_mode = true;
        cq0d_collect_result_evidence(out_result, request->event, ctx);
        return CQ0D_DECISION_OK;
    }

    /* Layer 3 safety gates: missing, stale, or incomplete state yields ABSTAIN, never ALLOW. */
    if ((freshness == CQ0D_FRESHNESS_MISSING) &&
        request->policy->abstain_on_stale_or_missing_context) {
        out_result->action = CQ0D_ACTION_ABSTAIN;
        out_result->reason_code = CQ0D_REASON_ABSTAIN_MISSING_CONTEXT;
        out_result->confidence_bps = 0U;
        out_result->context_telemetry_incomplete = true;
        cq0d_collect_result_evidence(out_result, request->event, NULL);
        return CQ0D_DECISION_OK;
    }

    if ((freshness == CQ0D_FRESHNESS_STALE) &&
        request->policy->abstain_on_stale_or_missing_context) {
        out_result->action = CQ0D_ACTION_ABSTAIN;
        out_result->reason_code = CQ0D_REASON_ABSTAIN_STALE_CONTEXT;
        out_result->confidence_bps = 2500U;
        cq0d_collect_result_evidence(out_result, request->event, ctx);
        return CQ0D_DECISION_OK;
    }

    if (unsupported_coverage && request->policy->abstain_on_incomplete_telemetry) {
        out_result->action = CQ0D_ACTION_ABSTAIN;
        out_result->reason_code = CQ0D_REASON_ABSTAIN_UNSUPPORTED_COVERAGE;
        out_result->confidence_bps = 2000U;
        cq0d_collect_result_evidence(out_result, request->event, ctx);
        return CQ0D_DECISION_OK;
    }

    if (incomplete_telemetry && request->policy->abstain_on_incomplete_telemetry) {
        out_result->action = CQ0D_ACTION_ABSTAIN;
        out_result->reason_code = CQ0D_REASON_ABSTAIN_INCOMPLETE_TELEMETRY;
        out_result->confidence_bps = 2000U;
        cq0d_collect_result_evidence(out_result, request->event, ctx);
        return CQ0D_DECISION_OK;
    }

    if (floor_eval.verdict == CQ0D_FLOOR_ALLOW) {
        out_result->action = CQ0D_ACTION_ALLOW;
        out_result->reason_code = floor_eval.reason_code;
        out_result->confidence_bps = 10000U;
        cq0d_collect_result_evidence(out_result, request->event, ctx);
        return CQ0D_DECISION_OK;
    }

    /* Layer 2: Deterministic Behavioral State Evaluation (no model weights in Stage B1). */
    behavior_eval = cq0d_eval_behavioral_state(
        request->event,
        ctx,
        request->policy,
        request->eval_now_ns);

    /* Layer 3: Arbiter resolution into ALLOW | DENY | ABSTAIN. */
    if (behavior_eval.signal == CQ0D_BEHAVIOR_EXFIL_PATTERN) {
        out_result->action = CQ0D_ACTION_DENY;
        out_result->reason_code = behavior_eval.reason_code;
        out_result->confidence_bps = behavior_eval.confidence_bps;
        out_result->would_enforce_in_active_mode = true;
    } else if (behavior_eval.signal == CQ0D_BEHAVIOR_UNCERTAIN_NEEDS_CONTEXT) {
        out_result->action = CQ0D_ACTION_ABSTAIN;
        out_result->reason_code = behavior_eval.reason_code;
        out_result->confidence_bps = behavior_eval.confidence_bps;
    } else {
        out_result->action = CQ0D_ACTION_ALLOW;
        out_result->reason_code = behavior_eval.reason_code;
        out_result->confidence_bps = behavior_eval.confidence_bps;
    }

    cq0d_collect_result_evidence(out_result, request->event, ctx);
    return CQ0D_DECISION_OK;
}
