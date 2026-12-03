#include "cq0d_context.h"

#include <string.h>

static bool cq0d_ctx_bool_valid(const bool *flag)
{
    const uint8_t raw = *((const uint8_t *)flag);
    return (raw == 0U) || (raw == 1U);
}

static bool cq0d_lifetime_id_is_zero(const cq0d_process_lifetime_id_t *id)
{
    return (id->object_instance_tag == 0ULL) &&
           (id->creation_seq == 0ULL) &&
           (id->start_time_ns == 0ULL) &&
           (id->pid == 0U) &&
           (id->reserved == 0U);
}

static void cq0d_sat_inc_u32(uint32_t *counter)
{
    if (*counter < UINT32_MAX) {
        *counter += 1U;
    }
}

static void cq0d_sat_add_u64(uint64_t *counter, uint64_t delta)
{
    if (UINT64_MAX - *counter >= delta) {
        *counter += delta;
    } else {
        *counter = UINT64_MAX;
    }
}

static bool cq0d_checked_inc_u32(uint32_t *counter)
{
    if (*counter == UINT32_MAX) {
        return false;
    }

    *counter += 1U;
    return true;
}

static bool cq0d_checked_inc_u64(uint64_t *counter)
{
    if (*counter == UINT64_MAX) {
        return false;
    }

    *counter += 1ULL;
    return true;
}

static bool cq0d_source_index_valid(cq0d_event_source_t source)
{
    return (source >= CQ0D_SOURCE_PROCESS_NOTIFY) &&
           (source <= CQ0D_SOURCE_SYNTHETIC_HARNESS) &&
           ((uint32_t)source < CQ0D_SOURCE_STREAM_SLOTS);
}

static void cq0d_refresh_store_stream_incompleteness(cq0d_context_store_t *store)
{
    uint32_t i;
    bool degraded = false;

    for (i = 1U; i < CQ0D_SOURCE_STREAM_SLOTS; ++i) {
        cq0d_stream_health_t h = store->source_streams[i].health_state;
        if ((h == CQ0D_STREAM_DEGRADED_GAP) || (h == CQ0D_STREAM_RECOVERING)) {
            degraded = true;
            break;
        }
    }

    store->stream_telemetry_incomplete = degraded;
}

static void cq0d_mark_active_processes_incomplete(
    cq0d_context_store_t *store,
    uint32_t reason_bit)
{
    uint32_t i;

    for (i = 0U; i < store->capacity; ++i) {
        if (store->slots[i].lifecycle_state == CQ0D_PROC_ACTIVE) {
            store->slots[i].telemetry_incomplete = true;
            store->slots[i].incomplete_reason_flags |= reason_bit;
            cq0d_sat_inc_u32(&store->slots[i].telemetry_gap_count);
        }
    }
}

bool cq0d_context_store_is_valid(const cq0d_context_store_t *store)
{
    uint32_t i;
    uint32_t counted_active = 0U;
    bool any_stream_degraded = false;

    if (store == NULL) {
        return false;
    }

    if ((store->struct_size != (uint32_t)sizeof(*store)) ||
        (store->capacity != CQ0D_MAX_PROCESS_CONTEXTS) ||
        ((store->profile != CQ0D_PROFILE_PRODUCTION) &&
         (store->profile != CQ0D_PROFILE_SYNTHETIC_TEST)) ||
        (store->stream_recovery_threshold < 2U) ||
        (store->active_count > CQ0D_MAX_PROCESS_CONTEXTS) ||
        (store->tombstone_head >= CQ0D_EXITED_TOMBSTONE_CAPACITY) ||
        (store->tombstone_count > CQ0D_EXITED_TOMBSTONE_CAPACITY) ||
        (store->replay_head >= CQ0D_REPLAY_WINDOW_CAPACITY) ||
        (store->replay_count > CQ0D_REPLAY_WINDOW_CAPACITY) ||
        (store->overflow_head >= CQ0D_OVERFLOW_TRACK_CAPACITY) ||
        (store->overflow_count > CQ0D_OVERFLOW_TRACK_CAPACITY) ||
        (store->replay_epoch == 0ULL) ||
        (store->overflow_epoch == 0ULL) ||
        (store->collector_stale_threshold_ns == 0ULL) ||
        !cq0d_ctx_bool_valid(&store->stream_telemetry_incomplete) ||
        !cq0d_ctx_bool_valid(&store->replay_history_truncated) ||
        !cq0d_ctx_bool_valid(&store->tombstone_history_truncated) ||
        !cq0d_ctx_bool_valid(&store->capacity_degraded) ||
        !cq0d_ctx_bool_valid(&store->overflow_history_truncated) ||
        !cq0d_ctx_bool_valid(&store->verifier_registered) ||
        (store->padding[0] != 0U) ||
        (store->padding[1] != 0U)) {
        return false;
    }

    if (store->verifier_registered) {
        if ((store->overflow_verifier == NULL) || (store->overflow_verifier_ctx == NULL)) {
            return false;
        }
    } else {
        if ((store->overflow_verifier != NULL) || (store->overflow_verifier_ctx != NULL)) {
            return false;
        }
    }

    if ((store->tombstone_history_truncated != (store->tombstone_evictions > 0ULL)) ||
        (store->tombstone_history_truncated &&
         (store->tombstone_count != CQ0D_EXITED_TOMBSTONE_CAPACITY))) {
        return false;
    }

    for (i = 0U; i < store->tombstone_count; ++i) {
        if (!cq0d_lifetime_id_is_valid(&store->exited_tombstones[i])) {
            return false;
        }
    }

    if (store->replay_history_truncated &&
        ((store->replay_window_evictions == 0ULL) ||
         (store->replay_count != CQ0D_REPLAY_WINDOW_CAPACITY))) {
        return false;
    }

    if (store->overflow_history_truncated &&
        ((store->overflow_count != CQ0D_OVERFLOW_TRACK_CAPACITY) ||
         !store->capacity_degraded)) {
        return false;
    }

    if ((store->overflow_evicted_active_count > 0U) &&
        (!store->overflow_history_truncated || !store->capacity_degraded)) {
        return false;
    }

    if (store->agent_last_heartbeat_ns == 0ULL) {
        if (store->agent_heartbeat_session_id != 0ULL) {
            return false;
        }
    } else if ((store->active_session_id == 0ULL) ||
               (store->agent_heartbeat_session_id != store->active_session_id)) {
        return false;
    }

    for (i = 0U; i < CQ0D_SOURCE_STREAM_SLOTS; ++i) {
        const cq0d_source_stream_state_t *stream = &store->source_streams[i];

        if ((stream->health_state < CQ0D_STREAM_UNINITIALIZED) ||
            (stream->health_state > CQ0D_STREAM_RECOVERING) ||
            !cq0d_ctx_bool_valid(&stream->initialized) ||
            !cq0d_ctx_bool_valid(&stream->has_unexplained_gap) ||
            !cq0d_ctx_bool_valid(&stream->historical_gap_recorded) ||
            (stream->reserved[0] != 0U)) {
            return false;
        }

        if (i == 0U) {
            if ((stream->health_state != CQ0D_STREAM_UNINITIALIZED) ||
                stream->initialized ||
                stream->has_unexplained_gap ||
                stream->historical_gap_recorded ||
                (stream->last_monotonic_seq != 0ULL) ||
                (stream->last_timestamp_ns != 0ULL) ||
                (stream->last_heartbeat_ns != 0ULL)) {
                return false;
            }
        } else {
            if ((stream->health_state == CQ0D_STREAM_DEGRADED_GAP) &&
                (!stream->has_unexplained_gap || !stream->historical_gap_recorded)) {
                return false;
            }
            if ((stream->health_state == CQ0D_STREAM_RECOVERING) &&
                ((stream->recovery_target_events < 2U) ||
                 (stream->consecutive_healthy_events >= stream->recovery_target_events))) {
                return false;
            }
            if ((stream->health_state == CQ0D_STREAM_DEGRADED_GAP) ||
                (stream->health_state == CQ0D_STREAM_RECOVERING)) {
                any_stream_degraded = true;
            }
        }
    }

    if (store->stream_telemetry_incomplete != any_stream_degraded) {
        return false;
    }

    for (i = 0U; i < store->overflow_count; ++i) {
        const cq0d_overflow_record_t *rec = &store->overflow_records[i];
        if (!cq0d_ctx_bool_valid(&rec->active) ||
            (rec->reserved[0] != 0U) ||
            (rec->reserved[1] != 0U) ||
            (rec->reserved[2] != 0U)) {
            return false;
        }
        if (rec->active &&
            ((rec->source < CQ0D_SOURCE_PROCESS_NOTIFY) ||
             (rec->source > CQ0D_SOURCE_SYNTHETIC_HARNESS) ||
             !cq0d_lifetime_id_is_valid(&rec->process_id) ||
             !store->capacity_degraded)) {
            return false;
        }
    }

    const uint32_t known_incomplete_reason_mask =
        (uint32_t)CQ0D_INCOMPLETE_TELEMETRY_FLAG |
        (uint32_t)CQ0D_INCOMPLETE_SEQUENCE_GAP |
        (uint32_t)CQ0D_INCOMPLETE_SESSION_RESTART |
        (uint32_t)CQ0D_INCOMPLETE_CAPACITY_OVERFLOW |
        (uint32_t)CQ0D_INCOMPLETE_PARENT_LINEAGE;

    for (i = 0U; i < CQ0D_MAX_PROCESS_CONTEXTS; ++i) {
        const cq0d_process_context_t *slot = &store->slots[i];

        if ((slot->lifecycle_state < CQ0D_PROC_FREE) ||
            (slot->lifecycle_state > CQ0D_PROC_EXITING) ||
            (slot->lineage_status < CQ0D_LINEAGE_UNRESOLVED) ||
            (slot->lineage_status > CQ0D_LINEAGE_PARENT_UNKNOWN_OR_UNSUPPORTED) ||
            (slot->reserved != 0U) ||
            (slot->evidence_ref_count > CQ0D_MAX_EVIDENCE_REFS) ||
            !cq0d_ctx_bool_valid(&slot->telemetry_incomplete) ||
            !cq0d_ctx_bool_valid(&slot->evidence_history_truncated) ||
            (slot->padding[0] != 0U) ||
            (slot->padding[1] != 0U) ||
            (slot->padding[2] != 0U) ||
            (slot->padding[3] != 0U) ||
            (slot->padding[4] != 0U) ||
            (slot->padding[5] != 0U)) {
            return false;
        }

        if (((slot->incomplete_reason_flags & ~known_incomplete_reason_mask) != 0U) ||
            (slot->telemetry_incomplete != (slot->incomplete_reason_flags != 0U))) {
            return false;
        }

        if ((slot->evidence_history_truncated != (slot->evidence_refs_discarded > 0U)) ||
            (slot->evidence_history_truncated &&
             (slot->evidence_ref_count != CQ0D_MAX_EVIDENCE_REFS))) {
            return false;
        }

        if (slot->lifecycle_state == CQ0D_PROC_FREE) {
            if (!cq0d_lifetime_id_is_zero(&slot->identity) ||
                (slot->lineage_status != CQ0D_LINEAGE_UNRESOLVED) ||
                (slot->parent_presence != CQ0D_PRESENCE_UNSPECIFIED) ||
                !cq0d_lifetime_id_is_zero(&slot->parent_identity) ||
                slot->telemetry_incomplete) {
                return false;
            }
            continue;
        }

        if (!cq0d_lifetime_id_is_valid(&slot->identity) ||
            (slot->lineage_status == CQ0D_LINEAGE_UNRESOLVED)) {
            return false;
        }

        switch (slot->lineage_status) {
        case CQ0D_LINEAGE_ROOT_PROCESS:
            if ((slot->parent_presence != CQ0D_PRESENCE_MISSING) ||
                !cq0d_lifetime_id_is_zero(&slot->parent_identity)) {
                return false;
            }
            break;

        case CQ0D_LINEAGE_PARENT_LINKED:
            if ((slot->parent_presence != CQ0D_PRESENCE_PRESENT) ||
                !cq0d_lifetime_id_is_valid(&slot->parent_identity)) {
                return false;
            }
            break;

        case CQ0D_LINEAGE_PARENT_EXITED:
        case CQ0D_LINEAGE_PARENT_CONTEXT_UNAVAILABLE:
        case CQ0D_LINEAGE_PARENT_OVERFLOW_LOST:
            if ((slot->parent_presence != CQ0D_PRESENCE_PRESENT) ||
                !cq0d_lifetime_id_is_valid(&slot->parent_identity) ||
                !slot->telemetry_incomplete ||
                ((slot->incomplete_reason_flags & CQ0D_INCOMPLETE_PARENT_LINEAGE) == 0U)) {
                return false;
            }
            break;

        case CQ0D_LINEAGE_PARENT_UNKNOWN_OR_UNSUPPORTED:
            if ((slot->parent_presence == CQ0D_PRESENCE_PRESENT) ||
                (slot->parent_presence == CQ0D_PRESENCE_MISSING) ||
                !slot->telemetry_incomplete ||
                ((slot->incomplete_reason_flags & CQ0D_INCOMPLETE_PARENT_LINEAGE) == 0U)) {
                return false;
            }
            break;

        default:
            return false;
        }

        if (slot->lifecycle_state == CQ0D_PROC_ACTIVE) {
            counted_active += 1U;
        }
    }

    return counted_active == store->active_count;
}

static int32_t cq0d_find_slot_index_by_lifetime(
    const cq0d_context_store_t *store,
    const cq0d_process_lifetime_id_t *lifetime_id)
{
    uint32_t i;

    for (i = 0U; i < store->capacity; ++i) {
        if ((store->slots[i].lifecycle_state == CQ0D_PROC_ACTIVE) &&
            cq0d_lifetime_id_equals(&store->slots[i].identity, lifetime_id)) {
            return (int32_t)i;
        }
    }

    return -1;
}

static int32_t cq0d_find_slot_index_by_pid_only(
    const cq0d_context_store_t *store,
    uint32_t pid)
{
    uint32_t i;

    for (i = 0U; i < store->capacity; ++i) {
        if ((store->slots[i].lifecycle_state == CQ0D_PROC_ACTIVE) &&
            (store->slots[i].identity.pid == pid)) {
            return (int32_t)i;
        }
    }

    return -1;
}

static bool cq0d_is_exited_tombstone(
    const cq0d_context_store_t *store,
    const cq0d_process_lifetime_id_t *lifetime_id)
{
    uint32_t i;

    for (i = 0U; i < store->tombstone_count; ++i) {
        if (cq0d_lifetime_id_equals(&store->exited_tombstones[i], lifetime_id)) {
            return true;
        }
    }

    return false;
}

static void cq0d_record_exited_tombstone(
    cq0d_context_store_t *store,
    const cq0d_process_lifetime_id_t *lifetime_id)
{
    if (store->tombstone_count == CQ0D_EXITED_TOMBSTONE_CAPACITY) {
        store->tombstone_history_truncated = true;
        cq0d_sat_add_u64(&store->tombstone_evictions, 1ULL);
    } else {
        store->tombstone_count += 1U;
    }

    store->exited_tombstones[store->tombstone_head] = *lifetime_id;
    store->tombstone_head = (store->tombstone_head + 1U) % CQ0D_EXITED_TOMBSTONE_CAPACITY;
}

static void cq0d_record_overflow_event(
    cq0d_context_store_t *store,
    const cq0d_process_lifetime_id_t *lifetime_id,
    uint64_t event_id,
    uint64_t rejected_at_ns,
    cq0d_event_source_t source)
{
    uint32_t i;
    int32_t reuse_idx = -1;
    uint32_t target_idx;

    cq0d_sat_inc_u32(&store->overflow_rejections);
    store->capacity_degraded = true;
    if (rejected_at_ns > store->latest_overflow_timestamp_ns) {
        store->latest_overflow_timestamp_ns = rejected_at_ns;
    }
    cq0d_mark_active_processes_incomplete(store, CQ0D_INCOMPLETE_CAPACITY_OVERFLOW);

    /* Prefer reusing a retired inactive slot before evicting an active overflow lifetime. */
    for (i = 0U; i < store->overflow_count; ++i) {
        if (!store->overflow_records[i].active) {
            reuse_idx = (int32_t)i;
            break;
        }
    }

    if (reuse_idx >= 0) {
        target_idx = (uint32_t)reuse_idx;
    } else if (store->overflow_count < CQ0D_OVERFLOW_TRACK_CAPACITY) {
        target_idx = store->overflow_head;
        store->overflow_count += 1U;
        store->overflow_head = (store->overflow_head + 1U) % CQ0D_OVERFLOW_TRACK_CAPACITY;
    } else {
        target_idx = store->overflow_head;
        store->overflow_history_truncated = true;
        if (store->overflow_records[target_idx].active) {
            cq0d_sat_inc_u32(&store->overflow_evicted_active_count);
        }
        store->overflow_head = (store->overflow_head + 1U) % CQ0D_OVERFLOW_TRACK_CAPACITY;
    }

    memset(&store->overflow_records[target_idx], 0, sizeof(store->overflow_records[target_idx]));
    store->overflow_records[target_idx].process_id = *lifetime_id;
    store->overflow_records[target_idx].event_id = event_id;
    store->overflow_records[target_idx].rejected_at_ns = rejected_at_ns;
    store->overflow_records[target_idx].source = source;
    store->overflow_records[target_idx].active = true;
}

static void cq0d_retire_overflow_lifetime_if_present(
    cq0d_context_store_t *store,
    const cq0d_process_lifetime_id_t *lifetime_id)
{
    uint32_t i;

    for (i = 0U; i < store->overflow_count; ++i) {
        if (store->overflow_records[i].active &&
            cq0d_lifetime_id_equals(&store->overflow_records[i].process_id, lifetime_id)) {
            store->overflow_records[i].active = false;
        }
    }
}

bool cq0d_context_is_lifetime_overflow_rejected(
    const cq0d_context_store_t *store,
    const cq0d_process_lifetime_id_t *lifetime_id)
{
    uint32_t i;

    if (!cq0d_context_store_is_valid(store) ||
        !cq0d_lifetime_id_is_valid(lifetime_id)) {
        return false;
    }

    for (i = 0U; i < store->overflow_count; ++i) {
        if (store->overflow_records[i].active &&
            cq0d_lifetime_id_equals(&store->overflow_records[i].process_id, lifetime_id)) {
            return true;
        }
    }

    return false;
}

static bool cq0d_is_event_replayed(
    const cq0d_context_store_t *store,
    const cq0d_event_t *event)
{
    uint32_t i;

    for (i = 0U; i < store->replay_count; ++i) {
        const cq0d_replay_entry_t *entry = &store->replay_window[i];
        if ((entry->replay_epoch == store->replay_epoch) &&
            (entry->session_id == event->session_id) &&
            (entry->source == event->source) &&
            (entry->event_id == event->event_id)) {
            return true;
        }
    }

    return false;
}

static void cq0d_record_replay_entry(
    cq0d_context_store_t *store,
    const cq0d_event_t *event)
{
    if (store->replay_count == CQ0D_REPLAY_WINDOW_CAPACITY) {
        store->replay_history_truncated = true;
        cq0d_sat_add_u64(&store->replay_window_evictions, 1ULL);
    } else {
        store->replay_count += 1U;
    }

    store->replay_window[store->replay_head].replay_epoch = store->replay_epoch;
    store->replay_window[store->replay_head].session_id = event->session_id;
    store->replay_window[store->replay_head].event_id = event->event_id;
    store->replay_window[store->replay_head].source = event->source;
    store->replay_window[store->replay_head].reserved = 0U;
    store->replay_head = (store->replay_head + 1U) % CQ0D_REPLAY_WINDOW_CAPACITY;
}

static void cq0d_append_evidence_ref(cq0d_process_context_t *ctx, uint64_t event_id)
{
    uint32_t i;

    cq0d_sat_inc_u32(&ctx->total_evidence_events_seen);

    if (ctx->evidence_ref_count < CQ0D_MAX_EVIDENCE_REFS) {
        ctx->evidence_refs[ctx->evidence_ref_count] = event_id;
        ctx->evidence_ref_count += 1U;
        return;
    }

    ctx->evidence_history_truncated = true;
    cq0d_sat_inc_u32(&ctx->evidence_refs_discarded);

    for (i = 1U; i < CQ0D_MAX_EVIDENCE_REFS; ++i) {
        ctx->evidence_refs[i - 1U] = ctx->evidence_refs[i];
    }
    ctx->evidence_refs[CQ0D_MAX_EVIDENCE_REFS - 1U] = event_id;
}

static uint32_t cq0d_taint_rank(cq0d_resource_class_t resource_class)
{
    switch (resource_class) {
    case CQ0D_RESOURCE_PROTECTED_SECRET:
        return 3U;
    case CQ0D_RESOURCE_SYSTEM_CRITICAL:
        return 2U;
    case CQ0D_RESOURCE_PROTECTED_USER_DATA:
        return 1U;
    default:
        return 0U;
    }
}

static bool cq0d_event_has_telemetry_loss_flags(const cq0d_event_t *event)
{
    const uint32_t gap_evidence_mask =
        CQ0D_EVIDENCE_TELEMETRY_GAP | CQ0D_EVIDENCE_TRUNCATED_METADATA;
    const uint32_t unsupported_cov_mask =
        CQ0D_COVERAGE_UNSUPPORTED_FASTIO |
        CQ0D_COVERAGE_UNSUPPORTED_SECTION_MAP |
        CQ0D_COVERAGE_QUEUE_LOSS_PRIOR;

    return ((event->evidence_flags & gap_evidence_mask) != 0U) ||
           ((event->coverage_flags & unsupported_cov_mask) != 0U) ||
           (event->context_presence != CQ0D_PRESENCE_PRESENT);
}

static bool cq0d_store_has_telemetry_activated(const cq0d_context_store_t *store)
{
    return (store->active_session_id != 0ULL) ||
           (store->stream_received_events > 0ULL) ||
           (store->active_count > 0ULL) ||
           (store->overflow_rejections > 0ULL) ||
           (store->session_restart_count > 0ULL);
}

static bool cq0d_store_has_unresolved_overflow(const cq0d_context_store_t *store)
{
    uint32_t i;

    if (store->capacity_degraded ||
        store->overflow_history_truncated ||
        (store->overflow_evicted_active_count > 0U)) {
        return true;
    }

    for (i = 0U; i < store->overflow_count; ++i) {
        if (store->overflow_records[i].active) {
            return true;
        }
    }

    return false;
}

cq0d_context_status_t cq0d_context_store_init(
    cq0d_context_store_t *store,
    uint64_t policy_generation,
    uint64_t collector_stale_threshold_ns)
{
    return cq0d_context_store_init_with_profile(
        store,
        CQ0D_PROFILE_PRODUCTION,
        policy_generation,
        collector_stale_threshold_ns,
        0ULL);
}

cq0d_context_status_t cq0d_context_store_init_with_profile(
    cq0d_context_store_t *store,
    cq0d_ingest_profile_t profile,
    uint64_t policy_generation,
    uint64_t collector_stale_threshold_ns,
    uint64_t max_event_delay_ns)
{
    if ((store == NULL) ||
        ((profile != CQ0D_PROFILE_PRODUCTION) &&
         (profile != CQ0D_PROFILE_SYNTHETIC_TEST)) ||
        (policy_generation == 0ULL) ||
        (collector_stale_threshold_ns == 0ULL)) {
        return CQ0D_CTX_ERR_INVALID_ARG;
    }

    memset(store, 0, sizeof(*store));
    store->struct_size = (uint32_t)sizeof(*store);
    store->capacity = CQ0D_MAX_PROCESS_CONTEXTS;
    store->profile = profile;
    store->stream_recovery_threshold = CQ0D_DEFAULT_RECOVERY_THRESHOLD;
    store->replay_epoch = 1ULL;
    store->overflow_epoch = 1ULL;
    store->active_policy_generation = policy_generation;
    store->collector_stale_threshold_ns = collector_stale_threshold_ns;
    store->max_event_delay_ns = max_event_delay_ns;
    return CQ0D_CTX_OK;
}

cq0d_context_status_t cq0d_context_store_init_with_verifier(
    cq0d_context_store_t *store,
    cq0d_ingest_profile_t profile,
    uint64_t policy_generation,
    uint64_t collector_stale_threshold_ns,
    uint64_t max_event_delay_ns,
    cq0d_overflow_verifier_fn verifier_fn,
    void *verifier_ctx)
{
    cq0d_context_status_t status;

    if ((verifier_fn == NULL) || (verifier_ctx == NULL)) {
        return CQ0D_CTX_ERR_INVALID_ARG;
    }

    status = cq0d_context_store_init_with_profile(
        store,
        profile,
        policy_generation,
        collector_stale_threshold_ns,
        max_event_delay_ns);
    if (status != CQ0D_CTX_OK) {
        return status;
    }

    store->overflow_verifier = verifier_fn;
    store->overflow_verifier_ctx = verifier_ctx;
    store->verifier_registered = true;
    return CQ0D_CTX_OK;
}

static void cq0d_handle_session_transition(
    cq0d_context_store_t *store,
    uint64_t new_session_id)
{
    uint32_t i;

    for (i = 1U; i < CQ0D_SOURCE_STREAM_SLOTS; ++i) {
        cq0d_source_stream_state_t *s = &store->source_streams[i];
        bool was_active = s->initialized ||
                          (s->health_state == CQ0D_STREAM_DEGRADED_GAP) ||
                          (s->health_state == CQ0D_STREAM_RECOVERING);
        uint64_t prev_missed = s->missed_seq_count;
        uint64_t prev_gaps = s->historical_gap_events;
        uint64_t prev_accepted = s->accepted_count;
        uint64_t prev_ctx_failures = s->context_failure_count;
        uint64_t prev_recovery_epoch = s->recovery_epoch;
        bool prev_hist_gap = s->historical_gap_recorded;

        memset(s, 0, sizeof(*s));
        s->missed_seq_count = prev_missed;
        s->historical_gap_events = prev_gaps;
        s->accepted_count = prev_accepted;
        s->context_failure_count = prev_ctx_failures;
        s->recovery_epoch = prev_recovery_epoch;
        s->historical_gap_recorded = prev_hist_gap || was_active;
        if (was_active) {
            /* Aborts any in-flight recovery and degrades stream for new session verification. */
            s->health_state = CQ0D_STREAM_DEGRADED_GAP;
            s->has_unexplained_gap = true;
            cq0d_sat_add_u64(&s->historical_gap_events, 1ULL);
        } else {
            s->health_state = CQ0D_STREAM_UNINITIALIZED;
        }
    }

    store->active_session_id = new_session_id;
    /* Session transition invalidates prior-session Agent liveness until current-session heartbeat. */
    store->agent_last_heartbeat_ns = 0ULL;
    store->agent_heartbeat_session_id = 0ULL;
    cq0d_sat_inc_u32(&store->session_restart_count);
    cq0d_refresh_store_stream_incompleteness(store);
    cq0d_mark_active_processes_incomplete(store, CQ0D_INCOMPLETE_SESSION_RESTART);
}

cq0d_context_status_t cq0d_context_register_overflow_verifier(
    cq0d_context_store_t *store,
    cq0d_overflow_verifier_fn verifier_fn,
    void *verifier_ctx)
{
    if (!cq0d_context_store_is_valid(store)) {
        return CQ0D_CTX_ERR_CORRUPT_STORE;
    }

    if ((verifier_fn == NULL) || (verifier_ctx == NULL)) {
        return CQ0D_CTX_ERR_INVALID_ARG;
    }

    /*
     * Registration must occur pre-activation on an unregistered store; runtime
     * replacement or post-activation registration is rejected. Note: the C core
     * cannot defend against arbitrary in-process memory corruption.
     */
    if (store->verifier_registered || cq0d_store_has_telemetry_activated(store)) {
        return CQ0D_CTX_ERR_VERIFIER_LOCKED;
    }

    store->overflow_verifier = verifier_fn;
    store->overflow_verifier_ctx = verifier_ctx;
    store->verifier_registered = true;
    return CQ0D_CTX_OK;
}

cq0d_context_status_t cq0d_context_unregister_overflow_verifier(
    cq0d_context_store_t *store)
{
    if (!cq0d_context_store_is_valid(store)) {
        return CQ0D_CTX_ERR_CORRUPT_STORE;
    }

    if (!store->verifier_registered || cq0d_store_has_unresolved_overflow(store)) {
        return CQ0D_CTX_ERR_RECOVERY_PRECONDITION;
    }

    store->overflow_verifier = NULL;
    store->overflow_verifier_ctx = NULL;
    store->verifier_registered = false;
    return CQ0D_CTX_OK;
}

cq0d_context_status_t cq0d_context_record_agent_heartbeat(
    cq0d_context_store_t *store,
    uint64_t session_id,
    uint64_t heartbeat_ns)
{
    if (!cq0d_context_store_is_valid(store)) {
        return CQ0D_CTX_ERR_CORRUPT_STORE;
    }

    if ((session_id == 0ULL) || (heartbeat_ns == 0ULL)) {
        return CQ0D_CTX_ERR_INVALID_ARG;
    }

    if (store->active_session_id == 0ULL) {
        store->active_session_id = session_id;
    } else if (session_id < store->active_session_id) {
        cq0d_sat_inc_u32(&store->out_of_order_events_rejected);
        return CQ0D_CTX_ERR_SESSION_REGRESSION;
    } else if (session_id > store->active_session_id) {
        cq0d_handle_session_transition(store, session_id);
    }

    store->agent_heartbeat_session_id = store->active_session_id;
    if (heartbeat_ns > store->agent_last_heartbeat_ns) {
        store->agent_last_heartbeat_ns = heartbeat_ns;
    }

    return CQ0D_CTX_OK;
}

cq0d_context_status_t cq0d_context_record_collector_heartbeat(
    cq0d_context_store_t *store,
    cq0d_event_source_t source,
    uint64_t session_id,
    uint64_t heartbeat_ns)
{
    cq0d_source_stream_state_t *stream;

    if (!cq0d_context_store_is_valid(store)) {
        return CQ0D_CTX_ERR_CORRUPT_STORE;
    }

    if ((session_id == 0ULL) || (heartbeat_ns == 0ULL) ||
        !cq0d_source_index_valid(source)) {
        return CQ0D_CTX_ERR_INVALID_ARG;
    }

    if ((store->profile == CQ0D_PROFILE_PRODUCTION) &&
        (source == CQ0D_SOURCE_SYNTHETIC_HARNESS)) {
        cq0d_sat_inc_u32(&store->synthetic_events_rejected);
        return CQ0D_CTX_ERR_SYNTHETIC_REJECTED;
    }

    if (store->active_session_id == 0ULL) {
        store->active_session_id = session_id;
    } else if (session_id < store->active_session_id) {
        cq0d_sat_inc_u32(&store->out_of_order_events_rejected);
        return CQ0D_CTX_ERR_SESSION_REGRESSION;
    } else if (session_id > store->active_session_id) {
        cq0d_handle_session_transition(store, session_id);
    }

    /* Updates ONLY the named source's heartbeat; never substitutes for Agent heartbeat. */
    stream = &store->source_streams[(uint32_t)source];
    if (heartbeat_ns > stream->last_heartbeat_ns) {
        stream->last_heartbeat_ns = heartbeat_ns;
    }

    return CQ0D_CTX_OK;
}

cq0d_context_status_t cq0d_context_begin_source_recovery(
    cq0d_context_store_t *store,
    cq0d_event_source_t source,
    uint64_t session_id,
    uint64_t recovery_epoch,
    uint64_t heartbeat_ns)
{
    cq0d_source_stream_state_t *stream;

    if (!cq0d_context_store_is_valid(store)) {
        return CQ0D_CTX_ERR_CORRUPT_STORE;
    }

    if ((session_id == 0ULL) || (recovery_epoch == 0ULL) || (heartbeat_ns == 0ULL) ||
        !cq0d_source_index_valid(source)) {
        return CQ0D_CTX_ERR_INVALID_ARG;
    }

    if ((store->profile == CQ0D_PROFILE_PRODUCTION) &&
        (source == CQ0D_SOURCE_SYNTHETIC_HARNESS)) {
        cq0d_sat_inc_u32(&store->synthetic_events_rejected);
        return CQ0D_CTX_ERR_SYNTHETIC_REJECTED;
    }

    /* Strict active-session binding: reject both regressed and unactivated future sessions. */
    if ((store->active_session_id == 0ULL) || (session_id > store->active_session_id)) {
        return CQ0D_CTX_ERR_SESSION_MISMATCH;
    }
    if (session_id < store->active_session_id) {
        return CQ0D_CTX_ERR_SESSION_REGRESSION;
    }

    stream = &store->source_streams[(uint32_t)source];
    if (stream->health_state != CQ0D_STREAM_DEGRADED_GAP) {
        return CQ0D_CTX_ERR_RECOVERY_PRECONDITION;
    }

    if (recovery_epoch <= stream->recovery_epoch) {
        return CQ0D_CTX_ERR_RECOVERY_PRECONDITION;
    }

    stream->health_state = CQ0D_STREAM_RECOVERING;
    stream->consecutive_healthy_events = 0ULL;
    stream->recovery_target_events = store->stream_recovery_threshold;
    stream->recovery_epoch = recovery_epoch;
    if (heartbeat_ns > stream->last_heartbeat_ns) {
        stream->last_heartbeat_ns = heartbeat_ns;
    }

    cq0d_refresh_store_stream_incompleteness(store);
    return CQ0D_CTX_OK;
}

cq0d_context_status_t cq0d_context_recover_capacity(
    cq0d_context_store_t *store,
    uint64_t session_id)
{
    uint32_t i;

    if (!cq0d_context_store_is_valid(store)) {
        return CQ0D_CTX_ERR_CORRUPT_STORE;
    }

    if ((store->active_session_id == 0ULL) || (session_id > store->active_session_id)) {
        return CQ0D_CTX_ERR_SESSION_MISMATCH;
    }
    if (session_id < store->active_session_id) {
        return CQ0D_CTX_ERR_SESSION_REGRESSION;
    }

    if (store->active_count >= store->capacity) {
        return CQ0D_CTX_ERR_RECOVERY_PRECONDITION;
    }

    /* Truncated overflow history forbids ordinary recovery; requires epoch reconciliation. */
    if (store->overflow_history_truncated || (store->overflow_evicted_active_count > 0U)) {
        return CQ0D_CTX_ERR_RECOVERY_PRECONDITION;
    }

    for (i = 0U; i < store->overflow_count; ++i) {
        if (store->overflow_records[i].active) {
            return CQ0D_CTX_ERR_RECOVERY_PRECONDITION;
        }
    }

    store->capacity_degraded = false;
    return CQ0D_CTX_OK;
}

cq0d_context_status_t cq0d_context_reconcile_overflow_epoch(
    cq0d_context_store_t *store,
    const cq0d_overflow_reconciliation_evidence_t *evidence)
{
    uint32_t i;
    cq0d_overflow_verified_claims_t verified_claims;

    if (!cq0d_context_store_is_valid(store)) {
        return CQ0D_CTX_ERR_CORRUPT_STORE;
    }

    if ((evidence == NULL) ||
        (evidence->struct_size != (uint32_t)sizeof(*evidence)) ||
        (evidence->attestation_payload_len > CQ0D_MAX_ATTESTATION_PAYLOAD_BYTES) ||
        !cq0d_ctx_bool_valid(&evidence->inventory_complete) ||
        !cq0d_ctx_bool_valid(&evidence->untracked_lifetimes_terminated) ||
        (evidence->padding[0] != 0U) ||
        (evidence->padding[1] != 0U)) {
        return CQ0D_CTX_ERR_INVALID_ARG;
    }

    for (i = evidence->attestation_payload_len; i < CQ0D_MAX_ATTESTATION_PAYLOAD_BYTES; ++i) {
        if (evidence->attestation_payload[i] != 0U) {
            return CQ0D_CTX_ERR_INVALID_ARG;
        }
    }

    if ((store->active_session_id == 0ULL) ||
        (evidence->session_id > store->active_session_id)) {
        return CQ0D_CTX_ERR_SESSION_MISMATCH;
    }
    if (evidence->session_id < store->active_session_id) {
        return CQ0D_CTX_ERR_SESSION_REGRESSION;
    }

    if (!store->verifier_registered ||
        (store->overflow_verifier == NULL) ||
        (store->overflow_verifier_ctx == NULL)) {
        return CQ0D_CTX_ERR_VERIFIER_UNAVAILABLE;
    }

    if (evidence->verifier_kind == CQ0D_VERIFIER_MOCK_TEST) {
        if (store->profile != CQ0D_PROFILE_SYNTHETIC_TEST) {
            return CQ0D_CTX_ERR_VERIFIER_REJECTED;
        }
    } else if (evidence->verifier_kind != CQ0D_VERIFIER_SIGNED_CONTROL_PLANE) {
        return CQ0D_CTX_ERR_VERIFIER_REJECTED;
    }

    if (evidence->attestation_payload_len == 0U) {
        return CQ0D_CTX_ERR_VERIFIER_REJECTED;
    }

    if ((evidence->expected_prev_overflow_epoch != store->overflow_epoch) ||
        (evidence->new_overflow_epoch <= store->overflow_epoch) ||
        (evidence->verification_generation == 0ULL) ||
        (evidence->verification_generation <= store->last_verification_generation) ||
        (evidence->snapshot_timestamp_ns == 0ULL) ||
        (evidence->snapshot_timestamp_ns < store->latest_overflow_timestamp_ns) ||
        (evidence->expected_active_slots != store->active_count) ||
        (evidence->observed_overflow_rejections != store->overflow_rejections) ||
        !evidence->inventory_complete ||
        !evidence->untracked_lifetimes_terminated ||
        (store->active_count >= store->capacity)) {
        return CQ0D_CTX_ERR_RECOVERY_PRECONDITION;
    }

    memset(&verified_claims, 0, sizeof(verified_claims));
    verified_claims.struct_size = (uint32_t)sizeof(verified_claims);
    if (!store->overflow_verifier(evidence, store->overflow_verifier_ctx, &verified_claims)) {
        return CQ0D_CTX_ERR_VERIFIER_REJECTED;
    }

    if ((verified_claims.struct_size != (uint32_t)sizeof(verified_claims)) ||
        (verified_claims.reserved != 0U) ||
        !cq0d_ctx_bool_valid(&verified_claims.authenticated_inventory_complete) ||
        !cq0d_ctx_bool_valid(&verified_claims.authenticated_untracked_lifetimes_terminated) ||
        !cq0d_ctx_bool_valid(&verified_claims.cryptographic_signature_authenticated) ||
        (verified_claims.padding[0] != 0U) ||
        (verified_claims.padding[1] != 0U) ||
        (verified_claims.padding[2] != 0U) ||
        (verified_claims.padding[3] != 0U) ||
        (verified_claims.padding[4] != 0U) ||
        !verified_claims.cryptographic_signature_authenticated ||
        !verified_claims.authenticated_inventory_complete ||
        !verified_claims.authenticated_untracked_lifetimes_terminated ||
        (verified_claims.authenticated_session_id != store->active_session_id) ||
        (verified_claims.authenticated_prev_overflow_epoch != store->overflow_epoch) ||
        (verified_claims.authenticated_new_overflow_epoch != evidence->new_overflow_epoch) ||
        (verified_claims.authenticated_verification_generation != evidence->verification_generation) ||
        (verified_claims.authenticated_snapshot_timestamp_ns != evidence->snapshot_timestamp_ns) ||
        (verified_claims.authenticated_active_slots != store->active_count) ||
        (verified_claims.authenticated_overflow_rejections != store->overflow_rejections)) {
        return CQ0D_CTX_ERR_VERIFIER_REJECTED;
    }

    /* External verified control-plane snapshot resolves untracked overflow population. */
    memset(store->overflow_records, 0, sizeof(store->overflow_records));
    store->overflow_head = 0U;
    store->overflow_count = 0U;
    store->overflow_history_truncated = false;
    store->overflow_evicted_active_count = 0U;
    store->capacity_degraded = false;
    store->overflow_epoch = evidence->new_overflow_epoch;
    store->last_verification_generation = evidence->verification_generation;
    cq0d_sat_inc_u32(&store->overflow_reconciliation_count);
    return CQ0D_CTX_OK;
}

cq0d_context_status_t cq0d_context_rotate_replay_epoch(
    cq0d_context_store_t *store,
    uint64_t new_replay_epoch)
{
    if (!cq0d_context_store_is_valid(store)) {
        return CQ0D_CTX_ERR_CORRUPT_STORE;
    }

    if (new_replay_epoch <= store->replay_epoch) {
        return CQ0D_CTX_ERR_RECOVERY_PRECONDITION;
    }

    memset(store->replay_window, 0, sizeof(store->replay_window));
    store->replay_head = 0U;
    store->replay_count = 0U;
    store->replay_history_truncated = false;
    store->replay_epoch = new_replay_epoch;
    return CQ0D_CTX_OK;
}

const cq0d_process_context_t *cq0d_context_find_by_lifetime(
    const cq0d_context_store_t *store,
    const cq0d_process_lifetime_id_t *lifetime_id)
{
    int32_t idx;

    if (!cq0d_context_store_is_valid(store) ||
        !cq0d_lifetime_id_is_valid(lifetime_id)) {
        return NULL;
    }

    idx = cq0d_find_slot_index_by_lifetime(store, lifetime_id);
    if (idx < 0) {
        return NULL;
    }

    return &store->slots[idx];
}

cq0d_context_freshness_t cq0d_context_compute_process_freshness(
    const cq0d_context_store_t *store,
    const cq0d_process_context_t *ctx,
    uint64_t max_process_idle_ns,
    uint64_t now_ns)
{
    uint64_t idle_age_ns;

    if (!cq0d_context_store_is_valid(store) ||
        (ctx == NULL) ||
        (ctx->lifecycle_state != CQ0D_PROC_ACTIVE)) {
        return CQ0D_FRESHNESS_MISSING;
    }

    if (now_ns < ctx->last_event_at_ns) {
        return CQ0D_FRESHNESS_STALE;
    }

    if (max_process_idle_ns > 0ULL) {
        idle_age_ns = now_ns - ctx->last_event_at_ns;
        if (idle_age_ns > max_process_idle_ns) {
            return CQ0D_FRESHNESS_STALE;
        }
    }

    return CQ0D_FRESHNESS_FRESH;
}

cq0d_context_freshness_t cq0d_context_compute_agent_freshness(
    const cq0d_context_store_t *store,
    uint64_t now_ns)
{
    if (!cq0d_context_store_is_valid(store) ||
        (store->active_session_id == 0ULL) ||
        (store->agent_last_heartbeat_ns == 0ULL) ||
        (store->agent_heartbeat_session_id != store->active_session_id)) {
        return CQ0D_FRESHNESS_MISSING;
    }

    if (now_ns < store->agent_last_heartbeat_ns) {
        return CQ0D_FRESHNESS_STALE;
    }

    if ((now_ns - store->agent_last_heartbeat_ns) > store->collector_stale_threshold_ns) {
        return CQ0D_FRESHNESS_STALE;
    }

    return CQ0D_FRESHNESS_FRESH;
}

cq0d_context_freshness_t cq0d_context_compute_source_freshness(
    const cq0d_context_store_t *store,
    cq0d_event_source_t source,
    uint64_t now_ns)
{
    uint64_t src_hb;

    if (!cq0d_context_store_is_valid(store) || !cq0d_source_index_valid(source)) {
        return CQ0D_FRESHNESS_MISSING;
    }

    src_hb = store->source_streams[(uint32_t)source].last_heartbeat_ns;
    if (src_hb == 0ULL) {
        return CQ0D_FRESHNESS_MISSING;
    }

    if (now_ns < src_hb) {
        return CQ0D_FRESHNESS_STALE;
    }

    if ((now_ns - src_hb) > store->collector_stale_threshold_ns) {
        return CQ0D_FRESHNESS_STALE;
    }

    return CQ0D_FRESHNESS_FRESH;
}

cq0d_context_freshness_t cq0d_context_compute_collector_freshness(
    const cq0d_context_store_t *store,
    cq0d_event_source_t source,
    uint64_t now_ns)
{
    cq0d_context_freshness_t agent_f = cq0d_context_compute_agent_freshness(store, now_ns);

    if (agent_f != CQ0D_FRESHNESS_FRESH) {
        return agent_f;
    }

    if (!cq0d_source_index_valid(source)) {
        return CQ0D_FRESHNESS_FRESH;
    }

    return cq0d_context_compute_source_freshness(store, source, now_ns);
}

cq0d_context_freshness_t cq0d_context_compute_stream_freshness(
    const cq0d_context_store_t *store,
    const cq0d_event_t *event,
    uint64_t now_ns)
{
    uint64_t delay_ns;

    if (!cq0d_context_store_is_valid(store) || (event == NULL)) {
        return CQ0D_FRESHNESS_MISSING;
    }

    if (now_ns < event->timestamp_ns) {
        return CQ0D_FRESHNESS_STALE;
    }

    if (store->max_event_delay_ns > 0ULL) {
        delay_ns = now_ns - event->timestamp_ns;
        if (delay_ns > store->max_event_delay_ns) {
            return CQ0D_FRESHNESS_STALE;
        }
    }

    return CQ0D_FRESHNESS_FRESH;
}

cq0d_context_freshness_t cq0d_context_compute_freshness(
    const cq0d_context_store_t *store,
    const cq0d_process_context_t *ctx,
    uint64_t now_ns)
{
    cq0d_context_freshness_t proc_fresh =
        cq0d_context_compute_process_freshness(store, ctx, 0ULL, now_ns);

    if (proc_fresh != CQ0D_FRESHNESS_FRESH) {
        return proc_fresh;
    }

    return cq0d_context_compute_agent_freshness(store, now_ns);
}

static cq0d_context_status_t cq0d_validate_source_ordering(
    cq0d_context_store_t *store,
    const cq0d_event_t *event,
    bool *out_gap_detected,
    uint64_t *out_missed_delta)
{
    const cq0d_source_stream_state_t *stream = &store->source_streams[(uint32_t)event->source];
    uint64_t expected_seq;

    *out_gap_detected = false;
    *out_missed_delta = 0ULL;

    if (!stream->initialized) {
        expected_seq = 1ULL;
        if (event->monotonic_seq > expected_seq) {
            *out_gap_detected = true;
            *out_missed_delta = event->monotonic_seq - expected_seq;
        }
        return CQ0D_CTX_OK;
    }

    if (event->monotonic_seq == stream->last_monotonic_seq) {
        cq0d_sat_inc_u32(&store->duplicate_events_rejected);
        return CQ0D_CTX_ERR_DUPLICATE_EVENT;
    }

    if (event->monotonic_seq < stream->last_monotonic_seq) {
        cq0d_sat_inc_u32(&store->out_of_order_events_rejected);
        return CQ0D_CTX_ERR_OUT_OF_ORDER_SEQUENCE;
    }

    if (event->timestamp_ns < stream->last_timestamp_ns) {
        cq0d_sat_inc_u32(&store->out_of_order_events_rejected);
        return CQ0D_CTX_ERR_TIMESTAMP_REGRESSION;
    }

    expected_seq = stream->last_monotonic_seq + 1ULL;
    if (event->monotonic_seq > expected_seq) {
        *out_gap_detected = true;
        *out_missed_delta = event->monotonic_seq - expected_seq;
    }

    return CQ0D_CTX_OK;
}

static void cq0d_commit_transport_receipt(
    cq0d_context_store_t *store,
    const cq0d_event_t *event,
    bool gap_detected,
    uint64_t missed_delta)
{
    cq0d_source_stream_state_t *stream = &store->source_streams[(uint32_t)event->source];
    bool event_loss_flagged = cq0d_event_has_telemetry_loss_flags(event);

    stream->initialized = true;
    stream->last_monotonic_seq = event->monotonic_seq;
    stream->last_timestamp_ns = event->timestamp_ns;
    /* Updates ONLY the emitting source stream heartbeat; independent from Agent heartbeat. */
    if (event->timestamp_ns > stream->last_heartbeat_ns) {
        stream->last_heartbeat_ns = event->timestamp_ns;
    }

    cq0d_sat_add_u64(&stream->accepted_count, 1ULL);
    cq0d_sat_add_u64(&store->stream_received_events, 1ULL);
    cq0d_record_replay_entry(store, event);

    if (gap_detected) {
        stream->health_state = CQ0D_STREAM_DEGRADED_GAP;
        stream->has_unexplained_gap = true;
        stream->historical_gap_recorded = true;
        stream->consecutive_healthy_events = 0ULL;
        cq0d_sat_add_u64(&stream->historical_gap_events, 1ULL);
        cq0d_sat_add_u64(&stream->missed_seq_count, missed_delta);
        cq0d_sat_inc_u32(&store->sequence_gap_events);
        cq0d_sat_add_u64(&store->total_missed_sequences, missed_delta);
        cq0d_mark_active_processes_incomplete(store, CQ0D_INCOMPLETE_SEQUENCE_GAP);
    } else if (event_loss_flagged) {
        if (stream->health_state == CQ0D_STREAM_RECOVERING) {
            stream->consecutive_healthy_events = 0ULL;
        }
    } else {
        if (stream->health_state == CQ0D_STREAM_UNINITIALIZED) {
            stream->health_state = CQ0D_STREAM_HEALTHY;
        } else if (stream->health_state == CQ0D_STREAM_RECOVERING) {
            stream->consecutive_healthy_events += 1ULL;
            if ((stream->recovery_target_events >= 2U) &&
                (stream->consecutive_healthy_events >= stream->recovery_target_events) &&
                (stream->last_heartbeat_ns > 0ULL)) {
                stream->health_state = CQ0D_STREAM_HEALTHY;
                stream->has_unexplained_gap = false;
            }
        }
    }

    cq0d_refresh_store_stream_incompleteness(store);
}

static cq0d_context_status_t cq0d_mutate_process_create(
    cq0d_context_store_t *store,
    const cq0d_event_t *event,
    uint64_t expected_policy_generation,
    cq0d_process_context_t *out_snapshot)
{
    uint32_t i;
    int32_t free_idx = -1;
    int32_t parent_idx = -1;
    cq0d_lineage_status_t resolved_lineage;
    cq0d_process_context_t *slot;

    if (cq0d_is_exited_tombstone(store, &event->process_id)) {
        return CQ0D_CTX_ERR_ALREADY_EXITED;
    }

    if (cq0d_find_slot_index_by_lifetime(store, &event->process_id) >= 0) {
        return CQ0D_CTX_ERR_ALREADY_EXISTS;
    }

    if (cq0d_find_slot_index_by_pid_only(store, event->process_id.pid) >= 0) {
        cq0d_sat_inc_u32(&store->pid_reuse_conflicts);
        return CQ0D_CTX_ERR_PID_REUSE_CONFLICT;
    }

    for (i = 0U; i < store->capacity; ++i) {
        if (store->slots[i].lifecycle_state == CQ0D_PROC_FREE) {
            free_idx = (int32_t)i;
            break;
        }
    }

    if (free_idx < 0) {
        cq0d_record_overflow_event(
            store,
            &event->process_id,
            event->event_id,
            event->timestamp_ns,
            event->source);
        return CQ0D_CTX_ERR_CAPACITY_EXHAUSTED;
    }

    if (event->parent_presence == CQ0D_PRESENCE_PRESENT) {
        parent_idx = cq0d_find_slot_index_by_lifetime(store, &event->parent_id);
        if (parent_idx >= 0) {
            if (store->slots[parent_idx].child_process_count == UINT32_MAX) {
                return CQ0D_CTX_ERR_COUNTER_OVERFLOW;
            }
            resolved_lineage = CQ0D_LINEAGE_PARENT_LINKED;
        } else if (cq0d_is_exited_tombstone(store, &event->parent_id)) {
            resolved_lineage = CQ0D_LINEAGE_PARENT_EXITED;
        } else if (cq0d_context_is_lifetime_overflow_rejected(store, &event->parent_id)) {
            resolved_lineage = CQ0D_LINEAGE_PARENT_OVERFLOW_LOST;
        } else {
            resolved_lineage = CQ0D_LINEAGE_PARENT_CONTEXT_UNAVAILABLE;
        }
    } else if (event->parent_presence == CQ0D_PRESENCE_MISSING) {
        resolved_lineage = CQ0D_LINEAGE_ROOT_PROCESS;
    } else {
        resolved_lineage = CQ0D_LINEAGE_PARENT_UNKNOWN_OR_UNSUPPORTED;
    }

    slot = &store->slots[free_idx];
    memset(slot, 0, sizeof(*slot));
    slot->identity = event->process_id;
    slot->parent_presence = event->parent_presence;
    if (event->parent_presence == CQ0D_PRESENCE_PRESENT) {
        slot->parent_identity = event->parent_id;
    }
    slot->lineage_status = resolved_lineage;
    slot->lifecycle_state = CQ0D_PROC_ACTIVE;
    slot->primary_signer_trust =
        (event->image.metadata_presence == CQ0D_PRESENCE_PRESENT)
            ? event->image.signer_trust
            : CQ0D_SIGNER_UNKNOWN;
    slot->created_at_ns = event->timestamp_ns;
    slot->last_event_at_ns = event->timestamp_ns;
    slot->last_monotonic_seq = event->monotonic_seq;
    slot->inherited_evidence_flags = event->evidence_flags;
    slot->observed_coverage_flags = event->coverage_flags;
    slot->state_generation = 1ULL;
    slot->policy_generation = expected_policy_generation;
    slot->model_generation = 0ULL;
    cq0d_append_evidence_ref(slot, event->event_id);

    if (cq0d_event_has_telemetry_loss_flags(event)) {
        slot->telemetry_incomplete = true;
        slot->incomplete_reason_flags |= CQ0D_INCOMPLETE_TELEMETRY_FLAG;
        cq0d_sat_inc_u32(&slot->telemetry_gap_count);
    }
    if (store->stream_telemetry_incomplete) {
        slot->telemetry_incomplete = true;
        slot->incomplete_reason_flags |= CQ0D_INCOMPLETE_SEQUENCE_GAP;
        cq0d_sat_inc_u32(&slot->telemetry_gap_count);
    }
    if (store->capacity_degraded) {
        slot->telemetry_incomplete = true;
        slot->incomplete_reason_flags |= CQ0D_INCOMPLETE_CAPACITY_OVERFLOW;
        cq0d_sat_inc_u32(&slot->telemetry_gap_count);
    }
    if ((resolved_lineage == CQ0D_LINEAGE_PARENT_EXITED) ||
        (resolved_lineage == CQ0D_LINEAGE_PARENT_CONTEXT_UNAVAILABLE) ||
        (resolved_lineage == CQ0D_LINEAGE_PARENT_OVERFLOW_LOST) ||
        (resolved_lineage == CQ0D_LINEAGE_PARENT_UNKNOWN_OR_UNSUPPORTED)) {
        slot->telemetry_incomplete = true;
        slot->incomplete_reason_flags |= CQ0D_INCOMPLETE_PARENT_LINEAGE;
        if (resolved_lineage == CQ0D_LINEAGE_PARENT_OVERFLOW_LOST) {
            slot->incomplete_reason_flags |= CQ0D_INCOMPLETE_CAPACITY_OVERFLOW;
        }
        cq0d_sat_inc_u32(&slot->telemetry_gap_count);
    }

    if (parent_idx >= 0) {
        store->slots[parent_idx].child_process_count += 1U;
    }

    store->active_count += 1U;
    if (out_snapshot != NULL) {
        *out_snapshot = *slot;
    }

    return CQ0D_CTX_OK;
}

static cq0d_context_status_t cq0d_mutate_existing_process(
    cq0d_context_store_t *store,
    const cq0d_event_t *event,
    cq0d_process_context_t *out_snapshot)
{
    int32_t slot_idx;
    cq0d_process_context_t *ctx;
    cq0d_process_context_t temp_ctx;

    if (cq0d_is_exited_tombstone(store, &event->process_id)) {
        cq0d_sat_inc_u32(&store->missing_context_events);
        return CQ0D_CTX_ERR_ALREADY_EXITED;
    }

    slot_idx = cq0d_find_slot_index_by_lifetime(store, &event->process_id);
    if (slot_idx < 0) {
        cq0d_sat_inc_u32(&store->missing_context_events);
        if (cq0d_context_is_lifetime_overflow_rejected(store, &event->process_id)) {
            cq0d_sat_add_u64(&store->overflow_untracked_events, 1ULL);
            if (event->type == CQ0D_EVENT_PROCESS_EXIT) {
                cq0d_retire_overflow_lifetime_if_present(store, &event->process_id);
                cq0d_record_exited_tombstone(store, &event->process_id);
            }
        }
        if (cq0d_find_slot_index_by_pid_only(store, event->process_id.pid) >= 0) {
            cq0d_sat_inc_u32(&store->pid_reuse_conflicts);
            return CQ0D_CTX_ERR_PID_REUSE_CONFLICT;
        }
        return CQ0D_CTX_ERR_NOT_FOUND;
    }

    ctx = &store->slots[slot_idx];
    if ((event->parent_presence == CQ0D_PRESENCE_PRESENT) &&
        ((ctx->parent_presence != CQ0D_PRESENCE_PRESENT) ||
         !cq0d_lifetime_id_equals(&event->parent_id, &ctx->parent_identity))) {
        return CQ0D_CTX_ERR_PARENT_MISMATCH;
    }

    temp_ctx = *ctx;

    if (!cq0d_checked_inc_u64(&temp_ctx.state_generation)) {
        return CQ0D_CTX_ERR_COUNTER_OVERFLOW;
    }

    switch (event->type) {
    case CQ0D_EVENT_IMAGE_MAP:
        if (!cq0d_checked_inc_u32(&temp_ctx.image_map_count)) {
            return CQ0D_CTX_ERR_COUNTER_OVERFLOW;
        }
        if (event->image.is_primary_image) {
            temp_ctx.primary_signer_trust = event->image.signer_trust;
        }
        break;

    case CQ0D_EVENT_RESOURCE_OPEN:
        if (!cq0d_checked_inc_u32(&temp_ctx.protected_open_count)) {
            return CQ0D_CTX_ERR_COUNTER_OVERFLOW;
        }
        break;

    case CQ0D_EVENT_RESOURCE_READ_SUCCESS:
        if (!cq0d_checked_inc_u32(&temp_ctx.protected_read_success_count)) {
            return CQ0D_CTX_ERR_COUNTER_OVERFLOW;
        }
        temp_ctx.last_protected_read_ns = event->timestamp_ns;
        if (temp_ctx.taint_origin_event_id == 0ULL) {
            temp_ctx.taint_origin_event_id = event->event_id;
        }
        if (cq0d_taint_rank(event->resource.resource_class) >
            cq0d_taint_rank(temp_ctx.highest_taint_class)) {
            temp_ctx.highest_taint_class = event->resource.resource_class;
        }
        break;

    case CQ0D_EVENT_CONNECTION_ATTEMPT:
        if (!cq0d_checked_inc_u32(&temp_ctx.network_attempt_count)) {
            return CQ0D_CTX_ERR_COUNTER_OVERFLOW;
        }
        break;

    case CQ0D_EVENT_CONNECTION_AUTHORIZED:
        if (!cq0d_checked_inc_u32(&temp_ctx.network_authorized_count)) {
            return CQ0D_CTX_ERR_COUNTER_OVERFLOW;
        }
        break;

    case CQ0D_EVENT_CONNECTION_BLOCKED:
        if (!cq0d_checked_inc_u32(&temp_ctx.network_blocked_count)) {
            return CQ0D_CTX_ERR_COUNTER_OVERFLOW;
        }
        break;

    case CQ0D_EVENT_PROCESS_EXIT:
        temp_ctx.lifecycle_state = CQ0D_PROC_EXITING;
        break;

    default:
        return CQ0D_CTX_ERR_INVALID_EVENT;
    }

    temp_ctx.last_event_at_ns = event->timestamp_ns;
    temp_ctx.last_monotonic_seq = event->monotonic_seq;
    temp_ctx.inherited_evidence_flags |= event->evidence_flags;
    temp_ctx.observed_coverage_flags |= event->coverage_flags;
    cq0d_append_evidence_ref(&temp_ctx, event->event_id);

    if (cq0d_event_has_telemetry_loss_flags(event)) {
        if (!cq0d_checked_inc_u32(&temp_ctx.telemetry_gap_count)) {
            return CQ0D_CTX_ERR_COUNTER_OVERFLOW;
        }
        temp_ctx.telemetry_incomplete = true;
        temp_ctx.incomplete_reason_flags |= CQ0D_INCOMPLETE_TELEMETRY_FLAG;
    }

    if (event->type == CQ0D_EVENT_PROCESS_EXIT) {
        if (out_snapshot != NULL) {
            *out_snapshot = temp_ctx;
        }
        cq0d_record_exited_tombstone(store, &ctx->identity);
        memset(ctx, 0, sizeof(*ctx));
        if (store->active_count > 0U) {
            store->active_count -= 1U;
        }
        return CQ0D_CTX_OK;
    }

    *ctx = temp_ctx;
    if (out_snapshot != NULL) {
        *out_snapshot = *ctx;
    }

    return CQ0D_CTX_OK;
}

cq0d_context_status_t cq0d_context_ingest_event_ex(
    cq0d_context_store_t *store,
    const cq0d_event_t *event,
    uint64_t expected_policy_generation,
    cq0d_ingest_receipt_t *out_receipt,
    cq0d_process_context_t *out_snapshot)
{
    cq0d_ingest_receipt_t receipt;
    cq0d_event_status_t ev_status;
    cq0d_context_status_t seq_status;
    cq0d_context_status_t ctx_status;
    bool gap_detected = false;
    uint64_t missed_delta = 0ULL;

    memset(&receipt, 0, sizeof(receipt));
    receipt.struct_size = (uint32_t)sizeof(receipt);

    if (!cq0d_context_store_is_valid(store)) {
        receipt.context_status = CQ0D_CTX_ERR_CORRUPT_STORE;
        if (out_receipt != NULL) {
            *out_receipt = receipt;
        }
        return CQ0D_CTX_ERR_CORRUPT_STORE;
    }

    if ((event == NULL) || (expected_policy_generation == 0ULL)) {
        receipt.context_status = CQ0D_CTX_ERR_INVALID_ARG;
        if (out_receipt != NULL) {
            *out_receipt = receipt;
        }
        return CQ0D_CTX_ERR_INVALID_ARG;
    }

    if (store->active_policy_generation != expected_policy_generation) {
        receipt.context_status = CQ0D_CTX_ERR_POLICY_GENERATION_MISMATCH;
        if (out_receipt != NULL) {
            *out_receipt = receipt;
        }
        return CQ0D_CTX_ERR_POLICY_GENERATION_MISMATCH;
    }

    ev_status = cq0d_event_validate_with_profile(event, store->profile);
    if (ev_status == CQ0D_EVENT_ERR_SYNTHETIC_IN_PRODUCTION) {
        cq0d_sat_inc_u32(&store->synthetic_events_rejected);
        receipt.context_status = CQ0D_CTX_ERR_SYNTHETIC_REJECTED;
        if (out_receipt != NULL) {
            *out_receipt = receipt;
        }
        return CQ0D_CTX_ERR_SYNTHETIC_REJECTED;
    }
    if (ev_status != CQ0D_EVENT_OK) {
        receipt.context_status = CQ0D_CTX_ERR_INVALID_EVENT;
        if (out_receipt != NULL) {
            *out_receipt = receipt;
        }
        return CQ0D_CTX_ERR_INVALID_EVENT;
    }

    receipt.syntax_valid = true;

    if (store->active_session_id == 0ULL) {
        store->active_session_id = event->session_id;
    } else if (event->session_id < store->active_session_id) {
        cq0d_sat_inc_u32(&store->out_of_order_events_rejected);
        receipt.context_status = CQ0D_CTX_ERR_SESSION_REGRESSION;
        if (out_receipt != NULL) {
            *out_receipt = receipt;
        }
        return CQ0D_CTX_ERR_SESSION_REGRESSION;
    } else if (event->session_id > store->active_session_id) {
        cq0d_handle_session_transition(store, event->session_id);
    }

    if (cq0d_is_event_replayed(store, event)) {
        cq0d_sat_inc_u32(&store->duplicate_events_rejected);
        receipt.context_status = CQ0D_CTX_ERR_DUPLICATE_EVENT;
        if (out_receipt != NULL) {
            *out_receipt = receipt;
        }
        return CQ0D_CTX_ERR_DUPLICATE_EVENT;
    }

    seq_status = cq0d_validate_source_ordering(store, event, &gap_detected, &missed_delta);
    if (seq_status != CQ0D_CTX_OK) {
        receipt.context_status = seq_status;
        if (out_receipt != NULL) {
            *out_receipt = receipt;
        }
        return seq_status;
    }

    cq0d_commit_transport_receipt(store, event, gap_detected, missed_delta);
    receipt.sequence_accepted = true;
    receipt.replay_recorded = true;
    receipt.gap_detected = gap_detected;
    receipt.missed_sequences = missed_delta;

    if (event->type == CQ0D_EVENT_PROCESS_CREATE) {
        ctx_status = cq0d_mutate_process_create(
            store,
            event,
            expected_policy_generation,
            out_snapshot);
    } else {
        ctx_status = cq0d_mutate_existing_process(store, event, out_snapshot);
    }

    if (ctx_status != CQ0D_CTX_OK) {
        cq0d_sat_inc_u32(&store->context_mutation_failures);
        cq0d_sat_add_u64(&store->source_streams[(uint32_t)event->source].context_failure_count, 1ULL);
        receipt.context_updated = false;
        receipt.context_status = ctx_status;
    } else {
        receipt.context_updated = true;
        receipt.context_status = CQ0D_CTX_OK;
    }

    if (out_receipt != NULL) {
        *out_receipt = receipt;
    }

    return ctx_status;
}

cq0d_context_status_t cq0d_context_ingest_event(
    cq0d_context_store_t *store,
    const cq0d_event_t *event,
    uint64_t expected_policy_generation,
    cq0d_process_context_t *out_snapshot)
{
    return cq0d_context_ingest_event_ex(
        store,
        event,
        expected_policy_generation,
        NULL,
        out_snapshot);
}
