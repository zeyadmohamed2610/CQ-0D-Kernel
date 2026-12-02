#include "cq0d_context.h"

#include <string.h>

static void cq0d_sat_inc_u32(uint32_t *counter)
{
    if (*counter < UINT32_MAX) {
        *counter += 1U;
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

bool cq0d_context_store_is_valid(const cq0d_context_store_t *store)
{
    uint32_t i;
    uint32_t counted_active = 0U;

    if (store == NULL) {
        return false;
    }

    if ((store->struct_size != (uint32_t)sizeof(*store)) ||
        (store->capacity != CQ0D_MAX_PROCESS_CONTEXTS) ||
        ((store->profile != CQ0D_PROFILE_PRODUCTION) &&
         (store->profile != CQ0D_PROFILE_SYNTHETIC_TEST)) ||
        (store->active_count > CQ0D_MAX_PROCESS_CONTEXTS) ||
        (store->tombstone_head >= CQ0D_EXITED_TOMBSTONE_CAPACITY) ||
        (store->tombstone_count > CQ0D_EXITED_TOMBSTONE_CAPACITY) ||
        (store->replay_head >= CQ0D_REPLAY_WINDOW_CAPACITY) ||
        (store->replay_count > CQ0D_REPLAY_WINDOW_CAPACITY) ||
        (store->collector_stale_threshold_ns == 0ULL)) {
        return false;
    }

    for (i = 0U; i < CQ0D_MAX_PROCESS_CONTEXTS; ++i) {
        const cq0d_process_context_t *slot = &store->slots[i];

        if ((slot->lifecycle_state < CQ0D_PROC_FREE) ||
            (slot->lifecycle_state > CQ0D_PROC_EXITING) ||
            (slot->evidence_ref_count > CQ0D_MAX_EVIDENCE_REFS)) {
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
    store->exited_tombstones[store->tombstone_head] = *lifetime_id;
    store->tombstone_head = (store->tombstone_head + 1U) % CQ0D_EXITED_TOMBSTONE_CAPACITY;
    if (store->tombstone_count < CQ0D_EXITED_TOMBSTONE_CAPACITY) {
        store->tombstone_count += 1U;
    }
}

static bool cq0d_is_event_replayed(
    const cq0d_context_store_t *store,
    const cq0d_event_t *event)
{
    uint32_t i;

    for (i = 0U; i < store->replay_count; ++i) {
        const cq0d_replay_entry_t *entry = &store->replay_window[i];
        if ((entry->session_id == event->session_id) &&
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
        if (store->replay_window_evictions < UINT64_MAX) {
            store->replay_window_evictions += 1ULL;
        }
    } else {
        store->replay_count += 1U;
    }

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

static bool cq0d_event_indicates_incomplete_telemetry(const cq0d_event_t *event)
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
    store->active_policy_generation = policy_generation;
    store->collector_stale_threshold_ns = collector_stale_threshold_ns;
    store->max_event_delay_ns = max_event_delay_ns;
    return CQ0D_CTX_OK;
}

cq0d_context_status_t cq0d_context_record_collector_heartbeat(
    cq0d_context_store_t *store,
    cq0d_event_source_t source,
    uint64_t session_id,
    uint64_t heartbeat_ns)
{
    if (!cq0d_context_store_is_valid(store)) {
        return CQ0D_CTX_ERR_CORRUPT_STORE;
    }

    if ((session_id == 0ULL) || (heartbeat_ns == 0ULL) ||
        !cq0d_source_index_valid(source)) {
        return CQ0D_CTX_ERR_INVALID_ARG;
    }

    if ((store->active_session_id != 0ULL) && (session_id < store->active_session_id)) {
        return CQ0D_CTX_ERR_SESSION_REGRESSION;
    }

    if (heartbeat_ns >= store->collector_last_heartbeat_ns) {
        store->collector_last_heartbeat_ns = heartbeat_ns;
    }

    if (heartbeat_ns >= store->source_streams[(uint32_t)source].last_heartbeat_ns) {
        store->source_streams[(uint32_t)source].last_heartbeat_ns = heartbeat_ns;
    }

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

    /* Idle active processes remain valid unless policy explicitly expires idle time. */
    if (max_process_idle_ns > 0ULL) {
        idle_age_ns = now_ns - ctx->last_event_at_ns;
        if (idle_age_ns > max_process_idle_ns) {
            return CQ0D_FRESHNESS_STALE;
        }
    }

    return CQ0D_FRESHNESS_FRESH;
}

cq0d_context_freshness_t cq0d_context_compute_collector_freshness(
    const cq0d_context_store_t *store,
    cq0d_event_source_t source,
    uint64_t now_ns)
{
    uint64_t ref_hb_ns;

    if (!cq0d_context_store_is_valid(store)) {
        return CQ0D_FRESHNESS_MISSING;
    }

    if (cq0d_source_index_valid(source) &&
        (store->source_streams[(uint32_t)source].last_heartbeat_ns > 0ULL)) {
        ref_hb_ns = store->source_streams[(uint32_t)source].last_heartbeat_ns;
        if (store->collector_last_heartbeat_ns > ref_hb_ns) {
            ref_hb_ns = store->collector_last_heartbeat_ns;
        }
    } else {
        ref_hb_ns = store->collector_last_heartbeat_ns;
    }

    if (ref_hb_ns == 0ULL) {
        return CQ0D_FRESHNESS_MISSING;
    }

    if (now_ns < ref_hb_ns) {
        return CQ0D_FRESHNESS_STALE;
    }

    if ((now_ns - ref_hb_ns) > store->collector_stale_threshold_ns) {
        return CQ0D_FRESHNESS_STALE;
    }

    return CQ0D_FRESHNESS_FRESH;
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
    cq0d_context_freshness_t collector_fresh;

    if (proc_fresh != CQ0D_FRESHNESS_FRESH) {
        return proc_fresh;
    }

    collector_fresh = cq0d_context_compute_collector_freshness(store, CQ0D_SOURCE_UNKNOWN, now_ns);
    if (collector_fresh != CQ0D_FRESHNESS_FRESH) {
        return collector_fresh;
    }

    return CQ0D_FRESHNESS_FRESH;
}

static void cq0d_handle_session_transition(
    cq0d_context_store_t *store,
    uint64_t new_session_id)
{
    uint32_t i;

    memset(store->source_streams, 0, sizeof(store->source_streams));
    store->active_session_id = new_session_id;
    cq0d_sat_inc_u32(&store->session_restart_count);
    store->stream_telemetry_incomplete = true;

    for (i = 0U; i < store->capacity; ++i) {
        if (store->slots[i].lifecycle_state == CQ0D_PROC_ACTIVE) {
            store->slots[i].telemetry_incomplete = true;
            cq0d_sat_inc_u32(&store->slots[i].telemetry_gap_count);
        }
    }
}

static cq0d_context_status_t cq0d_advance_source_stream(
    cq0d_context_store_t *store,
    const cq0d_event_t *event,
    bool *out_gap_detected,
    uint64_t *out_missed_delta)
{
    cq0d_source_stream_state_t *stream = &store->source_streams[(uint32_t)event->source];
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

static void cq0d_commit_source_stream(
    cq0d_context_store_t *store,
    const cq0d_event_t *event,
    bool gap_detected,
    uint64_t missed_delta)
{
    cq0d_source_stream_state_t *stream = &store->source_streams[(uint32_t)event->source];

    stream->initialized = true;
    stream->last_monotonic_seq = event->monotonic_seq;
    stream->last_timestamp_ns = event->timestamp_ns;
    stream->last_heartbeat_ns = event->timestamp_ns;
    if (stream->accepted_count < UINT64_MAX) {
        stream->accepted_count += 1ULL;
    }

    if (gap_detected) {
        stream->has_unexplained_gap = true;
        if (UINT64_MAX - stream->missed_seq_count >= missed_delta) {
            stream->missed_seq_count += missed_delta;
        } else {
            stream->missed_seq_count = UINT64_MAX;
        }
        cq0d_sat_inc_u32(&store->sequence_gap_events);
        if (UINT64_MAX - store->total_missed_sequences >= missed_delta) {
            store->total_missed_sequences += missed_delta;
        } else {
            store->total_missed_sequences = UINT64_MAX;
        }
        store->stream_telemetry_incomplete = true;
    }

    if (event->timestamp_ns > store->collector_last_heartbeat_ns) {
        store->collector_last_heartbeat_ns = event->timestamp_ns;
    }

    cq0d_record_replay_entry(store, event);
}

static cq0d_context_status_t cq0d_handle_process_create(
    cq0d_context_store_t *store,
    const cq0d_event_t *event,
    uint64_t expected_policy_generation,
    bool gap_detected,
    uint64_t missed_delta,
    cq0d_process_context_t *out_snapshot)
{
    uint32_t i;
    int32_t free_idx = -1;
    int32_t parent_idx = -1;
    cq0d_process_context_t *slot;

    if (cq0d_is_exited_tombstone(store, &event->process_id)) {
        return CQ0D_CTX_ERR_ALREADY_EXITED;
    }

    if (cq0d_find_slot_index_by_lifetime(store, &event->process_id) >= 0) {
        cq0d_sat_inc_u32(&store->duplicate_events_rejected);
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
        cq0d_sat_inc_u32(&store->overflow_rejections);
        return CQ0D_CTX_ERR_CAPACITY_EXHAUSTED;
    }

    if (event->parent_presence == CQ0D_PRESENCE_PRESENT) {
        parent_idx = cq0d_find_slot_index_by_lifetime(store, &event->parent_id);
        if ((parent_idx >= 0) &&
            (store->slots[parent_idx].child_process_count == UINT32_MAX)) {
            return CQ0D_CTX_ERR_COUNTER_OVERFLOW;
        }
    }

    slot = &store->slots[free_idx];
    memset(slot, 0, sizeof(*slot));
    slot->identity = event->process_id;
    slot->parent_presence = event->parent_presence;
    if (event->parent_presence == CQ0D_PRESENCE_PRESENT) {
        slot->parent_identity = event->parent_id;
    }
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

    if (cq0d_event_indicates_incomplete_telemetry(event) || gap_detected) {
        slot->telemetry_incomplete = true;
        slot->telemetry_gap_count = 1U;
    }

    if (parent_idx >= 0) {
        store->slots[parent_idx].child_process_count += 1U;
    }

    store->active_count += 1U;
    cq0d_commit_source_stream(store, event, gap_detected, missed_delta);

    if (out_snapshot != NULL) {
        *out_snapshot = *slot;
    }

    return CQ0D_CTX_OK;
}

cq0d_context_status_t cq0d_context_ingest_event(
    cq0d_context_store_t *store,
    const cq0d_event_t *event,
    uint64_t expected_policy_generation,
    cq0d_process_context_t *out_snapshot)
{
    int32_t slot_idx;
    cq0d_process_context_t *ctx;
    cq0d_process_context_t temp_ctx;
    cq0d_event_status_t ev_status;
    cq0d_context_status_t seq_status;
    bool gap_detected = false;
    uint64_t missed_delta = 0ULL;

    if (!cq0d_context_store_is_valid(store)) {
        return CQ0D_CTX_ERR_CORRUPT_STORE;
    }

    if ((event == NULL) || (expected_policy_generation == 0ULL)) {
        return CQ0D_CTX_ERR_INVALID_ARG;
    }

    if (store->active_policy_generation != expected_policy_generation) {
        return CQ0D_CTX_ERR_POLICY_GENERATION_MISMATCH;
    }

    ev_status = cq0d_event_validate_with_profile(event, store->profile);
    if (ev_status == CQ0D_EVENT_ERR_SYNTHETIC_IN_PRODUCTION) {
        cq0d_sat_inc_u32(&store->synthetic_events_rejected);
        return CQ0D_CTX_ERR_SYNTHETIC_REJECTED;
    }
    if (ev_status != CQ0D_EVENT_OK) {
        return CQ0D_CTX_ERR_INVALID_EVENT;
    }

    /* Enforce monotonic collector session lifecycle. */
    if (store->active_session_id == 0ULL) {
        store->active_session_id = event->session_id;
    } else if (event->session_id < store->active_session_id) {
        cq0d_sat_inc_u32(&store->out_of_order_events_rejected);
        return CQ0D_CTX_ERR_SESSION_REGRESSION;
    } else if (event->session_id > store->active_session_id) {
        cq0d_handle_session_transition(store, event->session_id);
    }

    /* Bounded deduplication checks (session_id, source, event_id) even if seq differs. */
    if (cq0d_is_event_replayed(store, event)) {
        cq0d_sat_inc_u32(&store->duplicate_events_rejected);
        return CQ0D_CTX_ERR_DUPLICATE_EVENT;
    }

    seq_status = cq0d_advance_source_stream(store, event, &gap_detected, &missed_delta);
    if (seq_status != CQ0D_CTX_OK) {
        return seq_status;
    }

    if (event->type == CQ0D_EVENT_PROCESS_CREATE) {
        return cq0d_handle_process_create(
            store,
            event,
            expected_policy_generation,
            gap_detected,
            missed_delta,
            out_snapshot);
    }

    if (cq0d_is_exited_tombstone(store, &event->process_id)) {
        cq0d_sat_inc_u32(&store->missing_context_events);
        return CQ0D_CTX_ERR_ALREADY_EXITED;
    }

    slot_idx = cq0d_find_slot_index_by_lifetime(store, &event->process_id);
    if (slot_idx < 0) {
        cq0d_sat_inc_u32(&store->missing_context_events);
        if (cq0d_find_slot_index_by_pid_only(store, event->process_id.pid) >= 0) {
            cq0d_sat_inc_u32(&store->pid_reuse_conflicts);
            return CQ0D_CTX_ERR_PID_REUSE_CONFLICT;
        }
        return CQ0D_CTX_ERR_NOT_FOUND;
    }

    ctx = &store->slots[slot_idx];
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

    if (cq0d_event_indicates_incomplete_telemetry(event) || gap_detected) {
        if (!cq0d_checked_inc_u32(&temp_ctx.telemetry_gap_count)) {
            return CQ0D_CTX_ERR_COUNTER_OVERFLOW;
        }
        temp_ctx.telemetry_incomplete = true;
    }

    cq0d_commit_source_stream(store, event, gap_detected, missed_delta);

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
