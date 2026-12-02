#include "cq0d_event.h"

static bool cq0d_bool_byte_valid(const bool *flag)
{
    const uint8_t raw = *((const uint8_t *)flag);
    return (raw == 0U) || (raw == 1U);
}

static bool cq0d_bytes_all_zero(const uint8_t *buf, size_t len)
{
    size_t i;
    for (i = 0U; i < len; ++i) {
        if (buf[i] != 0U) {
            return false;
        }
    }
    return true;
}

static bool cq0d_presence_is_valid(cq0d_presence_t value)
{
    return (value >= CQ0D_PRESENCE_UNSPECIFIED) && (value <= CQ0D_PRESENCE_UNSUPPORTED);
}

bool cq0d_lifetime_id_is_valid(const cq0d_process_lifetime_id_t *id)
{
    if (id == NULL) {
        return false;
    }

    return (id->object_instance_tag != 0ULL) &&
           (id->creation_seq != 0ULL) &&
           (id->start_time_ns != 0ULL) &&
           (id->pid != 0U) &&
           (id->reserved == 0U);
}

bool cq0d_lifetime_id_equals(
    const cq0d_process_lifetime_id_t *lhs,
    const cq0d_process_lifetime_id_t *rhs)
{
    if ((lhs == NULL) || (rhs == NULL)) {
        return false;
    }

    return (lhs->object_instance_tag == rhs->object_instance_tag) &&
           (lhs->creation_seq == rhs->creation_seq) &&
           (lhs->start_time_ns == rhs->start_time_ns) &&
           (lhs->pid == rhs->pid);
}

bool cq0d_event_is_synthetic(const cq0d_event_t *event)
{
    if (event == NULL) {
        return false;
    }

    return (event->source == CQ0D_SOURCE_SYNTHETIC_HARNESS) ||
           ((event->evidence_flags & CQ0D_EVIDENCE_SYNTHETIC_FIXTURE) != 0U);
}

cq0d_enforcement_point_t cq0d_event_enforcement_point(cq0d_event_type_t type)
{
    switch (type) {
    case CQ0D_EVENT_PROCESS_CREATE:
    case CQ0D_EVENT_PROCESS_EXIT:
    case CQ0D_EVENT_IMAGE_MAP:
        return CQ0D_ENFORCE_PROCESS;
    case CQ0D_EVENT_RESOURCE_OPEN:
    case CQ0D_EVENT_RESOURCE_READ_SUCCESS:
        return CQ0D_ENFORCE_FILE;
    case CQ0D_EVENT_CONNECTION_ATTEMPT:
    case CQ0D_EVENT_CONNECTION_AUTHORIZED:
    case CQ0D_EVENT_CONNECTION_BLOCKED:
        return CQ0D_ENFORCE_NETWORK;
    case CQ0D_EVENT_INVALID:
    default:
        return CQ0D_ENFORCE_NONE;
    }
}

static bool cq0d_source_matches_type(cq0d_event_source_t source, cq0d_event_type_t type)
{
    if (source == CQ0D_SOURCE_SYNTHETIC_HARNESS) {
        return true;
    }

    switch (type) {
    case CQ0D_EVENT_PROCESS_CREATE:
    case CQ0D_EVENT_PROCESS_EXIT:
        return source == CQ0D_SOURCE_PROCESS_NOTIFY;
    case CQ0D_EVENT_IMAGE_MAP:
        return source == CQ0D_SOURCE_IMAGE_NOTIFY;
    case CQ0D_EVENT_RESOURCE_OPEN:
    case CQ0D_EVENT_RESOURCE_READ_SUCCESS:
        return source == CQ0D_SOURCE_FILE_MINIFILTER;
    case CQ0D_EVENT_CONNECTION_ATTEMPT:
    case CQ0D_EVENT_CONNECTION_AUTHORIZED:
    case CQ0D_EVENT_CONNECTION_BLOCKED:
        return source == CQ0D_SOURCE_NETWORK_WFP_ALE;
    case CQ0D_EVENT_INVALID:
    default:
        return false;
    }
}

cq0d_event_status_t cq0d_event_validate(const cq0d_event_t *event)
{
    return cq0d_event_validate_with_profile(event, CQ0D_PROFILE_PRODUCTION);
}

cq0d_event_status_t cq0d_event_validate_with_profile(
    const cq0d_event_t *event,
    cq0d_ingest_profile_t profile)
{
    if ((profile != CQ0D_PROFILE_PRODUCTION) &&
        (profile != CQ0D_PROFILE_SYNTHETIC_TEST)) {
        return CQ0D_EVENT_ERR_INVALID_PROFILE;
    }

    if (event == NULL) {
        return CQ0D_EVENT_ERR_NULL_PTR;
    }

    if (event->struct_size != (uint32_t)sizeof(cq0d_event_t)) {
        return CQ0D_EVENT_ERR_STRUCT_SIZE;
    }

    if ((event->schema_major != CQ0D_EVENT_SCHEMA_MAJOR) ||
        (event->schema_minor > CQ0D_EVENT_SCHEMA_MINOR)) {
        return CQ0D_EVENT_ERR_SCHEMA_UNSUPPORTED;
    }

    if ((event->session_id == 0ULL) ||
        (event->event_id == 0ULL) ||
        (event->monotonic_seq == 0ULL) ||
        (event->timestamp_ns == 0ULL)) {
        return CQ0D_EVENT_ERR_INVALID_IDS;
    }

    if ((event->type < CQ0D_EVENT_PROCESS_CREATE) ||
        (event->type > CQ0D_EVENT_CONNECTION_BLOCKED)) {
        return CQ0D_EVENT_ERR_INVALID_TYPE;
    }

    if ((event->source < CQ0D_SOURCE_PROCESS_NOTIFY) ||
        (event->source > CQ0D_SOURCE_SYNTHETIC_HARNESS)) {
        return CQ0D_EVENT_ERR_INVALID_SOURCE;
    }

    if ((event->evidence_flags & ~CQ0D_ALL_EVIDENCE_BITS) != 0U) {
        return CQ0D_EVENT_ERR_UNKNOWN_FLAGS;
    }

    if ((event->coverage_flags & ~CQ0D_ALL_COVERAGE_BITS) != 0U) {
        return CQ0D_EVENT_ERR_UNKNOWN_FLAGS;
    }

    /* Production/test isolation boundary: reject any synthetic fixture marker in production. */
    if ((profile == CQ0D_PROFILE_PRODUCTION) && cq0d_event_is_synthetic(event)) {
        return CQ0D_EVENT_ERR_SYNTHETIC_IN_PRODUCTION;
    }

    if ((event->source == CQ0D_SOURCE_SYNTHETIC_HARNESS) &&
        ((profile != CQ0D_PROFILE_SYNTHETIC_TEST) ||
         ((event->evidence_flags & CQ0D_EVIDENCE_SYNTHETIC_FIXTURE) == 0U))) {
        return CQ0D_EVENT_ERR_SYNTHETIC_IN_PRODUCTION;
    }

    if ((event->reserved != 0U) ||
        (event->process_id.reserved != 0U) ||
        (event->parent_id.reserved != 0U) ||
        (event->network.reserved != 0U) ||
        !cq0d_bytes_all_zero(event->image.reserved, sizeof(event->image.reserved)) ||
        !cq0d_bytes_all_zero(event->resource.reserved, sizeof(event->resource.reserved))) {
        return CQ0D_EVENT_ERR_NONZERO_RESERVED;
    }

    if (!cq0d_bool_byte_valid(&event->image.is_primary_image) ||
        !cq0d_bool_byte_valid(&event->image.is_signed) ||
        !cq0d_bool_byte_valid(&event->resource.is_write_intent) ||
        !cq0d_bool_byte_valid(&event->resource.is_directory)) {
        return CQ0D_EVENT_ERR_SEMANTIC_VIOLATION;
    }

    if (!cq0d_source_matches_type(event->source, event->type)) {
        return CQ0D_EVENT_ERR_SEMANTIC_VIOLATION;
    }

    if (!cq0d_lifetime_id_is_valid(&event->process_id)) {
        return CQ0D_EVENT_ERR_INVALID_PROCESS_LIFETIME;
    }

    if (!cq0d_presence_is_valid(event->parent_presence) ||
        !cq0d_presence_is_valid(event->context_presence) ||
        !cq0d_presence_is_valid(event->image.metadata_presence) ||
        !cq0d_presence_is_valid(event->resource.metadata_presence) ||
        !cq0d_presence_is_valid(event->network.metadata_presence)) {
        return CQ0D_EVENT_ERR_UNSUPPORTED_METADATA;
    }

    if ((event->image.signer_trust < CQ0D_SIGNER_UNKNOWN) ||
        (event->image.signer_trust > CQ0D_SIGNER_MICROSOFT_WINDOWS) ||
        (event->resource.resource_class < CQ0D_RESOURCE_UNKNOWN) ||
        (event->resource.resource_class > CQ0D_RESOURCE_DEVELOPER_WORKSPACE) ||
        (event->network.dest_class < CQ0D_DEST_UNKNOWN) ||
        (event->network.dest_class > CQ0D_DEST_BLOCKLISTED)) {
        return CQ0D_EVENT_ERR_INVALID_CLASS;
    }

    if ((event->parent_presence == CQ0D_PRESENCE_PRESENT) &&
        !cq0d_lifetime_id_is_valid(&event->parent_id)) {
        return CQ0D_EVENT_ERR_INVALID_PROCESS_LIFETIME;
    }

    switch (event->type) {
    case CQ0D_EVENT_IMAGE_MAP:
        if ((event->image.metadata_presence != CQ0D_PRESENCE_PRESENT) ||
            (event->image.image_id == 0ULL)) {
            return CQ0D_EVENT_ERR_SEMANTIC_VIOLATION;
        }
        break;

    case CQ0D_EVENT_RESOURCE_OPEN:
        /* Open alone must never claim verified read byte transfer evidence. */
        if ((event->resource.metadata_presence != CQ0D_PRESENCE_PRESENT) ||
            (event->resource.file_id == 0ULL) ||
            (event->resource.bytes_transferred != 0ULL) ||
            (event->resource.resource_class == CQ0D_RESOURCE_UNKNOWN) ||
            ((event->evidence_flags & CQ0D_EVIDENCE_READ_BYTES_VERIFIED) != 0U)) {
            return CQ0D_EVENT_ERR_SEMANTIC_VIOLATION;
        }
        break;

    case CQ0D_EVENT_RESOURCE_READ_SUCCESS:
        if ((event->operation_status != 0) ||
            (event->resource.metadata_presence != CQ0D_PRESENCE_PRESENT) ||
            (event->resource.file_id == 0ULL) ||
            (event->resource.bytes_transferred == 0ULL) ||
            (event->resource.resource_class == CQ0D_RESOURCE_UNKNOWN) ||
            ((event->evidence_flags & CQ0D_EVIDENCE_READ_BYTES_VERIFIED) == 0U)) {
            return CQ0D_EVENT_ERR_SEMANTIC_VIOLATION;
        }
        break;

    case CQ0D_EVENT_CONNECTION_ATTEMPT:
        if ((event->network.metadata_presence != CQ0D_PRESENCE_PRESENT) ||
            ((event->network.ip_version != 4U) && (event->network.ip_version != 6U)) ||
            (event->network.remote_port == 0U) ||
            (event->network.dest_class == CQ0D_DEST_UNKNOWN) ||
            ((event->evidence_flags & CQ0D_EVIDENCE_NET_TUPLE_VALID) == 0U)) {
            return CQ0D_EVENT_ERR_SEMANTIC_VIOLATION;
        }
        break;

    case CQ0D_EVENT_CONNECTION_AUTHORIZED:
        if ((event->operation_status != 0) ||
            (event->network.metadata_presence != CQ0D_PRESENCE_PRESENT) ||
            ((event->network.ip_version != 4U) && (event->network.ip_version != 6U)) ||
            (event->network.remote_port == 0U) ||
            (event->network.flow_id == 0ULL) ||
            (event->network.dest_class == CQ0D_DEST_UNKNOWN) ||
            ((event->evidence_flags & CQ0D_EVIDENCE_NET_TUPLE_VALID) == 0U)) {
            return CQ0D_EVENT_ERR_SEMANTIC_VIOLATION;
        }
        break;

    case CQ0D_EVENT_CONNECTION_BLOCKED:
        if ((event->network.metadata_presence != CQ0D_PRESENCE_PRESENT) ||
            ((event->network.ip_version != 4U) && (event->network.ip_version != 6U)) ||
            (event->network.remote_port == 0U) ||
            (event->network.dest_class == CQ0D_DEST_UNKNOWN) ||
            ((event->evidence_flags & CQ0D_EVIDENCE_NET_TUPLE_VALID) == 0U)) {
            return CQ0D_EVENT_ERR_SEMANTIC_VIOLATION;
        }
        break;

    case CQ0D_EVENT_PROCESS_CREATE:
    case CQ0D_EVENT_PROCESS_EXIT:
        break;

    case CQ0D_EVENT_INVALID:
    default:
        return CQ0D_EVENT_ERR_INVALID_TYPE;
    }

    return CQ0D_EVENT_OK;
}
