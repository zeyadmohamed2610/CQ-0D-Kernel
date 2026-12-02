#ifndef CQ0D_EVENT_H
#define CQ0D_EVENT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CQ0D_EVENT_SCHEMA_MAJOR ((uint16_t)1U)
#define CQ0D_EVENT_SCHEMA_MINOR ((uint16_t)1U)

/**
 * Explicit runtime ingestion profile separating production telemetry from
 * synthetic unit-test fixtures. Production paths reject synthetic inputs.
 */
typedef enum cq0d_ingest_profile {
    CQ0D_PROFILE_INVALID = 0,
    CQ0D_PROFILE_PRODUCTION = 1,
    CQ0D_PROFILE_SYNTHETIC_TEST = 2
} cq0d_ingest_profile_t;

/**
 * Explicit data availability/quality state so missing, stale, unknown, or
 * unsupported telemetry is never conflated with numeric zero.
 */
typedef enum cq0d_presence {
    CQ0D_PRESENCE_UNSPECIFIED = 0,
    CQ0D_PRESENCE_PRESENT = 1,
    CQ0D_PRESENCE_MISSING = 2,
    CQ0D_PRESENCE_STALE = 3,
    CQ0D_PRESENCE_UNKNOWN = 4,
    CQ0D_PRESENCE_UNSUPPORTED = 5
} cq0d_presence_t;

typedef enum cq0d_event_type {
    CQ0D_EVENT_INVALID = 0,
    CQ0D_EVENT_PROCESS_CREATE = 1,
    CQ0D_EVENT_PROCESS_EXIT = 2,
    CQ0D_EVENT_IMAGE_MAP = 3,
    CQ0D_EVENT_RESOURCE_OPEN = 4,
    CQ0D_EVENT_RESOURCE_READ_SUCCESS = 5,
    CQ0D_EVENT_CONNECTION_ATTEMPT = 6,
    CQ0D_EVENT_CONNECTION_AUTHORIZED = 7,
    CQ0D_EVENT_CONNECTION_BLOCKED = 8
} cq0d_event_type_t;

typedef enum cq0d_event_source {
    CQ0D_SOURCE_UNKNOWN = 0,
    CQ0D_SOURCE_PROCESS_NOTIFY = 1,
    CQ0D_SOURCE_IMAGE_NOTIFY = 2,
    CQ0D_SOURCE_FILE_MINIFILTER = 3,
    CQ0D_SOURCE_NETWORK_WFP_ALE = 4,
    CQ0D_SOURCE_SYNTHETIC_HARNESS = 5
} cq0d_event_source_t;

#define CQ0D_PROD_SOURCE_COUNT 4U

typedef enum cq0d_enforcement_point {
    CQ0D_ENFORCE_NONE = 0,
    CQ0D_ENFORCE_PROCESS = 1,
    CQ0D_ENFORCE_FILE = 2,
    CQ0D_ENFORCE_NETWORK = 3
} cq0d_enforcement_point_t;

typedef enum cq0d_resource_class {
    CQ0D_RESOURCE_UNKNOWN = 0,
    CQ0D_RESOURCE_UNCLASSIFIED = 1,
    CQ0D_RESOURCE_SYSTEM_CRITICAL = 2,
    CQ0D_RESOURCE_PROTECTED_SECRET = 3,
    CQ0D_RESOURCE_PROTECTED_USER_DATA = 4,
    CQ0D_RESOURCE_DEVELOPER_WORKSPACE = 5
} cq0d_resource_class_t;

typedef enum cq0d_dest_class {
    CQ0D_DEST_UNKNOWN = 0,
    CQ0D_DEST_LOOPBACK = 1,
    CQ0D_DEST_PRIVATE_RFC1918 = 2,
    CQ0D_DEST_ALLOWLISTED_INTERNAL = 3,
    CQ0D_DEST_ALLOWLISTED_EXTERNAL = 4,
    CQ0D_DEST_UNAPPROVED_EXTERNAL = 5,
    CQ0D_DEST_BLOCKLISTED = 6
} cq0d_dest_class_t;

typedef enum cq0d_signer_trust {
    CQ0D_SIGNER_UNKNOWN = 0,
    CQ0D_SIGNER_UNSIGNED = 1,
    CQ0D_SIGNER_SELF_SIGNED_TEST = 2,
    CQ0D_SIGNER_AUTHENTICODE_THIRD_PARTY = 3,
    CQ0D_SIGNER_MICROSOFT_WINDOWS = 4
} cq0d_signer_trust_t;

enum cq0d_evidence_bits {
    CQ0D_EVIDENCE_NONE = 0U,
    CQ0D_EVIDENCE_LIFETIME_VERIFIED = (1U << 0),
    CQ0D_EVIDENCE_PARENT_LINEAGE_VALID = (1U << 1),
    CQ0D_EVIDENCE_IMAGE_ID_VALID = (1U << 2),
    CQ0D_EVIDENCE_FILE_ID_VALID = (1U << 3),
    CQ0D_EVIDENCE_READ_BYTES_VERIFIED = (1U << 4),
    CQ0D_EVIDENCE_NET_TUPLE_VALID = (1U << 5),
    CQ0D_EVIDENCE_TELEMETRY_GAP = (1U << 6),
    CQ0D_EVIDENCE_TRUNCATED_METADATA = (1U << 7),
    CQ0D_EVIDENCE_SYNTHETIC_FIXTURE = (1U << 8)
};

#define CQ0D_ALL_EVIDENCE_BITS            \
    (CQ0D_EVIDENCE_LIFETIME_VERIFIED |    \
     CQ0D_EVIDENCE_PARENT_LINEAGE_VALID | \
     CQ0D_EVIDENCE_IMAGE_ID_VALID |       \
     CQ0D_EVIDENCE_FILE_ID_VALID |        \
     CQ0D_EVIDENCE_READ_BYTES_VERIFIED |  \
     CQ0D_EVIDENCE_NET_TUPLE_VALID |      \
     CQ0D_EVIDENCE_TELEMETRY_GAP |        \
     CQ0D_EVIDENCE_TRUNCATED_METADATA |   \
     CQ0D_EVIDENCE_SYNTHETIC_FIXTURE)

enum cq0d_coverage_bits {
    CQ0D_COVERAGE_NONE = 0U,
    CQ0D_COVERAGE_PROCESS_FULL = (1U << 0),
    CQ0D_COVERAGE_IMAGE_MAP_OBSERVED = (1U << 1),
    CQ0D_COVERAGE_FILE_CREATE_PATH = (1U << 2),
    CQ0D_COVERAGE_FILE_READ_IRP = (1U << 3),
    CQ0D_COVERAGE_NET_ALE_CONNECT = (1U << 4),
    CQ0D_COVERAGE_UNSUPPORTED_FASTIO = (1U << 5),
    CQ0D_COVERAGE_UNSUPPORTED_SECTION_MAP = (1U << 6),
    CQ0D_COVERAGE_QUEUE_LOSS_PRIOR = (1U << 7)
};

#define CQ0D_ALL_COVERAGE_BITS             \
    (CQ0D_COVERAGE_PROCESS_FULL |          \
     CQ0D_COVERAGE_IMAGE_MAP_OBSERVED |    \
     CQ0D_COVERAGE_FILE_CREATE_PATH |      \
     CQ0D_COVERAGE_FILE_READ_IRP |         \
     CQ0D_COVERAGE_NET_ALE_CONNECT |       \
     CQ0D_COVERAGE_UNSUPPORTED_FASTIO |    \
     CQ0D_COVERAGE_UNSUPPORTED_SECTION_MAP | \
     CQ0D_COVERAGE_QUEUE_LOSS_PRIOR)

typedef enum cq0d_event_status {
    CQ0D_EVENT_OK = 0,
    CQ0D_EVENT_ERR_NULL_PTR = 1,
    CQ0D_EVENT_ERR_STRUCT_SIZE = 2,
    CQ0D_EVENT_ERR_SCHEMA_UNSUPPORTED = 3,
    CQ0D_EVENT_ERR_INVALID_IDS = 4,
    CQ0D_EVENT_ERR_INVALID_TYPE = 5,
    CQ0D_EVENT_ERR_INVALID_SOURCE = 6,
    CQ0D_EVENT_ERR_INVALID_PROCESS_LIFETIME = 7,
    CQ0D_EVENT_ERR_SEMANTIC_VIOLATION = 8,
    CQ0D_EVENT_ERR_UNSUPPORTED_METADATA = 9,
    CQ0D_EVENT_ERR_SYNTHETIC_IN_PRODUCTION = 10,
    CQ0D_EVENT_ERR_NONZERO_RESERVED = 11,
    CQ0D_EVENT_ERR_UNKNOWN_FLAGS = 12,
    CQ0D_EVENT_ERR_INVALID_CLASS = 13,
    CQ0D_EVENT_ERR_INVALID_PROFILE = 14
} cq0d_event_status_t;

/**
 * Process identity scoped strictly to a process instance lifetime.
 * Raw kernel EPROCESS pointers must never be stored here; object_instance_tag
 * is an opaque non-pointer instance token issued by the collector layer.
 */
typedef struct cq0d_process_lifetime_id {
    uint64_t object_instance_tag;
    uint64_t creation_seq;
    uint64_t start_time_ns;
    uint32_t pid;
    uint32_t reserved;
} cq0d_process_lifetime_id_t;

typedef struct cq0d_image_metadata {
    uint64_t image_id;
    uint64_t path_hash;
    cq0d_signer_trust_t signer_trust;
    cq0d_presence_t metadata_presence;
    bool is_primary_image;
    bool is_signed;
    uint8_t reserved[6];
} cq0d_image_metadata_t;

typedef struct cq0d_resource_metadata {
    uint64_t volume_id;
    uint64_t file_id;
    uint64_t bytes_transferred;
    cq0d_resource_class_t resource_class;
    cq0d_presence_t metadata_presence;
    uint32_t access_mask;
    bool is_write_intent;
    bool is_directory;
    uint8_t reserved[2];
} cq0d_resource_metadata_t;

typedef struct cq0d_network_metadata {
    uint8_t ip_version;
    uint8_t protocol;
    uint16_t remote_port;
    uint32_t reserved;
    uint64_t remote_addr_hi;
    uint64_t remote_addr_lo;
    uint64_t flow_id;
    cq0d_dest_class_t dest_class;
    cq0d_presence_t metadata_presence;
} cq0d_network_metadata_t;

/**
 * Versioned Windows telemetry event.
 * Identity & Sequencing Contract (Stage B1.1):
 * - session_id: strictly monotonic collector/agent boot or restart session ID (> 0).
 * - event_id: strictly unique within (session_id, source) (> 0).
 * - monotonic_seq: per-source contiguous 1-based counter within session_id (> 0).
 */
typedef struct cq0d_event {
    uint16_t schema_major;
    uint16_t schema_minor;
    uint32_t struct_size;
    uint64_t session_id;
    uint64_t event_id;
    uint64_t monotonic_seq;
    uint64_t timestamp_ns;
    cq0d_event_type_t type;
    cq0d_event_source_t source;
    cq0d_process_lifetime_id_t process_id;
    cq0d_process_lifetime_id_t parent_id;
    cq0d_presence_t parent_presence;
    cq0d_presence_t context_presence;
    uint32_t evidence_flags;
    uint32_t coverage_flags;
    cq0d_image_metadata_t image;
    cq0d_resource_metadata_t resource;
    cq0d_network_metadata_t network;
    int32_t operation_status;
    uint32_t reserved;
} cq0d_event_t;

bool cq0d_lifetime_id_is_valid(const cq0d_process_lifetime_id_t *id);
bool cq0d_lifetime_id_equals(
    const cq0d_process_lifetime_id_t *lhs,
    const cq0d_process_lifetime_id_t *rhs);
bool cq0d_event_is_synthetic(const cq0d_event_t *event);
cq0d_event_status_t cq0d_event_validate(const cq0d_event_t *event);
cq0d_event_status_t cq0d_event_validate_with_profile(
    const cq0d_event_t *event,
    cq0d_ingest_profile_t profile);
cq0d_enforcement_point_t cq0d_event_enforcement_point(cq0d_event_type_t type);

#ifdef __cplusplus
}
#endif

#endif /* CQ0D_EVENT_H */
