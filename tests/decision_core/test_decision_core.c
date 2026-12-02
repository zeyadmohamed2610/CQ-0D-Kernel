/*
 * Stage B1 Portable Deterministic Decision Core — Synthetic Unit Test Suite
 *
 * All fixtures in this harness are strictly synthetic and inert. They test
 * portable event validation, bounded process-lifetime context isolation,
 * three-layer deterministic policy evaluation, and fail-safe ABSTAIN gates
 * on the host without touching live OS files, sockets, drivers, or VMs.
 */

#include "cq0d_decision.h"

#include <stdio.h>
#include <string.h>

#define ASSERT_TRUE(cond)                                                       \
    do {                                                                        \
        if (!(cond)) {                                                          \
            fprintf(stderr, "ASSERTION FAILED (%s:%d): %s\n",                   \
                __FILE__, __LINE__, #cond);                                     \
            return 1;                                                           \
        }                                                                       \
    } while (0)

#define ASSERT_EQ_U64(actual, expected)                                         \
    do {                                                                        \
        uint64_t a_val = (uint64_t)(actual);                                    \
        uint64_t e_val = (uint64_t)(expected);                                  \
        if (a_val != e_val) {                                                   \
            fprintf(stderr,                                                     \
                "ASSERT_EQ_U64 FAILED (%s:%d): %s=%llu expected=%llu\n",        \
                __FILE__, __LINE__, #actual,                                    \
                (unsigned long long)a_val, (unsigned long long)e_val);          \
            return 1;                                                           \
        }                                                                       \
    } while (0)

static cq0d_process_lifetime_id_t make_proc_id(
    uint32_t pid,
    uint64_t tag,
    uint64_t creation_seq,
    uint64_t start_ns)
{
    cq0d_process_lifetime_id_t id;
    memset(&id, 0, sizeof(id));
    id.object_instance_tag = tag;
    id.creation_seq = creation_seq;
    id.start_time_ns = start_ns;
    id.pid = pid;
    return id;
}

static cq0d_event_t make_base_event(
    uint64_t event_id,
    uint64_t seq,
    uint64_t ts_ns,
    cq0d_event_type_t type,
    cq0d_event_source_t source,
    cq0d_process_lifetime_id_t proc_id)
{
    cq0d_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.schema_major = CQ0D_EVENT_SCHEMA_MAJOR;
    ev.schema_minor = CQ0D_EVENT_SCHEMA_MINOR;
    ev.struct_size = (uint32_t)sizeof(ev);
    ev.event_id = event_id;
    ev.monotonic_seq = seq;
    ev.timestamp_ns = ts_ns;
    ev.type = type;
    ev.source = source;
    ev.process_id = proc_id;
    ev.parent_presence = CQ0D_PRESENCE_MISSING;
    ev.context_presence = CQ0D_PRESENCE_PRESENT;
    ev.evidence_flags = CQ0D_EVIDENCE_LIFETIME_VERIFIED | CQ0D_EVIDENCE_SYNTHETIC_FIXTURE;
    ev.coverage_flags = CQ0D_COVERAGE_PROCESS_FULL;
    return ev;
}

static cq0d_hard_policy_t make_default_policy(uint64_t policy_generation)
{
    cq0d_hard_policy_t pol;
    memset(&pol, 0, sizeof(pol));
    pol.struct_size = (uint32_t)sizeof(pol);
    pol.policy_generation = policy_generation;
    pol.read_exfil_window_ns = 5000000000ULL; /* 5 seconds */
    pol.deny_blocklisted_destinations = true;
    pol.deny_protected_secret_unsigned_external = true;
    pol.deny_system_critical_modification = true;
    pol.abstain_on_stale_or_missing_context = true;
    pol.abstain_on_incomplete_telemetry = true;
    return pol;
}

static cq0d_decision_request_t make_request(
    cq0d_decision_mode_t mode,
    uint64_t policy_gen,
    uint64_t eval_now_ns,
    const cq0d_event_t *ev,
    const cq0d_context_store_t *store,
    const cq0d_hard_policy_t *policy)
{
    cq0d_decision_request_t req;
    memset(&req, 0, sizeof(req));
    req.struct_size = (uint32_t)sizeof(req);
    req.decision_mode = mode;
    req.policy_generation = policy_gen;
    req.eval_now_ns = eval_now_ns;
    req.evaluation_duration_ns = 250ULL;
    req.event = ev;
    req.store = store;
    req.policy = policy;
    return req;
}

static int test_schema_version_and_valid_events(void)
{
    cq0d_process_lifetime_id_t proc = make_proc_id(101U, 0x1001ULL, 1ULL, 1000ULL);
    cq0d_event_t ev;

    ev = make_base_event(1ULL, 1ULL, 1000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_OK);
    ASSERT_EQ_U64(cq0d_event_enforcement_point(ev.type), CQ0D_ENFORCE_PROCESS);

    ev = make_base_event(2ULL, 2ULL, 1100ULL, CQ0D_EVENT_IMAGE_MAP, CQ0D_SOURCE_IMAGE_NOTIFY, proc);
    ev.image.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.image.image_id = 0x555ULL;
    ev.image.signer_trust = CQ0D_SIGNER_MICROSOFT_WINDOWS;
    ev.image.is_primary_image = true;
    ev.image.is_signed = true;
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_OK);

    ev = make_base_event(3ULL, 3ULL, 1200ULL, CQ0D_EVENT_RESOURCE_OPEN, CQ0D_SOURCE_FILE_MINIFILTER, proc);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.volume_id = 1ULL;
    ev.resource.file_id = 42ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_PROTECTED_SECRET;
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_OK);
    ASSERT_EQ_U64(cq0d_event_enforcement_point(ev.type), CQ0D_ENFORCE_FILE);

    ev = make_base_event(4ULL, 4ULL, 1300ULL, CQ0D_EVENT_RESOURCE_READ_SUCCESS, CQ0D_SOURCE_FILE_MINIFILTER, proc);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.volume_id = 1ULL;
    ev.resource.file_id = 42ULL;
    ev.resource.bytes_transferred = 256ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_PROTECTED_SECRET;
    ev.evidence_flags |= CQ0D_EVIDENCE_READ_BYTES_VERIFIED;
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_OK);

    ev = make_base_event(5ULL, 5ULL, 1400ULL, CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.protocol = 6U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_OK);
    ASSERT_EQ_U64(cq0d_event_enforcement_point(ev.type), CQ0D_ENFORCE_NETWORK);

    ev = make_base_event(6ULL, 6ULL, 1500ULL, CQ0D_EVENT_CONNECTION_AUTHORIZED, CQ0D_SOURCE_NETWORK_WFP_ALE, proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 6U;
    ev.network.protocol = 6U;
    ev.network.remote_port = 8443U;
    ev.network.flow_id = 9001ULL;
    ev.network.dest_class = CQ0D_DEST_ALLOWLISTED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_OK);

    ev = make_base_event(7ULL, 7ULL, 1600ULL, CQ0D_EVENT_CONNECTION_BLOCKED, CQ0D_SOURCE_NETWORK_WFP_ALE, proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.protocol = 6U;
    ev.network.remote_port = 4444U;
    ev.network.dest_class = CQ0D_DEST_BLOCKLISTED;
    ev.operation_status = -1;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_OK);

    ev = make_base_event(8ULL, 8ULL, 1700ULL, CQ0D_EVENT_PROCESS_EXIT, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_OK);

    /* Ensure non-zero explicit presence sentinels remain distinct from 0 */
    _Static_assert(CQ0D_PRESENCE_MISSING != 0, "CQ0D_PRESENCE_MISSING must be non-zero");
    _Static_assert(CQ0D_PRESENCE_STALE != 0, "CQ0D_PRESENCE_STALE must be non-zero");
    _Static_assert(CQ0D_PRESENCE_UNKNOWN != 0, "CQ0D_PRESENCE_UNKNOWN must be non-zero");
    _Static_assert(CQ0D_PRESENCE_UNSUPPORTED != 0, "CQ0D_PRESENCE_UNSUPPORTED must be non-zero");
    return 0;
}

static int test_malformed_events_rejected(void)
{
    cq0d_process_lifetime_id_t proc = make_proc_id(202U, 0x2001ULL, 2ULL, 2000ULL);
    cq0d_event_t ev;

    ASSERT_EQ_U64(cq0d_event_validate(NULL), CQ0D_EVENT_ERR_NULL_PTR);

    ev = make_base_event(1ULL, 1ULL, 2000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ev.struct_size = 16U;
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_ERR_STRUCT_SIZE);

    ev = make_base_event(1ULL, 1ULL, 2000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ev.schema_major = 99U;
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_ERR_SCHEMA_UNSUPPORTED);

    ev = make_base_event(1ULL, 1ULL, 2000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ev.event_id = 0ULL;
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_ERR_INVALID_IDS);

    ev = make_base_event(1ULL, 1ULL, 2000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ev.process_id.object_instance_tag = 0ULL;
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_ERR_INVALID_PROCESS_LIFETIME);

    /* Source/type mismatch */
    ev = make_base_event(1ULL, 1ULL, 2000ULL, CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_ERR_SEMANTIC_VIOLATION);

    /* Open must never carry read-verified bytes */
    ev = make_base_event(2ULL, 2ULL, 2100ULL, CQ0D_EVENT_RESOURCE_OPEN, CQ0D_SOURCE_FILE_MINIFILTER, proc);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 77ULL;
    ev.resource.bytes_transferred = 16ULL;
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_ERR_SEMANTIC_VIOLATION);

    /* Successful read must have non-zero bytes, status == 0, and READ_BYTES_VERIFIED */
    ev = make_base_event(3ULL, 3ULL, 2200ULL, CQ0D_EVENT_RESOURCE_READ_SUCCESS, CQ0D_SOURCE_FILE_MINIFILTER, proc);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 77ULL;
    ev.resource.bytes_transferred = 0ULL;
    ev.evidence_flags |= CQ0D_EVIDENCE_READ_BYTES_VERIFIED;
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_ERR_SEMANTIC_VIOLATION);

    /* Authorized connection requires flow_id != 0 */
    ev = make_base_event(4ULL, 4ULL, 2300ULL, CQ0D_EVENT_CONNECTION_AUTHORIZED, CQ0D_SOURCE_NETWORK_WFP_ALE, proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.flow_id = 0ULL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_ERR_SEMANTIC_VIOLATION);
    return 0;
}

static int test_duplicate_and_out_of_order_sequences(void)
{
    cq0d_context_store_t store;
    cq0d_process_lifetime_id_t proc = make_proc_id(303U, 0x3001ULL, 10ULL, 3000ULL);
    cq0d_event_t ev;

    ASSERT_EQ_U64(cq0d_context_store_init(&store, 1ULL, 1000000ULL), CQ0D_CTX_OK);

    ev = make_base_event(10ULL, 100ULL, 5000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    /* Duplicate monotonic_seq == 100 */
    ev = make_base_event(11ULL, 100ULL, 5100ULL, CQ0D_EVENT_IMAGE_MAP, CQ0D_SOURCE_IMAGE_NOTIFY, proc);
    ev.image.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.image.image_id = 1234ULL;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_ERR_DUPLICATE_EVENT);
    ASSERT_EQ_U64(store.duplicate_events_rejected, 1ULL);

    /* Out-of-order seq < 100 */
    ev.monotonic_seq = 99ULL;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_ERR_OUT_OF_ORDER_SEQUENCE);
    ASSERT_EQ_U64(store.out_of_order_events_rejected, 1ULL);

    /* Timestamp regression despite higher sequence */
    ev.monotonic_seq = 101ULL;
    ev.timestamp_ns = 4999ULL;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_ERR_TIMESTAMP_REGRESSION);
    ASSERT_EQ_U64(store.out_of_order_events_rejected, 2ULL);
    return 0;
}

static int test_pid_reuse_isolation_and_exit_cleanup(void)
{
    cq0d_context_store_t store;
    cq0d_process_lifetime_id_t proc_a = make_proc_id(4242U, 0xAAAA0001ULL, 20ULL, 10000ULL);
    cq0d_process_lifetime_id_t proc_b = make_proc_id(4242U, 0xBBBB0002ULL, 21ULL, 15000ULL);
    cq0d_event_t ev;
    cq0d_process_context_t snap;
    const cq0d_process_context_t *ctx_a;
    const cq0d_process_context_t *ctx_b;

    ASSERT_EQ_U64(cq0d_context_store_init(&store, 1ULL, 10000000ULL), CQ0D_CTX_OK);

    /* Start process A */
    ev = make_base_event(1ULL, 1ULL, 10000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc_a);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    /* Taint process A with a verified read */
    ev = make_base_event(2ULL, 2ULL, 11000ULL, CQ0D_EVENT_RESOURCE_READ_SUCCESS, CQ0D_SOURCE_FILE_MINIFILTER, proc_a);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 999ULL;
    ev.resource.bytes_transferred = 64ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_PROTECTED_SECRET;
    ev.evidence_flags |= CQ0D_EVIDENCE_READ_BYTES_VERIFIED;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    /* Process B with same PID while A is still active must conflict */
    ev = make_base_event(3ULL, 3ULL, 12000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc_b);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_ERR_PID_REUSE_CONFLICT);

    /* Event targeting proc_b lifetime before creation never touches proc_a */
    ev = make_base_event(4ULL, 4ULL, 12500ULL, CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, proc_b);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_ERR_PID_REUSE_CONFLICT);

    /* Exit process A and verify slot cleanup */
    ev = make_base_event(5ULL, 5ULL, 13000ULL, CQ0D_EVENT_PROCESS_EXIT, CQ0D_SOURCE_PROCESS_NOTIFY, proc_a);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, &snap), CQ0D_CTX_OK);
    ASSERT_EQ_U64(snap.lifecycle_state, CQ0D_PROC_EXITING);
    ASSERT_EQ_U64(store.active_count, 0U);
    ASSERT_TRUE(cq0d_context_find_by_lifetime(&store, &proc_a) == NULL);

    /* Subsequent event to exited proc_a is explicitly rejected */
    ev = make_base_event(6ULL, 6ULL, 14000ULL, CQ0D_EVENT_PROCESS_EXIT, CQ0D_SOURCE_PROCESS_NOTIFY, proc_a);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_ERR_ALREADY_EXITED);

    /* Now proc_b reuses PID 4242 after exit with clean zeroed behavioral state */
    ev = make_base_event(7ULL, 7ULL, 15000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc_b);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ctx_a = cq0d_context_find_by_lifetime(&store, &proc_a);
    ctx_b = cq0d_context_find_by_lifetime(&store, &proc_b);
    ASSERT_TRUE(ctx_a == NULL);
    ASSERT_TRUE(ctx_b != NULL);
    ASSERT_EQ_U64(ctx_b->protected_read_success_count, 0U);
    ASSERT_EQ_U64(ctx_b->taint_origin_event_id, 0ULL);
    ASSERT_EQ_U64(store.active_count, 1U);
    return 0;
}

static int test_missing_stale_and_incomplete_abstain(void)
{
    cq0d_context_store_t store;
    cq0d_hard_policy_t pol = make_default_policy(1ULL);
    cq0d_process_lifetime_id_t proc = make_proc_id(505U, 0x5001ULL, 30ULL, 20000ULL);
    cq0d_process_lifetime_id_t unknown_proc = make_proc_id(999U, 0x9999ULL, 31ULL, 20000ULL);
    cq0d_event_t ev;
    cq0d_decision_request_t req;
    cq0d_decision_result_t res;

    ASSERT_EQ_U64(cq0d_context_store_init(&store, 1ULL, 1000ULL), CQ0D_CTX_OK);
    ev = make_base_event(1ULL, 1ULL, 20000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    /* Missing process context -> ABSTAIN (never ALLOW) */
    ev = make_base_event(2ULL, 2ULL, 20100ULL, CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, unknown_proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, 1ULL, 20100ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_TRUE(res.action != CQ0D_ACTION_ALLOW);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_MISSING_CONTEXT);
    ASSERT_EQ_U64(res.context_freshness, CQ0D_FRESHNESS_MISSING);
    ASSERT_EQ_U64(res.model_generation, 0ULL);

    /* Stale context (eval_now_ns - 20000 = 2000 > stale_threshold 1000) -> ABSTAIN */
    ev.process_id = proc;
    req = make_request(CQ0D_MODE_SHADOW, 1ULL, 22000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_STALE_CONTEXT);
    ASSERT_EQ_U64(res.context_freshness, CQ0D_FRESHNESS_STALE);

    /* Telemetry gap flag with fresh context -> ABSTAIN */
    ev.evidence_flags |= CQ0D_EVIDENCE_TELEMETRY_GAP;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, 1ULL, 20500ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_INCOMPLETE_TELEMETRY);
    ASSERT_TRUE(res.context_telemetry_incomplete);

    /* Unsupported fast I/O coverage flag -> ABSTAIN */
    ev.evidence_flags &= ~CQ0D_EVIDENCE_TELEMETRY_GAP;
    ev.coverage_flags |= CQ0D_COVERAGE_UNSUPPORTED_FASTIO;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, 1ULL, 20500ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_UNSUPPORTED_COVERAGE);
    return 0;
}

static int test_open_vs_read_and_attempt_vs_authorized(void)
{
    cq0d_context_store_t store;
    cq0d_hard_policy_t pol = make_default_policy(1ULL);
    cq0d_process_lifetime_id_t proc = make_proc_id(606U, 0x6001ULL, 40ULL, 30000ULL);
    cq0d_event_t ev;
    cq0d_decision_request_t req;
    cq0d_decision_result_t res;
    const cq0d_process_context_t *ctx;

    ASSERT_EQ_U64(cq0d_context_store_init(&store, 1ULL, 10000000000ULL), CQ0D_CTX_OK);

    /* Signed developer tool starts */
    ev = make_base_event(100ULL, 1ULL, 30000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ev.image.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.image.image_id = 0x777ULL;
    ev.image.signer_trust = CQ0D_SIGNER_AUTHENTICODE_THIRD_PARTY;
    ev.image.is_primary_image = true;
    ev.image.is_signed = true;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    /* Open protected file ONLY (no verified read) */
    ev = make_base_event(101ULL, 2ULL, 31000ULL, CQ0D_EVENT_RESOURCE_OPEN, CQ0D_SOURCE_FILE_MINIFILTER, proc);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 555ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_PROTECTED_USER_DATA;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    ctx = cq0d_context_find_by_lifetime(&store, &proc);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ_U64(ctx->protected_open_count, 1U);
    ASSERT_EQ_U64(ctx->protected_read_success_count, 0U);
    ASSERT_EQ_U64(ctx->taint_origin_event_id, 0ULL);

    /* Outbound connection attempt after OPEN-ONLY must NOT trigger taint DENY */
    ev = make_base_event(102ULL, 3ULL, 32000ULL, CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, 1ULL, 32000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ALLOW);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ALLOW_OPEN_WITHOUT_READ_EVIDENCE);

    /* Ingest attempt & check attempt vs authorized counters */
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(ctx->network_attempt_count, 1U);
    ASSERT_EQ_U64(ctx->network_authorized_count, 0U);

    ev = make_base_event(103ULL, 4ULL, 33000ULL, CQ0D_EVENT_CONNECTION_AUTHORIZED, CQ0D_SOURCE_NETWORK_WFP_ALE, proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.flow_id = 44ULL;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(ctx->network_attempt_count, 1U);
    ASSERT_EQ_U64(ctx->network_authorized_count, 1U);

    /* Verified read success now taints process with provenance event 104 */
    ev = make_base_event(104ULL, 5ULL, 34000ULL, CQ0D_EVENT_RESOURCE_READ_SUCCESS, CQ0D_SOURCE_FILE_MINIFILTER, proc);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 555ULL;
    ev.resource.bytes_transferred = 4096ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_PROTECTED_USER_DATA;
    ev.evidence_flags |= CQ0D_EVIDENCE_READ_BYTES_VERIFIED;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(ctx->taint_origin_event_id, 104ULL);

    /* Outbound connection attempt within window now evaluates DENY with taint provenance */
    ev = make_base_event(105ULL, 6ULL, 35000ULL, CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    req = make_request(CQ0D_MODE_SHADOW, 1ULL, 35000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_DENY);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_DENY_BEHAVIOR_TAINT_TO_UNAPPROVED_NET);
    ASSERT_TRUE(res.would_enforce_in_active_mode);
    ASSERT_EQ_U64(res.decision_mode, CQ0D_MODE_SHADOW);
    ASSERT_TRUE(res.evidence_ref_count >= 2U);
    ASSERT_EQ_U64(res.evidence_refs[0], 104ULL);

    /* Hard floor blocklist + system critical write + internal allowlist */
    ev.network.dest_class = CQ0D_DEST_ALLOWLISTED_INTERNAL;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, 1ULL, 35000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ALLOW);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ALLOW_INTERNAL_ALLOWLIST);

    ev.network.dest_class = CQ0D_DEST_BLOCKLISTED;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, 1ULL, 35000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_DENY);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_DENY_HARD_BLOCKLISTED_DEST);

    ev = make_base_event(106ULL, 7ULL, 36000ULL, CQ0D_EVENT_RESOURCE_OPEN, CQ0D_SOURCE_FILE_MINIFILTER, proc);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 11ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_SYSTEM_CRITICAL;
    ev.resource.is_write_intent = true;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, 1ULL, 36000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_DENY);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_DENY_HARD_SYSTEM_CRITICAL_WRITE);
    return 0;
}

static int test_capacity_exhaustion_and_no_silent_eviction(void)
{
    cq0d_context_store_t store;
    uint32_t i;
    cq0d_process_lifetime_id_t first_proc = make_proc_id(1000U, 0x10000ULL, 1ULL, 1000ULL);
    cq0d_process_lifetime_id_t extra_proc;
    cq0d_event_t ev;

    ASSERT_EQ_U64(cq0d_context_store_init(&store, 1ULL, 1000000ULL), CQ0D_CTX_OK);

    for (i = 0U; i < CQ0D_MAX_PROCESS_CONTEXTS; ++i) {
        cq0d_process_lifetime_id_t p = make_proc_id(
            1000U + i,
            0x10000ULL + i,
            1ULL + i,
            1000ULL + i);
        ev = make_base_event(1ULL + i, 1ULL + i, 1000ULL + i, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, p);
        ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    }

    ASSERT_EQ_U64(store.active_count, CQ0D_MAX_PROCESS_CONTEXTS);

    /* 65th process must be explicitly rejected with no silent eviction */
    extra_proc = make_proc_id(9999U, 0x99999ULL, 999ULL, 9000ULL);
    ev = make_base_event(500ULL, 500ULL, 9000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, extra_proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_ERR_CAPACITY_EXHAUSTED);
    ASSERT_EQ_U64(store.overflow_rejections, 1U);
    ASSERT_EQ_U64(store.active_count, CQ0D_MAX_PROCESS_CONTEXTS);
    ASSERT_TRUE(cq0d_context_find_by_lifetime(&store, &first_proc) != NULL);
    ASSERT_TRUE(cq0d_context_find_by_lifetime(&store, &extra_proc) == NULL);

    /* After exiting one process, extra_proc can be admitted cleanly */
    ev = make_base_event(501ULL, 501ULL, 9100ULL, CQ0D_EVENT_PROCESS_EXIT, CQ0D_SOURCE_PROCESS_NOTIFY, first_proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(store.active_count, CQ0D_MAX_PROCESS_CONTEXTS - 1U);

    ev = make_base_event(502ULL, 502ULL, 9200ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, extra_proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(store.active_count, CQ0D_MAX_PROCESS_CONTEXTS);
    return 0;
}

static int test_policy_mismatch_invalid_inputs_and_boundaries(void)
{
    cq0d_context_store_t store;
    cq0d_hard_policy_t pol = make_default_policy(2ULL);
    cq0d_process_lifetime_id_t proc = make_proc_id(707U, 0x7001ULL, 50ULL, 40000ULL);
    cq0d_event_t ev;
    cq0d_decision_request_t req;
    cq0d_decision_result_t res;

    ASSERT_EQ_U64(cq0d_context_store_init(&store, 2ULL, 10000ULL), CQ0D_CTX_OK);
    ev = make_base_event(1ULL, 1ULL, 40000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 99ULL, NULL), CQ0D_CTX_ERR_POLICY_GENERATION_MISMATCH);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 2ULL, NULL), CQ0D_CTX_OK);

    /* Mismatched policy generation in decision request yields safe ABSTAIN */
    req = make_request(CQ0D_MODE_AUDIT_ONLY, 3ULL, 40000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_POLICY_GENERATION_MISMATCH);

    /* Unsupported active-blocking mode is rejected */
    req = make_request((cq0d_decision_mode_t)99, 2ULL, 40000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_ERR_UNSUPPORTED_MODE);

    /* Corrupt/null event yields ABSTAIN (CORRUPT_OR_INVALID_INPUT) */
    req = make_request(CQ0D_MODE_AUDIT_ONLY, 2ULL, 40000ULL, NULL, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_CORRUPT_OR_INVALID_INPUT);

    /* Integer overflow guard: saturate counter at UINT32_MAX then fail cleanly without wrap */
    store.slots[0].protected_open_count = UINT32_MAX;
    ev = make_base_event(2ULL, 2ULL, 41000ULL, CQ0D_EVENT_RESOURCE_OPEN, CQ0D_SOURCE_FILE_MINIFILTER, proc);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 333ULL;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 2ULL, NULL), CQ0D_CTX_ERR_COUNTER_OVERFLOW);
    ASSERT_EQ_U64(store.slots[0].protected_open_count, UINT32_MAX);

    /* Window subtraction underflow protection and exact boundary check */
    store.slots[0].protected_open_count = 0U;
    ev = make_base_event(3ULL, 3ULL, 42000ULL, CQ0D_EVENT_RESOURCE_READ_SUCCESS, CQ0D_SOURCE_FILE_MINIFILTER, proc);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 333ULL;
    ev.resource.bytes_transferred = 32ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_PROTECTED_SECRET;
    ev.evidence_flags |= CQ0D_EVIDENCE_READ_BYTES_VERIFIED;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 2ULL, NULL), CQ0D_CTX_OK);

    ev = make_base_event(4ULL, 4ULL, 42500ULL, CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 2ULL, NULL), CQ0D_CTX_OK);

    /* Unsigned subtraction safety when eval_now_ns < last_event_at_ns -> STALE ABSTAIN */
    req = make_request(CQ0D_MODE_AUDIT_ONLY, 2ULL, 41000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_STALE_CONTEXT);

    /* Behavior window boundary: outside read_exfil_window_ns while context stays fresh */
    pol.read_exfil_window_ns = 100ULL;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, 2ULL, 42600ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_OUTSIDE_BEHAVIOR_WINDOW);
    return 0;
}

static int run_reference_sequence(cq0d_decision_result_t *out_res)
{
    cq0d_context_store_t store;
    cq0d_hard_policy_t pol = make_default_policy(7ULL);
    cq0d_process_lifetime_id_t proc = make_proc_id(808U, 0x8001ULL, 60ULL, 50000ULL);
    cq0d_event_t ev;
    cq0d_decision_request_t req;

    ASSERT_EQ_U64(cq0d_context_store_init(&store, 7ULL, 10000000ULL), CQ0D_CTX_OK);

    ev = make_base_event(10ULL, 1ULL, 50000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 7ULL, NULL), CQ0D_CTX_OK);

    ev = make_base_event(11ULL, 2ULL, 51000ULL, CQ0D_EVENT_RESOURCE_READ_SUCCESS, CQ0D_SOURCE_FILE_MINIFILTER, proc);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 888ULL;
    ev.resource.bytes_transferred = 1024ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_PROTECTED_SECRET;
    ev.evidence_flags |= CQ0D_EVIDENCE_READ_BYTES_VERIFIED;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 7ULL, NULL), CQ0D_CTX_OK);

    ev = make_base_event(12ULL, 3ULL, 52000ULL, CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;

    req = make_request(CQ0D_MODE_SHADOW, 7ULL, 52500ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, out_res), CQ0D_DECISION_OK);
    return 0;
}

static int test_deterministic_repeatability(void)
{
    cq0d_decision_result_t r1;
    cq0d_decision_result_t r2;

    ASSERT_EQ_U64(run_reference_sequence(&r1), 0);
    ASSERT_EQ_U64(run_reference_sequence(&r2), 0);
    ASSERT_TRUE(memcmp(&r1, &r2, sizeof(r1)) == 0);
    ASSERT_EQ_U64(r1.model_generation, 0ULL);
    return 0;
}

int main(void)
{
    typedef struct test_case {
        const char *name;
        int (*fn)(void);
    } test_case_t;

    const test_case_t cases[] = {
        { "test_schema_version_and_valid_events", test_schema_version_and_valid_events },
        { "test_malformed_events_rejected", test_malformed_events_rejected },
        { "test_duplicate_and_out_of_order_sequences", test_duplicate_and_out_of_order_sequences },
        { "test_pid_reuse_isolation_and_exit_cleanup", test_pid_reuse_isolation_and_exit_cleanup },
        { "test_missing_stale_and_incomplete_abstain", test_missing_stale_and_incomplete_abstain },
        { "test_open_vs_read_and_attempt_vs_authorized", test_open_vs_read_and_attempt_vs_authorized },
        { "test_capacity_exhaustion_and_no_silent_eviction", test_capacity_exhaustion_and_no_silent_eviction },
        { "test_policy_mismatch_invalid_inputs_and_boundaries", test_policy_mismatch_invalid_inputs_and_boundaries },
        { "test_deterministic_repeatability", test_deterministic_repeatability }
    };

    const size_t total = sizeof(cases) / sizeof(cases[0]);
    size_t passed = 0U;
    size_t i;

    printf("CQ-0D Stage B1 Portable Decision Core — Synthetic Host Unit Tests (%zu cases)\n", total);
    for (i = 0U; i < total; ++i) {
        int rc = cases[i].fn();
        if (rc != 0) {
            fprintf(stderr, "[FAIL] %s (rc=%d)\n", cases[i].name, rc);
            return 1;
        }
        printf("[PASS] %s\n", cases[i].name);
        passed += 1U;
    }

    printf("ALL %zu/%zu SYNTHETIC TESTS PASSED (model_generation=0, no kernel/WDK dependencies)\n",
        passed, total);
    return 0;
}
