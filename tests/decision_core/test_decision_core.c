/*
 * Stage B1.1 Portable Deterministic Decision Core — Adversarial & Hardening Test Suite
 *
 * All fixtures in this harness are strictly synthetic and inert. No live OS files,
 * sockets, kernel drivers, VMs, or ML runtimes are touched.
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

typedef struct seq_tracker {
    uint64_t next_seq[CQ0D_SOURCE_STREAM_SLOTS];
} seq_tracker_t;

static void seq_tracker_init(seq_tracker_t *tr)
{
    uint32_t i;
    for (i = 0U; i < CQ0D_SOURCE_STREAM_SLOTS; ++i) {
        tr->next_seq[i] = 1ULL;
    }
}

static uint64_t seq_next(seq_tracker_t *tr, cq0d_event_source_t src)
{
    uint64_t s = tr->next_seq[(uint32_t)src];
    tr->next_seq[(uint32_t)src] = s + 1ULL;
    return s;
}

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

static cq0d_event_t make_prod_event(
    uint64_t session_id,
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
    ev.session_id = session_id;
    ev.event_id = event_id;
    ev.monotonic_seq = seq;
    ev.timestamp_ns = ts_ns;
    ev.type = type;
    ev.source = source;
    ev.process_id = proc_id;
    ev.parent_presence = CQ0D_PRESENCE_MISSING;
    ev.context_presence = CQ0D_PRESENCE_PRESENT;
    ev.evidence_flags = CQ0D_EVIDENCE_LIFETIME_VERIFIED;
    ev.coverage_flags = CQ0D_COVERAGE_PROCESS_FULL;
    return ev;
}

static cq0d_hard_policy_t make_default_policy(uint64_t policy_generation)
{
    cq0d_hard_policy_t pol;
    memset(&pol, 0, sizeof(pol));
    pol.struct_size = (uint32_t)sizeof(pol);
    pol.taint_mode = CQ0D_TAINT_MODE_HYBRID_FLOOR_STICKY;
    pol.replay_truncation_policy = CQ0D_REPLAY_POLICY_SEQUENCE_BOUNDED_AFTER_WINDOW;
    pol.policy_generation = policy_generation;
    pol.read_exfil_window_ns = 5000000000ULL;
    pol.max_process_idle_ns = 0ULL;
    pol.deny_blocklisted_destinations = true;
    pol.deny_protected_secret_unsigned_external = true;
    pol.deny_system_critical_modification = true;
    pol.abstain_on_stale_or_missing_context = true;
    pol.abstain_on_incomplete_telemetry = true;
    pol.abstain_on_expired_taint = true;
    pol.abstain_on_replay_truncation = false;
    return pol;
}

static int prime_prod_sensors(cq0d_context_store_t *store, uint64_t session_id, uint64_t ts_ns)
{
    ASSERT_EQ_U64(cq0d_context_record_agent_heartbeat(store, session_id, ts_ns), CQ0D_CTX_OK);
    ASSERT_EQ_U64(cq0d_context_record_collector_heartbeat(store, CQ0D_SOURCE_PROCESS_NOTIFY, session_id, ts_ns), CQ0D_CTX_OK);
    ASSERT_EQ_U64(cq0d_context_record_collector_heartbeat(store, CQ0D_SOURCE_IMAGE_NOTIFY, session_id, ts_ns), CQ0D_CTX_OK);
    ASSERT_EQ_U64(cq0d_context_record_collector_heartbeat(store, CQ0D_SOURCE_FILE_MINIFILTER, session_id, ts_ns), CQ0D_CTX_OK);
    ASSERT_EQ_U64(cq0d_context_record_collector_heartbeat(store, CQ0D_SOURCE_NETWORK_WFP_ALE, session_id, ts_ns), CQ0D_CTX_OK);
    return 0;
}

typedef struct test_mock_verifier_state {
    uint32_t calls;
    bool allow;
    bool forge_bad_claims_session;
    bool forge_bad_claims_prev_epoch;
    bool forge_bad_claims_active_slots;
    bool forge_bad_claims_rejections;
    bool forge_bad_claims_unauthenticated;
    bool forge_bad_claims_incomplete;
    uint64_t required_session_id;
    uint64_t required_epoch;
} test_mock_verifier_state_t;

/*
 * [MOCK-ONLY NON-CRYPTOGRAPHIC TEST VERIFIER]
 * Simulates an external control-plane attestation verifier for deterministic unit tests.
 * Never performs real cryptographic signature verification.
 */
static bool test_mock_overflow_verifier_cb(
    const cq0d_overflow_reconciliation_evidence_t *evidence,
    void *verifier_ctx,
    cq0d_overflow_verified_claims_t *out_verified_claims)
{
    static const char mock_tag[] = "MOCK-CTRL-PROOF-V1";
    const size_t mock_tag_len = sizeof(mock_tag) - 1U;
    test_mock_verifier_state_t *state = (test_mock_verifier_state_t *)verifier_ctx;

    if ((evidence == NULL) || (state == NULL) || (out_verified_claims == NULL)) {
        return false;
    }

    state->calls += 1U;
    if (!state->allow) {
        return false;
    }
    if ((evidence->attestation_payload_len < mock_tag_len) ||
        (memcmp(evidence->attestation_payload, mock_tag, mock_tag_len) != 0)) {
        return false;
    }
    if ((state->required_session_id != 0ULL) &&
        (evidence->session_id != state->required_session_id)) {
        return false;
    }
    if ((state->required_epoch != 0ULL) &&
        (evidence->new_overflow_epoch != state->required_epoch)) {
        return false;
    }

    memset(out_verified_claims, 0, sizeof(*out_verified_claims));
    out_verified_claims->struct_size = (uint32_t)sizeof(*out_verified_claims);
    out_verified_claims->authenticated_session_id =
        state->forge_bad_claims_session ? (evidence->session_id + 1ULL) : evidence->session_id;
    out_verified_claims->authenticated_prev_overflow_epoch =
        state->forge_bad_claims_prev_epoch ? (evidence->expected_prev_overflow_epoch + 99ULL)
                                           : evidence->expected_prev_overflow_epoch;
    out_verified_claims->authenticated_new_overflow_epoch = evidence->new_overflow_epoch;
    out_verified_claims->authenticated_verification_generation = evidence->verification_generation;
    out_verified_claims->authenticated_snapshot_timestamp_ns = evidence->snapshot_timestamp_ns;
    out_verified_claims->authenticated_active_slots =
        state->forge_bad_claims_active_slots ? (evidence->expected_active_slots + 1U)
                                             : evidence->expected_active_slots;
    out_verified_claims->authenticated_overflow_rejections =
        state->forge_bad_claims_rejections ? (evidence->observed_overflow_rejections + 1U)
                                           : evidence->observed_overflow_rejections;
    out_verified_claims->authenticated_inventory_complete =
        state->forge_bad_claims_incomplete ? false : evidence->inventory_complete;
    out_verified_claims->authenticated_untracked_lifetimes_terminated =
        evidence->untracked_lifetimes_terminated;
    out_verified_claims->cryptographic_signature_authenticated =
        !state->forge_bad_claims_unauthenticated;
    return true;
}

static cq0d_overflow_reconciliation_evidence_t make_valid_reconcile_evidence(
    const cq0d_context_store_t *store,
    uint64_t new_epoch,
    uint64_t verification_generation,
    uint64_t snapshot_timestamp_ns)
{
    static const char mock_tag[] = "MOCK-CTRL-PROOF-V1";
    const size_t mock_tag_len = sizeof(mock_tag) - 1U;
    cq0d_overflow_reconciliation_evidence_t ev;

    memset(&ev, 0, sizeof(ev));
    ev.struct_size = (uint32_t)sizeof(ev);
    ev.verifier_kind = CQ0D_VERIFIER_SIGNED_CONTROL_PLANE;
    ev.session_id = store->active_session_id;
    ev.expected_prev_overflow_epoch = store->overflow_epoch;
    ev.new_overflow_epoch = new_epoch;
    ev.verification_generation = verification_generation;
    ev.snapshot_timestamp_ns = snapshot_timestamp_ns;
    ev.expected_active_slots = store->active_count;
    ev.observed_overflow_rejections = store->overflow_rejections;
    ev.attestation_payload_len = (uint32_t)mock_tag_len;
    memcpy(ev.attestation_payload, mock_tag, mock_tag_len);
    ev.inventory_complete = true;
    ev.untracked_lifetimes_terminated = true;
    return ev;
}

static cq0d_decision_request_t make_request(
    cq0d_decision_mode_t mode,
    cq0d_ingest_profile_t profile,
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
    req.profile = profile;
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

    ev = make_prod_event(1ULL, 1ULL, 1ULL, 1000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_OK);
    ASSERT_EQ_U64(cq0d_event_enforcement_point(ev.type), CQ0D_ENFORCE_PROCESS);

    ev = make_prod_event(1ULL, 2ULL, 1ULL, 1100ULL, CQ0D_EVENT_IMAGE_MAP, CQ0D_SOURCE_IMAGE_NOTIFY, proc);
    ev.image.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.image.image_id = 0x555ULL;
    ev.image.signer_trust = CQ0D_SIGNER_MICROSOFT_WINDOWS;
    ev.image.is_primary_image = true;
    ev.image.is_signed = true;
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_OK);

    ev = make_prod_event(1ULL, 3ULL, 1ULL, 1200ULL, CQ0D_EVENT_RESOURCE_OPEN, CQ0D_SOURCE_FILE_MINIFILTER, proc);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.volume_id = 1ULL;
    ev.resource.file_id = 42ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_PROTECTED_SECRET;
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_OK);
    ASSERT_EQ_U64(cq0d_event_enforcement_point(ev.type), CQ0D_ENFORCE_FILE);

    ev = make_prod_event(1ULL, 4ULL, 2ULL, 1300ULL, CQ0D_EVENT_RESOURCE_READ_SUCCESS, CQ0D_SOURCE_FILE_MINIFILTER, proc);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.volume_id = 1ULL;
    ev.resource.file_id = 42ULL;
    ev.resource.bytes_transferred = 256ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_PROTECTED_SECRET;
    ev.evidence_flags |= CQ0D_EVIDENCE_READ_BYTES_VERIFIED;
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_OK);

    ev = make_prod_event(1ULL, 5ULL, 1ULL, 1400ULL, CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.protocol = 6U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_OK);
    ASSERT_EQ_U64(cq0d_event_enforcement_point(ev.type), CQ0D_ENFORCE_NETWORK);

    ev = make_prod_event(1ULL, 6ULL, 2ULL, 1500ULL, CQ0D_EVENT_CONNECTION_AUTHORIZED, CQ0D_SOURCE_NETWORK_WFP_ALE, proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 6U;
    ev.network.protocol = 6U;
    ev.network.remote_port = 8443U;
    ev.network.flow_id = 9001ULL;
    ev.network.dest_class = CQ0D_DEST_ALLOWLISTED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_OK);

    ev = make_prod_event(1ULL, 7ULL, 3ULL, 1600ULL, CQ0D_EVENT_CONNECTION_BLOCKED, CQ0D_SOURCE_NETWORK_WFP_ALE, proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.protocol = 6U;
    ev.network.remote_port = 4444U;
    ev.network.dest_class = CQ0D_DEST_BLOCKLISTED;
    ev.operation_status = -1;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_OK);

    ev = make_prod_event(1ULL, 8ULL, 2ULL, 1700ULL, CQ0D_EVENT_PROCESS_EXIT, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_OK);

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

    ev = make_prod_event(1ULL, 1ULL, 1ULL, 2000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ev.struct_size = 16U;
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_ERR_STRUCT_SIZE);

    ev = make_prod_event(1ULL, 1ULL, 1ULL, 2000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ev.schema_major = 99U;
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_ERR_SCHEMA_UNSUPPORTED);

    ev = make_prod_event(1ULL, 1ULL, 1ULL, 2000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ev.session_id = 0ULL;
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_ERR_INVALID_IDS);

    ev = make_prod_event(1ULL, 1ULL, 1ULL, 2000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ev.event_id = 0ULL;
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_ERR_INVALID_IDS);

    ev = make_prod_event(1ULL, 1ULL, 1ULL, 2000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ev.process_id.object_instance_tag = 0ULL;
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_ERR_INVALID_PROCESS_LIFETIME);

    ev = make_prod_event(1ULL, 1ULL, 1ULL, 2000ULL, CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_ERR_SEMANTIC_VIOLATION);

    ev = make_prod_event(1ULL, 2ULL, 1ULL, 2100ULL, CQ0D_EVENT_RESOURCE_OPEN, CQ0D_SOURCE_FILE_MINIFILTER, proc);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 77ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_PROTECTED_SECRET;
    ev.resource.bytes_transferred = 16ULL;
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_ERR_SEMANTIC_VIOLATION);

    ev = make_prod_event(1ULL, 3ULL, 1ULL, 2200ULL, CQ0D_EVENT_RESOURCE_READ_SUCCESS, CQ0D_SOURCE_FILE_MINIFILTER, proc);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 77ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_PROTECTED_SECRET;
    ev.resource.bytes_transferred = 0ULL;
    ev.evidence_flags |= CQ0D_EVIDENCE_READ_BYTES_VERIFIED;
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_ERR_SEMANTIC_VIOLATION);

    ev = make_prod_event(1ULL, 4ULL, 1ULL, 2300ULL, CQ0D_EVENT_CONNECTION_AUTHORIZED, CQ0D_SOURCE_NETWORK_WFP_ALE, proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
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

    ev = make_prod_event(1ULL, 10ULL, 1ULL, 5000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    /* Contiguous sequence 1 on IMAGE_NOTIFY */
    ev = make_prod_event(1ULL, 11ULL, 1ULL, 5100ULL, CQ0D_EVENT_IMAGE_MAP, CQ0D_SOURCE_IMAGE_NOTIFY, proc);
    ev.image.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.image.image_id = 1234ULL;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    /* Contiguous sequence 2 on IMAGE_NOTIFY */
    ev.event_id = 12ULL;
    ev.monotonic_seq = 2ULL;
    ev.timestamp_ns = 5200ULL;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    /* Duplicate sequence 2 on IMAGE_NOTIFY with fresh event_id -> rejected */
    ev.event_id = 13ULL;
    ev.monotonic_seq = 2ULL;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_ERR_DUPLICATE_EVENT);
    ASSERT_EQ_U64(store.duplicate_events_rejected, 1ULL);

    /* Out-of-order seq < 2 on IMAGE_NOTIFY -> rejected */
    ev.event_id = 14ULL;
    ev.monotonic_seq = 1ULL;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_ERR_OUT_OF_ORDER_SEQUENCE);
    ASSERT_EQ_U64(store.out_of_order_events_rejected, 1ULL);

    /* Timestamp regression within IMAGE_NOTIFY despite higher sequence 3 */
    ev.event_id = 15ULL;
    ev.monotonic_seq = 3ULL;
    ev.timestamp_ns = 5199ULL;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_ERR_TIMESTAMP_REGRESSION);
    ASSERT_EQ_U64(store.out_of_order_events_rejected, 2ULL);
    return 0;
}

static int test_pid_reuse_isolation_and_exit_cleanup(void)
{
    cq0d_context_store_t store;
    seq_tracker_t seq;
    cq0d_process_lifetime_id_t proc_a = make_proc_id(4242U, 0xAAAA0001ULL, 20ULL, 10000ULL);
    cq0d_process_lifetime_id_t proc_b = make_proc_id(4242U, 0xBBBB0002ULL, 21ULL, 15000ULL);
    cq0d_event_t ev;
    cq0d_process_context_t snap;
    const cq0d_process_context_t *ctx_a;
    const cq0d_process_context_t *ctx_b;

    seq_tracker_init(&seq);
    ASSERT_EQ_U64(cq0d_context_store_init(&store, 1ULL, 10000000ULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(prime_prod_sensors(&store, 1ULL, 10000ULL), 0);

    ev = make_prod_event(1ULL, 1ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 10000ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc_a);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    ev = make_prod_event(1ULL, 2ULL, seq_next(&seq, CQ0D_SOURCE_FILE_MINIFILTER), 11000ULL,
        CQ0D_EVENT_RESOURCE_READ_SUCCESS, CQ0D_SOURCE_FILE_MINIFILTER, proc_a);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 999ULL;
    ev.resource.bytes_transferred = 64ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_PROTECTED_SECRET;
    ev.evidence_flags |= CQ0D_EVIDENCE_READ_BYTES_VERIFIED;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    ev = make_prod_event(1ULL, 3ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 12000ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc_b);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_ERR_PID_REUSE_CONFLICT);

    ev = make_prod_event(1ULL, 4ULL, seq_next(&seq, CQ0D_SOURCE_NETWORK_WFP_ALE), 12500ULL,
        CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, proc_b);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_ERR_PID_REUSE_CONFLICT);

    ev = make_prod_event(1ULL, 5ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 13000ULL,
        CQ0D_EVENT_PROCESS_EXIT, CQ0D_SOURCE_PROCESS_NOTIFY, proc_a);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, &snap), CQ0D_CTX_OK);
    ASSERT_EQ_U64(snap.lifecycle_state, CQ0D_PROC_EXITING);
    ASSERT_EQ_U64(store.active_count, 0U);
    ASSERT_TRUE(cq0d_context_find_by_lifetime(&store, &proc_a) == NULL);

    ev = make_prod_event(1ULL, 6ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 14000ULL,
        CQ0D_EVENT_PROCESS_EXIT, CQ0D_SOURCE_PROCESS_NOTIFY, proc_a);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_ERR_ALREADY_EXITED);

    ev = make_prod_event(1ULL, 7ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 15000ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc_b);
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
    ASSERT_EQ_U64(prime_prod_sensors(&store, 1ULL, 20000ULL), 0);
    ev = make_prod_event(1ULL, 1ULL, 1ULL, 20000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    ev = make_prod_event(1ULL, 2ULL, 1ULL, 20100ULL, CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, unknown_proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 20100ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_TRUE(res.action != CQ0D_ACTION_ALLOW);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_MISSING_CONTEXT);
    ASSERT_EQ_U64(res.context_freshness, CQ0D_FRESHNESS_MISSING);
    ASSERT_EQ_U64(res.model_generation, 0ULL);

    /* Stale collector heartbeat (eval_now=22000 > hb 20000 + 1000) -> ABSTAIN */
    ev.process_id = proc;
    req = make_request(CQ0D_MODE_SHADOW, CQ0D_PROFILE_PRODUCTION, 1ULL, 22000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_STALE_AGENT);
    ASSERT_EQ_U64(res.collector_freshness, CQ0D_FRESHNESS_STALE);

    /* Telemetry gap flag with fresh context -> ABSTAIN */
    ev.evidence_flags |= CQ0D_EVIDENCE_TELEMETRY_GAP;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 20500ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_INCOMPLETE_TELEMETRY);
    ASSERT_TRUE(res.context_telemetry_incomplete);

    /* Unsupported fast I/O coverage flag -> ABSTAIN */
    ev.evidence_flags &= ~CQ0D_EVIDENCE_TELEMETRY_GAP;
    ev.coverage_flags |= CQ0D_COVERAGE_UNSUPPORTED_FASTIO;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 20500ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_UNSUPPORTED_COVERAGE);
    return 0;
}

static int test_open_vs_read_and_attempt_vs_authorized(void)
{
    cq0d_context_store_t store;
    seq_tracker_t seq;
    cq0d_hard_policy_t pol = make_default_policy(1ULL);
    cq0d_process_lifetime_id_t proc = make_proc_id(606U, 0x6001ULL, 40ULL, 30000ULL);
    cq0d_event_t ev;
    cq0d_decision_request_t req;
    cq0d_decision_result_t res;
    const cq0d_process_context_t *ctx;

    seq_tracker_init(&seq);
    ASSERT_EQ_U64(cq0d_context_store_init(&store, 1ULL, 10000000000ULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(prime_prod_sensors(&store, 1ULL, 30000ULL), 0);

    ev = make_prod_event(1ULL, 100ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 30000ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ev.image.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.image.image_id = 0x777ULL;
    ev.image.signer_trust = CQ0D_SIGNER_AUTHENTICODE_THIRD_PARTY;
    ev.image.is_primary_image = true;
    ev.image.is_signed = true;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    ev = make_prod_event(1ULL, 101ULL, seq_next(&seq, CQ0D_SOURCE_FILE_MINIFILTER), 31000ULL,
        CQ0D_EVENT_RESOURCE_OPEN, CQ0D_SOURCE_FILE_MINIFILTER, proc);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 555ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_PROTECTED_USER_DATA;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    ctx = cq0d_context_find_by_lifetime(&store, &proc);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ_U64(ctx->protected_open_count, 1U);
    ASSERT_EQ_U64(ctx->protected_read_success_count, 0U);
    ASSERT_EQ_U64(ctx->taint_origin_event_id, 0ULL);

    ev = make_prod_event(1ULL, 102ULL, seq_next(&seq, CQ0D_SOURCE_NETWORK_WFP_ALE), 32000ULL,
        CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 32000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ALLOW);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ALLOW_OPEN_WITHOUT_READ_EVIDENCE);

    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(ctx->network_attempt_count, 1U);
    ASSERT_EQ_U64(ctx->network_authorized_count, 0U);

    ev = make_prod_event(1ULL, 103ULL, seq_next(&seq, CQ0D_SOURCE_NETWORK_WFP_ALE), 33000ULL,
        CQ0D_EVENT_CONNECTION_AUTHORIZED, CQ0D_SOURCE_NETWORK_WFP_ALE, proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.flow_id = 44ULL;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(ctx->network_attempt_count, 1U);
    ASSERT_EQ_U64(ctx->network_authorized_count, 1U);

    ev = make_prod_event(1ULL, 104ULL, seq_next(&seq, CQ0D_SOURCE_FILE_MINIFILTER), 34000ULL,
        CQ0D_EVENT_RESOURCE_READ_SUCCESS, CQ0D_SOURCE_FILE_MINIFILTER, proc);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 555ULL;
    ev.resource.bytes_transferred = 4096ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_PROTECTED_USER_DATA;
    ev.evidence_flags |= CQ0D_EVIDENCE_READ_BYTES_VERIFIED;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(ctx->taint_origin_event_id, 104ULL);

    ev = make_prod_event(1ULL, 105ULL, seq_next(&seq, CQ0D_SOURCE_NETWORK_WFP_ALE), 35000ULL,
        CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    req = make_request(CQ0D_MODE_SHADOW, CQ0D_PROFILE_PRODUCTION, 1ULL, 35000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_DENY);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_DENY_BEHAVIOR_TAINT_TO_UNAPPROVED_NET);
    ASSERT_TRUE(res.would_enforce_in_active_mode);
    ASSERT_EQ_U64(res.taint_origin_event_id, 104ULL);

    ev.network.dest_class = CQ0D_DEST_ALLOWLISTED_INTERNAL;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 35000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ALLOW);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ALLOW_INTERNAL_ALLOWLIST);

    ev.network.dest_class = CQ0D_DEST_BLOCKLISTED;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 35000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_DENY);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_DENY_HARD_BLOCKLISTED_DEST);

    ev = make_prod_event(1ULL, 106ULL, seq_next(&seq, CQ0D_SOURCE_FILE_MINIFILTER), 36000ULL,
        CQ0D_EVENT_RESOURCE_OPEN, CQ0D_SOURCE_FILE_MINIFILTER, proc);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 11ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_SYSTEM_CRITICAL;
    ev.resource.is_write_intent = true;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 36000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_DENY);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_DENY_HARD_SYSTEM_CRITICAL_WRITE);
    return 0;
}

static int test_capacity_exhaustion_and_no_silent_eviction(void)
{
    cq0d_context_store_t store;
    seq_tracker_t seq;
    uint32_t i;
    cq0d_process_lifetime_id_t first_proc = make_proc_id(1000U, 0x10000ULL, 1ULL, 1000ULL);
    cq0d_process_lifetime_id_t extra_proc;
    cq0d_event_t ev;

    seq_tracker_init(&seq);
    ASSERT_EQ_U64(cq0d_context_store_init(&store, 1ULL, 1000000ULL), CQ0D_CTX_OK);

    for (i = 0U; i < CQ0D_MAX_PROCESS_CONTEXTS; ++i) {
        cq0d_process_lifetime_id_t p = make_proc_id(
            1000U + i,
            0x10000ULL + i,
            1ULL + i,
            1000ULL + i);
        ev = make_prod_event(1ULL, 1ULL + i, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 1000ULL + i,
            CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, p);
        ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    }

    ASSERT_EQ_U64(store.active_count, CQ0D_MAX_PROCESS_CONTEXTS);

    extra_proc = make_proc_id(9999U, 0x99999ULL, 999ULL, 9000ULL);
    ev = make_prod_event(1ULL, 500ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 9000ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, extra_proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_ERR_CAPACITY_EXHAUSTED);
    ASSERT_EQ_U64(store.overflow_rejections, 1U);
    ASSERT_EQ_U64(store.active_count, CQ0D_MAX_PROCESS_CONTEXTS);
    ASSERT_TRUE(cq0d_context_find_by_lifetime(&store, &first_proc) != NULL);
    ASSERT_TRUE(cq0d_context_find_by_lifetime(&store, &extra_proc) == NULL);

    ev = make_prod_event(1ULL, 501ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 9100ULL,
        CQ0D_EVENT_PROCESS_EXIT, CQ0D_SOURCE_PROCESS_NOTIFY, first_proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(store.active_count, CQ0D_MAX_PROCESS_CONTEXTS - 1U);

    ev = make_prod_event(1ULL, 502ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 9200ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, extra_proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(store.active_count, CQ0D_MAX_PROCESS_CONTEXTS);
    return 0;
}

static int test_policy_mismatch_invalid_inputs_and_boundaries(void)
{
    cq0d_context_store_t store;
    seq_tracker_t seq;
    cq0d_hard_policy_t pol = make_default_policy(2ULL);
    cq0d_process_lifetime_id_t proc = make_proc_id(707U, 0x7001ULL, 50ULL, 40000ULL);
    cq0d_event_t ev;
    cq0d_decision_request_t req;
    cq0d_decision_result_t res;

    seq_tracker_init(&seq);
    ASSERT_EQ_U64(cq0d_context_store_init(&store, 2ULL, 10000ULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(prime_prod_sensors(&store, 1ULL, 40000ULL), 0);
    ev = make_prod_event(1ULL, 1ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 40000ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 99ULL, NULL), CQ0D_CTX_ERR_POLICY_GENERATION_MISMATCH);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 2ULL, NULL), CQ0D_CTX_OK);

    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 3ULL, 40000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_POLICY_GENERATION_MISMATCH);

    req = make_request((cq0d_decision_mode_t)99, CQ0D_PROFILE_PRODUCTION, 2ULL, 40000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_ERR_UNSUPPORTED_MODE);

    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 2ULL, 40000ULL, NULL, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_CORRUPT_OR_INVALID_INPUT);

    store.slots[0].protected_open_count = UINT32_MAX;
    ev = make_prod_event(1ULL, 2ULL, seq_next(&seq, CQ0D_SOURCE_FILE_MINIFILTER), 41000ULL,
        CQ0D_EVENT_RESOURCE_OPEN, CQ0D_SOURCE_FILE_MINIFILTER, proc);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 333ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_PROTECTED_SECRET;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 2ULL, NULL), CQ0D_CTX_ERR_COUNTER_OVERFLOW);
    ASSERT_EQ_U64(store.slots[0].protected_open_count, UINT32_MAX);

    store.slots[0].protected_open_count = 0U;
    ev = make_prod_event(1ULL, 3ULL, seq_next(&seq, CQ0D_SOURCE_FILE_MINIFILTER), 42000ULL,
        CQ0D_EVENT_RESOURCE_READ_SUCCESS, CQ0D_SOURCE_FILE_MINIFILTER, proc);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 333ULL;
    ev.resource.bytes_transferred = 32ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_PROTECTED_SECRET;
    ev.evidence_flags |= CQ0D_EVIDENCE_READ_BYTES_VERIFIED;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 2ULL, NULL), CQ0D_CTX_OK);

    ev = make_prod_event(1ULL, 4ULL, seq_next(&seq, CQ0D_SOURCE_NETWORK_WFP_ALE), 42500ULL,
        CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 2ULL, NULL), CQ0D_CTX_OK);

    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 2ULL, 41000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_DELAYED_EVENT_STREAM);

    pol.read_exfil_window_ns = 100ULL;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 2ULL, 42600ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_TAINT_WINDOW_EXPIRED);
    return 0;
}

static int run_reference_sequence(cq0d_decision_result_t *out_res)
{
    cq0d_context_store_t store;
    seq_tracker_t seq;
    cq0d_hard_policy_t pol = make_default_policy(7ULL);
    cq0d_process_lifetime_id_t proc = make_proc_id(808U, 0x8001ULL, 60ULL, 50000ULL);
    cq0d_event_t ev;
    cq0d_decision_request_t req;

    seq_tracker_init(&seq);
    ASSERT_EQ_U64(cq0d_context_store_init(&store, 7ULL, 10000000ULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(prime_prod_sensors(&store, 1ULL, 50000ULL), 0);

    ev = make_prod_event(1ULL, 10ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 50000ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 7ULL, NULL), CQ0D_CTX_OK);

    ev = make_prod_event(1ULL, 11ULL, seq_next(&seq, CQ0D_SOURCE_FILE_MINIFILTER), 51000ULL,
        CQ0D_EVENT_RESOURCE_READ_SUCCESS, CQ0D_SOURCE_FILE_MINIFILTER, proc);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 888ULL;
    ev.resource.bytes_transferred = 1024ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_PROTECTED_SECRET;
    ev.evidence_flags |= CQ0D_EVIDENCE_READ_BYTES_VERIFIED;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 7ULL, NULL), CQ0D_CTX_OK);

    ev = make_prod_event(1ULL, 12ULL, seq_next(&seq, CQ0D_SOURCE_NETWORK_WFP_ALE), 52000ULL,
        CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;

    req = make_request(CQ0D_MODE_SHADOW, CQ0D_PROFILE_PRODUCTION, 7ULL, 52500ULL, &ev, &store, &pol);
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

static int test_event_identity_and_replay_protection(void)
{
    cq0d_context_store_t store;
    seq_tracker_t seq;
    cq0d_hard_policy_t pol = make_default_policy(1ULL);
    cq0d_process_lifetime_id_t proc = make_proc_id(1111U, 0x1111ULL, 1ULL, 1000ULL);
    cq0d_event_t ev;
    cq0d_decision_request_t req;
    cq0d_decision_result_t res;
    const cq0d_process_context_t *ctx;
    uint32_t i;

    seq_tracker_init(&seq);
    ASSERT_EQ_U64(cq0d_context_store_init(&store, 1ULL, 100000000ULL), CQ0D_CTX_OK);

    ev = make_prod_event(1ULL, 1ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 1000ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    /* Same numeric event_id=1 on a DIFFERENT source (FILE_MINIFILTER) must not collide */
    ev = make_prod_event(1ULL, 1ULL, seq_next(&seq, CQ0D_SOURCE_FILE_MINIFILTER), 1100ULL,
        CQ0D_EVENT_RESOURCE_OPEN, CQ0D_SOURCE_FILE_MINIFILTER, proc);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 777ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_PROTECTED_SECRET;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    /* Replay exact (session, source, event_id=1) with SAME sequence */
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_ERR_DUPLICATE_EVENT);

    /* Replay exact (session, source, event_id=1) with NEW incremented sequence */
    ev.monotonic_seq = seq.next_seq[CQ0D_SOURCE_FILE_MINIFILTER];
    ev.timestamp_ns = 1200ULL;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_ERR_DUPLICATE_EVENT);

    ctx = cq0d_context_find_by_lifetime(&store, &proc);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ_U64(ctx->protected_open_count, 1U);

    /* Exit process and attempt replay of event_id=1 (PROCESS_CREATE) with incremented seq */
    ev = make_prod_event(1ULL, 2ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 1300ULL,
        CQ0D_EVENT_PROCESS_EXIT, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    ev = make_prod_event(1ULL, 1ULL, seq.next_seq[CQ0D_SOURCE_PROCESS_NOTIFY], 1400ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_ERR_DUPLICATE_EVENT);

    /* Exhaust bounded deduplication retention window (128 entries) and verify explicit truncation flag */
    proc = make_proc_id(1112U, 0x1112ULL, 2ULL, 2000ULL);
    ev = make_prod_event(1ULL, 10ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 2000ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    for (i = 0U; i < CQ0D_REPLAY_WINDOW_CAPACITY; ++i) {
        ev = make_prod_event(1ULL, 1000ULL + i, seq_next(&seq, CQ0D_SOURCE_FILE_MINIFILTER), 2100ULL + i,
            CQ0D_EVENT_RESOURCE_OPEN, CQ0D_SOURCE_FILE_MINIFILTER, proc);
        ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
        ev.resource.file_id = 777ULL;
        ev.resource.resource_class = CQ0D_RESOURCE_PROTECTED_USER_DATA;
        ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    }

    ASSERT_TRUE(store.replay_history_truncated);
    ASSERT_TRUE(store.replay_window_evictions > 0ULL);

    /* Policy configured to abstain on replay truncation fails safe to ABSTAIN */
    ASSERT_EQ_U64(prime_prod_sensors(&store, 1ULL, 3000ULL), 0);
    pol.abstain_on_replay_truncation = true;
    ev = make_prod_event(1ULL, 5000ULL, seq_next(&seq, CQ0D_SOURCE_NETWORK_WFP_ALE), 3000ULL,
        CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 3000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_REPLAY_WINDOW_TRUNCATED);
    return 0;
}

static int test_sequence_gaps_concurrent_sources_and_session_restart(void)
{
    cq0d_context_store_t store;
    cq0d_hard_policy_t pol = make_default_policy(1ULL);
    cq0d_process_lifetime_id_t proc = make_proc_id(2222U, 0x2222ULL, 1ULL, 10000ULL);
    cq0d_event_t ev;
    cq0d_decision_request_t req;
    cq0d_decision_result_t res;
    const cq0d_process_context_t *ctx;

    ASSERT_EQ_U64(cq0d_context_store_init(&store, 1ULL, 1000000ULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(prime_prod_sensors(&store, 10ULL, 10000ULL), 0);

    /* Concurrent source seq=1 across Process + Image + File + Network -> no false out-of-order or gaps */
    ev = make_prod_event(10ULL, 1ULL, 1ULL, 10000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    ev = make_prod_event(10ULL, 1ULL, 1ULL, 10001ULL, CQ0D_EVENT_IMAGE_MAP, CQ0D_SOURCE_IMAGE_NOTIFY, proc);
    ev.image.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.image.image_id = 111ULL;
    ev.image.signer_trust = CQ0D_SIGNER_MICROSOFT_WINDOWS;
    ev.image.is_primary_image = true;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    ev = make_prod_event(10ULL, 1ULL, 1ULL, 10002ULL, CQ0D_EVENT_RESOURCE_OPEN, CQ0D_SOURCE_FILE_MINIFILTER, proc);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 222ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_DEVELOPER_WORKSPACE;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    ASSERT_TRUE(!store.stream_telemetry_incomplete);
    ASSERT_EQ_U64(store.sequence_gap_events, 0U);

    /* Unexplained sequence jump on FILE_MINIFILTER (1 -> 5 misses seqs 2, 3, 4 = 3 events) */
    ev = make_prod_event(10ULL, 2ULL, 5ULL, 10010ULL, CQ0D_EVENT_RESOURCE_OPEN, CQ0D_SOURCE_FILE_MINIFILTER, proc);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 223ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_DEVELOPER_WORKSPACE;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    ASSERT_EQ_U64(store.sequence_gap_events, 1U);
    ASSERT_EQ_U64(store.total_missed_sequences, 3ULL);
    ASSERT_TRUE(store.stream_telemetry_incomplete);
    ctx = cq0d_context_find_by_lifetime(&store, &proc);
    ASSERT_TRUE((ctx != NULL) && ctx->telemetry_incomplete);

    /* Never treat unexplained sequence gap as complete ALLOW */
    ev = make_prod_event(10ULL, 1ULL, 1ULL, 10020ULL, CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 10020ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_INCOMPLETE_TELEMETRY);

    /* Session regression (session 9 < 10) rejected */
    ev = make_prod_event(9ULL, 3ULL, 1ULL, 10030ULL, CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_ERR_SESSION_REGRESSION);

    /* Clean agent/session restart (session 10 -> 11, seq resets to 1) transitions cleanly */
    ev = make_prod_event(11ULL, 1ULL, 1ULL, 10040ULL, CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(store.active_session_id, 11ULL);
    ASSERT_EQ_U64(store.session_restart_count, 1U);
    return 0;
}

static int test_taint_policy_modes_and_expiration_boundaries(void)
{
    cq0d_context_store_t store;
    seq_tracker_t seq;
    cq0d_hard_policy_t pol = make_default_policy(1ULL);
    cq0d_process_lifetime_id_t proc = make_proc_id(3333U, 0x3333ULL, 1ULL, 10000ULL);
    cq0d_event_t ev;
    cq0d_decision_request_t req;
    cq0d_decision_result_t res;

    seq_tracker_init(&seq);
    ASSERT_EQ_U64(cq0d_context_store_init(&store, 1ULL, 1000000000ULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(prime_prod_sensors(&store, 1ULL, 10000ULL), 0);

    /* Unsigned process reads PROTECTED_SECRET at ts=11000 */
    ev = make_prod_event(1ULL, 1ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 10000ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ev.image.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.image.image_id = 0x9001ULL;
    ev.image.signer_trust = CQ0D_SIGNER_UNSIGNED;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    ev = make_prod_event(1ULL, 2ULL, seq_next(&seq, CQ0D_SOURCE_FILE_MINIFILTER), 11000ULL,
        CQ0D_EVENT_RESOURCE_READ_SUCCESS, CQ0D_SOURCE_FILE_MINIFILTER, proc);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 404ULL;
    ev.resource.bytes_transferred = 128ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_PROTECTED_SECRET;
    ev.evidence_flags |= CQ0D_EVIDENCE_READ_BYTES_VERIFIED;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    ev = make_prod_event(1ULL, 3ULL, seq_next(&seq, CQ0D_SOURCE_NETWORK_WFP_ALE), 12000ULL,
        CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;

    pol.read_exfil_window_ns = 1000ULL;

    /* 1. TIME_WINDOW_BOUNDED: at exact boundary elapsed == 1000 (11000 + 1000 = 12000) -> active DENY */
    pol.taint_mode = CQ0D_TAINT_MODE_TIME_WINDOW_BOUNDED;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 12000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_DENY);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_DENY_BEHAVIOR_TAINT_TO_UNAPPROVED_NET);

    /* At boundary + 1 (12001): TIME_WINDOW_BOUNDED expires -> ABSTAIN_TAINT_WINDOW_EXPIRED */
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 12001ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_TAINT_WINDOW_EXPIRED);

    /* With abstain_on_expired_taint == false -> explicit ALLOW_POST_TAINT_WINDOW_EXPIRED */
    pol.abstain_on_expired_taint = false;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 12001ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ALLOW);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ALLOW_POST_TAINT_WINDOW_EXPIRED);

    /* 2. HYBRID_FLOOR_STICKY: unsigned secret floor remains sticky DENY even past window */
    pol.abstain_on_expired_taint = true;
    pol.taint_mode = CQ0D_TAINT_MODE_HYBRID_FLOOR_STICKY;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 12001ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_DENY);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_DENY_HARD_UNSIGNED_SECRET_NET);

    /* 3. STICKY_LIFETIME: even well after 1000ns (eval_now = 50000), taint remains active -> DENY */
    pol.taint_mode = CQ0D_TAINT_MODE_STICKY_LIFETIME;
    ASSERT_EQ_U64(cq0d_context_record_agent_heartbeat(&store, 1ULL, 50000ULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(cq0d_context_record_collector_heartbeat(&store, CQ0D_SOURCE_NETWORK_WFP_ALE, 1ULL, 50000ULL), CQ0D_CTX_OK);
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 50000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_DENY);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_DENY_HARD_UNSIGNED_SECRET_NET);
    return 0;
}

static int test_synthetic_event_isolation(void)
{
    cq0d_context_store_t prod_store;
    cq0d_context_store_t test_store;
    cq0d_hard_policy_t pol = make_default_policy(1ULL);
    cq0d_process_lifetime_id_t proc = make_proc_id(4444U, 0x4444ULL, 1ULL, 10000ULL);
    cq0d_event_t syn_ev;
    cq0d_decision_request_t req;
    cq0d_decision_result_t res;

    ASSERT_EQ_U64(cq0d_context_store_init(&prod_store, 1ULL, 1000000ULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(cq0d_context_store_init_with_profile(
        &test_store, CQ0D_PROFILE_SYNTHETIC_TEST, 1ULL, 1000000ULL, 0ULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(cq0d_context_record_agent_heartbeat(&test_store, 1ULL, 10000ULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(cq0d_context_record_collector_heartbeat(&test_store, CQ0D_SOURCE_PROCESS_NOTIFY, 1ULL, 10000ULL), CQ0D_CTX_OK);

    /* Synthetic harness + fixture bit MUST be rejected by production validation & store */
    syn_ev = make_prod_event(1ULL, 1ULL, 1ULL, 10000ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_SYNTHETIC_HARNESS, proc);
    syn_ev.evidence_flags |= CQ0D_EVIDENCE_SYNTHETIC_FIXTURE;

    ASSERT_EQ_U64(cq0d_event_validate(&syn_ev), CQ0D_EVENT_ERR_SYNTHETIC_IN_PRODUCTION);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&prod_store, &syn_ev, 1ULL, NULL), CQ0D_CTX_ERR_SYNTHETIC_REJECTED);
    ASSERT_EQ_U64(prod_store.synthetic_events_rejected, 1U);

    /* Production decision evaluator fail-abstains with explicit synthetic rejection reason */
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 10000ULL, &syn_ev, &prod_store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_SYNTHETIC_EVENT_IN_PROD);
    ASSERT_TRUE(res.is_synthetic_evaluation);

    /* Even a real source carrying CQ0D_EVIDENCE_SYNTHETIC_FIXTURE is rejected in production */
    syn_ev = make_prod_event(1ULL, 2ULL, 1ULL, 10000ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    syn_ev.evidence_flags |= CQ0D_EVIDENCE_SYNTHETIC_FIXTURE;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&prod_store, &syn_ev, 1ULL, NULL), CQ0D_CTX_ERR_SYNTHETIC_REJECTED);

    /* Synthetic test store accepts synthetic fixture when using SYNTHETIC_TEST profile */
    ASSERT_EQ_U64(cq0d_context_ingest_event(&test_store, &syn_ev, 1ULL, NULL), CQ0D_CTX_OK);

    /* Cross-profile request mismatch is blocked */
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 10000ULL, &syn_ev, &test_store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_ERR_PROFILE_MISMATCH);

    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_SYNTHETIC_TEST, 1ULL, 10000ULL, &syn_ev, &test_store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ALLOW);
    ASSERT_TRUE(res.is_synthetic_evaluation);
    return 0;
}

static int test_separated_freshness_model(void)
{
    cq0d_context_store_t store;
    seq_tracker_t seq;
    cq0d_hard_policy_t pol = make_default_policy(1ULL);
    cq0d_process_lifetime_id_t proc = make_proc_id(5555U, 0x5555ULL, 1ULL, 1000ULL);
    cq0d_event_t ev;
    cq0d_decision_request_t req;
    cq0d_decision_result_t res;

    seq_tracker_init(&seq);
    /* Collector stale threshold = 1000ns, max_event_delay = 500ns */
    ASSERT_EQ_U64(cq0d_context_store_init_with_profile(
        &store, CQ0D_PROFILE_PRODUCTION, 1ULL, 1000ULL, 500ULL), CQ0D_CTX_OK);

    ev = make_prod_event(1ULL, 1ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 1000ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    /* Process stays completely idle until 60000ns, while agent and collector keep heartbeating at 59800ns */
    ASSERT_EQ_U64(cq0d_context_record_agent_heartbeat(&store, 1ULL, 59800ULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(cq0d_context_record_collector_heartbeat(&store, CQ0D_SOURCE_NETWORK_WFP_ALE, 1ULL, 59800ULL), CQ0D_CTX_OK);

    ev = make_prod_event(1ULL, 2ULL, seq_next(&seq, CQ0D_SOURCE_NETWORK_WFP_ALE), 59900ULL,
        CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;

    /* Idle process is FRESH -> ALLOW (never falsely marked stale!) */
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 60000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.process_freshness, CQ0D_FRESHNESS_FRESH);
    ASSERT_EQ_U64(res.collector_freshness, CQ0D_FRESHNESS_FRESH);
    ASSERT_EQ_U64(res.stream_freshness, CQ0D_FRESHNESS_FRESH);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ALLOW);

    /* Delayed event (timestamp=59000, eval_now=60000 -> lag 1000 > max_event_delay 500) -> ABSTAIN_DELAYED_EVENT_STREAM */
    ev.timestamp_ns = 59000ULL;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 60000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.stream_freshness, CQ0D_FRESHNESS_STALE);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_DELAYED_EVENT_STREAM);

    /* Explicit max_process_idle_ns configured -> idle process becomes STALE -> ABSTAIN_STALE_CONTEXT */
    ev.timestamp_ns = 60000ULL;
    pol.max_process_idle_ns = 5000ULL;
    ASSERT_EQ_U64(cq0d_context_record_agent_heartbeat(&store, 1ULL, 60000ULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(cq0d_context_record_collector_heartbeat(&store, CQ0D_SOURCE_NETWORK_WFP_ALE, 1ULL, 60000ULL), CQ0D_CTX_OK);
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 60000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.process_freshness, CQ0D_FRESHNESS_STALE);
    ASSERT_EQ_U64(res.collector_freshness, CQ0D_FRESHNESS_FRESH);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_STALE_CONTEXT);
    return 0;
}

static int test_evidence_retention_and_taint_provenance(void)
{
    cq0d_context_store_t store;
    seq_tracker_t seq;
    cq0d_hard_policy_t pol = make_default_policy(1ULL);
    cq0d_process_lifetime_id_t proc = make_proc_id(6666U, 0x6666ULL, 1ULL, 10000ULL);
    cq0d_event_t ev;
    cq0d_decision_request_t req;
    cq0d_decision_result_t res;
    const cq0d_process_context_t *ctx;
    uint32_t i;

    seq_tracker_init(&seq);
    ASSERT_EQ_U64(cq0d_context_store_init(&store, 1ULL, 10000000ULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(prime_prod_sensors(&store, 1ULL, 10000ULL), 0);

    ev = make_prod_event(1ULL, 1ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 10000ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    /* Taint event ID = 2 */
    ev = make_prod_event(1ULL, 2ULL, seq_next(&seq, CQ0D_SOURCE_FILE_MINIFILTER), 10100ULL,
        CQ0D_EVENT_RESOURCE_READ_SUCCESS, CQ0D_SOURCE_FILE_MINIFILTER, proc);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 700ULL;
    ev.resource.bytes_transferred = 512ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_PROTECTED_SECRET;
    ev.evidence_flags |= CQ0D_EVIDENCE_READ_BYTES_VERIFIED;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    /* Push 10 more RESOURCE_OPEN events so rolling window of 8 overflows and discards event_id=2 from refs[] */
    for (i = 0U; i < 10U; ++i) {
        ev = make_prod_event(1ULL, 10ULL + i, seq_next(&seq, CQ0D_SOURCE_FILE_MINIFILTER), 10200ULL + i,
            CQ0D_EVENT_RESOURCE_OPEN, CQ0D_SOURCE_FILE_MINIFILTER, proc);
        ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
        ev.resource.file_id = 800ULL + i;
        ev.resource.resource_class = CQ0D_RESOURCE_DEVELOPER_WORKSPACE;
        ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    }

    ctx = cq0d_context_find_by_lifetime(&store, &proc);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ_U64(ctx->taint_origin_event_id, 2ULL);
    ASSERT_EQ_U64(ctx->evidence_ref_count, CQ0D_MAX_EVIDENCE_REFS);
    ASSERT_TRUE(ctx->evidence_history_truncated);
    ASSERT_EQ_U64(ctx->total_evidence_events_seen, 12U);
    ASSERT_EQ_U64(ctx->evidence_refs_discarded, 4U);

    ev = make_prod_event(1ULL, 99ULL, seq_next(&seq, CQ0D_SOURCE_NETWORK_WFP_ALE), 10300ULL,
        CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;

    req = make_request(CQ0D_MODE_SHADOW, CQ0D_PROFILE_PRODUCTION, 1ULL, 10350ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.taint_origin_event_id, 2ULL);
    ASSERT_TRUE(res.evidence_history_truncated);
    ASSERT_EQ_U64(res.discarded_evidence_ref_count, 4U);
    return 0;
}

static int test_strict_validation_and_store_corruption_bounds(void)
{
    cq0d_context_store_t store;
    cq0d_context_store_t corrupt;
    cq0d_hard_policy_t pol = make_default_policy(1ULL);
    cq0d_process_lifetime_id_t proc = make_proc_id(7777U, 0x7777ULL, 1ULL, 10000ULL);
    cq0d_event_t ev;
    cq0d_decision_request_t req;
    cq0d_decision_result_t res;

    ASSERT_EQ_U64(cq0d_context_store_init(&store, 1ULL, 1000000ULL), CQ0D_CTX_OK);

    /* Non-zero reserved byte rejected */
    ev = make_prod_event(1ULL, 1ULL, 1ULL, 10000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ev.reserved = 1U;
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_ERR_NONZERO_RESERVED);

    ev = make_prod_event(1ULL, 1ULL, 1ULL, 10000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ev.image.reserved[3] = 0xAAU;
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_ERR_NONZERO_RESERVED);

    /* Unknown evidence / coverage bits rejected */
    ev = make_prod_event(1ULL, 1ULL, 1ULL, 10000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ev.evidence_flags |= (1U << 30);
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_ERR_UNKNOWN_FLAGS);

    ev = make_prod_event(1ULL, 1ULL, 1ULL, 10000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ev.coverage_flags |= (1U << 29);
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_ERR_UNKNOWN_FLAGS);

    /* Out-of-range sub-enum classes rejected */
    ev = make_prod_event(1ULL, 1ULL, 1ULL, 10000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ev.image.signer_trust = (cq0d_signer_trust_t)99;
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_ERR_INVALID_CLASS);

    ev = make_prod_event(1ULL, 1ULL, 1ULL, 10000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ev.resource.resource_class = (cq0d_resource_class_t)99;
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_ERR_INVALID_CLASS);

    ev = make_prod_event(1ULL, 1ULL, 1ULL, 10000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ev.network.dest_class = (cq0d_dest_class_t)99;
    ASSERT_EQ_U64(cq0d_event_validate(&ev), CQ0D_EVENT_ERR_INVALID_CLASS);

    /* Corrupt policy padding or enum rejected */
    pol.taint_mode = CQ0D_TAINT_MODE_INVALID;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 10000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_ERR_INVALID_POLICY);
    pol = make_default_policy(1ULL);

    /* Corrupt store invariants (must not trigger OOB reads under ASan!) */
    corrupt = store;
    corrupt.tombstone_count = 99999U;
    ASSERT_TRUE(!cq0d_context_store_is_valid(&corrupt));
    ASSERT_TRUE(cq0d_context_find_by_lifetime(&corrupt, &proc) == NULL);
    ev = make_prod_event(1ULL, 1ULL, 1ULL, 10000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&corrupt, &ev, 1ULL, NULL), CQ0D_CTX_ERR_CORRUPT_STORE);
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 10000ULL, &ev, &corrupt, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_ERR_CORRUPT_STORE);

    corrupt = store;
    corrupt.replay_count = 99999U;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&corrupt, &ev, 1ULL, NULL), CQ0D_CTX_ERR_CORRUPT_STORE);

    corrupt = store;
    corrupt.slots[0].evidence_ref_count = 99999U;
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_ERR_CORRUPT_STORE);
    return 0;
}

static int test_decision_vs_enforcement_semantics(void)
{
    cq0d_context_store_t store;
    cq0d_hard_policy_t pol = make_default_policy(1ULL);
    cq0d_process_lifetime_id_t proc = make_proc_id(8888U, 0x8888ULL, 1ULL, 10000ULL);
    cq0d_event_t ev;
    cq0d_decision_request_t req;
    cq0d_decision_result_t res;

    ASSERT_EQ_U64(cq0d_context_store_init(&store, 1ULL, 1000000ULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(prime_prod_sensors(&store, 1ULL, 10000ULL), 0);
    ev = make_prod_event(1ULL, 1ULL, 1ULL, 10000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    ev = make_prod_event(1ULL, 2ULL, 1ULL, 10100ULL, CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_BLOCKLISTED;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;

    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 10100ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.proposed_action, CQ0D_ACTION_DENY);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_DENY);
    ASSERT_EQ_U64(res.enforcement_outcome, CQ0D_OUTCOME_NOT_ENFORCED_AUDIT_ONLY);
    ASSERT_TRUE(res.would_enforce_in_active_mode);
    ASSERT_TRUE(!res.confidence_is_calibrated);

    req = make_request(CQ0D_MODE_SHADOW, CQ0D_PROFILE_PRODUCTION, 1ULL, 10100ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.proposed_action, CQ0D_ACTION_DENY);
    ASSERT_EQ_U64(res.enforcement_outcome, CQ0D_OUTCOME_NOT_ENFORCED_SHADOW);
    ASSERT_TRUE(!res.confidence_is_calibrated);
    return 0;
}

static uint32_t xorshift32(uint32_t *state)
{
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

static int test_deterministic_mutation_fuzz_corpus(void)
{
    cq0d_context_store_t store;
    cq0d_hard_policy_t pol = make_default_policy(1ULL);
    cq0d_process_lifetime_id_t base_proc = make_proc_id(9090U, 0x9090ULL, 1ULL, 1000ULL);
    cq0d_event_t base_ev;
    uint32_t seed = 0x5A17C0DEu;
    uint32_t iter;

    ASSERT_EQ_U64(cq0d_context_store_init(&store, 1ULL, 100000ULL), CQ0D_CTX_OK);
    base_ev = make_prod_event(1ULL, 1ULL, 1ULL, 1000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, base_proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &base_ev, 1ULL, NULL), CQ0D_CTX_OK);

    for (iter = 0U; iter < 25000U; ++iter) {
        uint8_t buf[sizeof(cq0d_event_t)];
        cq0d_event_t mutated;
        cq0d_decision_request_t req;
        cq0d_decision_result_t res;
        uint32_t byte_idx;
        cq0d_event_status_t ev_st;

        memcpy(buf, &base_ev, sizeof(buf));
        for (byte_idx = 0U; byte_idx < 6U; ++byte_idx) {
            uint32_t r = xorshift32(&seed);
            uint32_t pos = r % (uint32_t)sizeof(buf);
            buf[pos] ^= (uint8_t)(r >> 16);
        }
        memcpy(&mutated, buf, sizeof(mutated));

        ev_st = cq0d_event_validate_with_profile(&mutated, CQ0D_PROFILE_PRODUCTION);
        req = make_request(
            (iter & 1U) ? CQ0D_MODE_SHADOW : CQ0D_MODE_AUDIT_ONLY,
            CQ0D_PROFILE_PRODUCTION,
            1ULL,
            1500ULL,
            &mutated,
            &store,
            &pol);
        ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
        ASSERT_TRUE(!res.confidence_is_calibrated);
        ASSERT_TRUE(
            (res.enforcement_outcome == CQ0D_OUTCOME_NOT_ENFORCED_AUDIT_ONLY) ||
            (res.enforcement_outcome == CQ0D_OUTCOME_NOT_ENFORCED_SHADOW) ||
            (res.enforcement_outcome == CQ0D_OUTCOME_FAIL_SAFE_ABSTAIN));

        /* Corrupt/invalid events must never produce an unjustified ALLOW */
        if (ev_st != CQ0D_EVENT_OK) {
            ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
        }
    }

    return 0;
}

static int test_recoverable_stream_degradation_and_false_recovery_prevention(void)
{
    cq0d_context_store_t store;
    cq0d_hard_policy_t pol = make_default_policy(1ULL);
    cq0d_process_lifetime_id_t proc_old = make_proc_id(9101U, 0xA101ULL, 1ULL, 1000ULL);
    cq0d_process_lifetime_id_t proc_new = make_proc_id(9102U, 0xA102ULL, 2ULL, 5000ULL);
    cq0d_event_t ev;
    cq0d_decision_request_t req;
    cq0d_decision_result_t res;
    const cq0d_process_context_t *ctx_old;
    const cq0d_process_context_t *ctx_new;
    uint32_t i;

    ASSERT_EQ_U64(cq0d_context_store_init(&store, 1ULL, 1000000ULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(prime_prod_sensors(&store, 1ULL, 1000ULL), 0);

    ev = make_prod_event(1ULL, 1ULL, 1ULL, 1000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc_old);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    ev = make_prod_event(1ULL, 1ULL, 1ULL, 1100ULL, CQ0D_EVENT_RESOURCE_OPEN, CQ0D_SOURCE_FILE_MINIFILTER, proc_old);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 101ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_DEVELOPER_WORKSPACE;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    /* Sequence jump (1 -> 5) degrades FILE_MINIFILTER and taints proc_old */
    ev = make_prod_event(1ULL, 2ULL, 5ULL, 1200ULL, CQ0D_EVENT_RESOURCE_OPEN, CQ0D_SOURCE_FILE_MINIFILTER, proc_old);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 102ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_DEVELOPER_WORKSPACE;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    ASSERT_EQ_U64(store.source_streams[CQ0D_SOURCE_FILE_MINIFILTER].health_state, CQ0D_STREAM_DEGRADED_GAP);
    ASSERT_TRUE(store.stream_telemetry_incomplete);

    /* One contiguous event WITHOUT explicit recovery checkpoint must NOT heal degradation */
    ev = make_prod_event(1ULL, 3ULL, 6ULL, 1300ULL, CQ0D_EVENT_RESOURCE_OPEN, CQ0D_SOURCE_FILE_MINIFILTER, proc_old);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 103ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_DEVELOPER_WORKSPACE;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(store.source_streams[CQ0D_SOURCE_FILE_MINIFILTER].health_state, CQ0D_STREAM_DEGRADED_GAP);
    ASSERT_TRUE(store.stream_telemetry_incomplete);

    /* Explicit recovery checkpoint begins RECOVERING (epoch=1) */
    ASSERT_EQ_U64(cq0d_context_begin_source_recovery(&store, CQ0D_SOURCE_FILE_MINIFILTER, 1ULL, 1ULL, 1350ULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(store.source_streams[CQ0D_SOURCE_FILE_MINIFILTER].health_state, CQ0D_STREAM_RECOVERING);
    ASSERT_TRUE(store.stream_telemetry_incomplete);

    /* Feed threshold-1 contiguous events -> still RECOVERING (cannot prematurely heal) */
    for (i = 0U; i < (CQ0D_DEFAULT_RECOVERY_THRESHOLD - 1U); ++i) {
        ev = make_prod_event(1ULL, 10ULL + i, 7ULL + i, 1400ULL + i, CQ0D_EVENT_RESOURCE_OPEN, CQ0D_SOURCE_FILE_MINIFILTER, proc_old);
        ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
        ev.resource.file_id = 200ULL + i;
        ev.resource.resource_class = CQ0D_RESOURCE_DEVELOPER_WORKSPACE;
        ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
        ASSERT_EQ_U64(store.source_streams[CQ0D_SOURCE_FILE_MINIFILTER].health_state, CQ0D_STREAM_RECOVERING);
        ASSERT_TRUE(store.stream_telemetry_incomplete);
    }

    /* Final contiguous clean event completes threshold -> HEALTHY, preserving historical gaps */
    ev = make_prod_event(1ULL, 99ULL, 7ULL + (CQ0D_DEFAULT_RECOVERY_THRESHOLD - 1U), 2000ULL,
        CQ0D_EVENT_RESOURCE_OPEN, CQ0D_SOURCE_FILE_MINIFILTER, proc_old);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 300ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_DEVELOPER_WORKSPACE;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    ASSERT_EQ_U64(store.source_streams[CQ0D_SOURCE_FILE_MINIFILTER].health_state, CQ0D_STREAM_HEALTHY);
    ASSERT_TRUE(!store.stream_telemetry_incomplete);
    ASSERT_TRUE(store.source_streams[CQ0D_SOURCE_FILE_MINIFILTER].historical_gap_recorded);
    ASSERT_EQ_U64(store.source_streams[CQ0D_SOURCE_FILE_MINIFILTER].historical_gap_events, 1ULL);
    ASSERT_EQ_U64(store.source_streams[CQ0D_SOURCE_FILE_MINIFILTER].missed_seq_count, 3ULL);
    ASSERT_EQ_U64(store.total_missed_sequences, 3ULL);

    /* Old contaminated process NEVER silently becomes clean */
    ctx_old = cq0d_context_find_by_lifetime(&store, &proc_old);
    ASSERT_TRUE((ctx_old != NULL) && ctx_old->telemetry_incomplete);

    ev = make_prod_event(1ULL, 100ULL, 1ULL, 5100ULL, CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, proc_old);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 5100ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_INCOMPLETE_TELEMETRY);

    /* New process created AFTER legitimate stream recovery starts clean -> ALLOW */
    ev = make_prod_event(1ULL, 2ULL, 2ULL, 5000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc_new);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ctx_new = cq0d_context_find_by_lifetime(&store, &proc_new);
    ASSERT_TRUE((ctx_new != NULL) && !ctx_new->telemetry_incomplete);

    ev = make_prod_event(1ULL, 101ULL, 1ULL, 5200ULL, CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, proc_new);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 5200ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ALLOW);
    return 0;
}

static int test_two_stage_ingest_receipt_vs_context_failures(void)
{
    cq0d_context_store_t store;
    seq_tracker_t seq;
    cq0d_ingest_receipt_t rcpt;
    cq0d_process_lifetime_id_t proc = make_proc_id(9201U, 0xB201ULL, 1ULL, 1000ULL);
    cq0d_process_lifetime_id_t missing_proc = make_proc_id(9202U, 0xB202ULL, 2ULL, 1100ULL);
    cq0d_process_lifetime_id_t dead_proc = make_proc_id(9203U, 0xB203ULL, 3ULL, 1200ULL);
    cq0d_process_lifetime_id_t reuse_proc = make_proc_id(9201U, 0xB299ULL, 4ULL, 1300ULL);
    cq0d_event_t ev;

    seq_tracker_init(&seq);
    ASSERT_EQ_U64(cq0d_context_store_init(&store, 1ULL, 1000000ULL), CQ0D_CTX_OK);

    ev = make_prod_event(1ULL, 1ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 1000ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event_ex(&store, &ev, 1ULL, &rcpt, NULL), CQ0D_CTX_OK);
    ASSERT_TRUE(rcpt.syntax_valid && rcpt.sequence_accepted && rcpt.replay_recorded && rcpt.context_updated);

    /* 1. NOT_FOUND advances Stage 1 sequence/replay despite Stage 2 failure */
    ev = make_prod_event(1ULL, 1ULL, seq_next(&seq, CQ0D_SOURCE_FILE_MINIFILTER), 1100ULL,
        CQ0D_EVENT_RESOURCE_OPEN, CQ0D_SOURCE_FILE_MINIFILTER, missing_proc);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 50ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_PROTECTED_SECRET;
    ASSERT_EQ_U64(cq0d_context_ingest_event_ex(&store, &ev, 1ULL, &rcpt, NULL), CQ0D_CTX_ERR_NOT_FOUND);
    ASSERT_TRUE(rcpt.syntax_valid && rcpt.sequence_accepted && rcpt.replay_recorded && !rcpt.context_updated);
    ASSERT_EQ_U64(rcpt.context_status, CQ0D_CTX_ERR_NOT_FOUND);

    /* Replaying event_id=1 even with new seq is blocked at Stage 1 */
    ev.monotonic_seq = seq.next_seq[CQ0D_SOURCE_FILE_MINIFILTER];
    ASSERT_EQ_U64(cq0d_context_ingest_event_ex(&store, &ev, 1ULL, &rcpt, NULL), CQ0D_CTX_ERR_DUPLICATE_EVENT);
    ASSERT_TRUE(!rcpt.sequence_accepted);

    /* Next contiguous seq=2 on FILE_MINIFILTER causes ZERO false sequence_gap_events */
    ev = make_prod_event(1ULL, 2ULL, seq_next(&seq, CQ0D_SOURCE_FILE_MINIFILTER), 1200ULL,
        CQ0D_EVENT_RESOURCE_OPEN, CQ0D_SOURCE_FILE_MINIFILTER, proc);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 51ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_PROTECTED_SECRET;
    ASSERT_EQ_U64(cq0d_context_ingest_event_ex(&store, &ev, 1ULL, &rcpt, NULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(store.sequence_gap_events, 0U);
    ASSERT_EQ_U64(store.total_missed_sequences, 0ULL);

    /* 2. ALREADY_EXITED advances Stage 1 sequence cleanly */
    ev = make_prod_event(1ULL, 2ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 1300ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, dead_proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ev = make_prod_event(1ULL, 3ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 1400ULL,
        CQ0D_EVENT_PROCESS_EXIT, CQ0D_SOURCE_PROCESS_NOTIFY, dead_proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    ev = make_prod_event(1ULL, 3ULL, seq_next(&seq, CQ0D_SOURCE_FILE_MINIFILTER), 1500ULL,
        CQ0D_EVENT_RESOURCE_OPEN, CQ0D_SOURCE_FILE_MINIFILTER, dead_proc);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 52ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_PROTECTED_SECRET;
    ASSERT_EQ_U64(cq0d_context_ingest_event_ex(&store, &ev, 1ULL, &rcpt, NULL), CQ0D_CTX_ERR_ALREADY_EXITED);
    ASSERT_TRUE(rcpt.sequence_accepted && rcpt.replay_recorded && !rcpt.context_updated);

    /* 3. PID_REUSE_CONFLICT advances Stage 1 cleanly */
    ev = make_prod_event(1ULL, 4ULL, seq_next(&seq, CQ0D_SOURCE_FILE_MINIFILTER), 1600ULL,
        CQ0D_EVENT_RESOURCE_OPEN, CQ0D_SOURCE_FILE_MINIFILTER, reuse_proc);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 53ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_PROTECTED_SECRET;
    ASSERT_EQ_U64(cq0d_context_ingest_event_ex(&store, &ev, 1ULL, &rcpt, NULL), CQ0D_CTX_ERR_PID_REUSE_CONFLICT);
    ASSERT_TRUE(rcpt.sequence_accepted && !rcpt.context_updated);

    /* 4. COUNTER_OVERFLOW advances Stage 1 cleanly without losing seq 5 */
    store.slots[0].protected_open_count = UINT32_MAX;
    ev = make_prod_event(1ULL, 5ULL, seq_next(&seq, CQ0D_SOURCE_FILE_MINIFILTER), 1700ULL,
        CQ0D_EVENT_RESOURCE_OPEN, CQ0D_SOURCE_FILE_MINIFILTER, proc);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 54ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_PROTECTED_SECRET;
    ASSERT_EQ_U64(cq0d_context_ingest_event_ex(&store, &ev, 1ULL, &rcpt, NULL), CQ0D_CTX_ERR_COUNTER_OVERFLOW);
    ASSERT_TRUE(rcpt.sequence_accepted && rcpt.replay_recorded && !rcpt.context_updated);
    ASSERT_EQ_U64(store.slots[0].protected_open_count, UINT32_MAX);

    /* Next valid event at seq 6 still sees ZERO false source sequence gaps */
    store.slots[0].protected_open_count = 0U;
    ev = make_prod_event(1ULL, 6ULL, seq_next(&seq, CQ0D_SOURCE_FILE_MINIFILTER), 1800ULL,
        CQ0D_EVENT_RESOURCE_OPEN, CQ0D_SOURCE_FILE_MINIFILTER, proc);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 55ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_PROTECTED_SECRET;
    ASSERT_EQ_U64(cq0d_context_ingest_event_ex(&store, &ev, 1ULL, &rcpt, NULL), CQ0D_CTX_OK);
    ASSERT_TRUE(rcpt.context_updated);
    ASSERT_EQ_U64(store.sequence_gap_events, 0U);
    ASSERT_EQ_U64(store.context_mutation_failures, 4U);
    return 0;
}

static int test_capacity_exhaustion_degradation_and_recovery(void)
{
    cq0d_context_store_t store;
    seq_tracker_t seq;
    cq0d_hard_policy_t pol = make_default_policy(1ULL);
    cq0d_process_lifetime_id_t first_proc = make_proc_id(5000U, 0x50000ULL, 1ULL, 1000ULL);
    cq0d_process_lifetime_id_t second_proc = make_proc_id(5001U, 0x50001ULL, 2ULL, 1001ULL);
    cq0d_process_lifetime_id_t overflow_proc = make_proc_id(9901U, 0x99901ULL, 999ULL, 5000ULL);
    cq0d_process_lifetime_id_t post_proc = make_proc_id(9902U, 0x99902ULL, 1000ULL, 7000ULL);
    cq0d_ingest_receipt_t rcpt;
    cq0d_event_t ev;
    cq0d_decision_request_t req;
    cq0d_decision_result_t res;
    const cq0d_process_context_t *ctx_second;
    const cq0d_process_context_t *ctx_post;
    test_mock_verifier_state_t verifier_state;
    uint32_t i;

    seq_tracker_init(&seq);
    memset(&verifier_state, 0, sizeof(verifier_state));
    verifier_state.allow = true;
    ASSERT_EQ_U64(cq0d_context_store_init_with_verifier(&store, CQ0D_PROFILE_PRODUCTION, 1ULL, 1000000ULL, 0ULL, test_mock_overflow_verifier_cb, &verifier_state), CQ0D_CTX_OK);
    ASSERT_EQ_U64(prime_prod_sensors(&store, 1ULL, 1000ULL), 0);

    for (i = 0U; i < CQ0D_MAX_PROCESS_CONTEXTS; ++i) {
        cq0d_process_lifetime_id_t p = make_proc_id(5000U + i, 0x50000ULL + i, 1ULL + i, 1000ULL + i);
        ev = make_prod_event(1ULL, 1ULL + i, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 1000ULL + i,
            CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, p);
        ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    }

    /* 65th process fails CAPACITY_EXHAUSTED: Stage 1 recorded, capacity_degraded set */
    ev = make_prod_event(1ULL, 500ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 5000ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, overflow_proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event_ex(&store, &ev, 1ULL, &rcpt, NULL), CQ0D_CTX_ERR_CAPACITY_EXHAUSTED);
    ASSERT_TRUE(rcpt.sequence_accepted && rcpt.replay_recorded && !rcpt.context_updated);
    ASSERT_TRUE(store.capacity_degraded);
    ASSERT_TRUE(cq0d_context_is_lifetime_overflow_rejected(&store, &overflow_proc));
    ASSERT_EQ_U64(store.sequence_gap_events, 0U);

    /* Decisions for overflowed lifetime or active process during overflow yield ABSTAIN_CAPACITY_OVERFLOW */
    ev = make_prod_event(1ULL, 501ULL, 1ULL, 5100ULL, CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, overflow_proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 5100ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_CAPACITY_OVERFLOW);

    ev.process_id = second_proc;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 5100ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_CAPACITY_OVERFLOW);

    /* Free slot #1, but recovery is blocked while overflow_proc is still active/unretired */
    ev = make_prod_event(1ULL, 502ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 5200ULL,
        CQ0D_EVENT_PROCESS_EXIT, CQ0D_SOURCE_PROCESS_NOTIFY, first_proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(cq0d_context_recover_capacity(&store, 1ULL), CQ0D_CTX_ERR_RECOVERY_PRECONDITION);

    /* Exit overflow_proc -> NOT_FOUND on process table, retires overflow record cleanly -> recovery succeeds */
    ev = make_prod_event(1ULL, 503ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 5300ULL,
        CQ0D_EVENT_PROCESS_EXIT, CQ0D_SOURCE_PROCESS_NOTIFY, overflow_proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_ERR_NOT_FOUND);
    ASSERT_EQ_U64(store.overflow_untracked_events, 1ULL);
    ASSERT_TRUE(!cq0d_context_is_lifetime_overflow_rejected(&store, &overflow_proc));
    ASSERT_EQ_U64(cq0d_context_recover_capacity(&store, 1ULL), CQ0D_CTX_OK);
    ASSERT_TRUE(!store.capacity_degraded);

    /* Old process from overflow interval retains incomplete flag; new process starts clean */
    ctx_second = cq0d_context_find_by_lifetime(&store, &second_proc);
    ASSERT_TRUE((ctx_second != NULL) && ctx_second->telemetry_incomplete);

    ev = make_prod_event(1ULL, 504ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 7000ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, post_proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ctx_post = cq0d_context_find_by_lifetime(&store, &post_proc);
    ASSERT_TRUE((ctx_post != NULL) && !ctx_post->telemetry_incomplete);

    ASSERT_EQ_U64(prime_prod_sensors(&store, 1ULL, 7000ULL), 0);
    ev = make_prod_event(1ULL, 505ULL, 1ULL, 7100ULL, CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, post_proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 7100ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ALLOW);
    return 0;
}

static int test_agent_vs_source_heartbeat_and_startup(void)
{
    cq0d_context_store_t store;
    cq0d_hard_policy_t pol = make_default_policy(1ULL);
    cq0d_process_lifetime_id_t proc = make_proc_id(9301U, 0xC301ULL, 1ULL, 1000ULL);
    cq0d_event_t ev;
    cq0d_decision_request_t req;
    cq0d_decision_result_t res;

    ASSERT_EQ_U64(cq0d_context_store_init(&store, 1ULL, 1000ULL), CQ0D_CTX_OK);

    /* Startup before any heartbeat: agent and sources report MISSING */
    ASSERT_EQ_U64(cq0d_context_compute_agent_freshness(&store, 1000ULL), CQ0D_FRESHNESS_MISSING);
    ASSERT_EQ_U64(cq0d_context_compute_source_freshness(&store, CQ0D_SOURCE_NETWORK_WFP_ALE, 1000ULL), CQ0D_FRESHNESS_MISSING);

    /* Synthetic heartbeat source rejected in production */
    ASSERT_EQ_U64(cq0d_context_record_collector_heartbeat(&store, CQ0D_SOURCE_SYNTHETIC_HARNESS, 1ULL, 1000ULL), CQ0D_CTX_ERR_SYNTHETIC_REJECTED);

    /* Create process (source event does NOT refresh independent agent heartbeat) */
    ev = make_prod_event(1ULL, 1ULL, 1ULL, 1000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(cq0d_context_compute_agent_freshness(&store, 1000ULL), CQ0D_FRESHNESS_MISSING);
    ASSERT_EQ_U64(cq0d_context_record_agent_heartbeat(&store, 1ULL, 1000ULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(cq0d_context_record_collector_heartbeat(&store, CQ0D_SOURCE_FILE_MINIFILTER, 1ULL, 1000ULL), CQ0D_CTX_OK);

    /* NETWORK_WFP_ALE never initialized yet -> decision fails ABSTAIN_COLLECTOR_NOT_INITIALIZED */
    ev = make_prod_event(1ULL, 2ULL, 1ULL, 1500ULL, CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 1500ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_COLLECTOR_NOT_INITIALIZED);

    /* Session regression blocked in heartbeat; session 2 resets per-source heartbeats cleanly */
    ASSERT_EQ_U64(cq0d_context_record_agent_heartbeat(&store, 2ULL, 1500ULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(cq0d_context_compute_source_freshness(&store, CQ0D_SOURCE_FILE_MINIFILTER, 1500ULL), CQ0D_FRESHNESS_MISSING);
    ASSERT_EQ_U64(cq0d_context_record_collector_heartbeat(&store, CQ0D_SOURCE_FILE_MINIFILTER, 1ULL, 1600ULL), CQ0D_CTX_ERR_SESSION_REGRESSION);

    /* Initialize FILE_MINIFILTER in session 2 at 1500, then let ONLY FILE_MINIFILTER stall until 5000 */
    ASSERT_EQ_U64(cq0d_context_record_collector_heartbeat(&store, CQ0D_SOURCE_FILE_MINIFILTER, 2ULL, 1500ULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(cq0d_context_record_agent_heartbeat(&store, 2ULL, 5000ULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(cq0d_context_record_collector_heartbeat(&store, CQ0D_SOURCE_NETWORK_WFP_ALE, 2ULL, 5000ULL), CQ0D_CTX_OK);

    ASSERT_EQ_U64(cq0d_context_compute_agent_freshness(&store, 5000ULL), CQ0D_FRESHNESS_FRESH);
    ASSERT_EQ_U64(cq0d_context_compute_source_freshness(&store, CQ0D_SOURCE_NETWORK_WFP_ALE, 5000ULL), CQ0D_FRESHNESS_FRESH);
    ASSERT_EQ_U64(cq0d_context_compute_source_freshness(&store, CQ0D_SOURCE_FILE_MINIFILTER, 5000ULL), CQ0D_FRESHNESS_STALE);

    /* File check against stalled FILE_MINIFILTER abstains as STALE_COLLECTOR even with live Agent + Network */
    ev = make_prod_event(2ULL, 10ULL, 1ULL, 5000ULL, CQ0D_EVENT_RESOURCE_OPEN, CQ0D_SOURCE_FILE_MINIFILTER, proc);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 444ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_DEVELOPER_WORKSPACE;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 5000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.agent_freshness, CQ0D_FRESHNESS_FRESH);
    ASSERT_EQ_U64(res.source_freshness, CQ0D_FRESHNESS_STALE);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_STALE_COLLECTOR);
    return 0;
}

static int test_replay_truncation_epoch_rotation(void)
{
    cq0d_context_store_t store;
    seq_tracker_t seq;
    cq0d_hard_policy_t pol = make_default_policy(1ULL);
    cq0d_process_lifetime_id_t proc = make_proc_id(9401U, 0xD401ULL, 1ULL, 1000ULL);
    cq0d_event_t ev;
    cq0d_decision_request_t req;
    cq0d_decision_result_t res;
    uint32_t i;

    seq_tracker_init(&seq);
    ASSERT_EQ_U64(cq0d_context_store_init(&store, 1ULL, 10000000ULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(prime_prod_sensors(&store, 1ULL, 1000ULL), 0);

    ev = make_prod_event(1ULL, 1ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 1000ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    for (i = 0U; i < CQ0D_REPLAY_WINDOW_CAPACITY; ++i) {
        ev = make_prod_event(1ULL, 100ULL + i, seq_next(&seq, CQ0D_SOURCE_FILE_MINIFILTER), 1100ULL + i,
            CQ0D_EVENT_RESOURCE_OPEN, CQ0D_SOURCE_FILE_MINIFILTER, proc);
        ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
        ev.resource.file_id = 300ULL;
        ev.resource.resource_class = CQ0D_RESOURCE_DEVELOPER_WORKSPACE;
        ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    }

    ASSERT_TRUE(store.replay_history_truncated);
    ASSERT_EQ_U64(store.replay_window_evictions, 1ULL);

    ev = make_prod_event(1ULL, 9999ULL, seq_next(&seq, CQ0D_SOURCE_NETWORK_WFP_ALE), 2000ULL,
        CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;

    /* Production default: sequence-bounded after window -> normal volume stays ALLOW while reporting truncation */
    pol.replay_truncation_policy = CQ0D_REPLAY_POLICY_SEQUENCE_BOUNDED_AFTER_WINDOW;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 2000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ALLOW);
    ASSERT_TRUE(res.replay_history_truncated);

    /* Strict fail-closed policy abstains until epoch rotation */
    pol.replay_truncation_policy = CQ0D_REPLAY_POLICY_ABSTAIN_UNTIL_EPOCH_ROTATION;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 2000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_REPLAY_WINDOW_TRUNCATED);

    /* Rotate replay epoch -> truncation cleared cleanly while cumulative eviction stats stay preserved */
    ASSERT_EQ_U64(cq0d_context_rotate_replay_epoch(&store, 1ULL), CQ0D_CTX_ERR_RECOVERY_PRECONDITION);
    ASSERT_EQ_U64(cq0d_context_rotate_replay_epoch(&store, 2ULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(store.replay_epoch, 2ULL);
    ASSERT_TRUE(!store.replay_history_truncated);
    ASSERT_EQ_U64(store.replay_window_evictions, 1ULL);

    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 2000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ALLOW);
    return 0;
}

static int test_overflow_history_truncation_and_epoch_reconciliation(void)
{
    cq0d_context_store_t store;
    seq_tracker_t seq;
    cq0d_hard_policy_t pol = make_default_policy(1ULL);
    cq0d_process_lifetime_id_t first_proc = make_proc_id(6000U, 0x60000ULL, 1ULL, 1000ULL);
    cq0d_process_lifetime_id_t active_proc = make_proc_id(6001U, 0x60001ULL, 2ULL, 1001ULL);
    cq0d_process_lifetime_id_t post_proc = make_proc_id(9950U, 0x99950ULL, 999ULL, 9000ULL);
    cq0d_process_lifetime_id_t overflow_procs[20];
    cq0d_event_t ev;
    cq0d_decision_request_t req;
    cq0d_decision_result_t res;
    const cq0d_process_context_t *ctx_active;
    const cq0d_process_context_t *ctx_post;
    test_mock_verifier_state_t verifier_state;
    uint32_t i;

    seq_tracker_init(&seq);
    memset(&verifier_state, 0, sizeof(verifier_state));
    verifier_state.allow = true;
    ASSERT_EQ_U64(cq0d_context_store_init_with_verifier(&store, CQ0D_PROFILE_PRODUCTION, 1ULL, 1000000ULL, 0ULL, test_mock_overflow_verifier_cb, &verifier_state), CQ0D_CTX_OK);
    ASSERT_EQ_U64(prime_prod_sensors(&store, 1ULL, 1000ULL), 0);

    for (i = 0U; i < CQ0D_MAX_PROCESS_CONTEXTS; ++i) {
        cq0d_process_lifetime_id_t p = make_proc_id(6000U + i, 0x60000ULL + i, 1ULL + i, 1000ULL + i);
        ev = make_prod_event(1ULL, 1ULL + i, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 1000ULL + i,
            CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, p);
        ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    }

    /* Reject 20 concurrently active processes (> 16 overflow capacity) -> overflows truncate cleanly */
    for (i = 0U; i < 20U; ++i) {
        overflow_procs[i] = make_proc_id(8000U + i, 0x80000ULL + i, 100ULL + i, 3000ULL + i);
        ev = make_prod_event(1ULL, 200ULL + i, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 3000ULL + i,
            CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, overflow_procs[i]);
        ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_ERR_CAPACITY_EXHAUSTED);
    }

    ASSERT_EQ_U64(store.overflow_rejections, 20U);
    ASSERT_EQ_U64(store.overflow_count, CQ0D_OVERFLOW_TRACK_CAPACITY);
    ASSERT_TRUE(store.overflow_history_truncated);
    ASSERT_EQ_U64(store.overflow_evicted_active_count, 4U);
    ASSERT_TRUE(store.capacity_degraded);

    /* Free a table slot AND exit all 16 surviving entries in overflow_records[4..19] */
    ev = make_prod_event(1ULL, 300ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 4000ULL,
        CQ0D_EVENT_PROCESS_EXIT, CQ0D_SOURCE_PROCESS_NOTIFY, first_proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    for (i = 4U; i < 20U; ++i) {
        ev = make_prod_event(1ULL, 301ULL + i, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 4100ULL + i,
            CQ0D_EVENT_PROCESS_EXIT, CQ0D_SOURCE_PROCESS_NOTIFY, overflow_procs[i]);
        ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_ERR_NOT_FOUND);
    }

    /* Even though surviving ring entries are retired, overflow_history_truncated MUST refuse ordinary recovery! */
    ASSERT_EQ_U64(cq0d_context_recover_capacity(&store, 1ULL), CQ0D_CTX_ERR_RECOVERY_PRECONDITION);
    ASSERT_TRUE(store.capacity_degraded);

    /* Decisions stay conservative while overflow truncation remains unresolved */
    ev = make_prod_event(1ULL, 400ULL, seq_next(&seq, CQ0D_SOURCE_NETWORK_WFP_ALE), 5000ULL,
        CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, active_proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 5000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_CAPACITY_OVERFLOW);

    /* Authoritative reconciliation using pre-registered mock verifier + bound evidence */
    {
        cq0d_overflow_reconciliation_evidence_t rec_ev;

        rec_ev = make_valid_reconcile_evidence(&store, 1ULL, 1ULL, 6000ULL);
        ASSERT_EQ_U64(cq0d_context_reconcile_overflow_epoch(&store, &rec_ev), CQ0D_CTX_ERR_RECOVERY_PRECONDITION);

        rec_ev = make_valid_reconcile_evidence(&store, 2ULL, 1ULL, 100ULL);
        ASSERT_EQ_U64(cq0d_context_reconcile_overflow_epoch(&store, &rec_ev), CQ0D_CTX_ERR_RECOVERY_PRECONDITION);

        rec_ev = make_valid_reconcile_evidence(&store, 2ULL, 1ULL, 6000ULL);
        rec_ev.session_id = 2ULL;
        ASSERT_EQ_U64(cq0d_context_reconcile_overflow_epoch(&store, &rec_ev), CQ0D_CTX_ERR_SESSION_MISMATCH);

        rec_ev = make_valid_reconcile_evidence(&store, 2ULL, 1ULL, 6000ULL);
        ASSERT_EQ_U64(cq0d_context_reconcile_overflow_epoch(&store, &rec_ev), CQ0D_CTX_OK);
        ASSERT_EQ_U64(verifier_state.calls, 1ULL);
        ASSERT_EQ_U64(store.last_verification_generation, 1ULL);
    }

    ASSERT_EQ_U64(store.overflow_epoch, 2ULL);
    ASSERT_EQ_U64(store.overflow_reconciliation_count, 1U);
    ASSERT_TRUE(!store.overflow_history_truncated);
    ASSERT_TRUE(!store.capacity_degraded);
    ASSERT_EQ_U64(store.overflow_rejections, 20U);

    /* Old process stays incomplete; new post-reconciliation process starts clean */
    ctx_active = cq0d_context_find_by_lifetime(&store, &active_proc);
    ASSERT_TRUE((ctx_active != NULL) && ctx_active->telemetry_incomplete);

    ev = make_prod_event(1ULL, 500ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 9000ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, post_proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ctx_post = cq0d_context_find_by_lifetime(&store, &post_proc);
    ASSERT_TRUE((ctx_post != NULL) && !ctx_post->telemetry_incomplete);

    ASSERT_EQ_U64(prime_prod_sensors(&store, 1ULL, 9000ULL), 0);
    ev = make_prod_event(1ULL, 501ULL, seq_next(&seq, CQ0D_SOURCE_NETWORK_WFP_ALE), 9100ULL,
        CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, post_proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 9100ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ALLOW);
    return 0;
}

static int test_parent_lineage_resolution_and_consistency(void)
{
    cq0d_context_store_t store;
    seq_tracker_t seq;
    cq0d_hard_policy_t pol = make_default_policy(1ULL);
    cq0d_process_lifetime_id_t root_p = make_proc_id(101U, 0x101ULL, 1ULL, 1000ULL);
    cq0d_process_lifetime_id_t child_linked = make_proc_id(102U, 0x102ULL, 2ULL, 1100ULL);
    cq0d_process_lifetime_id_t exited_parent = make_proc_id(103U, 0x103ULL, 3ULL, 1200ULL);
    cq0d_process_lifetime_id_t child_exited_p = make_proc_id(104U, 0x104ULL, 4ULL, 1400ULL);
    cq0d_process_lifetime_id_t missing_parent = make_proc_id(105U, 0x105ULL, 5ULL, 100ULL);
    cq0d_process_lifetime_id_t child_missing_p = make_proc_id(106U, 0x106ULL, 6ULL, 1500ULL);
    cq0d_process_lifetime_id_t child_unknown_p = make_proc_id(107U, 0x107ULL, 7ULL, 1600ULL);
    cq0d_event_t ev;
    cq0d_decision_request_t req;
    cq0d_decision_result_t res;
    const cq0d_process_context_t *ctx;

    seq_tracker_init(&seq);
    ASSERT_EQ_U64(cq0d_context_store_init(&store, 1ULL, 1000000ULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(prime_prod_sensors(&store, 1ULL, 1000ULL), 0);

    /* 1. Root process (parent_presence == MISSING) */
    ev = make_prod_event(1ULL, 1ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 1000ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, root_p);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ctx = cq0d_context_find_by_lifetime(&store, &root_p);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ_U64(ctx->lineage_status, CQ0D_LINEAGE_ROOT_PROCESS);
    ASSERT_TRUE(!ctx->telemetry_incomplete);

    /* 2. Active linked child (parent_presence == PRESENT and parent found) */
    ev = make_prod_event(1ULL, 2ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 1100ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, child_linked);
    ev.parent_presence = CQ0D_PRESENCE_PRESENT;
    ev.parent_id = root_p;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ctx = cq0d_context_find_by_lifetime(&store, &child_linked);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ_U64(ctx->lineage_status, CQ0D_LINEAGE_PARENT_LINKED);
    ASSERT_TRUE(!ctx->telemetry_incomplete);
    ASSERT_EQ_U64(cq0d_context_find_by_lifetime(&store, &root_p)->child_process_count, 1U);

    /* Subsequent spoofed parent_id on child_linked rejected with PARENT_MISMATCH */
    ev = make_prod_event(1ULL, 3ULL, seq_next(&seq, CQ0D_SOURCE_FILE_MINIFILTER), 1150ULL,
        CQ0D_EVENT_RESOURCE_OPEN, CQ0D_SOURCE_FILE_MINIFILTER, child_linked);
    ev.parent_presence = CQ0D_PRESENCE_PRESENT;
    ev.parent_id = missing_parent;
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 77ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_DEVELOPER_WORKSPACE;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_ERR_PARENT_MISMATCH);

    /* 3. Exited parent distinguished from never-observed parent */
    ev = make_prod_event(1ULL, 4ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 1200ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, exited_parent);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ev = make_prod_event(1ULL, 5ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 1300ULL,
        CQ0D_EVENT_PROCESS_EXIT, CQ0D_SOURCE_PROCESS_NOTIFY, exited_parent);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    ev = make_prod_event(1ULL, 6ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 1400ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, child_exited_p);
    ev.parent_presence = CQ0D_PRESENCE_PRESENT;
    ev.parent_id = exited_parent;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ctx = cq0d_context_find_by_lifetime(&store, &child_exited_p);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ_U64(ctx->lineage_status, CQ0D_LINEAGE_PARENT_EXITED);
    ASSERT_TRUE(cq0d_lifetime_id_equals(&ctx->parent_identity, &exited_parent));
    ASSERT_TRUE(ctx->telemetry_incomplete);
    ASSERT_TRUE((ctx->incomplete_reason_flags & CQ0D_INCOMPLETE_PARENT_LINEAGE) != 0U);

    /* 4. Unavailable parent context preserves evidence and abstains in decision */
    ev = make_prod_event(1ULL, 7ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 1500ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, child_missing_p);
    ev.parent_presence = CQ0D_PRESENCE_PRESENT;
    ev.parent_id = missing_parent;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ctx = cq0d_context_find_by_lifetime(&store, &child_missing_p);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ_U64(ctx->lineage_status, CQ0D_LINEAGE_PARENT_CONTEXT_UNAVAILABLE);
    ASSERT_TRUE(cq0d_lifetime_id_equals(&ctx->parent_identity, &missing_parent));
    ASSERT_TRUE(ctx->telemetry_incomplete);

    /* 5. Unknown/unsupported parent presence */
    ev = make_prod_event(1ULL, 8ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 1600ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, child_unknown_p);
    ev.parent_presence = CQ0D_PRESENCE_UNKNOWN;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ctx = cq0d_context_find_by_lifetime(&store, &child_unknown_p);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ_U64(ctx->lineage_status, CQ0D_LINEAGE_PARENT_UNKNOWN_OR_UNSUPPORTED);
    ASSERT_TRUE(ctx->telemetry_incomplete);

    /* Decision evaluation: linked child allows, unavailable-parent child ABSTAINS with INCOMPLETE_LINEAGE */
    ev = make_prod_event(1ULL, 20ULL, 1ULL, 2000ULL, CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, child_linked);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 2000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.lineage_status, CQ0D_LINEAGE_PARENT_LINKED);
    ASSERT_TRUE(res.lineage_is_resolved);
    ASSERT_TRUE(!res.lineage_override_applied);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ALLOW);

    ev.process_id = child_missing_p;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 2000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.lineage_status, CQ0D_LINEAGE_PARENT_CONTEXT_UNAVAILABLE);
    ASSERT_TRUE(!res.lineage_is_resolved);
    ASSERT_TRUE(!res.lineage_override_applied);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_INCOMPLETE_LINEAGE);
    return 0;
}

static int test_recovery_strict_session_binding_and_interruption(void)
{
    cq0d_context_store_t store;
    cq0d_process_lifetime_id_t proc = make_proc_id(9501U, 0xE501ULL, 1ULL, 1000ULL);
    cq0d_event_t ev;

    ASSERT_EQ_U64(cq0d_context_store_init(&store, 1ULL, 1000000ULL), CQ0D_CTX_OK);

    /* Unactivated store (active_session_id == 0) rejects recovery & capacity calls with SESSION_MISMATCH */
    ASSERT_EQ_U64(cq0d_context_begin_source_recovery(&store, CQ0D_SOURCE_FILE_MINIFILTER, 1ULL, 1ULL, 1000ULL),
        CQ0D_CTX_ERR_SESSION_MISMATCH);
    ASSERT_EQ_U64(cq0d_context_recover_capacity(&store, 1ULL), CQ0D_CTX_ERR_SESSION_MISMATCH);

    /* Start session 5 */
    ev = make_prod_event(5ULL, 1ULL, 1ULL, 1000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    /* Induce gap on FILE_MINIFILTER in session 5 */
    ev = make_prod_event(5ULL, 10ULL, 4ULL, 1100ULL, CQ0D_EVENT_RESOURCE_OPEN, CQ0D_SOURCE_FILE_MINIFILTER, proc);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 55ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_DEVELOPER_WORKSPACE;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(store.source_streams[CQ0D_SOURCE_FILE_MINIFILTER].health_state, CQ0D_STREAM_DEGRADED_GAP);

    /* Future session 6 and regressed session 4 are both strictly rejected */
    ASSERT_EQ_U64(cq0d_context_begin_source_recovery(&store, CQ0D_SOURCE_FILE_MINIFILTER, 6ULL, 1ULL, 1200ULL),
        CQ0D_CTX_ERR_SESSION_MISMATCH);
    ASSERT_EQ_U64(cq0d_context_begin_source_recovery(&store, CQ0D_SOURCE_FILE_MINIFILTER, 4ULL, 1ULL, 1200ULL),
        CQ0D_CTX_ERR_SESSION_REGRESSION);

    /* Matching session 5 succeeds -> transitions to RECOVERING */
    ASSERT_EQ_U64(cq0d_context_begin_source_recovery(&store, CQ0D_SOURCE_FILE_MINIFILTER, 5ULL, 1ULL, 1200ULL),
        CQ0D_CTX_OK);
    ASSERT_EQ_U64(store.source_streams[CQ0D_SOURCE_FILE_MINIFILTER].health_state, CQ0D_STREAM_RECOVERING);

    /* Replay protection remains active during recovery */
    ev = make_prod_event(5ULL, 10ULL, 5ULL, 1250ULL, CQ0D_EVENT_RESOURCE_OPEN, CQ0D_SOURCE_FILE_MINIFILTER, proc);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 55ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_DEVELOPER_WORKSPACE;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_ERR_DUPLICATE_EVENT);

    /* Mid-recovery session restart (session 5 -> 6 via Agent heartbeat) aborts in-flight RECOVERING -> DEGRADED_GAP */
    ASSERT_EQ_U64(cq0d_context_record_agent_heartbeat(&store, 6ULL, 1300ULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(store.active_session_id, 6ULL);
    ASSERT_EQ_U64(store.source_streams[CQ0D_SOURCE_FILE_MINIFILTER].health_state, CQ0D_STREAM_DEGRADED_GAP);
    ASSERT_EQ_U64(store.source_streams[CQ0D_SOURCE_FILE_MINIFILTER].consecutive_healthy_events, 0ULL);
    /* Monotonic recovery_epoch preserved across session restarts: reusing epoch 1 fails */
    ASSERT_EQ_U64(cq0d_context_begin_source_recovery(&store, CQ0D_SOURCE_FILE_MINIFILTER, 6ULL, 1ULL, 1350ULL),
        CQ0D_CTX_ERR_RECOVERY_PRECONDITION);
    ASSERT_EQ_U64(cq0d_context_begin_source_recovery(&store, CQ0D_SOURCE_FILE_MINIFILTER, 6ULL, 2ULL, 1350ULL),
        CQ0D_CTX_OK);
    return 0;
}

static int test_independent_agent_vs_source_heartbeat_semantics(void)
{
    cq0d_context_store_t store;
    cq0d_hard_policy_t pol = make_default_policy(1ULL);
    cq0d_process_lifetime_id_t proc = make_proc_id(9601U, 0xF601ULL, 1ULL, 1000ULL);
    cq0d_event_t ev;
    cq0d_decision_request_t req;
    cq0d_decision_result_t res;

    ASSERT_EQ_U64(cq0d_context_store_init(&store, 1ULL, 1000ULL), CQ0D_CTX_OK);

    /* Source event + source collector heartbeat MUST NOT update agent_last_heartbeat_ns */
    ev = make_prod_event(1ULL, 1ULL, 1ULL, 1000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(cq0d_context_record_collector_heartbeat(&store, CQ0D_SOURCE_NETWORK_WFP_ALE, 1ULL, 2000ULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(store.agent_last_heartbeat_ns, 0ULL);
    ASSERT_EQ_U64(cq0d_context_compute_agent_freshness(&store, 2000ULL), CQ0D_FRESHNESS_MISSING);
    ASSERT_EQ_U64(cq0d_context_compute_source_freshness(&store, CQ0D_SOURCE_NETWORK_WFP_ALE, 2000ULL), CQ0D_FRESHNESS_FRESH);

    /* Decision sees FRESH source while Agent is MISSING -> ABSTAIN_COLLECTOR_NOT_INITIALIZED */
    ev = make_prod_event(1ULL, 2ULL, 1ULL, 2000ULL, CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 2000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.agent_freshness, CQ0D_FRESHNESS_MISSING);
    ASSERT_EQ_U64(res.source_freshness, CQ0D_FRESHNESS_FRESH);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_COLLECTOR_NOT_INITIALIZED);

    /* Only dedicated Agent heartbeat updates agent_last_heartbeat_ns (and never refreshes stalled source!) */
    ASSERT_EQ_U64(cq0d_context_record_agent_heartbeat(&store, 1ULL, 2000ULL), CQ0D_CTX_OK);
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 2000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ALLOW);

    /* Source continues heartbeating up to 5000 while Agent stops at 2000 -> STALE_AGENT */
    ASSERT_EQ_U64(cq0d_context_record_collector_heartbeat(&store, CQ0D_SOURCE_NETWORK_WFP_ALE, 1ULL, 5000ULL), CQ0D_CTX_OK);
    ev.timestamp_ns = 5000ULL;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 5000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.agent_freshness, CQ0D_FRESHNESS_STALE);
    ASSERT_EQ_U64(res.source_freshness, CQ0D_FRESHNESS_FRESH);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_STALE_AGENT);
    return 0;
}

static int test_store_invariant_checks_for_stage_b112_fields(void)
{
    cq0d_context_store_t store;
    cq0d_context_store_t corrupt;

    ASSERT_EQ_U64(cq0d_context_store_init(&store, 1ULL, 1000000ULL), CQ0D_CTX_OK);
    ASSERT_TRUE(cq0d_context_store_is_valid(&store));

    corrupt = store;
    corrupt.overflow_epoch = 0ULL;
    ASSERT_TRUE(!cq0d_context_store_is_valid(&corrupt));

    corrupt = store;
    corrupt.slots[0].lineage_status = (cq0d_lineage_status_t)99;
    ASSERT_TRUE(!cq0d_context_store_is_valid(&corrupt));

    corrupt = store;
    corrupt.slots[0].reserved = 1U;
    ASSERT_TRUE(!cq0d_context_store_is_valid(&corrupt));

    corrupt = store;
    corrupt.overflow_count = 1U;
    corrupt.overflow_records[0].reserved[0] = 0x55U;
    ASSERT_TRUE(!cq0d_context_store_is_valid(&corrupt));
    return 0;
}

static int test_b1121_overflow_reconciliation_evidence_and_verifier_trust(void)
{
    cq0d_context_store_t store_unverified;
    cq0d_context_store_t store;
    seq_tracker_t seq;
    cq0d_process_lifetime_id_t first_proc = make_proc_id(7000U, 0x70000ULL, 1ULL, 1000ULL);
    cq0d_process_lifetime_id_t overflow_procs[20];
    cq0d_overflow_reconciliation_evidence_t ev_rec;
    test_mock_verifier_state_t verifier_state;
    cq0d_event_t ev;
    uint32_t i;

    seq_tracker_init(&seq);
    memset(&verifier_state, 0, sizeof(verifier_state));
    verifier_state.allow = true;
    verifier_state.required_session_id = 1ULL;
    verifier_state.required_epoch = 2ULL;

    /* 1. Unregistered verifier store remains fail-closed (VERIFIER_UNAVAILABLE) */
    ASSERT_EQ_U64(cq0d_context_store_init(&store_unverified, 1ULL, 1000000ULL), CQ0D_CTX_OK);
    for (i = 0U; i < CQ0D_MAX_PROCESS_CONTEXTS; ++i) {
        cq0d_process_lifetime_id_t p = make_proc_id(7000U + i, 0x70000ULL + i, 1ULL + i, 1000ULL + i);
        ev = make_prod_event(1ULL, 1ULL + i, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 1000ULL + i,
            CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, p);
        ASSERT_EQ_U64(cq0d_context_ingest_event(&store_unverified, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    }
    for (i = 0U; i < 20U; ++i) {
        overflow_procs[i] = make_proc_id(9000U + i, 0x90000ULL + i, 100ULL + i, 3000ULL + i);
        ev = make_prod_event(1ULL, 200ULL + i, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 3000ULL + i,
            CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, overflow_procs[i]);
        ASSERT_EQ_U64(cq0d_context_ingest_event(&store_unverified, &ev, 1ULL, NULL), CQ0D_CTX_ERR_CAPACITY_EXHAUSTED);
    }
    ev_rec = make_valid_reconcile_evidence(&store_unverified, 2ULL, 1ULL, 5000ULL);
    ASSERT_EQ_U64(cq0d_context_reconcile_overflow_epoch(&store_unverified, &ev_rec), CQ0D_CTX_ERR_VERIFIER_UNAVAILABLE);
    ASSERT_TRUE(store_unverified.overflow_history_truncated && store_unverified.capacity_degraded);

    /* 2. Pre-activation verifier registration validates evidence & claims strictly */
    seq_tracker_init(&seq);
    ASSERT_EQ_U64(cq0d_context_store_init(&store, 1ULL, 1000000ULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(cq0d_context_register_overflow_verifier(&store, test_mock_overflow_verifier_cb, &verifier_state), CQ0D_CTX_OK);

    for (i = 0U; i < CQ0D_MAX_PROCESS_CONTEXTS; ++i) {
        cq0d_process_lifetime_id_t p = make_proc_id(7000U + i, 0x70000ULL + i, 1ULL + i, 1000ULL + i);
        ev = make_prod_event(1ULL, 1ULL + i, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 1000ULL + i,
            CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, p);
        ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    }

    for (i = 0U; i < 20U; ++i) {
        overflow_procs[i] = make_proc_id(9000U + i, 0x90000ULL + i, 100ULL + i, 3000ULL + i);
        ev = make_prod_event(1ULL, 200ULL + i, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 3000ULL + i,
            CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, overflow_procs[i]);
        ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_ERR_CAPACITY_EXHAUSTED);
    }

    /* Exit slot 0 and surviving overflow entries 4..19, leaving 0..3 evicted without exit proof */
    ev = make_prod_event(1ULL, 300ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 4000ULL,
        CQ0D_EVENT_PROCESS_EXIT, CQ0D_SOURCE_PROCESS_NOTIFY, first_proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    for (i = 4U; i < 20U; ++i) {
        ev = make_prod_event(1ULL, 301ULL + i, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 4100ULL + i,
            CQ0D_EVENT_PROCESS_EXIT, CQ0D_SOURCE_PROCESS_NOTIFY, overflow_procs[i]);
        ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_ERR_NOT_FOUND);
    }

    /* Rejected mock callback, untrusted caller, or missing payload MUST fail */
    verifier_state.allow = false;
    ev_rec = make_valid_reconcile_evidence(&store, 2ULL, 1ULL, 5000ULL);
    ASSERT_EQ_U64(cq0d_context_reconcile_overflow_epoch(&store, &ev_rec), CQ0D_CTX_ERR_VERIFIER_REJECTED);

    verifier_state.allow = true;
    ev_rec.verifier_kind = CQ0D_VERIFIER_UNTRUSTED_CALLER;
    ASSERT_EQ_U64(cq0d_context_reconcile_overflow_epoch(&store, &ev_rec), CQ0D_CTX_ERR_VERIFIER_REJECTED);

    ev_rec = make_valid_reconcile_evidence(&store, 2ULL, 1ULL, 5000ULL);
    memset(ev_rec.attestation_payload, 0, sizeof(ev_rec.attestation_payload));
    ev_rec.attestation_payload_len = 0U;
    ASSERT_EQ_U64(cq0d_context_reconcile_overflow_epoch(&store, &ev_rec), CQ0D_CTX_ERR_VERIFIER_REJECTED);

    /* Incomplete inventory, unterminated lifetimes, or mismatched counters fail RECOVERY_PRECONDITION */
    ev_rec = make_valid_reconcile_evidence(&store, 2ULL, 1ULL, 5000ULL);
    ev_rec.inventory_complete = false;
    ASSERT_EQ_U64(cq0d_context_reconcile_overflow_epoch(&store, &ev_rec), CQ0D_CTX_ERR_RECOVERY_PRECONDITION);

    ev_rec = make_valid_reconcile_evidence(&store, 2ULL, 1ULL, 5000ULL);
    ev_rec.untracked_lifetimes_terminated = false;
    ASSERT_EQ_U64(cq0d_context_reconcile_overflow_epoch(&store, &ev_rec), CQ0D_CTX_ERR_RECOVERY_PRECONDITION);

    ev_rec = make_valid_reconcile_evidence(&store, 2ULL, 1ULL, 5000ULL);
    ev_rec.expected_active_slots = 0U;
    ASSERT_EQ_U64(cq0d_context_reconcile_overflow_epoch(&store, &ev_rec), CQ0D_CTX_ERR_RECOVERY_PRECONDITION);

    ev_rec = make_valid_reconcile_evidence(&store, 2ULL, 1ULL, 5000ULL);
    ev_rec.observed_overflow_rejections = 16U;
    ASSERT_EQ_U64(cq0d_context_reconcile_overflow_epoch(&store, &ev_rec), CQ0D_CTX_ERR_RECOVERY_PRECONDITION);

    ev_rec = make_valid_reconcile_evidence(&store, 2ULL, 1ULL, 5000ULL);
    ev_rec.padding[0] = 1U;
    ASSERT_EQ_U64(cq0d_context_reconcile_overflow_epoch(&store, &ev_rec), CQ0D_CTX_ERR_INVALID_ARG);

    /* Valid attested evidence clears truncation & recovers capacity cleanly */
    ev_rec = make_valid_reconcile_evidence(&store, 2ULL, 10ULL, 5000ULL);
    ASSERT_EQ_U64(cq0d_context_reconcile_overflow_epoch(&store, &ev_rec), CQ0D_CTX_OK);
    ASSERT_TRUE(!store.overflow_history_truncated && !store.capacity_degraded);
    ASSERT_EQ_U64(store.overflow_epoch, 2ULL);
    ASSERT_EQ_U64(store.last_verification_generation, 10ULL);

    /* Reusing stale verification_generation fails even on epoch 3 */
    verifier_state.required_epoch = 3ULL;
    ev_rec = make_valid_reconcile_evidence(&store, 3ULL, 10ULL, 6000ULL);
    ASSERT_EQ_U64(cq0d_context_reconcile_overflow_epoch(&store, &ev_rec), CQ0D_CTX_ERR_RECOVERY_PRECONDITION);
    return 0;
}

static int test_b1121_epistemic_lineage_tombstone_truncation_and_policy_override(void)
{
    cq0d_context_store_t store;
    seq_tracker_t seq;
    cq0d_hard_policy_t pol = make_default_policy(1ULL);
    cq0d_process_lifetime_id_t evicted_parent = make_proc_id(200U, 0x200ULL, 1ULL, 1000ULL);
    cq0d_process_lifetime_id_t recent_parent = make_proc_id(235U, 0x200ULL + 35ULL, 36ULL, 1700ULL);
    cq0d_process_lifetime_id_t child_evicted = make_proc_id(400U, 0x400ULL, 100ULL, 3000ULL);
    cq0d_process_lifetime_id_t child_recent = make_proc_id(401U, 0x401ULL, 101ULL, 3100ULL);
    cq0d_event_t ev;
    cq0d_decision_request_t req;
    cq0d_decision_result_t res;
    const cq0d_process_context_t *ctx;
    uint32_t i;
    uint8_t bad_bool = 2U;

    seq_tracker_init(&seq);
    ASSERT_EQ_U64(cq0d_context_store_init(&store, 1ULL, 1000000ULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(prime_prod_sensors(&store, 1ULL, 1000ULL), 0);

    /* Exit 36 processes (> CQ0D_EXITED_TOMBSTONE_CAPACITY=32) -> 4 tombstone evictions */
    for (i = 0U; i < 36U; ++i) {
        cq0d_process_lifetime_id_t p = make_proc_id(200U + i, 0x200ULL + i, 1ULL + i, 1000ULL + (i * 20ULL));
        ev = make_prod_event(1ULL, 1ULL + (i * 2U), seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 1000ULL + (i * 20ULL),
            CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, p);
        ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
        ev = make_prod_event(1ULL, 2ULL + (i * 2U), seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 1010ULL + (i * 20ULL),
            CQ0D_EVENT_PROCESS_EXIT, CQ0D_SOURCE_PROCESS_NOTIFY, p);
        ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    }

    ASSERT_TRUE(store.tombstone_history_truncated);
    ASSERT_EQ_U64(store.tombstone_evictions, 4ULL);

    /* Evicted parent tombstone resolves to PARENT_CONTEXT_UNAVAILABLE (not never-observed!) */
    ev = make_prod_event(1ULL, 200ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 3000ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, child_evicted);
    ev.parent_presence = CQ0D_PRESENCE_PRESENT;
    ev.parent_id = evicted_parent;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ctx = cq0d_context_find_by_lifetime(&store, &child_evicted);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ_U64(ctx->lineage_status, CQ0D_LINEAGE_PARENT_CONTEXT_UNAVAILABLE);

    /* Recent un-evicted parent resolves to PARENT_EXITED */
    ev = make_prod_event(1ULL, 201ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 3100ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, child_recent);
    ev.parent_presence = CQ0D_PRESENCE_PRESENT;
    ev.parent_id = recent_parent;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ctx = cq0d_context_find_by_lifetime(&store, &child_recent);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ_U64(ctx->lineage_status, CQ0D_LINEAGE_PARENT_EXITED);

    /* Setting abstain_on_incomplete_telemetry = false MUST NOT bypass incomplete lineage safety */
    pol.abstain_on_incomplete_telemetry = false;
    pol.allow_unresolved_lineage_override = false;
    ev = make_prod_event(1ULL, 300ULL, 1ULL, 3500ULL, CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, child_evicted);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 3500ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_INCOMPLETE_LINEAGE);
    ASSERT_TRUE(res.tombstone_history_truncated);
    ASSERT_TRUE(!res.lineage_is_resolved && !res.lineage_override_applied);

    /* Only explicit allow_unresolved_lineage_override = true permits override (auditably) */
    pol.allow_unresolved_lineage_override = true;
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ALLOW);
    ASSERT_TRUE(res.lineage_override_applied && !res.lineage_is_resolved);

    /* Corrupt bool in policy rejected explicitly */
    memcpy(&pol.allow_unresolved_lineage_override, &bad_bool, sizeof(bad_bool));
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_ERR_INVALID_POLICY);
    return 0;
}

static int test_b1121_session_bound_agent_heartbeat_and_transitions(void)
{
    cq0d_context_store_t store;
    cq0d_hard_policy_t pol = make_default_policy(1ULL);
    cq0d_process_lifetime_id_t proc = make_proc_id(9701U, 0xA701ULL, 1ULL, 1000ULL);
    cq0d_event_t ev;
    cq0d_decision_request_t req;
    cq0d_decision_result_t res;

    ASSERT_EQ_U64(cq0d_context_store_init(&store, 1ULL, 1000ULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(prime_prod_sensors(&store, 1ULL, 1000ULL), 0);
    ASSERT_EQ_U64(store.agent_heartbeat_session_id, 1ULL);
    ASSERT_EQ_U64(cq0d_context_compute_agent_freshness(&store, 1000ULL), CQ0D_FRESHNESS_FRESH);

    ev = make_prod_event(1ULL, 1ULL, 1ULL, 1000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    /* Session transition 1 -> 2 triggered by collector heartbeat clears old Agent liveness */
    ASSERT_EQ_U64(cq0d_context_record_collector_heartbeat(&store, CQ0D_SOURCE_NETWORK_WFP_ALE, 2ULL, 2000ULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(store.active_session_id, 2ULL);
    ASSERT_EQ_U64(store.agent_last_heartbeat_ns, 0ULL);
    ASSERT_EQ_U64(store.agent_heartbeat_session_id, 0ULL);
    ASSERT_EQ_U64(cq0d_context_compute_agent_freshness(&store, 2000ULL), CQ0D_FRESHNESS_MISSING);
    ASSERT_EQ_U64(cq0d_context_compute_source_freshness(&store, CQ0D_SOURCE_NETWORK_WFP_ALE, 2000ULL), CQ0D_FRESHNESS_FRESH);

    /* Decision MUST NOT trust session-1 Agent liveness in session 2 */
    ev = make_prod_event(2ULL, 2ULL, 1ULL, 2000ULL, CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 2000ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.agent_freshness, CQ0D_FRESHNESS_MISSING);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_COLLECTOR_NOT_INITIALIZED);

    /* Old session 1 Agent heartbeat rejected */
    ASSERT_EQ_U64(cq0d_context_record_agent_heartbeat(&store, 1ULL, 2100ULL), CQ0D_CTX_ERR_SESSION_REGRESSION);
    ASSERT_EQ_U64(cq0d_context_compute_agent_freshness(&store, 2100ULL), CQ0D_FRESHNESS_MISSING);

    /* Session 2 Agent heartbeat restores current-session Agent liveness */
    ASSERT_EQ_U64(cq0d_context_record_agent_heartbeat(&store, 2ULL, 2200ULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(store.agent_heartbeat_session_id, 2ULL);
    ASSERT_EQ_U64(cq0d_context_compute_agent_freshness(&store, 2200ULL), CQ0D_FRESHNESS_FRESH);

    /* Session transition 2 -> 3 triggered by source event ALSO invalidates Agent liveness */
    ev = make_prod_event(3ULL, 3ULL, 1ULL, 3000ULL, CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(store.active_session_id, 3ULL);
    ASSERT_EQ_U64(store.agent_last_heartbeat_ns, 0ULL);
    ASSERT_EQ_U64(store.agent_heartbeat_session_id, 0ULL);
    ASSERT_EQ_U64(cq0d_context_compute_agent_freshness(&store, 3000ULL), CQ0D_FRESHNESS_MISSING);
    return 0;
}

static int test_b1121_semantic_store_invariant_validation(void)
{
    cq0d_context_store_t store;
    cq0d_context_store_t corrupt;
    cq0d_process_lifetime_id_t proc = make_proc_id(9801U, 0xB801ULL, 1ULL, 1000ULL);
    cq0d_event_t ev;

    ASSERT_EQ_U64(cq0d_context_store_init(&store, 1ULL, 1000000ULL), CQ0D_CTX_OK);
    ev = make_prod_event(1ULL, 1ULL, 1ULL, 1000ULL, CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(cq0d_context_record_agent_heartbeat(&store, 1ULL, 1000ULL), CQ0D_CTX_OK);
    ASSERT_TRUE(cq0d_context_store_is_valid(&store));

    /* Active context with CQ0D_LINEAGE_UNRESOLVED */
    corrupt = store;
    corrupt.slots[0].lineage_status = CQ0D_LINEAGE_UNRESOLVED;
    ASSERT_TRUE(!cq0d_context_store_is_valid(&corrupt));

    /* ROOT_PROCESS claiming PRESENT parent */
    corrupt = store;
    corrupt.slots[0].lineage_status = CQ0D_LINEAGE_ROOT_PROCESS;
    corrupt.slots[0].parent_presence = CQ0D_PRESENCE_PRESENT;
    ASSERT_TRUE(!cq0d_context_store_is_valid(&corrupt));

    /* PARENT_LINKED with MISSING parent */
    corrupt = store;
    corrupt.slots[0].lineage_status = CQ0D_LINEAGE_PARENT_LINKED;
    corrupt.slots[0].parent_presence = CQ0D_PRESENCE_MISSING;
    ASSERT_TRUE(!cq0d_context_store_is_valid(&corrupt));

    /* PARENT_CONTEXT_UNAVAILABLE without telemetry_incomplete flag */
    corrupt = store;
    corrupt.slots[0].lineage_status = CQ0D_LINEAGE_PARENT_CONTEXT_UNAVAILABLE;
    corrupt.slots[0].parent_presence = CQ0D_PRESENCE_PRESENT;
    corrupt.slots[0].parent_identity = make_proc_id(1U, 1ULL, 1ULL, 10ULL);
    ASSERT_TRUE(!cq0d_context_store_is_valid(&corrupt));

    /* Non-zero padding byte on slot or store */
    corrupt = store;
    corrupt.slots[0].padding[0] = 1U;
    ASSERT_TRUE(!cq0d_context_store_is_valid(&corrupt));

    corrupt = store;
    corrupt.padding[0] = 1U;
    ASSERT_TRUE(!cq0d_context_store_is_valid(&corrupt));

    /* Agent heartbeat bound mismatch */
    corrupt = store;
    corrupt.agent_heartbeat_session_id = 0ULL;
    ASSERT_TRUE(!cq0d_context_store_is_valid(&corrupt));

    corrupt = store;
    corrupt.agent_last_heartbeat_ns = 0ULL;
    ASSERT_TRUE(!cq0d_context_store_is_valid(&corrupt));

    /* Tombstone truncation inconsistency */
    corrupt = store;
    corrupt.tombstone_history_truncated = true;
    ASSERT_TRUE(!cq0d_context_store_is_valid(&corrupt));

    /* Stream health vs store stream_telemetry_incomplete inconsistency */
    corrupt = store;
    corrupt.source_streams[CQ0D_SOURCE_FILE_MINIFILTER].health_state = CQ0D_STREAM_DEGRADED_GAP;
    corrupt.source_streams[CQ0D_SOURCE_FILE_MINIFILTER].has_unexplained_gap = true;
    corrupt.source_streams[CQ0D_SOURCE_FILE_MINIFILTER].historical_gap_recorded = true;
    ASSERT_TRUE(!cq0d_context_store_is_valid(&corrupt));
    return 0;
}

static int test_b1122_verifier_authenticity_payload_and_forged_claims(void)
{
    cq0d_context_store_t store_prod;
    cq0d_context_store_t store_syn;
    seq_tracker_t seq;
    cq0d_process_lifetime_id_t first_proc = make_proc_id(7100U, 0x71000ULL, 1ULL, 1000ULL);
    cq0d_process_lifetime_id_t overflow_proc;
    cq0d_overflow_reconciliation_evidence_t ev_rec;
    test_mock_verifier_state_t verifier_state;
    cq0d_event_t ev;
    uint32_t i;

    seq_tracker_init(&seq);
    memset(&verifier_state, 0, sizeof(verifier_state));
    verifier_state.allow = true;

    ASSERT_EQ_U64(cq0d_context_store_init_with_verifier(&store_prod, CQ0D_PROFILE_PRODUCTION, 1ULL, 1000000ULL, 0ULL, test_mock_overflow_verifier_cb, &verifier_state), CQ0D_CTX_OK);

    for (i = 0U; i < CQ0D_MAX_PROCESS_CONTEXTS; ++i) {
        cq0d_process_lifetime_id_t p = make_proc_id(7100U + i, 0x71000ULL + i, 1ULL + i, 1000ULL + i);
        ev = make_prod_event(1ULL, 1ULL + i, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 1000ULL + i,
            CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, p);
        ASSERT_EQ_U64(cq0d_context_ingest_event(&store_prod, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    }

    for (i = 0U; i < 18U; ++i) {
        overflow_proc = make_proc_id(9100U + i, 0x91000ULL + i, 100ULL + i, 3000ULL + i);
        ev = make_prod_event(1ULL, 200ULL + i, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 3000ULL + i,
            CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, overflow_proc);
        ASSERT_EQ_U64(cq0d_context_ingest_event(&store_prod, &ev, 1ULL, NULL), CQ0D_CTX_ERR_CAPACITY_EXHAUSTED);
    }

    ev = make_prod_event(1ULL, 300ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 4000ULL,
        CQ0D_EVENT_PROCESS_EXIT, CQ0D_SOURCE_PROCESS_NOTIFY, first_proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store_prod, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    /* CQ0D_VERIFIER_MOCK_TEST MUST be rejected in CQ0D_PROFILE_PRODUCTION */
    ev_rec = make_valid_reconcile_evidence(&store_prod, 2ULL, 1ULL, 5000ULL);
    ev_rec.verifier_kind = CQ0D_VERIFIER_MOCK_TEST;
    ASSERT_EQ_U64(cq0d_context_reconcile_overflow_epoch(&store_prod, &ev_rec), CQ0D_CTX_ERR_VERIFIER_REJECTED);

    /* Non-zero trailing payload bytes & out-of-range length rejected as INVALID_ARG */
    ev_rec = make_valid_reconcile_evidence(&store_prod, 2ULL, 1ULL, 5000ULL);
    ev_rec.attestation_payload[CQ0D_MAX_ATTESTATION_PAYLOAD_BYTES - 1U] = 0xAAU;
    ASSERT_EQ_U64(cq0d_context_reconcile_overflow_epoch(&store_prod, &ev_rec), CQ0D_CTX_ERR_INVALID_ARG);

    ev_rec = make_valid_reconcile_evidence(&store_prod, 2ULL, 1ULL, 5000ULL);
    ev_rec.attestation_payload_len = CQ0D_MAX_ATTESTATION_PAYLOAD_BYTES + 1U;
    ASSERT_EQ_U64(cq0d_context_reconcile_overflow_epoch(&store_prod, &ev_rec), CQ0D_CTX_ERR_INVALID_ARG);

    /* Tampered payload content fails mock verifier check */
    ev_rec = make_valid_reconcile_evidence(&store_prod, 2ULL, 1ULL, 5000ULL);
    ev_rec.attestation_payload[0] = (uint8_t)'X';
    ASSERT_EQ_U64(cq0d_context_reconcile_overflow_epoch(&store_prod, &ev_rec), CQ0D_CTX_ERR_VERIFIER_REJECTED);

    /* Forged verifier claims (even if caller sent true booleans!) MUST be rejected */
    ev_rec = make_valid_reconcile_evidence(&store_prod, 2ULL, 1ULL, 5000ULL);
    verifier_state.forge_bad_claims_unauthenticated = true;
    ASSERT_EQ_U64(cq0d_context_reconcile_overflow_epoch(&store_prod, &ev_rec), CQ0D_CTX_ERR_VERIFIER_REJECTED);
    verifier_state.forge_bad_claims_unauthenticated = false;

    verifier_state.forge_bad_claims_session = true;
    ASSERT_EQ_U64(cq0d_context_reconcile_overflow_epoch(&store_prod, &ev_rec), CQ0D_CTX_ERR_VERIFIER_REJECTED);
    verifier_state.forge_bad_claims_session = false;

    verifier_state.forge_bad_claims_prev_epoch = true;
    ASSERT_EQ_U64(cq0d_context_reconcile_overflow_epoch(&store_prod, &ev_rec), CQ0D_CTX_ERR_VERIFIER_REJECTED);
    verifier_state.forge_bad_claims_prev_epoch = false;

    verifier_state.forge_bad_claims_active_slots = true;
    ASSERT_EQ_U64(cq0d_context_reconcile_overflow_epoch(&store_prod, &ev_rec), CQ0D_CTX_ERR_VERIFIER_REJECTED);
    verifier_state.forge_bad_claims_active_slots = false;

    verifier_state.forge_bad_claims_rejections = true;
    ASSERT_EQ_U64(cq0d_context_reconcile_overflow_epoch(&store_prod, &ev_rec), CQ0D_CTX_ERR_VERIFIER_REJECTED);
    verifier_state.forge_bad_claims_rejections = false;

    verifier_state.forge_bad_claims_incomplete = true;
    ASSERT_EQ_U64(cq0d_context_reconcile_overflow_epoch(&store_prod, &ev_rec), CQ0D_CTX_ERR_VERIFIER_REJECTED);
    verifier_state.forge_bad_claims_incomplete = false;

    ASSERT_TRUE(store_prod.capacity_degraded && store_prod.overflow_history_truncated);

    /* Explicit MOCK_TEST verifier_kind is only allowed on SYNTHETIC_TEST profile */
    seq_tracker_init(&seq);
    ASSERT_EQ_U64(cq0d_context_store_init_with_verifier(&store_syn, CQ0D_PROFILE_SYNTHETIC_TEST, 1ULL, 1000000ULL, 0ULL, test_mock_overflow_verifier_cb, &verifier_state), CQ0D_CTX_OK);
    for (i = 0U; i < CQ0D_MAX_PROCESS_CONTEXTS; ++i) {
        cq0d_process_lifetime_id_t p = make_proc_id(7200U + i, 0x72000ULL + i, 1ULL + i, 1000ULL + i);
        ev = make_prod_event(1ULL, 1ULL + i, seq_next(&seq, CQ0D_SOURCE_SYNTHETIC_HARNESS), 1000ULL + i,
            CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_SYNTHETIC_HARNESS, p);
        ev.evidence_flags |= CQ0D_EVIDENCE_SYNTHETIC_FIXTURE;
        ASSERT_EQ_U64(cq0d_context_ingest_event(&store_syn, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    }
    overflow_proc = make_proc_id(9900U, 0x99900ULL, 99ULL, 3000ULL);
    ev = make_prod_event(1ULL, 200ULL, seq_next(&seq, CQ0D_SOURCE_SYNTHETIC_HARNESS), 3000ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_SYNTHETIC_HARNESS, overflow_proc);
    ev.evidence_flags |= CQ0D_EVIDENCE_SYNTHETIC_FIXTURE;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store_syn, &ev, 1ULL, NULL), CQ0D_CTX_ERR_CAPACITY_EXHAUSTED);

    ev = make_prod_event(1ULL, 201ULL, seq_next(&seq, CQ0D_SOURCE_SYNTHETIC_HARNESS), 3100ULL,
        CQ0D_EVENT_PROCESS_EXIT, CQ0D_SOURCE_SYNTHETIC_HARNESS, make_proc_id(7200U, 0x72000ULL, 1ULL, 1000ULL));
    ev.evidence_flags |= CQ0D_EVIDENCE_SYNTHETIC_FIXTURE;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store_syn, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    ev_rec = make_valid_reconcile_evidence(&store_syn, 2ULL, 1ULL, 5000ULL);
    ev_rec.verifier_kind = CQ0D_VERIFIER_MOCK_TEST;
    ASSERT_EQ_U64(cq0d_context_reconcile_overflow_epoch(&store_syn, &ev_rec), CQ0D_CTX_OK);
    return 0;
}

static int test_b1122_verifier_registration_lifecycle_and_integrity(void)
{
    cq0d_context_store_t store;
    cq0d_context_store_t store_late;
    cq0d_context_store_t corrupt;
    seq_tracker_t seq;
    test_mock_verifier_state_t verifier_a;
    test_mock_verifier_state_t verifier_b;
    cq0d_overflow_reconciliation_evidence_t ev_rec;
    cq0d_process_lifetime_id_t first_proc = make_proc_id(7300U, 0x73000ULL, 1ULL, 1000ULL);
    cq0d_process_lifetime_id_t overflow_proc = make_proc_id(9300U, 0x93000ULL, 99ULL, 3000ULL);
    cq0d_event_t ev;
    uint32_t i;

    seq_tracker_init(&seq);
    memset(&verifier_a, 0, sizeof(verifier_a));
    memset(&verifier_b, 0, sizeof(verifier_b));
    verifier_a.allow = true;
    verifier_b.allow = true;

    /* 1. Reject inconsistent fn/ctx pairs during trusted init and pre-activation registration */
    ASSERT_EQ_U64(cq0d_context_store_init_with_verifier(&store, CQ0D_PROFILE_PRODUCTION, 1ULL, 1000000ULL, 0ULL, NULL, &verifier_a), CQ0D_CTX_ERR_INVALID_ARG);
    ASSERT_EQ_U64(cq0d_context_store_init_with_verifier(&store, CQ0D_PROFILE_PRODUCTION, 1ULL, 1000000ULL, 0ULL, test_mock_overflow_verifier_cb, NULL), CQ0D_CTX_ERR_INVALID_ARG);

    ASSERT_EQ_U64(cq0d_context_store_init(&store, 1ULL, 1000000ULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(cq0d_context_register_overflow_verifier(&store, NULL, &verifier_a), CQ0D_CTX_ERR_INVALID_ARG);
    ASSERT_EQ_U64(cq0d_context_register_overflow_verifier(&store, test_mock_overflow_verifier_cb, NULL), CQ0D_CTX_ERR_INVALID_ARG);
    ASSERT_EQ_U64(cq0d_context_register_overflow_verifier(&store, NULL, NULL), CQ0D_CTX_ERR_INVALID_ARG);
    ASSERT_EQ_U64(cq0d_context_unregister_overflow_verifier(&store), CQ0D_CTX_ERR_RECOVERY_PRECONDITION);

    /* Register validly pre-activation; immediate second registration / replacement blocked */
    ASSERT_EQ_U64(cq0d_context_register_overflow_verifier(&store, test_mock_overflow_verifier_cb, &verifier_a), CQ0D_CTX_OK);
    ASSERT_TRUE(store.verifier_registered);
    ASSERT_EQ_U64(cq0d_context_register_overflow_verifier(&store, test_mock_overflow_verifier_cb, &verifier_b), CQ0D_CTX_ERR_VERIFIER_LOCKED);

    /* 2. Corrupt pointer/flag combinations detected by cq0d_context_store_is_valid */
    corrupt = store;
    corrupt.overflow_verifier = NULL;
    ASSERT_TRUE(!cq0d_context_store_is_valid(&corrupt));

    corrupt = store;
    corrupt.overflow_verifier_ctx = NULL;
    ASSERT_TRUE(!cq0d_context_store_is_valid(&corrupt));

    corrupt = store;
    corrupt.verifier_registered = false;
    ASSERT_TRUE(!cq0d_context_store_is_valid(&corrupt));

    corrupt = store;
    corrupt.verifier_registered = false;
    corrupt.overflow_verifier = NULL;
    ASSERT_TRUE(!cq0d_context_store_is_valid(&corrupt)); /* overflow_verifier_ctx still non-NULL */

    corrupt = store;
    corrupt.padding[0] = 1U;
    ASSERT_TRUE(!cq0d_context_store_is_valid(&corrupt));

    /* 3. Post-activation registration on unverified store rejected (VERIFIER_LOCKED) */
    ASSERT_EQ_U64(cq0d_context_store_init(&store_late, 1ULL, 1000000ULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(cq0d_context_record_agent_heartbeat(&store_late, 1ULL, 1000ULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(cq0d_context_register_overflow_verifier(&store_late, test_mock_overflow_verifier_cb, &verifier_a), CQ0D_CTX_ERR_VERIFIER_LOCKED);

    /* 4. Unregistration refused while unresolved overflow exists; replacement rejected after activation */
    for (i = 0U; i < CQ0D_MAX_PROCESS_CONTEXTS; ++i) {
        cq0d_process_lifetime_id_t p = make_proc_id(7300U + i, 0x73000ULL + i, 1ULL + i, 1000ULL + i);
        ev = make_prod_event(1ULL, 1ULL + i, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 1000ULL + i,
            CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, p);
        ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    }
    ev = make_prod_event(1ULL, 200ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 3000ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, overflow_proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_ERR_CAPACITY_EXHAUSTED);

    ASSERT_EQ_U64(cq0d_context_register_overflow_verifier(&store, test_mock_overflow_verifier_cb, &verifier_b), CQ0D_CTX_ERR_VERIFIER_LOCKED);
    ASSERT_EQ_U64(cq0d_context_unregister_overflow_verifier(&store), CQ0D_CTX_ERR_RECOVERY_PRECONDITION);

    /* After resolving overflow legitimately, unregistration succeeds & leaves store fail-closed */
    ev = make_prod_event(1ULL, 201ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 3100ULL,
        CQ0D_EVENT_PROCESS_EXIT, CQ0D_SOURCE_PROCESS_NOTIFY, first_proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ev_rec = make_valid_reconcile_evidence(&store, 2ULL, 1ULL, 4000ULL);
    ASSERT_EQ_U64(cq0d_context_reconcile_overflow_epoch(&store, &ev_rec), CQ0D_CTX_OK);

    ASSERT_EQ_U64(cq0d_context_unregister_overflow_verifier(&store), CQ0D_CTX_OK);
    ASSERT_TRUE(!store.verifier_registered && (store.overflow_verifier == NULL));
    ASSERT_EQ_U64(cq0d_context_reconcile_overflow_epoch(&store, &ev_rec), CQ0D_CTX_ERR_VERIFIER_UNAVAILABLE);
    ASSERT_EQ_U64(cq0d_context_register_overflow_verifier(&store, test_mock_overflow_verifier_cb, &verifier_b), CQ0D_CTX_ERR_VERIFIER_LOCKED);
    return 0;
}

static int test_b1122_non_bypassable_capacity_degradation_policy(void)
{
    cq0d_context_store_t store;
    seq_tracker_t seq;
    cq0d_hard_policy_t pol = make_default_policy(1ULL);
    test_mock_verifier_state_t verifier_state;
    cq0d_process_lifetime_id_t first_proc = make_proc_id(7400U, 0x74000ULL, 1ULL, 1000ULL);
    cq0d_process_lifetime_id_t active_proc = make_proc_id(7401U, 0x74001ULL, 2ULL, 1001ULL);
    cq0d_process_lifetime_id_t overflow_proc = make_proc_id(9401U, 0x94001ULL, 99ULL, 3000ULL);
    cq0d_process_lifetime_id_t post_proc = make_proc_id(9960U, 0x99960ULL, 999ULL, 9000ULL);
    cq0d_overflow_reconciliation_evidence_t ev_rec;
    cq0d_event_t ev;
    cq0d_decision_request_t req;
    cq0d_decision_result_t res;
    const cq0d_process_context_t *ctx_active;
    uint32_t i;
    uint8_t bad_bool = 2U;

    seq_tracker_init(&seq);
    memset(&verifier_state, 0, sizeof(verifier_state));
    verifier_state.allow = true;

    ASSERT_EQ_U64(cq0d_context_store_init_with_verifier(&store, CQ0D_PROFILE_PRODUCTION, 1ULL, 1000000ULL, 0ULL, test_mock_overflow_verifier_cb, &verifier_state), CQ0D_CTX_OK);
    ASSERT_EQ_U64(prime_prod_sensors(&store, 1ULL, 1000ULL), 0);

    for (i = 0U; i < CQ0D_MAX_PROCESS_CONTEXTS; ++i) {
        cq0d_process_lifetime_id_t p = make_proc_id(7400U + i, 0x74000ULL + i, 1ULL + i, 1000ULL + i);
        ev = make_prod_event(1ULL, 1ULL + i, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 1000ULL + i,
            CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, p);
        ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    }
    ev = make_prod_event(1ULL, 200ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 3000ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, overflow_proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_ERR_CAPACITY_EXHAUSTED);

    /* Event for active clean-lineage root process while store is capacity_degraded */
    ev = make_prod_event(1ULL, 300ULL, seq_next(&seq, CQ0D_SOURCE_NETWORK_WFP_ALE), 3500ULL,
        CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, active_proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;

    /* 1. abstain_on_incomplete_telemetry = false MUST NOT bypass capacity degradation */
    pol.abstain_on_incomplete_telemetry = false;
    pol.allow_unresolved_lineage_override = true;
    pol.allow_capacity_degradation_override = false;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 3500ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_CAPACITY_OVERFLOW);
    ASSERT_TRUE(!res.capacity_degradation_override_applied);

    /* 2. Explicit allow_capacity_degradation_override = true permits evaluation audibly */
    pol.allow_capacity_degradation_override = true;
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ALLOW);
    ASSERT_EQ_U64(res.enforcement_outcome, CQ0D_OUTCOME_NOT_ENFORCED_AUDIT_ONLY);
    ASSERT_TRUE(res.capacity_degradation_override_applied && res.capacity_degraded);

    /* SHADOW mode stays non-enforcing too */
    req.decision_mode = CQ0D_MODE_SHADOW;
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.enforcement_outcome, CQ0D_OUTCOME_NOT_ENFORCED_SHADOW);

    /* 3. Overflow-rejected lifetime STILL abstains strictly even with override = true */
    ev.process_id = overflow_proc;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 3500ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_CAPACITY_OVERFLOW);

    /* Reject corrupt bool / non-zero padding in policy */
    memcpy(&pol.allow_capacity_degradation_override, &bad_bool, sizeof(bad_bool));
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_ERR_INVALID_POLICY);
    pol = make_default_policy(1ULL);
    pol.padding[0] = 1U;
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_ERR_INVALID_POLICY);
    pol.padding[0] = 0U;

    /* 4. Reconcile capacity: old contaminated active_proc remains incomplete, new post_proc allows cleanly */
    ev = make_prod_event(1ULL, 400ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 4000ULL,
        CQ0D_EVENT_PROCESS_EXIT, CQ0D_SOURCE_PROCESS_NOTIFY, first_proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ev_rec = make_valid_reconcile_evidence(&store, 2ULL, 1ULL, 5000ULL);
    ASSERT_EQ_U64(cq0d_context_reconcile_overflow_epoch(&store, &ev_rec), CQ0D_CTX_OK);

    ctx_active = cq0d_context_find_by_lifetime(&store, &active_proc);
    ASSERT_TRUE((ctx_active != NULL) && ctx_active->telemetry_incomplete);

    ev = make_prod_event(1ULL, 401ULL, seq_next(&seq, CQ0D_SOURCE_NETWORK_WFP_ALE), 5100ULL,
        CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, active_proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 5100ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ABSTAIN);
    ASSERT_EQ_U64(res.reason_code, CQ0D_REASON_ABSTAIN_INCOMPLETE_TELEMETRY);

    ev = make_prod_event(1ULL, 402ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 9000ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, post_proc);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ASSERT_EQ_U64(prime_prod_sensors(&store, 1ULL, 9000ULL), 0);
    ev = make_prod_event(1ULL, 403ULL, seq_next(&seq, CQ0D_SOURCE_NETWORK_WFP_ALE), 9100ULL,
        CQ0D_EVENT_CONNECTION_ATTEMPT, CQ0D_SOURCE_NETWORK_WFP_ALE, post_proc);
    ev.network.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.network.ip_version = 4U;
    ev.network.remote_port = 443U;
    ev.network.dest_class = CQ0D_DEST_UNAPPROVED_EXTERNAL;
    ev.evidence_flags |= CQ0D_EVIDENCE_NET_TUPLE_VALID;
    req = make_request(CQ0D_MODE_AUDIT_ONLY, CQ0D_PROFILE_PRODUCTION, 1ULL, 9100ULL, &ev, &store, &pol);
    ASSERT_EQ_U64(cq0d_decision_evaluate(&req, &res), CQ0D_DECISION_OK);
    ASSERT_EQ_U64(res.action, CQ0D_ACTION_ALLOW);
    return 0;
}

static int test_incomplete_telemetry_reason_invariant_closure(void)
{
    cq0d_context_store_t base_store;
    cq0d_context_store_t gap_store;
    cq0d_context_store_t candidate;
    cq0d_context_store_t corrupt;
    seq_tracker_t seq;
    cq0d_process_lifetime_id_t proc_clean = make_proc_id(7500U, 0x75000ULL, 1ULL, 1000ULL);
    cq0d_process_lifetime_id_t proc_lineage = make_proc_id(7501U, 0x75001ULL, 2ULL, 1100ULL);
    cq0d_process_lifetime_id_t missing_parent = make_proc_id(7599U, 0x75999ULL, 99ULL, 500ULL);
    const cq0d_process_context_t *ctx_clean;
    const cq0d_process_context_t *ctx_lineage;
    cq0d_event_t ev;

    seq_tracker_init(&seq);
    ASSERT_EQ_U64(cq0d_context_store_init(&base_store, 1ULL, 1000000ULL), CQ0D_CTX_OK);

    /* Case F: Clean root process (telemetry_incomplete=false, incomplete_reason_flags=0) + clean FREE slots */
    ev = make_prod_event(1ULL, 1ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 1000ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc_clean);
    ASSERT_EQ_U64(cq0d_context_ingest_event(&base_store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    /* Legitimate unresolved parent lineage process (CQ0D_INCOMPLETE_PARENT_LINEAGE) */
    ev = make_prod_event(1ULL, 2ULL, seq_next(&seq, CQ0D_SOURCE_PROCESS_NOTIFY), 1100ULL,
        CQ0D_EVENT_PROCESS_CREATE, CQ0D_SOURCE_PROCESS_NOTIFY, proc_lineage);
    ev.parent_presence = CQ0D_PRESENCE_PRESENT;
    ev.parent_id = missing_parent;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&base_store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    ctx_clean = cq0d_context_find_by_lifetime(&base_store, &proc_clean);
    ctx_lineage = cq0d_context_find_by_lifetime(&base_store, &proc_lineage);
    ASSERT_TRUE((ctx_clean != NULL) && !ctx_clean->telemetry_incomplete &&
                (ctx_clean->incomplete_reason_flags == CQ0D_INCOMPLETE_NONE));
    ASSERT_TRUE((ctx_lineage != NULL) && ctx_lineage->telemetry_incomplete &&
                (ctx_lineage->lineage_status == CQ0D_LINEAGE_PARENT_CONTEXT_UNAVAILABLE) &&
                (ctx_lineage->incomplete_reason_flags == CQ0D_INCOMPLETE_PARENT_LINEAGE));
    ASSERT_TRUE(base_store.slots[10].lifecycle_state == CQ0D_PROC_FREE);
    ASSERT_TRUE(!base_store.slots[10].telemetry_incomplete &&
                (base_store.slots[10].incomplete_reason_flags == CQ0D_INCOMPLETE_NONE));
    ASSERT_TRUE(cq0d_context_store_is_valid(&base_store));

    /* Case G: One known reason via natural sequence gap on FILE_MINIFILTER */
    gap_store = base_store;
    ev = make_prod_event(1ULL, 10ULL, 1ULL, 1200ULL,
        CQ0D_EVENT_RESOURCE_OPEN, CQ0D_SOURCE_FILE_MINIFILTER, proc_clean);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 700ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_DEVELOPER_WORKSPACE;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&gap_store, &ev, 1ULL, NULL), CQ0D_CTX_OK);

    ev = make_prod_event(1ULL, 11ULL, 3ULL, 1300ULL,
        CQ0D_EVENT_RESOURCE_OPEN, CQ0D_SOURCE_FILE_MINIFILTER, proc_clean);
    ev.resource.metadata_presence = CQ0D_PRESENCE_PRESENT;
    ev.resource.file_id = 701ULL;
    ev.resource.resource_class = CQ0D_RESOURCE_DEVELOPER_WORKSPACE;
    ASSERT_EQ_U64(cq0d_context_ingest_event(&gap_store, &ev, 1ULL, NULL), CQ0D_CTX_OK);
    ASSERT_TRUE(gap_store.slots[0].telemetry_incomplete);
    ASSERT_EQ_U64(gap_store.slots[0].incomplete_reason_flags, CQ0D_INCOMPLETE_SEQUENCE_GAP);
    ASSERT_TRUE(cq0d_context_store_is_valid(&gap_store));

    /* Case H: Multiple independent known reasons remain valid */
    candidate = gap_store;
    candidate.slots[0].incomplete_reason_flags =
        (uint32_t)CQ0D_INCOMPLETE_SEQUENCE_GAP | (uint32_t)CQ0D_INCOMPLETE_CAPACITY_OVERFLOW;
    ASSERT_TRUE(cq0d_context_store_is_valid(&candidate));

    /* Case I: Valid incomplete-lineage process with added CQ0D_INCOMPLETE_CAPACITY_OVERFLOW */
    candidate = base_store;
    candidate.slots[1].incomplete_reason_flags |= (uint32_t)CQ0D_INCOMPLETE_CAPACITY_OVERFLOW;
    ASSERT_TRUE(cq0d_context_store_is_valid(&candidate));

    /* Rejection A: telemetry_incomplete == false with known nonzero reason */
    corrupt = base_store;
    corrupt.slots[0].telemetry_incomplete = false;
    corrupt.slots[0].incomplete_reason_flags = CQ0D_INCOMPLETE_SEQUENCE_GAP;
    ASSERT_TRUE(!cq0d_context_store_is_valid(&corrupt));

    /* Rejection B: telemetry_incomplete == true with zero reason flags */
    corrupt = base_store;
    corrupt.slots[0].telemetry_incomplete = true;
    corrupt.slots[0].incomplete_reason_flags = CQ0D_INCOMPLETE_NONE;
    ASSERT_TRUE(!cq0d_context_store_is_valid(&corrupt));

    /* Rejection C: Unknown bit alone */
    corrupt = base_store;
    corrupt.slots[0].telemetry_incomplete = true;
    corrupt.slots[0].incomplete_reason_flags = (1U << 5);
    ASSERT_TRUE(!cq0d_context_store_is_valid(&corrupt));

    /* Rejection D: Unknown bit combined with a valid known reason */
    corrupt = base_store;
    corrupt.slots[0].telemetry_incomplete = true;
    corrupt.slots[0].incomplete_reason_flags = (uint32_t)CQ0D_INCOMPLETE_SEQUENCE_GAP | (1U << 5);
    ASSERT_TRUE(!cq0d_context_store_is_valid(&corrupt));

    /* Rejection E: FREE slot with nonzero reason flags and telemetry_incomplete == false */
    corrupt = base_store;
    ASSERT_TRUE(corrupt.slots[10].lifecycle_state == CQ0D_PROC_FREE);
    corrupt.slots[10].telemetry_incomplete = false;
    corrupt.slots[10].incomplete_reason_flags = CQ0D_INCOMPLETE_SEQUENCE_GAP;
    ASSERT_TRUE(!cq0d_context_store_is_valid(&corrupt));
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
        { "test_deterministic_repeatability", test_deterministic_repeatability },
        { "test_event_identity_and_replay_protection", test_event_identity_and_replay_protection },
        { "test_sequence_gaps_concurrent_sources_and_session_restart", test_sequence_gaps_concurrent_sources_and_session_restart },
        { "test_taint_policy_modes_and_expiration_boundaries", test_taint_policy_modes_and_expiration_boundaries },
        { "test_synthetic_event_isolation", test_synthetic_event_isolation },
        { "test_separated_freshness_model", test_separated_freshness_model },
        { "test_evidence_retention_and_taint_provenance", test_evidence_retention_and_taint_provenance },
        { "test_strict_validation_and_store_corruption_bounds", test_strict_validation_and_store_corruption_bounds },
        { "test_decision_vs_enforcement_semantics", test_decision_vs_enforcement_semantics },
        { "test_deterministic_mutation_fuzz_corpus", test_deterministic_mutation_fuzz_corpus },
        { "test_recoverable_stream_degradation_and_false_recovery_prevention", test_recoverable_stream_degradation_and_false_recovery_prevention },
        { "test_two_stage_ingest_receipt_vs_context_failures", test_two_stage_ingest_receipt_vs_context_failures },
        { "test_capacity_exhaustion_degradation_and_recovery", test_capacity_exhaustion_degradation_and_recovery },
        { "test_agent_vs_source_heartbeat_and_startup", test_agent_vs_source_heartbeat_and_startup },
        { "test_replay_truncation_epoch_rotation", test_replay_truncation_epoch_rotation },
        { "test_overflow_history_truncation_and_epoch_reconciliation", test_overflow_history_truncation_and_epoch_reconciliation },
        { "test_parent_lineage_resolution_and_consistency", test_parent_lineage_resolution_and_consistency },
        { "test_recovery_strict_session_binding_and_interruption", test_recovery_strict_session_binding_and_interruption },
        { "test_independent_agent_vs_source_heartbeat_semantics", test_independent_agent_vs_source_heartbeat_semantics },
        { "test_store_invariant_checks_for_stage_b112_fields", test_store_invariant_checks_for_stage_b112_fields },
        { "test_b1121_overflow_reconciliation_evidence_and_verifier_trust", test_b1121_overflow_reconciliation_evidence_and_verifier_trust },
        { "test_b1121_epistemic_lineage_tombstone_truncation_and_policy_override", test_b1121_epistemic_lineage_tombstone_truncation_and_policy_override },
        { "test_b1121_session_bound_agent_heartbeat_and_transitions", test_b1121_session_bound_agent_heartbeat_and_transitions },
        { "test_b1121_semantic_store_invariant_validation", test_b1121_semantic_store_invariant_validation },
        { "test_b1122_verifier_authenticity_payload_and_forged_claims", test_b1122_verifier_authenticity_payload_and_forged_claims },
        { "test_b1122_verifier_registration_lifecycle_and_integrity", test_b1122_verifier_registration_lifecycle_and_integrity },
        { "test_b1122_non_bypassable_capacity_degradation_policy", test_b1122_non_bypassable_capacity_degradation_policy },
        { "test_incomplete_telemetry_reason_invariant_closure", test_incomplete_telemetry_reason_invariant_closure }
    };

    const size_t total = sizeof(cases) / sizeof(cases[0]);
    size_t passed = 0U;
    size_t i;

    printf("CQ-0D Stage B1.1.2.2 Final Overflow Trust Contract Closure — Synthetic Unit Tests (%zu cases)\n", total);
    for (i = 0U; i < total; ++i) {
        int rc = cases[i].fn();
        if (rc != 0) {
            fprintf(stderr, "[FAIL] %s (rc=%d)\n", cases[i].name, rc);
            return 1;
        }
        printf("[PASS] %s\n", cases[i].name);
        passed += 1U;
    }

    printf("ALL %zu/%zu ADVERSARIAL & HARDENING TESTS PASSED (model_generation=0, no kernel/WDK dependencies)\n",
        passed, total);
    return 0;
}
