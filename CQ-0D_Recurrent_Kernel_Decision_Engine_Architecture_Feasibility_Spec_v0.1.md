# CQ-0D Recurrent Kernel Decision Engine
## Architecture & Feasibility Specification — v0.1

**Status:** Research / architecture baseline — not implementation authorization  
**Date:** 2026-12-02  
**Target:** Windows 11 x64 first; portable architecture for additional operating systems later  
**Existing repository:** `<REPO_ROOT>`  
**Existing milestone:** Milestone 002 KMDF non-PnP control device  
**Reference projects:** `alesha-pro/llm.asm` (`05-ebpf-jev`) and `carverauto/serviceradar`

---

## 0. Executive decision

CQ-0D should investigate a **Recurrent Kernel Decision Engine (RKDE)**: a bounded, deterministic, integer-only decision component that can use per-process behavioral context at a kernel enforcement point. It is inspired by the architecture and experiments in eBPF-Jev, but it must be redesigned for Windows interfaces, callback rules, IRQL constraints, process semantics, and deployment requirements.

The system is deliberately divided into three different jobs:

1. **Windows Kernel enforcement:** observe selected operations, maintain bounded local context, and synchronously permit or deny only at supported enforcement points.
2. **Rust + DeepCausality analysis:** correlate events, reconstruct process and resource relationships, investigate causal hypotheses, and produce explainable incidents. It is not the synchronous kernel gate.
3. **Offline model and policy lifecycle:** train, calibrate, validate, sign, stage, activate, and roll back model/policy packages. Training never runs in Kernel Mode.

The 21,280-byte Linux model is a reference experiment, not a Windows design requirement. Its feature vocabulary, state-transfer rules, thresholds, benchmark numbers, and enforcement policy must not be copied without independent Windows validation.

**No implementation change is authorized by this document.** The immediate next step is a read-only audit of the existing `CQ-0D-Kernel` repository and its build/test state. Preserve Milestone 002. Do not load test drivers on the host. Do not modify host BCD, Secure Boot, VBS, HVCI, Defender, or test-signing settings.

## 1. Evidence classification

This document labels statements as follows:

- **Observed in reference source:** visible in the repository or documentation reviewed for this specification.
- **Windows platform fact:** supported by Microsoft documentation linked in Section 15.
- **CQ-0D proposal:** a design choice to validate, not an existing capability.
- **Unverified claim:** a result reported by a reference project's author that has not been independently reproduced by CQ-0D.

Do not present an unverified claim as a CQ-0D benchmark or security guarantee.

## 2. Reference-source review

### 2.1 eBPF-Jev — what the current source actually contains

Reviewed repository: `https://github.com/alesha-pro/llm.asm`  
Reviewed branch: `main`  
Reviewed commit: `31ec3af03ce17c3179488357e24adcf0b3db738e`  
Project directory: `05-ebpf-jev/`

The current README and BPF source describe a Linux 6.12.118 eBPF LSM design with these five LSM hooks:

1. `lsm/task_alloc` — initializes/copies task state when a child task is created.
2. `lsm/bprm_check_security` — observes executable/script launch context.
3. `lsm/file_open` — classifies registered file opens and updates protected-object state.
4. `lsm/socket_connect` — scores outgoing connection authorization.
5. `lsm/socket_sendmsg` — adds coverage for datagram `sendto` / `sendmsg` paths.

The current source also contains `tp_btf/sched_process_fork` for fork telemetry. This tracepoint is not a sixth LSM enforcement hook.

**Versioning caveat:** `README.md` and the BPF source describe five LSM hooks, while `SPEC_CONTRACT.md` labels its scope as v1 and lists only four LSM hooks (`task_alloc`, `bprm_check_security`, `file_open`, `socket_connect`). The contract is therefore older or incomplete relative to the current README/source. Any future replication must be based on the exact pinned source files and a reconciled contract, not on the document title alone.

The current model contract describes:

- 32-byte recurrent hidden state `h[32]` associated with task storage.
- Input `in[64] = event_features[32] || previous_state[32]`.
- INT8 recurrent projection `64 -> 64`, with INT32 bias/accumulation and fixed-point shifts.
- First 32 elements of the hidden projection copied back into `h[32]`.
- INT8 readout `64 -> 4` and a 256-byte calibrated sigmoid lookup table.
- Four output heads: `exfil_risk`, `evasion_chain`, `benign_dev_workflow`, and `uncertainty`.
- A filename/path 3-gram embedding table (`1024 x 16` INT8 values), in addition to structured event features.
- A 21,280-byte packed model ABI (`struct jev_model_weights`) with magic, generation, shifts, thresholds, embedding, weights, biases, and LUT.
- Per-CPU scratch storage, task storage, protected-object and binary registries, destination allowlist maps, a ring buffer, and a user-mode warden.
- Double-buffered model slots with a generation value and reader accounting for live replacement.

**Important semantic correction — open is not read:** the source's taint trigger is in `lsm/file_open`. It looks up a registered object key based on device/inode and increments protected-open state for selected object classes. That demonstrates an *open event*; it does not prove that file contents were successfully read or consumed. The demo commands use `cat` / Python file reads, but the inspected LSM trigger shown in the source is still `file_open`. CQ-0D must distinguish `file_open`, successful `file_read`, memory mapping, and actual content inspection. They are different evidence levels.

**Process-state coverage:** task storage carries state across task creation/fork as implemented by the source. `execve` retains the same Linux task identity, so its task-local state can persist across image replacement. The optional cgroup-taint path adds a broader shared state for processes in the monitored cgroup, including sibling-process cases. A Linux cgroup is not equivalent to a Windows Job Object, process tree, AppContainer, or service boundary.

**Network semantics:** the LSM code evaluates `socket_connect` and `socket_sendmsg`. This matters because connected TCP/UDP and unconnected datagram send paths are not identical. Windows WFP authorization at ALE connect is not automatically equivalent to intercepting every subsequent packet or send operation.

### 2.2 eBPF-Jev evaluation — critical interpretation

The inspected `ml/out/eval_report.md` states that the 3,840 workflows are synthetic, drawn from 24 held-out families, and that all connections are offline records representing local fixtures. It explicitly says those frequencies do not estimate production prevalence or authorization.

The report separates model-only performance from the additional deterministic kernel policy floor:

- `recurrent_jev` model-only row: 0 false denies per 1,000 benign workflows and 75% recall at the reported fixed operating point.
- The same report's **“With floor”** columns: 500 false denies per 1,000 benign workflows and 100% recall.
- The policy floor described by the report denies every unapproved connection after a protected open.

This is not a minor detail. The model-only result and the combined model-plus-floor result have materially different false-denial behavior. CQ-0D must not repeat a headline such as “zero false positives” without specifying exactly which policy was active, what was counted, and which test split was used.

The report also shows recurrent-model ECE and Brier values changing from 0.0347 to 0.0386 and 0.0554 to 0.0576 in its before/after columns. The cause and calibration interpretation require source-level review; do not assume calibration always improved every metric.

The current README reports 5.65 µs median and 12.25 µs p99 hook latency over 10,000 UDP `connect()` calls on Linux 6.12.118 in KVM. These are **author-reported Linux measurements**, not a Windows performance target or CQ-0D result.

### 2.3 ServiceRadar — what CQ-0D should borrow

Reviewed repository: `https://github.com/carverauto/serviceradar`  
Reviewed branch: `staging`  
Reviewed tree snapshot: `db2a233396b9df54d3dd64bd68a4cf7a864186cc`  
License declared by repository: Apache-2.0

ServiceRadar's public description and documentation show useful architectural practices:

- Separate edge collection/low-latency scoring from central long-horizon analysis.
- Normalize diverse observations into stable event contracts.
- Use durable ingestion and bounded event handling rather than treating a dashboard as the system of record.
- Fold repeated detections into lifecycle episodes (`open`, `update`, `clear`) instead of creating an alert for every sample.
- Separate observations from the structural model needed for causal reasoning.
- Treat topology, dependencies, capacity, and component relationships as explicit model data; telemetry alone does not supply those relationships.
- Keep a clear boundary between event production, causal reasoning, automation/alerting, and UI rendering.

The ServiceRadar causal-engine integration notes themselves emphasize that a uniform query/data plane does not magically create structural knowledge. A causal engine needs an explicit model of what depends on what. For CQ-0D, the analogous structural model is process ancestry, image identity, file/resource access, IPC relationships, job/container boundaries, network endpoints, and policy provenance.

**Do not copy ServiceRadar wholesale.** Its Go edge agent, Elixir/Phoenix control plane, NATS, CNPG, SRQL, Dgraph, and metric anomaly engine solve a different product problem. Reuse the separations and lifecycle concepts, not its entire service stack. Its anomaly engine is for metric spikes/drift/capacity and is not itself an endpoint malware detector.

DeepCausality provides Rust causal structures, context-aware causal reasoning, causaloids/graphs, and a Causal State Machine. It is a candidate for the user-mode causal reasoning layer. It is not a kernel callback library and should not be placed inside a Windows kernel driver.

## 3. Goals and non-goals

### 3.1 Goals

1. Maintain bounded behavioral context across a process lifecycle.
2. Correlate process creation, image mapping, sensitive-resource access, and network authorization.
3. Make deterministic, low-latency enforcement decisions at supported Windows enforcement points.
4. Add a recurrent INT8 model only after a deterministic baseline and event semantics are proven.
5. Keep high-level causal analysis, forensics, training, and policy authoring in user mode.
6. Preserve event provenance, model generation, policy generation, decision reason, and telemetry-loss counters.
7. Support capability negotiation across Windows versions and future non-Windows platforms.
8. Fail safely and observably when context is missing, stale, unsupported, or uncertain.
9. Keep the existing KMDF Milestone 002 stable and extend it only through reviewed, independently testable components.

### 3.2 Non-goals for v0.1

- No custom hypervisor.
- No SMM, firmware, BIOS, or Secure Boot modifications.
- No kernel-mode model training, Python, Torch, network calls, or dynamic code loading.
- No promise to inspect every byte or every possible IPC mechanism in the first prototype.
- No claim of complete protection against a compromised Windows kernel, malicious signed driver, DMA device, or offline physical attacker.
- No automatic blocking based only on an uncalibrated model score.
- No assumption that a process callback is an execution-prevention callback equivalent to Linux `bprm_check_security`.
- No copying of Linux LSM source into the Windows driver.

## 4. Proposed Windows architecture

```text
                 WINDOWS 11 HOST (development only)
   C/Rust toolchains | WDK | build | unit tests | model training
                              |
                              v
                  WINDOWS TEST GUEST (Hyper-V)

  +-------------------- Kernel enforcement plane --------------------+
  |                                                                    |
  |  Process lifecycle signals       File-system minifilter            |
  |  PsSetCreateProcessNotify...     IRP_MJ_CREATE / IRP_MJ_READ        |
  |  PsSetLoadImageNotify...         post-read evidence                |
  |             |                           |                          |
  |             +-----------+---------------+                          |
  |                         v                                          |
  |              Per-process context store                             |
  |      lineage / state / taint provenance / counters / generation    |
  |                         |                                          |
  |             bounded feature extraction                            |
  |                         |                                          |
  |              Deterministic policy + optional INT8                  |
  |                         |                                          |
  |              WFP ALE_AUTH_CONNECT v4/v6                            |
  |                  PERMIT / BLOCK                                    |
  |                         |                                          |
  |       bounded non-blocking kernel event transport                  |
  +-------------------------|------------------------------------------+
                            v
  +-------------------- User-mode control plane ----------------------+
  | Rust service / agent                                               |
  | event normalization -> correlation -> DeepCausality -> incidents   |
  | model validation -> signing workflow -> staged model/policy update |
  | forensic evidence, health, audit and capability reporting         |
  +--------------------------------------------------------------------+
                            |
                            v
                 Optional external Hardware Vault
          independent policy authority / attestation / command channel
          (later milestone; not required for the first Windows prototype)
```

### 4.1 Kernel components — proposed logical boundaries

The existing `CQ0DCore.sys` is a KMDF non-PnP control device. It currently exposes a status IOCTL and is not yet a process monitor, minifilter, or WFP callout. Preserve that fact in all documentation.

Do not force all future responsibilities into one driver merely to reduce file count. During repository audit, decide whether to retain separate binaries or use a shared kernel static library. Initial logical responsibilities:

- **Control/status component:** existing KMDF control device, versioned IOCTLs, health/status, capability reporting, safe configuration hand-off.
- **Process-context component:** process create/exit and image-load notifications; lifecycle management of bounded per-process state.
- **File component:** Filter Manager minifilter for selected create/open/read operation callbacks and protected-object classification.
- **Network component:** WFP callout for outbound connection authorization, initially IPv4/IPv6 ALE_AUTH_CONNECT.
- **Shared portable decision core:** bounded feature encoding, deterministic policy evaluation, fixed-point arithmetic, model ABI validation. Keep this code independent of FltMgr/WFP APIs and unit-test it outside the kernel.

Whether these become 2, 3, or 4 `.sys` binaries is an implementation decision after inspecting the current repository and WDK support. The architecture should not prejudge the packaging.

### 4.2 Windows event-source mapping and limitations

| Linux reference | Windows candidate | What it can supply | Important limitation |
|---|---|---|---|
| `lsm/task_alloc` | Process create/exit notify + process-context store | Process lifecycle, parent/child relationship, state creation/cleanup | Not a drop-in clone of task allocation; callback actions are restricted. |
| `lsm/bprm_check_security` | Process creation metadata + image-load notify | New process image and later image/DLL mapping metadata | Image-load notify is observational; it runs after mapping and before image entry point. It is not a universal synchronous image-deny gate. |
| `lsm/file_open` | Minifilter `IRP_MJ_CREATE` | File create/open request and object classification | Open does not prove a successful data read. Pre-create does not yet know the final file/stream context. |
| no direct match | Minifilter `IRP_MJ_READ` pre/post | Read attempt and successful byte count when observable | Fast I/O, paging I/O, memory mapping, reparse, and safe buffer access require explicit coverage analysis. Do not inspect user buffers unsafely. |
| `lsm/socket_connect` | WFP ALE_AUTH_CONNECT_V4/V6 callout | Process metadata, remote address/port, outbound connection authorization | Once an ALE flow is authorized, subsequent traffic in that flow is generally permitted unless reauthorization/additional layers apply. Not per-packet inspection. |
| `lsm/socket_sendmsg` | Additional WFP transport/datagram layers and flow state | Possible coverage for packet/send cases not represented by a new connect authorization | Requires separate layer design and performance/IRQL analysis; not part of initial minimum prototype. |
| `BPF_RINGBUF` | Bounded kernel-to-user queue / IOCTL-backed event delivery | Asynchronous event and audit transport | Must be bounded, nonblocking in callbacks, loss-accounted, and safe during unload. |
| `BPF_MAP_TYPE_TASK_STORAGE` | Driver-managed process context | Per-process recurrent state | Must handle EPROCESS lifetime, PID reuse, races, memory limits, and process teardown. |

#### Process semantics

Windows does not expose a direct general-purpose `execve` event equivalent. A typical Windows `CreateProcess` produces a new process object; image loading is observable separately. Design the event model around Windows semantics (`PROCESS_CREATE`, `IMAGE_MAP`, `PROCESS_EXIT`) rather than renaming them to Linux `exec` events.

`PsSetCreateProcessNotifyRoutineEx` is documented at PASSIVE_LEVEL and provides a process object, PID, and optional creation information. Its callback has restrictions on safe actions. `PsSetLoadImageNotifyRoutine` observes executable/DLL images mapped into memory; the callback is also PASSIVE_LEVEL, and the main image notification occurs after mapping but before the image entry point. Treat it as telemetry/state enrichment, not as a universal block point.

#### File semantics

The first meaningful Windows taint design must distinguish:

- `FILE_OPEN_ATTEMPT` / `FILE_OPEN_SUCCESS` — open/create request and completion.
- `PROTECTED_READ_ATTEMPT` — pre-read observation.
- `PROTECTED_READ_SUCCESS` — post-read status indicates success and a nonzero byte count.
- `SECTION_MAP` / memory-mapped access — separate coverage item; do not silently equate it with `IRP_MJ_READ`.

Use stable file identity and policy registration, not path text alone. Candidate identity is volume identity + file ID/object identity + policy class, with path as supporting evidence. The first prototype must not copy file contents into the kernel model. A successful read event can mark process context as having accessed a protected resource; that is still not proof that the process exfiltrated or semantically understood the contents.

Minifilter pre-operation callbacks may run at PASSIVE_LEVEL or APC_LEVEL depending on the operation. Callback code must check and honor IRQL constraints. Any post-operation work that cannot safely execute at the current IRQL must be deferred through documented safe mechanisms. Avoid waiting on user mode in the file callback.

#### Network semantics

Start with WFP `ALE_AUTH_CONNECT_V4` and `ALE_AUTH_CONNECT_V6` for connection authorization. WFP metadata at these layers can include process ID and process path. A callout's classify function is typically invoked at DISPATCH_LEVEL, so it must be very short and must not block, wait for user mode, touch pageable memory, or perform unbounded work.

An ALE flow is stateful: after a flow is authorized, traffic belonging to it is generally permitted automatically unless policy change triggers reauthorization or another filtering layer is used. Therefore the v0.1 claim must be **connection authorization**, not “inspect and block every outbound packet.” Continuous per-packet or established-flow enforcement is a later feature requiring additional WFP layers and dedicated testing.

### 4.3 Process context data model

The 32-byte hidden state from eBPF-Jev is a useful experiment, not a frozen CQ-0D structure. Begin with a versioned record that separates deterministic evidence from learned state.

Candidate logical fields:

```text
ProcessIdentity:
  process_object_lifetime_key
  pid
  creation_sequence_or_timestamp
  parent_process_identity
  image_identity
  user_and_integrity_context
  optional_job_or_container_identity

BehaviorContext:
  protected_resource_access_count
  last_protected_successful_read_time
  image_transition_count
  child_process_count
  network_attempt_count
  inherited_evidence_flags
  taint_origin_event_id
  context_confidence
  state_generation
  recurrent_hidden_state[32]   # experimental; not accepted until parity-tested

Lifecycle:
  created_at
  last_event_at
  exiting_or_cleanup_state
  model_generation
  policy_generation
```

Requirements:

- Never key long-lived state by PID alone. Windows reuses PIDs.
- Tie state lifetime to the process object / validated lifetime key; remove it on exit and driver teardown.
- Avoid retaining unreferenced EPROCESS pointers or dereferencing stale process data.
- All kernel state must be bounded and have explicit admission, eviction, cleanup, and overflow behavior.
- Do not use pageable allocations or blocking synchronization in paths that may run at elevated IRQL.
- Store taint provenance (which protected-resource event created it), not only a Boolean.
- Distinguish per-process state from optional group-level state. Job Objects may provide useful grouping in controlled launch scenarios but are not a universal cgroup equivalent.
- Account for IPC and data transfer across unrelated processes: named pipes, shared memory/sections, RPC, COM, sockets, brokers, services, and inherited handles. Process-tree inheritance alone cannot represent all information flow.

## 5. Decision semantics

### 5.1 Three-layer decision order

1. **Hard policy floor:** explicit, administrator-signed rules for protected resource classes, destination restrictions, and system-critical exclusions. This layer is deterministic and independently testable.
2. **Recurrent model:** bounded feature extraction and fixed-point inference. Model output is evidence, not authority to override hard protections or expand permissions.
3. **Decision arbiter:** combines policy result, model risk, uncertainty, context freshness, capability status, and operational mode into `ALLOW`, `DENY`, or `ABSTAIN`.

The first implementation should run in `AUDIT_ONLY` or `SHADOW` mode. Enforcement starts with a narrow deterministic policy in the isolated Guest, then the model runs in shadow mode beside it. A learned model must not be used to block broad developer workflows until false-denial budgets have been independently met.

### 5.2 Recommended result contract

```text
Decision = {
  action: ALLOW | DENY | ABSTAIN,
  reason_code: stable_enum,
  policy_generation: u64,
  model_generation: u64,
  confidence_or_uncertainty: bounded_value,
  evidence_event_ids: bounded_list_or_digest,
  context_freshness: FRESH | STALE | MISSING,
  enforcement_point: FILE | NETWORK | PROCESS,
  evaluation_duration_ns: u64
}
```

`ABSTAIN` is not a synonym for `ALLOW`. Its operational behavior must be an explicit policy setting. During early rollout, uncertainty should normally produce telemetry and a conservative policy-specific fallback rather than arbitrary model-only blocking. Any fail-closed exception must be narrowly scoped, documented, and tested against recovery and availability requirements.

### 5.3 Avoiding reference-project policy errors

Do not import a blanket rule equivalent to “any protected open means deny all unapproved destinations.” The eBPF-Jev detailed evaluation report shows that its model-only false-denial result and model-plus-deterministic-floor result are materially different (0 vs 500 false denies per 1,000 benign workflows in that synthetic report). CQ-0D must evaluate the combined policy, not just the model.

## 6. Recurrent model contract — candidate, not frozen ABI

### 6.1 First candidate for parity research

A model similar to eBPF-Jev may be evaluated after the deterministic state/event path works:

- INT8 input and weights.
- INT32 accumulators and biases.
- Fixed-point shifts and saturating conversion.
- Bounded activation and lookup table.
- Multi-head risk/benign/evasion/uncertainty outputs.
- 32-byte recurrent state as an experimental baseline.

Do not assume that its 64→64→4 topology or 21,280-byte pack is optimal for Windows. The training dataset and feature meaning must be Windows-specific. Reuse the arithmetic pattern only after a clean, portable reference implementation and exact parity tests exist.

### 6.2 Fixed-point correctness requirements

- Define signed overflow behavior explicitly; avoid C/C++ undefined behavior.
- Specify endian, alignment, sizes, field offsets, version, magic, and reserved-byte behavior.
- Specify all quantization scales, shifts, clipping, rounding, and saturation semantics.
- Build an independent high-precision reference and a portable integer reference.
- Require bit-exact parity between portable C, Rust exporter/reference, and kernel implementation for a large published vector set.
- Validate model pack length, magic, version, generation monotonicity, thresholds, shifts, dimensions, and cryptographic signature before staging.
- A failed or partially copied model must never become active.

### 6.3 Feature design for Windows

Potential v0 feature groups:

- Event kind and source (process create, image map, successful protected read, connection authorization).
- Process image identity: signer/publisher state, file identity, optional hash classification, image path class (not path-only trust).
- Protected object class and access outcome.
- Parent/child depth and counts, with explicit unknown values.
- User SID/integrity/AppContainer context as policy permits.
- Destination IP class, port class, protocol, interface/network profile, and destination allowlist match.
- Time since protected successful read and relevant process events.
- Context provenance, freshness, and coverage flags.

Never treat an absent feature as zero unless zero is semantically correct. Missing/unknown/stale state must be explicitly encoded. Avoid unstable identifiers as learned features without normalization. A plain filename 3-gram hash can collide and is not a trustworthy binary identity; treat it only as one weak feature if retained.

## 7. Model and policy update architecture

Training and model creation are user-mode/offline responsibilities. A model pack should pass the following chain:

1. **Build:** reproducible training/export pipeline; dataset version, feature-schema version, trainer version, source revision, and model hash recorded.
2. **Validation:** holdout evaluation by workload family/host/time, calibration, false-denial budget, adversarial regression set, and integer-reference parity.
3. **Signing:** signing key isolated from the runtime driver and ordinary workstation. Model approval/signing is separate from firmware signing and device identity/session keys.
4. **Staging:** user-mode service submits a complete signed package; kernel validates structure, signature, generation, feature ABI, bounds, and compatibility.
5. **Activation:** construct an immutable kernel-safe model object, publish it atomically, and use generation-scoped reader rundown so readers never dereference freed or partially updated state.
6. **Observation:** record active generation, activation time, decision counters, error counters, and rollback state.
7. **Rollback:** only to a separately approved, non-revoked generation; enforce anti-rollback policy.

The Linux double-buffered BPF map is a useful pattern, but Windows memory lifetime and IRQL rules require a Windows-specific implementation. Do not translate its reader counter mechanically without a concurrency proof and stress tests.

Model updates must not be triggered directly by an untrusted event stream. Human/automated teacher review may produce a candidate, but promotion requires validation and signing. The model must not self-authorize its own weights.

## 8. Rust + DeepCausality role

DeepCausality belongs in the user-mode Rust analysis service, not in the kernel driver.

The engine should consume normalized, provenance-preserving events and maintain an explicit causal context. Candidate relation types:

- `PROCESS_CREATED_BY`
- `IMAGE_MAPPED_IN_PROCESS`
- `PROCESS_OPENED_RESOURCE`
- `PROCESS_SUCCESSFULLY_READ_RESOURCE`
- `PROCESS_ATTEMPTED_CONNECTION`
- `PROCESS_AUTHORIZED_CONNECTION`
- `PROCESS_BLOCKED_CONNECTION`
- `PROCESS_MEMBER_OF_JOB_OR_BOUNDARY`
- `PROCESS_TRANSFERRED_DATA_TO_PROCESS` (only when supported by evidence)
- `POLICY_GENERATION_GOVERNED_DECISION`

Separate three concepts:

- **Observed fact:** an event the sensor recorded, with source and confidence.
- **Inferred relationship:** a relationship inferred from multiple observed facts.
- **Causal hypothesis:** a proposed explanation evaluated against the model and alternatives.

Do not label an inferred correlation as a proven causal fact. Maintain evidence links and counterfactual explanations as hypotheses, not as certainty.

ServiceRadar's useful lesson is that observations alone do not provide the structural model. CQ-0D must encode process lineage, resource identity, IPC edges, policy boundaries, and event provenance explicitly. Episode lifecycle (`open/update/clear`) can be reused for incident management, but a model score should not automatically become a security incident without corroborating evidence and policy context.

## 9. Event transport and telemetry integrity

Kernel callbacks must not wait for Rust user mode, a database, a network socket, or a UI.

- Use a bounded event transport with preallocated/nonpaged resources appropriate to the callback IRQL.
- Include monotonic sequence numbers, stable event IDs, timestamps, process-lifetime key, event type, and schema version.
- Track dropped events, queue high-water mark, allocation failures, consumer lag, and per-source coverage gaps.
- A missing event must not silently appear as “no event occurred.” Mark context as incomplete and propagate that uncertainty to the decision layer.
- Maintain a minimal synchronous decision path independent of whether user-mode telemetry is online.
- Use authenticated local IPC and strict device ACLs for control operations.
- Treat kernel telemetry as potentially incomplete or falsified if the kernel or a privileged component is compromised; authenticated transport does not prove event truth.

## 10. Threat model and trust boundaries

### In scope for initial research

- User-mode process chains attempting to use a protected resource and then establish an unauthorized outbound connection.
- Evasion attempts through child processes, wrappers, interpreter launches, or permitted local services.
- Missing, stale, reordered, duplicated, or dropped telemetry.
- Malformed model/policy packages and unauthorized update attempts.
- PID reuse, process exit races, concurrent callbacks, queue pressure, and driver unload races.
- Legitimate developer, build, CI, browser, IDE, backup, and security-tool workflows that could cause false denials.

### Out of scope / limitations to state honestly

- A fully compromised Windows kernel can forge or suppress kernel telemetry and may bypass or tamper with a driver.
- A malicious signed kernel driver or vulnerable third-party driver may defeat assumptions made by a conventional kernel agent.
- DMA/device attacks, firmware compromise, and hypervisor/root-partition compromise are not solved by a normal Windows kernel driver alone.
- Kernel-mode code is not inherently trustworthy because it is kernel-mode code.
- A user-mode causal service cannot retroactively stop bytes that have already left the machine.
- A Hyper-V host VM does not by itself give CQ-0D a Type-1 hypervisor view beneath the host Windows kernel.

Capability reports must distinguish `SUPPORTED`, `CONFIGURED`, `ACTIVE`, and `RUNTIME_VERIFIED`. Never report a capability as protected merely because the platform exposes an API for it.

## 11. Test strategy and acceptance gates

### Stage A — source and build audit (read-only)

- Confirm repository tree, current branch/commit, working tree state, project files, KMDF configuration, IOCTL contract, queue design, memory allocation, unload path, and existing tests.
- Verify which code currently exists versus which features are only planned.
- Re-run safe static/build tests on the Host; do not install or load drivers.
- Produce an inventory and risk register. No source modifications in this stage.

### Stage B — portable decision-core prototype (Host)

- Implement only a portable user-mode reference harness after a separate implementation approval.
- Define Windows event schema and fixed-point contract.
- Compare deterministic FSM, stateless integer model, and recurrent integer model on identical feature sets.
- Unit-test overflow, saturation, missing features, generation mismatch, malformed packs, and exact parity.
- No kernel callbacks or enforcement yet.

### Stage C — Windows event-observation prototype (Guest)

- Process create/exit tracking and image-load notifications.
- File create/open and successful read signals for registered inert test fixtures.
- WFP ALE connect metadata in audit-only mode.
- Process context lifetime/cleanup under stress.
- Event transport loss accounting.
- No model-based blocking.

### Stage D — deterministic enforcement (Guest)

- Narrow protected-file test policy.
- Narrow destination policy in isolated test network.
- Verify permit/block at the actual enforcement point.
- Verify IPv4 and IPv6 separately; TCP and UDP separately; connected and unconnected datagram behavior separately.
- Verify established-flow semantics and policy reauthorization explicitly.
- Use only inert canary data and a loopback or offline simulated sink.

### Stage E — model shadow mode (Guest)

- Model executes but cannot influence enforcement.
- Compare its score with deterministic policy and expert labels.
- Measure context gaps, stale state, dropped events, CPU cost, memory cost, and callback latency.
- Evaluate on disjoint workflow families and unseen hosts/app versions.

### Stage F — constrained model-assisted enforcement (Guest)

Only after Stage E meets approved false-denial and reliability budgets:
- enable on explicit opt-in policy scope;
- model can strengthen a deny only when confidence and evidence criteria are met;
- model cannot broaden an allow beyond signed policy;
- uncertainty and missing context follow a separately approved fallback;
- rollback and disable path must be exercised before canary enforcement.

### Required comparators

1. `noop` / observation baseline.
2. Deterministic policy/FSM.
3. Stateless INT8 model.
4. Recurrent INT8 model.
5. Hybrid policy + recurrent model.

All comparators must share the same feature contract, event sequences, data splits, and enforcement policy where applicable.

### Required metrics

- False denials per 1,000 legitimate connection/file operations.
- Recall at explicit false-denial budgets.
- Precision, F1 per head, Brier score, ECE, confidence/abstention behavior.
- Median, p95, p99, and worst observed callback overhead; full operation latency.
- CPU and nonpaged-pool footprint at idle and load.
- State lookup failures, PID/lifetime collisions, stale contexts, state evictions.
- Event queue drops, maximum lag, and loss-accounting correctness.
- Driver Verifier findings, bugchecks, deadlocks, unload/reload correctness.
- Model activation/rollback correctness and update downtime.
- Compatibility with HVCI/VBS/Secure Boot configurations supported by the product.

### Minimum acceptance principles

- No Host driver loading for experimental builds.
- No unexplained event loss in an acceptance run.
- No state surviving process exit past the defined cleanup window.
- No use-after-free, race, or deadlock under process churn and concurrent file/network load.
- Exact parity for the fixed-point reference vectors.
- Zero unauthorized canary bytes reaching the isolated sink in the defined blocked scenarios.
- No unacceptable denial of the legitimate workload corpus at the chosen operating point.
- A failed model update leaves the previous validated generation active.
- A failed/uncertain model must not disable the deterministic policy floor.

## 12. Device and lab constraints

Known current development host facts from prior setup:

- Windows 11 Pro x64, build 26200.
- AMD Ryzen 5 9600X.
- Approximately 16 GB physical RAM.
- Hyper-V, VBS, and HVCI are enabled/running in the reported baseline.
- Existing CQ0D-Win11-Test VM: Generation 2, 2 vCPU, 4 GB static RAM, 80 GB dynamic VHDX, vTPM enabled, Secure Boot enabled, Windows ISO attached; Windows installation has not yet been completed.
- Prior VM start attempt hit Event 3030 (unable to allocate 4096 MB). A separate VMMS Event 16410 reported `0x80070015` (`ERROR_NOT_READY`). These issues remain unresolved; the VM must not be treated as a working test target yet.

Use the current Windows installation as the **development/build host**. Use the isolated Windows Guest as the **kernel runtime target** once its storage/startup and memory constraints are resolved. Do not install a second Windows onto the physical machine or use dual boot for this project.

The warning volume found during VM diagnostics (`FAT32`, about 196 MiB, `Full Repair Needed`) has not been mapped conclusively to a physical partition. Do not run repair/format commands or treat it as the cause of the VMMS error without a verified mapping.

## 13. Implementation phases and decision gates

| Phase | Deliverable | Gate to proceed |
|---|---|---|
| P0 | Read-only repository audit and baseline report | Existing Milestone 002 accurately inventoried; no unexplained build/test regression |
| P1 | Windows event and process-context specification | Event sources, identity, lifecycle, and known coverage gaps approved |
| P2 | Portable deterministic state/decision reference | Unit tests, bounded memory, exact schema, no model dependency |
| P3 | Guest observation components | Correct process/file/network event capture and loss accounting |
| P4 | Guest deterministic enforcement | Canaries blocked at correct enforcement point without unacceptable benign breakage |
| P5 | Recurrent model shadow deployment | Independent holdout, parity, calibration, latency and resource budgets pass |
| P6 | Narrow model-assisted enforcement | Canary test, rollback, signed update and policy scope validated |
| P7 | Hardware Vault integration | Trust/channel/policy authority design proven independently |
| P8 | Optional hypervisor research | Only justified by a concrete threat gap that kernel-mode deployment cannot address |

No phase automatically authorizes the next. A failed gate sends the work back to design or testing.

## 14. Immediate next action: Stage A read-only audit

The next instruction to the repository agent is provided in the companion file:

`CQ-0D_Stage_A_Read_Only_Repository_Audit_Prompt.md`

The agent must inspect `<REPO_ROOT>` and return an evidence-based audit without editing, generating, installing, loading, or signing any driver.

## 15. Source references

### Primary reference implementation

- eBPF-Jev current README: https://github.com/alesha-pro/llm.asm/blob/31ec3af03ce17c3179488357e24adcf0b3db738e/05-ebpf-jev/README.md
- eBPF-Jev fixed-point/model contract: https://github.com/alesha-pro/llm.asm/blob/31ec3af03ce17c3179488357e24adcf0b3db738e/05-ebpf-jev/SPEC_CONTRACT.md
- eBPF-Jev BPF implementation: https://github.com/alesha-pro/llm.asm/blob/31ec3af03ce17c3179488357e24adcf0b3db738e/05-ebpf-jev/bpf/ebpf_jev.bpf.c
- eBPF-Jev shared ABI/state: https://github.com/alesha-pro/llm.asm/blob/31ec3af03ce17c3179488357e24adcf0b3db738e/05-ebpf-jev/bpf/ebpf_jev_common.h
- eBPF-Jev user-mode warden: https://github.com/alesha-pro/llm.asm/blob/31ec3af03ce17c3179488357e24adcf0b3db738e/05-ebpf-jev/src/warden.c
- eBPF-Jev detailed evaluation report: https://github.com/alesha-pro/llm.asm/blob/31ec3af03ce17c3179488357e24adcf0b3db738e/05-ebpf-jev/ml/out/eval_report.md
- eBPF-Jev demo fork/exec test: https://github.com/alesha-pro/llm.asm/blob/31ec3af03ce17c3179488357e24adcf0b3db738e/05-ebpf-jev/demo/3_exfil_fork_chain.py

### ServiceRadar / DeepCausality references

- ServiceRadar repository: https://github.com/carverauto/serviceradar/tree/staging
- ServiceRadar anomaly detection: https://serviceradar.cloud/solutions/anomaly-detection
- ServiceRadar causal-engine integration notes: https://github.com/carverauto/serviceradar/blob/staging/docs/docs/causal-engine-integration-points.md
- ServiceRadar causal-engine design notes: https://github.com/carverauto/serviceradar/blob/staging/openspec/changes/add-causal-engine/design.md
- DeepCausality crate documentation: https://docs.rs/deep_causality/latest/deep_causality/

### Microsoft Windows driver documentation

- Minifilter pre-operation callbacks and IRQL: https://learn.microsoft.com/windows-hardware/drivers/ifs/writing-preoperation-callback-routines
- Completing an I/O operation in pre-operation: https://learn.microsoft.com/windows-hardware/drivers/ifs/completing-an-i-o-operation-in-a-preoperation-callback-routine
- Registering minifilter pre/post callbacks: https://learn.microsoft.com/windows-hardware/drivers/ifs/registering-preoperation-and-postoperation-callback-routines
- Minifilter `IRP_MJ_READ` parameters: https://learn.microsoft.com/windows-hardware/drivers/ifs/flt-parameters-for-irp-mj-read
- Process create/exit notify routine: https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nc-ntddk-pcreate-process-notify-routine-ex
- Image-load notification callback: https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nc-ntddk-pload-image-notify-routine
- WFP ALE connect layers: https://learn.microsoft.com/windows-hardware/drivers/network/run-time-filtering-layer-identifiers
- WFP metadata fields by layer: https://learn.microsoft.com/windows-hardware/drivers/network/metadata-fields-at-each-filtering-layer
- WFP callout execution-time considerations: https://learn.microsoft.com/windows-hardware/drivers/network/callout-driver-programming-considerations
- WFP ALE flow and reauthorization behavior: https://learn.microsoft.com/en-us/windows/win32/fwp/ale-re-authorization

---

## Appendix A — terminology

- **Recurrent state:** compact learned state updated as events arrive. It is not itself a causal graph.
- **Causal context:** explicit entities and relationships used to test causal hypotheses. It is not merely a neural hidden state.
- **Taint:** evidence that a process or group accessed a protected resource. Its meaning must be tied to an observed event (open vs successful read vs map) and provenance.
- **Deterministic policy floor:** independently authored rule that can enforce a known condition without relying on learned weights.
- **Abstain:** model/policy result indicating insufficient confidence or context; its runtime treatment must be explicit.
- **Shadow mode:** evaluate and log model decisions without allowing them to alter enforcement.
- **ALE flow:** WFP's stateful authorization concept; allowing the initial flow does not mean every later packet is reclassified at the same ALE connect layer.

## Appendix B — non-negotiable engineering rules

1. Host is for development/build/static analysis; Guest is for loading and runtime driver tests.
2. Never enable experimental driver loading or Driver Verifier on the Host.
3. Never block broad user workflows with an unvalidated model.
4. Never infer successful file reading from a file-open event.
5. Never assume Windows process/image/file/network hooks are one-to-one equivalents of Linux LSM hooks.
6. Never claim full packet inspection from ALE connect authorization alone.
7. Never treat telemetry loss as absence of suspicious behavior.
8. Never activate unsigned, malformed, stale, or unvalidated model/policy packages.
9. Never let model updates self-authorize.
10. Never call a feature supported, active, or verified unless its runtime status has been measured.
