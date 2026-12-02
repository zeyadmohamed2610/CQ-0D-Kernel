# Stage A — Read-only CQ-0D-Kernel repository audit

You are the senior Windows kernel-driver engineer assigned to audit the existing CQ-0D Kernel repository before any new architecture work is implemented.

## Target repository

`<REPO_ROOT>`

## Context

The current Milestone 002 implementation is a KMDF non-PnP control device with a status IOCTL. It is not yet a process monitor, filesystem minifilter, WFP callout, or enforcement engine. We are researching a future Recurrent Kernel Decision Engine inspired by Linux eBPF-Jev, but **this task is strictly read-only**.

The architecture direction to assess is described in:

`CQ-0D_Recurrent_Kernel_Decision_Engine_Architecture_Feasibility_Spec_v0.1.md`

The reference repositories are:

- https://github.com/alesha-pro/llm.asm/tree/main/05-ebpf-jev
- https://github.com/carverauto/serviceradar/tree/staging

## Absolute restrictions

Do not:

- edit, create, delete, rename, format, or move repository files;
- change project settings or build configurations;
- install, load, start, stop, or unload any driver/service;
- create or install certificates;
- change BCD, TESTSIGNING, Secure Boot, VBS, HVCI, Defender, Hyper-V, or host security settings;
- run Driver Verifier;
- run VM provisioning/startup/install commands;
- modify the Windows host or the existing test VM;
- copy third-party source code into the repository;
- claim runtime behavior based only on static source inspection.

Read-only inspection and safe build/static checks are allowed only if they do not modify tracked/untracked repository state or host security configuration. Before and after any allowed build check, verify the Git working tree state. If a build step can generate files inside the repository, do not run it; inspect the project and report the command that would be appropriate later.

## Required audit

### 1. Repository integrity and baseline

Report:
- Git root, branch, HEAD commit, and `git status --short`;
- complete relevant directory tree;
- current Debug/Release x64 project configurations;
- exact WDK/KMDF targets and toolset declarations;
- existing build/test artifacts and their timestamps;
- whether any local modifications are present.

Do not discard or overwrite any local changes.

### 2. Existing driver architecture

Inspect and document:
- `Driver.c`, `Driver.h`, `Device.c`, `Queue.c`, `Ioctl.c`, `Protocol.h`;
- `CQ0DCore.vcxproj` and associated project/solution files;
- DriverEntry/unload path;
- KMDF non-PnP setup;
- device object, symbolic link, ACL/SDDL, device flags;
- IOCTL method/access bits, input/output validation, buffer handling;
- queue type, dispatch/ExecutionLevel, PowerManaged behavior;
- memory allocation and lifetime patterns;
- synchronization and lock scope;
- pageable/nonpageable section usage and IRQL assumptions;
- error paths and cleanup ordering;
- status structure ABI and versioning.

Separate confirmed facts from assumptions and identify any correctness risks.

### 3. Tests and acceptance coverage

Inspect:
- `tools/CQ0D-SmokeTest/main.cpp`;
- all tests and scripts;
- `tests/acceptance/RUNTIME_VALIDATION_PLAN.md`;
- current T1–T10 coverage, including HVCI and Driver Verifier plans.

For every test, report:
- what it actually verifies;
- whether it is static, build-time, host user-mode, or guest runtime;
- expected command and required privilege;
- what it does not prove.

Do not run Driver Verifier or load the driver.

### 4. Feasibility map for proposed Windows components

Without writing code, assess the current repository's readiness and likely integration boundary for:

- process create/exit notifications (`PsSetCreateProcessNotifyRoutineEx`);
- image-load notifications (`PsSetLoadImageNotifyRoutine`);
- filesystem minifilter (`FltRegisterFilter`, `IRP_MJ_CREATE`, `IRP_MJ_READ`);
- WFP callout (`ALE_AUTH_CONNECT_V4/V6`);
- bounded per-process context storage;
- bounded kernel-to-user event transport;
- portable fixed-point decision core;
- signed model/policy update lifecycle.

Do not assume these components can be added to the existing KMDF control device without architectural changes. Identify which component is best kept separate and why.

### 5. Security and reliability review

Review risks around:
- PID reuse and process-object lifetime;
- state cleanup, races, and concurrent callbacks;
- IRQL and pageable memory;
- unbounded allocations, waits, or user-mode round trips;
- IOCTL trust boundary and authorization;
- malformed or stale model/policy inputs;
- queue overflow and silent event loss;
- unload while callbacks or requests are in flight;
- signing and deployment constraints.

### 6. Build baseline

Do not run any command that loads/installs the driver or changes the host.

If a safe build is possible without dirtying the repository, record:
- exact command;
- compiler/toolset/WDK/KMDF version;
- result and warnings;
- output paths;
- before/after working-tree status.

If building would create untracked files or mutate project state, skip it and document the exact safe command for a later controlled run.

## Required output format

Return a structured report with:

1. Executive summary.
2. Repository/commit/worktree baseline.
3. File-by-file architecture map.
4. Verified build/test status.
5. Current driver contract and lifecycle.
6. IRQL, memory, synchronization, and security findings.
7. Windows component feasibility matrix (Process, Image, Minifilter, WFP, Context Store, Event Transport, Model ABI, Update Manager).
8. Gaps between current Milestone 002 and the proposed architecture.
9. Critical/high/medium/low risk register with evidence and impact.
10. Recommended next milestone, limited to design or a narrowly scoped implementation proposal.
11. Explicit list of commands/actions **not** run because of the restrictions.
12. A list of facts that still require Guest runtime verification.

For each finding, cite the exact file path and line range. Do not make unsupported claims. If a required file is absent, say so. Do not fill gaps with assumptions.

## Success criterion

A complete, evidence-based, read-only audit that lets the project owner decide the next implementation milestone without changing the repository or host system.
