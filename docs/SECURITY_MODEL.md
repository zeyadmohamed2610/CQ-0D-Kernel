# CQ-0D Security Model — Milestone 001 / Milestone 002 Baseline

## Security Objectives

`CQ0DCore` establishes a minimal-attack-surface kernel control channel aligned with Windows 11 x64 security baselines, including Virtualization-Based Security (VBS), Hypervisor-Protected Code Integrity (HVCI), Windows Driver Verifier, and Hardware Lab Kit (HLK) preparation.

> **Verification Scope:** Controls documented below are **Source-reviewed**, **Build-verified**, and **Static-analysis-verified** (`cl.exe /analyze`, `ApiValidator.exe`, `dumpbin /headers`). Runtime enforcement in a live HVCI + Driver Verifier Windows 11 guest remains **Planned / Not yet tested**.

## 1. Access Control & Device Hardening

- **Restricted Device ACL:** The control device is allocated with `WdfControlDeviceInitAllocate(Driver, &SDDL_DEVOBJ_SYS_ALL_ADM_ALL)`.
  - SDDL equivalent: `D:P(A;;GA;;;SY)(A;;GA;;;BA)`
  - `D:P` sets a protected DACL blocking inherited permissions.
  - Only `NT AUTHORITY\SYSTEM` (`SY`) and `BUILTIN\Administrators` (`BA`) are granted access.
  - Standard/unprivileged user processes receive `ERROR_ACCESS_DENIED` (`STATUS_ACCESS_DENIED`).
- **Namespace Traversal Hardening:** `FILE_DEVICE_SECURE_OPEN` is set via `WdfDeviceInitSetCharacteristics`, ensuring the I/O Manager enforces the device DACL on relative paths beneath `\Device\CQ0DCore`.
- **IOCTL Access Bit:** `IOCTL_CQ0D_QUERY_STATUS` specifies `FILE_READ_ACCESS` rather than `FILE_ANY_ACCESS`.

## 2. HVCI & Memory Safety (`Source-reviewed`, `Build-verified`, `Static-analysis-verified`)

- **NX Pool Opt-In:** `POOL_NX_OPTIN=1` is defined at compile time and `ExInitializeDriverRuntime(DrvRtPoolNxOptIn)` is invoked as the first call in `DriverEntry`.
- **No W+X Memory:** No executable pool allocations, dynamic code generation, JIT emission, or self-modifying code exist in `CQ0DCore`.
- **No Unbounded Allocations:** `CQ0DCore` performs no dynamic `ExAllocatePool*` calls in IOCTL handlers. `METHOD_BUFFERED` output buffer sizes are capped at `CQ0D_MAX_IOCTL_OUTPUT_SIZE` (4096 bytes) before processing.
- **Compiler Mitigations:** Both kernel and user-mode projects enable `/W4 /WX`, `/guard:cf` (Control Flow Guard), `/sdl`, and Spectre mitigation (`/Qspectre` via `<SpectreMitigation>Spectre</SpectreMitigation>` on the driver).
- **Verified PE Header Characteristics (`dumpbin /headers`):** Both `Debug|x64` and `Release|x64` builds of `CQ0DCore.sys` exhibit `1000` (`0x1000`) section alignment and `4160` (`0x4160`) DLL characteristics (`High Entropy Virtual Addresses`, `Dynamic base`, `NX compatible`, `Control Flow Guard`), with zero `W+X` sections.
- **Deferred `/INTEGRITYCHECK` (`0x0080`):** `CQ0DCore.vcxproj` intentionally omits `/INTEGRITYCHECK` (`IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY`, `0x0080`) for the Milestone 001/002 control-only driver (`CQ0DCore.sys` PE flags are `0x4160`, not `0x41E0`). Enabling `/INTEGRITYCHECK` will be required before future milestones register process/object notification callbacks (`PsSetCreateProcessNotifyRoutineEx` / `ObRegisterCallbacks`).

## 3. Input Validation & IOCTL Discipline

- `METHOD_BUFFERED` is enforced at the top of `CQ0DEvtIoDeviceControl` (`METHOD_FROM_CTL_CODE(IoControlCode) != METHOD_BUFFERED` is rejected).
- `METHOD_NEITHER` is explicitly prohibited.
- No user-mode pointers, raw kernel addresses, or arbitrary memory read/write primitives exist.
- `CQ0DIoctlQueryStatus` rejects non-empty input buffers (`InputBufferLength != 0`), undersized output buffers (`< 32`), and oversized output buffers (`> 4096`), and zeroes the output structure before populating fields.

## 4. IRQL, Synchronization, and Object Lifetime

- **IRQL Discipline:** The default queue uses `ExecutionLevel = WdfExecutionLevelPassive`, guaranteeing `CQ0DEvtIoDeviceControl` and `CQ0DIoctlQueryStatus` execute at `PASSIVE_LEVEL` (`PAGED_CODE()` verified). `CQ0DEvtDeviceContextCleanup` implements `EVT_WDF_OBJECT_CONTEXT_CLEANUP` (`_IRQL_requires_max_(DISPATCH_LEVEL)`) and is kept non-paged without `PAGED_CODE()`, matching KMDF IRQL contracts.
- **Serialization:** `WdfIoQueueDispatchSequential` serializes requests cleanly without manual spinlocks or lock ordering risks.
- **Atomic State Visibility:** `InitStatus` is updated with `InterlockedExchange` and read with `InterlockedCompareExchange`, while `WdfControlFinishInitializing` is deferred until symbolic link and queue setup succeed.
- **Error Rollback:** Failures before `WdfDeviceCreate` call `WdfDeviceInitFree`; failures after `WdfDeviceCreate` call `WdfObjectDelete(controlDevice)` before returning a failure `NTSTATUS`.
- **Signing Hygiene:** `CQ0DCore.vcxproj` sets `<SignMode>Off</SignMode>` so local MSBuild runs do not generate or install test certificates into the host certificate store.

## 5. Prohibited Techniques Audit

`CQ0DCore` uses only documented WDK/KMDF APIs and contains:
- No undocumented NT/kernel APIs or offsets
- No SSDT hooking, IDT/GDT manipulation, or syscall patching
- No Direct Kernel Object Manipulation (DKOM)
- No kernel code patching or executable memory modification
- No secrets, pointers, tokens, or PII in `KdPrintEx` output
