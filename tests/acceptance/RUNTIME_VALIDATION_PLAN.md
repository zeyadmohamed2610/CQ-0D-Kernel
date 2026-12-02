# CQ-0D Milestone 002 — Controlled Runtime Validation Preparation

> **Operational Status:**
> - **Driver Deployment (`Guest-runtime-verified: None`):** `CQ0DCore.sys` has **not** been signed, installed, or loaded on the primary host or in any VM.
> - **VM Lab State (`Provisioned / Guest OS Incomplete`):** Hyper-V VM `CQ0D-Win11-Test` **has been provisioned** under `D:\VMs\CQ0D-Win11-Test` (`4096 MB` static RAM, `80 GB` dynamic VHDX currently `4,194,304` bytes, vTPM/local key protector configured). The VM is currently **Off**, Windows 11 guest OS installation is **incomplete**, and `CQ-0D_Recurrent_Kernel_Decision_Engine_Architecture_Feasibility_Spec_v0.1.md` §12 records unresolved lab startup/storage blockers (`Hyper-V Event 3030` 4096 MB allocation failure and `VMMS Event 16410` `0x80070015`).

---

## Phase A — Detailed Source Review (`Source-reviewed`)

Reviewed files:
- `kernel/CQ0DCore/Driver.c`, `Driver.h`, `Device.c`, `Queue.c`, `Ioctl.c`, `Protocol.h`, `CQ0DCore.vcxproj`
- `tools/CQ0D-SmokeTest/main.cpp`

### Verification Matrix

| Area | Findings | Verdict |
|---|---|---|
| **KMDF Init & Unload (`Driver.c`)** | `ExInitializeDriverRuntime(DrvRtPoolNxOptIn)` runs first in `DriverEntry`. `WDF_DRIVER_CONFIG_INIT(&config, WDF_NO_EVENT_CALLBACK)` with `WdfDriverInitNonPnpDriver` and `CQ0DEvtDriverUnload` (`PAGE`, `PASSIVE_LEVEL`) matches KMDF non-PnP requirements. On `CQ0DCreateControlDevice` failure, returning failure `NTSTATUS` from `DriverEntry` triggers KMDF `WDFDRIVER` teardown without invoking `EvtDriverUnload`. | Pass |
| **Control Device Lifecycle (`Device.c`)** | `WdfControlDeviceInitAllocate(Driver, &SDDL_DEVOBJ_SYS_ALL_ADM_ALL)` allocates init block; `WdfDeviceInitFree` is called if `WdfDeviceInitAssignName` fails. After `WdfDeviceCreate`, failures in `WdfDeviceCreateSymbolicLink` or `CQ0DQueueInitialize` call `WdfObjectDelete(controlDevice)`. `WdfControlFinishInitializing` is deferred until queue setup and `InitStatus = CQ0D_INIT_STATUS_READY` (`InterlockedExchange`). | Pass |
| **Device Context Cleanup (`Device.c`)** | `CQ0DEvtDeviceContextCleanup` implements `EVT_WDF_OBJECT_CONTEXT_CLEANUP` (`_IRQL_requires_max_(DISPATCH_LEVEL)`), is non-paged, uses `InterlockedExchange`, and omits `PAGED_CODE()`. | Pass |
| **Device Security ACL (`Device.c`)** | `SDDL_DEVOBJ_SYS_ALL_ADM_ALL` (`D:P(A;;GA;;;SY)(A;;GA;;;BA)`) + `FILE_DEVICE_SECURE_OPEN` enforces protected DACL on device open and relative namespace traversal, allowing only `LocalSystem` and elevated `Administrators`. Non-elevated UAC split-token admins receive `ERROR_ACCESS_DENIED` as intended. | Pass |
| **Symbolic Link Lifecycle (`Device.c`, `Protocol.h`)** | `\DosDevices\CQ0DCore` (`\\.\CQ0DCore`) is bound to `\Device\CQ0DCore` via `WdfDeviceCreateSymbolicLink` and automatically removed by KMDF when `WDFDEVICE` is deleted. `SymbolicLinkCreated` in `CQ0D_DEVICE_CONTEXT` is write-only diagnostic state (harmless; helpful for `!wdfkd.wdfdevice`). | Pass |
| **Queue Initialization (`Queue.c`)** | Default queue uses `WdfIoQueueDispatchSequential`, `PowerManaged = WdfFalse`, `ExecutionLevel = WdfExecutionLevelPassive`. Invariant to preserve: `CQ0DEvtIoDeviceControl` and `CQ0DIoctlQueryStatus` use `PAGE` / `PAGED_CODE()`, which is valid strictly because `ExecutionLevel = WdfExecutionLevelPassive` guarantees `PASSIVE_LEVEL`. | Pass (with invariant noted) |
| **IOCTL Validation & Buffers (`Queue.c`, `Ioctl.c`, `Protocol.h`)** | Enforces `METHOD_FROM_CTL_CODE(IoControlCode) == METHOD_BUFFERED`; rejects unknown/non-buffered IOCTLs with `STATUS_INVALID_DEVICE_REQUEST`. `IOCTL_CQ0D_QUERY_STATUS` (`0x80006000`) requires `FILE_READ_ACCESS`. Validates `InputBufferLength == 0` (`STATUS_INVALID_PARAMETER`), `OutputBufferLength >= 32` (`STATUS_BUFFER_TOO_SMALL`), and `OutputBufferLength <= 4096` (`STATUS_INVALID_PARAMETER`). Zeroes output buffer before writing 32-byte `CQ0D_QUERY_STATUS_RESPONSE` and completes with `Information = 32`. | Pass |
| **Project Hardening (`CQ0DCore.vcxproj`)** | `/W4 /WX`, `/sdl`, `/guard:cf`, `/Qspectre`, `POOL_NX_OPTIN=1`, `TreatLinkerWarningAsErrors=true`, `KMDF 1.33`, `SignMode=Off`, `EnableInf2cat=false`. | Pass |
| **Smoke Test (`tools/CQ0D-SmokeTest/main.cpp`)** | RAII `UniqueHandle` prevents handle leaks; handles `ERROR_FILE_NOT_FOUND`/`ERROR_PATH_NOT_FOUND` (exit `2`), `ERROR_ACCESS_DENIED` (exit `3`), IOCTL failure (exit `4`), byte count mismatch (exit `5`), `StructSize` mismatch (exit `6`), `ProtocolMajor` mismatch (exit `7`), non-`READY` status (exit `8`). Extended with `--negative` (T6 malformed/unsupported IOCTL validation) and `--stress` (T7 1,000 sequential open/query/close cycles with timing). | Pass |

No kernel driver source defects were found.

---

## Phase B — Test Package & Signing Preparation (`Planned / Not yet tested` — Isolated VM Only)

> **Strict Host Isolation Rule:** Keep all certificate generation, private keys, trust-store installation, `TESTSIGNING` changes, and driver signing **strictly inside the isolated VM**. Never generate or install test certificates on the primary host, never change the primary host's BCD or Secure Boot settings, and keep `<SignMode>Off</SignMode>` in `CQ0DCore.vcxproj`.

### 1. Minimum Package Requirements (Non-PnP SCM vs Commercial Distribution)

- **Non-PnP SCM Test Loading (Milestone 002):**
  - `CQ0DCore` uses `WdfDriverInitNonPnpDriver` and Windows 11 includes KMDF `1.33` in-box.
  - Loading via `sc.exe create` (`type= kernel`) does **not** require an `.inf` file or `Inf2Cat` catalog.
  - Minimum test-load artifact set copied into `C:\CQ0DTest\` inside the isolated VM:
    1. `CQ0DCore.sys` (Debug and Release x64 tested separately)
    2. `CQ0DCore.pdb` (for WinDbg kernel debugging & crash dump symbol resolution)
    3. `CQ0D-SmokeTest.exe`
- **Commercial Driver Package Distribution (Future Release):**
  - Requires a signed `CQ0DCore.inf`, a catalog file generated by `Inf2Cat.exe` (`C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x86\Inf2Cat.exe`), and **production/EV/Microsoft Hardware Dev Center attestation or WHQL signature** (mandatory when HVCI and Secure Boot are enforced without test-signing).

### 2. Test-Only Certificate & Signing Procedure (Inside Isolated VM)

Run inside an **elevated PowerShell** session **inside the isolated VM only** (the private key never leaves the VM):

1. **Generate test code-signing certificate inside the VM's LocalMachine Personal store:**
   ```powershell
   New-Item -ItemType Directory -Force -Path "C:\CQ0DTest" | Out-Null
   $cert = New-SelfSignedCertificate `
     -Type CodeSigningCert `
     -Subject "CN=CQ0D-TestSign-IsolatedVM" `
     -KeyAlgorithm RSA `
     -KeyLength 2048 `
     -HashAlgorithm SHA256 `
     -CertStoreLocation "Cert:\LocalMachine\My" `
     -NotAfter (Get-Date).AddYears(1)
   $thumbprint = $cert.Thumbprint
   Export-Certificate -Cert $cert -FilePath "C:\CQ0DTest\CQ0D-Test.cer"
   ```
2. **Install only the public certificate (`.cer`) into the VM's test trust stores:**
   ```powershell
   Import-Certificate -FilePath "C:\CQ0DTest\CQ0D-Test.cer" -CertStoreLocation "Cert:\LocalMachine\Root"
   Import-Certificate -FilePath "C:\CQ0DTest\CQ0D-Test.cer" -CertStoreLocation "Cert:\LocalMachine\TrustedPublisher"
   ```
3. **Profile Split — Baseline (Secure Boot ON) vs Separate Test-Signing Profile (VM-Only):**
   - **Initial Windows 11 + HVCI Baseline Profile:** Install Windows 11 x64 with Hyper-V Generation 2 Secure Boot **enabled** (`On`, `MicrosoftWindows`). Enable Guest VBS + Memory Integrity (HVCI), verify `VirtualizationBasedSecurityStatus == 2`, `SecurityServicesRunning` includes `2`, and `HVCIEnabled == 1`, then capture checkpoint `Clean-Base-HVCI`.
   - **Separate Test-Signing Profile (VM-Only):** On Windows 11 with Secure Boot enabled, `bcdedit /set testsigning on` is blocked by Secure Boot policy. When transitioning to self-signed test driver execution inside the isolated VM, disable guest Secure Boot in VM firmware (`Set-VMFirmware -VMName CQ0D-Win11-Test -EnableSecureBoot Off`) while keeping **Guest VBS and HVCI enabled**, then inside the guest run:
     ```powershell
     bcdedit /set testsigning on
     Restart-Computer
     ```
   - **Recorded Limitation:** A test-signed VM with guest Secure Boot disabled validates kernel-mode code-page layout, NX pool usage, and HVCI enforcement for test-signed binaries, but is **not equivalent** to the final production Secure Boot + Microsoft-signed trust configuration (WHQL/attestation signing).
4. **Sign `CQ0DCore.sys` inside the VM using explicit machine-store + thumbprint selection:**
   - Do **not** use `/ac` as the signing certificate selector (`/ac` specifies an additional cross-certificate, not the signing cert). Select the `LocalMachine\My` certificate explicitly via `/sm /s My /sha1 $thumbprint`:
   ```powershell
   & "signtool.exe" sign /v /fd SHA256 /sm /s My /sha1 $thumbprint "C:\CQ0DTest\CQ0DCore.sys"
   ```
5. **Verify signatures using both SignTool policies before loading:**
   - **Test-signature / Authenticode policy verification (`/pa`):** Validates the embedded signature chains to the trusted certificate in the VM's `Root` / `TrustedPublisher` stores:
     ```powershell
     & "signtool.exe" verify /pa /v "C:\CQ0DTest\CQ0DCore.sys"
     ```
   - **Kernel-mode code-signing policy verification (`/kp`):** Checks strict Kernel-Mode Code Signing policy (note: `/kp` evaluates against the Microsoft Kernel Mode Code Signing root chain unless test-signing / local kernel policy is satisfied; record the exact `/kp` result alongside `/pa` and `Get-AuthenticodeSignature`):
     ```powershell
     & "signtool.exe" verify /kp /v "C:\CQ0DTest\CQ0DCore.sys"
     Get-AuthenticodeSignature "C:\CQ0DTest\CQ0DCore.sys" | Format-List Status, StatusMessage, SignerCertificate
     ```
6. **Post-boot VM security & HVCI state verification (required before running HVCI tests):**
   ```powershell
   bcdedit /enum "{current}" | Select-String -Pattern "testsigning"
   Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard |
     Select-Object VirtualizationBasedSecurityStatus, SecurityServicesConfigured, SecurityServicesRunning
   Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" |
     Select-Object Enabled, WasEnabledBy
   ```
   - **Hard Gate:** Do **not** report the HVCI test (T9) as passed unless:
     - `VirtualizationBasedSecurityStatus == 2` (VBS Running),
     - `SecurityServicesRunning` contains `2` (HVCI Running), and
     - `HypervisorEnforcedCodeIntegrity\Enabled == 1`.

### 3. Driver Service Installation & Removal Procedure (Inside Isolated VM)

```powershell
sc.exe create CQ0DCore type= kernel start= demand binPath= "C:\CQ0DTest\CQ0DCore.sys"
sc.exe start CQ0DCore
sc.exe query CQ0DCore

# Unload & remove
sc.exe stop CQ0DCore
sc.exe delete CQ0DCore
```

### 4. Kernel Debug Output Collection

Do **not** rely on Windows Event Viewer for `DbgPrintEx` output (`KdPrintEx` emits to the kernel debug print buffer, not the Windows Event Log). Collect `DbgPrintEx` output using:
- **WinDbg / KD (`windbg.exe` / `kd.exe` over KDNET):** Enable `IHVDRIVER` debug print mask in the debugger (`ed nt!Kd_IHVDRIVER_Mask 0xFFFFFFFF`) or via guest registry (`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Debug Print Filter` -> `IHVDRIVER` = `DWORD 0xFFFFFFFF`, reboot guest), OR
- **Sysinternals DebugView (`Dbgview.exe`):** Run elevated inside the guest with **Capture -> Capture Kernel** enabled (requires `DbgPrint` filter enabled).

### 5. Recovery & Rollback Procedure

1. **Snapshot-first rule:** Take a clean Hyper-V checkpoint (`Pre-CQ0DCore-Install`) before registering or starting `CQ0DCore.sys`.
2. **Demand-start safety:** `start= demand` ensures a reboot leaves `CQ0DCore` unloaded.
3. **Bugcheck / boot-loop rollback:**
   - Capture `C:\Windows\MEMORY.DMP` / `C:\Windows\Minidump\*.dmp` (analyze with `windbg.exe`: `!analyze -v`, `!wdfkd.wdfdriverinfo CQ0DCore`), then revert the VM to `Pre-CQ0DCore-Install` (or delete `HKLM\SYSTEM\CurrentControlSet\Services\CQ0DCore` from WinRE).

---

## Phase C — Isolated VM Readiness & Environment Specification

### Host Hardware & Hypervisor Inspection (Read-Only)

| Host Resource | Observed Value | Assessment |
|---|---|---|
| **CPU** | AMD Ryzen 5 9600X (`VirtualizationFirmwareEnabled = True`) | Supports Hyper-V |
| **Host RAM** | `15.11 GB` total (`2.57 GB` free in current check) | Constrained under active desktop load; Spec v0.1 §12 records Hyper-V `Event 3030` failure allocating `4096 MB` |
| **Drive `C:` Free Space** | `22.09 GB` free | **Insufficient** for Windows 11 VM + dumps + snapshots |
| **Drive `D:` Free Space** | `384.59 GB` free (`393.24 GB` total) | **Ready** — VM artifacts stored under `D:\VMs\CQ0D-Win11-Test` |
| **Hyper-V (`vmms`)** | `Running` (`Automatic`) | **Available** (requires elevated Administrator PowerShell to provision/manage VMs) |
| **Debugger Tools** | `windbg.exe` & `kd.exe` in `Windows Kits\10\Debuggers\x64\` | Ready for KDNET debugging |

### Target Hyper-V Generation 2 VM Specification (`CQ0D-Win11-Test`)

- **VM Location & Checkpoints:** `D:\VMs\CQ0D-Win11-Test`
- **Generation & Version:** Hyper-V Generation 2, configuration version selected from `Get-VMHostSupportedVersion`
- **CPU:** `2` vCPUs; **do not** expose nested virtualization extensions (`ExposeVirtualizationExtensions` stays `False`). Generation 2 **Guest VSM** (enabled via vTPM + `Set-VMSecurity -VirtualizationBasedSecurityOptOut $false`) is the primary mechanism for guest VBS/HVCI testing; nested virtualization is reserved only for scenarios that require running Hyper-V inside the guest.
- **Memory:** `4096 MB` static RAM (`-DynamicMemoryEnabled $false`)
- **Storage:** `80 GB` max capacity dynamically expanding VHDX (`New-VHD -Dynamic`; current file `D:\VMs\CQ0D-Win11-Test\Virtual Hard Disks\CQ0D-Win11-Test.vhdx` is `4,194,304` bytes — unpopulated / OS not installed)
- **Firmware & Security:** Secure Boot **enabled** (`On`, `MicrosoftWindows`) for initial Windows 11 + HVCI baseline; local key protector configured before enabling vTPM (`Set-VMKeyProtector -NewLocalKeyProtector` + `Enable-VMTPM`); Guest VBS allowed (`Set-VMSecurity -VirtualizationBasedSecurityOptOut $false`). Separate test-signing profile disables guest Secure Boot inside the VM only when testing self-signed `CQ0DCore.sys`.
- **Guest Verification:** Confirm guest OS runs Windows 11 x64 with KMDF `1.33` in-box and verify guest `TESTSIGNING`, `VirtualizationBasedSecurityStatus == 2`, `SecurityServicesRunning` contains `2`, and `HVCIEnabled == 1`.
- **Two-Stage Runtime Testing & Checkpoints:**
  - **Stage A (Basic Driver Tests, No Driver Verifier):** Checkpoint `Pre-CQ0DCore-StageA-NoVerifier` -> run T1–T9.
  - **Stage B (Driver Verifier Tests):** Only after Stage A passes cleanly, capture separate checkpoint `Post-StageA-Pre-Verifier`, arm `verifier /standard /driver CQ0DCore.sys`, reboot, re-verify `TESTSIGNING` + `VBS/HVCI`, then run T10 (re-executing T1–T8 under Driver Verifier).
- **Crash Dumps & Debug:** Kernel Memory Dump (`%SystemRoot%\MEMORY.DMP`) + KDNET over Hyper-V vSwitch.
- **Provisioning Script & Observed State:** `scripts/Provision-CQ0DTestVM.ps1` provisioned `CQ0D-Win11-Test` under `D:\VMs\CQ0D-Win11-Test`. Current state is **Off** with Windows 11 guest installation **incomplete** and unresolved lab blockers (`Hyper-V Event 3030` and `VMMS Event 16410` `0x80070015`, see Spec v0.1 §12).

---

## Phase D — Runtime Smoke Test Matrix (`Planned / Not yet tested`)

### Stage A — Basic Driver Tests (Without Driver Verifier)

Precondition: `Clean-Base-HVCI` -> Test-Signing Profile active -> post-boot verification confirms `TESTSIGNING = Yes`, `VirtualizationBasedSecurityStatus == 2`, `SecurityServicesRunning` contains `2`, `HVCIEnabled == 1` -> checkpoint `Pre-CQ0DCore-StageA-NoVerifier`.

| ID | Test Case | Procedure / Precondition | Expected Result |
|---|---|---|---|
| **T1** | **Driver Load** | `sc.exe start CQ0DCore` in elevated VM shell (Debug build, then Release build) | Service enters `RUNNING`; WinDbg/DebugView (`IHVDRIVER`) captures `CQ0DCore: DriverEntry starting` -> `DriverEntry completed`; zero bugchecks. |
| **T2** | **Device Creation** | Inspect `\Device\CQ0DCore` and `\GLOBAL??\CQ0DCore` (`WinObj` / PowerShell) | `\Device\CQ0DCore` and `\DosDevices\CQ0DCore` exist; DACL enforces `D:P(A;;GA;;;SY)(A;;GA;;;BA)`. |
| **T3** | **Authorized Admin Access** | Run `CQ0D-SmokeTest.exe` from elevated Administrator prompt | Exit code `0`; handle opens with `GENERIC_READ` on `\\.\CQ0DCore`. |
| **T4** | **Unauthorized Non-Admin Access** | Run `CQ0D-SmokeTest.exe` from standard user (and non-elevated UAC admin) prompt; also test relative open `\\.\CQ0DCore\subpath` as non-admin | `CreateFileW` fails with `ERROR_ACCESS_DENIED` (`5`); `CQ0D-SmokeTest.exe` exits with code `3`. |
| **T5** | **Valid `IOCTL_CQ0D_QUERY_STATUS`** | Elevated `CQ0D-SmokeTest.exe` (default mode) | Returns `TRUE`, `bytesReturned = 32`, `StructSize = 32`, `ProtocolVersion = 1.0`, `DriverVersion = 0.1.0`, `InitStatus = READY (0x00000001)`, `SupportedFeatures = 0x0000000000000001`. |
| **T6** | **Invalid IOCTL Rejection** | Elevated `CQ0D-SmokeTest.exe --negative` | (1) Unknown `METHOD_BUFFERED` IOCTL (`0x80006004`) -> `ERROR_INVALID_FUNCTION`; (2) `METHOD_NEITHER` IOCTL (`0x80006003`) -> `ERROR_INVALID_FUNCTION`; (3) `InLen=4` -> `ERROR_INVALID_PARAMETER`; (4) `OutLen=16` -> `ERROR_INSUFFICIENT_BUFFER`; (5) `OutLen=8192` -> `ERROR_INVALID_PARAMETER`. Exit code `0`. |
| **T7** | **Repeated Open/Close Operations** | Elevated `CQ0D-SmokeTest.exe --stress` (1,000 sequential open/IOCTL/close cycles) | All 1,000 cycles succeed (`0` failures); timing reported; `poolmon` shows zero handle, object, or pool leaks. |
| **T8** | **Driver Unload** | `sc.exe stop CQ0DCore`, then run `CQ0D-SmokeTest.exe` | Service reaches `STOPPED`; WinDbg/DebugView logs `CQ0DCore: Driver unloading`; device/symlink removed; `CQ0D-SmokeTest.exe` reports `ERROR_FILE_NOT_FOUND` (exit `2`). |
| **T9** | **HVCI Compatibility** | Confirm `VirtualizationBasedSecurityStatus == 2`, `2` in `SecurityServicesRunning`, and `HVCIEnabled == 1` remained active throughout T1–T8 | Driver loads, serves IOCTLs, and unloads cleanly with HVCI actively enforced; zero code-integrity or NX-pool faults. (Never mark T9 passed if HVCI was inactive.) |

### Stage B — Driver Verifier Tests (Post-Stage A Checkpoint)

Precondition: Stage A (T1–T9) passed -> capture separate checkpoint `Post-StageA-Pre-Verifier` -> enable Driver Verifier -> reboot VM -> re-verify `TESTSIGNING`, `VirtualizationBasedSecurityStatus == 2`, `SecurityServicesRunning` contains `2`, `HVCIEnabled == 1`.

| ID | Test Case | Procedure / Precondition | Expected Result |
|---|---|---|---|
| **T10** | **Driver Verifier Validation** | Enable `verifier /standard /driver CQ0DCore.sys`, reboot VM, re-run T1–T8, inspect `verifier /query` & WinDbg | Zero Driver Verifier bugchecks (`0xC4`), zero IRQL violations, zero leaked allocations (`DQ0C` / WDF objects) or pending IRPs on unload. |
