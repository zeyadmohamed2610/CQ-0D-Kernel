# CQ-0D Control Driver — Acceptance Verification Checklist (Milestone 001 / 002 Baseline)

Verification items are grouped strictly by evidence type so build/static checks are never conflated with unexecuted guest runtime verification.

## 1. Source-reviewed

| # | Criterion | Status | Evidence / Notes |
|---|---|---|---|
| 1 | IOCTL structures have consistent, documented layouts | Verified | `kernel/CQ0DCore/Protocol.h` (`C_ASSERT`/`static_assert` == 32 bytes) & `docs/IOCTL_PROTOCOL.md` |
| 2 | Device ACLs restrict access to `LocalSystem` & `Administrators` | Verified | `WdfControlDeviceInitAllocate(Driver, &SDDL_DEVOBJ_SYS_ALL_ADM_ALL)` + `FILE_DEVICE_SECURE_OPEN` in `Device.c` |
| 3 | Invalid IOCTL requests are rejected in source logic | Verified | Non-`METHOD_BUFFERED`, unknown IOCTLs, non-zero input (`!= 0`), and `< 32` or `> 4096` output lengths rejected in `Queue.c` / `Ioctl.c` |
| 4 | Driver initialization and cleanup paths handle rollback safely | Verified | `WdfDeviceInitFree` pre-create, `WdfObjectDelete` post-create, `CQ0DEvtDeviceContextCleanup` (non-paged, `<= DISPATCH_LEVEL`), `CQ0DEvtDriverUnload` |
| 5 | No undocumented API or forbidden kernel technique present | Verified | Documented WDM/KMDF APIs only; no SSDT/IDT/GDT hooks, DKOM, `METHOD_NEITHER`, or dynamic W+X allocations |
| 6 | `/INTEGRITYCHECK` (`0x0080`) intentionally deferred for M001/M002 | Verified | `CQ0DCore.vcxproj` does **not** set `/INTEGRITYCHECK`; required before future registration of `PsSetCreateProcessNotifyRoutineEx` or `ObRegisterCallbacks` |

## 2. Build-verified

| # | Criterion | Status | Evidence / Notes |
|---|---|---|---|
| 1 | `CQ0DCore` MSBuild (`Debug\|x64`) | Passed (`ExitCode: 0`) | `0` warnings, `0` errors -> `kernel\CQ0DCore\build\x64\Debug\CQ0DCore.sys` (`14336` bytes) |
| 2 | `CQ0DCore` MSBuild (`Release\|x64`) | Passed (`ExitCode: 0`) | `0` warnings, `0` errors -> `kernel\CQ0DCore\build\x64\Release\CQ0DCore.sys` (`11264` bytes) |
| 3 | `CQ0D-SmokeTest` MSBuild (`Debug\|x64` & `Release\|x64`) | Passed (`ExitCode: 0`) | Built via VS 2022 Build Tools (`v143`) + Windows SDK `10.0.26100.0` (`/W4 /WX /sdl /guard:cf`, `0` warnings, `0` errors) |

## 3. Static-analysis-verified

| # | Criterion | Status | Evidence / Notes |
|---|---|---|---|
| 1 | PE header & HVCI section alignment inspection (`dumpbin /headers`) | Passed | Verified on both `Debug\|x64` and `Release\|x64` `CQ0DCore.sys`: `1000` (`0x1000`) section alignment, `4160` (`0x4160`) DLL characteristics (`High Entropy Virtual Addresses`, `Dynamic base`, `NX compatible`, `Control Flow Guard`), zero W+X sections. `IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY` (`0x0080`) is **absent** (consistent with `<Link>` config lacking `/INTEGRITYCHECK`). |
| 2 | Universal Windows Driver DDI validation (`ApiValidator.exe`) | Passed | Both `Debug\|x64` and `Release\|x64` `CQ0DCore.sys` verified `Driver is 'Universal'` |
| 3 | Direct WDK `10.0.26100.0` `/analyze` (PREfast) check | Passed (`ExitCode: 0`) | `cl.exe` (`19.44.35226`) `/kernel /W4 /WX /guard:cf /sdl /Qspectre /analyze` on `Driver.c`, `Device.c`, `Queue.c`, `Ioctl.c`: `0` errors, `0` warnings |
| 4 | Static Driver Verifier (SDV) status on WDK 26100 | Not Applicable (Removed in WDK 26100) | `Windows Kits\10\build\10.0.26100.0\WindowsDriver.Sdv.targets` removes SDV; `/analyze`, `ApiValidator.exe`, and CodeQL (`dvl.exe` SARIF) replace it |

## 4. Guest-runtime-verified

- **None executed yet.** `CQ0DCore.sys` has not been signed, installed, or loaded on any host or guest VM.

## 5. Planned / Not yet tested

Do **not** run kernel driver load tests on the primary development host; execute only inside the isolated Hyper-V test VM once guest Windows 11 installation and test-signing preparation succeed:
1. CodeQL Windows Driver SARIF analysis + HLK Driver Verification Log (`dvl.exe`) — `codeql` CLI not installed yet.
2. **T1–T8 (Stage A Basic Driver Tests):** Load `CQ0DCore.sys`, verify `\Device\CQ0DCore` + ACL (`ERROR_ACCESS_DENIED` / exit `3` unprivileged, `IOCTL_CQ0D_QUERY_STATUS` 32-byte response privileged), `--negative` & `--stress` (`1,000` cycles), and clean unload (`ERROR_FILE_NOT_FOUND` / exit `2`).
3. **T9 (HVCI Compatibility Runtime Gate):** Execute T1–T8 while confirming `VirtualizationBasedSecurityStatus == 2`, `SecurityServicesRunning` contains `2`, and `HVCIEnabled == 1`.
4. **T10 (Stage B Driver Verifier Validation):** Enable `verifier /standard /driver CQ0DCore.sys`, reboot VM, re-verify HVCI, and re-run T1–T8 with zero bugchecks (`0xC4`) or leaked objects/pool allocations.
