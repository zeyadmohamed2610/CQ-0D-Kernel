# Milestone 001 — Acceptance Verification Checklist

## Environment & Build Verification

| # | Criterion | Status | Notes |
|---|---|---|---|
| 1 | `CQ0DCore` MSBuild (`Debug\|x64`) | Passed (`ExitCode: 0`) | `0` warnings, `0` errors -> `kernel\CQ0DCore\build\x64\Debug\CQ0DCore.sys` (`14336` bytes), `ApiValidator`: `Driver is 'Universal'` |
| 2 | `CQ0DCore` MSBuild (`Release\|x64`) | Passed (`ExitCode: 0`) | `0` warnings, `0` errors -> `kernel\CQ0DCore\build\x64\Release\CQ0DCore.sys` (`11264` bytes), `ApiValidator`: `Driver is 'Universal'`, `dumpbin` verified `FxDriverEntry`, `0x1000` section alignment, `NX` + `CFG` + `Dynamic base`, zero `W+X` sections |
| 3 | Direct WDK 26100 `/analyze` (PREfast) check | Passed (`ExitCode: 0`) | `cl.exe` (`19.44.35226`) `/kernel /W4 /WX /guard:cf /sdl /Qspectre /analyze` on `Driver.c`, `Device.c`, `Queue.c`, `Ioctl.c`: `0` errors, `0` warnings |
| 4 | `CQ0D-SmokeTest` builds (`Debug\|x64` & `Release\|x64`) | Passed (MSBuild) | Built via VS 2022 Build Tools (`v143`) + Windows SDK `10.0.26100.0` (`0` warnings, `0` errors) |
| 5 | IOCTL structures have consistent, documented layouts | Verified | `Protocol.h` (`C_ASSERT`/`static_assert` == 32 bytes) & `IOCTL_PROTOCOL.md` |
| 6 | Device ACLs restrict access to LocalSystem & Administrators | Verified (Static) | `WdfControlDeviceInitAllocate(Driver, &SDDL_DEVOBJ_SYS_ALL_ADM_ALL)` + `FILE_DEVICE_SECURE_OPEN` |
| 7 | Invalid IOCTL requests are rejected | Verified (Static) | Non-`METHOD_BUFFERED`, unknown IOCTLs, non-zero input, `< 32` or `> 4096` output rejected |
| 8 | Driver initialization and cleanup paths reviewed | Verified (Static) | `WdfDeviceInitFree` pre-create, `WdfObjectDelete` post-create, `CQ0DEvtDeviceContextCleanup` (non-paged, `<= DISPATCH_LEVEL`), `CQ0DEvtDriverUnload` |
| 9 | No undocumented API or forbidden kernel technique used | Verified (Static) | Documented WDM/KMDF APIs only; verified Universal DDIs via `ApiValidator.exe` |
| 10 | HVCI compatibility reviewed | Verified (Static) | `POOL_NX_OPTIN=1`, `ExInitializeDriverRuntime(DrvRtPoolNxOptIn)`, `/INTEGRITYCHECK`, `/NXCOMPAT`, no W+X allocations |
| 11 | All build claims backed by actual build output | Verified | Exact MSBuild and direct WDK toolchain outputs recorded in final report |

## Code Analysis & WDK 26100 Notes (SDV Deprecation)

- **Static Driver Verifier (SDV) is NOT available in WDK 26100:** `Windows Kits\10\build\10.0.26100.0\WindowsDriver.Sdv.targets` explicitly warns that SDV is no longer included in the WDK and is incompatible with VS 2022 and later. Do **not** run or claim SDV verification on WDK 26100.
- **Supported WDK 26100 Static Analysis Alternatives:**
  1. **CodeQL (with Windows Driver CodeQL queries / SARIF):** Supported for WDK 26100 and HLK Driver Verification Log (`dvl.exe` in `Windows Kits\10\Tools\dvl\dvl.exe` consumes SARIF). Requires installing `codeql` CLI + `microsoft/windows-drivers` CodeQL packs (`codeql` is not currently installed on `PATH`).
  2. **MSVC / PREfast Driver Code Analysis (`/analyze`):** Uses WDK rulesets installed under `Windows Kits\10\CodeAnalysis\` (`DriverMinimumRules.ruleset`, `DriverRecommendedRules.ruleset`, `DriverMustFixRules.ruleset`).
  3. **ApiValidator (`ApiValidator.exe`):** Verifies Universal Windows Driver DDI compliance against `UniversalDDIs.xml`.

## Future Runtime Acceptance (Post-MSBuild & Isolated Test VM Only)

Do **not** execute on the development host without an authorized test-signing / isolated VM workflow:
1. Verify `CQ0DCore.sys` passes Driver Verifier (Pool Tracking, Force IRQL Checking, I/O Verification) in an isolated test VM with HVCI enabled.
2. Run `CQ0D-SmokeTest.exe` as an unprivileged user -> confirm `ERROR_ACCESS_DENIED` (exit code `3`).
3. Run `CQ0D-SmokeTest.exe` as an elevated Administrator -> confirm `IOCTL_CQ0D_QUERY_STATUS` returns `StructSize = 32`, `ProtocolVersion = 1.0`, `DriverVersion = 0.1.0`, `InitStatus = READY (0x00000001)`, `SupportedFeatures = 0x0000000000000001`.
4. Stop and unload `CQ0DCore` -> run `CQ0D-SmokeTest.exe` -> confirm `ERROR_FILE_NOT_FOUND` (exit code `2`) and zero leaked device/symbolic link objects.
