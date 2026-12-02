# CQ-0D Kernel Driver Foundation (Milestone 001 / Milestone 002 Baseline)

`CQ0DCore` is the frozen Milestone 001/002 Windows 11 x64 software-only, non-PnP KMDF control driver for **CQ-0D**. It establishes a restricted, HVCI-aligned communication channel between User Mode and Kernel Mode (`IOCTL_CQ0D_QUERY_STATUS`) without implementing monitoring, callbacks, detection, or enforcement logic.

> **Verification Boundary:** All current guarantees for `CQ0DCore.sys` are **Source-reviewed**, **Build-verified**, and **Static-analysis-verified** only. No driver has been signed, installed, or loaded on the primary host or in any guest VM (**Guest-runtime-verified: None**).

## Structure

- [`kernel/CQ0DCore/`](kernel/CQ0DCore/) — Non-PnP KMDF control driver (`Driver.c`, `Device.c`, `Queue.c`, `Ioctl.c`, `Driver.h`, `Protocol.h`, `CQ0DCore.vcxproj`)
- [`tools/CQ0D-SmokeTest/`](tools/CQ0D-SmokeTest/) — User-mode C++ console test utility (`main.cpp`, `CQ0D-SmokeTest.vcxproj`; supports default status query, `--negative`, and `--stress`)
- [`scripts/Provision-CQ0DTestVM.ps1`](scripts/Provision-CQ0DTestVM.ps1) — Idempotent Hyper-V Gen 2 VM provisioning script with ownership-verified rollback for `CQ0D-Win11-Test`
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — Driver lifecycle and component architecture
- [`docs/IOCTL_PROTOCOL.md`](docs/IOCTL_PROTOCOL.md) — `IOCTL_CQ0D_QUERY_STATUS` contract and binary layout
- [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md) — ACLs, HVCI/NX compliance, PE characteristics, and validation model
- [`tests/acceptance/CHECKLIST.md`](tests/acceptance/CHECKLIST.md) — Acceptance criteria categorized by verification state (`Source-reviewed` through `Planned / Not yet tested`)
- [`tests/acceptance/RUNTIME_VALIDATION_PLAN.md`](tests/acceptance/RUNTIME_VALIDATION_PLAN.md) — Milestone 002 isolated VM signing, HVCI, and runtime validation plan

## Build Prerequisites

- Visual Studio 2022 Build Tools / IDE (`v143` C++ x64/x86 build tools)
- Visual Studio Individual Components:
  - `Component.Microsoft.Windows.DriverKit.BuildTools` (or `Component.Microsoft.Windows.DriverKit` for VS IDE) — provides the `WindowsKernelModeDriver10.0` MSBuild platform toolset
  - `Microsoft.VisualStudio.Component.VC.14.44.17.14.x86.x64.Spectre` (Spectre-mitigated x64 libraries matching MSVC `14.44`)
- Windows 11 SDK (`10.0.26100.0`)
- Windows Driver Kit (WDK) matching `10.0.26100.0` (with KMDF `1.33`)

> Note: Static Driver Verifier (SDV) is removed in WDK `10.0.26100` (`WindowsDriver.Sdv.targets`). Use MSVC `/analyze` (`DriverRecommendedRules.ruleset` / `DriverMustFixRules.ruleset`), `ApiValidator.exe`, and CodeQL (`dvl.exe` SARIF ingestion) for static driver verification.

## Build Commands (x64)

```powershell
# User-Mode Smoke Test (Debug & Release)
msbuild tools\CQ0D-SmokeTest\CQ0D-SmokeTest.vcxproj /p:Configuration=Debug /p:Platform=x64
msbuild tools\CQ0D-SmokeTest\CQ0D-SmokeTest.vcxproj /p:Configuration=Release /p:Platform=x64

# Kernel Driver (requires WDK 10.0.26100.0 + Spectre-mitigated libs)
msbuild kernel\CQ0DCore\CQ0DCore.vcxproj /p:Configuration=Debug /p:Platform=x64
msbuild kernel\CQ0DCore\CQ0DCore.vcxproj /p:Configuration=Release /p:Platform=x64
```
