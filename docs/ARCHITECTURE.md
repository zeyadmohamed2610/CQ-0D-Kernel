# CQ-0D Architecture — Milestone 001 / Milestone 002 Baseline (Kernel Driver Foundation)

## Overview

`CQ0DCore` is the foundational Windows 11 x64 kernel-mode component of CQ-0D. In the frozen Milestone 001 / Milestone 002 baseline (`DriverVersion 0.1.0`, `ProtocolVersion 1.0`), it is intentionally scoped as a minimal, software-only, non-PnP Kernel-Mode Driver Framework (KMDF `1.33`) control driver that establishes a hardened User-Mode to Kernel-Mode communication boundary.

Telemetry collection, kernel callbacks, decision engine logic, and enforcement are out of scope for the frozen `CQ0DCore` control-driver baseline.

## Component Layout

```
CQ-0D-Kernel/
├── kernel/CQ0DCore/
│   ├── Driver.h            Internal declarations, device context, prototypes
│   ├── Driver.c            DriverEntry, HVCI NX opt-in, WdfDriverCreate, unload
│   ├── Device.c            Control device creation, SDDL ACL, symbolic link
│   ├── Queue.c             Sequential PASSIVE_LEVEL I/O queue and IOCTL router
│   ├── Ioctl.c             Strict buffer validation and IOCTL_CQ0D_QUERY_STATUS
│   ├── Protocol.h          Shared KM/UM IOCTL codes and fixed-size structs
│   └── CQ0DCore.vcxproj    x64 KMDF 1.33 driver project (Debug/Release)
├── tools/CQ0D-SmokeTest/
│   ├── main.cpp            User-mode console utility (--negative, --stress)
│   └── CQ0D-SmokeTest.vcxproj
├── scripts/
│   └── Provision-CQ0DTestVM.ps1  Idempotent Hyper-V Gen 2 test VM provisioner
├── docs/
│   ├── ARCHITECTURE.md
│   ├── IOCTL_PROTOCOL.md
│   └── SECURITY_MODEL.md
├── tests/acceptance/
│   ├── CHECKLIST.md
│   └── RUNTIME_VALIDATION_PLAN.md
└── README.md
```

## Driver Lifecycle

1. **Entry (`DriverEntry` in `kernel/CQ0DCore/Driver.c`)**
   - Invokes `ExInitializeDriverRuntime(DrvRtPoolNxOptIn)` before any framework calls so all pool allocations opt into `NonPagedPoolNx` under HVCI.
   - Configures `WDF_DRIVER_CONFIG` with `WDF_NO_EVENT_CALLBACK`, sets `WdfDriverInitNonPnpDriver`, and registers `CQ0DEvtDriverUnload`.
   - Calls `WdfDriverCreate` to create the `WDFDRIVER` object.
   - Calls `CQ0DCreateControlDevice(driver)`.

2. **Control Device Creation (`CQ0DCreateControlDevice` in `kernel/CQ0DCore/Device.c`)**
   - Allocates a control device init block via `WdfControlDeviceInitAllocate(Driver, &SDDL_DEVOBJ_SYS_ALL_ADM_ALL)`.
   - Sets `FILE_DEVICE_CQ0D`, `WdfDeviceIoBuffered`, non-exclusive access (`FALSE`), and `FILE_DEVICE_SECURE_OPEN` (enforces DACL evaluation on relative opens).
   - Assigns `\Device\CQ0DCore` via `WdfDeviceInitAssignName`.
   - Creates the `WDFDEVICE` with a `CQ0D_DEVICE_CONTEXT` and `CQ0DEvtDeviceContextCleanup`.
   - Creates the Win32 symbolic link `\DosDevices\CQ0DCore` (`\\.\CQ0DCore`).
   - Initializes the default I/O queue via `CQ0DQueueInitialize`.
   - Publishes `CQ0D_INIT_STATUS_READY` into `deviceContext->InitStatus` and calls `WdfControlFinishInitializing` as the final step so I/O requests are only accepted once setup is complete.

3. **I/O Dispatch (`Queue.c` and `Ioctl.c`)**
   - `CQ0DQueueInitialize` creates a default non-power-managed (`PowerManaged = WdfFalse`) sequential queue (`WdfIoQueueDispatchSequential`) with `ExecutionLevel = WdfExecutionLevelPassive`.
   - `CQ0DEvtIoDeviceControl` rejects any IOCTL whose transfer method is not `METHOD_BUFFERED` with `STATUS_INVALID_DEVICE_REQUEST`, then routes `IOCTL_CQ0D_QUERY_STATUS` to `CQ0DIoctlQueryStatus`.
   - Unrecognized IOCTLs complete with `STATUS_INVALID_DEVICE_REQUEST`.

4. **Unload & Cleanup (`CQ0DEvtDriverUnload`, `CQ0DEvtDeviceContextCleanup`)**
   - When the non-PnP service stops, KMDF deletes the `WDFDRIVER` and its child `WDFDEVICE` control object, removing `\Device\CQ0DCore` and `\DosDevices\CQ0DCore`.
   - `CQ0DEvtDeviceContextCleanup` resets `InitStatus` to `CQ0D_INIT_STATUS_UNINITIALIZED`.
