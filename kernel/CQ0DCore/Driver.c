/*++

Module Name:

    Driver.c

Abstract:

    DriverEntry and driver unload routines for the CQ0DCore non-PnP KMDF
    control driver.

Environment:

    Kernel mode only.

--*/

#include "Driver.h"

#ifdef ALLOC_PRAGMA
#pragma alloc_text(INIT, DriverEntry)
#pragma alloc_text(PAGE, CQ0DEvtDriverUnload)
#endif

_Use_decl_annotations_
NTSTATUS
DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath
    )
/*++

Routine Description:

    Entry point for the CQ0DCore kernel-mode driver. Opts into NX non-paged
    pool allocations for HVCI compatibility, initializes KMDF in non-PnP mode,
    and creates the restricted control device.

Arguments:

    DriverObject - Pointer to the WDM driver object.
    RegistryPath - Pointer to the driver's registry key path.

Return Value:

    STATUS_SUCCESS on success, or an appropriate NTSTATUS error code.

--*/
{
    NTSTATUS status;
    WDF_DRIVER_CONFIG config;
    WDFDRIVER driver = WDF_NO_HANDLE;

    /* Opt into NonPagedPoolNx for all runtime/framework pool allocations (HVCI). */
    ExInitializeDriverRuntime(DrvRtPoolNxOptIn);

    KdPrintEx((DPFLTR_IHVDRIVER_ID,
               DPFLTR_INFO_LEVEL,
               "CQ0DCore: DriverEntry starting (protocol %u.%u)\n",
               CQ0D_PROTOCOL_VERSION_MAJOR,
               CQ0D_PROTOCOL_VERSION_MINOR));

    WDF_DRIVER_CONFIG_INIT(&config, WDF_NO_EVENT_CALLBACK);
    config.DriverInitFlags |= WdfDriverInitNonPnpDriver;
    config.EvtDriverUnload = CQ0DEvtDriverUnload;

    status = WdfDriverCreate(DriverObject,
                             RegistryPath,
                             WDF_NO_OBJECT_ATTRIBUTES,
                             &config,
                             &driver);
    if (!NT_SUCCESS(status)) {
        KdPrintEx((DPFLTR_IHVDRIVER_ID,
                   DPFLTR_ERROR_LEVEL,
                   "CQ0DCore: WdfDriverCreate failed (0x%08X)\n",
                   status));
        return status;
    }

    status = CQ0DCreateControlDevice(driver);
    if (!NT_SUCCESS(status)) {
        KdPrintEx((DPFLTR_IHVDRIVER_ID,
                   DPFLTR_ERROR_LEVEL,
                   "CQ0DCore: CQ0DCreateControlDevice failed (0x%08X)\n",
                   status));
        return status;
    }

    KdPrintEx((DPFLTR_IHVDRIVER_ID,
               DPFLTR_INFO_LEVEL,
               "CQ0DCore: DriverEntry completed\n"));

    return STATUS_SUCCESS;
}

_Use_decl_annotations_
VOID
CQ0DEvtDriverUnload(
    _In_ WDFDRIVER Driver
    )
/*++

Routine Description:

    Called by KMDF when the non-PnP driver is being unloaded. KMDF deletes
    child framework objects (including the control device and its symbolic
    link) automatically during driver teardown.

Arguments:

    Driver - Handle to the WDFDRIVER object.

--*/
{
    UNREFERENCED_PARAMETER(Driver);

    PAGED_CODE();

    KdPrintEx((DPFLTR_IHVDRIVER_ID,
               DPFLTR_INFO_LEVEL,
               "CQ0DCore: Driver unloading\n"));
}
