/*++

Module Name:

    Device.c

Abstract:

    Control device creation, security descriptor assignment, symbolic link
    creation, and device context cleanup for CQ0DCore.

Environment:

    Kernel mode only.

--*/

#include "Driver.h"

#ifdef ALLOC_PRAGMA
#pragma alloc_text(PAGE, CQ0DCreateControlDevice)
#endif

_Use_decl_annotations_
NTSTATUS
CQ0DCreateControlDevice(
    _In_ WDFDRIVER Driver
    )
/*++

Routine Description:

    Allocates and configures the named software-only KMDF control device,
    restricting access to LocalSystem and Built-in Administrators via
    SDDL_DEVOBJ_SYS_ALL_ADM_ALL, creates the user-mode symbolic link,
    initializes the I/O queue, and finalizes control device initialization.

Arguments:

    Driver - Handle to the WDFDRIVER object.

Return Value:

    STATUS_SUCCESS on success, or an appropriate NTSTATUS error code.

--*/
{
    NTSTATUS status;
    PWDFDEVICE_INIT deviceInit = NULL;
    WDFDEVICE controlDevice = WDF_NO_HANDLE;
    WDF_OBJECT_ATTRIBUTES deviceAttributes;
    PCQ0D_DEVICE_CONTEXT deviceContext = NULL;

    DECLARE_CONST_UNICODE_STRING(ntDeviceName, CQ0D_NT_DEVICE_NAME);
    DECLARE_CONST_UNICODE_STRING(dosDeviceName, CQ0D_DOS_DEVICE_NAME);

    PAGED_CODE();

    /*
     * Allocate a control device initialization structure with an SDDL string
     * permitting Generic All access only to LocalSystem (SY) and Built-in
     * Administrators (BA). Standard users receive STATUS_ACCESS_DENIED.
     */
    deviceInit = WdfControlDeviceInitAllocate(Driver, &SDDL_DEVOBJ_SYS_ALL_ADM_ALL);
    if (deviceInit == NULL) {
        KdPrintEx((DPFLTR_IHVDRIVER_ID,
                   DPFLTR_ERROR_LEVEL,
                   "CQ0DCore: WdfControlDeviceInitAllocate failed\n"));
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    WdfDeviceInitSetDeviceType(deviceInit, FILE_DEVICE_CQ0D);
    WdfDeviceInitSetIoType(deviceInit, WdfDeviceIoBuffered);
    WdfDeviceInitSetExclusive(deviceInit, FALSE);

    /*
     * Enforce security descriptor checks on relative opens (namespace traversal
     * beneath the device object).
     */
    WdfDeviceInitSetCharacteristics(deviceInit, FILE_DEVICE_SECURE_OPEN, FALSE);

    status = WdfDeviceInitAssignName(deviceInit, &ntDeviceName);
    if (!NT_SUCCESS(status)) {
        KdPrintEx((DPFLTR_IHVDRIVER_ID,
                   DPFLTR_ERROR_LEVEL,
                   "CQ0DCore: WdfDeviceInitAssignName failed (0x%08X)\n",
                   status));
        WdfDeviceInitFree(deviceInit);
        deviceInit = NULL;
        return status;
    }

    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&deviceAttributes, CQ0D_DEVICE_CONTEXT);
    deviceAttributes.EvtCleanupCallback = CQ0DEvtDeviceContextCleanup;

    status = WdfDeviceCreate(&deviceInit, &deviceAttributes, &controlDevice);
    if (!NT_SUCCESS(status)) {
        KdPrintEx((DPFLTR_IHVDRIVER_ID,
                   DPFLTR_ERROR_LEVEL,
                   "CQ0DCore: WdfDeviceCreate failed (0x%08X)\n",
                   status));
        return status;
    }

    deviceContext = CQ0DGetDeviceContext(controlDevice);
    RtlZeroMemory(deviceContext, sizeof(*deviceContext));
    InterlockedExchange(&deviceContext->InitStatus, (LONG)CQ0D_INIT_STATUS_UNINITIALIZED);
    deviceContext->SupportedFeatures = CQ0D_FEATURE_STATUS_QUERY;
    deviceContext->SymbolicLinkCreated = FALSE;

    status = WdfDeviceCreateSymbolicLink(controlDevice, &dosDeviceName);
    if (!NT_SUCCESS(status)) {
        KdPrintEx((DPFLTR_IHVDRIVER_ID,
                   DPFLTR_ERROR_LEVEL,
                   "CQ0DCore: WdfDeviceCreateSymbolicLink failed (0x%08X)\n",
                   status));
        WdfObjectDelete(controlDevice);
        return status;
    }
    deviceContext->SymbolicLinkCreated = TRUE;

    status = CQ0DQueueInitialize(controlDevice);
    if (!NT_SUCCESS(status)) {
        KdPrintEx((DPFLTR_IHVDRIVER_ID,
                   DPFLTR_ERROR_LEVEL,
                   "CQ0DCore: CQ0DQueueInitialize failed (0x%08X)\n",
                   status));
        WdfObjectDelete(controlDevice);
        return status;
    }

    InterlockedExchange(&deviceContext->InitStatus, (LONG)CQ0D_INIT_STATUS_READY);

    /*
     * Control devices remain in an uninitialized I/O state until
     * WdfControlFinishInitializing is called.
     */
    WdfControlFinishInitializing(controlDevice);

    return STATUS_SUCCESS;
}

_Use_decl_annotations_
VOID
CQ0DEvtDeviceContextCleanup(
    _In_ WDFOBJECT Object
    )
/*++

Routine Description:

    Cleanup callback invoked when the control device object is being deleted.
    Resets the device initialization state.

Arguments:

    Object - Handle to the WDFDEVICE object being cleaned up.

--*/
{
    WDFDEVICE device = (WDFDEVICE)Object;
    PCQ0D_DEVICE_CONTEXT deviceContext;

    deviceContext = CQ0DGetDeviceContext(device);
    if (deviceContext != NULL) {
        InterlockedExchange(&deviceContext->InitStatus, (LONG)CQ0D_INIT_STATUS_UNINITIALIZED);
    }
}
