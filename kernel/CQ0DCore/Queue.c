/*++

Module Name:

    Queue.c

Abstract:

    KMDF I/O queue initialization and IOCTL dispatch router for CQ0DCore.

Environment:

    Kernel mode only.

--*/

#include "Driver.h"

#ifdef ALLOC_PRAGMA
#pragma alloc_text(PAGE, CQ0DQueueInitialize)
#pragma alloc_text(PAGE, CQ0DEvtIoDeviceControl)
#endif

_Use_decl_annotations_
NTSTATUS
CQ0DQueueInitialize(
    _In_ WDFDEVICE Device
    )
/*++

Routine Description:

    Creates and configures the default KMDF I/O queue for the control device.
    Uses sequential dispatch at PASSIVE_LEVEL with power management disabled
    (appropriate for a non-PnP software-only control device).

Arguments:

    Device - Handle to the WDFDEVICE control object.

Return Value:

    STATUS_SUCCESS on success, or an appropriate NTSTATUS error code.

--*/
{
    NTSTATUS status;
    WDF_IO_QUEUE_CONFIG queueConfig;
    WDF_OBJECT_ATTRIBUTES queueAttributes;
    WDFQUEUE queue = WDF_NO_HANDLE;

    PAGED_CODE();

    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&queueConfig, WdfIoQueueDispatchSequential);
    queueConfig.PowerManaged = WdfFalse;
    queueConfig.EvtIoDeviceControl = CQ0DEvtIoDeviceControl;

    WDF_OBJECT_ATTRIBUTES_INIT(&queueAttributes);
    queueAttributes.ExecutionLevel = WdfExecutionLevelPassive;

    status = WdfIoQueueCreate(Device,
                              &queueConfig,
                              &queueAttributes,
                              &queue);
    if (!NT_SUCCESS(status)) {
        KdPrintEx((DPFLTR_IHVDRIVER_ID,
                   DPFLTR_ERROR_LEVEL,
                   "CQ0DCore: WdfIoQueueCreate failed (0x%08X)\n",
                   status));
        return status;
    }

    return STATUS_SUCCESS;
}

_Use_decl_annotations_
VOID
CQ0DEvtIoDeviceControl(
    _In_ WDFQUEUE Queue,
    _In_ WDFREQUEST Request,
    _In_ size_t OutputBufferLength,
    _In_ size_t InputBufferLength,
    _In_ ULONG IoControlCode
    )
/*++

Routine Description:

    Top-level IOCTL dispatcher for CQ0DCore. Enforces METHOD_BUFFERED-only
    validation and routes known IOCTLs to their dedicated handlers.

Arguments:

    Queue              - Handle to the framework queue object.
    Request            - Handle to the framework request object.
    OutputBufferLength - Length of the request's output buffer, in bytes.
    InputBufferLength  - Length of the request's input buffer, in bytes.
    IoControlCode      - The IOCTL code associated with the request.

--*/
{
    PAGED_CODE();

    /* Reject any IOCTL that does not use METHOD_BUFFERED. */
    if (METHOD_FROM_CTL_CODE(IoControlCode) != METHOD_BUFFERED) {
        WdfRequestComplete(Request, STATUS_INVALID_DEVICE_REQUEST);
        return;
    }

    switch (IoControlCode) {
    case IOCTL_CQ0D_QUERY_STATUS:
        CQ0DIoctlQueryStatus(Queue,
                             Request,
                             OutputBufferLength,
                             InputBufferLength);
        break;

    default:
        WdfRequestComplete(Request, STATUS_INVALID_DEVICE_REQUEST);
        break;
    }
}
