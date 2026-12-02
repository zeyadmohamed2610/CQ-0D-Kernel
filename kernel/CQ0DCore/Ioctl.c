/*++

Module Name:

    Ioctl.c

Abstract:

    IOCTL request handlers and strict input/output buffer validation for
    CQ0DCore.

Environment:

    Kernel mode only.

--*/

#include "Driver.h"

#ifdef ALLOC_PRAGMA
#pragma alloc_text(PAGE, CQ0DIoctlQueryStatus)
#endif

_Use_decl_annotations_
VOID
CQ0DIoctlQueryStatus(
    _In_ WDFQUEUE Queue,
    _In_ WDFREQUEST Request,
    _In_ size_t OutputBufferLength,
    _In_ size_t InputBufferLength
    )
/*++

Routine Description:

    Handles IOCTL_CQ0D_QUERY_STATUS. Validates that no unexpected input data
    was supplied and that the output buffer is appropriately sized, then fills
    a fixed-size, versioned CQ0D_QUERY_STATUS_RESPONSE structure.

Arguments:

    Queue              - Handle to the framework queue object.
    Request            - Handle to the framework request object.
    OutputBufferLength - Length of the caller's output buffer, in bytes.
    InputBufferLength  - Length of the caller's input buffer, in bytes.

--*/
{
    NTSTATUS status;
    WDFDEVICE device;
    PCQ0D_DEVICE_CONTEXT deviceContext;
    PCQ0D_QUERY_STATUS_RESPONSE response = NULL;
    size_t retrievedLength = 0;

    PAGED_CODE();

    /* This IOCTL does not accept any input payload. */
    if (InputBufferLength != 0) {
        WdfRequestComplete(Request, STATUS_INVALID_PARAMETER);
        return;
    }

    if (OutputBufferLength < sizeof(CQ0D_QUERY_STATUS_RESPONSE)) {
        WdfRequestComplete(Request, STATUS_BUFFER_TOO_SMALL);
        return;
    }

    if (OutputBufferLength > CQ0D_MAX_IOCTL_OUTPUT_SIZE) {
        WdfRequestComplete(Request, STATUS_INVALID_PARAMETER);
        return;
    }

    status = WdfRequestRetrieveOutputBuffer(Request,
                                            sizeof(CQ0D_QUERY_STATUS_RESPONSE),
                                            (PVOID*)&response,
                                            &retrievedLength);
    if (!NT_SUCCESS(status) ||
        response == NULL ||
        retrievedLength < sizeof(CQ0D_QUERY_STATUS_RESPONSE)) {
        WdfRequestComplete(Request, NT_SUCCESS(status) ? STATUS_BUFFER_TOO_SMALL : status);
        return;
    }

    device = WdfIoQueueGetDevice(Queue);
    deviceContext = CQ0DGetDeviceContext(device);
    if (deviceContext == NULL) {
        WdfRequestComplete(Request, STATUS_INTERNAL_ERROR);
        return;
    }

    RtlZeroMemory(response, sizeof(*response));
    response->StructSize = (UINT32)sizeof(CQ0D_QUERY_STATUS_RESPONSE);
    response->ProtocolMajor = (UINT16)CQ0D_PROTOCOL_VERSION_MAJOR;
    response->ProtocolMinor = (UINT16)CQ0D_PROTOCOL_VERSION_MINOR;
    response->DriverVersionMajor = (UINT32)CQ0D_DRIVER_VERSION_MAJOR;
    response->DriverVersionMinor = (UINT32)CQ0D_DRIVER_VERSION_MINOR;
    response->DriverVersionPatch = (UINT32)CQ0D_DRIVER_VERSION_PATCH;
    response->InitStatus = (UINT32)InterlockedCompareExchange(&deviceContext->InitStatus, 0, 0);
    response->SupportedFeatures = deviceContext->SupportedFeatures;

    WdfRequestCompleteWithInformation(Request,
                                      STATUS_SUCCESS,
                                      sizeof(CQ0D_QUERY_STATUS_RESPONSE));
}
