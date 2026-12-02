/*++

Module Name:

    Driver.h

Abstract:

    Internal kernel-mode declarations, device context definitions, and
    module prototypes for CQ0DCore.

Environment:

    Kernel mode only.

--*/

#pragma once

#ifndef _KERNEL_MODE
#error "Driver.h is for kernel-mode compilation only."
#endif

#include <ntddk.h>
#include <wdf.h>
#include <wdmsec.h>

#include "Protocol.h"

/* Pool tag ('DQ0C' in little-endian memory). */
#define CQ0D_POOL_TAG 'DQ0C'

/*
 * Control device context stored on the WDFDEVICE object.
 * Fields set during initialization are immutable once WdfControlFinishInitializing
 * is called, allowing lock-free read access from IOCTL handlers.
 */
typedef struct _CQ0D_DEVICE_CONTEXT {
    volatile LONG InitStatus;
    UINT64 SupportedFeatures;
    BOOLEAN SymbolicLinkCreated;
} CQ0D_DEVICE_CONTEXT, *PCQ0D_DEVICE_CONTEXT;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(CQ0D_DEVICE_CONTEXT, CQ0DGetDeviceContext)

/* --------------------------------------------------------------------------
 * Driver Lifecycle (Driver.c)
 * -------------------------------------------------------------------------- */

DRIVER_INITIALIZE DriverEntry;
EVT_WDF_DRIVER_UNLOAD CQ0DEvtDriverUnload;

/* --------------------------------------------------------------------------
 * Control Device Lifecycle (Device.c)
 * -------------------------------------------------------------------------- */

_IRQL_requires_max_(PASSIVE_LEVEL)
NTSTATUS
CQ0DCreateControlDevice(
    _In_ WDFDRIVER Driver
    );

EVT_WDF_OBJECT_CONTEXT_CLEANUP CQ0DEvtDeviceContextCleanup;

/* --------------------------------------------------------------------------
 * I/O Queue Management (Queue.c)
 * -------------------------------------------------------------------------- */

_IRQL_requires_max_(PASSIVE_LEVEL)
NTSTATUS
CQ0DQueueInitialize(
    _In_ WDFDEVICE Device
    );

EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL CQ0DEvtIoDeviceControl;

/* --------------------------------------------------------------------------
 * IOCTL Handlers (Ioctl.c)
 * -------------------------------------------------------------------------- */

_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
CQ0DIoctlQueryStatus(
    _In_ WDFQUEUE Queue,
    _In_ WDFREQUEST Request,
    _In_ size_t OutputBufferLength,
    _In_ size_t InputBufferLength
    );
