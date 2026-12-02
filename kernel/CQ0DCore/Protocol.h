/*++

Module Name:

    Protocol.h

Abstract:

    Shared User-Mode / Kernel-Mode IOCTL protocol contract for CQ0DCore.
    Defines the device names, IOCTL codes, version constants, feature flags,
    and fixed-size METHOD_BUFFERED structures.

Environment:

    Kernel mode (_KERNEL_MODE) and User mode.

--*/

#pragma once

#ifdef _KERNEL_MODE
#include <ntddk.h>
#else
#include <windows.h>
#include <winioctl.h>
#endif

/* --------------------------------------------------------------------------
 * Device Naming
 * -------------------------------------------------------------------------- */

#define CQ0D_NT_DEVICE_NAME     L"\\Device\\CQ0DCore"
#define CQ0D_DOS_DEVICE_NAME    L"\\DosDevices\\CQ0DCore"
#define CQ0D_USER_DEVICE_PATH   L"\\\\.\\CQ0DCore"

/* --------------------------------------------------------------------------
 * Protocol & Driver Versioning
 * -------------------------------------------------------------------------- */

#define CQ0D_PROTOCOL_VERSION_MAJOR     1u
#define CQ0D_PROTOCOL_VERSION_MINOR     0u

#define CQ0D_DRIVER_VERSION_MAJOR       0u
#define CQ0D_DRIVER_VERSION_MINOR       1u
#define CQ0D_DRIVER_VERSION_PATCH       0u

/* --------------------------------------------------------------------------
 * Initialization Status Values
 * -------------------------------------------------------------------------- */

#define CQ0D_INIT_STATUS_UNINITIALIZED  0x00000000u
#define CQ0D_INIT_STATUS_READY          0x00000001u

/* --------------------------------------------------------------------------
 * Supported Feature Flags (64-bit bitmask)
 * -------------------------------------------------------------------------- */

#define CQ0D_FEATURE_NONE               0x0000000000000000ULL
#define CQ0D_FEATURE_STATUS_QUERY       0x0000000000000001ULL

/* --------------------------------------------------------------------------
 * IOCTL Definitions
 *
 * Customer-defined device type (0x8000..0xFFFF) and function codes (0x800..0xFFF).
 * All IOCTLs MUST use METHOD_BUFFERED; METHOD_NEITHER is forbidden.
 * -------------------------------------------------------------------------- */

#define FILE_DEVICE_CQ0D                0x8000u
#define CQ0D_IOCTL_INDEX_QUERY_STATUS   0x800u

#define IOCTL_CQ0D_QUERY_STATUS \
    CTL_CODE(FILE_DEVICE_CQ0D, CQ0D_IOCTL_INDEX_QUERY_STATUS, METHOD_BUFFERED, FILE_READ_ACCESS)

/* Maximum allowed IOCTL output buffer length to prevent excessive kernel pool allocation. */
#define CQ0D_MAX_IOCTL_OUTPUT_SIZE      4096u

/* --------------------------------------------------------------------------
 * Fixed-Size, Naturally Aligned Response Structures
 * -------------------------------------------------------------------------- */

typedef struct _CQ0D_QUERY_STATUS_RESPONSE {
    UINT32 StructSize;          /* sizeof(CQ0D_QUERY_STATUS_RESPONSE) */
    UINT16 ProtocolMajor;       /* CQ0D_PROTOCOL_VERSION_MAJOR */
    UINT16 ProtocolMinor;       /* CQ0D_PROTOCOL_VERSION_MINOR */
    UINT32 DriverVersionMajor;  /* CQ0D_DRIVER_VERSION_MAJOR */
    UINT32 DriverVersionMinor;  /* CQ0D_DRIVER_VERSION_MINOR */
    UINT32 DriverVersionPatch;  /* CQ0D_DRIVER_VERSION_PATCH */
    UINT32 InitStatus;          /* CQ0D_INIT_STATUS_* */
    UINT64 SupportedFeatures;   /* Bitmask of CQ0D_FEATURE_* */
} CQ0D_QUERY_STATUS_RESPONSE, *PCQ0D_QUERY_STATUS_RESPONSE;

#ifdef __cplusplus
static_assert(sizeof(CQ0D_QUERY_STATUS_RESPONSE) == 32,
              "CQ0D_QUERY_STATUS_RESPONSE must remain 32 bytes");
#elif defined(_KERNEL_MODE)
C_ASSERT(sizeof(CQ0D_QUERY_STATUS_RESPONSE) == 32);
#else
typedef char CQ0D_AssertQueryStatusResponseSize[
    (sizeof(CQ0D_QUERY_STATUS_RESPONSE) == 32) ? 1 : -1
];
#endif
