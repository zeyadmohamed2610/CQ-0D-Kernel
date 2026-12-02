# CQ-0D IOCTL Protocol Specification (v1.0)

## Contract Source of Truth

All device names, IOCTL codes, status constants, feature flags, and message layouts are defined in [`kernel/CQ0DCore/Protocol.h`](../kernel/CQ0DCore/Protocol.h) and shared between `CQ0DCore` (Kernel Mode) and `CQ0D-SmokeTest` (User Mode).

## Device Endpoints

| Layer | Path |
|---|---|
| NT Device Name | `\Device\CQ0DCore` |
| Kernel Symbolic Link | `\DosDevices\CQ0DCore` |
| Win32 User-Mode Path | `\\.\CQ0DCore` |

Access is restricted by `SDDL_DEVOBJ_SYS_ALL_ADM_ALL` (`D:P(A;;GA;;;SY)(A;;GA;;;BA)`). Only `LocalSystem` (`SY`) and `Built-in Administrators` (`BA`) may open a handle.

## Transport Rules

- **Buffering Method:** `METHOD_BUFFERED` only. `METHOD_NEITHER`, `METHOD_IN_DIRECT`, and `METHOD_OUT_DIRECT` are rejected.
- **Pointer Passing:** Forbidden. Structures must contain value fields only; arbitrary kernel or user pointers are never accepted or dereferenced.
- **Buffer Bounds:** Output buffers larger than `CQ0D_MAX_IOCTL_OUTPUT_SIZE` (4096 bytes) are rejected with `STATUS_INVALID_PARAMETER` to prevent oversized kernel pool allocations.

## IOCTL Catalog

### `IOCTL_CQ0D_QUERY_STATUS`

- **Definition:** `CTL_CODE(0x8000u, 0x800u, METHOD_BUFFERED, FILE_READ_ACCESS)`
- **Numeric Value:** `0x80006000`
- **Required Handle Access:** `GENERIC_READ` (enforced via `FILE_READ_ACCESS`)
- **Input Buffer:** Must be empty (`InputBufferLength == 0`). Non-zero input length is rejected with `STATUS_INVALID_PARAMETER`.
- **Output Buffer:** Must be at least `sizeof(CQ0D_QUERY_STATUS_RESPONSE)` (32 bytes) and at most `4096` bytes.
  - `< 32` bytes -> `STATUS_BUFFER_TOO_SMALL`
  - `> 4096` bytes -> `STATUS_INVALID_PARAMETER`

#### Response Layout: `CQ0D_QUERY_STATUS_RESPONSE` (32 bytes)

| Offset | Size | Field | Type | Description |
|---|---|---|---|---|
| 0 | 4 | `StructSize` | `UINT32` | `sizeof(CQ0D_QUERY_STATUS_RESPONSE)` (`32`) |
| 4 | 2 | `ProtocolMajor` | `UINT16` | Protocol major version (`1`) |
| 6 | 2 | `ProtocolMinor` | `UINT16` | Protocol minor version (`0`) |
| 8 | 4 | `DriverVersionMajor` | `UINT32` | Driver major version (`0`) |
| 12 | 4 | `DriverVersionMinor` | `UINT32` | Driver minor version (`1`) |
| 16 | 4 | `DriverVersionPatch` | `UINT32` | Driver patch version (`0`) |
| 20 | 4 | `InitStatus` | `UINT32` | `0x00000000` (`UNINITIALIZED`) or `0x00000001` (`READY`) |
| 24 | 8 | `SupportedFeatures` | `UINT64` | Bitmask of supported capabilities |

Total size is enforced at compile time (`static_assert` / `C_ASSERT` == 32 bytes) with zero implicit padding.

#### Feature Flags (`SupportedFeatures`)

| Bitmask | Name | Meaning |
|---|---|---|
| `0x0000000000000000` | `CQ0D_FEATURE_NONE` | No features enabled |
| `0x0000000000000001` | `CQ0D_FEATURE_STATUS_QUERY` | `IOCTL_CQ0D_QUERY_STATUS` supported |
