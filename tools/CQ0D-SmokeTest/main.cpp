//
// CQ0D-SmokeTest - Development utility to verify CQ0DCore control device access
// and IOCTL_CQ0D_QUERY_STATUS communication.
//

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <limits>
#include <vector>

#include "../../kernel/CQ0DCore/Protocol.h"

namespace {

constexpr int kStressIterations = 1000;

class UniqueHandle {
public:
    explicit UniqueHandle(HANDLE handle = INVALID_HANDLE_VALUE) noexcept
        : handle_(handle) {}

    ~UniqueHandle() noexcept {
        if (handle_ != INVALID_HANDLE_VALUE && handle_ != nullptr) {
            CloseHandle(handle_);
        }
    }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;

    UniqueHandle(UniqueHandle&& other) noexcept
        : handle_(other.release()) {}

    UniqueHandle& operator=(UniqueHandle&& other) noexcept {
        if (this != &other) {
            reset(other.release());
        }
        return *this;
    }

    HANDLE release() noexcept {
        HANDLE h = handle_;
        handle_ = INVALID_HANDLE_VALUE;
        return h;
    }

    void reset(HANDLE newHandle = INVALID_HANDLE_VALUE) noexcept {
        if (handle_ != INVALID_HANDLE_VALUE && handle_ != nullptr) {
            CloseHandle(handle_);
        }
        handle_ = newHandle;
    }

    HANDLE get() const noexcept { return handle_; }
    bool valid() const noexcept {
        return handle_ != INVALID_HANDLE_VALUE && handle_ != nullptr;
    }

private:
    HANDLE handle_;
};

const char* InitStatusToString(UINT32 status) noexcept {
    switch (status) {
    case CQ0D_INIT_STATUS_UNINITIALIZED:
        return "UNINITIALIZED";
    case CQ0D_INIT_STATUS_READY:
        return "READY";
    default:
        return "UNKNOWN";
    }
}

void PrintFeatureFlags(UINT64 flags) noexcept {
    std::printf("  Supported Features: 0x%016llX", static_cast<unsigned long long>(flags));
    if (flags == CQ0D_FEATURE_NONE) {
        std::printf(" (NONE)\n");
        return;
    }

    std::printf(" [");
    bool first = true;
    if ((flags & CQ0D_FEATURE_STATUS_QUERY) != 0ULL) {
        std::printf("STATUS_QUERY");
        first = false;
    }
    const UINT64 knownMask = CQ0D_FEATURE_STATUS_QUERY;
    if ((flags & ~knownMask) != 0ULL) {
        std::printf("%sUNKNOWN_BITS(0x%llX)",
                    first ? "" : ", ",
                    static_cast<unsigned long long>(flags & ~knownMask));
    }
    std::printf("]\n");
}

int OpenControlDevice(UniqueHandle& outDevice, bool verbose) noexcept {
    UniqueHandle device(CreateFileW(
        CQ0D_USER_DEVICE_PATH,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr));

    if (!device.valid()) {
        const DWORD err = GetLastError();
        if (verbose) {
            if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
                std::fprintf(stderr,
                             "Error: CQ0DCore device symbolic link not found (Win32 error %lu).\n"
                             "The CQ0DCore driver is not loaded.\n",
                             static_cast<unsigned long>(err));
            } else if (err == ERROR_ACCESS_DENIED) {
                std::fprintf(stderr,
                             "Error: Access denied opening CQ0DCore device (Win32 error %lu).\n"
                             "Run from an elevated Administrator or LocalSystem context.\n",
                             static_cast<unsigned long>(err));
            } else {
                std::fprintf(stderr,
                             "Error: CreateFileW failed with Win32 error %lu.\n",
                             static_cast<unsigned long>(err));
            }
        }

        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
            return 2;
        }
        if (err == ERROR_ACCESS_DENIED) {
            return 3;
        }
        return 1;
    }

    outDevice = UniqueHandle(device.release());
    return 0;
}

int QueryAndValidateStatus(HANDLE deviceHandle,
                           CQ0D_QUERY_STATUS_RESPONSE& response,
                           bool verbose) noexcept {
    DWORD bytesReturned = 0;

    const BOOL ok = DeviceIoControl(
        deviceHandle,
        IOCTL_CQ0D_QUERY_STATUS,
        nullptr,
        0,
        &response,
        static_cast<DWORD>(sizeof(response)),
        &bytesReturned,
        nullptr);

    if (!ok) {
        const DWORD err = GetLastError();
        if (verbose) {
            std::fprintf(stderr,
                         "Error: DeviceIoControl(IOCTL_CQ0D_QUERY_STATUS) failed (Win32 error %lu).\n",
                         static_cast<unsigned long>(err));
        }
        return 4;
    }

    if (bytesReturned != sizeof(CQ0D_QUERY_STATUS_RESPONSE)) {
        if (verbose) {
            std::fprintf(stderr,
                         "Error: Unexpected byte count returned (%lu, expected %zu).\n",
                         static_cast<unsigned long>(bytesReturned),
                         sizeof(CQ0D_QUERY_STATUS_RESPONSE));
        }
        return 5;
    }

    if (response.StructSize != sizeof(CQ0D_QUERY_STATUS_RESPONSE)) {
        if (verbose) {
            std::fprintf(stderr,
                         "Error: Response StructSize mismatch (%u, expected %zu).\n",
                         response.StructSize,
                         sizeof(CQ0D_QUERY_STATUS_RESPONSE));
        }
        return 6;
    }

    if (response.ProtocolMajor != CQ0D_PROTOCOL_VERSION_MAJOR) {
        if (verbose) {
            std::fprintf(stderr,
                         "Error: Incompatible protocol major version (%u, expected %u).\n",
                         response.ProtocolMajor,
                         CQ0D_PROTOCOL_VERSION_MAJOR);
        }
        return 7;
    }

    if (response.InitStatus != CQ0D_INIT_STATUS_READY) {
        if (verbose) {
            std::fprintf(stderr, "Warning: Driver reported non-READY initialization status.\n");
        }
        return 8;
    }

    return 0;
}

int RunDefaultStatusQuery() noexcept {
    std::printf("CQ-0D Smoke Test (Milestone 001)\n");
    std::printf("Opening control device: %ls\n", CQ0D_USER_DEVICE_PATH);

    UniqueHandle device;
    const int openRc = OpenControlDevice(device, true);
    if (openRc != 0) {
        return openRc;
    }

    CQ0D_QUERY_STATUS_RESPONSE response{};
    const int queryRc = QueryAndValidateStatus(device.get(), response, true);
    if (queryRc != 0 && queryRc != 8) {
        return queryRc;
    }

    std::printf("IOCTL_CQ0D_QUERY_STATUS succeeded:\n");
    std::printf("  Struct Size       : %u bytes\n", response.StructSize);
    std::printf("  Protocol Version  : %u.%u\n", response.ProtocolMajor, response.ProtocolMinor);
    std::printf("  Driver Version    : %u.%u.%u\n",
                response.DriverVersionMajor,
                response.DriverVersionMinor,
                response.DriverVersionPatch);
    std::printf("  Init Status       : %s (0x%08X)\n",
                InitStatusToString(response.InitStatus),
                response.InitStatus);
    PrintFeatureFlags(response.SupportedFeatures);

    return queryRc;
}

bool ExpectIoctlFailure(HANDLE deviceHandle,
                        const char* caseName,
                        DWORD ioctlCode,
                        void* inBuffer,
                        DWORD inSize,
                        void* outBuffer,
                        DWORD outSize,
                        DWORD expectedError) noexcept {
    DWORD bytesReturned = 0;
    SetLastError(ERROR_SUCCESS);
    const BOOL ok = DeviceIoControl(
        deviceHandle,
        ioctlCode,
        inBuffer,
        inSize,
        outBuffer,
        outSize,
        &bytesReturned,
        nullptr);

    const DWORD actualError = ok ? ERROR_SUCCESS : GetLastError();
    if (!ok && actualError == expectedError && bytesReturned == 0) {
        std::printf("  [PASS] %-44s -> error %lu (expected %lu)\n",
                    caseName,
                    static_cast<unsigned long>(actualError),
                    static_cast<unsigned long>(expectedError));
        return true;
    }

    std::fprintf(stderr,
                 "  [FAIL] %-44s -> ok=%d error=%lu bytes=%lu (expected ok=0 error=%lu bytes=0)\n",
                 caseName,
                 ok ? 1 : 0,
                 static_cast<unsigned long>(actualError),
                 static_cast<unsigned long>(bytesReturned),
                 static_cast<unsigned long>(expectedError));
    return false;
}

int RunNegativeTests() {
    std::printf("CQ-0D Smoke Test --negative\n");
    std::printf("Opening control device: %ls\n", CQ0D_USER_DEVICE_PATH);

    UniqueHandle device;
    const int openRc = OpenControlDevice(device, true);
    if (openRc != 0) {
        return openRc;
    }

    constexpr DWORD kUnknownBufferedIoctl =
        CTL_CODE(FILE_DEVICE_CQ0D, 0x801u, METHOD_BUFFERED, FILE_READ_ACCESS);
    constexpr DWORD kMethodNeitherIoctl =
        CTL_CODE(FILE_DEVICE_CQ0D, CQ0D_IOCTL_INDEX_QUERY_STATUS, METHOD_NEITHER, FILE_READ_ACCESS);

    std::uint32_t unexpectedInput = 0x12345678u;
    CQ0D_QUERY_STATUS_RESPONSE normalOut{};
    std::uint8_t smallOut[16]{};
    std::vector<std::uint8_t> oversizedOut(8192, 0);

    bool allPassed = true;
    allPassed &= ExpectIoctlFailure(
        device.get(),
        "Unknown METHOD_BUFFERED IOCTL (0x80006004)",
        kUnknownBufferedIoctl,
        nullptr,
        0,
        &normalOut,
        static_cast<DWORD>(sizeof(normalOut)),
        ERROR_INVALID_FUNCTION);

    allPassed &= ExpectIoctlFailure(
        device.get(),
        "Unsupported METHOD_NEITHER IOCTL (0x80006003)",
        kMethodNeitherIoctl,
        nullptr,
        0,
        &normalOut,
        static_cast<DWORD>(sizeof(normalOut)),
        ERROR_INVALID_FUNCTION);

    allPassed &= ExpectIoctlFailure(
        device.get(),
        "Non-empty input buffer (4 bytes)",
        IOCTL_CQ0D_QUERY_STATUS,
        &unexpectedInput,
        static_cast<DWORD>(sizeof(unexpectedInput)),
        &normalOut,
        static_cast<DWORD>(sizeof(normalOut)),
        ERROR_INVALID_PARAMETER);

    allPassed &= ExpectIoctlFailure(
        device.get(),
        "Undersized output buffer (16 bytes)",
        IOCTL_CQ0D_QUERY_STATUS,
        nullptr,
        0,
        smallOut,
        static_cast<DWORD>(sizeof(smallOut)),
        ERROR_INSUFFICIENT_BUFFER);

    allPassed &= ExpectIoctlFailure(
        device.get(),
        "Oversized output buffer (8192 bytes)",
        IOCTL_CQ0D_QUERY_STATUS,
        nullptr,
        0,
        oversizedOut.data(),
        static_cast<DWORD>(oversizedOut.size()),
        ERROR_INVALID_PARAMETER);

    std::printf("Negative test summary: %s\n", allPassed ? "ALL PASSED (5/5)" : "FAILED");
    return allPassed ? 0 : 10;
}

int RunStressTest() noexcept {
    std::printf("CQ-0D Smoke Test --stress (%d sequential open/query/close cycles)\n",
                kStressIterations);

    LARGE_INTEGER freq{};
    if (!QueryPerformanceFrequency(&freq) || freq.QuadPart <= 0) {
        std::fprintf(stderr, "Error: QueryPerformanceFrequency failed.\n");
        return 1;
    }

    int passed = 0;
    int failed = 0;
    double minUs = (std::numeric_limits<double>::max)();
    double maxUs = 0.0;

    LARGE_INTEGER totalStart{};
    QueryPerformanceCounter(&totalStart);

    for (int i = 0; i < kStressIterations; ++i) {
        LARGE_INTEGER iterStart{};
        QueryPerformanceCounter(&iterStart);

        UniqueHandle device;
        const int openRc = OpenControlDevice(device, i == 0);
        if (openRc != 0) {
            if (i == 0 && (openRc == 2 || openRc == 3)) {
                return openRc;
            }
            ++failed;
            continue;
        }

        CQ0D_QUERY_STATUS_RESPONSE response{};
        const int queryRc = QueryAndValidateStatus(device.get(), response, false);
        if (queryRc != 0) {
            ++failed;
        } else {
            ++passed;
        }

        LARGE_INTEGER iterEnd{};
        QueryPerformanceCounter(&iterEnd);
        const double iterUs =
            (static_cast<double>(iterEnd.QuadPart - iterStart.QuadPart) * 1'000'000.0) /
            static_cast<double>(freq.QuadPart);
        if (iterUs < minUs) {
            minUs = iterUs;
        }
        if (iterUs > maxUs) {
            maxUs = iterUs;
        }
    }

    LARGE_INTEGER totalEnd{};
    QueryPerformanceCounter(&totalEnd);
    const double totalMs =
        (static_cast<double>(totalEnd.QuadPart - totalStart.QuadPart) * 1'000.0) /
        static_cast<double>(freq.QuadPart);
    const double avgUs = (totalMs * 1'000.0) / static_cast<double>(kStressIterations);

    std::printf("Stress test results:\n");
    std::printf("  Iterations : %d\n", kStressIterations);
    std::printf("  Passed     : %d\n", passed);
    std::printf("  Failed     : %d\n", failed);
    std::printf("  Total Time : %.3f ms\n", totalMs);
    std::printf("  Cycle Time : avg %.2f us | min %.2f us | max %.2f us\n",
                avgUs,
                (minUs == (std::numeric_limits<double>::max)()) ? 0.0 : minUs,
                maxUs);

    return (failed == 0) ? 0 : 11;
}

} // namespace

int wmain(int argc, wchar_t* argv[]) {
    if (argc == 1) {
        return RunDefaultStatusQuery();
    }
    if (argc == 2) {
        if (std::wcscmp(argv[1], L"--negative") == 0) {
            return RunNegativeTests();
        }
        if (std::wcscmp(argv[1], L"--stress") == 0) {
            return RunStressTest();
        }
    }

    std::fprintf(stderr, "Usage: CQ0D-SmokeTest.exe [--negative | --stress]\n");
    return 9;
}
