#include <windows.h>
#include <cstdio>
#include <cstdint>
#include <cstring>

using fn_TestVQ = SIZE_T (WINAPI*)(LPCVOID, PMEMORY_BASIC_INFORMATION, SIZE_T);
using fn_TestRPM = BOOL (WINAPI*)(HANDLE, LPCVOID, LPVOID, SIZE_T, SIZE_T*);
using fn_TestSeh = int (WINAPI*)(void*, const void*, size_t);
using fn_TestGPA = FARPROC (WINAPI*)(HMODULE, LPCSTR);
using fn_TestWSE = BOOL (WINAPI*)(HANDLE, PVOID, DWORD);

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "FAIL: %s (line %d, err=%lu)\n", (msg), __LINE__, GetLastError()); \
        return 1; \
    } \
} while (0)

int main() {
    HMODULE mod = LoadLibraryA("PBRFProtonAccel.dll");
    CHECK(mod != nullptr, "LoadLibraryA(PBRFProtonAccel.dll)");

    auto testVQ  = reinterpret_cast<fn_TestVQ>(GetProcAddress(mod, "PBRFAccel_TestVirtualQuery"));
    auto testRPM = reinterpret_cast<fn_TestRPM>(GetProcAddress(mod, "PBRFAccel_TestReadProcessMemory"));
    auto testSeh = reinterpret_cast<fn_TestSeh>(GetProcAddress(mod, "PBRFAccel_TestSehMemcpy"));
    auto testGPA = reinterpret_cast<fn_TestGPA>(GetProcAddress(mod, "PBRFAccel_TestGetProcAddress"));
    auto testWSE = reinterpret_cast<fn_TestWSE>(GetProcAddress(mod, "PBRFAccel_TestQueryWorkingSetEx"));
    CHECK(testVQ && testRPM && testSeh && testGPA && testWSE, "Resolve test exports");

    // 1. Multi-page allocation: verify FastVirtualQuery matches VirtualQuery on cold & cached interior pages
    const SIZE_T allocBytes = 128 * 1024; // 32 pages
    auto* region = reinterpret_cast<uint8_t*>(
        VirtualAlloc(nullptr, allocBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    CHECK(region != nullptr, "VirtualAlloc 128KB RW");

    for (SIZE_T i = 0; i < allocBytes; ++i) {
        region[i] = static_cast<uint8_t>((i * 131u + 17u) & 0xFFu);
    }

    // Prime cache at page 0, then query interior pages (offset 0x5123, 0x1A777)
    MEMORY_BASIC_INFORMATION mbiRef{}, mbiFast{};
    CHECK(testVQ(region, &mbiFast, sizeof(mbiFast)) == sizeof(mbiFast), "FastVQ cold page 0");

    const SIZE_T offsets[] = { 0x0, 0x123, 0x5123, 0x1A777, 0x1FFF0 };
    for (SIZE_T off : offsets) {
        const void* probe = region + off;
        SIZE_T rRef = VirtualQuery(probe, &mbiRef, sizeof(mbiRef));
        SIZE_T rFast = testVQ(probe, &mbiFast, sizeof(mbiFast));
        CHECK(rRef == sizeof(mbiRef) && rFast == sizeof(mbiFast), "VQ return size");
        CHECK(mbiFast.BaseAddress == mbiRef.BaseAddress, "BaseAddress exact match on interior page");
        CHECK(mbiFast.RegionSize == mbiRef.RegionSize, "RegionSize exact match on interior page");
        CHECK(mbiFast.AllocationBase == mbiRef.AllocationBase, "AllocationBase match");
        CHECK(mbiFast.State == mbiRef.State && mbiFast.Protect == mbiRef.Protect, "State/Protect match");
    }
    std::printf("PASS 1: FastVirtualQuery matches VirtualQuery byte-for-byte on interior pages\n");

    // 2. FastReadProcessMemory on valid multi-page & 8-byte spans
    uint8_t outBuf[16384] = {};
    SIZE_T bytesRead = 0;
    BOOL ok = testRPM(GetCurrentProcess(), region + 0x3F00, outBuf, sizeof(outBuf), &bytesRead);
    CHECK(ok && bytesRead == sizeof(outBuf), "FastRPM multi-page read");
    CHECK(std::memcmp(outBuf, region + 0x3F00, sizeof(outBuf)) == 0, "FastRPM multi-page contents");

    uint64_t qwordOut = 0;
    bytesRead = 0;
    ok = testRPM(GetCurrentProcess(), region + 0x1008, &qwordOut, sizeof(qwordOut), &bytesRead);
    CHECK(ok && bytesRead == 8 && std::memcmp(&qwordOut, region + 0x1008, 8) == 0, "FastRPM 8-byte fast path");
    std::printf("PASS 2: FastReadProcessMemory multi-page and 8-byte reads verified\n");

    // 3. FastReadProcessMemory cleanly rejects nullptr, MEM_RESERVE, and PAGE_NOACCESS without faulting
    bytesRead = 999;
    SetLastError(0);
    ok = testRPM(GetCurrentProcess(), nullptr, outBuf, 16, &bytesRead);
    CHECK(!ok && bytesRead == 0 && GetLastError() == ERROR_PARTIAL_COPY, "FastRPM rejects nullptr");

    void* reserved = VirtualAlloc(nullptr, 65536, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(reserved != nullptr, "VirtualAlloc MEM_RESERVE");
    bytesRead = 999;
    SetLastError(0);
    ok = testRPM(GetCurrentProcess(), reserved, outBuf, 64, &bytesRead);
    CHECK(!ok && bytesRead == 0 && GetLastError() == ERROR_PARTIAL_COPY, "FastRPM rejects MEM_RESERVE");

    void* noAccess = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noAccess != nullptr, "VirtualAlloc COMMIT PAGE_NOACCESS");
    bytesRead = 999;
    SetLastError(0);
    ok = testRPM(GetCurrentProcess(), noAccess, outBuf, 64, &bytesRead);
    CHECK(!ok && bytesRead == 0 && GetLastError() == ERROR_PARTIAL_COPY, "FastRPM rejects PAGE_NOACCESS");
    std::printf("PASS 3: FastReadProcessMemory rejects nullptr, MEM_RESERVE, and PAGE_NOACCESS cleanly\n");

    // 4. Direct SEH hardware fault test: seh_safe_memcpy MUST catch access violation on PAGE_NOACCESS and return 0!
    int sehOk = testSeh(outBuf, region + 0x100, 64);
    CHECK(sehOk == 1 && std::memcmp(outBuf, region + 0x100, 64) == 0, "seh_safe_memcpy valid copy");

    int sehFault8 = testSeh(outBuf, noAccess, 8);
    CHECK(sehFault8 == 0, "seh_safe_memcpy caught 8-byte PAGE_NOACCESS hardware fault");

    int sehFault64 = testSeh(outBuf, noAccess, 64);
    CHECK(sehFault64 == 0, "seh_safe_memcpy caught 64-byte rep movsb PAGE_NOACCESS hardware fault");
    std::printf("PASS 4: seh_safe_memcpy caught direct PAGE_NOACCESS hardware faults via __C_specific_handler\n");

    // 5. GetProcAddress & QueryWorkingSetEx hooks
    HMODULE k32 = GetModuleHandleA("KERNEL32.dll");
    CHECK(testGPA(k32, "QueryVirtualMemoryInformation") == nullptr && GetLastError() == ERROR_PROC_NOT_FOUND,
          "HookGetProcAddress blocks QueryVirtualMemoryInformation");
    CHECK(testGPA(k32, "VirtualQuery") == reinterpret_cast<FARPROC>(&VirtualQuery),
          "HookGetProcAddress forwards normal APIs");
    CHECK(!testWSE(GetCurrentProcess(), outBuf, 64) && GetLastError() == ERROR_NOT_SUPPORTED,
          "HookQueryWorkingSetEx returns FALSE + ERROR_NOT_SUPPORTED");
    std::printf("PASS 5: GetProcAddress and QueryWorkingSetEx hooks verified\n");

    VirtualFree(noAccess, 0, MEM_RELEASE);
    VirtualFree(reserved, 0, MEM_RELEASE);
    VirtualFree(region, 0, MEM_RELEASE);
    FreeLibrary(mod);
    std::printf("ALL PBRFPROTONACCEL WINE TESTS PASSED\n");
    return 0;
}
