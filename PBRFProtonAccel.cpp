#include <windows.h>
#include <shlobj.h>
#include <psapi.h>
#include <intrin.h>
#include <cstdint>
#include <cstddef>
#include <cstdarg>
#include <cstdio>
#include <cstring>

// ---------------------------------------------------------------------------
// Fallout 4 AE (1.11.240.0 / F4SE 0.7.9.0) ABI types
// ---------------------------------------------------------------------------
static constexpr uint32_t RUNTIME_VERSION_1_11_240 = 0x010B0F00u;

struct F4SEPluginVersionData {
    uint32_t dataVersion;
    uint32_t pluginVersion;
    char name[256];
    char author[256];
    uint32_t addressIndependence;
    uint32_t structureIndependence;
    uint32_t compatibleVersions[16];
    uint32_t seVersionRequired;
    uint32_t reservedNonBreaking;
    uint32_t reservedBreaking;
    uint8_t reserved[512];
};

struct F4SEInterface {
    uint32_t f4seVersion;
    uint32_t runtimeVersion;
    uint32_t editorVersion;
    uint32_t isEditor;
    void* (*QueryInterface)(uint32_t id);
    uint32_t (*GetPluginHandle)(void);
    uint32_t (*GetReleaseIndex)(void);
    const void* (*GetPluginInfo)(const char* name);
};

struct F4SEMessage {
    const char* sender;
    uint32_t type;
    uint32_t dataLen;
    void* data;
};

struct F4SEMessagingInterface {
    uint32_t interfaceVersion;
    bool (*RegisterListener)(uint32_t listener, const char* sender, void (*handler)(F4SEMessage* msg));
    bool (*Dispatch)(uint32_t sender, uint32_t messageType, void* data, uint32_t dataLen, const char* receiver);
};

// ---------------------------------------------------------------------------
// Logging
// ---------------------------------------------------------------------------
static FILE* g_logFile = nullptr;
static SRWLOCK g_logLock = SRWLOCK_INIT;

static void OpenLogFile() {
    if (g_logFile) {
        return;
    }
    char docs[MAX_PATH] = {};
    if (SUCCEEDED(SHGetFolderPathA(nullptr, CSIDL_MYDOCUMENTS, nullptr, SHGFP_TYPE_CURRENT, docs))) {
        char dir[MAX_PATH] = {};
        std::snprintf(dir, sizeof(dir), "%s\\My Games\\Fallout4\\F4SE", docs);
        CreateDirectoryA(dir, nullptr);
        char path[MAX_PATH] = {};
        std::snprintf(path, sizeof(path), "%s\\PBRFProtonAccel.log", dir);
        g_logFile = std::fopen(path, "w");
    }
}

static void LogMsg(const char* level, const char* fmt, ...) {
    AcquireSRWLockExclusive(&g_logLock);
    if (g_logFile) {
        SYSTEMTIME st;
        GetLocalTime(&st);
        std::fprintf(g_logFile, "[%04u-%02u-%02u %02u:%02u:%02u.%03u] [%s] ",
                     st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, level);
        va_list ap;
        va_start(ap, fmt);
        std::vfprintf(g_logFile, fmt, ap);
        va_end(ap);
        std::fputc('\n', g_logFile);
        std::fflush(g_logFile);
    }
    ReleaseSRWLockExclusive(&g_logLock);
}

// ---------------------------------------------------------------------------
// Win64 x86_64 SEH-protected in-process memcpy
// ---------------------------------------------------------------------------
extern "C" LONG WINAPI seh_filter(PEXCEPTION_POINTERS) {
    return EXCEPTION_EXECUTE_HANDLER;
}

extern "C" int seh_safe_memcpy(void* dst, const void* src, size_t len);

__asm__(
    ".text\n"
    ".globl seh_safe_memcpy\n"
    ".def seh_safe_memcpy; .scl 2; .type 32; .endef\n"
    ".seh_proc seh_safe_memcpy\n"
    ".seh_handler __C_specific_handler, @except\n"
    "seh_safe_memcpy:\n"
    "    pushq %rsi\n"
    "    .seh_pushreg %rsi\n"
    "    pushq %rdi\n"
    "    .seh_pushreg %rdi\n"
    "    subq $0x28, %rsp\n"
    "    .seh_stackalloc 0x28\n"
    "    .seh_endprologue\n"
    ".Lseh_try_start:\n"
    "    testq %r8, %r8\n"
    "    jz .Lseh_ok\n"
    "    cmpq $8, %r8\n"
    "    jne .Lseh_rep\n"
    "    movq (%rdx), %rax\n"
    "    movq %rax, (%rcx)\n"
    "    jmp .Lseh_ok\n"
    ".Lseh_rep:\n"
    "    cld\n"
    "    movq %rcx, %rdi\n"
    "    movq %rdx, %rsi\n"
    "    movq %r8, %rcx\n"
    "    rep movsb\n"
    ".Lseh_try_end:\n"
    ".Lseh_ok:\n"
    "    movl $1, %eax\n"
    "    jmp .Lseh_done\n"
    ".Lseh_fault:\n"
    "    xorl %eax, %eax\n"
    ".Lseh_done:\n"
    "    addq $0x28, %rsp\n"
    "    popq %rdi\n"
    "    popq %rsi\n"
    "    ret\n"
    ".seh_handlerdata\n"
    "    .long 1\n"
    "    .rva .Lseh_try_start\n"
    "    .rva .Lseh_try_end\n"
    "    .rva seh_filter\n"
    "    .rva .Lseh_fault\n"
    ".text\n"
    ".seh_endproc\n"
);

// ---------------------------------------------------------------------------
// Per-thread VirtualQuery 2-tier cache (allocated via TlsAlloc + VirtualAlloc)
// ---------------------------------------------------------------------------
using fn_GetProcAddress = FARPROC (WINAPI*)(HMODULE, LPCSTR);
using fn_VirtualQuery = SIZE_T (WINAPI*)(LPCVOID, PMEMORY_BASIC_INFORMATION, SIZE_T);
using fn_ReadProcessMemory = BOOL (WINAPI*)(HANDLE, LPCVOID, LPVOID, SIZE_T, SIZE_T*);
using fn_QueryWorkingSetEx = BOOL (WINAPI*)(HANDLE, PVOID, DWORD);

static fn_GetProcAddress g_realGetProcAddress = &GetProcAddress;
static fn_VirtualQuery g_realVirtualQuery = &VirtualQuery;
static fn_ReadProcessMemory g_realReadProcessMemory = &ReadProcessMemory;

static DWORD g_tlsIndex = TLS_OUT_OF_INDEXES;

static constexpr uint32_t READABLE_PROTECT_MASK =
    PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
    PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;

static inline bool IsCommittedReadable(const MEMORY_BASIC_INFORMATION& mbi) {
    if (mbi.State != MEM_COMMIT) {
        return false;
    }
    if ((mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0) {
        return false;
    }
    return (mbi.Protect & READABLE_PROTECT_MASK) != 0;
}

struct VqCacheEntry {
    uint64_t epoch;
    uintptr_t regionStart;
    uintptr_t regionEnd;
    MEMORY_BASIC_INFORMATION mbi;
};

struct VqThreadCache {
    static constexpr size_t DIRECT_SLOTS = 8192;
    static constexpr size_t MRU_SLOTS = 16;
    VqCacheEntry direct[DIRECT_SLOTS];
    VqCacheEntry mru[MRU_SLOTS];
    size_t mruNext;
};

static inline VqThreadCache* GetThreadCache() {
    if (g_tlsIndex == TLS_OUT_OF_INDEXES) {
        return nullptr;
    }
    auto* cache = reinterpret_cast<VqThreadCache*>(TlsGetValue(g_tlsIndex));
    if (!cache) {
        cache = reinterpret_cast<VqThreadCache*>(
            VirtualAlloc(nullptr, sizeof(VqThreadCache), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        if (cache) {
            TlsSetValue(g_tlsIndex, cache);
        }
    }
    return cache;
}

static inline void FillMbiFromEntry(const VqCacheEntry& e, uintptr_t addr, PMEMORY_BASIC_INFORMATION out) {
    uintptr_t pageBase = addr & ~uintptr_t(0xFFF);
    *out = e.mbi;
    out->BaseAddress = reinterpret_cast<PVOID>(pageBase);
    out->RegionSize = e.regionEnd - pageBase;
}

static SIZE_T WINAPI FastVirtualQuery(LPCVOID lpAddress, PMEMORY_BASIC_INFORMATION lpBuffer, SIZE_T dwLength) {
    if (!lpBuffer || dwLength < sizeof(MEMORY_BASIC_INFORMATION)) {
        return g_realVirtualQuery(lpAddress, lpBuffer, dwLength);
    }

    const uintptr_t addr = reinterpret_cast<uintptr_t>(lpAddress);
    const uint64_t epoch = (__rdtsc() >> 23) + 1ull; // non-zero epoch (~2-3ms TTL)

    VqThreadCache* cache = GetThreadCache();
    if (cache) {
        const size_t slot = (addr >> 16) & (VqThreadCache::DIRECT_SLOTS - 1);
        const VqCacheEntry& d = cache->direct[slot];
        if (d.epoch == epoch && addr >= d.regionStart && addr < d.regionEnd) {
            FillMbiFromEntry(d, addr, lpBuffer);
            return sizeof(MEMORY_BASIC_INFORMATION);
        }

        for (size_t i = 0; i < VqThreadCache::MRU_SLOTS; ++i) {
            const VqCacheEntry& m = cache->mru[i];
            if (m.epoch == epoch && addr >= m.regionStart && addr < m.regionEnd) {
                cache->direct[slot] = m;
                FillMbiFromEntry(m, addr, lpBuffer);
                return sizeof(MEMORY_BASIC_INFORMATION);
            }
        }
    }

    const SIZE_T res = g_realVirtualQuery(lpAddress, lpBuffer, dwLength);
    if (res >= sizeof(MEMORY_BASIC_INFORMATION) && cache && IsCommittedReadable(*lpBuffer)) {
        const uintptr_t rStart = reinterpret_cast<uintptr_t>(lpBuffer->BaseAddress);
        const uintptr_t rEnd = rStart + lpBuffer->RegionSize;
        if (rEnd > rStart && addr >= rStart && addr < rEnd) {
            VqCacheEntry entry{};
            entry.epoch = epoch;
            entry.regionStart = rStart;
            entry.regionEnd = rEnd;
            entry.mbi = *lpBuffer;

            const size_t slot = (addr >> 16) & (VqThreadCache::DIRECT_SLOTS - 1);
            cache->direct[slot] = entry;

            bool merged = false;
            for (size_t i = 0; i < VqThreadCache::MRU_SLOTS; ++i) {
                VqCacheEntry& m = cache->mru[i];
                if (m.epoch == epoch && m.regionEnd == rEnd &&
                    m.mbi.AllocationBase == lpBuffer->AllocationBase &&
                    m.mbi.Protect == lpBuffer->Protect) {
                    if (rStart < m.regionStart) {
                        m.regionStart = rStart;
                        m.mbi.BaseAddress = lpBuffer->BaseAddress;
                        m.mbi.RegionSize = rEnd - rStart;
                    }
                    merged = true;
                    break;
                }
            }
            if (!merged) {
                cache->mru[cache->mruNext] = entry;
                cache->mruNext = (cache->mruNext + 1) & (VqThreadCache::MRU_SLOTS - 1);
            }
        }
    }
    return res;
}

static BOOL WINAPI FastReadProcessMemory(
    HANDLE hProcess,
    LPCVOID lpBaseAddress,
    LPVOID lpBuffer,
    SIZE_T nSize,
    SIZE_T* lpNumberOfBytesRead)
{
    if (hProcess != reinterpret_cast<HANDLE>(static_cast<intptr_t>(-1))) {
        return g_realReadProcessMemory(hProcess, lpBaseAddress, lpBuffer, nSize, lpNumberOfBytesRead);
    }

    if (lpNumberOfBytesRead) {
        *lpNumberOfBytesRead = 0;
    }
    if (nSize == 0) {
        return TRUE;
    }

    const uintptr_t start = reinterpret_cast<uintptr_t>(lpBaseAddress);
    const uintptr_t end = start + nSize;
    if (!lpBaseAddress || !lpBuffer || end < start) {
        SetLastError(ERROR_PARTIAL_COPY);
        return FALSE;
    }

    // Validate readability across all pages of [start, end) via cached FastVirtualQuery
    uintptr_t cur = start;
    while (cur < end) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (FastVirtualQuery(reinterpret_cast<LPCVOID>(cur), &mbi, sizeof(mbi)) < sizeof(mbi) ||
            !IsCommittedReadable(mbi)) {
            SetLastError(ERROR_PARTIAL_COPY);
            return FALSE;
        }
        const uintptr_t segEnd = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        if (segEnd <= cur) {
            SetLastError(ERROR_PARTIAL_COPY);
            return FALSE;
        }
        cur = segEnd;
    }

    if (!seh_safe_memcpy(lpBuffer, lpBaseAddress, nSize)) {
        if (lpNumberOfBytesRead) {
            *lpNumberOfBytesRead = 0;
        }
        SetLastError(ERROR_PARTIAL_COPY);
        return FALSE;
    }

    if (lpNumberOfBytesRead) {
        *lpNumberOfBytesRead = nSize;
    }
    return TRUE;
}

static FARPROC WINAPI HookGetProcAddress(HMODULE hModule, LPCSTR lpProcName) {
    if ((reinterpret_cast<uintptr_t>(lpProcName) >> 16) != 0 &&
        _stricmp(lpProcName, "QueryVirtualMemoryInformation") == 0) {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return nullptr;
    }
    return g_realGetProcAddress(hModule, lpProcName);
}

static BOOL WINAPI HookQueryWorkingSetEx(HANDLE, PVOID, DWORD) {
    SetLastError(ERROR_NOT_SUPPORTED);
    return FALSE;
}

// ---------------------------------------------------------------------------
// Load-order-independent PE Import Table (IAT) Patcher for PBRF.dll
// ---------------------------------------------------------------------------
static volatile LONG g_hooksInstalled = 0;

static bool ModuleContainsAscii(HMODULE mod, const char* needle) {
    auto* base = reinterpret_cast<const uint8_t*>(mod);
    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return false;
    }
    auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return false;
    }
    const size_t imgSize = nt->OptionalHeader.SizeOfImage;
    const size_t nlen = std::strlen(needle);
    if (nlen == 0 || imgSize < nlen) {
        return false;
    }
    for (size_t i = 0; i + nlen <= imgSize; ++i) {
        if (base[i] == static_cast<uint8_t>(needle[0]) &&
            std::memcmp(base + i, needle, nlen) == 0) {
            return true;
        }
    }
    return false;
}

static bool PatchIatSlot(void** slot, void* replacement, void** outOrig) {
    if (!slot || *slot == replacement) {
        return true;
    }
    DWORD oldProt = 0;
    if (!VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &oldProt)) {
        return false;
    }
    if (outOrig && *slot != replacement) {
        *outOrig = *slot;
    }
    *slot = replacement;
    DWORD tmp = 0;
    VirtualProtect(slot, sizeof(void*), oldProt, &tmp);
    return true;
}

static bool InstallPbrfHooks(const char* phase) {
    if (InterlockedCompareExchange(&g_hooksInstalled, 0, 0) != 0) {
        return true;
    }

    HMODULE hPbrf = GetModuleHandleA("PBRF.dll");
    if (!hPbrf) {
        LogMsg("I", "[%s] PBRF.dll not loaded yet; deferring IAT hooks", phase);
        return false;
    }

    auto* base = reinterpret_cast<uint8_t*>(hPbrf);
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        LogMsg("E", "[%s] PBRF.dll invalid DOS header", phase);
        return false;
    }
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        LogMsg("E", "[%s] PBRF.dll invalid NT header", phase);
        return false;
    }

    const IMAGE_DATA_DIRECTORY& impDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (impDir.VirtualAddress == 0 || impDir.Size == 0) {
        LogMsg("E", "[%s] PBRF.dll has no import directory", phase);
        return false;
    }

    int hookedGetProc = 0;
    int hookedVq = 0;
    int hookedRpm = 0;
    int hookedWse = 0;

    auto* desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + impDir.VirtualAddress);
    for (; desc->Name != 0; ++desc) {
        const DWORD oftRva = desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk;
        if (!oftRva || !desc->FirstThunk) {
            continue;
        }
        auto* oft = reinterpret_cast<IMAGE_THUNK_DATA64*>(base + oftRva);
        auto* ft = reinterpret_cast<IMAGE_THUNK_DATA64*>(base + desc->FirstThunk);

        for (; oft->u1.AddressOfData != 0; ++oft, ++ft) {
            if (IMAGE_SNAP_BY_ORDINAL64(oft->u1.Ordinal)) {
                continue;
            }
            auto* ibn = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(base + oft->u1.AddressOfData);
            const char* name = reinterpret_cast<const char*>(ibn->Name);
            auto** iatSlot = reinterpret_cast<void**>(&ft->u1.Function);

            if (std::strcmp(name, "GetProcAddress") == 0) {
                void* orig = nullptr;
                if (PatchIatSlot(iatSlot, reinterpret_cast<void*>(&HookGetProcAddress), &orig)) {
                    if (orig) {
                        g_realGetProcAddress = reinterpret_cast<fn_GetProcAddress>(orig);
                    }
                    ++hookedGetProc;
                }
            } else if (std::strcmp(name, "VirtualQuery") == 0) {
                void* orig = nullptr;
                if (PatchIatSlot(iatSlot, reinterpret_cast<void*>(&FastVirtualQuery), &orig)) {
                    if (orig) {
                        g_realVirtualQuery = reinterpret_cast<fn_VirtualQuery>(orig);
                    }
                    ++hookedVq;
                }
            } else if (std::strcmp(name, "ReadProcessMemory") == 0) {
                void* orig = nullptr;
                if (PatchIatSlot(iatSlot, reinterpret_cast<void*>(&FastReadProcessMemory), &orig)) {
                    if (orig) {
                        g_realReadProcessMemory = reinterpret_cast<fn_ReadProcessMemory>(orig);
                    }
                    ++hookedRpm;
                }
            } else if (std::strcmp(name, "K32QueryWorkingSetEx") == 0 ||
                       std::strcmp(name, "QueryWorkingSetEx") == 0) {
                if (PatchIatSlot(iatSlot, reinterpret_cast<void*>(&HookQueryWorkingSetEx), nullptr)) {
                    ++hookedWse;
                }
            }
        }
    }

    // Belt-and-suspenders: if PBRF build r66.1 already initialized MemoryApis (+0x398360), clear QueryVirtualMemoryInformation
    bool clearedCachedApi = false;
    if (ModuleContainsAscii(hPbrf, "20261203-interior-shared-geometry-r66.1")) {
        auto** pCachedQvmi = reinterpret_cast<void**>(base + 0x398360);
        if (*pCachedQvmi != nullptr) {
            *pCachedQvmi = nullptr;
            clearedCachedApi = true;
        }
    }

    InterlockedExchange(&g_hooksInstalled, 1);
    LogMsg("I",
           "[%s] Hooked PBRF.dll@%p IAT: GetProcAddress=%d VirtualQuery=%d ReadProcessMemory=%d QueryWorkingSetEx=%d clearedCachedQVMI=%s",
           phase, static_cast<void*>(hPbrf), hookedGetProc, hookedVq, hookedRpm, hookedWse,
           clearedCachedApi ? "yes" : "no");
    return true;
}

static void F4SEMessageHandler(F4SEMessage* msg) {
    if (!msg) {
        return;
    }
    if (msg->type == 0) {
        InstallPbrfHooks("PostLoad");
    } else if (msg->type == 1) {
        InstallPbrfHooks("PostPostLoad");
    }
}

// ---------------------------------------------------------------------------
// DllMain for per-thread TLS slot lifecycle
// ---------------------------------------------------------------------------
BOOL WINAPI DllMain(HINSTANCE, DWORD fdwReason, LPVOID) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        g_tlsIndex = TlsAlloc();
    } else if (fdwReason == DLL_THREAD_DETACH) {
        if (g_tlsIndex != TLS_OUT_OF_INDEXES) {
            void* ptr = TlsGetValue(g_tlsIndex);
            if (ptr) {
                VirtualFree(ptr, 0, MEM_RELEASE);
                TlsSetValue(g_tlsIndex, nullptr);
            }
        }
    } else if (fdwReason == DLL_PROCESS_DETACH) {
        if (g_tlsIndex != TLS_OUT_OF_INDEXES) {
            void* ptr = TlsGetValue(g_tlsIndex);
            if (ptr) {
                VirtualFree(ptr, 0, MEM_RELEASE);
            }
            TlsFree(g_tlsIndex);
            g_tlsIndex = TLS_OUT_OF_INDEXES;
        }
        if (g_logFile) {
            std::fclose(g_logFile);
            g_logFile = nullptr;
        }
    }
    return TRUE;
}

// ---------------------------------------------------------------------------
// F4SE Exports + Offline Test Entrypoints
// ---------------------------------------------------------------------------
extern "C" __declspec(dllexport) const F4SEPluginVersionData F4SEPlugin_Version = {
    1,
    0x00010000u,
    "PBRFProtonAccel",
    "Proton IAT Accelerator",
    1u, // kVersionIndependent_Signatures
    1u, // kVersionIndependentEx_NoStructUse
    { RUNTIME_VERSION_1_11_240, 0 },
    0,
    0,
    0,
    { 0 }
};

extern "C" __declspec(dllexport) bool F4SEPlugin_Load(const F4SEInterface* f4se) {
    OpenLogFile();
    LogMsg("I", "PBRFProtonAccel v1.0.0 loading (AE 1.11.240.0)");

    if (!f4se || f4se->isEditor) {
        LogMsg("E", "Editor mode unsupported");
        return false;
    }

    InstallPbrfHooks("F4SEPlugin_Load");

    const uint32_t handle = f4se->GetPluginHandle ? f4se->GetPluginHandle() : 0;
    auto* messaging = reinterpret_cast<const F4SEMessagingInterface*>(f4se->QueryInterface(1));
    if (messaging && messaging->RegisterListener) {
        if (!messaging->RegisterListener(handle, "F4SE", F4SEMessageHandler)) {
            LogMsg("W", "Failed to register F4SE messaging listener");
        }
    }
    return true;
}

extern "C" __declspec(dllexport) SIZE_T WINAPI PBRFAccel_TestVirtualQuery(
    LPCVOID lpAddress, PMEMORY_BASIC_INFORMATION lpBuffer, SIZE_T dwLength) {
    return FastVirtualQuery(lpAddress, lpBuffer, dwLength);
}

extern "C" __declspec(dllexport) BOOL WINAPI PBRFAccel_TestReadProcessMemory(
    HANDLE hProcess, LPCVOID lpBaseAddress, LPVOID lpBuffer, SIZE_T nSize, SIZE_T* lpNumberOfBytesRead) {
    return FastReadProcessMemory(hProcess, lpBaseAddress, lpBuffer, nSize, lpNumberOfBytesRead);
}

extern "C" __declspec(dllexport) int WINAPI PBRFAccel_TestSehMemcpy(
    void* dst, const void* src, size_t len) {
    return seh_safe_memcpy(dst, src, len);
}

extern "C" __declspec(dllexport) FARPROC WINAPI PBRFAccel_TestGetProcAddress(
    HMODULE hModule, LPCSTR lpProcName) {
    return HookGetProcAddress(hModule, lpProcName);
}

extern "C" __declspec(dllexport) BOOL WINAPI PBRFAccel_TestQueryWorkingSetEx(
    HANDLE hProcess, PVOID pv, DWORD cb) {
    return HookQueryWorkingSetEx(hProcess, pv, cb);
}
