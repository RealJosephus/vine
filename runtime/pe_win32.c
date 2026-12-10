#if defined(_WIN32)

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "vine_internal.h"

#define VINE_WIN_READABLE (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | \
                           PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | \
                           PAGE_EXECUTE_WRITECOPY)

typedef void (*vine_core_tramp_fn)(uint64_t a1, uint64_t a2, uint64_t a3,
                                   uint64_t a4, uint64_t a5,
                                   uint64_t tbl, uint64_t entry);

static void *volatile g_core_tramp;

const char *vine_plat_host_name(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (ntdll && GetProcAddress(ntdll, "wine_get_version"))
        return "wine";
    if (getenv("WINEPREFIX") || getenv("WINELOADER"))
        return "wine";
    return "windows";
}

uint64_t vine_now_ms(void)
{
    return (uint64_t)GetTickCount64();
}

double vine_wall_time(void)
{
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    uint64_t ticks = ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
    const uint64_t epoch_diff = 116444736000000000ULL;
    if (ticks < epoch_diff)
        return 0.0;
    return (double)(ticks - epoch_diff) / 1e7;
}

void vine_sleep_ms(uint32_t ms)
{
    Sleep(ms);
}

static uint64_t fnv1a_64(const uint8_t *data, size_t len)
{
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= data[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

static int materialize_embedded_dll(wchar_t out_path[MAX_PATH])
{
    const uint8_t *data = NULL;
    size_t size = 0;
    if (!vine_embedded_cdm(&data, &size)) {
        vine_set_error("no embedded CDM in binary and no dll_path provided");
        return VINE_ERR_LOAD;
    }

    wchar_t tmpdir[MAX_PATH];
    DWORD tlen = GetTempPathW(MAX_PATH, tmpdir);
    if (tlen == 0 || tlen >= MAX_PATH - 64) {
        vine_set_error("GetTempPathW failed");
        return VINE_ERR_IO;
    }
    while (tlen > 0 && (tmpdir[tlen - 1] == L'\\' || tmpdir[tlen - 1] == L'/'))
        tmpdir[--tlen] = L'\0';

    uint64_t hash = fnv1a_64(data, size);
    _snwprintf(out_path, MAX_PATH, L"%ls\\vine-cdm-%016llx.dll",
               tmpdir, (unsigned long long)hash);
    out_path[MAX_PATH - 1] = L'\0';

    WIN32_FILE_ATTRIBUTE_DATA fad;
    if (GetFileAttributesExW(out_path, GetFileExInfoStandard, &fad)) {
        uint64_t fsz = ((uint64_t)fad.nFileSizeHigh << 32) | (uint64_t)fad.nFileSizeLow;
        if (fsz == (uint64_t)size)
            return VINE_OK;
    }

    wchar_t tmpfile[MAX_PATH];
    _snwprintf(tmpfile, MAX_PATH, L"%ls\\vine-cdm-%016llx-%lu-%lu.tmp",
               tmpdir, (unsigned long long)hash,
               (unsigned long)GetCurrentProcessId(),
               (unsigned long)GetCurrentThreadId());
    tmpfile[MAX_PATH - 1] = L'\0';

    HANDLE fh = CreateFileW(tmpfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                            FILE_ATTRIBUTE_NORMAL, NULL);
    if (fh == INVALID_HANDLE_VALUE) {
        vine_set_error("cannot create embedded CDM cache file (error %lu)",
                       (unsigned long)GetLastError());
        return VINE_ERR_IO;
    }

    size_t off = 0;
    while (off < size) {
        DWORD chunk = (size - off) > (1u << 20) ? (1u << 20) : (DWORD)(size - off);
        DWORD wrote = 0;
        if (!WriteFile(fh, data + off, chunk, &wrote, NULL) || wrote == 0) {
            DWORD err = GetLastError();
            CloseHandle(fh);
            DeleteFileW(tmpfile);
            vine_set_error("WriteFile failed for embedded CDM (error %lu)", (unsigned long)err);
            return VINE_ERR_IO;
        }
        off += wrote;
    }
    CloseHandle(fh);

    if (!MoveFileExW(tmpfile, out_path, MOVEFILE_REPLACE_EXISTING)) {
        DeleteFileW(tmpfile);
        /* Another process may have materialized the exact same file concurrently */
        if (GetFileAttributesExW(out_path, GetFileExInfoStandard, &fad)) {
            uint64_t fsz = ((uint64_t)fad.nFileSizeHigh << 32) | (uint64_t)fad.nFileSizeLow;
            if (fsz == (uint64_t)size)
                return VINE_OK;
        }
        vine_set_error("MoveFileExW failed for embedded CDM (error %lu)",
                       (unsigned long)GetLastError());
        return VINE_ERR_IO;
    }
    return VINE_OK;
}

int vine_plat_load_dll(const char *path, uint64_t *out_base)
{
    if (!out_base) {
        vine_set_error("invalid out_base");
        return VINE_ERR_INVALID;
    }

    if (!path || !*path) {
        wchar_t cached[MAX_PATH];
        int rc = materialize_embedded_dll(cached);
        if (rc != VINE_OK)
            return rc;
        HMODULE mod = LoadLibraryW(cached);
        if (!mod) {
            vine_set_error("LoadLibraryW failed for embedded CDM (error %lu)",
                           (unsigned long)GetLastError());
            return VINE_ERR_LOAD;
        }
        *out_base = (uint64_t)(uintptr_t)mod;
        return VINE_OK;
    }

    int wlen = MultiByteToWideChar(CP_UTF8, 0, path, -1, NULL, 0);
    if (wlen <= 0) {
        vine_set_error("invalid UTF-8 dll path");
        return VINE_ERR_INVALID;
    }
    wchar_t *wpath = (wchar_t *)malloc((size_t)wlen * sizeof(wchar_t));
    if (!wpath)
        return VINE_ERR_NOMEM;
    MultiByteToWideChar(CP_UTF8, 0, path, -1, wpath, wlen);

    DWORD flen = GetFullPathNameW(wpath, 0, NULL, NULL);
    wchar_t *full = NULL;
    const wchar_t *load_target = wpath;
    if (flen > 0) {
        full = (wchar_t *)malloc(((size_t)flen + 1) * sizeof(wchar_t));
        if (full && GetFullPathNameW(wpath, flen + 1, full, NULL) > 0)
            load_target = full;
    }

    HMODULE mod = LoadLibraryW(load_target);
    DWORD err = mod ? 0 : GetLastError();
    free(full);
    free(wpath);

    if (!mod) {
        vine_set_error("LoadLibraryW failed for %s (error %lu)", path, (unsigned long)err);
        return VINE_ERR_LOAD;
    }
    *out_base = (uint64_t)(uintptr_t)mod;
    return VINE_OK;
}

void *vine_plat_symbol(uint64_t base, const char *name)
{
    if (!base || !name)
        return NULL;
    return (void *)(uintptr_t)GetProcAddress((HMODULE)(uintptr_t)base, name);
}

int vine_plat_protect_rw(uint64_t addr, size_t size)
{
    if (!addr || !size)
        return 0;
    DWORD old = 0;
    return VirtualProtect((LPVOID)(uintptr_t)addr, size, PAGE_READWRITE, &old) ? 1 : 0;
}

static int mbi_is_readable(const MEMORY_BASIC_INFORMATION *mbi)
{
    return mbi->State == MEM_COMMIT &&
           (mbi->Protect & VINE_WIN_READABLE) != 0 &&
           (mbi->Protect & (PAGE_NOACCESS | PAGE_GUARD)) == 0;
}

int vine_plat_readable(uint64_t addr, size_t size)
{
    if (addr < 0x10000ULL || size == 0 || addr + size < addr)
        return 0;
    uint64_t end = addr + size;
    uint64_t cur = addr;
    MEMORY_BASIC_INFORMATION mbi;
    while (cur < end) {
        if (VirtualQuery((LPCVOID)(uintptr_t)cur, &mbi, sizeof mbi) == 0)
            return 0;
        if (!mbi_is_readable(&mbi))
            return 0;
        uint64_t nxt = (uint64_t)(uintptr_t)mbi.BaseAddress + (uint64_t)mbi.RegionSize;
        if (nxt <= cur)
            return 0;
        cur = nxt;
    }
    return 1;
}

int vine_plat_read_safe(uint64_t addr, void *dst, size_t size)
{
    if (addr < 0x10000ULL || !dst || size == 0 || addr + size < addr)
        return 0;
    SIZE_T got = 0;
    if (!ReadProcessMemory(GetCurrentProcess(), (LPCVOID)(uintptr_t)addr, dst, size, &got))
        return 0;
    return got == size ? 1 : 0;
}

size_t vine_plat_regions(int pass, vine_span *out, size_t max_spans)
{
    if (!out || max_spans == 0)
        return 0;
    uint64_t addr = 0x10000ULL;
    const uint64_t limit = 0x00007FFFFFFF0000ULL;
    MEMORY_BASIC_INFORMATION mbi;
    size_t n = 0;

    while (addr < limit) {
        if (VirtualQuery((LPCVOID)(uintptr_t)addr, &mbi, sizeof mbi) == 0)
            break;
        uint64_t base = (uint64_t)(uintptr_t)mbi.BaseAddress;
        uint64_t size = (uint64_t)mbi.RegionSize;
        if (size == 0)
            break;
        if (mbi_is_readable(&mbi)) {
            int is_priv_rw = (mbi.Type == MEM_PRIVATE) &&
                             ((mbi.Protect & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE)) != 0);
            int want = (pass == 0) ? is_priv_rw : !is_priv_rw;
            if (want) {
                uint64_t lo = base;
                uint64_t hi = base + size;
                if (n > 0 && out[n - 1].hi == lo) {
                    out[n - 1].hi = hi;
                } else if (n < max_spans) {
                    out[n].lo = lo;
                    out[n].hi = hi;
                    n++;
                }
            }
        }
        if (base + size <= addr)
            break;
        addr = base + size;
    }
    return n;
}

int vine_plat_init_core_tramp(void)
{
    if (g_core_tramp)
        return VINE_OK;

    static const uint8_t k_tramp[13] = {
        0x48, 0x8B, 0x44, 0x24, 0x30, /* mov rax, [rsp + 0x30] */
        0x4C, 0x8B, 0x5C, 0x24, 0x38, /* mov r11, [rsp + 0x38] */
        0x41, 0xFF, 0xE3              /* jmp r11               */
    };

    void *p = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) {
        vine_set_error("VirtualAlloc for core trampoline failed");
        return VINE_ERR_NOMEM;
    }
    memcpy(p, k_tramp, sizeof k_tramp);
    FlushInstructionCache(GetCurrentProcess(), p, sizeof k_tramp);
    DWORD old = 0;
    if (!VirtualProtect(p, 0x1000, PAGE_EXECUTE_READ, &old)) {
        VirtualFree(p, 0, MEM_RELEASE);
        vine_set_error("VirtualProtect(RX) for core trampoline failed");
        return VINE_ERR_CDM;
    }
    if (InterlockedCompareExchangePointer((PVOID volatile *)&g_core_tramp, p, NULL) != NULL)
        VirtualFree(p, 0, MEM_RELEASE);
    return VINE_OK;
}

void vine_plat_call_core(uint64_t entry,
                         uint64_t a1, uint64_t a2, uint64_t a3,
                         uint64_t a4, uint64_t a5, uint64_t tbl)
{
    vine_core_tramp_fn fn = (vine_core_tramp_fn)(uintptr_t)g_core_tramp;
    fn(a1, a2, a3, a4, a5, tbl, entry);
}

#endif /* _WIN32 */
