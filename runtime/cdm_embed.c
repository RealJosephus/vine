#include "vine_internal.h"

#if defined(VINE_EMBED_CDM) && defined(_MSC_VER)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

int vine_embedded_cdm(const uint8_t **out_data, size_t *out_size)
{
    HMODULE self_mod = NULL;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            (LPCWSTR)(uintptr_t)&vine_embedded_cdm,
                            &self_mod)) {
        return 0;
    }
    HRSRC res = FindResourceW(self_mod, MAKEINTRESOURCEW(101), RT_RCDATA);
    if (!res)
        return 0;
    DWORD sz = SizeofResource(self_mod, res);
    HGLOBAL hg = LoadResource(self_mod, res);
    if (!hg || sz == 0)
        return 0;
    const void *ptr = LockResource(hg);
    if (!ptr)
        return 0;
    if (out_data)
        *out_data = (const uint8_t *)ptr;
    if (out_size)
        *out_size = (size_t)sz;
    return 1;
}

#elif defined(VINE_EMBED_CDM)

extern const uint8_t  vine_embedded_cdm_data[];
extern const uint64_t vine_embedded_cdm_size;

int vine_embedded_cdm(const uint8_t **out_data, size_t *out_size)
{
    if (vine_embedded_cdm_size == 0)
        return 0;
    if (out_data)
        *out_data = vine_embedded_cdm_data;
    if (out_size)
        *out_size = (size_t)vine_embedded_cdm_size;
    return 1;
}

#else

int vine_embedded_cdm(const uint8_t **out_data, size_t *out_size)
{
    if (out_data)
        *out_data = NULL;
    if (out_size)
        *out_size = 0;
    return 0;
}

#endif
