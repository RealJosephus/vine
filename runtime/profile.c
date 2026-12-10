#include "vine_internal.h"
#include <ctype.h>
#include <stdlib.h>
#include <string.h>

static const char k_default_change_list[] =
    "0x1c020*4;0x1c028*4;0x1c080*4;0x1c088*4;"
    "0x1c240*4;0x1c248*4;0x1c250*4;0x1c258*4;"
    "0x1c280*4;0x1c288*4;0x1c290*4;0x1c298*4;"
    "0x1c030;0x1c038;0x1c0d0;0x1c0d8;"
    "0x1c030,0x1c038;0x1c0d0,0x1c0d8";

void vine_profile_default(vine_profile *out)
{
    if (!out)
        return;
    /* Chrome 159 / widevinecdm.dll 4.10.3112.0 (win x64) */
    out->cbc_a_rva   = 0x42BE80u;
    out->ctr_a_rva   = 0x423F50u;
    out->ctr_b_rva   = 0x4F16B0u;
    out->cbc_b_rva   = 0x4F95D0u;
    out->table_size  = 0x232A8u;
    out->flag_off    = 0x232A0u;
    out->perm_off    = 0x222A0u;
    out->node_tables = 0x40u;
    out->change_list = k_default_change_list;
}

static unsigned long parse_hex(const char *p, const char **endp)
{
    while (*p && isspace((unsigned char)*p))
        p++;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X'))
        p += 2;
    char *e = NULL;
    unsigned long v = strtoul(p, &e, 16);
    if (endp)
        *endp = e;
    return v;
}

size_t vine_parse_change_list(const char *spec,
                              uint8_t default_mask,
                              vine_change_step *out,
                              size_t max_steps)
{
    if (!spec || !*spec || !out || max_steps == 0)
        return 0;

    size_t nsteps = 0;
    const char *p = spec;
    while (*p && nsteps < max_steps) {
        while (*p && (isspace((unsigned char)*p) || *p == ';'))
            p++;
        if (!*p)
            break;

        const char *semi = strchr(p, ';');
        const char *end = semi ? semi : p + strlen(p);

        vine_change_step step;
        memset(&step, 0, sizeof step);
        step.mask = default_mask ? default_mask : 0xFFu;

        /* Optional @mask suffix */
        const char *at = memchr(p, '@', (size_t)(end - p));
        const char *offs_end = at ? at : end;
        if (at && at + 1 < end)
            step.mask = (uint8_t)parse_hex(at + 1, NULL);

        const char *cur = p;
        while (cur < offs_end && step.n_words < VINE_MAX_CHANGE_WORDS) {
            while (cur < offs_end && (isspace((unsigned char)*cur) || *cur == ','))
                cur++;
            if (cur >= offs_end)
                break;
            const char *next = NULL;
            uint32_t off = (uint32_t)parse_hex(cur, &next);
            if (next == cur)
                break;
            uint32_t width = 1;
            cur = next;
            while (cur < offs_end && isspace((unsigned char)*cur))
                cur++;
            if (cur < offs_end && *cur == '*') {
                cur++;
                width = (uint32_t)parse_hex(cur, &next);
                if (!width)
                    width = 1;
                cur = next;
            }
            step.words[step.n_words].off = off;
            step.words[step.n_words].width = width;
            step.n_words++;
            while (cur < offs_end && *cur != ',')
                cur++;
        }

        if (step.n_words > 0)
            out[nsteps++] = step;

        p = semi ? semi + 1 : end;
    }
    return nsteps;
}
