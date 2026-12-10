#include "vine_internal.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* ----------------------------------------------------- deterministic PRNG */

static void prng_block(uint64_t *state, uint8_t out[16])
{
    uint64_t s = *state;
    for (int k = 0; k < 16; k++) {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        out[k] = (uint8_t)((s >> 24) & 0xFFu);
    }
    *state = s;
}

/* ----------------------------------------------------- KID node locator */

typedef struct {
    uint64_t addr;
    int      slot;
} table_slot;

static int table_ok(uint64_t addr, const vine_profile *prof)
{
    if (addr < 0x10000ULL || (addr & 7ULL) != 0)
        return 0;
    if (!vine_plat_readable(addr, prof->table_size))
        return 0;
    uint8_t flag = 0xff;
    if (!vine_plat_read_safe(addr + prof->flag_off, &flag, 1))
        return 0;
    return flag <= 1u;
}

static int tables_at(uint64_t node, const vine_profile *prof,
                     table_slot out[8], int *out_count)
{
    if (node < 0x10000ULL || (node & 7ULL) != 0)
        return 0;
    uint64_t ptrs[8];
    if (!vine_plat_read_safe(node + prof->node_tables, ptrs, sizeof ptrs))
        return 0;

    int n = 0;
    for (int slot = 0; slot < 8; slot++) {
        uint64_t ptr = ptrs[slot];
        if (!ptr)
            continue;
        for (int k = 0; k < n; k++) {
            if (out[k].addr == ptr)
                return 0;
        }
        if (!table_ok(ptr, prof))
            return 0;
        out[n].addr = ptr;
        out[n].slot = slot;
        n++;
    }
    if (n < 2)
        return 0;
    *out_count = n;
    return 1;
}

static int locate_kid(const uint8_t kid[16], const vine_profile *prof,
                      uint64_t *out_node, table_slot out_tables[8], int *out_ntables)
{
    enum { CHUNK_SIZE = 256 * 1024, MAX_SPANS = 8192 };
    uint8_t *buf = (uint8_t *)malloc(CHUNK_SIZE);
    vine_span *spans = (vine_span *)malloc(MAX_SPANS * sizeof(vine_span));
    if (!buf || !spans) {
        free(buf);
        free(spans);
        vine_set_error("out of memory in locate_kid");
        return VINE_ERR_NOMEM;
    }

    static const uint64_t k_deltas[3] = { 0x80u, 0x20u, 0x98u };

    for (int pass = 0; pass < 2; pass++) {
        size_t nspans = vine_plat_regions(pass, spans, MAX_SPANS);
        for (size_t s = 0; s < nspans; s++) {
            uint64_t lo = spans[s].lo;
            uint64_t hi = spans[s].hi;
            uint64_t cur = lo;
            while (cur < hi) {
                size_t len = (hi - cur > CHUNK_SIZE) ? CHUNK_SIZE : (size_t)(hi - cur);
                if (len < 16)
                    break;
                if (vine_plat_read_safe(cur, buf, len)) {
                    size_t pos = 0;
                    while (pos + 16 <= len) {
                        const uint8_t *hit = (const uint8_t *)memchr(buf + pos, kid[0], len - 15 - pos);
                        if (!hit)
                            break;
                        size_t off = (size_t)(hit - buf);
                        if (memcmp(hit + 1, kid + 1, 15) == 0) {
                            uint64_t here = cur + off;
                            for (int d = 0; d < 3; d++) {
                                if (here >= k_deltas[d]) {
                                    uint64_t cand = here - k_deltas[d];
                                    if (tables_at(cand, prof, out_tables, out_ntables)) {
                                        *out_node = cand;
                                        free(buf);
                                        free(spans);
                                        return VINE_OK;
                                    }
                                }
                            }
                        }
                        pos = off + 1;
                    }
                }
                if (cur + len >= hi)
                    break;
                cur += len - 15; /* overlap across chunk boundary */
            }
        }
    }

    free(buf);
    free(spans);
    vine_set_error("KID node not found in memory");
    return VINE_ERR_NOT_FOUND;
}

/* ----------------------------------------------------- core pair finder */

typedef struct {
    uint64_t entry;
    uint64_t table;
    int      is_ctr;
    uint32_t calls;
} core_pair;

static int find_core_pair(uint64_t cdm_base, const vine_profile *prof,
                          const table_slot tables[8], int ntables,
                          core_pair *out)
{
    /* Order CTR cores first so we can exit immediately on the first valid CTR pair. */
    const struct { uint32_t rva; int is_ctr; } cores[4] = {
        { prof->ctr_a_rva, 1 },
        { prof->ctr_b_rva, 1 },
        { prof->cbc_a_rva, 0 },
        { prof->cbc_b_rva, 0 }
    };

    uint8_t zero[16] = {0};
    uint8_t xs[8][16];
    uint8_t ys[8][16];
    uint8_t chk[16];
    int found = 0;
    uint32_t calls = 0;

    for (int ci = 0; ci < 4; ci++) {
        if (!cores[ci].rva)
            continue;
        uint64_t entry_a = cdm_base + cores[ci].rva;
        for (int ti = 0; ti < ntables; ti++) {
            uint64_t tbl_a = tables[ti].addr;
            uint64_t seed = 0x243F6A8885A308D3ULL
                          ^ ((uint64_t)ci << 40)
                          ^ ((uint64_t)(uint32_t)tables[ti].slot << 16)
                          ^ 0x9E3779B9ULL;
            for (int p = 0; p < 8; p++)
                prng_block(&seed, xs[p]);

            /* Probe 0 first to fast-reject non-matching reverse pairs */
            vine_plat_call_core(entry_a, (uint64_t)(uintptr_t)zero, 16,
                                (uint64_t)(uintptr_t)xs[0], (uint64_t)(uintptr_t)ys[0],
                                tbl_a, tbl_a);
            calls++;
            int y_all_ready = 0;

            for (int cj = 0; cj < 4; cj++) {
                if (!cores[cj].rva)
                    continue;
                uint64_t entry_b = cdm_base + cores[cj].rva;
                for (int tj = 0; tj < ntables; tj++) {
                    uint64_t tbl_b = tables[tj].addr;
                    vine_plat_call_core(entry_b, (uint64_t)(uintptr_t)ys[0], 16,
                                        (uint64_t)(uintptr_t)zero, (uint64_t)(uintptr_t)chk,
                                        tbl_b, tbl_b);
                    calls++;
                    if (memcmp(chk, xs[0], 16) != 0)
                        continue;

                    if (!y_all_ready) {
                        for (int p = 1; p < 8; p++) {
                            vine_plat_call_core(entry_a, (uint64_t)(uintptr_t)zero, 16,
                                                (uint64_t)(uintptr_t)xs[p], (uint64_t)(uintptr_t)ys[p],
                                                tbl_a, tbl_a);
                            calls++;
                        }
                        y_all_ready = 1;
                    }

                    int ok = 1;
                    for (int p = 1; p < 8; p++) {
                        vine_plat_call_core(entry_b, (uint64_t)(uintptr_t)ys[p], 16,
                                            (uint64_t)(uintptr_t)zero, (uint64_t)(uintptr_t)chk,
                                            tbl_b, tbl_b);
                        calls++;
                        if (memcmp(chk, xs[p], 16) != 0) {
                            ok = 0;
                            break;
                        }
                    }
                    if (ok) {
                        if (!found || (cores[ci].is_ctr && !out->is_ctr)) {
                            out->entry = entry_a;
                            out->table = tbl_a;
                            out->is_ctr = cores[ci].is_ctr;
                            found = 1;
                        }
                        if (cores[ci].is_ctr) {
                            out->calls = calls;
                            return VINE_OK;
                        }
                    }
                }
            }
        }
    }

    if (!found) {
        vine_set_error("no round-tripping AES core/table pair found");
        return VINE_ERR_NO_PAIR;
    }
    out->calls = calls;
    return VINE_OK;
}

/* ----------------------------------------------------- fast K10 solver */

typedef struct {
    uint64_t h;
    uint8_t  k;
} fp_entry;

static void sort_fp(fp_entry *a, size_t n)
{
    /* Shellsort with Ciura gaps: tiny, zero overhead, very fast for n <= 256 */
    static const size_t gaps[] = { 132, 57, 23, 10, 4, 1 };
    for (size_t g = 0; g < sizeof(gaps) / sizeof(gaps[0]); g++) {
        size_t gap = gaps[g];
        if (gap >= n)
            continue;
        for (size_t i = gap; i < n; i++) {
            fp_entry tmp = a[i];
            size_t j = i;
            while (j >= gap && a[j - gap].h > tmp.h) {
                a[j] = a[j - gap];
                j -= gap;
            }
            a[j] = tmp;
        }
    }
}

static int popcount16(uint16_t x)
{
    int c = 0;
    while (x) {
        x &= (uint16_t)(x - 1u);
        c++;
    }
    return c;
}

static void solve_group(const uint8_t (*ref)[16],
                        const uint8_t (*flt)[16],
                        const uint16_t *rows,
                        size_t nrows,
                        uint16_t pos_mask,
                        uint8_t *fp_buf, /* size >= 16 * 256 * nrows */
                        uint16_t votes[16][256],
                        uint32_t vote_total[16])
{
    int active[16];
    int npos = 0;
    for (int p = 0; p < 16; p++) {
        if (pos_mask & (1u << p))
            active[npos++] = p;
    }
    if (npos < 2 || nrows == 0)
        return;

    fp_entry sorted[16][256];
    size_t cnt[16];

    for (int ai = 0; ai < npos; ai++) {
        int p = active[ai];
        size_t n = 0;
        uint8_t *base = fp_buf + (size_t)ai * 256u * nrows;
        for (int k = 0; k < 256; k++) {
            uint8_t *dst = base + (size_t)k * nrows;
            uint64_t h = 0xcbf29ce484222325ULL;
            uint8_t nz = 0;
            for (size_t r = 0; r < nrows; r++) {
                uint16_t idx = rows[r];
                uint8_t d = vine_aes_inv_sbox[ref[idx][p] ^ (uint8_t)k]
                          ^ vine_aes_inv_sbox[flt[idx][p] ^ (uint8_t)k];
                dst[r] = d;
                nz |= d;
                h ^= d;
                h *= 0x100000001b3ULL;
            }
            if (nz) {
                sorted[ai][n].h = h;
                sorted[ai][n].k = (uint8_t)k;
                n++;
            }
        }
        sort_fp(sorted[ai], n);
        cnt[ai] = n;
    }

    for (int ai = 0; ai < npos; ai++) {
        int pi = active[ai];
        const uint8_t *base_i = fp_buf + (size_t)ai * 256u * nrows;
        for (int aj = ai + 1; aj < npos; aj++) {
            int pj = active[aj];
            const uint8_t *base_j = fp_buf + (size_t)aj * 256u * nrows;
            size_t a = 0, b = 0;
            int matches = 0;
            uint8_t sol_ki = 0, sol_kj = 0;

            while (a < cnt[ai] && b < cnt[aj]) {
                uint64_t ha = sorted[ai][a].h;
                uint64_t hb = sorted[aj][b].h;
                if (ha < hb) {
                    a++;
                } else if (ha > hb) {
                    b++;
                } else {
                    size_t a_end = a + 1;
                    while (a_end < cnt[ai] && sorted[ai][a_end].h == ha)
                        a_end++;
                    size_t b_end = b + 1;
                    while (b_end < cnt[aj] && sorted[aj][b_end].h == hb)
                        b_end++;
                    for (size_t aa = a; aa < a_end; aa++) {
                        uint8_t ki = sorted[ai][aa].k;
                        const uint8_t *fpi = base_i + (size_t)ki * nrows;
                        for (size_t bb = b; bb < b_end; bb++) {
                            uint8_t kj = sorted[aj][bb].k;
                            const uint8_t *fpj = base_j + (size_t)kj * nrows;
                            if (memcmp(fpi, fpj, nrows) == 0) {
                                sol_ki = ki;
                                sol_kj = kj;
                                matches++;
                                if (matches > 1)
                                    goto pair_done;
                            }
                        }
                    }
                    a = a_end;
                    b = b_end;
                }
            }

        pair_done:
            if (matches == 1) {
                votes[pi][sol_ki]++;
                votes[pj][sol_kj]++;
                vote_total[pi]++;
                vote_total[pj]++;
            }
        }
    }
}

static void xor_table_step(uint64_t table_addr, const vine_change_step *step)
{
    uint8_t *tbl = (uint8_t *)(uintptr_t)table_addr;
    uint8_t mask = step->mask;
    for (uint32_t w = 0; w < step->n_words; w++) {
        uint8_t *p = tbl + step->words[w].off;
        for (uint32_t i = 0; i < step->words[w].width; i++)
            p[i] ^= mask;
    }
}

static void run_core_block(const core_pair *pair, const uint8_t in[16], uint8_t out[16])
{
    static const uint8_t zero[16] = {0};
    if (pair->is_ctr) {
        vine_plat_call_core(pair->entry, (uint64_t)(uintptr_t)zero, 16,
                            (uint64_t)(uintptr_t)in, (uint64_t)(uintptr_t)out,
                            pair->table, pair->table);
    } else {
        vine_plat_call_core(pair->entry, (uint64_t)(uintptr_t)in, 16,
                            (uint64_t)(uintptr_t)zero, (uint64_t)(uintptr_t)out,
                            pair->table, pair->table);
    }
}

static void build_unique_inputs(const uint8_t *sample, size_t sample_len,
                                uint8_t (*inputs)[16], uint32_t count)
{
    uint32_t n = 0;
    if (sample && sample_len >= 16) {
        size_t total = sample_len / 16;
        for (size_t i = 0; i < total && n < count; i++) {
            const uint8_t *blk = sample + i * 16;
            int dup = 0;
            for (uint32_t j = 0; j < n; j++) {
                if (memcmp(inputs[j], blk, 16) == 0) {
                    dup = 1;
                    break;
                }
            }
            if (!dup) {
                memcpy(inputs[n], blk, 16);
                n++;
            }
        }
    }
    uint64_t seed = 0x9E3779B97F4A7C15ULL;
    while (n < count) {
        uint8_t blk[16];
        prng_block(&seed, blk);
        int dup = 0;
        for (uint32_t j = 0; j < n; j++) {
            if (memcmp(inputs[j], blk, 16) == 0) {
                dup = 1;
                break;
            }
        }
        if (!dup) {
            memcpy(inputs[n], blk, 16);
            n++;
        }
    }
}

static int try_verify_votes(const uint16_t votes[16][256],
                            const uint32_t vote_total[16],
                            uint32_t min_votes,
                            const uint8_t (*inputs)[16],
                            const uint8_t (*ref)[16],
                            uint32_t nblocks,
                            uint8_t out_k10[16],
                            uint8_t out_key[16],
                            uint32_t *out_ok,
                            uint32_t *out_bad,
                            uint32_t *out_votes)
{
    uint32_t total_v = 0;
    for (int p = 0; p < 16; p++) {
        if (vote_total[p] < min_votes)
            return 0;
        total_v += vote_total[p];
        uint16_t best_c = 0;
        uint8_t best_k = 0;
        for (int k = 0; k < 256; k++) {
            if (votes[p][k] > best_c) {
                best_c = votes[p][k];
                best_k = (uint8_t)k;
            }
        }
        out_k10[p] = best_k;
    }

    vine_aes_invert_schedule(out_k10, out_key);
    uint8_t rk[176];
    vine_aes_expand(out_key, rk);

    uint32_t ok = 0, bad = 0;
    uint8_t ct[16];
    for (uint32_t b = 0; b < nblocks; b++) {
        vine_aes_encrypt_expanded(rk, inputs[b], ct);
        if (memcmp(ct, ref[b], 16) == 0)
            ok++;
        else
            bad++;
    }
    *out_ok = ok;
    *out_bad = bad;
    *out_votes = total_v;
    return (bad == 0 && ok == nblocks) ? 1 : 0;
}

typedef struct {
    uint16_t mask;
    int      pop;
    uint16_t count;
} mask_group;

int vine_extract_key_impl(uint64_t cdm_base,
                          const vine_profile *profile,
                          const uint8_t kid[16],
                          uint32_t key_status,
                          const uint8_t *sample,
                          size_t sample_len,
                          const vine_extract_opts *opts,
                          vine_key *out_key)
{
    uint64_t node = 0;
    table_slot tables[8];
    int ntables = 0;
    int rc = locate_kid(kid, profile, &node, tables, &ntables);
    if (rc != VINE_OK)
        return rc;

    core_pair pair;
    memset(&pair, 0, sizeof pair);
    rc = find_core_pair(cdm_base, profile, tables, ntables, &pair);
    if (rc != VINE_OK)
        return rc;

    vine_plat_protect_rw(pair.table, profile->table_size);

    const char *cl = (opts && opts->change_list && *opts->change_list)
                     ? opts->change_list : profile->change_list;
    uint8_t def_mask = (opts && opts->mask) ? opts->mask : 0xFFu;
    vine_change_step steps[VINE_MAX_CHANGE_STEPS];
    size_t nsteps = vine_parse_change_list(cl, def_mask, steps, VINE_MAX_CHANGE_STEPS);
    if (nsteps == 0) {
        vine_set_error("empty change list");
        return VINE_ERR_INVALID;
    }

    uint32_t phases[3];
    int nphases = 0;
    if (opts && opts->blocks > 0) {
        uint32_t b = opts->blocks;
        if (b < 8u) b = 8u;
        if (b > 1024u) b = 1024u;
        phases[nphases++] = b;
    } else {
        phases[0] = 24u;
        phases[1] = 64u;
        phases[2] = 256u;
        nphases = 3;
    }
    uint32_t max_blocks = phases[nphases - 1];
    uint32_t min_votes = (opts && opts->min_votes > 0) ? opts->min_votes : 1u;

    uint8_t (*inputs)[16] = (uint8_t (*)[16])malloc(max_blocks * 16u);
    uint8_t (*ref)[16]    = (uint8_t (*)[16])malloc(max_blocks * 16u);
    uint8_t (*flt)[16]    = (uint8_t (*)[16])malloc(max_blocks * 16u);
    uint16_t *diff_masks  = (uint16_t *)malloc(max_blocks * sizeof(uint16_t));
    uint16_t *group_rows  = (uint16_t *)malloc(max_blocks * sizeof(uint16_t));
    mask_group *groups    = (mask_group *)malloc(max_blocks * sizeof(mask_group));
    uint8_t *fp_buf       = (uint8_t *)malloc(16u * 256u * max_blocks);

    if (!inputs || !ref || !flt || !diff_masks || !group_rows || !groups || !fp_buf) {
        free(inputs); free(ref); free(flt); free(diff_masks);
        free(group_rows); free(groups); free(fp_buf);
        vine_set_error("out of memory in extract");
        return VINE_ERR_NOMEM;
    }

    build_unique_inputs(sample, sample_len, inputs, max_blocks);

    uint32_t total_calls = pair.calls;
    uint32_t ref_ready = 0;
    int solved = 0;

    for (int ph = 0; ph < nphases && !solved; ph++) {
        uint32_t nblocks = phases[ph];
        while (ref_ready < nblocks) {
            run_core_block(&pair, inputs[ref_ready], ref[ref_ready]);
            total_calls++;
            ref_ready++;
        }

        uint16_t votes[16][256];
        uint32_t vote_total[16];
        memset(votes, 0, sizeof votes);
        memset(vote_total, 0, sizeof vote_total);

        for (size_t s = 0; s < nsteps; s++) {
            int in_bounds = 1;
            for (uint32_t w = 0; w < steps[s].n_words; w++) {
                if ((uint64_t)steps[s].words[w].off + steps[s].words[w].width > profile->table_size) {
                    in_bounds = 0;
                    break;
                }
            }
            if (!in_bounds)
                continue;

            xor_table_step(pair.table, &steps[s]);
            for (uint32_t b = 0; b < nblocks; b++) {
                run_core_block(&pair, inputs[b], flt[b]);
                total_calls++;
                uint16_t dm = 0;
                for (int p = 0; p < 16; p++) {
                    if (flt[b][p] != ref[b][p])
                        dm |= (uint16_t)(1u << p);
                }
                diff_masks[b] = dm;
            }
            xor_table_step(pair.table, &steps[s]); /* always restore immediately */

            /* Group blocks by diff_mask (only masks with >= 2 changed positions) */
            uint32_t ngroups = 0;
            for (uint32_t b = 0; b < nblocks; b++) {
                uint16_t dm = diff_masks[b];
                int pop = popcount16(dm);
                if (pop < 2)
                    continue;
                uint32_t g = 0;
                for (; g < ngroups; g++) {
                    if (groups[g].mask == dm) {
                        groups[g].count++;
                        break;
                    }
                }
                if (g == ngroups) {
                    groups[ngroups].mask = dm;
                    groups[ngroups].pop = pop;
                    groups[ngroups].count = 1;
                    ngroups++;
                }
            }

            /* Sort groups by descending popcount, then descending row count */
            for (uint32_t i = 1; i < ngroups; i++) {
                mask_group key = groups[i];
                uint32_t j = i;
                while (j > 0 && (groups[j - 1].pop < key.pop ||
                       (groups[j - 1].pop == key.pop && groups[j - 1].count < key.count))) {
                    groups[j] = groups[j - 1];
                    j--;
                }
                groups[j] = key;
            }

            for (uint32_t g = 0; g < ngroups; g++) {
                uint16_t dm = groups[g].mask;
                size_t nrows = 0;
                for (uint32_t b = 0; b < nblocks; b++) {
                    if (diff_masks[b] == dm)
                        group_rows[nrows++] = (uint16_t)b;
                }
                solve_group((const uint8_t (*)[16])ref,
                            (const uint8_t (*)[16])flt,
                            group_rows, nrows, dm, fp_buf, votes, vote_total);
            }

            uint8_t k10[16], key[16];
            uint32_t vok = 0, vbad = 0, tv = 0;
            if (try_verify_votes(votes, vote_total, min_votes,
                                 (const uint8_t (*)[16])inputs,
                                 (const uint8_t (*)[16])ref,
                                 nblocks, k10, key, &vok, &vbad, &tv)) {
                memset(out_key, 0, sizeof *out_key);
                memcpy(out_key->kid, kid, 16);
                memcpy(out_key->key, key, 16);
                memcpy(out_key->k10, k10, 16);
                out_key->key_status = key_status;
                out_key->verify_ok = vok;
                out_key->verify_bad = vbad;
                out_key->core_calls = total_calls;
                out_key->steps_used = (uint32_t)(s + 1);
                out_key->blocks_used = nblocks;
                out_key->votes = tv;
                solved = 1;
                break;
            }
        }
    }

    free(inputs); free(ref); free(flt); free(diff_masks);
    free(group_rows); free(groups); free(fp_buf);

    if (!solved) {
        vine_set_error("could not recover and verify AES-128 key from CDM tables");
        return VINE_ERR_SOLVE;
    }
    return VINE_OK;
}
