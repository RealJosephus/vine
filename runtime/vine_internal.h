#ifndef VINE_INTERNAL_H
#define VINE_INTERNAL_H

#include "vine.h"

#if defined(_WIN32)
  #define VINE_MSA
#else
  #define VINE_MSA __attribute__((ms_abi))
#endif

typedef struct {
    uint64_t lo;
    uint64_t hi;
} vine_span;

/* Thread-local error state */
void vine_set_error(const char *fmt, ...);

/* Time helpers */
uint64_t vine_now_ms(void);
double   vine_wall_time(void);
void     vine_sleep_ms(uint32_t ms);

/* Embedded CDM image (cdm_embed.c / cdm_embed.S / cdm_embed.rc) */
int         vine_embedded_cdm(const uint8_t **out_data, size_t *out_size);

/* Platform PE / DLL / VM backend (pe_linux.c or pe_win32.c) */
const char *vine_plat_host_name(void);
int         vine_plat_load_dll(const char *path, uint64_t *out_base);
void       *vine_plat_symbol(uint64_t base, const char *name);
int         vine_plat_protect_rw(uint64_t addr, size_t size);
int         vine_plat_read_safe(uint64_t addr, void *dst, size_t size);
int         vine_plat_readable(uint64_t addr, size_t size);
size_t      vine_plat_regions(int pass, vine_span *out, size_t max_spans);

int         vine_plat_init_core_tramp(void);
void        vine_plat_call_core(uint64_t entry,
                                uint64_t a1, uint64_t a2, uint64_t a3,
                                uint64_t a4, uint64_t a5, uint64_t tbl);

/* Internal AES-128 helpers */
extern const uint8_t vine_aes_sbox[256];
extern const uint8_t vine_aes_inv_sbox[256];

void vine_aes_expand(const uint8_t key[16], uint8_t round_keys[176]);
void vine_aes_encrypt_expanded(const uint8_t round_keys[176],
                               const uint8_t in[16],
                               uint8_t out[16]);

/* Profile & change-list parsing */
#define VINE_MAX_CHANGE_WORDS 8
#define VINE_MAX_CHANGE_STEPS 64

typedef struct {
    uint32_t off;
    uint32_t width;
} vine_change_word;

typedef struct {
    vine_change_word words[VINE_MAX_CHANGE_WORDS];
    uint32_t         n_words;
    uint8_t          mask;
} vine_change_step;

size_t vine_parse_change_list(const char *spec,
                              uint8_t default_mask,
                              vine_change_step *out,
                              size_t max_steps);

/* Internal CDM accessors */
const vine_profile *vine_cdm_get_profile(const vine_cdm *cdm);

/* Core extraction entry point implemented in extract.c */
int vine_extract_key_impl(uint64_t cdm_base,
                          const vine_profile *profile,
                          const uint8_t kid[16],
                          uint32_t key_status,
                          const uint8_t *sample,
                          size_t sample_len,
                          const vine_extract_opts *opts,
                          vine_key *out_key);

#endif /* VINE_INTERNAL_H */
