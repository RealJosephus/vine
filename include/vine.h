#ifndef VINE_H
#define VINE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32)
  #if defined(VINE_BUILDING_SHARED)
    #define VINE_API __declspec(dllexport)
  #elif defined(VINE_STATIC)
    #define VINE_API
  #else
    #define VINE_API __declspec(dllimport)
  #endif
#else
  #if defined(VINE_BUILDING_SHARED)
    #define VINE_API __attribute__((visibility("default")))
  #else
    #define VINE_API
  #endif
#endif

#define VINE_VERSION_MAJOR 2
#define VINE_VERSION_MINOR 0
#define VINE_VERSION_PATCH 0

typedef enum vine_status {
    VINE_OK              =  0,
    VINE_ERR_INVALID     = -1,
    VINE_ERR_NOMEM       = -2,
    VINE_ERR_LOAD        = -3,
    VINE_ERR_SYMBOL      = -4,
    VINE_ERR_CDM         = -5,
    VINE_ERR_TIMEOUT     = -6,
    VINE_ERR_REJECTED    = -7,
    VINE_ERR_NOT_FOUND   = -8,
    VINE_ERR_NO_PAIR     = -9,
    VINE_ERR_SOLVE       = -10,
    VINE_ERR_VERIFY      = -11,
    VINE_ERR_UNSUPPORTED = -12,
    VINE_ERR_IO          = -13
} vine_status;

typedef struct vine_cdm vine_cdm;
typedef struct vine_session vine_session;

typedef struct vine_profile {
    uint32_t    cbc_a_rva;
    uint32_t    ctr_a_rva;
    uint32_t    ctr_b_rva;
    uint32_t    cbc_b_rva;
    uint32_t    table_size;
    uint32_t    flag_off;
    uint32_t    perm_off;
    uint32_t    node_tables;
    const char *change_list; /* NULL = built-in default */
} vine_profile;

typedef struct vine_extract_opts {
    uint32_t    blocks;      /* 0 = adaptive (24 -> 64 -> 256) */
    uint32_t    min_votes;   /* 0 = verify-driven (stop on first verified key) */
    uint8_t     mask;        /* 0 = default (0xFF) */
    uint8_t     _pad[3];
    const char *change_list; /* NULL = profile's change_list */
} vine_extract_opts;

typedef struct vine_key {
    uint8_t  kid[16];
    uint8_t  key[16];
    uint8_t  k10[16];
    uint32_t key_status;
    uint32_t verify_ok;
    uint32_t verify_bad;
    uint32_t core_calls;
    uint32_t steps_used;
    uint32_t blocks_used;
    uint32_t votes;
} vine_key;

typedef struct vine_key_info {
    uint8_t  kid[16];
    uint32_t status;
    uint32_t system_code;
} vine_key_info;

/* Diagnostics & helpers */
VINE_API const char *vine_host_name(void);
VINE_API const char *vine_last_error(void);
VINE_API int         vine_has_embedded_cdm(void);
VINE_API void        vine_profile_default(vine_profile *out);
VINE_API void        vine_free(void *ptr);

/* CDM instance lifecycle (dll_path == NULL uses embedded CDM) */
VINE_API int         vine_open(const char *dll_path,
                               const vine_profile *profile,
                               vine_cdm **out);
VINE_API void        vine_close(vine_cdm *cdm);
VINE_API const char *vine_cdm_version(const vine_cdm *cdm);
VINE_API uint64_t    vine_cdm_base(const vine_cdm *cdm);
VINE_API int         vine_cdm_has_export(const vine_cdm *cdm, const char *name);

/* Session lifecycle */
VINE_API int         vine_session_open(vine_cdm *cdm, vine_session **out);
VINE_API void        vine_session_close(vine_session *session);

VINE_API int         vine_session_challenge(vine_session *session,
                                            const uint8_t *pssh,
                                            size_t pssh_len,
                                            uint32_t timeout_ms,
                                            uint8_t **out_challenge,
                                            size_t *out_len);

VINE_API int         vine_session_update(vine_session *session,
                                         const uint8_t *license,
                                         size_t license_len,
                                         uint32_t timeout_ms);

VINE_API size_t      vine_session_key_count(const vine_session *session);
VINE_API int         vine_session_key_info(const vine_session *session,
                                           size_t index,
                                           vine_key_info *out);

VINE_API int         vine_session_extract_key(vine_session *session,
                                              const uint8_t *kid,
                                              const uint8_t *sample,
                                              size_t sample_len,
                                              const vine_extract_opts *opts,
                                              vine_key *out_key);

/* Standalone AES-128 & PSSH primitives (no CDM required) */
VINE_API void        vine_aes_encrypt_block(const uint8_t key[16],
                                            const uint8_t in[16],
                                            uint8_t out[16]);
VINE_API void        vine_aes_k10(const uint8_t key[16], uint8_t out_k10[16]);
VINE_API void        vine_aes_invert_schedule(const uint8_t k10[16],
                                              uint8_t out_key[16]);
VINE_API int         vine_aes_self_test(void);

VINE_API int         vine_pssh_build(const uint8_t kid[16],
                                     const uint8_t *extra,
                                     size_t extra_len,
                                     uint8_t *out,
                                     size_t out_cap,
                                     size_t *out_len);
VINE_API int         vine_pssh_parse_kids(const uint8_t *pssh,
                                          size_t pssh_len,
                                          uint8_t (*out_kids)[16],
                                          size_t max_kids,
                                          size_t *out_count);

#ifdef __cplusplus
}
#endif

#endif /* VINE_H */
