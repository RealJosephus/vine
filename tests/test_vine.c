#include "vine.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures;

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        g_failures++; \
    } \
} while (0)

static void test_aes(void)
{
    CHECK(vine_aes_self_test() == 1);

    /* Additional deterministic round-trip checks */
    uint64_t s = 0x20241210ULL;
    for (int t = 0; t < 64; t++) {
        uint8_t key[16], k10[16], back[16];
        for (int i = 0; i < 16; i++) {
            s ^= s << 13; s ^= s >> 7; s ^= s << 17;
            key[i] = (uint8_t)(s >> 24);
        }
        vine_aes_k10(key, k10);
        vine_aes_invert_schedule(k10, back);
        CHECK(memcmp(key, back, 16) == 0);
    }
}

static void test_pssh(void)
{
    static const uint8_t kid[16] = {
        0x30, 0x2f, 0x80, 0xdd, 0x41, 0x1e, 0x48, 0x86,
        0xbc, 0xa5, 0xbb, 0x1f, 0x80, 0x18, 0xa0, 0x24
    };
    uint8_t box[128];
    size_t len = 0;
    CHECK(vine_pssh_build(kid, NULL, 0, box, sizeof box, &len) == VINE_OK);
    CHECK(len == 72);
    CHECK(memcmp(box + 4, "pssh", 4) == 0);

    uint8_t kids[4][16];
    size_t count = 0;
    CHECK(vine_pssh_parse_kids(box, len, kids, 4, &count) == VINE_OK);
    CHECK(count == 1);
    CHECK(memcmp(kids[0], kid, 16) == 0);

    /* Standard v0 PSSH box (like axinom vector) */
    static const uint8_t v0_pssh[] = {
        0x00, 0x00, 0x00, 0x34, 'p', 's', 's', 'h',
        0x00, 0x00, 0x00, 0x00,
        0xed, 0xef, 0x8b, 0xa9, 0x79, 0xd6, 0x4a, 0xce,
        0xa3, 0xc8, 0x27, 0xdc, 0xd5, 0x1d, 0x21, 0xed,
        0x00, 0x00, 0x00, 0x14,
        0x08, 0x01, 0x12, 0x10,
        0x30, 0x2f, 0x80, 0xdd, 0x41, 0x1e, 0x48, 0x86,
        0xbc, 0xa5, 0xbb, 0x1f, 0x80, 0x18, 0xa0, 0x24
    };
    count = 0;
    CHECK(vine_pssh_parse_kids(v0_pssh, sizeof v0_pssh, kids, 4, &count) == VINE_OK);
    CHECK(count == 1);
    CHECK(memcmp(kids[0], kid, 16) == 0);

    /* Reject garbage */
    uint8_t bad[32] = {0};
    CHECK(vine_pssh_parse_kids(bad, sizeof bad, kids, 4, &count) != VINE_OK);
}

static void test_profile_and_host(void)
{
    vine_profile p;
    vine_profile_default(&p);
    CHECK(p.ctr_a_rva == 0x423F50u);
    CHECK(p.table_size == 0x232A8u);
    CHECK(p.change_list != NULL && p.change_list[0] != '\0');
    CHECK(vine_host_name() != NULL && vine_host_name()[0] != '\0');
}

static void test_live_cdm(const char *dll_path)
{
    vine_cdm *cdm = NULL;
    int rc = vine_open(dll_path, NULL, &cdm);
    CHECK(rc == VINE_OK);
    if (rc != VINE_OK) {
        fprintf(stderr, "vine_open failed: %s\n", vine_last_error());
        return;
    }
    CHECK(vine_cdm_base(cdm) != 0);
    CHECK(vine_cdm_version(cdm)[0] != '\0');
    CHECK(vine_cdm_has_export(cdm, "CreateCdmInstance") == 1);

    /* Test challenge generation with v1 PSSH built by vine_pssh_build */
    static const uint8_t kid[16] = {
        0x30, 0x2f, 0x80, 0xdd, 0x41, 0x1e, 0x48, 0x86,
        0xbc, 0xa5, 0xbb, 0x1f, 0x80, 0x18, 0xa0, 0x24
    };
    uint8_t pssh[128];
    size_t pssh_len = 0;
    CHECK(vine_pssh_build(kid, NULL, 0, pssh, sizeof pssh, &pssh_len) == VINE_OK);

    vine_session *sess = NULL;
    CHECK(vine_session_open(cdm, &sess) == VINE_OK);
    uint8_t *chal = NULL;
    size_t chal_len = 0;
    rc = vine_session_challenge(sess, pssh, pssh_len, 30000u, &chal, &chal_len);
    CHECK(rc == VINE_OK);
    CHECK(chal != NULL && chal_len > 100);
    printf("[test_vine] host=%s version=%s challenge=%zuB\n",
           vine_host_name(), vine_cdm_version(cdm), chal_len);
    vine_free(chal);
    vine_session_close(sess);
    vine_close(cdm);
}

int main(int argc, char **argv)
{
    test_aes();
    test_pssh();
    test_profile_and_host();

    const char *dll = NULL;
    int skip_cdm = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--dll") == 0 && i + 1 < argc)
            dll = argv[++i];
        else if (strcmp(argv[i], "--no-cdm") == 0)
            skip_cdm = 1;
    }
    if (!skip_cdm && (dll || vine_has_embedded_cdm()))
        test_live_cdm(dll);

    if (g_failures == 0) {
        printf("[test_vine] all checks passed\n");
        return 0;
    }
    fprintf(stderr, "[test_vine] %d failures\n", g_failures);
    return 1;
}
