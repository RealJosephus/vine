#include "vine.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#if defined(_WIN32)
  #define WIN32_LEAN_AND_MEAN
  #include <windows.h>
  #include <direct.h>
  static uint64_t cli_now_ms(void) { return (uint64_t)GetTickCount64(); }
  static void cli_sleep_ms(uint32_t ms) { Sleep(ms); }
  static void cli_mkdir(const char *p) { _mkdir(p); }
#else
  #include <time.h>
  #include <unistd.h>
  static uint64_t cli_now_ms(void)
  {
      struct timespec ts;
      clock_gettime(CLOCK_MONOTONIC, &ts);
      return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
  }
  static void cli_sleep_ms(uint32_t ms)
  {
      struct timespec req;
      req.tv_sec = (time_t)(ms / 1000u);
      req.tv_nsec = (long)(ms % 1000u) * 1000000L;
      nanosleep(&req, NULL);
  }
  static void cli_mkdir(const char *p) { mkdir(p, 0755); }
#endif

static int hex_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static uint8_t *parse_hex(const char *s, size_t *out_len)
{
    size_t n = strlen(s);
    uint8_t *buf = (uint8_t *)malloc(n / 2 + 1);
    if (!buf)
        return NULL;
    size_t k = 0;
    int hi = -1;
    for (size_t i = 0; i < n; i++) {
        if (isspace((unsigned char)s[i]) || s[i] == '-' || s[i] == ':')
            continue;
        int v = hex_val(s[i]);
        if (v < 0) {
            free(buf);
            return NULL;
        }
        if (hi < 0) {
            hi = v;
        } else {
            buf[k++] = (uint8_t)((hi << 4) | v);
            hi = -1;
        }
    }
    if (hi >= 0) {
        free(buf);
        return NULL;
    }
    *out_len = k;
    return buf;
}

static void to_hex(const uint8_t *in, size_t len, char *out)
{
    static const char k_hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2]     = k_hex[in[i] >> 4];
        out[i * 2 + 1] = k_hex[in[i] & 0x0f];
    }
    out[len * 2] = '\0';
}

static uint8_t *read_file_all(const char *path, size_t *out_len)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return NULL;
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    long sz = ftell(f);
    if (sz < 0) {
        fclose(f);
        return NULL;
    }
    rewind(f);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz + 1);
    if (!buf) {
        fclose(f);
        return NULL;
    }
    size_t got = sz > 0 ? fread(buf, 1, (size_t)sz, f) : 0;
    fclose(f);
    if (got != (size_t)sz) {
        free(buf);
        return NULL;
    }
    buf[got] = 0;
    *out_len = got;
    return buf;
}

static int write_file_atomic(const char *path, const uint8_t *data, size_t len)
{
    size_t plen = strlen(path);
    char *tmp = (char *)malloc(plen + 8);
    if (!tmp)
        return -1;
    snprintf(tmp, plen + 8, "%s.tmp", path);

    FILE *f = fopen(tmp, "wb");
    if (!f) {
        free(tmp);
        return -1;
    }
    size_t wrote = len ? fwrite(data, 1, len, f) : 0;
    int close_rc = fclose(f);
    if (wrote != len || close_rc != 0) {
        remove(tmp);
        free(tmp);
        return -1;
    }
#if defined(_WIN32)
    remove(path);
#endif
    int rc = rename(tmp, path);
    if (rc != 0)
        remove(tmp);
    free(tmp);
    return rc;
}

static void ensure_parent_dir(const char *path)
{
    char buf[1024];
    snprintf(buf, sizeof buf, "%s", path);
    for (char *p = buf + 1; *p; p++) {
        if (*p == '/' || *p == '\\') {
            char save = *p;
            *p = '\0';
            cli_mkdir(buf);
            *p = save;
        }
    }
}

static int load_pssh_arg(const char *pssh_hex, const char *pssh_file,
                         const char *kid_hex,
                         uint8_t **out_buf, size_t *out_len)
{
    if (pssh_hex) {
        *out_buf = parse_hex(pssh_hex, out_len);
        return (*out_buf && *out_len > 0) ? 0 : -1;
    }
    if (pssh_file) {
        *out_buf = read_file_all(pssh_file, out_len);
        return (*out_buf && *out_len > 0) ? 0 : -1;
    }
    if (kid_hex) {
        size_t klen = 0;
        uint8_t *kid = parse_hex(kid_hex, &klen);
        if (!kid || klen != 16) {
            free(kid);
            return -1;
        }
        uint8_t *box = (uint8_t *)malloc(128);
        size_t blen = 0;
        int rc = box ? vine_pssh_build(kid, NULL, 0, box, 128, &blen) : VINE_ERR_NOMEM;
        free(kid);
        if (rc != VINE_OK) {
            free(box);
            return -1;
        }
        *out_buf = box;
        *out_len = blen;
        return 0;
    }
    return -1;
}

static void usage(void)
{
    fprintf(stderr,
            "usage:\n"
            "  vine info [--dll PATH]\n"
            "  vine aes\n"
            "  vine challenge [--dll PATH] (--pssh-hex HEX | --pssh-file FILE | --kid HEX) [--out FILE] [--timeout MS]\n"
            "  vine extract   [--dll PATH] (--pssh-hex HEX | --pssh-file FILE | --kid HEX)\n"
            "                 --license-file FILE [--request-file FILE] [--sample-file FILE]\n"
            "                 [--expect HEX] [--blocks N] [--out-dir DIR] [--timeout MS]\n");
}

static int cmd_info(int argc, char **argv)
{
    const char *dll = "vendor/widevinecdm.dll";
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--dll") == 0 && i + 1 < argc)
            dll = argv[++i];
    }

    printf("host        : %s\n", vine_host_name());
    vine_cdm *cdm = NULL;
    int rc = vine_open(dll, NULL, &cdm);
    if (rc != VINE_OK) {
        fprintf(stderr, "error       : %s (rc=%d)\n", vine_last_error(), rc);
        return 1;
    }
    printf("cdm version : %s\n", vine_cdm_version(cdm));
    printf("image base  : 0x%llx\n", (unsigned long long)vine_cdm_base(cdm));
    printf("CreateCdmInstance     : %s\n", vine_cdm_has_export(cdm, "CreateCdmInstance") ? "yes" : "no");
    printf("InitializeCdmModule_4 : %s\n", vine_cdm_has_export(cdm, "InitializeCdmModule_4") ? "yes" : "no");
    printf("GetCdmVersion         : %s\n", vine_cdm_has_export(cdm, "GetCdmVersion") ? "yes" : "no");
    vine_close(cdm);
    return 0;
}

static int cmd_aes(void)
{
    int ok = vine_aes_self_test();
    printf("aes self-test: %s\n", ok ? "ok" : "FAILED");
    return ok ? 0 : 1;
}

static int cmd_challenge(int argc, char **argv)
{
    const char *dll = "vendor/widevinecdm.dll";
    const char *pssh_hex = NULL;
    const char *pssh_file = NULL;
    const char *kid_hex = NULL;
    const char *out_path = "out/challenge.bin";
    uint32_t timeout_ms = 30000u;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--dll") == 0 && i + 1 < argc) dll = argv[++i];
        else if (strcmp(argv[i], "--pssh-hex") == 0 && i + 1 < argc) pssh_hex = argv[++i];
        else if (strcmp(argv[i], "--pssh-file") == 0 && i + 1 < argc) pssh_file = argv[++i];
        else if (strcmp(argv[i], "--kid") == 0 && i + 1 < argc) kid_hex = argv[++i];
        else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) out_path = argv[++i];
        else if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) timeout_ms = (uint32_t)strtoul(argv[++i], NULL, 10);
    }

    uint8_t *pssh = NULL;
    size_t pssh_len = 0;
    if (load_pssh_arg(pssh_hex, pssh_file, kid_hex, &pssh, &pssh_len) != 0) {
        fprintf(stderr, "error: specify valid --pssh-hex, --pssh-file, or --kid\n");
        return 2;
    }

    uint64_t t0 = cli_now_ms();
    vine_cdm *cdm = NULL;
    int rc = vine_open(dll, NULL, &cdm);
    if (rc != VINE_OK) {
        fprintf(stderr, "error: vine_open: %s\n", vine_last_error());
        free(pssh);
        return 1;
    }
    vine_session *sess = NULL;
    rc = vine_session_open(cdm, &sess);
    uint8_t *chal = NULL;
    size_t chal_len = 0;
    if (rc == VINE_OK)
        rc = vine_session_challenge(sess, pssh, pssh_len, timeout_ms, &chal, &chal_len);
    free(pssh);

    if (rc != VINE_OK) {
        fprintf(stderr, "error: challenge failed: %s\n", vine_last_error());
        vine_session_close(sess);
        vine_close(cdm);
        return 1;
    }

    ensure_parent_dir(out_path);
    if (write_file_atomic(out_path, chal, chal_len) != 0) {
        fprintf(stderr, "error: cannot write %s\n", out_path);
        vine_free(chal);
        vine_session_close(sess);
        vine_close(cdm);
        return 1;
    }

    printf("challenge   : %zu bytes -> %s (%llu ms)\n",
           chal_len, out_path, (unsigned long long)(cli_now_ms() - t0));
    vine_free(chal);
    vine_session_close(sess);
    vine_close(cdm);
    return 0;
}

static int cmd_extract(int argc, char **argv)
{
    const char *dll = "vendor/widevinecdm.dll";
    const char *pssh_hex = NULL;
    const char *pssh_file = NULL;
    const char *kid_hex = NULL;
    const char *license_file = NULL;
    const char *request_file = NULL;
    const char *sample_file = NULL;
    const char *expect_hex = NULL;
    const char *out_dir = NULL;
    uint32_t blocks = 0;
    uint32_t timeout_ms = 120000u;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--dll") == 0 && i + 1 < argc) dll = argv[++i];
        else if (strcmp(argv[i], "--pssh-hex") == 0 && i + 1 < argc) pssh_hex = argv[++i];
        else if (strcmp(argv[i], "--pssh-file") == 0 && i + 1 < argc) pssh_file = argv[++i];
        else if (strcmp(argv[i], "--kid") == 0 && i + 1 < argc) kid_hex = argv[++i];
        else if (strcmp(argv[i], "--license-file") == 0 && i + 1 < argc) license_file = argv[++i];
        else if (strcmp(argv[i], "--request-file") == 0 && i + 1 < argc) request_file = argv[++i];
        else if (strcmp(argv[i], "--sample-file") == 0 && i + 1 < argc) sample_file = argv[++i];
        else if (strcmp(argv[i], "--expect") == 0 && i + 1 < argc) expect_hex = argv[++i];
        else if (strcmp(argv[i], "--out-dir") == 0 && i + 1 < argc) out_dir = argv[++i];
        else if (strcmp(argv[i], "--blocks") == 0 && i + 1 < argc) blocks = (uint32_t)strtoul(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) timeout_ms = (uint32_t)strtoul(argv[++i], NULL, 10);
    }

    if (!license_file) {
        fprintf(stderr, "error: --license-file is required\n");
        return 2;
    }

    uint8_t *pssh = NULL;
    size_t pssh_len = 0;
    if (load_pssh_arg(pssh_hex, pssh_file, kid_hex, &pssh, &pssh_len) != 0) {
        fprintf(stderr, "error: specify valid --pssh-hex, --pssh-file, or --kid\n");
        return 2;
    }

    uint8_t *sample = NULL;
    size_t sample_len = 0;
    if (sample_file)
        sample = read_file_all(sample_file, &sample_len);

    uint64_t t0 = cli_now_ms();
    vine_cdm *cdm = NULL;
    int rc = vine_open(dll, NULL, &cdm);
    if (rc != VINE_OK) {
        fprintf(stderr, "error: vine_open: %s\n", vine_last_error());
        free(pssh);
        free(sample);
        return 1;
    }

    vine_session *sess = NULL;
    rc = vine_session_open(cdm, &sess);
    uint8_t *chal = NULL;
    size_t chal_len = 0;
    if (rc == VINE_OK)
        rc = vine_session_challenge(sess, pssh, pssh_len, timeout_ms, &chal, &chal_len);
    free(pssh);
    if (rc != VINE_OK) {
        fprintf(stderr, "error: challenge: %s\n", vine_last_error());
        vine_session_close(sess);
        vine_close(cdm);
        free(sample);
        return 1;
    }

    if (request_file) {
        ensure_parent_dir(request_file);
        if (write_file_atomic(request_file, chal, chal_len) != 0) {
            fprintf(stderr, "error: cannot write request file %s\n", request_file);
            vine_free(chal);
            vine_session_close(sess);
            vine_close(cdm);
            free(sample);
            return 1;
        }
    }
    vine_free(chal);

    /* Wait for license response file */
    uint8_t *lic = NULL;
    size_t lic_len = 0;
    uint64_t deadline = cli_now_ms() + timeout_ms;
    while (cli_now_ms() <= deadline) {
        struct stat st;
        if (stat(license_file, &st) == 0 && st.st_size > 0) {
            lic = read_file_all(license_file, &lic_len);
            if (lic && lic_len > 0)
                break;
            free(lic);
            lic = NULL;
        }
        cli_sleep_ms(20u);
    }
    if (!lic) {
        fprintf(stderr, "error: timed out waiting for license file %s\n", license_file);
        vine_session_close(sess);
        vine_close(cdm);
        free(sample);
        return 1;
    }

    rc = vine_session_update(sess, lic, lic_len, timeout_ms);
    free(lic);
    if (rc != VINE_OK) {
        fprintf(stderr, "error: update: %s\n", vine_last_error());
        vine_session_close(sess);
        vine_close(cdm);
        free(sample);
        return 1;
    }

    uint64_t t_ext = cli_now_ms();
    vine_extract_opts opts;
    memset(&opts, 0, sizeof opts);
    opts.blocks = blocks;

    vine_key res;
    rc = vine_session_extract_key(sess, NULL, sample, sample_len, &opts, &res);
    uint64_t ext_ms = cli_now_ms() - t_ext;
    uint64_t tot_ms = cli_now_ms() - t0;
    free(sample);
    vine_session_close(sess);
    vine_close(cdm);

    if (rc != VINE_OK) {
        fprintf(stderr, "error: extract: %s\n", vine_last_error());
        return 1;
    }

    char kid_s[33], key_s[33], k10_s[33];
    to_hex(res.kid, 16, kid_s);
    to_hex(res.key, 16, key_s);
    to_hex(res.k10, 16, k10_s);

    printf("KID:KEY     : %s:%s\n", kid_s, key_s);
    printf("stats       : calls=%u steps=%u blocks=%u verify=%u/%u extract=%llums total=%llums\n",
           res.core_calls, res.steps_used, res.blocks_used,
           res.verify_ok, res.verify_ok + res.verify_bad,
           (unsigned long long)ext_ms, (unsigned long long)tot_ms);

    if (out_dir) {
        char path[1024];
        snprintf(path, sizeof path, "%s/keys.txt", out_dir);
        ensure_parent_dir(path);
        char line[80];
        int n = snprintf(line, sizeof line, "%s:%s\n", kid_s, key_s);
        write_file_atomic(path, (const uint8_t *)line, (size_t)n);

        snprintf(path, sizeof path, "%s/result.json", out_dir);
        char json[1024];
        int jn = snprintf(json, sizeof json,
            "{\n"
            "  \"host\": \"%s\",\n"
            "  \"kidHex\": \"%s\",\n"
            "  \"keyHex\": \"%s\",\n"
            "  \"k10\": \"%s\",\n"
            "  \"verify\": {\"ok\": %u, \"bad\": %u},\n"
            "  \"coreCalls\": %u,\n"
            "  \"stepsUsed\": %u,\n"
            "  \"blocksUsed\": %u,\n"
            "  \"extractMs\": %llu,\n"
            "  \"elapsedMs\": %llu\n"
            "}\n",
            vine_host_name(), kid_s, key_s, k10_s,
            res.verify_ok, res.verify_bad,
            res.core_calls, res.steps_used, res.blocks_used,
            (unsigned long long)ext_ms, (unsigned long long)tot_ms);
        write_file_atomic(path, (const uint8_t *)json, (size_t)jn);
    }

    if (expect_hex) {
        size_t elen = 0;
        uint8_t *exp = parse_hex(expect_hex, &elen);
        int match = (exp && elen == 16 && memcmp(exp, res.key, 16) == 0);
        free(exp);
        if (!match) {
            fprintf(stderr, "MISMATCH    : got %s expected %s\n", key_s, expect_hex);
            return 1;
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);

    if (argc < 2) {
        usage();
        return 2;
    }
    if (strcmp(argv[1], "info") == 0)
        return cmd_info(argc - 2, argv + 2);
    if (strcmp(argv[1], "aes") == 0)
        return cmd_aes();
    if (strcmp(argv[1], "challenge") == 0)
        return cmd_challenge(argc - 2, argv + 2);
    if (strcmp(argv[1], "extract") == 0)
        return cmd_extract(argc - 2, argv + 2);
    usage();
    return 2;
}
