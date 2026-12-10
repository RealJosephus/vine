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
  #include <fcntl.h>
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
#if !defined(_WIN32)
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 0) {
        close(fd);
        return NULL;
    }
    size_t sz = (size_t)st.st_size;
    uint8_t *buf = (uint8_t *)malloc(sz + 1);
    if (!buf) {
        close(fd);
        return NULL;
    }
    size_t got = 0;
    while (got < sz) {
        ssize_t r = read(fd, buf + got, sz - got);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            free(buf);
            close(fd);
            return NULL;
        }
        if (r == 0)
            break;
        got += (size_t)r;
    }
    close(fd);
    if (got != sz) {
        free(buf);
        return NULL;
    }
    buf[got] = 0;
    *out_len = got;
    return buf;
#else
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
#endif
}

static int write_file_atomic(const char *path, const uint8_t *data, size_t len)
{
    size_t plen = strlen(path);
    char *tmp = (char *)malloc(plen + 8);
    if (!tmp)
        return -1;
    snprintf(tmp, plen + 8, "%s.tmp", path);

#if !defined(_WIN32)
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        free(tmp);
        return -1;
    }
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            unlink(tmp);
            free(tmp);
            return -1;
        }
        off += (size_t)w;
    }
    if (close(fd) != 0) {
        unlink(tmp);
        free(tmp);
        return -1;
    }
    int rc = rename(tmp, path);
    if (rc != 0)
        unlink(tmp);
    free(tmp);
    return rc;
#else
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
    remove(path);
    int rc = rename(tmp, path);
    if (rc != 0)
        remove(tmp);
    free(tmp);
    return rc;
#endif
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
            "                 [--expect HEX] [--blocks N] [--out-dir DIR] [--timeout MS]\n"
            "  vine serve     [--dll PATH] [--rpc-dir DIR]\n");
}

static int cmd_info(int argc, char **argv)
{
    const char *dll = NULL;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--dll") == 0 && i + 1 < argc)
            dll = argv[++i];
    }

    printf("host        : %s\n", vine_host_name());
    printf("embedded    : %s\n", vine_has_embedded_cdm() ? "yes" : "no");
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
    const char *dll = NULL;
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
    const char *dll = NULL;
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

/* --------------------------------------------------------- JSON-RPC serve */

typedef struct {
    char  *data;
    size_t len;
    size_t cap;
} strbuf;

static void sb_reserve(strbuf *sb, size_t extra)
{
    if (sb->len + extra + 1 <= sb->cap)
        return;
    size_t ncap = sb->cap ? sb->cap * 2 : 512;
    while (ncap < sb->len + extra + 1)
        ncap *= 2;
    char *p = (char *)realloc(sb->data, ncap);
    if (!p)
        return;
    sb->data = p;
    sb->cap = ncap;
}

static void sb_append_n(strbuf *sb, const char *s, size_t n)
{
    sb_reserve(sb, n);
    if (!sb->data)
        return;
    memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
}

static void sb_append(strbuf *sb, const char *s)
{
    sb_append_n(sb, s, strlen(s));
}

static void sb_append_json_str(strbuf *sb, const char *s)
{
    sb_append_n(sb, "\"", 1);
    for (const unsigned char *p = (const unsigned char *)(s ? s : ""); *p; p++) {
        if (*p == '"' || *p == '\\') {
            char esc[2] = { '\\', (char)*p };
            sb_append_n(sb, esc, 2);
        } else if (*p == '\n') {
            sb_append_n(sb, "\\n", 2);
        } else if (*p == '\r') {
            sb_append_n(sb, "\\r", 2);
        } else if (*p < 0x20) {
            char u[7];
            snprintf(u, sizeof u, "\\u%04x", *p);
            sb_append_n(sb, u, 6);
        } else {
            char c = (char)*p;
            sb_append_n(sb, &c, 1);
        }
    }
    sb_append_n(sb, "\"", 1);
}

static void sb_append_hex_str(strbuf *sb, const uint8_t *buf, size_t len)
{
    static const char k_hex[] = "0123456789abcdef";
    sb_reserve(sb, len * 2 + 2);
    if (!sb->data)
        return;
    sb->data[sb->len++] = '"';
    for (size_t i = 0; i < len; i++) {
        sb->data[sb->len++] = k_hex[buf[i] >> 4];
        sb->data[sb->len++] = k_hex[buf[i] & 0x0f];
    }
    sb->data[sb->len++] = '"';
    sb->data[sb->len] = '\0';
}

/* Locate the value start for a top-level key in a flat JSON object. */
static const char *json_find_val(const char *json, const char *key)
{
    size_t klen = strlen(key);
    const char *p = json;
    while (*p && *p != '{')
        p++;
    if (*p != '{')
        return NULL;
    p++;
    while (*p) {
        while (*p && (isspace((unsigned char)*p) || *p == ','))
            p++;
        if (*p == '}' || !*p)
            return NULL;
        if (*p != '"')
            return NULL;
        p++;
        const char *ks = p;
        while (*p && *p != '"') {
            if (*p == '\\' && p[1])
                p++;
            p++;
        }
        size_t cur_len = (size_t)(p - ks);
        if (*p == '"')
            p++;
        while (*p && isspace((unsigned char)*p))
            p++;
        if (*p != ':')
            return NULL;
        p++;
        while (*p && isspace((unsigned char)*p))
            p++;
        if (cur_len == klen && memcmp(ks, key, klen) == 0)
            return p;
        /* Skip value */
        if (*p == '"') {
            p++;
            while (*p && *p != '"') {
                if (*p == '\\' && p[1])
                    p++;
                p++;
            }
            if (*p == '"')
                p++;
        } else if (*p == '{' || *p == '[') {
            int depth = 1;
            p++;
            while (*p && depth > 0) {
                if (*p == '"') {
                    p++;
                    while (*p && *p != '"') {
                        if (*p == '\\' && p[1]) p++;
                        p++;
                    }
                    if (*p == '"') p++;
                } else {
                    if (*p == '{' || *p == '[') depth++;
                    else if (*p == '}' || *p == ']') depth--;
                    p++;
                }
            }
        } else {
            while (*p && *p != ',' && *p != '}' && !isspace((unsigned char)*p))
                p++;
        }
    }
    return NULL;
}

static int json_get_u64(const char *json, const char *key, uint64_t *out)
{
    const char *v = json_find_val(json, key);
    if (!v || !isdigit((unsigned char)*v))
        return 0;
    *out = (uint64_t)strtoull(v, NULL, 10);
    return 1;
}

static int json_get_str(const char *json, const char *key, char *out, size_t cap)
{
    const char *v = json_find_val(json, key);
    if (!v || *v != '"')
        return 0;
    v++;
    size_t n = 0;
    while (*v && *v != '"') {
        if (*v == '\\' && v[1])
            v++;
        if (n + 1 < cap)
            out[n++] = *v;
        v++;
    }
    out[n] = '\0';
    return 1;
}

static uint8_t *json_get_hex(const char *json, const char *key, size_t *out_len)
{
    const char *v = json_find_val(json, key);
    if (!v || *v != '"')
        return NULL;
    v++;
    const char *end = v;
    while (*end && *end != '"')
        end++;
    size_t slen = (size_t)(end - v);
    uint8_t *buf = (uint8_t *)malloc(slen / 2 + 1);
    if (!buf)
        return NULL;
    size_t k = 0;
    int hi = -1;
    for (const char *p = v; p < end; p++) {
        if (isspace((unsigned char)*p) || *p == '-' || *p == ':')
            continue;
        int d = hex_val(*p);
        if (d < 0) {
            free(buf);
            return NULL;
        }
        if (hi < 0) {
            hi = d;
        } else {
            buf[k++] = (uint8_t)((hi << 4) | d);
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

static char *read_stdin_line(void)
{
    size_t cap = 4096, len = 0;
    char *buf = (char *)malloc(cap);
    if (!buf)
        return NULL;
    for (;;) {
        char ch = 0;
#if defined(_WIN32)
        int c = fgetc(stdin);
        if (c == EOF) {
            if (len == 0) {
                free(buf);
                return NULL;
            }
            break;
        }
        ch = (char)c;
#else
        ssize_t r = read(0, &ch, 1);
        if (r < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                cli_sleep_ms(5u);
                continue;
            }
            free(buf);
            return NULL;
        }
        if (r == 0) {
            if (len == 0) {
                free(buf);
                return NULL;
            }
            break;
        }
#endif
        if (ch == '\n')
            break;
        if (ch == '\r')
            continue;
        if (len + 2 >= cap) {
            if (cap >= 4u * 1024u * 1024u) {
                free(buf);
                return NULL;
            }
            cap *= 2;
            char *nb = (char *)realloc(buf, cap);
            if (!nb) {
                free(buf);
                return NULL;
            }
            buf = nb;
        }
        buf[len++] = ch;
    }
    buf[len] = '\0';
    return buf;
}

static void rpc_send_frame(const char *rpc_dir, uint64_t seq, const strbuf *sb)
{
    if (rpc_dir) {
        char path[1024];
        if (seq == 0)
            snprintf(path, sizeof path, "%s/ready.json", rpc_dir);
        else
            snprintf(path, sizeof path, "%s/res-%llu.json", rpc_dir, (unsigned long long)seq);
        write_file_atomic(path, (const uint8_t *)sb->data, sb->len);
    } else {
        fwrite(sb->data, 1, sb->len, stdout);
        fputc('\n', stdout);
        fflush(stdout);
    }
}

static char *rpc_recv_frame(const char *rpc_dir, uint64_t seq)
{
    if (!rpc_dir)
        return read_stdin_line();

    char path[1024];
    snprintf(path, sizeof path, "%s/req-%llu.json", rpc_dir, (unsigned long long)seq);
    for (;;) {
        struct stat st;
        if (stat(path, &st) == 0 && st.st_size > 0) {
            size_t len = 0;
            uint8_t *data = read_file_all(path, &len);
            if (data && len > 0) {
                remove(path);
                return (char *)data;
            }
            free(data);
        }
        cli_sleep_ms(5u);
    }
}

static void sb_append_err(strbuf *sb, uint64_t id, int code, const char *msg)
{
    char hdr[96];
    snprintf(hdr, sizeof hdr, "{\"id\":%llu,\"ok\":false,\"code\":%d,\"error\":",
             (unsigned long long)id, code);
    sb_append(sb, hdr);
    sb_append_json_str(sb, msg && *msg ? msg : "error");
    sb_append(sb, "}");
}

static int cmd_serve(int argc, char **argv)
{
    const char *dll = NULL;
    const char *rpc_dir = NULL;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--dll") == 0 && i + 1 < argc) dll = argv[++i];
        else if (strcmp(argv[i], "--rpc-dir") == 0 && i + 1 < argc) rpc_dir = argv[++i];
    }

    if (rpc_dir) {
        char probe[1024];
        snprintf(probe, sizeof probe, "%s/ready.json", rpc_dir);
        ensure_parent_dir(probe);
    }

    vine_cdm *cdm = NULL;
    int rc = vine_open(dll, NULL, &cdm);
    if (rc != VINE_OK) {
        strbuf sb = {0};
        sb_append(&sb, "{\"event\":\"error\",\"code\":");
        char num[32];
        snprintf(num, sizeof num, "%d", rc);
        sb_append(&sb, num);
        sb_append(&sb, ",\"error\":");
        sb_append_json_str(&sb, vine_last_error());
        sb_append(&sb, "}");
        rpc_send_frame(rpc_dir, 0, &sb);
        free(sb.data);
        return 1;
    }

    {
        strbuf sb = {0};
        char base_s[32];
        snprintf(base_s, sizeof base_s, "0x%llx", (unsigned long long)vine_cdm_base(cdm));
        sb_append(&sb, "{\"event\":\"ready\",\"host\":");
        sb_append_json_str(&sb, vine_host_name());
        sb_append(&sb, ",\"version\":");
        sb_append_json_str(&sb, vine_cdm_version(cdm));
        sb_append(&sb, ",\"base\":");
        sb_append_json_str(&sb, base_s);
        sb_append(&sb, "}");
        rpc_send_frame(rpc_dir, 0, &sb);
        free(sb.data);
    }

    enum { MAX_SESS = 64 };
    vine_session *sessions[MAX_SESS];
    memset(sessions, 0, sizeof sessions);

    uint64_t seq = 0;
    for (;;) {
        seq++;
        char *line = rpc_recv_frame(rpc_dir, seq);
        if (!line)
            break;

        uint64_t id = seq;
        json_get_u64(line, "id", &id);
        char cmd[64] = {0};
        json_get_str(line, "cmd", cmd, sizeof cmd);

        strbuf sb = {0};
        char hdr[96];

        if (strcmp(cmd, "info") == 0) {
            char base_s[32];
            snprintf(base_s, sizeof base_s, "0x%llx", (unsigned long long)vine_cdm_base(cdm));
            snprintf(hdr, sizeof hdr, "{\"id\":%llu,\"ok\":true,\"host\":", (unsigned long long)id);
            sb_append(&sb, hdr);
            sb_append_json_str(&sb, vine_host_name());
            sb_append(&sb, ",\"version\":");
            sb_append_json_str(&sb, vine_cdm_version(cdm));
            sb_append(&sb, ",\"base\":");
            sb_append_json_str(&sb, base_s);
            sb_append(&sb, "}");
        } else if (strcmp(cmd, "aes_self_test") == 0) {
            int ok = vine_aes_self_test();
            snprintf(hdr, sizeof hdr, "{\"id\":%llu,\"ok\":true,\"passed\":%s}",
                     (unsigned long long)id, ok ? "true" : "false");
            sb_append(&sb, hdr);
        } else if (strcmp(cmd, "session_open") == 0) {
            int slot = -1;
            for (int i = 0; i < MAX_SESS; i++) {
                if (!sessions[i]) { slot = i; break; }
            }
            if (slot < 0) {
                sb_append_err(&sb, id, VINE_ERR_NOMEM, "too many open sessions");
            } else {
                rc = vine_session_open(cdm, &sessions[slot]);
                if (rc != VINE_OK) {
                    sb_append_err(&sb, id, rc, vine_last_error());
                } else {
                    snprintf(hdr, sizeof hdr, "{\"id\":%llu,\"ok\":true,\"session\":%d}",
                             (unsigned long long)id, slot + 1);
                    sb_append(&sb, hdr);
                }
            }
        } else if (strcmp(cmd, "session_close") == 0) {
            uint64_t sid = 0;
            if (!json_get_u64(line, "session", &sid) || sid < 1 || sid > MAX_SESS || !sessions[sid - 1]) {
                sb_append_err(&sb, id, VINE_ERR_INVALID, "invalid session handle");
            } else {
                vine_session_close(sessions[sid - 1]);
                sessions[sid - 1] = NULL;
                snprintf(hdr, sizeof hdr, "{\"id\":%llu,\"ok\":true}", (unsigned long long)id);
                sb_append(&sb, hdr);
            }
        } else if (strcmp(cmd, "challenge") == 0) {
            uint64_t sid = 0, timeout_ms = 60000;
            json_get_u64(line, "timeout", &timeout_ms);
            size_t pssh_len = 0;
            uint8_t *pssh = json_get_hex(line, "pssh", &pssh_len);
            if (!json_get_u64(line, "session", &sid) || sid < 1 || sid > MAX_SESS ||
                !sessions[sid - 1] || !pssh || pssh_len == 0) {
                sb_append_err(&sb, id, VINE_ERR_INVALID, "invalid session or pssh");
            } else {
                uint8_t *chal = NULL;
                size_t chal_len = 0;
                rc = vine_session_challenge(sessions[sid - 1], pssh, pssh_len,
                                            (uint32_t)timeout_ms, &chal, &chal_len);
                if (rc != VINE_OK) {
                    sb_append_err(&sb, id, rc, vine_last_error());
                } else {
                    snprintf(hdr, sizeof hdr, "{\"id\":%llu,\"ok\":true,\"challenge\":",
                             (unsigned long long)id);
                    sb_append(&sb, hdr);
                    sb_append_hex_str(&sb, chal, chal_len);
                    sb_append(&sb, "}");
                    vine_free(chal);
                }
            }
            free(pssh);
        } else if (strcmp(cmd, "update") == 0) {
            uint64_t sid = 0, timeout_ms = 60000;
            json_get_u64(line, "timeout", &timeout_ms);
            size_t lic_len = 0;
            uint8_t *lic = json_get_hex(line, "license", &lic_len);
            if (!json_get_u64(line, "session", &sid) || sid < 1 || sid > MAX_SESS ||
                !sessions[sid - 1] || !lic || lic_len == 0) {
                sb_append_err(&sb, id, VINE_ERR_INVALID, "invalid session or license");
            } else {
                rc = vine_session_update(sessions[sid - 1], lic, lic_len, (uint32_t)timeout_ms);
                if (rc != VINE_OK) {
                    sb_append_err(&sb, id, rc, vine_last_error());
                } else {
                    snprintf(hdr, sizeof hdr, "{\"id\":%llu,\"ok\":true,\"keys\":[",
                             (unsigned long long)id);
                    sb_append(&sb, hdr);
                    size_t n = vine_session_key_count(sessions[sid - 1]);
                    for (size_t i = 0; i < n; i++) {
                        vine_key_info ki;
                        if (vine_session_key_info(sessions[sid - 1], i, &ki) == VINE_OK) {
                            if (i > 0) sb_append(&sb, ",");
                            sb_append(&sb, "{\"kid\":");
                            sb_append_hex_str(&sb, ki.kid, 16);
                            char kb[64];
                            snprintf(kb, sizeof kb, ",\"status\":%u,\"systemCode\":%u}",
                                     ki.status, ki.system_code);
                            sb_append(&sb, kb);
                        }
                    }
                    sb_append(&sb, "]}");
                }
            }
            free(lic);
        } else if (strcmp(cmd, "extract") == 0) {
            uint64_t sid = 0, blocks = 0, min_votes = 0;
            json_get_u64(line, "blocks", &blocks);
            json_get_u64(line, "minVotes", &min_votes);
            size_t kid_len = 0, sample_len = 0;
            uint8_t *kid = json_get_hex(line, "kid", &kid_len);
            uint8_t *sample = json_get_hex(line, "sample", &sample_len);
            if (!json_get_u64(line, "session", &sid) || sid < 1 || sid > MAX_SESS ||
                !sessions[sid - 1] || (kid && kid_len != 16)) {
                sb_append_err(&sb, id, VINE_ERR_INVALID, "invalid session or kid");
            } else {
                vine_extract_opts opts;
                memset(&opts, 0, sizeof opts);
                opts.blocks = (uint32_t)blocks;
                opts.min_votes = (uint32_t)min_votes;
                vine_key res;
                uint64_t t0 = cli_now_ms();
                rc = vine_session_extract_key(sessions[sid - 1], kid, sample, sample_len, &opts, &res);
                uint64_t ext_ms = cli_now_ms() - t0;
                if (rc != VINE_OK) {
                    sb_append_err(&sb, id, rc, vine_last_error());
                } else {
                    snprintf(hdr, sizeof hdr, "{\"id\":%llu,\"ok\":true,\"kid\":",
                             (unsigned long long)id);
                    sb_append(&sb, hdr);
                    sb_append_hex_str(&sb, res.kid, 16);
                    sb_append(&sb, ",\"key\":");
                    sb_append_hex_str(&sb, res.key, 16);
                    sb_append(&sb, ",\"k10\":");
                    sb_append_hex_str(&sb, res.k10, 16);
                    char stats[256];
                    snprintf(stats, sizeof stats,
                             ",\"keyStatus\":%u,\"verifyOk\":%u,\"verifyBad\":%u,"
                             "\"coreCalls\":%u,\"stepsUsed\":%u,\"blocksUsed\":%u,"
                             "\"votes\":%u,\"extractMs\":%llu}",
                             res.key_status, res.verify_ok, res.verify_bad,
                             res.core_calls, res.steps_used, res.blocks_used,
                             res.votes, (unsigned long long)ext_ms);
                    sb_append(&sb, stats);
                }
            }
            free(kid);
            free(sample);
        } else if (strcmp(cmd, "close") == 0) {
            snprintf(hdr, sizeof hdr, "{\"id\":%llu,\"ok\":true}", (unsigned long long)id);
            sb_append(&sb, hdr);
            rpc_send_frame(rpc_dir, seq, &sb);
            free(sb.data);
            free(line);
            break;
        } else {
            sb_append_err(&sb, id, VINE_ERR_INVALID, "unknown command");
        }

        rpc_send_frame(rpc_dir, seq, &sb);
        free(sb.data);
        free(line);
    }

    for (int i = 0; i < MAX_SESS; i++) {
        if (sessions[i])
            vine_session_close(sessions[i]);
    }
    vine_close(cdm);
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
    if (strcmp(argv[1], "serve") == 0)
        return cmd_serve(argc - 2, argv + 2);
    usage();
    return 2;
}
