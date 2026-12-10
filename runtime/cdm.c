#if !defined(_WIN32)
#define _GNU_SOURCE
#endif

#include "vine_internal.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
  #define WIN32_LEAN_AND_MEAN
  #include <windows.h>
#else
  #include <pthread.h>
  #include <time.h>
  #include <unistd.h>
#endif

#if defined(_MSC_VER) && !defined(__clang__)
  #define VINE_TLS __declspec(thread)
#else
  #define VINE_TLS __thread
#endif

/* --------------------------------------------------------- error & misc */

static VINE_TLS char t_last_error[512];

void vine_set_error(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(t_last_error, sizeof t_last_error, fmt, ap);
    va_end(ap);
}

const char *vine_last_error(void)
{
    return t_last_error;
}

const char *vine_host_name(void)
{
    return vine_plat_host_name();
}

int vine_has_embedded_cdm(void)
{
    return vine_embedded_cdm(NULL, NULL);
}

void vine_free(void *ptr)
{
    free(ptr);
}

/* --------------------------------------------------------- sync helpers */

typedef struct {
#if defined(_WIN32)
    CRITICAL_SECTION   mu;
    CONDITION_VARIABLE cv;
#else
    pthread_mutex_t    mu;
    pthread_cond_t     cv;
#endif
} vine_sync;

static void sync_init(vine_sync *s)
{
#if defined(_WIN32)
    InitializeCriticalSection(&s->mu);
    InitializeConditionVariable(&s->cv);
#else
    pthread_mutex_init(&s->mu, NULL);
    pthread_cond_init(&s->cv, NULL);
#endif
}

static void sync_destroy(vine_sync *s)
{
#if defined(_WIN32)
    DeleteCriticalSection(&s->mu);
#else
    pthread_cond_destroy(&s->cv);
    pthread_mutex_destroy(&s->mu);
#endif
}

static void sync_lock(vine_sync *s)
{
#if defined(_WIN32)
    EnterCriticalSection(&s->mu);
#else
    pthread_mutex_lock(&s->mu);
#endif
}

static void sync_unlock(vine_sync *s)
{
#if defined(_WIN32)
    LeaveCriticalSection(&s->mu);
#else
    pthread_mutex_unlock(&s->mu);
#endif
}

static void sync_wake(vine_sync *s)
{
#if defined(_WIN32)
    WakeAllConditionVariable(&s->cv);
#else
    pthread_cond_broadcast(&s->cv);
#endif
}

static void sync_wait_ms_locked(vine_sync *s, uint32_t ms)
{
    if (ms == 0)
        return;
#if defined(_WIN32)
    SleepConditionVariableCS(&s->cv, &s->mu, (DWORD)ms);
#else
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += (time_t)(ms / 1000u);
    ts.tv_nsec += (long)(ms % 1000u) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec++;
        ts.tv_nsec -= 1000000000L;
    }
    pthread_cond_timedwait(&s->cv, &s->mu, &ts);
#endif
}

/* --------------------------------------------------------- cdm::Buffer */

typedef struct {
    void    **vtbl;
    uint8_t  *data;
    uint32_t  cap;
    uint32_t  size;
} VineBuf;

static VINE_MSA void b_destroy(VineBuf *b)
{
    if (!b)
        return;
    free(b->data);
    free(b);
}

static VINE_MSA void b_set_size(VineBuf *b, uint32_t n)
{
    if (n > b->cap) {
        uint8_t *p = (uint8_t *)realloc(b->data, n);
        if (p) {
            b->data = p;
            b->cap = n;
        }
    }
    b->size = n;
}

static VINE_MSA void *b_data(VineBuf *b) { return b->data; }
static VINE_MSA uint32_t b_size(VineBuf *b) { return b->size; }

static VINE_MSA uint64_t b_overrun(void)
{
    fprintf(stderr, "[vine] buffer vtable overrun\n");
    abort();
}

static void *g_buf_vtbl[16] = {
    (void *)b_destroy, (void *)b_set_size, (void *)b_data, (void *)b_size,
    (void *)b_overrun, (void *)b_overrun, (void *)b_overrun, (void *)b_overrun,
    (void *)b_overrun, (void *)b_overrun, (void *)b_overrun, (void *)b_overrun,
    (void *)b_overrun, (void *)b_overrun, (void *)b_overrun, (void *)b_overrun
};

/* --------------------------------------------------------- cdm::Host_11 */

#define VINE_MAX_TIMERS 128
#define VINE_MAX_KEYS   64

typedef struct {
    uint64_t due_ms;
    void    *ctx;
} VineTimer;

typedef struct VineHost {
    void         **vtbl;            /* MUST be first field (C++ vptr) */
    vine_sync      sync;
    void          *cdm_inst;
    void         **cdm_vtbl;

    int            initialized;     /* 0 = pending, 1 = ok, -1 = fail */
    VineTimer      timers[VINE_MAX_TIMERS];
    int            ntimers;
    uint32_t       storage_request;

    /* Per-operation async capture */
    char           session_id[128];
    uint32_t       session_id_len;

    uint8_t       *challenge;
    size_t         challenge_len;
    uint32_t       challenge_seq;

    vine_key_info  keys[VINE_MAX_KEYS];
    size_t         nkeys;
    uint32_t       keys_seq;

    int            rejected;
    uint32_t       reject_exc;
    uint32_t       reject_code;
    char           reject_msg[256];
} VineHost;

struct vine_cdm {
    uint64_t      base;
    char          version[128];
    vine_profile  profile;
    char         *change_list_copy;
    VineHost      host;
    uint32_t      next_promise;
};

struct vine_session {
    vine_cdm     *cdm;
    char          session_id[128];
    uint32_t      session_id_len;
    vine_key_info keys[VINE_MAX_KEYS];
    size_t        nkeys;
};

static VineHost *volatile g_active_host;

static uint32_t rd32_le(const uint8_t *p)
{
    uint32_t v;
    memcpy(&v, p, 4);
    return v;
}

static uint64_t rd64_le(const uint8_t *p)
{
    uint64_t v;
    memcpy(&v, p, 8);
    return v;
}

static VINE_MSA void *h_allocate(VineHost *h, uint32_t cap)
{
    (void)h;
    VineBuf *b = (VineBuf *)calloc(1, sizeof *b);
    if (!b)
        return NULL;
    b->vtbl = g_buf_vtbl;
    b->cap = cap ? cap : 1u;
    b->data = (uint8_t *)calloc(1, b->cap);
    if (!b->data) {
        free(b);
        return NULL;
    }
    return b;
}

static VINE_MSA void h_set_timer(VineHost *h, int64_t delay_ms, void *ctx)
{
    uint64_t due = vine_now_ms() + (uint64_t)(delay_ms > 0 ? delay_ms : 0);
    sync_lock(&h->sync);
    if (h->ntimers < VINE_MAX_TIMERS) {
        h->timers[h->ntimers].due_ms = due;
        h->timers[h->ntimers].ctx = ctx;
        h->ntimers++;
    }
    sync_wake(&h->sync);
    sync_unlock(&h->sync);
}

static VINE_MSA double h_wall_time(VineHost *h)
{
    (void)h;
    return vine_wall_time();
}

static VINE_MSA void h_initialized(VineHost *h, int ok)
{
    int flag = (ok & 0xff) ? 1 : -1;
    sync_lock(&h->sync);
    h->initialized = flag;
    sync_wake(&h->sync);
    sync_unlock(&h->sync);
}

static VINE_MSA void h_resolve(VineHost *h, uint32_t id)
{
    (void)h; (void)id;
}

static VINE_MSA void h_new_session(VineHost *h, uint32_t id,
                                   const char *sid, uint32_t n)
{
    (void)id;
    sync_lock(&h->sync);
    uint32_t k = n < sizeof(h->session_id) - 1 ? n : (uint32_t)(sizeof(h->session_id) - 1);
    if (sid && k)
        memcpy(h->session_id, sid, k);
    h->session_id[k] = '\0';
    h->session_id_len = k;
    sync_wake(&h->sync);
    sync_unlock(&h->sync);
}

static VINE_MSA void h_reject(VineHost *h, uint32_t id, uint32_t exc,
                              uint32_t code, const char *msg, uint32_t n)
{
    (void)id;
    sync_lock(&h->sync);
    h->rejected = 1;
    h->reject_exc = exc;
    h->reject_code = code;
    uint32_t k = n < sizeof(h->reject_msg) - 1 ? n : (uint32_t)(sizeof(h->reject_msg) - 1);
    if (msg && k)
        memcpy(h->reject_msg, msg, k);
    h->reject_msg[k] = '\0';
    sync_wake(&h->sync);
    sync_unlock(&h->sync);
}

static VINE_MSA void h_message(VineHost *h, const char *sid, uint32_t sid_n,
                               uint32_t type, const uint8_t *msg, uint32_t n)
{
    (void)sid; (void)sid_n; (void)type;
    uint8_t *copy = NULL;
    if (n > 0 && msg) {
        copy = (uint8_t *)malloc(n);
        if (copy)
            memcpy(copy, msg, n);
    }
    sync_lock(&h->sync);
    if (h->session_id_len == 0 && sid && sid_n > 0) {
        uint32_t k = sid_n < sizeof(h->session_id) - 1 ? sid_n : (uint32_t)(sizeof(h->session_id) - 1);
        memcpy(h->session_id, sid, k);
        h->session_id[k] = '\0';
        h->session_id_len = k;
    }
    free(h->challenge);
    h->challenge = copy;
    h->challenge_len = copy ? n : 0;
    h->challenge_seq++;
    sync_wake(&h->sync);
    sync_unlock(&h->sync);
}

static VINE_MSA void h_keys(VineHost *h, const char *sid, uint32_t sid_n,
                            int has_new, const void *keys, uint32_t count)
{
    (void)sid; (void)sid_n; (void)has_new;
    if (!keys || !count)
        return;

    sync_lock(&h->sync);
    const uint8_t *p = (const uint8_t *)keys;
    for (uint32_t i = 0; i < count && h->nkeys < VINE_MAX_KEYS; i++) {
        const uint8_t *e = p + (size_t)i * 24;
        uint64_t kid_p = rd64_le(e);
        uint32_t kid_n = rd32_le(e + 8);
        uint32_t status = rd32_le(e + 12);
        uint32_t sys_code = rd32_le(e + 16);
        if (kid_p && kid_n == 16) {
            vine_key_info *dst = &h->keys[h->nkeys++];
            memcpy(dst->kid, (const void *)(uintptr_t)kid_p, 16);
            dst->status = status;
            dst->system_code = sys_code;
        }
    }
    h->keys_seq++;
    sync_wake(&h->sync);
    sync_unlock(&h->sync);
}

static VINE_MSA void h_noop2(VineHost *h, uint32_t a) { (void)h; (void)a; }
static VINE_MSA void h_noop3(VineHost *h, uint32_t a, uint32_t b) { (void)h; (void)a; (void)b; }
static VINE_MSA void h_noop4(VineHost *h, const char *s, uint32_t a, uint32_t b) { (void)h; (void)s; (void)a; (void)b; }
static VINE_MSA void h_noop_expiry(VineHost *h, const char *s, uint32_t a, double d) { (void)h; (void)s; (void)a; (void)d; }
static VINE_MSA void h_noop_metrics(VineHost *h, uint32_t a, uint64_t b) { (void)h; (void)a; (void)b; }

static VINE_MSA void h_platform(VineHost *h, const char *svc, uint32_t sn,
                                const char *ch, uint32_t cn)
{
    (void)svc; (void)sn; (void)ch; (void)cn;
    if (h->cdm_inst && h->cdm_vtbl) {
        typedef void (VINE_MSA *fn_t)(void *, void *, uint32_t, void *, uint32_t, void *, uint32_t);
        ((fn_t)h->cdm_vtbl[16])(h->cdm_inst, NULL, 0, NULL, 0, NULL, 0);
    }
}

static VINE_MSA void h_query_output(VineHost *h)
{
    if (h->cdm_inst && h->cdm_vtbl) {
        typedef void (VINE_MSA *fn_t)(void *, uint32_t, uint32_t, uint32_t);
        ((fn_t)h->cdm_vtbl[17])(h->cdm_inst, 0, 0, 0);
    }
}

static VINE_MSA void *h_fileio(VineHost *h, void *client)
{
    (void)h; (void)client;
    return NULL;
}

static VINE_MSA void h_storage(VineHost *h, uint32_t version)
{
    sync_lock(&h->sync);
    h->storage_request = version ? version : 1u;
    sync_wake(&h->sync);
    sync_unlock(&h->sync);
}

static VINE_MSA uint64_t h_overrun(void)
{
    fprintf(stderr, "[vine] host vtable overrun\n");
    abort();
}

static void *g_host_vtbl[64] = {
    (void *)h_allocate,     (void *)h_set_timer,    (void *)h_wall_time,    (void *)h_initialized,
    (void *)h_noop3,        (void *)h_new_session,  (void *)h_resolve,      (void *)h_reject,
    (void *)h_message,      (void *)h_keys,         (void *)h_noop_expiry,  (void *)h_noop4,
    (void *)h_platform,     (void *)h_noop2,        (void *)h_query_output, (void *)h_noop3,
    (void *)h_fileio,       (void *)h_storage,      (void *)h_noop_metrics,
    (void *)h_overrun, (void *)h_overrun, (void *)h_overrun, (void *)h_overrun,
    (void *)h_overrun, (void *)h_overrun, (void *)h_overrun, (void *)h_overrun,
    (void *)h_overrun, (void *)h_overrun, (void *)h_overrun, (void *)h_overrun,
    (void *)h_overrun, (void *)h_overrun, (void *)h_overrun, (void *)h_overrun,
    (void *)h_overrun, (void *)h_overrun, (void *)h_overrun, (void *)h_overrun,
    (void *)h_overrun, (void *)h_overrun, (void *)h_overrun, (void *)h_overrun,
    (void *)h_overrun, (void *)h_overrun, (void *)h_overrun, (void *)h_overrun,
    (void *)h_overrun, (void *)h_overrun, (void *)h_overrun, (void *)h_overrun,
    (void *)h_overrun, (void *)h_overrun, (void *)h_overrun, (void *)h_overrun,
    (void *)h_overrun, (void *)h_overrun, (void *)h_overrun, (void *)h_overrun,
    (void *)h_overrun, (void *)h_overrun, (void *)h_overrun, (void *)h_overrun,
    (void *)h_overrun
};

static VINE_MSA void *get_cdm_host(int version, void *user_data)
{
    (void)version;
    return user_data ? user_data : (void *)g_active_host;
}

/* --------------------------------------------------------- timer pump */

typedef int (*pump_done_fn)(const VineHost *h, const void *arg);

static int pump_until(VineHost *h, uint32_t timeout_ms,
                      pump_done_fn done_fn, const void *arg)
{
    uint64_t deadline = vine_now_ms() + timeout_ms;
    void *due_ctx[VINE_MAX_TIMERS];

    for (;;) {
        int ndue = 0;
        uint32_t storage_ver = 0;
        uint32_t wait_ms = 0;

        sync_lock(&h->sync);
        if (done_fn(h, arg)) {
            sync_unlock(&h->sync);
            return 1;
        }

        uint64_t now = vine_now_ms();
        uint64_t next_due = deadline;

        for (int i = 0; i < h->ntimers;) {
            if (h->timers[i].due_ms <= now) {
                if (ndue < VINE_MAX_TIMERS)
                    due_ctx[ndue++] = h->timers[i].ctx;
                h->timers[i] = h->timers[--h->ntimers];
            } else {
                if (h->timers[i].due_ms < next_due)
                    next_due = h->timers[i].due_ms;
                i++;
            }
        }
        if (h->storage_request) {
            storage_ver = h->storage_request;
            h->storage_request = 0;
        }

        if (ndue == 0 && storage_ver == 0) {
            if (now >= deadline) {
                sync_unlock(&h->sync);
                return 0;
            }
            uint64_t rem = next_due - now;
            if (rem > 25u)
                rem = 25u;
            wait_ms = (uint32_t)rem;
            if (wait_ms == 0)
                wait_ms = 1u;
            sync_wait_ms_locked(&h->sync, wait_ms);
            sync_unlock(&h->sync);
            continue;
        }
        sync_unlock(&h->sync);

        /* Execute CDM callbacks outside lock to prevent re-entrancy deadlocks */
        for (int i = 0; i < ndue; i++) {
            if (h->cdm_inst && h->cdm_vtbl) {
                typedef void (VINE_MSA *timer_fn)(void *, void *);
                ((timer_fn)h->cdm_vtbl[8])(h->cdm_inst, due_ctx[i]);
            }
        }
        if (storage_ver && h->cdm_inst && h->cdm_vtbl) {
            static const char k_store_id[] = "vine-store-0001";
            typedef void (VINE_MSA *store_fn)(void *, uint32_t, const char *, uint32_t);
            ((store_fn)h->cdm_vtbl[18])(h->cdm_inst, storage_ver,
                                        k_store_id, (uint32_t)(sizeof(k_store_id) - 1));
        }
    }
}

static int done_initialized(const VineHost *h, const void *arg)
{
    (void)arg;
    return h->initialized != 0;
}

static int done_challenge(const VineHost *h, const void *arg)
{
    uint32_t before_seq = *(const uint32_t *)arg;
    return h->challenge_seq > before_seq || h->rejected != 0;
}

static int done_keys(const VineHost *h, const void *arg)
{
    uint32_t before_seq = *(const uint32_t *)arg;
    return h->keys_seq > before_seq || h->rejected != 0;
}

/* --------------------------------------------------------- public API */

static int g_module_inited;

const vine_profile *vine_cdm_get_profile(const vine_cdm *cdm)
{
    return cdm ? &cdm->profile : NULL;
}

int vine_open(const char *dll_path, const vine_profile *profile, vine_cdm **out)
{
    if (!out) {
        vine_set_error("invalid argument to vine_open");
        return VINE_ERR_INVALID;
    }
    *out = NULL;

    uint64_t base = 0;
    int rc = vine_plat_load_dll(dll_path, &base);
    if (rc != VINE_OK)
        return rc;

    rc = vine_plat_init_core_tramp();
    if (rc != VINE_OK)
        return rc;

    vine_cdm *cdm = (vine_cdm *)calloc(1, sizeof *cdm);
    if (!cdm) {
        vine_set_error("out of memory");
        return VINE_ERR_NOMEM;
    }
    cdm->base = base;
    cdm->next_promise = 1;
    vine_profile_default(&cdm->profile);
    if (profile) {
        if (profile->cbc_a_rva)   cdm->profile.cbc_a_rva   = profile->cbc_a_rva;
        if (profile->ctr_a_rva)   cdm->profile.ctr_a_rva   = profile->ctr_a_rva;
        if (profile->ctr_b_rva)   cdm->profile.ctr_b_rva   = profile->ctr_b_rva;
        if (profile->cbc_b_rva)   cdm->profile.cbc_b_rva   = profile->cbc_b_rva;
        if (profile->table_size)  cdm->profile.table_size  = profile->table_size;
        if (profile->flag_off)    cdm->profile.flag_off    = profile->flag_off;
        if (profile->perm_off)    cdm->profile.perm_off    = profile->perm_off;
        if (profile->node_tables) cdm->profile.node_tables = profile->node_tables;
        if (profile->change_list && *profile->change_list) {
            size_t len = strlen(profile->change_list) + 1;
            cdm->change_list_copy = (char *)malloc(len);
            if (!cdm->change_list_copy) {
                free(cdm);
                vine_set_error("out of memory");
                return VINE_ERR_NOMEM;
            }
            memcpy(cdm->change_list_copy, profile->change_list, len);
            cdm->profile.change_list = cdm->change_list_copy;
        }
    }

    cdm->host.vtbl = g_host_vtbl;
    sync_init(&cdm->host.sync);

    void *get_ver = vine_plat_symbol(base, "GetCdmVersion");
    if (get_ver) {
        typedef const char *(VINE_MSA *get_ver_fn)(void);
        const char *ver = ((get_ver_fn)get_ver)();
        if (ver)
            snprintf(cdm->version, sizeof cdm->version, "%s", ver);
    }

    if (!g_module_inited) {
        void *init_mod = vine_plat_symbol(base, "InitializeCdmModule_4");
        if (init_mod) {
            typedef void (VINE_MSA *init_mod_fn)(void);
            ((init_mod_fn)init_mod)();
        }
        g_module_inited = 1;
    }

    void *create_sym = vine_plat_symbol(base, "CreateCdmInstance");
    if (!create_sym) {
        sync_destroy(&cdm->host.sync);
        free(cdm->change_list_copy);
        free(cdm);
        vine_set_error("CreateCdmInstance export missing");
        return VINE_ERR_SYMBOL;
    }

    g_active_host = &cdm->host;
    static const char k_key_sys[] = "com.widevine.alpha";
    typedef void *(VINE_MSA *create_fn)(int, const char *, uint32_t, void *, void *);
    void *inst = ((create_fn)create_sym)(10, k_key_sys,
                                         (uint32_t)(sizeof(k_key_sys) - 1),
                                         (void *)get_cdm_host, &cdm->host);
    if (!inst) {
        sync_destroy(&cdm->host.sync);
        free(cdm->change_list_copy);
        free(cdm);
        vine_set_error("CreateCdmInstance(10) returned NULL");
        return VINE_ERR_CDM;
    }

    cdm->host.cdm_inst = inst;
    cdm->host.cdm_vtbl = *(void ***)inst;

    typedef void (VINE_MSA *init_fn)(void *, int, int, int);
    ((init_fn)cdm->host.cdm_vtbl[0])(inst, 1, 0, 0);

    pump_until(&cdm->host, 30000u, done_initialized, NULL);
    if (cdm->host.initialized <= 0) {
        vine_close(cdm);
        vine_set_error("CDM Initialize did not report success");
        return VINE_ERR_CDM;
    }

    *out = cdm;
    return VINE_OK;
}

void vine_close(vine_cdm *cdm)
{
    if (!cdm)
        return;
    if (cdm->host.cdm_inst && cdm->host.cdm_vtbl) {
        typedef void (VINE_MSA *destroy_fn)(void *);
        ((destroy_fn)cdm->host.cdm_vtbl[19])(cdm->host.cdm_inst);
        cdm->host.cdm_inst = NULL;
        cdm->host.cdm_vtbl = NULL;
    }
    if (g_active_host == &cdm->host)
        g_active_host = NULL;
    free(cdm->host.challenge);
    sync_destroy(&cdm->host.sync);
    free(cdm->change_list_copy);
    free(cdm);
}

const char *vine_cdm_version(const vine_cdm *cdm)
{
    return cdm ? cdm->version : "";
}

uint64_t vine_cdm_base(const vine_cdm *cdm)
{
    return cdm ? cdm->base : 0;
}

int vine_cdm_has_export(const vine_cdm *cdm, const char *name)
{
    if (!cdm || !name)
        return 0;
    return vine_plat_symbol(cdm->base, name) != NULL ? 1 : 0;
}

int vine_session_open(vine_cdm *cdm, vine_session **out)
{
    if (!cdm || !out) {
        vine_set_error("invalid argument to vine_session_open");
        return VINE_ERR_INVALID;
    }
    vine_session *s = (vine_session *)calloc(1, sizeof *s);
    if (!s) {
        vine_set_error("out of memory");
        return VINE_ERR_NOMEM;
    }
    s->cdm = cdm;
    *out = s;
    return VINE_OK;
}

void vine_session_close(vine_session *session)
{
    free(session);
}

int vine_session_challenge(vine_session *session,
                           const uint8_t *pssh,
                           size_t pssh_len,
                           uint32_t timeout_ms,
                           uint8_t **out_challenge,
                           size_t *out_len)
{
    if (!session || !session->cdm || !pssh || !pssh_len || !out_challenge || !out_len) {
        vine_set_error("invalid argument to vine_session_challenge");
        return VINE_ERR_INVALID;
    }
    *out_challenge = NULL;
    *out_len = 0;

    VineHost *h = &session->cdm->host;
    if (!timeout_ms)
        timeout_ms = 30000u;

    uint32_t promise = session->cdm->next_promise++;
    uint32_t before_seq;
    sync_lock(&h->sync);
    h->rejected = 0;
    h->reject_msg[0] = '\0';
    h->session_id_len = 0;
    h->session_id[0] = '\0';
    h->nkeys = 0;
    before_seq = h->challenge_seq;
    sync_unlock(&h->sync);

    typedef void (VINE_MSA *gen_fn)(void *, uint32_t, uint32_t, uint32_t, const uint8_t *, uint32_t);
    ((gen_fn)h->cdm_vtbl[3])(h->cdm_inst, promise, 0u, 0u, pssh, (uint32_t)pssh_len);

    int ok = pump_until(h, timeout_ms, done_challenge, &before_seq);

    sync_lock(&h->sync);
    if (h->rejected) {
        vine_set_error("CreateSessionAndGenerateRequest rejected (exc=%u code=%u): %s",
                       h->reject_exc, h->reject_code, h->reject_msg);
        sync_unlock(&h->sync);
        return VINE_ERR_REJECTED;
    }
    if (!ok || h->challenge_seq <= before_seq || !h->challenge || h->challenge_len == 0) {
        sync_unlock(&h->sync);
        vine_set_error("timed out waiting for session challenge");
        return VINE_ERR_TIMEOUT;
    }

    memcpy(session->session_id, h->session_id, h->session_id_len + 1);
    session->session_id_len = h->session_id_len;

    uint8_t *buf = (uint8_t *)malloc(h->challenge_len);
    if (!buf) {
        sync_unlock(&h->sync);
        vine_set_error("out of memory");
        return VINE_ERR_NOMEM;
    }
    memcpy(buf, h->challenge, h->challenge_len);
    size_t len = h->challenge_len;
    sync_unlock(&h->sync);

    *out_challenge = buf;
    *out_len = len;
    return VINE_OK;
}

int vine_session_update(vine_session *session,
                        const uint8_t *license,
                        size_t license_len,
                        uint32_t timeout_ms)
{
    if (!session || !session->cdm || !license || !license_len) {
        vine_set_error("invalid argument to vine_session_update");
        return VINE_ERR_INVALID;
    }

    VineHost *h = &session->cdm->host;
    if (!timeout_ms)
        timeout_ms = 30000u;

    uint32_t promise = session->cdm->next_promise++;
    uint32_t before_seq;
    sync_lock(&h->sync);
    h->rejected = 0;
    h->reject_msg[0] = '\0';
    h->nkeys = 0;
    before_seq = h->keys_seq;
    sync_unlock(&h->sync);

    typedef void (VINE_MSA *upd_fn)(void *, uint32_t, const char *, uint32_t, const uint8_t *, uint32_t);
    ((upd_fn)h->cdm_vtbl[5])(h->cdm_inst, promise,
                             session->session_id_len ? session->session_id : NULL,
                             session->session_id_len,
                             license, (uint32_t)license_len);

    int ok = pump_until(h, timeout_ms, done_keys, &before_seq);

    sync_lock(&h->sync);
    if (h->rejected) {
        vine_set_error("UpdateSession rejected (exc=%u code=%u): %s",
                       h->reject_exc, h->reject_code, h->reject_msg);
        sync_unlock(&h->sync);
        return VINE_ERR_REJECTED;
    }
    if (!ok || h->keys_seq <= before_seq) {
        sync_unlock(&h->sync);
        vine_set_error("timed out waiting for session keys");
        return VINE_ERR_TIMEOUT;
    }

    session->nkeys = h->nkeys;
    if (h->nkeys > 0)
        memcpy(session->keys, h->keys, h->nkeys * sizeof(vine_key_info));
    sync_unlock(&h->sync);
    return VINE_OK;
}

size_t vine_session_key_count(const vine_session *session)
{
    return session ? session->nkeys : 0;
}

int vine_session_key_info(const vine_session *session,
                          size_t index,
                          vine_key_info *out)
{
    if (!session || !out || index >= session->nkeys)
        return VINE_ERR_INVALID;
    *out = session->keys[index];
    return VINE_OK;
}

int vine_session_extract_key(vine_session *session,
                             const uint8_t *kid,
                             const uint8_t *sample,
                             size_t sample_len,
                             const vine_extract_opts *opts,
                             vine_key *out_key)
{
    if (!session || !session->cdm || !out_key) {
        vine_set_error("invalid argument to vine_session_extract_key");
        return VINE_ERR_INVALID;
    }

    uint8_t target_kid[16];
    uint32_t status = 0;
    if (kid) {
        memcpy(target_kid, kid, 16);
        for (size_t i = 0; i < session->nkeys; i++) {
            if (memcmp(session->keys[i].kid, kid, 16) == 0) {
                status = session->keys[i].status;
                break;
            }
        }
    } else if (session->nkeys > 0) {
        memcpy(target_kid, session->keys[0].kid, 16);
        status = session->keys[0].status;
    } else {
        vine_set_error("no KID available in session");
        return VINE_ERR_NOT_FOUND;
    }

    return vine_extract_key_impl(session->cdm->base,
                                 &session->cdm->profile,
                                 target_kid,
                                 status,
                                 sample,
                                 sample_len,
                                 opts,
                                 out_key);
}
