/* vine native: run the Windows CDM inside a Linux process, without Wine.
 *
 * The image is mapped at its preferred base, imports are bound to a small
 * Win32 surface implemented over POSIX, and the CDM is driven through the
 * same interface the Python runtime uses.  Everything the DLL can call is
 * ms_abi, so the MS x64 register file (including xmm6-15) is preserved.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int32_t i32;
typedef int64_t i64;

#define MSA __attribute__((ms_abi))
#define EXPORT(name) __attribute__((used, visibility("default"))) name

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
#ifndef ARCH_SET_GS
#define ARCH_SET_GS 0x1001
#endif
#ifndef PR_SET_SYSCALL_USER_DISPATCH
#define PR_SET_SYSCALL_USER_DISPATCH 59
#endif
#ifndef PR_SYS_DISPATCH_OFF
#define PR_SYS_DISPATCH_OFF 0
#endif
#ifndef PR_SYS_DISPATCH_ON
#define PR_SYS_DISPATCH_ON 1
#endif
#ifndef SYSCALL_DISPATCH_FILTER_ALLOW
#define SYSCALL_DISPATCH_FILTER_ALLOW 0
#endif
#ifndef SYSCALL_DISPATCH_FILTER_BLOCK
#define SYSCALL_DISPATCH_FILTER_BLOCK 1
#endif
#ifndef SYS_USER_DISPATCH
#define SYS_USER_DISPATCH 2
#endif

/* --------------------------------------------------------------- symbols
 * Our own ELF symbol table, read once at startup, so a crash report can name
 * the function it landed in without calling back into the loader. */
typedef struct {
    u64 addr;
    const char *name;
} Sym;

static Sym g_syms[2048];
static int g_nsyms;
static u64 g_exe_base;

static void load_syms(void)
{
    Dl_info info;
    if (dladdr((void *)(uintptr_t)&load_syms, &info))
        g_exe_base = (u64)(uintptr_t)info.dli_fbase;

    int fd = open("/proc/self/exe", O_RDONLY);
    if (fd < 0)
        return;
    struct stat st;
    if (fstat(fd, &st) || st.st_size <= 0 || st.st_size > (off_t)64 << 20) {
        close(fd);
        return;
    }
    u8 *img = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (img == MAP_FAILED)
        return;
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)img;
    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) == 0 && eh->e_shoff &&
        eh->e_shoff < (u64)st.st_size) {
        const Elf64_Shdr *sh = (const Elf64_Shdr *)(img + eh->e_shoff);
        for (int i = 0; i < eh->e_shnum && i < 64; i++) {
            if (sh[i].sh_type != SHT_SYMTAB || sh[i].sh_link >= eh->e_shnum)
                continue;
            const Elf64_Sym *sym = (const Elf64_Sym *)(img + sh[i].sh_offset);
            const char *str = (const char *)(img + sh[sh[i].sh_link].sh_offset);
            size_t n = sh[i].sh_size / sizeof *sym;
            for (size_t k = 0; k < n && g_nsyms < 2048; k++) {
                if (ELF64_ST_TYPE(sym[k].st_info) != STT_FUNC || !sym[k].st_value)
                    continue;
                g_syms[g_nsyms].addr = sym[k].st_value;
                g_syms[g_nsyms].name = strdup(str + sym[k].st_name);
                g_nsyms++;
            }
        }
    }
    munmap(img, (size_t)st.st_size);

    for (int i = 1; i < g_nsyms; i++) {
        Sym v = g_syms[i];
        int j = i - 1;
        while (j >= 0 && g_syms[j].addr > v.addr) {
            g_syms[j + 1] = g_syms[j];
            j--;
        }
        g_syms[j + 1] = v;
    }
}

static const char *sym_name(u64 addr, u64 *off)
{
    static int syms_loaded;
    if (!syms_loaded) {
        syms_loaded = 1;
        load_syms();
    }
    u64 rva = addr - g_exe_base;
    const char *best = NULL;
    u64 best_addr = 0;
    for (int i = 0; i < g_nsyms; i++) {
        if (g_syms[i].addr > rva)
            break;
        best = g_syms[i].name;
        best_addr = g_syms[i].addr;
    }
    if (off)
        *off = best ? rva - best_addr : 0;
    return best;
}

/* ---------------------------------------------------------------- image */

static u8 *g_base;
static u64 g_img_size;
static u64 g_pref_base;
static u8 *g_file;
static size_t g_file_len;
static u32 g_pe;
static u32 g_entry;
static u32 g_dir[16][2];

static u16 rd16(const void *p) { u16 v; memcpy(&v, p, 2); return v; }
static u32 rd32(const void *p) { u32 v; memcpy(&v, p, 4); return v; }
static u64 rd64(const void *p) { u64 v; memcpy(&v, p, 8); return v; }

static void *at(u32 rva) { return g_base + rva; }

static u32 export_rva(const char *name)
{
    u32 rva = g_dir[0][0];
    if (!rva)
        return 0;
    u8 *e = at(rva);
    u32 nfun = rd32(e + 20);
    u32 nname = rd32(e + 24);
    u32 afun = rd32(e + 28);
    u32 aname = rd32(e + 32);
    u32 aord = rd32(e + 36);
    (void)nfun;
    for (u32 i = 0; i < nname; i++) {
        u32 nr = rd32(at(aname) + i * 4);
        const char *s = at(nr);
        if (strcmp(s, name))
            continue;
        u16 oi = rd16(at(aord) + i * 2);
        return rd32(at(afun) + oi * 4);
    }
    return 0;
}

/* --------------------------------------------------------------- thunks */

static u8 *g_thunks;
static int g_nthunks;
static char g_thunk_name[1024][96];

/* trace thunks: same shape as the missing stubs, but they log and then
 * tail-call the real implementation with the argument registers intact. */
static u8 *g_tthunks;
static int g_ntthunks;
static char g_tname[4096][64];
static int g_trace;

static MSA void trace_hit(u64 id)
{
    fprintf(stderr, "[trace] %s\n", g_tname[id]);
}

static void *make_trace(const char *dll, const char *name, void *target)
{
    if (g_ntthunks >= 4096)
        return target;
    int id = g_ntthunks++;
    snprintf(g_tname[id], sizeof g_tname[id], "%s!%s", dll, name);
    u8 *p = g_tthunks + (size_t)id * 256;
    u64 idv = (u64)id;
    u64 log = (u64)(uintptr_t)trace_hit;
    u64 dst = (u64)(uintptr_t)target;
    int k = 0;
    p[k++] = 0x51;                          /* push rcx */
    p[k++] = 0x52;                          /* push rdx */
    p[k++] = 0x41; p[k++] = 0x50;           /* push r8  */
    p[k++] = 0x41; p[k++] = 0x51;           /* push r9  */
    p[k++] = 0x48; p[k++] = 0x81; p[k++] = 0xEC;    /* sub rsp, 0xc8 */
    p[k++] = 0xC8; p[k++] = 0x00; p[k++] = 0x00; p[k++] = 0x00;
    for (int i = 0; i < 10; i++) {          /* save xmm6-15 */
        int reg = 6 + i;
        u32 disp = 0x28 + (u32)i * 16;
        p[k++] = 0xF3;
        if (reg >= 8)
            p[k++] = 0x44;
        p[k++] = 0x0F; p[k++] = 0x7F;
        p[k++] = (u8)(0x80 | ((reg & 7) << 3) | 4); p[k++] = 0x24;
        memcpy(p + k, &disp, 4);
        k += 4;
    }
    p[k++] = 0x48; p[k++] = 0xB9; memcpy(p + k, &idv, 8); k += 8; /* mov rcx, id */
    p[k++] = 0x48; p[k++] = 0xB8; memcpy(p + k, &log, 8); k += 8; /* mov rax, log */
    p[k++] = 0xFF; p[k++] = 0xD0;           /* call rax */
    for (int i = 0; i < 10; i++) {          /* restore xmm6-15 */
        int reg = 6 + i;
        u32 disp = 0x28 + (u32)i * 16;
        p[k++] = 0xF3;
        if (reg >= 8)
            p[k++] = 0x44;
        p[k++] = 0x0F; p[k++] = 0x6F;
        p[k++] = (u8)(0x80 | ((reg & 7) << 3) | 4); p[k++] = 0x24;
        memcpy(p + k, &disp, 4);
        k += 4;
    }
    p[k++] = 0x48; p[k++] = 0x81; p[k++] = 0xC4;    /* add rsp, 0xc8 */
    p[k++] = 0xC8; p[k++] = 0x00; p[k++] = 0x00; p[k++] = 0x00;
    p[k++] = 0x41; p[k++] = 0x59;           /* pop r9  */
    p[k++] = 0x41; p[k++] = 0x58;           /* pop r8  */
    p[k++] = 0x5A;                          /* pop rdx */
    p[k++] = 0x59;                          /* pop rcx */
    p[k++] = 0x48; p[k++] = 0xB8; memcpy(p + k, &dst, 8); k += 8; /* mov rax, dst */
    p[k++] = 0xFF; p[k++] = 0xE0;           /* jmp rax */
    return p;
}

static MSA u64 report_missing(u64 id)
{
    fprintf(stderr, "[import] missing %s\n", g_thunk_name[id]);
    return 0;
}

static void *make_thunk(const char *dll, const char *name)
{
    if (g_nthunks >= 1024)
        return (void *)report_missing;
    int id = g_nthunks++;
    snprintf(g_thunk_name[id], sizeof g_thunk_name[id], "%s!%s", dll, name);
    u8 *p = g_thunks + (size_t)id * 32;
    u64 idv = (u64)id;
    u64 fn = (u64)(uintptr_t)report_missing;
    p[0] = 0x48; p[1] = 0xB9; memcpy(p + 2, &idv, 8);   /* mov rcx, id   */
    p[10] = 0x48; p[11] = 0xB8; memcpy(p + 12, &fn, 8); /* mov rax, fn   */
    p[20] = 0xFF; p[21] = 0xE0;                         /* jmp rax       */
    return p;
}

/* ------------------------------------------------------------ win32 api */

typedef struct {
    u64 exception_list;
    u64 stack_base;
    u64 stack_limit;
    u64 subsystem_tib;
    u64 fiber_data;
    u64 arbitrary;
    u64 self;
    u64 env_ptr;
    u32 pid;
    u32 tid;
    u64 rpc;
    u64 rpc2;
    u64 tls_ptr;
    u64 peb;
    u32 last_error;
    u32 owned_cs;
    u8 pad0[0x1480 - 0x70];
    u64 tls_slots[64];
    u8 pad1[0x17c8 - 0x1680];
    u64 tls_expansion;
    int hidden_from_debugger;
    u8 tail[0x2000 - 0x17d4];
} Teb;

typedef struct {
    u8 pad0[0x02];
    u8 being_debugged;
    u8 pad1[0x0d];
    u64 image_base;     /* +0x10 */
    u64 ldr;            /* +0x18 */
    u64 params;         /* +0x20 */
    u64 subsystem;      /* +0x28 */
    u64 heap;           /* +0x30 */
    u8 pad2[0xbc - 0x38];
    u32 nt_global_flag; /* +0xbc */
    u8 pad3[0x118 - 0xc0];
    u32 os_major;       /* +0x118 */
    u32 os_minor;       /* +0x11c */
    u16 os_build;       /* +0x120 */
    u16 os_csd;         /* +0x122 */
    u32 os_platform;    /* +0x124 */
    u8 rest[0x400 - 0x128];
} Peb;

typedef struct ListEntry {
    struct ListEntry *flink;
    struct ListEntry *blink;
} ListEntry;

typedef struct {
    u16 length;
    u16 max_length;
    u32 pad;
    u16 *buffer;
} UnicodeString;

typedef struct {
    u32 length;
    u8 initialized;
    u8 pad0[3];
    void *ss_handle;
    ListEntry in_load_order;   /* +0x10 */
    ListEntry in_memory_order; /* +0x20 */
    ListEntry in_init_order;   /* +0x30 */
} PebLdrData;

typedef struct {
    ListEntry in_load_order;   /* +0x00 */
    ListEntry in_memory_order; /* +0x10 */
    ListEntry in_init_order;   /* +0x20 */
    void *dll_base;            /* +0x30 */
    void *entry_point;         /* +0x38 */
    u32 size_of_image;         /* +0x40 */
    u32 pad0;
    UnicodeString full_name;   /* +0x48 */
    UnicodeString base_name;   /* +0x58 */
    u32 flags;                 /* +0x68 */
    u16 load_count;            /* +0x6c */
    u16 tls_index;             /* +0x6e */
} LdrEntry;

static Teb g_teb;
static Peb g_peb;
static PebLdrData g_ldr_data;
static LdrEntry g_ldr_mod[4];
static u16 g_ldr_full[4][128];
static u16 g_ldr_base[4][64];
static u64 g_params[64];
static u8 *g_ntdll_base;
static u8 *g_k32_base;
static u64 g_sud_allow_off;
static u64 g_sud_allow_len;
static volatile unsigned char g_sud_sel = 1; /* SYSCALL_DISPATCH_FILTER_BLOCK */
static int g_sud_active;
static int g_patch_active;
static u64 g_patched_sites[512];
static int g_npatched;
static int g_fault_installed;
static int g_nt_log;
static int g_verbose = 1;

#define VLOG(...) do { if (g_verbose) printf(__VA_ARGS__); } while (0)

static pthread_key_t g_teb_key;
static int g_teb_key_ready;

static __attribute__((noinline)) Teb *cur_teb(void)
{
    if (g_teb_key_ready) {
        Teb *t = (Teb *)pthread_getspecific(g_teb_key);
        if (t)
            return t;
    }
    return &g_teb;
}
static __attribute__((noinline)) u32 get_last_error(void) { return cur_teb()->last_error; }
static __attribute__((noinline)) void set_last_error(u32 e) { cur_teb()->last_error = e; }

/* ------------------------------------------------------------ posix bits */

static u64 now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (u64)ts.tv_sec * 1000 + (u64)ts.tv_nsec / 1000000;
}

static u64 now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (u64)ts.tv_sec * 1000000000ull + (u64)ts.tv_nsec;
}

static int utf8_to_utf16(const char *s, int n, u16 *out, int cap)
{
    int i = 0, o = 0;
    if (n < 0)
        n = (int)strlen(s);
    while (i < n) {
        u32 c = (u8)s[i++];
        if (c < 0x80) {
            /* one byte */
        } else if ((c & 0xe0) == 0xc0) {
            u32 c1 = (u8)s[i++];
            c = ((c & 0x1f) << 6) | (c1 & 0x3f);
        } else if ((c & 0xf0) == 0xe0) {
            u32 c1 = (u8)s[i++];
            u32 c2 = (u8)s[i++];
            c = ((c & 0x0f) << 12) | ((c1 & 0x3f) << 6) | (c2 & 0x3f);
        } else {
            u32 c1 = (u8)s[i++];
            u32 c2 = (u8)s[i++];
            u32 c3 = (u8)s[i++];
            c = ((c & 0x07) << 18) | ((c1 & 0x3f) << 12) | ((c2 & 0x3f) << 6) |
                (c3 & 0x3f);
        }
        if (c >= 0x10000) {
            c -= 0x10000;
            if (out && o + 1 < cap) {
                out[o] = (u16)(0xd800 | (c >> 10));
                out[o + 1] = (u16)(0xdc00 | (c & 0x3ff));
            }
            o += 2;
        } else {
            if (out && o < cap)
                out[o] = (u16)c;
            o++;
        }
    }
    return o;
}

static int utf16_to_utf8(const u16 *s, int n, char *out, int cap)
{
    int i = 0, o = 0;
    if (n < 0) {
        n = 0;
        while (s[n])
            n++;
    }
    while (i < n) {
        u32 c = s[i++];
        if (c >= 0xd800 && c < 0xdc00 && i < n)
            c = 0x10000 + ((c - 0xd800) << 10) + (s[i++] - 0xdc00);
        char b[4];
        int k = 0;
        if (c < 0x80) {
            b[k++] = (char)c;
        } else if (c < 0x800) {
            b[k++] = (char)(0xc0 | (c >> 6));
            b[k++] = (char)(0x80 | (c & 0x3f));
        } else if (c < 0x10000) {
            b[k++] = (char)(0xe0 | (c >> 12));
            b[k++] = (char)(0x80 | ((c >> 6) & 0x3f));
            b[k++] = (char)(0x80 | (c & 0x3f));
        } else {
            b[k++] = (char)(0xf0 | (c >> 18));
            b[k++] = (char)(0x80 | ((c >> 12) & 0x3f));
            b[k++] = (char)(0x80 | ((c >> 6) & 0x3f));
            b[k++] = (char)(0x80 | (c & 0x3f));
        }
        for (int j = 0; j < k; j++)
            if (out && o < cap)
                out[o] = b[j];
        o += k;
    }
    return o;
}

static void copy_w(u16 *dst, int cap, const char *s)
{
    if (!dst || cap <= 0)
        return;
    int n = utf8_to_utf16(s, -1, dst, cap - 1);
    if (n > cap - 1)
        n = cap - 1;
    dst[n] = 0;
}

/* --------------------------------------------------------------- shims */

static void *find_import(const char *name);

static MSA void *s_GetProcessHeap(void) { return (void *)0x1000; }

typedef struct HeapHdr {
    u64 size;
    struct HeapHdr *prev;
    struct HeapHdr *next;
    u64 _pad;
} HeapHdr;

static pthread_mutex_t g_heap_lock = PTHREAD_MUTEX_INITIALIZER;
static HeapHdr *g_heap_head;

static void heap_link_locked(HeapHdr *h)
{
    h->prev = NULL;
    h->next = g_heap_head;
    if (g_heap_head)
        g_heap_head->prev = h;
    g_heap_head = h;
}

static void heap_unlink_locked(HeapHdr *h)
{
    if (h->prev)
        h->prev->next = h->next;
    else if (g_heap_head == h)
        g_heap_head = h->next;
    if (h->next)
        h->next->prev = h->prev;
    h->prev = h->next = NULL;
}

static MSA void *s_HeapAlloc(void *heap, u32 flags, u64 bytes)
{
    (void)heap;
    HeapHdr *h = malloc((size_t)bytes + sizeof(HeapHdr));
    if (!h)
        return NULL;
    h->size = bytes;
    h->_pad = 0;
    pthread_mutex_lock(&g_heap_lock);
    heap_link_locked(h);
    pthread_mutex_unlock(&g_heap_lock);
    u8 *out = (u8 *)(h + 1);
    if (flags & 8)
        memset(out, 0, (size_t)bytes);
    return out;
}

static MSA int s_HeapFree(void *heap, u32 flags, void *p)
{
    (void)heap; (void)flags;
    if (p) {
        HeapHdr *h = (HeapHdr *)p - 1;
        pthread_mutex_lock(&g_heap_lock);
        heap_unlink_locked(h);
        free(h);
        pthread_mutex_unlock(&g_heap_lock);
    }
    return 1;
}

static MSA u64 s_HeapSize(void *heap, u32 flags, const void *p)
{
    (void)heap; (void)flags;
    return p ? ((const HeapHdr *)p - 1)->size : (u64)-1;
}

static MSA void *s_HeapReAlloc(void *heap, u32 flags, void *p, u64 bytes)
{
    if (!p)
        return s_HeapAlloc(heap, flags, bytes);
    HeapHdr *h = (HeapHdr *)p - 1;
    u64 old = h->size;
    pthread_mutex_lock(&g_heap_lock);
    heap_unlink_locked(h);
    pthread_mutex_unlock(&g_heap_lock);
    HeapHdr *q = realloc(h, (size_t)bytes + sizeof(HeapHdr));
    if (!q) {
        pthread_mutex_lock(&g_heap_lock);
        heap_link_locked(h);
        pthread_mutex_unlock(&g_heap_lock);
        return NULL;
    }
    q->size = bytes;
    pthread_mutex_lock(&g_heap_lock);
    heap_link_locked(q);
    pthread_mutex_unlock(&g_heap_lock);
    u8 *out = (u8 *)(q + 1);
    if ((flags & 8) && bytes > old)
        memset(out + old, 0, (size_t)(bytes - old));
    return out;
}

static MSA int s_HeapDestroy(void *heap) { (void)heap; return 1; }

typedef struct { void *addr; u64 size; } Region;
typedef struct { u64 lo; u64 hi; } Span;
static pthread_mutex_t g_vm_lock = PTHREAD_MUTEX_INITIALIZER;
static Region g_regions[4096];
static int g_nregions;
static Span g_comm[8192];
static int g_ncomm;

static void vm_commit_add_locked(u64 lo, u64 hi)
{
    if (hi <= lo)
        return;
    for (int i = 0; i < g_ncomm; i++) {
        if (g_comm[i].hi >= lo && g_comm[i].lo <= hi) {
            if (lo < g_comm[i].lo)
                g_comm[i].lo = lo;
            if (hi > g_comm[i].hi)
                g_comm[i].hi = hi;
            return;
        }
    }
    if (g_ncomm < 8192) {
        g_comm[g_ncomm].lo = lo;
        g_comm[g_ncomm].hi = hi;
        g_ncomm++;
    }
}

static void vm_commit_del_locked(u64 lo, u64 hi)
{
    if (hi <= lo)
        return;
    for (int i = 0; i < g_ncomm;) {
        if (g_comm[i].hi <= lo || g_comm[i].lo >= hi) {
            i++;
            continue;
        }
        if (lo <= g_comm[i].lo && hi >= g_comm[i].hi) {
            g_comm[i] = g_comm[--g_ncomm];
            continue;
        }
        if (lo > g_comm[i].lo && hi < g_comm[i].hi) {
            u64 old_hi = g_comm[i].hi;
            g_comm[i].hi = lo;
            if (g_ncomm < 8192) {
                g_comm[g_ncomm].lo = hi;
                g_comm[g_ncomm].hi = old_hi;
                g_ncomm++;
            }
            i++;
            continue;
        }
        if (lo <= g_comm[i].lo)
            g_comm[i].lo = hi;
        else
            g_comm[i].hi = lo;
        i++;
    }
}

static int win_prot_to_posix(u32 prot)
{
    switch (prot & 0xff) {
    case 0x01: return PROT_NONE;
    case 0x02: return PROT_READ;
    case 0x04:
    case 0x08: return PROT_READ | PROT_WRITE;
    case 0x10: return PROT_EXEC;
    case 0x20: return PROT_READ | PROT_EXEC;
    case 0x40:
    case 0x80: return PROT_READ | PROT_WRITE | PROT_EXEC;
    default:   return PROT_READ | PROT_WRITE;
    }
}

static int vm_contains_locked(u64 a, u64 size)
{
    for (int i = 0; i < g_nregions; i++) {
        u64 b = (u64)(uintptr_t)g_regions[i].addr;
        u64 e = b + ((g_regions[i].size + 0xfff) & ~0xfffull);
        if (a >= b && a + size <= e)
            return 1;
    }
    return 0;
}

static MSA void *s_VirtualAlloc(void *addr, u64 size, u32 type, u32 prot)
{
    if (!size)
        size = 0x1000;
    int commit = (type & 0x1000) != 0;
    int reserve = (type & 0x2000) != 0;
    int pprot = commit ? win_prot_to_posix(prot) : PROT_NONE;

    if (addr && commit) {
        u64 a = (u64)(uintptr_t)addr;
        u64 page = a & ~0xfffull;
        u64 end = (a + size + 0xfffull) & ~0xfffull;
        pthread_mutex_lock(&g_vm_lock);
        int inside = vm_contains_locked(a, size);
        pthread_mutex_unlock(&g_vm_lock);
        if (!reserve || inside) {
            if (mprotect((void *)(uintptr_t)page, (size_t)(end - page), pprot) == 0) {
                pthread_mutex_lock(&g_vm_lock);
                if (pprot & PROT_READ)
                    vm_commit_add_locked(page, end);
                else
                    vm_commit_del_locked(page, end);
                pthread_mutex_unlock(&g_vm_lock);
                return addr;
            }
        }
    }

    u64 a = (u64)(uintptr_t)addr;
    u64 page = a & ~0xfffull;
    u64 map_len = addr ? (((a + size + 0xfffull) & ~0xfffull) - page)
                       : ((size + 0xfffull) & ~0xfffull);
    int flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE;
    if (addr)
        flags |= MAP_FIXED_NOREPLACE;
    void *p = mmap(addr ? (void *)(uintptr_t)page : NULL, (size_t)map_len, pprot, flags, -1, 0);
    if (p == MAP_FAILED) {
        if (!addr || (reserve && !commit)) {
            if (!addr)
                fprintf(stderr, "[vm] alloc %p %llu failed: %s\n", addr,
                        (unsigned long long)size, strerror(errno));
            return NULL;
        }
        p = mmap(NULL, (size_t)map_len, pprot,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        if (p == MAP_FAILED) {
            fprintf(stderr, "[vm] alloc %p %llu failed: %s\n", addr,
                    (unsigned long long)size, strerror(errno));
            return NULL;
        }
    }
    pthread_mutex_lock(&g_vm_lock);
    if (g_nregions < 4096) {
        g_regions[g_nregions].addr = p;
        g_regions[g_nregions].size = map_len;
        g_nregions++;
    }
    if (commit && (pprot & PROT_READ))
        vm_commit_add_locked((u64)(uintptr_t)p, (u64)(uintptr_t)p + map_len);
    pthread_mutex_unlock(&g_vm_lock);
    return p;
}

static MSA int s_VirtualFree(void *addr, u64 size, u32 type)
{
    if (!addr)
        return 1;
    if ((type & 0x4000) && !(type & 0x8000)) { /* MEM_DECOMMIT */
        u64 a = (u64)(uintptr_t)addr;
        u64 page = a & ~0xfffull;
        u64 end = (a + (size ? size : 0x1000) + 0xfffull) & ~0xfffull;
        pthread_mutex_lock(&g_vm_lock);
        int inside = vm_contains_locked(a, size ? size : 0x1000);
        if (inside) {
            vm_commit_del_locked(page, end);
            madvise((void *)(uintptr_t)page, (size_t)(end - page), MADV_DONTNEED);
            mprotect((void *)(uintptr_t)page, (size_t)(end - page), PROT_NONE);
        }
        pthread_mutex_unlock(&g_vm_lock);
        return 1;
    }
    pthread_mutex_lock(&g_vm_lock);
    for (int i = 0; i < g_nregions; i++) {
        if (g_regions[i].addr == addr) {
            u64 len = size ? ((size + 0xfffull) & ~0xfffull) : g_regions[i].size;
            g_regions[i] = g_regions[--g_nregions];
            vm_commit_del_locked((u64)(uintptr_t)addr, (u64)(uintptr_t)addr + len);
            munmap(addr, (size_t)len);
            pthread_mutex_unlock(&g_vm_lock);
            return 1;
        }
    }
    pthread_mutex_unlock(&g_vm_lock);
    return 1;
}

static MSA int s_VirtualProtect(void *addr, u64 size, u32 prot, u32 *old)
{
    if (old)
        *old = 0x40;
    if (!addr || !size)
        return 1;
    u64 a = (u64)(uintptr_t)addr;
    int in_pe = g_base && a >= (u64)(uintptr_t)g_base &&
                a + size <= (u64)(uintptr_t)g_base + g_img_size;
    u64 page = a & ~0xfffull;
    u64 end = (a + size + 0xfffull) & ~0xfffull;
    int pprot = win_prot_to_posix(prot);
    pthread_mutex_lock(&g_vm_lock);
    int in_vm = vm_contains_locked(a, size);
    if (in_pe || in_vm) {
        if (mprotect((void *)(uintptr_t)page, (size_t)(end - page), pprot) == 0 && in_vm) {
            if (pprot & PROT_READ)
                vm_commit_add_locked(page, end);
            else
                vm_commit_del_locked(page, end);
        }
    }
    pthread_mutex_unlock(&g_vm_lock);
    return 1;
}

static u64 query_vm(const void *addr, void *info, u64 len)
{
    if (len < 48 || !info)
        return 0;
    u8 *m = info;
    memset(m, 0, 48);
    u64 a = (u64)(uintptr_t)addr;
    u64 page = a & ~0xfffull;
    if (g_base && a >= (u64)(uintptr_t)g_base &&
        a < (u64)(uintptr_t)g_base + g_img_size) {
        *(u64 *)(m + 0) = page;
        *(u64 *)(m + 8) = (u64)(uintptr_t)g_base;
        *(u32 *)(m + 16) = 0x40;
        *(u64 *)(m + 24) = ((u64)(uintptr_t)g_base + g_img_size) - page;
        *(u32 *)(m + 32) = 0x1000;
        *(u32 *)(m + 36) = 0x40;
        *(u32 *)(m + 40) = 0x1000000;
        return 48;
    }
    if (g_ntdll_base && a >= (u64)(uintptr_t)g_ntdll_base &&
        a < (u64)(uintptr_t)g_ntdll_base + 0x4000) {
        *(u64 *)(m + 0) = page;
        *(u64 *)(m + 8) = (u64)(uintptr_t)g_ntdll_base;
        *(u32 *)(m + 16) = 0x40;
        *(u64 *)(m + 24) = ((u64)(uintptr_t)g_ntdll_base + 0x4000) - page;
        *(u32 *)(m + 32) = 0x1000;
        *(u32 *)(m + 36) = 0x40;
        *(u32 *)(m + 40) = 0x1000000;
        return 48;
    }
    if (g_k32_base && a >= (u64)(uintptr_t)g_k32_base &&
        a < (u64)(uintptr_t)g_k32_base + 0x4000) {
        *(u64 *)(m + 0) = page;
        *(u64 *)(m + 8) = (u64)(uintptr_t)g_k32_base;
        *(u32 *)(m + 16) = 0x40;
        *(u64 *)(m + 24) = ((u64)(uintptr_t)g_k32_base + 0x4000) - page;
        *(u32 *)(m + 32) = 0x1000;
        *(u32 *)(m + 36) = 0x40;
        *(u32 *)(m + 40) = 0x1000000;
        return 48;
    }
    for (int i = 0; i < g_nregions; i++) {
        u64 b = (u64)(uintptr_t)g_regions[i].addr;
        u64 e = b + ((g_regions[i].size + 0xfff) & ~0xfffull);
        if (a >= b && a < e) {
            *(u64 *)(m + 0) = page;
            *(u64 *)(m + 8) = b;
            *(u32 *)(m + 16) = 0x40;
            *(u64 *)(m + 24) = e - page;
            *(u32 *)(m + 32) = 0x1000;
            *(u32 *)(m + 36) = 0x40;
            *(u32 *)(m + 40) = 0x20000;
            return 48;
        }
    }
    *(u64 *)(m + 0) = page;
    *(u64 *)(m + 8) = page;
    *(u32 *)(m + 16) = 0x04;
    *(u64 *)(m + 24) = 0x1000;
    *(u32 *)(m + 32) = 0x1000;
    *(u32 *)(m + 36) = 0x04;
    *(u32 *)(m + 40) = 0x20000;
    return 48;
}

static MSA u64 s_VirtualQuery(const void *addr, void *info, u64 len)
{
    return query_vm(addr, info, len);
}

static MSA u32 s_GetLastError(void) { return get_last_error(); }
static MSA void s_SetLastError(u32 e) { set_last_error(e); }
static MSA void *s_GetCurrentProcess(void) { return (void *)-1; }
static MSA u32 s_GetCurrentProcessId(void) { return (u32)getpid(); }
static MSA void *s_GetCurrentThread(void) { return (void *)-2; }
static MSA u32 s_GetCurrentThreadId(void) { return (u32)syscall(SYS_gettid); }
static MSA u32 s_GetThreadId(void *h);
static MSA int s_IsDebuggerPresent(void) { return 0; }
static MSA u64 s_EncodePointer(u64 p) { return p; }
static MSA u64 s_DecodePointer(u64 p) { return p; }

static MSA void s_GetSystemTimeAsFileTime(u64 *ft)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    *ft = ((u64)ts.tv_sec + 11644473600ull) * 10000000ull + (u64)ts.tv_nsec / 100;
}

static MSA int s_QueryPerformanceCounter(u64 *v) { *v = now_ns(); return 1; }
static MSA int s_QueryPerformanceFrequency(u64 *v) { *v = 1000000000ull; return 1; }
static MSA u32 s_GetTickCount(void) { return (u32)now_ms(); }
static MSA u32 s_timeGetTime(void) { return (u32)now_ms(); }
static MSA u32 s_timeBeginPeriod(u32 p) { (void)p; return 0; }
static MSA u32 s_timeEndPeriod(u32 p) { (void)p; return 0; }
static MSA void s_Sleep(u32 ms) { usleep((useconds_t)ms * 1000); }
static MSA int s_SwitchToThread(void) { sched_yield(); return 1; }

static int g_cs_log;

#define CS_LOG(op, p)                                                          \
    do {                                                                       \
        if (g_cs_log)                                                          \
            fprintf(stderr, "[cs] %s %p from +%#llx\n", op, (void *)(p),       \
                    (unsigned long long)((u64)(uintptr_t)__builtin_return_address(0) - \
                                         (u64)(uintptr_t)g_base));          \
    } while (0)

static MSA void s_InitializeCriticalSection(void *cs)
{
    CS_LOG("init", cs);
    *(u64 *)cs = 0;
}
static MSA int s_InitializeCriticalSectionEx(void *cs, u32 spin, u32 flags)
{
    (void)spin; (void)flags;
    CS_LOG("init-ex", cs);
    *(u64 *)cs = 0;
    return 1;
}
static MSA int s_InitializeCriticalSectionAndSpinCount(void *cs, u32 spin)
{
    (void)spin;
    CS_LOG("init-spin", cs);
    *(u64 *)cs = 0;
    return 1;
}

/* recursive spin lock kept in the first word of the object */
static MSA void s_EnterCriticalSection(void *cs)
{
    CS_LOG("enter", cs);
    if (((uintptr_t)cs & 7) || (uintptr_t)cs < 0x10000) {
        u64 ra = (u64)(uintptr_t)__builtin_return_address(0);
        fprintf(stderr, "[cs] EnterCriticalSection(%p) from +%#llx\n", cs,
                (unsigned long long)(ra - (u64)(uintptr_t)g_base));
        _exit(73);
    }
    u32 tid = (u32)syscall(SYS_gettid);
    for (;;) {
        u32 v = __atomic_load_n((u32 *)cs, __ATOMIC_ACQUIRE);
        if (v == 0 && __atomic_compare_exchange_n((u32 *)cs, &v, tid, 0,
                                                  __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return;
        if (v == tid) {
            ((u32 *)cs)[1]++;
            return;
        }
        sched_yield();
    }
}

static MSA void s_LeaveCriticalSection(void *cs)
{
    CS_LOG("leave", cs);
    u32 tid = (u32)syscall(SYS_gettid);
    if (*(u32 *)cs == tid) {
        if (((u32 *)cs)[1]) {
            ((u32 *)cs)[1]--;
            return;
        }
        __atomic_store_n((u32 *)cs, 0, __ATOMIC_RELEASE);
    }
}

static MSA int s_TryEnterCriticalSection(void *cs)
{
    CS_LOG("try", cs);
    u32 tid = (u32)syscall(SYS_gettid);
    u32 v = __atomic_load_n((u32 *)cs, __ATOMIC_ACQUIRE);
    if (v == tid) {
        ((u32 *)cs)[1]++;
        return 1;
    }
    if (v == 0 && __atomic_compare_exchange_n((u32 *)cs, &v, tid, 0,
                                              __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return 1;
    return 0;
}

static MSA void s_DeleteCriticalSection(void *cs) { *(u64 *)cs = 0; }

static MSA void s_InitializeSRWLock(void *l) { *(u64 *)l = 0; }
static MSA void s_AcquireSRWLockExclusive(void *l) { s_EnterCriticalSection(l); }
static MSA void s_AcquireSRWLockShared(void *l) { s_EnterCriticalSection(l); }
static MSA void s_ReleaseSRWLockExclusive(void *l) { s_LeaveCriticalSection(l); }
static MSA void s_ReleaseSRWLockShared(void *l) { s_LeaveCriticalSection(l); }
static MSA int s_TryAcquireSRWLockExclusive(void *l) { return s_TryEnterCriticalSection(l); }

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    void *key;
    u64 seq;
    int used;
} CondSlot;

static pthread_mutex_t g_cv_lock = PTHREAD_MUTEX_INITIALIZER;
static CondSlot g_cvs[128];

static CondSlot *get_cv(void *cv)
{
    pthread_mutex_lock(&g_cv_lock);
    for (int i = 0; i < 128; i++) {
        if (g_cvs[i].used && g_cvs[i].key == cv) {
            pthread_mutex_unlock(&g_cv_lock);
            return &g_cvs[i];
        }
    }
    for (int i = 0; i < 128; i++) {
        if (!g_cvs[i].used) {
            g_cvs[i].used = 1;
            g_cvs[i].key = cv;
            g_cvs[i].seq = 0;
            pthread_mutex_init(&g_cvs[i].mu, NULL);
            pthread_cond_init(&g_cvs[i].cv, NULL);
            pthread_mutex_unlock(&g_cv_lock);
            return &g_cvs[i];
        }
    }
    pthread_mutex_unlock(&g_cv_lock);
    return NULL;
}

static struct timespec abs_deadline_ms(u32 ms)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += ms / 1000;
    ts.tv_nsec += (long)(ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec++;
        ts.tv_nsec -= 1000000000L;
    }
    return ts;
}

static MSA void s_InitializeConditionVariable(void *cv) { *(u64 *)cv = 0; }
static MSA int s_SleepConditionVariableCS(void *cv, void *cs, u32 ms)
{
    CondSlot *s = get_cv(cv);
    if (!s) {
        s_LeaveCriticalSection(cs);
        usleep((useconds_t)(ms > 20 ? 20 : ms) * 1000);
        s_EnterCriticalSection(cs);
        return 1;
    }
    pthread_mutex_lock(&s->mu);
    u64 seq = s->seq;
    s_LeaveCriticalSection(cs);
    int timed_out = 0;
    if (ms == 0xffffffff) {
        while (s->seq == seq)
            pthread_cond_wait(&s->cv, &s->mu);
    } else if (ms == 0) {
        timed_out = (s->seq == seq);
    } else {
        struct timespec dl = abs_deadline_ms(ms);
        while (s->seq == seq) {
            int r = pthread_cond_timedwait(&s->cv, &s->mu, &dl);
            if (r == ETIMEDOUT) {
                timed_out = (s->seq == seq);
                break;
            }
        }
    }
    pthread_mutex_unlock(&s->mu);
    s_EnterCriticalSection(cs);
    if (timed_out) {
        set_last_error(1460); /* ERROR_TIMEOUT */
        return 0;
    }
    return 1;
}
static MSA int s_SleepConditionVariableSRW(void *cv, void *l, u32 ms, u32 flags)
{
    (void)flags;
    return s_SleepConditionVariableCS(cv, l, ms);
}
static MSA void s_WakeConditionVariable(void *cv)
{
    CondSlot *s = get_cv(cv);
    if (!s)
        return;
    pthread_mutex_lock(&s->mu);
    s->seq++;
    pthread_cond_signal(&s->cv);
    pthread_mutex_unlock(&s->mu);
}
static MSA void s_WakeAllConditionVariable(void *cv)
{
    CondSlot *s = get_cv(cv);
    if (!s)
        return;
    pthread_mutex_lock(&s->mu);
    s->seq++;
    pthread_cond_broadcast(&s->cv);
    pthread_mutex_unlock(&s->mu);
}

enum { WOBJ_NONE = 0, WOBJ_EVENT = 1, WOBJ_SEM = 2, WOBJ_THREAD = 3 };

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    int kind;
    int manual;
    int signaled;
    i32 count;
    i32 max_count;
    u32 exit_code;
    u32 tid;
} WaitObj;

static pthread_mutex_t g_wobj_lock = PTHREAD_MUTEX_INITIALIZER;
static WaitObj g_wobj[256];

static int wobj_alloc(int kind)
{
    pthread_mutex_lock(&g_wobj_lock);
    for (int i = 1; i < 256; i++) {
        if (g_wobj[i].kind == WOBJ_NONE) {
            memset(&g_wobj[i], 0, sizeof g_wobj[i]);
            pthread_mutex_init(&g_wobj[i].mu, NULL);
            pthread_cond_init(&g_wobj[i].cv, NULL);
            g_wobj[i].kind = kind;
            pthread_mutex_unlock(&g_wobj_lock);
            return i;
        }
    }
    pthread_mutex_unlock(&g_wobj_lock);
    return 0;
}

static void *wobj_handle(int idx)
{
    return idx > 0 ? (void *)(uintptr_t)(0x3000 + idx * 16) : NULL;
}

static WaitObj *wobj_from_handle(void *h)
{
    uintptr_t v = (uintptr_t)h;
    if (v < 0x3010 || v >= 0x3000 + 256 * 16 || ((v - 0x3000) & 15))
        return NULL;
    int idx = (int)((v - 0x3000) >> 4);
    if (idx <= 0 || idx >= 256 || g_wobj[idx].kind == WOBJ_NONE)
        return NULL;
    return &g_wobj[idx];
}

static u32 wait_obj(void *h, u32 ms)
{
    WaitObj *o = wobj_from_handle(h);
    if (!o) {
        if (ms && ms != 0xffffffff)
            usleep((useconds_t)(ms > 5 ? 5 : ms) * 1000);
        return 0;
    }
    pthread_mutex_lock(&o->mu);
    int ready = 0;
    struct timespec dl;
    if (ms != 0 && ms != 0xffffffff)
        dl = abs_deadline_ms(ms);
    for (;;) {
        if (o->kind == WOBJ_EVENT || o->kind == WOBJ_THREAD)
            ready = o->signaled;
        else if (o->kind == WOBJ_SEM)
            ready = o->count > 0;
        if (ready)
            break;
        if (ms == 0) {
            pthread_mutex_unlock(&o->mu);
            return 0x102; /* WAIT_TIMEOUT */
        }
        if (ms == 0xffffffff) {
            pthread_cond_wait(&o->cv, &o->mu);
        } else {
            int r = pthread_cond_timedwait(&o->cv, &o->mu, &dl);
            if (r == ETIMEDOUT) {
                pthread_mutex_unlock(&o->mu);
                return 0x102;
            }
        }
    }
    if (o->kind == WOBJ_EVENT && !o->manual)
        o->signaled = 0;
    else if (o->kind == WOBJ_SEM)
        o->count--;
    pthread_mutex_unlock(&o->mu);
    return 0;
}

static MSA void *s_CreateEventW(void *sa, int manual, int initial, const u16 *name)
{
    (void)sa; (void)name;
    int idx = wobj_alloc(WOBJ_EVENT);
    if (!idx)
        return NULL;
    g_wobj[idx].manual = manual ? 1 : 0;
    g_wobj[idx].signaled = initial ? 1 : 0;
    return wobj_handle(idx);
}
static MSA int s_SetEvent(void *h)
{
    WaitObj *o = wobj_from_handle(h);
    if (!o || o->kind != WOBJ_EVENT)
        return 1;
    pthread_mutex_lock(&o->mu);
    o->signaled = 1;
    if (o->manual)
        pthread_cond_broadcast(&o->cv);
    else
        pthread_cond_signal(&o->cv);
    pthread_mutex_unlock(&o->mu);
    return 1;
}
static MSA int s_ResetEvent(void *h)
{
    WaitObj *o = wobj_from_handle(h);
    if (!o || o->kind != WOBJ_EVENT)
        return 1;
    pthread_mutex_lock(&o->mu);
    o->signaled = 0;
    pthread_mutex_unlock(&o->mu);
    return 1;
}
static MSA void *s_CreateSemaphoreW(void *sa, i32 initial, i32 max, const u16 *name)
{
    (void)sa; (void)name;
    int idx = wobj_alloc(WOBJ_SEM);
    if (!idx)
        return NULL;
    g_wobj[idx].count = initial;
    g_wobj[idx].max_count = max > 0 ? max : 0x7fffffff;
    return wobj_handle(idx);
}
static MSA int s_ReleaseSemaphore(void *h, i32 n, i32 *prev)
{
    WaitObj *o = wobj_from_handle(h);
    if (!o || o->kind != WOBJ_SEM) {
        if (prev)
            *prev = 0;
        return 1;
    }
    pthread_mutex_lock(&o->mu);
    if (prev)
        *prev = o->count;
    o->count += n;
    if (o->count > o->max_count)
        o->count = o->max_count;
    pthread_cond_broadcast(&o->cv);
    pthread_mutex_unlock(&o->mu);
    return 1;
}
static MSA u32 s_WaitForSingleObject(void *h, u32 ms)
{
    return wait_obj(h, ms);
}
static MSA u32 s_WaitForSingleObjectEx(void *h, u32 ms, int alert)
{
    (void)alert;
    return wait_obj(h, ms);
}

static MSA u32 s_GetThreadId(void *h)
{
    WaitObj *o = wobj_from_handle(h);
    if (o && o->kind == WOBJ_THREAD && o->tid)
        return o->tid;
    return (u32)syscall(SYS_gettid);
}

static pthread_mutex_t g_tls_lock = PTHREAD_MUTEX_INITIALIZER;
static u64 g_tls_used;

static MSA u32 s_TlsAlloc(void)
{
    pthread_mutex_lock(&g_tls_lock);
    for (u32 i = 0; i < 64; i++) {
        if (!(g_tls_used & (1ull << i))) {
            g_tls_used |= 1ull << i;
            cur_teb()->tls_slots[i] = 0;
            pthread_mutex_unlock(&g_tls_lock);
            return i;
        }
    }
    pthread_mutex_unlock(&g_tls_lock);
    return 0xffffffff;
}
static MSA int s_TlsFree(u32 i)
{
    pthread_mutex_lock(&g_tls_lock);
    if (i < 64) {
        g_tls_used &= ~(1ull << i);
        cur_teb()->tls_slots[i] = 0;
    }
    pthread_mutex_unlock(&g_tls_lock);
    return 1;
}
static MSA u64 s_TlsGetValue(u32 i)
{
    Teb *t = cur_teb();
    t->last_error = 0;
    return i < 64 ? t->tls_slots[i] : 0;
}
static MSA int s_TlsSetValue(u32 i, u64 v)
{
    if (i < 64)
        cur_teb()->tls_slots[i] = v;
    return 1;
}
static MSA u32 s_FlsAlloc(void *cb) { (void)cb; return s_TlsAlloc(); }
static MSA int s_FlsFree(u32 i) { return s_TlsFree(i); }
static MSA u64 s_FlsGetValue(u32 i) { return s_TlsGetValue(i); }
static MSA int s_FlsSetValue(u32 i, u64 v) { return s_TlsSetValue(i, v); }

static u64 module_for_name(const char *s)
{
    if (!s || !s[0])
        return (u64)(uintptr_t)g_base;
    if (!strcasecmp(s, "ntdll") || !strcasecmp(s, "ntdll.dll"))
        return (u64)(uintptr_t)g_ntdll_base;
    if (!strcasecmp(s, "kernel32") || !strcasecmp(s, "kernel32.dll") ||
        !strcasecmp(s, "kernelbase") || !strcasecmp(s, "kernelbase.dll"))
        return (u64)(uintptr_t)g_k32_base;
    if (!strncasecmp(s, "api-ms-win-", 11))
        return (u64)(uintptr_t)g_k32_base;
    if (!strcasecmp(s, "widevinecdm") || !strcasecmp(s, "widevinecdm.dll"))
        return (u64)(uintptr_t)g_base;
    return 0;
}

static MSA u64 s_GetModuleHandleW(const u16 *name)
{
    if (!name)
        return (u64)(uintptr_t)g_base;
    char buf[160];
    int n = utf16_to_utf8(name, -1, buf, (int)sizeof buf - 1);
    buf[n] = 0;
    u64 m = module_for_name(buf);
    return m ? m : (u64)(uintptr_t)g_base;
}
static MSA u64 s_GetModuleHandleA(const char *name)
{
    u64 m = module_for_name(name);
    return m ? m : (u64)(uintptr_t)g_base;
}
static MSA int s_GetModuleHandleExW(u32 flags, const u16 *name, void **out)
{
    if (flags & 4) { /* GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS */
        if (out)
            *out = g_base;
        return 1;
    }
    u64 m = s_GetModuleHandleW(name);
    if (out)
        *out = (void *)(uintptr_t)m;
    return m != 0;
}
static MSA u32 s_GetModuleFileNameW(void *mod, u16 *buf, u32 cap)
{
    if (!buf || !cap)
        return 0;
    const char *p = "C:\\vine\\widevinecdm.dll";
    if (mod == g_ntdll_base)
        p = "C:\\Windows\\System32\\ntdll.dll";
    else if (mod == g_k32_base)
        p = "C:\\Windows\\System32\\kernel32.dll";
    int n = utf8_to_utf16(p, -1, buf, (int)cap - 1);
    if ((u32)n >= cap)
        n = (int)cap - 1;
    buf[n] = 0;
    return (u32)n;
}
static MSA u64 s_GetProcAddress(void *mod, const char *name)
{
    if (!name || (uintptr_t)name < 0x10000)
        return 0;
    if (mod == g_base) {
        u32 rva = export_rva(name);
        if (rva)
            return (u64)(uintptr_t)(g_base + rva);
    }
    void *fn = find_import(name);
    if (fn) {
        VLOG("[load] GetProcAddress(%s) -> shim\n", name);
        return (u64)(uintptr_t)fn;
    }
    VLOG("[load] GetProcAddress(%s) -> NULL\n", name);
    return 0;
}

static MSA u64 s_LoadLibraryW(const u16 *name)
{
    char buf[160];
    int n = utf16_to_utf8(name, -1, buf, (int)sizeof buf - 1);
    buf[n] = 0;
    VLOG("[load] LoadLibraryW %s\n", buf);
    if (getenv("VINE_NO_DXVA2") && !strcasecmp(buf, "dxva2.dll"))
        return 0;
    u64 m = module_for_name(buf);
    if (m)
        return m;
    static int seq = 1;
    return (u64)(uintptr_t)(0x7000 + seq++ * 16);
}
static MSA u64 s_LoadLibraryExW(const u16 *name, void *f, u32 flags)
{
    (void)f; (void)flags;
    char buf[160];
    int n = utf16_to_utf8(name, -1, buf, (int)sizeof buf - 1);
    buf[n] = 0;
    VLOG("[load] LoadLibraryExW %s\n", buf);
    if (getenv("VINE_NO_DXVA2") && !strcasecmp(buf, "dxva2.dll"))
        return 0;
    u64 m = module_for_name(buf);
    if (m)
        return m;
    if (!strcasecmp(buf, "bcryptprimitives.dll") || !strcasecmp(buf, "dxva2.dll")) {
        static int seq = 1;
        return (u64)(uintptr_t)(0x7800 + seq++ * 16);
    }
    return 0;
}
static MSA u64 s_LoadLibraryExA(const char *name, void *f, u32 flags)
{
    (void)name; (void)f; (void)flags;
    return 0;
}
static MSA int s_FreeLibrary(void *mod) { (void)mod; return 1; }
static MSA void s_FreeLibraryAndExitThread(void *mod, u32 code)
{
    (void)mod;
    exit((int)code);
}

static char g_cmdline[] = "vine-native";
static MSA const char *s_GetCommandLineA(void) { return g_cmdline; }
static u16 g_cmdline_w[64];
static MSA const u16 *s_GetCommandLineW(void)
{
    if (!g_cmdline_w[0])
        copy_w(g_cmdline_w, 64, g_cmdline);
    return g_cmdline_w;
}

static u16 g_env_block[64];
static MSA const u16 *s_GetEnvironmentStringsW(void)
{
    g_env_block[0] = 0;
    g_env_block[1] = 0;
    return g_env_block;
}
static MSA int s_FreeEnvironmentStringsW(const u16 *p) { (void)p; return 1; }
static MSA u32 s_GetEnvironmentVariableW(const u16 *name, u16 *buf, u32 cap)
{
    (void)name; (void)buf; (void)cap;
    return 0;
}
static MSA int s_SetEnvironmentVariableW(const u16 *name, const u16 *value)
{
    (void)name; (void)value;
    return 1;
}
static MSA u32 s_ExpandEnvironmentStringsW(const u16 *src, u16 *dst, u32 cap)
{
    u32 n = 0;
    while (src[n])
        n++;
    if (dst && cap > n)
        memcpy(dst, src, (size_t)(n + 1) * 2);
    return n + 1;
}

static MSA int s_MultiByteToWideChar(u32 cp, u32 flags, const char *src, int n,
                                     u16 *dst, int cap)
{
    (void)cp; (void)flags;
    int need = utf8_to_utf16(src, n, NULL, 0);
    if (!dst || cap <= 0)
        return need;
    if (need > cap)
        return 0;
    utf8_to_utf16(src, n, dst, cap);
    return need;
}

static MSA int s_WideCharToMultiByte(u32 cp, u32 flags, const u16 *src, int n,
                                     char *dst, int cap, const char *def, int *used)
{
    (void)cp; (void)flags; (void)def; (void)used;
    int need = utf16_to_utf8(src, n, NULL, 0);
    if (!dst || cap <= 0)
        return need;
    if (need > cap)
        return 0;
    utf16_to_utf8(src, n, dst, cap);
    return need;
}

static MSA int s_CompareStringW(u32 lcid, u32 flags, const u16 *a, int na,
                                const u16 *b, int nb)
{
    (void)lcid; (void)flags;
    int i = 0;
    for (;;) {
        u16 x = (na < 0 || i < na) ? a[i] : 0;
        u16 y = (nb < 0 || i < nb) ? b[i] : 0;
        if (x != y)
            return x < y ? 1 : 3;
        if (!x)
            return 2;
        i++;
    }
}

static MSA int s_LCMapStringW(u32 lcid, u32 flags, const u16 *src, int n,
                              u16 *dst, int cap)
{
    (void)lcid; (void)flags;
    if (n < 0) {
        n = 0;
        while (src[n])
            n++;
    }
    if (!dst || cap <= 0)
        return n;
    if (n > cap)
        return 0;
    memcpy(dst, src, (size_t)n * 2);
    return n;
}

static MSA int s_GetStringTypeW(u32 type, const u16 *src, int n, u16 *out)
{
    (void)type; (void)src; (void)n;
    if (out)
        memset(out, 0, (size_t)(n > 0 ? n : 0) * 2);
    return 1;
}

static MSA u64 s_CharUpperW(u16 *s)
{
    if (s) {
        if (*s >= 'a' && *s <= 'z')
            *s = (u16)(*s - 32);
    }
    return (u64)(uintptr_t)s;
}

static MSA u32 s_GetACP(void) { return 65001; }
static MSA u32 s_GetOEMCP(void) { return 65001; }
static MSA int s_IsValidCodePage(u32 cp) { return cp == 0 || cp == 65001 || cp == 1252; }
static MSA int s_GetCPInfo(u32 cp, u8 *info)
{
    (void)cp;
    if (info) {
        memset(info, 0, 20);
        info[0] = 1;
        info[1] = '?';
    }
    return 1;
}

static MSA int s_GetLocaleInfoW(u32 lcid, u32 type, u16 *buf, int cap)
{
    (void)lcid;
    const char *v = "";
    if (type == 0x5c)
        v = "en-US";
    else if (type == 0x02)
        v = "en";
    else if (type == 0x01)
        v = "United States";
    int need = utf8_to_utf16(v, -1, NULL, 0);
    if (!buf || cap <= 0)
        return need + 1;
    int n = utf8_to_utf16(v, -1, buf, cap - 1);
    if (n > cap - 1)
        n = cap - 1;
    buf[n] = 0;
    return n + 1;
}
static MSA u32 s_GetUserDefaultLCID(void) { return 0x0409; }
static MSA int s_IsValidLocale(u32 l, u32 flags) { (void)l; (void)flags; return 1; }
static MSA int s_EnumSystemLocalesW(void *cb, u32 flags) { (void)cb; (void)flags; return 0; }

static MSA void s_GetSystemInfo(void *si)
{
    memset(si, 0, 48);
    u8 *p = si;
    *(u16 *)(p + 0) = 9;                /* PROCESSOR_ARCHITECTURE_AMD64 */
    *(u32 *)(p + 4) = 0x1000;           /* dwPageSize */
    *(u64 *)(p + 8) = 0x10000;          /* lpMinimumApplicationAddress */
    *(u64 *)(p + 16) = 0x7ffffffeffffull; /* lpMaximumApplicationAddress */
    *(u64 *)(p + 24) = 0xf;             /* dwActiveProcessorMask */
    *(u32 *)(p + 32) = 4;               /* dwNumberOfProcessors */
    *(u32 *)(p + 36) = 8664;            /* dwProcessorType */
    *(u32 *)(p + 40) = 0x10000;         /* dwAllocationGranularity */
    *(u16 *)(p + 44) = 6;               /* wProcessorLevel */
    *(u16 *)(p + 46) = 0;               /* wProcessorRevision */
}
static MSA void s_GetNativeSystemInfo(void *si) { s_GetSystemInfo(si); }

static MSA int s_GetLogicalProcessorInformation(void *buf, u32 *len)
{
    if (!len)
        return 0;
    if (!buf || *len < 32) {
        *len = 32;
        set_last_error(122); /* ERROR_INSUFFICIENT_BUFFER */
        return 0;
    }
    memset(buf, 0, 32);
    *(u64 *)buf = 0xf; /* ProcessorMask */
    *(u32 *)((u8 *)buf + 8) = 0; /* RelationProcessorCore */
    *len = 32;
    return 1;
}

static MSA int s_GlobalMemoryStatusEx(void *ms)
{
    u8 *p = ms;
    memset(p, 0, 64);
    *(u32 *)(p + 0) = 64;
    *(u64 *)(p + 8) = 8ull << 30;
    *(u64 *)(p + 16) = 4ull << 30;
    return 1;
}

static MSA int s_IsProcessorFeaturePresent(u32 f)
{
    return f == 6 || f == 7 || f == 10 || f == 12 || f == 13 || f == 14 ||
           f == 17 || f == 23 || f == 32;
}

static MSA int s_GetVersionExW(void *vi)
{
    u8 *p = vi;
    u32 len = *(u32 *)p;
    memset(p, 0, len);
    *(u32 *)(p + 0) = len;
    *(u32 *)(p + 4) = 10;
    *(u32 *)(p + 8) = 0;
    *(u32 *)(p + 12) = 19045;
    *(u32 *)(p + 16) = 2;
    return 1;
}

static MSA int s_GetProductInfo(u32 a, u32 b, u32 c, u32 d, u32 *out)
{
    (void)a; (void)b; (void)c; (void)d;
    if (out)
        *out = 48; /* PRODUCT_PROFESSIONAL */
    return 1;
}

static MSA int s_IsWow64Process(void *proc, int *wow)
{
    (void)proc;
    if (wow)
        *wow = 0;
    return 1;
}

static MSA void s_GetStartupInfoW(void *si)
{
    memset(si, 0, 104);
    *(u32 *)si = 104;
}

static MSA void *s_GetStdHandle(u32 which)
{
    return (void *)(uintptr_t)(0x10 + which);
}
static MSA int s_SetStdHandle(u32 which, void *h) { (void)which; (void)h; return 1; }
static MSA int s_GetConsoleMode(void *h, u32 *mode)
{
    (void)h;
    if (mode)
        *mode = 3;
    return 1;
}
static MSA u32 s_GetConsoleOutputCP(void) { return 65001; }
static MSA int s_WriteConsoleW(void *h, const void *buf, u32 n, u32 *done, void *res)
{
    (void)h; (void)buf; (void)res;
    if (done)
        *done = n;
    return 1;
}
static MSA int s_ReadConsoleW(void *h, void *buf, u32 n, u32 *done, void *res)
{
    (void)h; (void)buf; (void)n; (void)res;
    if (done)
        *done = 0;
    return 1;
}

static MSA u32 s_GetSystemDirectoryW(u16 *buf, u32 cap) { copy_w(buf, (int)cap, "C:\\windows\\system32"); return 19; }
static MSA u32 s_GetWindowsDirectoryW(u16 *buf, u32 cap) { copy_w(buf, (int)cap, "C:\\windows"); return 10; }
static MSA u32 s_GetTempPathW(u32 cap, u16 *buf) { copy_w(buf, (int)cap, "C:\\temp\\"); return 7; }
static MSA u32 s_GetCurrentDirectoryW(u32 cap, u16 *buf) { copy_w(buf, (int)cap, "C:\\vine"); return 6; }
static MSA int s_SetCurrentDirectoryW(const u16 *p) { (void)p; return 1; }
static MSA u32 s_GetFullPathNameW(const u16 *name, u32 cap, u16 *buf, u16 **part)
{
    (void)part;
    if (!name)
        return 0;
    int n = 0;
    while (name[n])
        n++;
    if (!buf || (u32)n >= cap)
        return (u32)n + 1;
    memcpy(buf, name, (size_t)n * 2);
    buf[n] = 0;
    return (u32)n;
}
static MSA u32 s_GetLongPathNameW(const u16 *name, u16 *buf, u32 cap)
{
    return s_GetFullPathNameW(name, cap, buf, NULL);
}
static MSA u32 s_GetFinalPathNameByHandleW(void *h, u16 *buf, u32 cap, u32 flags)
{
    (void)h; (void)flags;
    copy_w(buf, (int)cap, "C:\\vine");
    return 6;
}

static MSA u32 s_GetFileAttributesW(const u16 *name) { (void)name; return 0xffffffff; }
static MSA void *s_CreateFileW(const u16 *name, u32 access, u32 share, void *sa,
                               u32 disp, u32 flags, void *tmpl)
{
    (void)name; (void)access; (void)share; (void)sa; (void)disp; (void)flags; (void)tmpl;
    set_last_error(2);
    return (void *)-1;
}
static MSA int s_ReadFile(void *h, void *buf, u32 n, u32 *done, void *ov)
{
    (void)h; (void)buf; (void)n; (void)ov;
    if (done)
        *done = 0;
    return 0;
}
static MSA int s_WriteFile(void *h, const void *buf, u32 n, u32 *done, void *ov)
{
    (void)h; (void)buf; (void)n; (void)ov;
    if (done)
        *done = n;
    return 1;
}
static MSA int s_CloseHandle(void *h)
{
    WaitObj *o = wobj_from_handle(h);
    if (o) {
        pthread_mutex_lock(&g_wobj_lock);
        o->kind = WOBJ_NONE;
        pthread_mutex_unlock(&g_wobj_lock);
    }
    return 1;
}
static MSA u32 s_GetFileType(void *h) { (void)h; return 1; }
static MSA int s_SetFilePointerEx(void *h, i64 move, i64 *out, u32 method)
{
    (void)h; (void)move; (void)method;
    if (out)
        *out = 0;
    return 1;
}
static MSA int s_GetFileSizeEx(void *h, i64 *size)
{
    (void)h;
    if (size)
        *size = 0;
    return 0;
}
static MSA int s_FlushFileBuffers(void *h) { (void)h; return 1; }
static MSA void *s_FindFirstFileExW(const u16 *spec, u32 level, void *data,
                                    u32 flags, void *filter, void *filter2)
{
    (void)spec; (void)level; (void)data; (void)flags; (void)filter; (void)filter2;
    return (void *)-1;
}
static MSA int s_FindNextFileW(void *h, void *data) { (void)h; (void)data; return 0; }
static MSA int s_FindClose(void *h) { (void)h; return 1; }
static MSA u32 s_GetDriveTypeW(const u16 *root) { (void)root; return 3; }
static MSA int s_QueryDosDeviceW(const u16 *name, u16 *buf, u32 cap)
{
    (void)name; (void)buf; (void)cap;
    return 0;
}
static MSA u32 s_GetLogicalDriveStringsW(u32 cap, u16 *buf)
{
    if (cap < 5)
        return 0;
    copy_w(buf, (int)cap, "C:\\");
    return 4;
}

static MSA int s_GetThreadPriority(void *h) { (void)h; return 0; }
static MSA int s_SetThreadPriority(void *h, int p) { (void)h; (void)p; return 1; }
static MSA int s_GetThreadGroupAffinity(void *h, void *ga)
{
    (void)h;
    memset(ga, 0, 16);
    *(u64 *)ga = 1;
    return 1;
}
static MSA int s_SetThreadInformation(void *h, int cls, void *info, u32 len)
{
    (void)h; (void)cls; (void)info; (void)len;
    return 1;
}
static MSA int s_QueryThreadCycleTime(void *h, u64 *cycles)
{
    (void)h;
    if (cycles)
        *cycles = now_ns();
    return 1;
}
static MSA int s_GetExitCodeThread(void *h, u32 *code)
{
    WaitObj *o = wobj_from_handle(h);
    if (code) {
        if (o && o->kind == WOBJ_THREAD)
            *code = o->signaled ? o->exit_code : 259; /* STILL_ACTIVE */
        else
            *code = 0;
    }
    return 1;
}

typedef struct { u64 fn; u64 arg; int widx; } ThreadStart;

static void init_thread_teb(Teb *t);
static void run_tls_callbacks_reason(u32 reason);

static void *thread_tramp(void *p)
{
    ThreadStart *ts = p;
    Teb *teb = calloc(1, sizeof *teb);
    init_thread_teb(teb);
    u32 tid = (u32)syscall(SYS_gettid);
    if (ts->widx > 0)
        g_wobj[ts->widx].tid = tid;
    run_tls_callbacks_reason(2);
    VLOG("[thread] start tid %d fn %#llx\n", (int)tid,
         (unsigned long long)(ts->fn - (u64)(uintptr_t)g_base));
    u32 (MSA * fn)(void *) = (void *)(uintptr_t)ts->fn;
    u32 r = fn((void *)(uintptr_t)ts->arg);
    VLOG("[thread] end tid %d -> %u\n", (int)tid, r);
    run_tls_callbacks_reason(3);
    if (ts->widx > 0) {
        WaitObj *o = &g_wobj[ts->widx];
        pthread_mutex_lock(&o->mu);
        o->exit_code = r;
        o->signaled = 1;
        pthread_cond_broadcast(&o->cv);
        pthread_mutex_unlock(&o->mu);
    }
    free(ts);
    return (void *)(uintptr_t)r;
}

static MSA void *s_CreateThread(void *sa, u64 stack, u64 fn, void *arg,
                                u32 flags, u32 *id)
{
    (void)sa; (void)stack; (void)flags;
    int widx = wobj_alloc(WOBJ_THREAD);
    ThreadStart *ts = calloc(1, sizeof *ts);
    ts->fn = fn;
    ts->arg = (u64)(uintptr_t)arg;
    ts->widx = widx;
    pthread_t th;
    if (pthread_create(&th, NULL, thread_tramp, ts) != 0) {
        free(ts);
        if (widx > 0)
            g_wobj[widx].kind = WOBJ_NONE;
        return NULL;
    }
    pthread_detach(th);
    if (id)
        *id = (u32)(uintptr_t)th;
    return wobj_handle(widx);
}

static MSA int s_GetProcessMitigationPolicy(void *proc, int policy, void *info, u64 len)
{
    (void)proc; (void)policy; (void)info; (void)len;
    return 0;
}

typedef int (MSA * init_once_fn)(void *once, void *param, void **ctx);

/* INIT_ONCE is one pointer wide, so the context it carries lives here rather
 * than next to the object: writing past it tramples the caller's own fields. */
static struct {
    pthread_mutex_t lock;
    void *key[256];
    void *ctx[256];
    int n;
} g_once;

static void once_set(void *once, void *ctx)
{
    pthread_mutex_lock(&g_once.lock);
    for (int i = 0; i < g_once.n; i++) {
        if (g_once.key[i] == once) {
            g_once.ctx[i] = ctx;
            pthread_mutex_unlock(&g_once.lock);
            return;
        }
    }
    if (g_once.n < 256) {
        g_once.key[g_once.n] = once;
        g_once.ctx[g_once.n] = ctx;
        g_once.n++;
    }
    pthread_mutex_unlock(&g_once.lock);
}

static void *once_get(void *once)
{
    void *v = NULL;
    pthread_mutex_lock(&g_once.lock);
    for (int i = 0; i < g_once.n; i++) {
        if (g_once.key[i] == once) {
            v = g_once.ctx[i];
            break;
        }
    }
    pthread_mutex_unlock(&g_once.lock);
    return v;
}

static MSA int s_InitOnceExecuteOnce(void *once, void *fn, void *param, void **ctx)
{
    u32 *state = once;
    if (__atomic_load_n(state, __ATOMIC_ACQUIRE) == 2) {
        if (ctx)
            *ctx = once_get(once);
        return 1;
    }
    u32 expect = 0;
    if (__atomic_compare_exchange_n(state, &expect, 1, 0, __ATOMIC_ACQ_REL,
                                    __ATOMIC_ACQUIRE)) {
        void *out = NULL;
        ((init_once_fn)fn)(once, param, &out);
        once_set(once, out);
        __atomic_store_n(state, 2, __ATOMIC_RELEASE);
        if (ctx)
            *ctx = out;
    } else {
        if (ctx)
            *ctx = once_get(once);
    }
    return 1;
}

static MSA int s_InitOnceBeginInitialize(void *once, u32 flags, int *pending, void **ctx)
{
    u32 *state = once;
    (void)flags;
    if (__atomic_load_n(state, __ATOMIC_ACQUIRE) == 2) {
        if (pending)
            *pending = 0;
        if (ctx)
            *ctx = once_get(once);
        return 1;
    }
    if (pending)
        *pending = 1;
    if (ctx)
        *ctx = NULL;
    return 1;
}

static MSA int s_InitOnceComplete(void *once, u32 flags, void *ctx)
{
    (void)flags;
    once_set(once, ctx);
    __atomic_store_n((u32 *)once, 2, __ATOMIC_RELEASE);
    return 1;
}
static MSA void s_InitializeSListHead(void *head) { *(u64 *)head = 0; }
static MSA u64 s_InterlockedFlushSList(void *head) { (void)head; return 0; }

static MSA void s_OutputDebugStringA(const char *s) { fprintf(stderr, "[cdm] %s", s); }
static MSA void s_OutputDebugStringW(const u16 *s)
{
    char buf[1024];
    int n = utf16_to_utf8(s, -1, buf, (int)sizeof buf - 1);
    buf[n] = 0;
    fprintf(stderr, "[cdm] %s", buf);
}

static MSA void s_RaiseException(u32 code, u32 flags, u32 nargs, const u64 *args)
{
    (void)flags; (void)nargs; (void)args;
    fprintf(stderr, "[cdm] RaiseException(%#x)\n", code);
    _exit(64);
}

static MSA void s_RtlCaptureContext(void *ctx)
{
    u8 *c = ctx;
    memset(c, 0, 0x4d0);
    *(u32 *)(c + 0x30) = 0x10001f;
    __asm__ volatile("movq %%rax, %0" : "=m"(*(u64 *)(c + 0x78)));
    __asm__ volatile("movq %%rcx, %0" : "=m"(*(u64 *)(c + 0x80)));
    __asm__ volatile("movq %%rdx, %0" : "=m"(*(u64 *)(c + 0x88)));
    __asm__ volatile("movq %%rbx, %0" : "=m"(*(u64 *)(c + 0x90)));
    __asm__ volatile("movq %%rsp, %0" : "=m"(*(u64 *)(c + 0x98)));
    __asm__ volatile("movq %%rbp, %0" : "=m"(*(u64 *)(c + 0xa0)));
    __asm__ volatile("movq %%rsi, %0" : "=m"(*(u64 *)(c + 0xa8)));
    __asm__ volatile("movq %%rdi, %0" : "=m"(*(u64 *)(c + 0xb0)));
}

static MSA void *s_RtlLookupFunctionEntry(u64 pc, u64 *base, void *hist)
{
    (void)pc; (void)hist;
    if (base)
        *base = (u64)(uintptr_t)g_base;
    return NULL;
}
static MSA void *s_RtlVirtualUnwind(u32 op, u64 base, u64 pc, void *entry,
                                    void *ctx, void *handler, u64 *est, void *ctx2)
{
    (void)op; (void)base; (void)pc; (void)entry; (void)ctx; (void)handler;
    (void)est; (void)ctx2;
    return NULL;
}
static MSA void s_RtlUnwind(void *frame, void *target, void *rec, void *ret)
{
    (void)frame; (void)target; (void)rec; (void)ret;
    _exit(65);
}
static MSA void s_RtlUnwindEx(void *frame, void *target, void *rec, void *ret, void *ctx, void *hist)
{
    (void)frame; (void)target; (void)rec; (void)ret; (void)ctx; (void)hist;
    _exit(65);
}
static MSA u64 s_RtlPcToFileHeader(u64 pc, u64 *base)
{
    (void)pc;
    if (base)
        *base = (u64)(uintptr_t)g_base;
    return (u64)(uintptr_t)g_base;
}
static MSA u16 s_RtlCaptureStackBackTrace(u32 skip, u32 count, void **frames, u32 *hash)
{
    (void)skip; (void)count; (void)frames;
    if (hash)
        *hash = 0;
    return 0;
}
static MSA void *s_SetUnhandledExceptionFilter(void *f) { (void)f; return NULL; }
static MSA i32 s_UnhandledExceptionFilter(void *info)
{
    (void)info;
    return 1; /* EXCEPTION_EXECUTE_HANDLER */
}

static MSA void s_ExitProcess(u32 code) { exit((int)code); }
static MSA void s_ExitThread(u32 code) { (void)code; pthread_exit(NULL); }
static MSA int s_TerminateProcess(void *h, u32 code) { (void)h; exit((int)code); }
static MSA int s_TerminateThread(void *h, u32 code) { (void)h; (void)code; return 1; }
static MSA int s_DuplicateHandle(void *a, void *b, void *c, void **out, u32 access,
                                 int inherit, u32 options)
{
    (void)a; (void)b; (void)c; (void)access; (void)inherit; (void)options;
    if (out)
        *out = b;
    return 1;
}

static MSA void *s_CoTaskMemAlloc(u64 n) { return malloc((size_t)n); }
static MSA void s_CoTaskMemFree(void *p) { free(p); }
static MSA void *s_LocalAlloc(u32 flags, u64 n)
{
    (void)flags;
    return calloc(1, (size_t)n);
}
static MSA void *s_LocalFree(void *p) { free(p); return NULL; }

static void unix_to_systime(time_t sec, u32 ms, u16 *st)
{
    struct tm tm;
    gmtime_r(&sec, &tm);
    st[0] = (u16)(tm.tm_year + 1900);
    st[1] = (u16)(tm.tm_mon + 1);
    st[2] = (u16)tm.tm_wday;
    st[3] = (u16)tm.tm_mday;
    st[4] = (u16)tm.tm_hour;
    st[5] = (u16)tm.tm_min;
    st[6] = (u16)tm.tm_sec;
    st[7] = (u16)ms;
}

static MSA int s_GetTimeZoneInformation(void *tz)
{
    memset(tz, 0, 172);
    return 0;
}
static MSA void s_GetLocalTime(void *st)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    unix_to_systime(ts.tv_sec, (u32)(ts.tv_nsec / 1000000), st);
}
static MSA int s_FileTimeToSystemTime(const u64 *ft, void *st)
{
    if (!ft || !st)
        return 0;
    u64 v = *ft;
    u64 secs = v / 10000000ull;
    u32 ms = (u32)((v % 10000000ull) / 10000ull);
    time_t u = secs >= 11644473600ull ? (time_t)(secs - 11644473600ull) : 0;
    unix_to_systime(u, ms, st);
    return 1;
}
static MSA int s_SystemTimeToFileTime(const void *st_p, u64 *ft)
{
    if (!st_p || !ft)
        return 0;
    const u16 *st = st_p;
    struct tm tm;
    memset(&tm, 0, sizeof tm);
    tm.tm_year = (int)st[0] - 1900;
    tm.tm_mon = (int)st[1] - 1;
    tm.tm_mday = (int)st[3];
    tm.tm_hour = (int)st[4];
    tm.tm_min = (int)st[5];
    tm.tm_sec = (int)st[6];
    time_t sec = timegm(&tm);
    *ft = ((u64)sec + 11644473600ull) * 10000000ull + (u64)st[7] * 10000ull;
    return 1;
}
static MSA int s_SystemTimeToTzSpecificLocalTime(const void *tz, const void *in, void *out)
{
    (void)tz;
    memcpy(out, in, 16);
    return 1;
}
static MSA int s_TzSpecificLocalTimeToSystemTime(const void *tz, const void *in, void *out)
{
    (void)tz;
    memcpy(out, in, 16);
    return 1;
}
static MSA int s_GetDateFormatW(u32 lcid, u32 flags, const void *st, const u16 *fmt,
                                u16 *buf, int cap)
{
    (void)lcid; (void)flags; (void)st; (void)fmt;
    copy_w(buf, cap, "01/01/2026");
    return 11;
}
static MSA int s_GetTimeFormatW(u32 lcid, u32 flags, const void *st, const u16 *fmt,
                                u16 *buf, int cap)
{
    (void)lcid; (void)flags; (void)st; (void)fmt;
    copy_w(buf, cap, "00:00:00");
    return 9;
}

static MSA int s_ProcessPrng(u8 *buf, u64 len)
{
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        u64 done = 0;
        while (done < len) {
            ssize_t n = read(fd, buf + done, (size_t)(len - done));
            if (n <= 0)
                break;
            done += (u64)n;
        }
        close(fd);
        if (done == len)
            return 1;
    }
    for (u64 i = 0; i < len; i++)
        buf[i] = (u8)(rand() & 0xff);
    return 1;
}

/* OPM is asked for the outputs attached to a monitor; there are none here,
 * and the caller must see a failure rather than S_OK with an untouched list. */
static MSA i32 s_OPMGetVideoOutputsFromHMONITOR(void *mon, u32 semantics,
                                                u32 *count, void **outputs)
{
    (void)mon; (void)semantics;
    if (count)
        *count = 0;
    if (outputs)
        *outputs = NULL;
    return (i32)0x80004005;
}

/* security, registry, shell: refused rather than faked */
static MSA i32 s_RegOpenKeyExW(void *root, const u16 *sub, u32 opt, u32 sam, void **out)
{
    (void)root; (void)sub; (void)opt; (void)sam;
    if (out)
        *out = NULL;
    return 2; /* ERROR_FILE_NOT_FOUND */
}
static MSA i32 s_RegQueryValueExW(void *key, const u16 *name, u32 *res, u32 *type,
                                  u8 *data, u32 *size)
{
    (void)key; (void)name; (void)res; (void)type; (void)data; (void)size;
    return 2;
}
static MSA i32 s_RegCloseKey(void *key) { (void)key; return 0; }
static MSA int s_CheckTokenMembership(void *token, void *sid, int *member)
{
    (void)token; (void)sid;
    if (member)
        *member = 0;
    return 1;
}
static MSA int s_GetTokenInformation(void *token, u32 cls, void *info, u32 len, u32 *need)
{
    (void)token; (void)cls; (void)info; (void)len;
    if (need)
        *need = 0;
    return 0;
}
static MSA int s_IsValidSid(const void *sid) { (void)sid; return 1; }
static MSA int s_IsValidAcl(const void *acl) { (void)acl; return 1; }
static MSA int s_IsValidSecurityDescriptor(const void *sd) { (void)sd; return 1; }
static MSA u32 s_GetLengthSid(const void *sid) { (void)sid; return 12; }

static MSA i32 s_SHGetFolderPathW(void *hwnd, int csidl, void *token, u32 flags, u16 *path)
{
    (void)hwnd; (void)csidl; (void)token; (void)flags;
    copy_w(path, 260, "C:\\users\\vine\\appdata\\local");
    return 0;
}
static MSA i32 s_SHGetKnownFolderPath(const void *id, u32 flags, void *token, u16 **path)
{
    (void)id; (void)flags; (void)token;
    if (path)
        *path = (u16 *)calloc(64, 2);
    return 0;
}

static MSA int s_SymFromAddr(void *proc, u64 addr, u64 *disp, void *sym)
{
    (void)proc; (void)addr; (void)disp; (void)sym;
    return 0;
}
static MSA int s_EnumDisplayMonitors(void *dc, const void *rect, void *cb, void *data)
{
    (void)dc; (void)rect; (void)cb; (void)data;
    return 0;
}
static MSA int s_GetMonitorInfoW(void *mon, void *info) { (void)mon; (void)info; return 0; }
static MSA int s_UnregisterClassW(const u16 *cls, void *inst) { (void)cls; (void)inst; return 0; }

/* ------------------------------------------------------------- bindings */

typedef struct { const char *dll; const char *name; void *fn; } Imp;

#define IMP(dll, name, fn) { dll, name, (void *)(fn) }

static const Imp g_imports[] = {
    IMP("kernel32.dll", "GetProcessHeap", s_GetProcessHeap),
    IMP("kernel32.dll", "HeapAlloc", s_HeapAlloc),
    IMP("kernel32.dll", "HeapFree", s_HeapFree),
    IMP("kernel32.dll", "HeapSize", s_HeapSize),
    IMP("kernel32.dll", "HeapReAlloc", s_HeapReAlloc),
    IMP("kernel32.dll", "HeapDestroy", s_HeapDestroy),
    IMP("kernel32.dll", "VirtualAlloc", s_VirtualAlloc),
    IMP("kernel32.dll", "VirtualFree", s_VirtualFree),
    IMP("kernel32.dll", "VirtualProtect", s_VirtualProtect),
    IMP("kernel32.dll", "VirtualQuery", s_VirtualQuery),
    IMP("kernel32.dll", "GetLastError", s_GetLastError),
    IMP("kernel32.dll", "SetLastError", s_SetLastError),
    IMP("kernel32.dll", "GetCurrentProcess", s_GetCurrentProcess),
    IMP("kernel32.dll", "GetCurrentProcessId", s_GetCurrentProcessId),
    IMP("kernel32.dll", "GetCurrentThread", s_GetCurrentThread),
    IMP("kernel32.dll", "GetCurrentThreadId", s_GetCurrentThreadId),
    IMP("kernel32.dll", "GetThreadId", s_GetThreadId),
    IMP("kernel32.dll", "IsDebuggerPresent", s_IsDebuggerPresent),
    IMP("kernel32.dll", "EncodePointer", s_EncodePointer),
    IMP("kernel32.dll", "DecodePointer", s_DecodePointer),
    IMP("kernel32.dll", "GetSystemTimeAsFileTime", s_GetSystemTimeAsFileTime),
    IMP("kernel32.dll", "GetSystemTimePreciseAsFileTime", s_GetSystemTimeAsFileTime),
    IMP("kernel32.dll", "QueryPerformanceCounter", s_QueryPerformanceCounter),
    IMP("kernel32.dll", "QueryPerformanceFrequency", s_QueryPerformanceFrequency),
    IMP("kernel32.dll", "GetTickCount", s_GetTickCount),
    IMP("kernel32.dll", "Sleep", s_Sleep),
    IMP("kernel32.dll", "SwitchToThread", s_SwitchToThread),
    IMP("kernel32.dll", "InitializeCriticalSection", s_InitializeCriticalSection),
    IMP("kernel32.dll", "InitializeCriticalSectionEx", s_InitializeCriticalSectionEx),
    IMP("kernel32.dll", "InitializeCriticalSectionAndSpinCount", s_InitializeCriticalSectionAndSpinCount),
    IMP("kernel32.dll", "EnterCriticalSection", s_EnterCriticalSection),
    IMP("kernel32.dll", "LeaveCriticalSection", s_LeaveCriticalSection),
    IMP("kernel32.dll", "TryEnterCriticalSection", s_TryEnterCriticalSection),
    IMP("kernel32.dll", "DeleteCriticalSection", s_DeleteCriticalSection),
    IMP("kernel32.dll", "InitializeSRWLock", s_InitializeSRWLock),
    IMP("kernel32.dll", "AcquireSRWLockExclusive", s_AcquireSRWLockExclusive),
    IMP("kernel32.dll", "AcquireSRWLockShared", s_AcquireSRWLockShared),
    IMP("kernel32.dll", "ReleaseSRWLockExclusive", s_ReleaseSRWLockExclusive),
    IMP("kernel32.dll", "ReleaseSRWLockShared", s_ReleaseSRWLockShared),
    IMP("kernel32.dll", "TryAcquireSRWLockExclusive", s_TryAcquireSRWLockExclusive),
    IMP("kernel32.dll", "InitializeConditionVariable", s_InitializeConditionVariable),
    IMP("kernel32.dll", "SleepConditionVariableCS", s_SleepConditionVariableCS),
    IMP("kernel32.dll", "SleepConditionVariableSRW", s_SleepConditionVariableSRW),
    IMP("kernel32.dll", "WakeConditionVariable", s_WakeConditionVariable),
    IMP("kernel32.dll", "WakeAllConditionVariable", s_WakeAllConditionVariable),
    IMP("kernel32.dll", "CreateEventW", s_CreateEventW),
    IMP("kernel32.dll", "SetEvent", s_SetEvent),
    IMP("kernel32.dll", "ResetEvent", s_ResetEvent),
    IMP("kernel32.dll", "CreateSemaphoreW", s_CreateSemaphoreW),
    IMP("kernel32.dll", "ReleaseSemaphore", s_ReleaseSemaphore),
    IMP("kernel32.dll", "WaitForSingleObject", s_WaitForSingleObject),
    IMP("kernel32.dll", "WaitForSingleObjectEx", s_WaitForSingleObjectEx),
    IMP("kernel32.dll", "TlsAlloc", s_TlsAlloc),
    IMP("kernel32.dll", "TlsFree", s_TlsFree),
    IMP("kernel32.dll", "TlsGetValue", s_TlsGetValue),
    IMP("kernel32.dll", "TlsSetValue", s_TlsSetValue),
    IMP("kernel32.dll", "FlsAlloc", s_FlsAlloc),
    IMP("kernel32.dll", "FlsFree", s_FlsFree),
    IMP("kernel32.dll", "FlsGetValue", s_FlsGetValue),
    IMP("kernel32.dll", "FlsSetValue", s_FlsSetValue),
    IMP("kernel32.dll", "GetModuleHandleW", s_GetModuleHandleW),
    IMP("kernel32.dll", "GetModuleHandleA", s_GetModuleHandleA),
    IMP("kernel32.dll", "GetModuleHandleExW", s_GetModuleHandleExW),
    IMP("kernel32.dll", "GetModuleFileNameW", s_GetModuleFileNameW),
    IMP("kernel32.dll", "GetProcAddress", s_GetProcAddress),
    IMP("kernel32.dll", "LoadLibraryW", s_LoadLibraryW),
    IMP("kernel32.dll", "LoadLibraryExW", s_LoadLibraryExW),
    IMP("kernel32.dll", "LoadLibraryExA", s_LoadLibraryExA),
    IMP("kernel32.dll", "FreeLibrary", s_FreeLibrary),
    IMP("kernel32.dll", "FreeLibraryAndExitThread", s_FreeLibraryAndExitThread),
    IMP("kernel32.dll", "GetCommandLineA", s_GetCommandLineA),
    IMP("kernel32.dll", "GetCommandLineW", s_GetCommandLineW),
    IMP("kernel32.dll", "GetEnvironmentStringsW", s_GetEnvironmentStringsW),
    IMP("kernel32.dll", "FreeEnvironmentStringsW", s_FreeEnvironmentStringsW),
    IMP("kernel32.dll", "GetEnvironmentVariableW", s_GetEnvironmentVariableW),
    IMP("kernel32.dll", "SetEnvironmentVariableW", s_SetEnvironmentVariableW),
    IMP("kernel32.dll", "ExpandEnvironmentStringsW", s_ExpandEnvironmentStringsW),
    IMP("kernel32.dll", "CreateThread", s_CreateThread),
    IMP("kernel32.dll", "GetProcessMitigationPolicy", s_GetProcessMitigationPolicy),
    IMP("kernel32.dll", "LocalAlloc", s_LocalAlloc),
    IMP("kernel32.dll", "LocalFree", s_LocalFree),
    IMP("kernel32.dll", "MultiByteToWideChar", s_MultiByteToWideChar),
    IMP("kernel32.dll", "WideCharToMultiByte", s_WideCharToMultiByte),
    IMP("kernel32.dll", "CompareStringW", s_CompareStringW),
    IMP("kernel32.dll", "LCMapStringW", s_LCMapStringW),
    IMP("kernel32.dll", "GetStringTypeW", s_GetStringTypeW),
    IMP("kernel32.dll", "GetACP", s_GetACP),
    IMP("kernel32.dll", "GetOEMCP", s_GetOEMCP),
    IMP("kernel32.dll", "IsValidCodePage", s_IsValidCodePage),
    IMP("kernel32.dll", "GetCPInfo", s_GetCPInfo),
    IMP("kernel32.dll", "GetLocaleInfoW", s_GetLocaleInfoW),
    IMP("kernel32.dll", "GetUserDefaultLCID", s_GetUserDefaultLCID),
    IMP("kernel32.dll", "IsValidLocale", s_IsValidLocale),
    IMP("kernel32.dll", "EnumSystemLocalesW", s_EnumSystemLocalesW),
    IMP("kernel32.dll", "GetSystemInfo", s_GetSystemInfo),
    IMP("kernel32.dll", "GetNativeSystemInfo", s_GetNativeSystemInfo),
    IMP("kernel32.dll", "GetLogicalProcessorInformation", s_GetLogicalProcessorInformation),
    IMP("kernel32.dll", "GlobalMemoryStatusEx", s_GlobalMemoryStatusEx),
    IMP("kernel32.dll", "IsProcessorFeaturePresent", s_IsProcessorFeaturePresent),
    IMP("kernel32.dll", "GetVersionExW", s_GetVersionExW),
    IMP("kernel32.dll", "GetProductInfo", s_GetProductInfo),
    IMP("kernel32.dll", "IsWow64Process", s_IsWow64Process),
    IMP("kernel32.dll", "GetStartupInfoW", s_GetStartupInfoW),
    IMP("kernel32.dll", "GetStdHandle", s_GetStdHandle),
    IMP("kernel32.dll", "SetStdHandle", s_SetStdHandle),
    IMP("kernel32.dll", "GetConsoleMode", s_GetConsoleMode),
    IMP("kernel32.dll", "GetConsoleOutputCP", s_GetConsoleOutputCP),
    IMP("kernel32.dll", "WriteConsoleW", s_WriteConsoleW),
    IMP("kernel32.dll", "ReadConsoleW", s_ReadConsoleW),
    IMP("kernel32.dll", "GetSystemDirectoryW", s_GetSystemDirectoryW),
    IMP("kernel32.dll", "GetWindowsDirectoryW", s_GetWindowsDirectoryW),
    IMP("kernel32.dll", "GetTempPathW", s_GetTempPathW),
    IMP("kernel32.dll", "GetCurrentDirectoryW", s_GetCurrentDirectoryW),
    IMP("kernel32.dll", "SetCurrentDirectoryW", s_SetCurrentDirectoryW),
    IMP("kernel32.dll", "GetFullPathNameW", s_GetFullPathNameW),
    IMP("kernel32.dll", "GetLongPathNameW", s_GetLongPathNameW),
    IMP("kernel32.dll", "GetFinalPathNameByHandleW", s_GetFinalPathNameByHandleW),
    IMP("kernel32.dll", "GetFileAttributesW", s_GetFileAttributesW),
    IMP("kernel32.dll", "CreateFileW", s_CreateFileW),
    IMP("kernel32.dll", "ReadFile", s_ReadFile),
    IMP("kernel32.dll", "WriteFile", s_WriteFile),
    IMP("kernel32.dll", "CloseHandle", s_CloseHandle),
    IMP("kernel32.dll", "GetFileType", s_GetFileType),
    IMP("kernel32.dll", "SetFilePointerEx", s_SetFilePointerEx),
    IMP("kernel32.dll", "GetFileSizeEx", s_GetFileSizeEx),
    IMP("kernel32.dll", "FlushFileBuffers", s_FlushFileBuffers),
    IMP("kernel32.dll", "FindFirstFileExW", s_FindFirstFileExW),
    IMP("kernel32.dll", "FindNextFileW", s_FindNextFileW),
    IMP("kernel32.dll", "FindClose", s_FindClose),
    IMP("kernel32.dll", "GetDriveTypeW", s_GetDriveTypeW),
    IMP("kernel32.dll", "QueryDosDeviceW", s_QueryDosDeviceW),
    IMP("kernel32.dll", "GetLogicalDriveStringsW", s_GetLogicalDriveStringsW),
    IMP("kernel32.dll", "GetThreadPriority", s_GetThreadPriority),
    IMP("kernel32.dll", "SetThreadPriority", s_SetThreadPriority),
    IMP("kernel32.dll", "GetThreadGroupAffinity", s_GetThreadGroupAffinity),
    IMP("kernel32.dll", "SetThreadInformation", s_SetThreadInformation),
    IMP("kernel32.dll", "QueryThreadCycleTime", s_QueryThreadCycleTime),
    IMP("kernel32.dll", "GetExitCodeThread", s_GetExitCodeThread),
    IMP("kernel32.dll", "InitOnceExecuteOnce", s_InitOnceExecuteOnce),
    IMP("kernel32.dll", "InitOnceBeginInitialize", s_InitOnceBeginInitialize),
    IMP("kernel32.dll", "InitOnceComplete", s_InitOnceComplete),
    IMP("kernel32.dll", "InitializeSListHead", s_InitializeSListHead),
    IMP("kernel32.dll", "InterlockedFlushSList", s_InterlockedFlushSList),
    IMP("kernel32.dll", "OutputDebugStringA", s_OutputDebugStringA),
    IMP("kernel32.dll", "OutputDebugStringW", s_OutputDebugStringW),
    IMP("kernel32.dll", "RaiseException", s_RaiseException),
    IMP("kernel32.dll", "RtlCaptureContext", s_RtlCaptureContext),
    IMP("kernel32.dll", "RtlLookupFunctionEntry", s_RtlLookupFunctionEntry),
    IMP("kernel32.dll", "RtlVirtualUnwind", s_RtlVirtualUnwind),
    IMP("kernel32.dll", "RtlUnwind", s_RtlUnwind),
    IMP("kernel32.dll", "RtlUnwindEx", s_RtlUnwindEx),
    IMP("kernel32.dll", "RtlPcToFileHeader", s_RtlPcToFileHeader),
    IMP("kernel32.dll", "RtlCaptureStackBackTrace", s_RtlCaptureStackBackTrace),
    IMP("kernel32.dll", "SetUnhandledExceptionFilter", s_SetUnhandledExceptionFilter),
    IMP("kernel32.dll", "UnhandledExceptionFilter", s_UnhandledExceptionFilter),
    IMP("kernel32.dll", "ExitProcess", s_ExitProcess),
    IMP("kernel32.dll", "ExitThread", s_ExitThread),
    IMP("kernel32.dll", "TerminateProcess", s_TerminateProcess),
    IMP("kernel32.dll", "TerminateThread", s_TerminateThread),
    IMP("kernel32.dll", "DuplicateHandle", s_DuplicateHandle),
    IMP("kernel32.dll", "GetTimeZoneInformation", s_GetTimeZoneInformation),
    IMP("kernel32.dll", "GetLocalTime", s_GetLocalTime),
    IMP("kernel32.dll", "FileTimeToSystemTime", s_FileTimeToSystemTime),
    IMP("kernel32.dll", "SystemTimeToFileTime", s_SystemTimeToFileTime),
    IMP("kernel32.dll", "SystemTimeToTzSpecificLocalTime", s_SystemTimeToTzSpecificLocalTime),
    IMP("kernel32.dll", "TzSpecificLocalTimeToSystemTime", s_TzSpecificLocalTimeToSystemTime),
    IMP("kernel32.dll", "GetDateFormatW", s_GetDateFormatW),
    IMP("kernel32.dll", "GetTimeFormatW", s_GetTimeFormatW),
    IMP("user32.dll", "CharUpperW", s_CharUpperW),
    IMP("user32.dll", "EnumDisplayMonitors", s_EnumDisplayMonitors),
    IMP("user32.dll", "GetMonitorInfoW", s_GetMonitorInfoW),
    IMP("user32.dll", "UnregisterClassW", s_UnregisterClassW),
    IMP("advapi32.dll", "RegOpenKeyExW", s_RegOpenKeyExW),
    IMP("advapi32.dll", "RegQueryValueExW", s_RegQueryValueExW),
    IMP("advapi32.dll", "RegCloseKey", s_RegCloseKey),
    IMP("advapi32.dll", "CheckTokenMembership", s_CheckTokenMembership),
    IMP("advapi32.dll", "GetTokenInformation", s_GetTokenInformation),
    IMP("advapi32.dll", "IsValidSid", s_IsValidSid),
    IMP("advapi32.dll", "IsValidAcl", s_IsValidAcl),
    IMP("advapi32.dll", "IsValidSecurityDescriptor", s_IsValidSecurityDescriptor),
    IMP("advapi32.dll", "GetLengthSid", s_GetLengthSid),
    IMP("ole32.dll", "CoTaskMemAlloc", s_CoTaskMemAlloc),
    IMP("ole32.dll", "CoTaskMemFree", s_CoTaskMemFree),
    IMP("shell32.dll", "SHGetFolderPathW", s_SHGetFolderPathW),
    IMP("shell32.dll", "SHGetKnownFolderPath", s_SHGetKnownFolderPath),
    IMP("dbghelp.dll", "SymFromAddr", s_SymFromAddr),
    IMP("winmm.dll", "timeGetTime", s_timeGetTime),
    IMP("winmm.dll", "timeBeginPeriod", s_timeBeginPeriod),
    IMP("winmm.dll", "timeEndPeriod", s_timeEndPeriod),
    IMP("bcryptprimitives.dll", "ProcessPrng", s_ProcessPrng),
    IMP("dxva2.dll", "OPMGetVideoOutputsFromHMONITOR", s_OPMGetVideoOutputsFromHMONITOR),
};

static void *find_import(const char *name)
{
    for (size_t i = 0; i < sizeof g_imports / sizeof g_imports[0]; i++)
        if (!strcmp(g_imports[i].name, name))
            return g_imports[i].fn;
    return NULL;
}

static void *resolve(const char *dll, const char *name)
{
    void *fn = NULL;
    for (size_t i = 0; i < sizeof g_imports / sizeof g_imports[0]; i++)
        if (!strcasecmp(g_imports[i].dll, dll) && !strcmp(g_imports[i].name, name)) {
            fn = g_imports[i].fn;
            break;
        }
    if (!fn)
        fn = make_thunk(dll, name);
    if (g_trace)
        fn = make_trace(dll, name, fn);
    return fn;
}

/* --------------------------------------------------------------- loader */

static int map_image(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "[native] cannot open %s: %s\n", path, strerror(errno));
        return 0;
    }
    fseek(f, 0, SEEK_END);
    long len = ftell(f);
    fseek(f, 0, SEEK_SET);
    g_file = malloc((size_t)len);
    g_file_len = (size_t)len;
    if (fread(g_file, 1, g_file_len, f) != g_file_len) {
        fprintf(stderr, "[native] short read\n");
        return 0;
    }
    fclose(f);

    if (rd16(g_file) != 0x5a4d) {
        fprintf(stderr, "[native] not a PE\n");
        return 0;
    }
    g_pe = rd32(g_file + 0x3c);
    if (rd32(g_file + g_pe) != 0x00004550) {
        fprintf(stderr, "[native] bad PE signature\n");
        return 0;
    }
    u32 optsz = rd16(g_file + g_pe + 20);
    u8 *opt = g_file + g_pe + 24;
    int plus = rd16(opt) == 0x20b;
    g_pref_base = plus ? rd64(opt + 24) : rd32(opt + 28);
    g_img_size = rd32(opt + 56);
    u32 hdrs = rd32(opt + 60);
    g_entry = rd32(opt + 16);
    u32 ddoff = (u32)(opt - g_file) + (plus ? 112 : 96);
    for (int i = 0; i < 16; i++) {
        g_dir[i][0] = rd32(g_file + ddoff + i * 8);
        g_dir[i][1] = rd32(g_file + ddoff + i * 8 + 4);
    }

    void *p = mmap((void *)(uintptr_t)g_pref_base, (size_t)g_img_size,
                   PROT_READ | PROT_WRITE | PROT_EXEC,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (p == MAP_FAILED) {
        p = mmap(NULL, (size_t)g_img_size, PROT_READ | PROT_WRITE | PROT_EXEC,
                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) {
            fprintf(stderr, "[native] mmap failed: %s\n", strerror(errno));
            return 0;
        }
    }
    g_base = p;
    memcpy(g_base, g_file, hdrs);

    u32 nsec = rd16(g_file + g_pe + 6);
    const u8 *sec = g_file + g_pe + 24 + optsz;
    for (u32 i = 0; i < nsec; i++) {
        u32 vsz = rd32(sec + i * 40 + 8);
        u32 va = rd32(sec + i * 40 + 12);
        u32 rsz = rd32(sec + i * 40 + 16);
        u32 raw = rd32(sec + i * 40 + 20);
        if (rsz && raw)
            memcpy(g_base + va, g_file + raw, rsz);
        if (vsz > rsz)
            memset(g_base + va + rsz, 0, vsz - rsz);
    }

    u64 delta = (u64)(uintptr_t)g_base - g_pref_base;
    if (delta && g_dir[5][0]) {
        u8 *r = g_base + g_dir[5][0];
        u8 *end = r + g_dir[5][1];
        while (r + 8 <= end) {
            u32 page = rd32(r);
            u32 blk = rd32(r + 4);
            r += 8;
            if (!blk || blk < 8)
                break;
            for (u32 i = 0; i < (blk - 8) / 2; i++) {
                u16 e = rd16(r + i * 2);
                u32 type = e >> 12, off = e & 0xfff;
                if (type == 10)
                    *(u64 *)(g_base + page + off) += delta;
                else if (type == 3)
                    *(u32 *)(g_base + page + off) += (u32)delta;
            }
            r += (blk - 8) & ~1u;
        }
    }

    VLOG("[native] image %s base %p size %#llx (preferred %#llx)\n", path,
         (void *)g_base, (unsigned long long)g_img_size,
         (unsigned long long)g_pref_base);
    return 1;
}

static void bind_imports(void)
{
    if (!g_dir[1][0])
        return;
    u8 *d = g_base + g_dir[1][0];
    int total = 0, missing = 0;
    while (rd32(d + 12)) {
        const char *dll = (const char *)(g_base + rd32(d + 12));
        u32 oft = rd32(d + 0);
        u32 ft = rd32(d + 16);
        u64 *names = (u64 *)(g_base + (oft ? oft : ft));
        void **iat = (void **)(g_base + ft);
        for (int i = 0; names[i]; i++) {
            void *fn;
            if (names[i] >> 63)
                fn = make_thunk(dll, "ordinal");
            else
                fn = resolve(dll, (const char *)(g_base + (u32)names[i] + 2));
            iat[i] = fn;
            total++;
        }
        d += 20;
    }
    (void)missing;
    VLOG("[native] bound %d imports\n", total);
}

static void setup_fake_modules(void);
static void enable_sud_thread(void);

static u64 g_tls_start;
static u64 g_tls_end;
static u64 g_tls_zero;
static u64 g_tls_index_va;

static void init_thread_teb(Teb *t)
{
    memset(t, 0, sizeof *t);
    t->exception_list = (u64)-1;
    t->self = (u64)(uintptr_t)t;
    t->pid = (u32)getpid();
    t->tid = (u32)syscall(SYS_gettid);
    t->peb = (u64)(uintptr_t)&g_peb;
    t->hidden_from_debugger = 0;
    if (g_teb_key_ready)
        pthread_setspecific(g_teb_key, t);

    volatile u8 stack_anchor = 0;
    u64 sp = (u64)(uintptr_t)&stack_anchor;
    t->stack_base = (sp + 0xfffull) & ~0xfffull;
    /* Keep StackLimit low so __chkstk never probes into unmapped gaps if a
     * worker thread inherits the main thread's GS base (e.g. under box64). */
    t->stack_limit = 0x1000ull;

    if (g_tls_index_va) {
        u64 size = (g_tls_end > g_tls_start ? g_tls_end - g_tls_start : 0) + g_tls_zero;
        u8 *block = calloc(1, (size_t)(size ? size : 1));
        if (g_tls_end > g_tls_start)
            memcpy(block, (void *)(uintptr_t)g_tls_start, (size_t)(g_tls_end - g_tls_start));
        u64 *slots = calloc(64, sizeof(u64));
        slots[0] = (u64)(uintptr_t)block;
        t->tls_ptr = (u64)(uintptr_t)slots;
    }

    if (syscall(SYS_arch_prctl, ARCH_SET_GS, t) != 0)
        VLOG("[native] arch_prctl(GS) failed: %s\n", strerror(errno));
    if (g_sud_active)
        enable_sud_thread();
}

static void init_ustr(UnicodeString *u, u16 *buf, int cap, const char *s)
{
    int n = utf8_to_utf16(s, -1, buf, cap - 1);
    if (n > cap - 1)
        n = cap - 1;
    buf[n] = 0;
    u->length = (u16)(n * 2);
    u->max_length = (u16)((n + 1) * 2);
    u->pad = 0;
    u->buffer = buf;
}

static void list_init(ListEntry *head)
{
    head->flink = head;
    head->blink = head;
}

static void list_push(ListEntry *head, ListEntry *node)
{
    ListEntry *tail = head->blink;
    node->flink = head;
    node->blink = tail;
    tail->flink = node;
    head->blink = node;
}

static u8 *map_low_pe(u64 hint, size_t size)
{
    void *p = mmap((void *)(uintptr_t)hint, size,
                   PROT_READ | PROT_WRITE | PROT_EXEC,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (p == MAP_FAILED) {
        for (u64 a = 0x190000000ull; a < 0x1f0000000ull; a += 0x100000ull) {
            p = mmap((void *)(uintptr_t)a, size,
                     PROT_READ | PROT_WRITE | PROT_EXEC,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
            if (p != MAP_FAILED)
                break;
        }
    }
    return p == MAP_FAILED ? NULL : (u8 *)p;
}

static void write_min_pe_hdr(u8 *img, u32 img_size, u32 exp_rva, u32 exp_size)
{
    memset(img, 0, img_size);
    *(u16 *)(img + 0x00) = 0x5a4d;       /* MZ */
    *(u32 *)(img + 0x3c) = 0x80;         /* e_lfanew */
    u8 *nt = img + 0x80;
    *(u32 *)(nt + 0x00) = 0x00004550;    /* PE\0\0 */
    *(u16 *)(nt + 0x04) = 0x8664;        /* AMD64 */
    *(u16 *)(nt + 0x06) = 1;             /* NumberOfSections */
    *(u16 *)(nt + 0x14) = 0xf0;          /* SizeOfOptionalHeader */
    *(u16 *)(nt + 0x16) = 0x2022;        /* DLL | EXEC | LARGE_ADDR */
    *(u16 *)(nt + 0x18) = 0x020b;        /* PE32+ */
    *(u32 *)(nt + 0x28) = 0x2000;        /* AddressOfEntryPoint */
    *(u64 *)(nt + 0x30) = (u64)(uintptr_t)img;
    *(u32 *)(nt + 0x38) = 0x1000;        /* SectionAlignment */
    *(u32 *)(nt + 0x3c) = 0x200;         /* FileAlignment */
    *(u32 *)(nt + 0x50) = img_size;      /* SizeOfImage */
    *(u32 *)(nt + 0x54) = 0x400;         /* SizeOfHeaders */
    *(u32 *)(nt + 0x84) = 16;            /* NumberOfRvaAndSizes */
    *(u32 *)(nt + 0x88) = exp_rva;       /* Export Directory RVA */
    *(u32 *)(nt + 0x8c) = exp_size;      /* Export Directory Size */
    u8 *sec = nt + 0x18 + 0xf0;
    memcpy(sec, ".text", 5);
    *(u32 *)(sec + 8) = img_size - 0x1000;
    *(u32 *)(sec + 12) = 0x1000;
    *(u32 *)(sec + 16) = img_size - 0x1000;
    *(u32 *)(sec + 20) = 0x1000;
    *(u32 *)(sec + 36) = 0x60000020;
}

/* Sorted alphabetically; Zw* stubs ascend by RVA so both RVA-rank and opcode
 * SSN extraction yield the exact same syscall numbers (1..14). */
static const struct { const char *name; u32 ssn; } k_ntdll_exports[] = {
    { "NtTerminateProcess",        13 },
    { "Zw0Dummy",                   0 },
    { "ZwClose",                    1 },
    { "ZwCreateDebugObject",        2 },
    { "ZwCreateUserProcess",        3 },
    { "ZwDebugActiveProcess",       4 },
    { "ZwDelayExecution",           5 },
    { "ZwGetContextThread",         6 },
    { "ZwOpenProcess",              7 },
    { "ZwQueryInformationProcess",  8 },
    { "ZwQueryInformationThread",   9 },
    { "ZwQuerySystemInformation",  10 },
    { "ZwQueryVirtualMemory",      11 },
    { "ZwSetInformationThread",    12 },
    { "ZwTerminateProcess",        13 },
    { "ZwWaitForSingleObject",     14 },
};

static void setup_fake_modules(void)
{
    g_ntdll_base = map_low_pe(0x190000000ull, 0x4000);
    if (g_ntdll_base) {
        write_min_pe_hdr(g_ntdll_base, 0x4000, 0x1000, 0x800);
        u32 n = (u32)(sizeof k_ntdll_exports / sizeof k_ntdll_exports[0]);
        u8 *exp = g_ntdll_base + 0x1000;
        u32 fn_rva = 0x1100;
        u32 nm_rva = 0x1200;
        u32 or_rva = 0x1300;
        u32 str_rva = 0x1400;
        memcpy(g_ntdll_base + str_rva, "ntdll.dll", 10);
        *(u32 *)(exp + 0x0c) = str_rva;
        str_rva += 16;
        *(u32 *)(exp + 0x10) = 1;
        *(u32 *)(exp + 0x14) = n;
        *(u32 *)(exp + 0x18) = n;
        *(u32 *)(exp + 0x1c) = fn_rva;
        *(u32 *)(exp + 0x20) = nm_rva;
        *(u32 *)(exp + 0x24) = or_rva;
        for (u32 i = 0; i < n; i++) {
            u32 stub_rva = 0x2000 + i * 0x20;
            u8 *st = g_ntdll_base + stub_rva;
            u32 ssn = k_ntdll_exports[i].ssn;
            /* mov r10, rcx; mov eax, ssn; syscall; ret */
            st[0] = 0x4c; st[1] = 0x8b; st[2] = 0xd1;
            st[3] = 0xb8; memcpy(st + 4, &ssn, 4);
            st[8] = 0x0f; st[9] = 0x05;
            st[10] = 0xc3;
            *(u32 *)(g_ntdll_base + fn_rva + i * 4) = stub_rva;
            *(u32 *)(g_ntdll_base + nm_rva + i * 4) = str_rva;
            *(u16 *)(g_ntdll_base + or_rva + i * 2) = (u16)i;
            size_t len = strlen(k_ntdll_exports[i].name) + 1;
            memcpy(g_ntdll_base + str_rva, k_ntdll_exports[i].name, len);
            str_rva += (u32)len;
        }
    }

    g_k32_base = map_low_pe(0x190010000ull, 0x4000);
    if (g_k32_base) {
        write_min_pe_hdr(g_k32_base, 0x4000, 0x1000, 0x400);
        u8 *exp = g_k32_base + 0x1000;
        memcpy(g_k32_base + 0x1040, "kernel32.dll", 13);
        *(u32 *)(exp + 0x0c) = 0x1040;
        *(u32 *)(exp + 0x10) = 1;
    }

    memset(&g_ldr_data, 0, sizeof g_ldr_data);
    g_ldr_data.length = sizeof g_ldr_data;
    g_ldr_data.initialized = 1;
    list_init(&g_ldr_data.in_load_order);
    list_init(&g_ldr_data.in_memory_order);
    list_init(&g_ldr_data.in_init_order);

    const struct {
        void *base;
        void *entry;
        u32 size;
        const char *full;
        const char *name;
    } mods[3] = {
        { g_base, g_base + g_entry, (u32)g_img_size,
          "C:\\vine\\widevinecdm.dll", "widevinecdm.dll" },
        { g_ntdll_base, g_ntdll_base ? g_ntdll_base + 0x2000 : NULL, 0x4000,
          "C:\\Windows\\System32\\ntdll.dll", "ntdll.dll" },
        { g_k32_base, g_k32_base ? g_k32_base + 0x2000 : NULL, 0x4000,
          "C:\\Windows\\System32\\kernel32.dll", "kernel32.dll" },
    };
    for (int i = 0; i < 3; i++) {
        if (!mods[i].base)
            continue;
        LdrEntry *e = &g_ldr_mod[i];
        memset(e, 0, sizeof *e);
        e->dll_base = mods[i].base;
        e->entry_point = mods[i].entry;
        e->size_of_image = mods[i].size;
        init_ustr(&e->full_name, g_ldr_full[i], 128, mods[i].full);
        init_ustr(&e->base_name, g_ldr_base[i], 64, mods[i].name);
        e->load_count = 0xffff;
        list_push(&g_ldr_data.in_load_order, &e->in_load_order);
        list_push(&g_ldr_data.in_memory_order, &e->in_memory_order);
        list_push(&g_ldr_data.in_init_order, &e->in_init_order);
    }
    VLOG("[native] fake ntdll %p kernel32 %p\n", (void *)g_ntdll_base, (void *)g_k32_base);
}

static void fault(int sig, siginfo_t *si, void *uc);

static void nt_log_line(const char *fmt, ...)
{
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n <= 0)
        return;
    if (n > (int)sizeof buf - 1)
        n = (int)sizeof buf - 1;
    if (write(2, buf, (size_t)n) < 0)
        return;
}

static void dispatch_nt_syscall(ucontext_t *u, int si_code)
{
    u32 ssn = (u32)u->uc_mcontext.gregs[REG_RAX];
    u64 a1 = (u64)u->uc_mcontext.gregs[REG_R10];
    u64 a2 = (u64)u->uc_mcontext.gregs[REG_RDX];
    u64 a3 = (u64)u->uc_mcontext.gregs[REG_R8];
    u64 a4 = (u64)u->uc_mcontext.gregs[REG_R9];
    u64 rsp = (u64)u->uc_mcontext.gregs[REG_RSP];
    u64 rip = (u64)u->uc_mcontext.gregs[REG_RIP];
    u64 a5 = *(const u64 *)(uintptr_t)(rsp + 0x28);
    u64 a6 = *(const u64 *)(uintptr_t)(rsp + 0x30);
    u32 status = 0;

    if (g_nt_log)
        nt_log_line("[nt] ssn=%u rip=+%#llx a1=%#llx a2=%#llx a3=%#llx a4=%#llx\n",
                    ssn, (unsigned long long)(rip - (u64)(uintptr_t)g_base),
                    (unsigned long long)a1, (unsigned long long)a2,
                    (unsigned long long)a3, (unsigned long long)a4);

    switch (ssn) {
    case 1: /* ZwClose(handle) */
        s_CloseHandle((void *)(uintptr_t)a1);
        status = 0;
        break;
    case 2: /* ZwCreateDebugObject */
    case 3: /* ZwCreateUserProcess */
    case 4: /* ZwDebugActiveProcess */
    case 7: /* ZwOpenProcess */
        status = 0xc0000022u; /* STATUS_ACCESS_DENIED */
        break;
    case 5: /* ZwDelayExecution(alertable, interval_ptr) */
        if (a2) {
            i64 iv = *(const i64 *)(uintptr_t)a2;
            if (iv < 0) {
                u64 us = (u64)(-iv) / 10ull;
                if (us > 500000ull)
                    us = 500000ull;
                if (us)
                    usleep((useconds_t)us);
            }
        }
        status = 0;
        break;
    case 6: /* ZwGetContextThread(handle, ctx) */
        if (a2) {
            u8 *c = (u8 *)(uintptr_t)a2;
            u32 cflags = *(u32 *)(c + 0x30);
            memset(c, 0, 0x4d0);
            *(u32 *)(c + 0x30) = cflags;
            *(u16 *)(c + 0x38) = 0x33;
            *(u16 *)(c + 0x42) = 0x2b;
            *(u32 *)(c + 0x44) = 0x202;
            *(u64 *)(c + 0x98) = rsp;
            *(u64 *)(c + 0xf8) = rip;
        }
        status = 0;
        break;
    case 8: /* ZwQueryInformationProcess(h, cls, info, len, ret_len) */ {
        u32 cls = (u32)a2;
        u8 *info = (u8 *)(uintptr_t)a3;
        u32 len = (u32)a4;
        u32 *ret_len = (u32 *)(uintptr_t)a5;
        if (cls == 0) { /* ProcessBasicInformation */
            if (len < 48 || !info) {
                status = 0xc0000004u;
            } else {
                memset(info, 0, 48);
                *(u64 *)(info + 8) = (u64)(uintptr_t)&g_peb;
                *(u64 *)(info + 32) = (u64)getpid();
                *(u64 *)(info + 40) = (u64)getppid();
                if (ret_len)
                    *ret_len = 48;
                status = 0;
            }
        } else if (cls == 7) { /* ProcessDebugPort */
            if (len < 8 || !info) {
                status = 0xc0000004u;
            } else {
                *(u64 *)info = 0;
                if (ret_len)
                    *ret_len = 8;
                status = 0;
            }
        } else if (cls == 0x1a) { /* ProcessWow64Information */
            if (len < 8 || !info) {
                status = 0xc0000004u;
            } else {
                *(u64 *)info = 0;
                if (ret_len)
                    *ret_len = 8;
                status = 0;
            }
        } else if (cls == 0x1e) { /* ProcessDebugObjectHandle */
            if (len < 8 || !info) {
                status = 0xc0000004u;
            } else {
                *(u64 *)info = 0;
                if (ret_len)
                    *ret_len = 8;
                status = 0xc0000353u; /* STATUS_PORT_NOT_SET */
            }
        } else if (cls == 0x1f) { /* ProcessDebugFlags */
            if (len < 4 || !info) {
                status = 0xc0000004u;
            } else {
                *(u32 *)info = 1; /* NoDebugInherit */
                if (ret_len)
                    *ret_len = 4;
                status = 0;
            }
        } else if (cls == 0x24) { /* ProcessCookie */
            if (len < 4 || !info) {
                status = 0xc0000004u;
            } else {
                *(u32 *)info = 0x51a7c329u;
                if (ret_len)
                    *ret_len = 4;
                status = 0;
            }
        } else {
            nt_log_line("[nt] QueryInformationProcess unknown cls=%#x len=%u\n", cls, len);
            if (info && len)
                memset(info, 0, len);
            if (ret_len)
                *ret_len = len;
            status = 0;
        }
        break;
    }
    case 9: /* ZwQueryInformationThread(h, cls, info, len, ret_len) */ {
        u32 cls = (u32)a2;
        u8 *info = (u8 *)(uintptr_t)a3;
        u32 len = (u32)a4;
        u32 *ret_len = (u32 *)(uintptr_t)a5;
        if (cls == 0x11) { /* ThreadHideFromDebugger */
            if (len < 1 || !info) {
                status = 0xc0000004u;
            } else {
                *info = (u8)(cur_teb()->hidden_from_debugger ? 1 : 0);
                if (ret_len)
                    *ret_len = 1;
                status = 0;
            }
        } else if (cls == 0) { /* ThreadBasicInformation */
            if (len < 48 || !info) {
                status = 0xc0000004u;
            } else {
                memset(info, 0, 48);
                *(u64 *)(info + 8) = (u64)(uintptr_t)cur_teb();
                *(u64 *)(info + 16) = (u64)getpid();
                *(u64 *)(info + 24) = (u64)syscall(SYS_gettid);
                if (ret_len)
                    *ret_len = 48;
                status = 0;
            }
        } else {
            nt_log_line("[nt] QueryInformationThread unknown cls=%#x len=%u\n", cls, len);
            if (info && len)
                memset(info, 0, len);
            if (ret_len)
                *ret_len = len;
            status = 0;
        }
        break;
    }
    case 10: /* ZwQuerySystemInformation(cls, info, len, ret_len) */ {
        u32 cls = (u32)a1;
        u8 *info = (u8 *)(uintptr_t)a2;
        u32 len = (u32)a3;
        u32 *ret_len = (u32 *)(uintptr_t)a4;
        if (cls == 0x23) { /* SystemKernelDebuggerInformation */
            if (len < 2 || !info) {
                status = 0xc0000004u;
            } else {
                info[0] = 0; /* DebuggerEnabled = FALSE */
                info[1] = 1; /* DebuggerNotPresent = TRUE */
                if (ret_len)
                    *ret_len = 2;
                status = 0;
            }
        } else if (cls == 0x67) { /* SystemCodeIntegrityInformation */
            if (len < 8 || !info) {
                status = 0xc0000004u;
            } else {
                *(u32 *)(info + 0) = 8;
                *(u32 *)(info + 4) = 1; /* CODEINTEGRITY_OPTION_ENABLED */
                if (ret_len)
                    *ret_len = 8;
                status = 0;
            }
        } else if (cls == 0) { /* SystemBasicInformation */
            if (len < 64 || !info) {
                status = 0xc0000004u;
            } else {
                memset(info, 0, 64);
                *(u32 *)(info + 8) = 0x1000;
                *(u8 *)(info + 0x38) = 4;
                if (ret_len)
                    *ret_len = 64;
                status = 0;
            }
        } else {
            nt_log_line("[nt] QuerySystemInformation unknown cls=%#x len=%u\n", cls, len);
            if (info && len)
                memset(info, 0, len);
            if (ret_len)
                *ret_len = len;
            status = 0;
        }
        break;
    }
    case 11: /* ZwQueryVirtualMemory(h, base, cls, info, len, ret_len) */ {
        u32 cls = (u32)a3;
        void *info = (void *)(uintptr_t)a4;
        u64 len = a5;
        u64 *ret_len = (u64 *)(uintptr_t)a6;
        if (cls == 0) { /* MemoryBasicInformation */
            u64 got = query_vm((const void *)(uintptr_t)a2, info, len);
            if (ret_len)
                *ret_len = got;
            status = got ? 0 : 0xc0000004u;
        } else {
            nt_log_line("[nt] QueryVirtualMemory unknown cls=%#x\n", cls);
            status = 0xc0000003u; /* STATUS_INVALID_INFO_CLASS */
        }
        break;
    }
    case 12: /* ZwSetInformationThread(h, cls, info, len) */ {
        u32 cls = (u32)a2;
        if (cls == 0x11) { /* ThreadHideFromDebugger */
            if (a3 != 0 || a4 != 0)
                status = 0xc0000004u;
            else {
                cur_teb()->hidden_from_debugger = 1;
                status = 0;
            }
        } else {
            status = 0;
        }
        break;
    }
    case 13: /* ZwTerminateProcess(h, exit_status) */
        nt_log_line("[nt] TerminateProcess(h=%#llx, status=%#x) from +%#llx\n",
                    (unsigned long long)a1, (u32)a2,
                    (unsigned long long)(rip - (u64)(uintptr_t)g_base));
        _exit(74);
    case 14: /* ZwWaitForSingleObject(h, alertable, timeout_ptr) */ {
        u32 ms = 0xffffffffu;
        if (a3) {
            i64 iv = *(const i64 *)(uintptr_t)a3;
            if (iv < 0)
                ms = (u32)((u64)(-iv) / 10000ull);
            else if (iv == 0)
                ms = 0;
        }
        status = wait_obj((void *)(uintptr_t)a1, ms);
        break;
    }
    default:
        nt_log_line("[nt] UNHANDLED ssn=%u (si_code=%d) at rip=%#llx (+%#llx)\n",
                    ssn, si_code, (unsigned long long)rip,
                    (unsigned long long)(rip - (u64)(uintptr_t)g_base));
        status = 0xc0000002u; /* STATUS_NOT_IMPLEMENTED */
        break;
    }
    u->uc_mcontext.gregs[REG_RAX] = (greg_t)status;
}

static void on_sigsys(int sig, siginfo_t *si, void *uc)
{
    (void)sig;
    dispatch_nt_syscall((ucontext_t *)uc, si ? si->si_code : -1);
}

static void on_sigill(int sig, siginfo_t *si, void *uc)
{
    ucontext_t *u = uc;
    u64 rip = (u64)u->uc_mcontext.gregs[REG_RIP];
    for (int i = 0; i < g_npatched; i++) {
        if (g_patched_sites[i] == rip) {
            u->uc_mcontext.gregs[REG_RIP] = (greg_t)(rip + 2);
            dispatch_nt_syscall(u, 0);
            return;
        }
    }
    if (g_fault_installed) {
        fault(sig, si, uc);
        return;
    }
    signal(SIGILL, SIG_DFL);
}

static void patch_direct_syscalls(void)
{
    u32 nsec = rd16(g_file + g_pe + 6);
    u32 optsz = rd16(g_file + g_pe + 20);
    const u8 *sec = g_file + g_pe + 24 + optsz;
    g_npatched = 0;
    for (u32 s = 0; s < nsec; s++) {
        u32 chars = rd32(sec + s * 40 + 36);
        if (!(chars & 0x20000000u)) /* IMAGE_SCN_MEM_EXECUTE */
            continue;
        u32 va = rd32(sec + s * 40 + 12);
        u32 vsz = rd32(sec + s * 40 + 8);
        if (vsz < 10)
            continue;
        u8 *p = g_base + va;
        for (u32 i = 0; i + 10 <= vsz; i++) {
            if (p[i] == 0x48 && p[i + 1] == 0x83 && p[i + 2] == 0xec &&
                (p[i + 3] == 0x28 || p[i + 3] == 0x30) &&
                p[i + 4] == 0x0f && p[i + 5] == 0x05 &&
                p[i + 6] == 0x48 && p[i + 7] == 0x83 && p[i + 8] == 0xc4 &&
                p[i + 9] == p[i + 3]) {
                p[i + 5] = 0x0b; /* syscall -> ud2 */
                if (g_npatched < 512)
                    g_patched_sites[g_npatched++] = (u64)(uintptr_t)(p + i + 4);
            }
        }
    }
    if (g_ntdll_base) {
        for (u32 off = 0x2000; off + 11 <= 0x2400; off += 0x20) {
            u8 *st = g_ntdll_base + off;
            if (st[0] == 0x4c && st[1] == 0x8b && st[2] == 0xd1 &&
                st[3] == 0xb8 && st[8] == 0x0f && st[9] == 0x05 && st[10] == 0xc3) {
                st[9] = 0x0b; /* syscall -> ud2 */
                if (g_npatched < 512)
                    g_patched_sites[g_npatched++] = (u64)(uintptr_t)(st + 8);
            }
        }
    }
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_sigill;
    sa.sa_flags = SA_SIGINFO | SA_NODEFER;
    sigaction(SIGILL, &sa, NULL);
    g_patch_active = 1;
    VLOG("[native] patched %d direct syscalls (ud2 fallback)\n", g_npatched);
}

static void enable_sud_thread(void)
{
    if (!g_sud_active)
        return;
    if (prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON,
              (unsigned long)g_sud_allow_off,
              (unsigned long)g_sud_allow_len, (unsigned long)&g_sud_sel) != 0)
        fprintf(stderr, "[native] prctl(SUD) failed: %s\n", strerror(errno));
}

static void setup_sud(void)
{
    if (getenv("VINE_PATCH_SYSCALL")) {
        patch_direct_syscalls();
        return;
    }
    u64 img_lo = (u64)(uintptr_t)g_base;
    u64 img_end = img_lo + g_img_size;
    if (g_ntdll_base) {
        u64 ne = (u64)(uintptr_t)g_ntdll_base + 0x4000ull;
        if ((u64)(uintptr_t)g_ntdll_base < img_lo)
            img_lo = (u64)(uintptr_t)g_ntdll_base;
        if (ne > img_end)
            img_end = ne;
    }
    u64 boundary = 0x200000000ull;
    if (img_end >= boundary)
        boundary = (img_end + 0x10000000ull) & ~0xfffffffull;
    u64 exe_addr = (u64)(uintptr_t)&setup_sud;
    void *libc_sym = dlsym(RTLD_NEXT, "syscall");
    u64 libc_addr = (u64)(uintptr_t)(libc_sym ? libc_sym : (void *)&syscall);
    VLOG("[native] sud layout img=[%#llx..%#llx) exe=%#llx libc=%#llx\n",
         (unsigned long long)img_lo, (unsigned long long)img_end,
         (unsigned long long)exe_addr, (unsigned long long)libc_addr);
    if (libc_addr >= boundary) {
        g_sud_allow_off = boundary;
        g_sud_allow_len = 0x7fffffffffffffffULL - boundary;
    } else if (libc_addr < img_lo) {
        g_sud_allow_off = 0x1000ull;
        g_sud_allow_len = img_lo - 0x1000ull;
    } else {
        VLOG("[native] host code (%#llx / %#llx) overlaps PE range; using ud2 fallback\n",
             (unsigned long long)exe_addr, (unsigned long long)libc_addr);
        patch_direct_syscalls();
        return;
    }
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_sigsys;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSYS, &sa, NULL);
    if (prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON,
              (unsigned long)g_sud_allow_off,
              (unsigned long)g_sud_allow_len, (unsigned long)&g_sud_sel) != 0) {
        VLOG("[native] prctl(SUD) unavailable (%s); using ud2 fallback\n", strerror(errno));
        patch_direct_syscalls();
        return;
    }
    g_sud_active = 1;
    VLOG("[native] sud enabled (allow [%#llx..%#llx))\n",
         (unsigned long long)g_sud_allow_off,
         (unsigned long long)(g_sud_allow_off + g_sud_allow_len));
}

static void setup_teb(void)
{
    setup_fake_modules();

    memset(&g_peb, 0, sizeof g_peb);
    g_peb.being_debugged = 0;
    g_peb.image_base = (u64)(uintptr_t)g_base;
    g_peb.heap = (u64)(uintptr_t)s_GetProcessHeap();
    g_peb.ldr = (u64)(uintptr_t)&g_ldr_data;
    g_peb.params = (u64)(uintptr_t)g_params;
    g_peb.nt_global_flag = 0;
    g_peb.os_major = 10;
    g_peb.os_minor = 0;
    g_peb.os_build = 19045;
    g_peb.os_platform = 2;

    if (g_dir[9][0]) {
        u8 *d = g_base + g_dir[9][0];
        g_tls_start = *(u64 *)(d + 0);
        g_tls_end = *(u64 *)(d + 8);
        g_tls_index_va = *(u64 *)(d + 16);
        g_tls_zero = *(u32 *)(d + 32);
        if (g_tls_index_va)
            *(u32 *)(uintptr_t)g_tls_index_va = 0;
        g_tls_used |= 1ull;
        VLOG("[native] tls block %llu bytes\n",
             (unsigned long long)(g_tls_end - g_tls_start + g_tls_zero));
    }

    setup_sud();
    init_thread_teb(&g_teb);
    VLOG("[native] teb %p peb %p tls %p\n", (void *)&g_teb, (void *)&g_peb,
         (void *)(uintptr_t)g_teb.tls_ptr);
}

static u32 g_main_tid;

static void fault(int sig, siginfo_t *si, void *uc)
{
    ucontext_t *u = uc;
    char buf[512];
    unsigned long long rip = (unsigned long long)u->uc_mcontext.gregs[REG_RIP];
    unsigned long long rsp = (unsigned long long)u->uc_mcontext.gregs[REG_RSP];
    int n = snprintf(buf, sizeof buf,
                     "\n[native] signal %d tid %d (%s) code %d at %#llx (base %p, +%#llx) addr %p\n",
                     sig, (int)syscall(SYS_gettid), (u32)syscall(SYS_gettid) == g_main_tid ? "main" : "worker",
                     si->si_code, rip, (void *)g_base,
                     rip - (unsigned long long)(uintptr_t)g_base, si->si_addr);
    if (n > (int)sizeof buf - 1)
        n = (int)sizeof buf - 1;
    if (write(2, buf, (size_t)n) < 0)
        return;
    n = snprintf(buf, sizeof buf,
                 "  rax %#llx rbx %#llx rcx %#llx rdx %#llx\n"
                 "  rsi %#llx rdi %#llx rbp %#llx rsp %#llx\n"
                 "  r8  %#llx r9  %#llx r10 %#llx r11 %#llx\n"
                 "  r12 %#llx r13 %#llx r14 %#llx r15 %#llx\n",
                 (unsigned long long)u->uc_mcontext.gregs[REG_RAX],
                 (unsigned long long)u->uc_mcontext.gregs[REG_RBX],
                 (unsigned long long)u->uc_mcontext.gregs[REG_RCX],
                 (unsigned long long)u->uc_mcontext.gregs[REG_RDX],
                 (unsigned long long)u->uc_mcontext.gregs[REG_RSI],
                 (unsigned long long)u->uc_mcontext.gregs[REG_RDI],
                 (unsigned long long)u->uc_mcontext.gregs[REG_RBP],
                 (unsigned long long)u->uc_mcontext.gregs[REG_RSP],
                 (unsigned long long)u->uc_mcontext.gregs[REG_R8],
                 (unsigned long long)u->uc_mcontext.gregs[REG_R9],
                 (unsigned long long)u->uc_mcontext.gregs[REG_R10],
                 (unsigned long long)u->uc_mcontext.gregs[REG_R11],
                 (unsigned long long)u->uc_mcontext.gregs[REG_R12],
                 (unsigned long long)u->uc_mcontext.gregs[REG_R13],
                 (unsigned long long)u->uc_mcontext.gregs[REG_R14],
                 (unsigned long long)u->uc_mcontext.gregs[REG_R15]);
    if (n > (int)sizeof buf - 1)
        n = (int)sizeof buf - 1;
    if (write(2, buf, (size_t)n) < 0)
        return;
    u64 symoff = 0;
    const char *sym = sym_name(rip, &symoff);
    if (sym) {
        n = snprintf(buf, sizeof buf, "  in %s+%#llx\n", sym, (unsigned long long)symoff);
        if (n > (int)sizeof buf - 1)
            n = (int)sizeof buf - 1;
        if (write(2, buf, (size_t)n) < 0)
            return;
    }
    const u64 *sp0 = (const u64 *)(uintptr_t)rsp;
    const char *s2 = sym_name(sp0[0], &symoff);
    if (s2) {
        n = snprintf(buf, sizeof buf, "  caller %s+%#llx\n", s2,
                     (unsigned long long)symoff);
        if (n > (int)sizeof buf - 1)
            n = (int)sizeof buf - 1;
        if (write(2, buf, (size_t)n) < 0)
            return;
    }
    if (rip >= (unsigned long long)(uintptr_t)g_thunks &&
        rip < (unsigned long long)(uintptr_t)g_thunks + (1 << 16)) {
        n = snprintf(buf, sizeof buf, "  in stub thunks +%#llx\n",
                     rip - (unsigned long long)(uintptr_t)g_thunks);
        if (write(2, buf, (size_t)n) < 0)
            return;
    }
    if (rip >= (unsigned long long)(uintptr_t)g_tthunks &&
        rip < (unsigned long long)(uintptr_t)g_tthunks + (1 << 20)) {
        n = snprintf(buf, sizeof buf, "  in trace thunks +%#llx\n",
                     rip - (unsigned long long)(uintptr_t)g_tthunks);
        if (write(2, buf, (size_t)n) < 0)
            return;
    }
    const u64 *sp = (const u64 *)(uintptr_t)rsp;
    n = snprintf(buf, sizeof buf, "  teb%+lld\n",
                 (long long)((char *)&g_teb - (char *)(uintptr_t)rip));
    if (write(2, buf, (size_t)n) < 0)
        return;
    n = snprintf(buf, sizeof buf, "  bytes %02x %02x %02x %02x %02x %02x %02x %02x\n",
                 ((u8 *)(uintptr_t)rip)[0], ((u8 *)(uintptr_t)rip)[1],
                 ((u8 *)(uintptr_t)rip)[2], ((u8 *)(uintptr_t)rip)[3],
                 ((u8 *)(uintptr_t)rip)[4], ((u8 *)(uintptr_t)rip)[5],
                 ((u8 *)(uintptr_t)rip)[6], ((u8 *)(uintptr_t)rip)[7]);
    if (write(2, buf, (size_t)n) < 0)
        return;
    for (int i = 0; i < 512; i++) {
        u64 v = sp[i];
        if (v >= (u64)(uintptr_t)g_base && v < (u64)(uintptr_t)g_base + g_img_size) {
            n = snprintf(buf, sizeof buf, "  frame +%#llx\n",
                         (unsigned long long)(v - (u64)(uintptr_t)g_base));
            if (write(2, buf, (size_t)n) < 0)
                break;
        }
    }
    _exit(70);
}

static void install_fault_handler(void)
{
    if (getenv("VINE_NO_HANDLER"))
        return;
    g_fault_installed = 1;
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = fault;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    if (!g_patch_active)
        sigaction(SIGILL, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
    sigaction(SIGFPE, &sa, NULL);
    sigaction(SIGTRAP, &sa, NULL);
}

static void run_tls_callbacks_reason(u32 reason)
{
    if (!g_dir[9][0])
        return;
    u8 *tls = g_base + g_dir[9][0];
    u64 cb = *(u64 *)(tls + 24);
    if (!cb)
        return;
    u64 *list = (u64 *)(uintptr_t)cb;
    int n = 0;
    for (; *list; list++) {
        typedef void (MSA * cb_t)(void *, u32, void *);
        ((cb_t)(uintptr_t)*list)(g_base, reason, NULL);
        if (reason == 1)
            VLOG("[native] tls[%d] +%#llx\n", n,
                 (unsigned long long)(*list - (u64)(uintptr_t)g_base));
        n++;
    }
    if (reason == 1)
        VLOG("[native] tls callbacks %d\n", n);
}

static void run_tls_callbacks(void)
{
    run_tls_callbacks_reason(1);
}

static void run_dllmain(void)
{
    if (!g_entry)
        return;
    typedef int (MSA * entry_t)(void *, u32, void *);
    VLOG("[native] dllmain at +%#x\n", g_entry);
    int r = ((entry_t)(g_base + g_entry))(g_base, 1, NULL);
    VLOG("[native] dllmain %d\n", r);
}

/* ---------------------------------------------------------------- host */

typedef struct { void **vtbl; u8 *data; u32 cap; u32 size; } Buf;

static MSA void b_destroy(Buf *b) { free(b->data); free(b); }
static MSA void b_set_size(Buf *b, u32 n)
{
    if (n > b->cap) {
        b->data = realloc(b->data, n);
        b->cap = n;
    }
    b->size = n;
}
static MSA void *b_data(Buf *b) { return b->data; }
static MSA u32 b_size(Buf *b) { return b->size; }



static MSA u64 b_overrun(void)
{
    fprintf(stderr, "[buffer] vtable slot past the end\n");
    _exit(72);
}

static void *g_buf_vtbl[16] = {(void *)b_destroy, (void *)b_set_size,
                               (void *)b_data, (void *)b_size,
                               (void *)b_overrun, (void *)b_overrun,
                               (void *)b_overrun, (void *)b_overrun,
                               (void *)b_overrun, (void *)b_overrun,
                               (void *)b_overrun, (void *)b_overrun,
                               (void *)b_overrun, (void *)b_overrun,
                               (void *)b_overrun, (void *)b_overrun};

typedef struct {
    void **vtbl;
    int initialized;
    int ntimers;
    struct { u64 due; void *ctx; } timers[64];
    void *cdm;
    char session[128];
} Host;

static Host g_host;
static void **g_cdm_vtbl;
static void *g_cdm;
static u8 *g_challenge;
static u32 g_challenge_len;
static u8 *g_core_tramp;

typedef struct {
    void (*on_set_timer)(i64 delay_ms, void *ctx);
    void (*on_initialized)(int ok);
    void (*on_new_session)(u32 promise, const char *sid, u32 sid_len);
    void (*on_reject)(u32 promise, u32 exc, u32 sys_code, const char *msg, u32 msg_len);
    void (*on_message)(const char *sid, u32 sid_len, u32 mtype, const u8 *msg, u32 msg_len);
    void (*on_keys)(const char *sid, u32 sid_len, int has_new, const void *keys, u32 count);
    void (*on_platform)(const char *service, u32 sn, const char *challenge, u32 cn);
    void (*on_query_op)(void);
    void (*on_storage)(u32 version);
    void (*on_get_host)(int version);
} VineHostCallbacks;

static VineHostCallbacks g_py_cbs;
static int g_has_py_cbs;

static MSA void *h_allocate(Host *h, u32 cap)
{
    (void)h;
    if (!g_has_py_cbs)
        printf("[host] Allocate(%u)\n", cap);
    Buf *b = calloc(1, sizeof *b);
    b->vtbl = g_buf_vtbl;
    b->cap = cap ? cap : 1;
    b->data = calloc(1, b->cap);
    return b;
}

static MSA void h_set_timer(Host *h, i64 delay, void *ctx)
{
    if (g_has_py_cbs) {
        if (g_py_cbs.on_set_timer)
            g_py_cbs.on_set_timer(delay, ctx);
        return;
    }
    if (h->ntimers < 64) {
        h->timers[h->ntimers].due = now_ms() + (u64)(delay > 0 ? delay : 0);
        h->timers[h->ntimers].ctx = ctx;
        h->ntimers++;
    }
}

static MSA double h_wall_time(Host *h)
{
    (void)h;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static MSA void h_initialized(Host *h, int ok)
{
    int flag = (ok & 0xff) ? 1 : 0;
    h->initialized = flag ? 1 : -1;
    if (g_has_py_cbs) {
        if (g_py_cbs.on_initialized)
            g_py_cbs.on_initialized(flag);
        return;
    }
    printf("[cdm] OnInitialized(%d)\n", flag);
}

static MSA void h_resolve(Host *h, u32 id)
{
    (void)h;
    if (!g_has_py_cbs)
        printf("[cdm] OnResolvePromise(%u)\n", id);
}

static MSA void h_new_session(Host *h, u32 id, const char *sid, u32 n)
{
    (void)h;
    u32 k = n < 127 ? n : 127;
    if (sid && k)
        memcpy(g_host.session, sid, k);
    g_host.session[k] = 0;
    if (g_has_py_cbs) {
        if (g_py_cbs.on_new_session)
            g_py_cbs.on_new_session(id, sid, n);
        return;
    }
    printf("[cdm] OnResolveNewSessionPromise(%u, %u bytes)\n", id, n);
}

static MSA void h_reject(Host *h, u32 id, u32 exc, u32 code, const char *msg, u32 n)
{
    (void)h;
    if (g_has_py_cbs) {
        if (g_py_cbs.on_reject)
            g_py_cbs.on_reject(id, exc, code, msg, n);
        return;
    }
    printf("[cdm] OnRejectPromise(%u, exc %u, code %u, %.*s)\n", id, exc, code,
           (int)n, msg);
}

static MSA void h_message(Host *h, const char *sid, u32 sid_n, u32 type,
                          const u8 *msg, u32 n)
{
    (void)h;
    if (g_has_py_cbs) {
        if (g_py_cbs.on_message)
            g_py_cbs.on_message(sid, sid_n, type, msg, n);
        return;
    }
    free(g_challenge);
    g_challenge = malloc(n ? n : 1);
    if (msg && n)
        memcpy(g_challenge, msg, n);
    g_challenge_len = n;
    printf("[cdm] OnSessionMessage(type %u, %u bytes)\n", type, n);
}

static MSA void h_keys(Host *h, const char *sid, u32 sid_n, int has_new,
                       const void *keys, u32 count)
{
    (void)h;
    if (g_has_py_cbs) {
        if (g_py_cbs.on_keys)
            g_py_cbs.on_keys(sid, sid_n, has_new, keys, count);
        return;
    }
    printf("[cdm] OnSessionKeysChange(%u keys)\n", count);
    const u8 *p = keys;
    for (u32 i = 0; i < count; i++) {
        const u8 *e = p + i * 24;
        u64 kid = rd64(e);
        u32 kid_n = rd32(e + 8);
        u32 status = rd32(e + 12);
        printf("      key[%u] kid %u bytes status %u\n", i, kid_n, status);
        (void)kid;
    }
}

static MSA void h_noop2(Host *h, u32 a) { (void)h; (void)a; }
static MSA void h_noop3(Host *h, u32 a, u32 b) { (void)h; (void)a; (void)b; }
static MSA void h_noop4(Host *h, const char *s, u32 a, u32 b) { (void)h; (void)s; (void)a; (void)b; }
static MSA void h_noop_expiry(Host *h, const char *s, u32 a, double d)
{
    (void)h; (void)s; (void)a; (void)d;
}
static MSA void h_noop_keys(Host *h, u32 a, u64 b) { (void)h; (void)a; (void)b; }

static MSA void h_platform(Host *h, const char *service, u32 sn, const char *challenge,
                           u32 cn)
{
    (void)h;
    if (g_has_py_cbs) {
        if (g_py_cbs.on_platform)
            g_py_cbs.on_platform(service, sn, challenge, cn);
        return;
    }
    printf("[host] SendPlatformChallenge\n");
    if (g_cdm)
        ((void (MSA *)(void *, void *, u32, void *, u32, void *, u32))g_cdm_vtbl[16])(
            g_cdm, NULL, 0, NULL, 0, NULL, 0);
}

static MSA void h_query_output(Host *h)
{
    (void)h;
    if (g_has_py_cbs) {
        if (g_py_cbs.on_query_op)
            g_py_cbs.on_query_op();
        return;
    }
    if (g_cdm)
        ((void (MSA *)(void *, u32, u32, u32))g_cdm_vtbl[17])(g_cdm, 0, 0, 0);
}

static MSA void *h_fileio(Host *h, void *client) { (void)h; (void)client; return NULL; }

static MSA void h_storage(Host *h, u32 version)
{
    (void)h;
    if (g_has_py_cbs) {
        if (g_py_cbs.on_storage)
            g_py_cbs.on_storage(version);
        return;
    }
    if (!g_cdm)
        return;
    static const char id[] = "vine-native-01";
    ((void (MSA *)(void *, u32, const char *, u32))g_cdm_vtbl[18])(g_cdm, version, id,
                                                                  (u32)sizeof id - 1);
}



static MSA u64 h_overrun(void)
{
    fprintf(stderr, "[host] vtable slot past the end\n");
    _exit(71);
}

static void *g_host_vtbl[64] = {
    (void *)h_allocate, (void *)h_set_timer, (void *)h_wall_time, (void *)h_initialized,
    (void *)h_resolve, (void *)h_new_session, (void *)h_noop2, (void *)h_reject,
    (void *)h_message, (void *)h_keys, (void *)h_noop_expiry, (void *)h_noop4,
    (void *)h_platform, (void *)h_noop2, (void *)h_query_output, (void *)h_noop3,
    (void *)h_fileio, (void *)h_storage, (void *)h_noop_keys,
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
};

static MSA void *get_host(int version, void *user)
{
    (void)user;
    if (g_has_py_cbs) {
        if (g_py_cbs.on_get_host)
            g_py_cbs.on_get_host(version);
        return &g_host;
    }
    printf("[host] GetCdmHost(%d)\n", version);
    return &g_host;
}

/* ----------------------------------------------------------- shared api */

static u64 g_core_tbl;
static u64 g_core_entry;

static void init_core_tramp(void)
{
    u8 *p = g_core_tramp;
    u64 tbl_addr = (u64)(uintptr_t)&g_core_tbl;
    u64 ent_addr = (u64)(uintptr_t)&g_core_entry;
    /* mov rax, &g_core_tbl; mov rax, [rax]; mov r11, &g_core_entry; mov r11, [r11]; jmp r11 */
    p[0] = 0x48; p[1] = 0xB8; memcpy(p + 2, &tbl_addr, 8);
    p[10] = 0x48; p[11] = 0x8B; p[12] = 0x00;
    p[13] = 0x49; p[14] = 0xBB; memcpy(p + 15, &ent_addr, 8);
    p[23] = 0x4D; p[24] = 0x8B; p[25] = 0x1B;
    p[26] = 0x41; p[27] = 0xFF; p[28] = 0xE3;
}

static int vine_init_runtime(const char *dll, int install_faults)
{
    if (g_base)
        return 1;
    g_thunks = mmap(NULL, 1 << 16, PROT_READ | PROT_WRITE | PROT_EXEC,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_thunks == MAP_FAILED) {
        fprintf(stderr, "[native] thunk page failed\n");
        return 0;
    }
    g_tthunks = mmap(NULL, 1 << 20, PROT_READ | PROT_WRITE | PROT_EXEC,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_tthunks == MAP_FAILED) {
        fprintf(stderr, "[native] trace page failed\n");
        return 0;
    }
    g_core_tramp = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE | PROT_EXEC,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_core_tramp == MAP_FAILED) {
        fprintf(stderr, "[native] core trampoline page failed\n");
        return 0;
    }
    init_core_tramp();
    g_main_tid = (u32)syscall(SYS_gettid);
    g_trace = getenv("VINE_TRACE") != NULL;
    g_cs_log = getenv("VINE_CS") != NULL;
    g_nt_log = getenv("VINE_NT") != NULL;
    if (!g_teb_key_ready && pthread_key_create(&g_teb_key, NULL) == 0)
        g_teb_key_ready = 1;
    pthread_mutex_init(&g_once.lock, NULL);
    g_host.vtbl = g_host_vtbl;

    if (!map_image(dll))
        return 0;
    bind_imports();
    setup_teb();
    if (install_faults)
        install_fault_handler();
    run_tls_callbacks();
    run_dllmain();
    return 1;
}

EXPORT(u64) vine_load(const char *dll_path)
{
    g_verbose = getenv("VINE_DEBUG") != NULL;
    if (!vine_init_runtime(dll_path, getenv("VINE_NATIVE_FAULT") != NULL))
        return 0;
    return (u64)(uintptr_t)g_base;
}

EXPORT(u64) vine_symbol(u64 handle, const char *name)
{
    (void)handle;
    if (!g_base || !name)
        return 0;
    u32 rva = export_rva(name);
    return rva ? (u64)(uintptr_t)(g_base + rva) : 0;
}

EXPORT(u64) vine_set_host_callbacks(const VineHostCallbacks *cbs)
{
    memset(&g_host, 0, sizeof g_host);
    g_host.vtbl = g_host_vtbl;
    if (cbs) {
        g_py_cbs = *cbs;
        g_has_py_cbs = 1;
    } else {
        memset(&g_py_cbs, 0, sizeof g_py_cbs);
        g_has_py_cbs = 0;
    }
    return (u64)(uintptr_t)get_host;
}

EXPORT(u64) vine_call_ms(u64 fn, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5, u64 a6, u64 a7)
{
    typedef u64 (MSA * f_t)(u64, u64, u64, u64, u64, u64, u64);
    return ((f_t)(uintptr_t)fn)(a1, a2, a3, a4, a5, a6, a7);
}

EXPORT(void) vine_call_core(u64 entry, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5, u64 tbl)
{
    g_core_tbl = tbl;
    g_core_entry = entry;
    typedef void (MSA * core_fn)(u64, u64, u64, u64, u64);
    ((core_fn)(uintptr_t)g_core_tramp)(a1, a2, a3, a4, a5);
}

EXPORT(int) vine_regions(u64 *out_pairs, int max_pairs)
{
    if (!out_pairs || max_pairs <= 0)
        return 0;
    int n = 0;
    if (g_base && g_img_size && n < max_pairs) {
        out_pairs[n * 2] = (u64)(uintptr_t)g_base;
        out_pairs[n * 2 + 1] = (u64)(uintptr_t)g_base + g_img_size;
        n++;
    }
    pthread_mutex_lock(&g_vm_lock);
    for (int i = 0; i < g_ncomm && n < max_pairs; i++) {
        if (g_comm[i].hi > g_comm[i].lo) {
            out_pairs[n * 2] = g_comm[i].lo;
            out_pairs[n * 2 + 1] = g_comm[i].hi;
            n++;
        }
    }
    pthread_mutex_unlock(&g_vm_lock);
    pthread_mutex_lock(&g_heap_lock);
    for (HeapHdr *h = g_heap_head; h && n < max_pairs; h = h->next) {
        if (h->size >= 64) {
            u64 lo = (u64)(uintptr_t)(h + 1);
            out_pairs[n * 2] = lo;
            out_pairs[n * 2 + 1] = lo + h->size;
            n++;
        }
    }
    pthread_mutex_unlock(&g_heap_lock);
    return n;
}

static int vm_comm_covers_locked(u64 lo, u64 hi)
{
    u64 cur = lo;
    while (cur < hi) {
        u64 best = cur;
        for (int i = 0; i < g_ncomm; i++) {
            if (g_comm[i].lo <= cur && g_comm[i].hi > best)
                best = g_comm[i].hi;
        }
        if (best <= cur)
            return 0;
        cur = best;
    }
    return 1;
}

static pthread_mutex_t g_pipe_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_probe_pipe[2] = {-1, -1};

EXPORT(int) vine_read_safe(u64 addr, void *dst, u64 size)
{
    if (!addr || !dst || !size || addr + size < addr)
        return 0;
    if (g_base && g_img_size &&
        addr >= (u64)(uintptr_t)g_base &&
        addr + size <= (u64)(uintptr_t)g_base + g_img_size) {
        memcpy(dst, (const void *)(uintptr_t)addr, (size_t)size);
        return 1;
    }
    pthread_mutex_lock(&g_vm_lock);
    if (vm_comm_covers_locked(addr, addr + size)) {
        memcpy(dst, (const void *)(uintptr_t)addr, (size_t)size);
        pthread_mutex_unlock(&g_vm_lock);
        return 1;
    }
    pthread_mutex_unlock(&g_vm_lock);
    pthread_mutex_lock(&g_heap_lock);
    for (HeapHdr *h = g_heap_head; h; h = h->next) {
        u64 lo = (u64)(uintptr_t)(h + 1);
        if (addr >= lo && addr + size <= lo + h->size) {
            memcpy(dst, (const void *)(uintptr_t)addr, (size_t)size);
            pthread_mutex_unlock(&g_heap_lock);
            return 1;
        }
    }
    pthread_mutex_unlock(&g_heap_lock);

    pthread_mutex_lock(&g_pipe_lock);
    if (g_probe_pipe[0] < 0) {
        if (pipe(g_probe_pipe) != 0) {
            pthread_mutex_unlock(&g_pipe_lock);
            return 0;
        }
        fcntl(g_probe_pipe[0], F_SETFD, FD_CLOEXEC);
        fcntl(g_probe_pipe[1], F_SETFD, FD_CLOEXEC);
        fcntl(g_probe_pipe[0], F_SETFL, O_NONBLOCK);
        fcntl(g_probe_pipe[1], F_SETFL, O_NONBLOCK);
    }
    u64 off = 0;
    int ok = 1;
    while (off < size) {
        size_t chunk = (size - off) > 4096 ? 4096 : (size_t)(size - off);
        ssize_t w;
        do {
            w = write(g_probe_pipe[1], (const u8 *)(uintptr_t)(addr + off), chunk);
        } while (w < 0 && errno == EINTR);
        if (w <= 0) {
            ok = 0;
            break;
        }
        size_t got = 0;
        while (got < (size_t)w) {
            ssize_t r;
            do {
                r = read(g_probe_pipe[0], (u8 *)dst + off + got, (size_t)w - got);
            } while (r < 0 && errno == EINTR);
            if (r <= 0) {
                ok = 0;
                break;
            }
            got += (size_t)r;
        }
        if (!ok)
            break;
        off += (u64)w;
    }
    pthread_mutex_unlock(&g_pipe_lock);
    return ok;
}

EXPORT(int) vine_protect_rw(u64 addr, u64 size)
{
    if (!addr || !size)
        return 0;
    u64 page = addr & ~0xfffull;
    u64 end = (addr + size + 0xfffull) & ~0xfffull;
    return mprotect((void *)(uintptr_t)page, (size_t)(end - page),
                    PROT_READ | PROT_WRITE) == 0 ? 1 : 0;
}

EXPORT(u64) vine_alloc_exec(const void *code, u64 len)
{
    size_t sz = (size_t)((len + 0xfff) & ~0xfffull);
    if (!sz)
        sz = 0x1000;
    void *p = mmap(NULL, sz, PROT_READ | PROT_WRITE | PROT_EXEC,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED)
        return 0;
    if (code && len)
        memcpy(p, code, (size_t)len);
    return (u64)(uintptr_t)p;
}

#ifndef VINE_SHARED

static void pump(double seconds)
{
    u64 end = now_ms() + (u64)(seconds * 1000);
    while (now_ms() < end) {
        if (g_host.initialized)
            return;
        u64 t = now_ms();
        for (int i = 0; i < g_host.ntimers;) {
            if (g_host.timers[i].due <= t) {
                void *ctx = g_host.timers[i].ctx;
                g_host.timers[i] = g_host.timers[--g_host.ntimers];
                if (g_cdm)
                    ((void (MSA *)(void *, void *))g_cdm_vtbl[8])(g_cdm, ctx);
            } else {
                i++;
            }
        }
        usleep(4000);
    }
}

/* ----------------------------------------------------------------- main */

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    const char *dll = argc > 1 ? argv[1] : "vendor/widevinecdm.dll";

    struct rlimit rl;
    if (!getrlimit(RLIMIT_AS, &rl))
        printf("[native] rlimit_as %llu / %llu\n",
               (unsigned long long)rl.rlim_cur, (unsigned long long)rl.rlim_max);

    if (!vine_init_runtime(dll, 1))
        return 1;
    printf("[native] host %p host_vtbl %p buf_vtbl %p thunks %p/%p\n", (void *)&g_host,
           (void *)g_host_vtbl, (void *)g_buf_vtbl, (void *)g_thunks, (void *)g_tthunks);

    u32 rva = export_rva("GetCdmVersion");
    if (rva) {
        const char *(MSA * getver)(void) = (void *)(g_base + rva);
        printf("[cdm] version %s\n", getver());
    }

    rva = export_rva("InitializeCdmModule_4");
    if (rva) {
        void (MSA * initmod)(void) = (void *)(g_base + rva);
        initmod();
        printf("[cdm] module initialized\n");
    }

    rva = export_rva("CreateCdmInstance");
    if (!rva) {
        fprintf(stderr, "[native] CreateCdmInstance missing\n");
        return 1;
    }
    void *(MSA * create)(int, const char *, u32, void *, void *) = (void *)(g_base + rva);
    const char *keys = "com.widevine.alpha";
    g_cdm = create(10, keys, (u32)strlen(keys), (void *)get_host, NULL);
    printf("[cdm] instance %p\n", g_cdm);
    if (!g_cdm)
        return 1;

    g_cdm_vtbl = *(void ***)g_cdm;
    ((void (MSA *)(void *, int, int, int))g_cdm_vtbl[0])(g_cdm, 1, 0, 0);
    pump(3.0);
    printf("[cdm] initialized %d\n", g_host.initialized);

    if (g_host.initialized > 0) {
        /* Standard Widevine CENC PSSH box for KID 302f80dd411e4886bca5bb1f8018a024 */
        static const u8 pssh[] = {
            0x00, 0x00, 0x00, 0x34, 'p', 's', 's', 'h',
            0x00, 0x00, 0x00, 0x00,
            0xed, 0xef, 0x8b, 0xa9, 0x79, 0xd6, 0x4a, 0xce,
            0xa3, 0xc8, 0x27, 0xdc, 0xd5, 0x1d, 0x21, 0xed,
            0x00, 0x00, 0x00, 0x14,
            0x08, 0x01, 0x12, 0x10,
            0x30, 0x2f, 0x80, 0xdd, 0x41, 0x1e, 0x48, 0x86,
            0xbc, 0xa5, 0xbb, 0x1f, 0x80, 0x18, 0xa0, 0x24
        };
        ((void (MSA *)(void *, u32, u32, u32, const void *, u32))g_cdm_vtbl[3])(
            g_cdm, 1, 0, 0, pssh, (u32)sizeof pssh);
        u64 end = now_ms() + 5000;
        while (!g_challenge && now_ms() < end) {
            u64 t = now_ms();
            for (int i = 0; i < g_host.ntimers;) {
                if (g_host.timers[i].due <= t) {
                    void *ctx = g_host.timers[i].ctx;
                    g_host.timers[i] = g_host.timers[--g_host.ntimers];
                    ((void (MSA *)(void *, void *))g_cdm_vtbl[8])(g_cdm, ctx);
                } else {
                    i++;
                }
            }
            usleep(4000);
        }
        if (g_challenge) {
            FILE *f = fopen("out/native-message.bin", "wb");
            if (f) {
                fwrite(g_challenge, 1, g_challenge_len, f);
                fclose(f);
            }
            printf("[cdm] message %u bytes\n", g_challenge_len);
        }
    }

    ((void (MSA *)(void *))g_cdm_vtbl[19])(g_cdm);
    printf("[native] done\n");
    return 0;
}

#endif /* VINE_SHARED */
