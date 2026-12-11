/*
 * Dynamic x86-64 -> WebAssembly JIT backend for Blink (Emscripten/wasm32).
 *
 * Compiles hot read-only x86-64 CFG regions (up to 96 basic blocks / 512 insns)
 * into pure WebAssembly 1.0 MVP modules at runtime, instantiated via JS against
 * Blink's linear memory and registered into wasmTable for direct call_indirect.
 *
 * Safety & fallback invariants:
 *   - Only compiles non-writable (RX) 64-bit long-mode user pages (Cpl == 3).
 *   - Any unsupported opcode, segment override, LOCK/REP/ASZ prefix, live-flag
 *     shift/imul, TLB fault, or page-crossing access cleanly spills dirty GPRs
 *     and flags back to struct Machine and returns to Blink's interpreter before
 *     mutating architectural state for that instruction.
 *   - InvalidateSystem() bumps m->system->wjit_epoch so stale entries are dropped.
 *   - If WebAssembly.Module compilation is disallowed by the embedder (e.g.
 *     Cloudflare Workers or CSP without 'wasm-unsafe-eval'), the JIT disables
 *     itself cleanly and Blink continues on the fast interpreter.
 */
#if defined(__EMSCRIPTEN__) && !defined(VINE_NO_WASM_JIT)

#include <emscripten.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "blink/atomic.h"
#include "blink/builtin.h"
#include "blink/flags.h"
#include "blink/likely.h"
#include "blink/machine.h"
#include "blink/macros.h"
#include "blink/modrm.h"
#include "blink/rde.h"
#include "blink/x86.h"

_Static_assert(sizeof(struct MachineTlb) == 32, "MachineTlb must be 32 bytes for shift-5 indexing");
_Static_assert(ARRAYLEN(((struct Machine *)0)->tlb) == 8192, "MachineTlb array must have 8192 entries");

/* -------------------------------------------------------------------------- */
/* Configuration & Limits                                                     */
/* -------------------------------------------------------------------------- */

#define WJIT_MAX_BLOCKS       128
#define WJIT_MAX_INSNS        768
#define WJIT_MAX_BLK_INSNS    256
#define WJIT_WINDOW_BACK      8192ULL
#define WJIT_WINDOW_FWD       24576ULL
#define WJIT_HOT_BUCKETS      16384
#define WJIT_HOT_THRESHOLD    128
#define WJIT_CACHE_SLOTS      65536
#define WJIT_MAX_MODULES      8192
#define WJIT_BUDGET           32768
#define WJIT_MAX_RET_BLKS     24

/* Wasm local indices inside run(i32 m, i32 entry_blk, i32 budget) */
enum {
  L_M      = 0,  /* param i32: struct Machine *m */
  L_BLK    = 1,  /* param i32: current block index */
  L_BUDGET = 2,  /* param i32: backward-edge / return countdown */
  L_REG0   = 3,  /* i64 locals 3..18: RAX..R15 */
  L_TMP0   = 19, /* i64 scratch */
  L_TMP1   = 20, /* i64 scratch */
  L_TMP2   = 21, /* i64 scratch */
  L_TMP3   = 22, /* i64 scratch */
  L_TMP4   = 23, /* i64 scratch */
  L_VA     = 24, /* i64 guest virtual address */
  L_FLAGS  = 25, /* i32 guest m->flags */
  L_HP     = 26, /* i32 host linear-memory pointer */
  L_T32    = 27, /* i32 scratch */
  L_T32B   = 28, /* i32 scratch */
};

#define L_REG(r) ((u32)(L_REG0 + ((r) & 15)))

/* Offsets into struct Machine / MachineTlb */
#define OFF_IP         ((u32)offsetof(struct Machine, ip))
#define OFF_FLAGS      ((u32)offsetof(struct Machine, flags))
#define OFF_WEG        ((u32)offsetof(struct Machine, weg))
#define OFF_XMM        ((u32)offsetof(struct Machine, xmm))
#define OFF_FS_BASE    ((u32)offsetof(struct Machine, fs.base))
#define OFF_GS_BASE    ((u32)offsetof(struct Machine, gs.base))
#define OFF_TLB        ((u32)offsetof(struct Machine, tlb))
#define OFF_TLB_ADDEND ((u32)offsetof(struct MachineTlb, addend))
#define OFF_TLB_TAG    ((u32)offsetof(struct MachineTlb, tag))
#define TLB_MASK       ((u32)(ARRAYLEN(((struct Machine *)0)->tlb) - 1))

/* -------------------------------------------------------------------------- */
/* Host Helper & JS Compilation Bridge                                        */
/* -------------------------------------------------------------------------- */

typedef int (*wjit_fn_t)(struct Machine *, u32, u32);

/* Called from JITted Wasm only on TLB miss or page-crossing.
 * Never throws; returns 0 if page-crossing or unmapped/permission-denied so
 * the JITted function spills and lets Blink's interpreter handle stash/SIGSEGV. */
EMSCRIPTEN_KEEPALIVE
u32 WasmJitTlbFill(struct Machine *m, u32 va_lo, u32 va_hi, u32 size, u32 writable) {
  u64 va = (u64)va_lo | ((u64)va_hi << 32);
  if (((va & 4095u) + size) > 4096u) return 0;
  u64 mask = writable ? (PAGE_U | PAGE_RW) : PAGE_U;
  u8 *p = LookupAddress2(m, (i64)va, mask, mask);
  return (u32)(uintptr_t)p;
}

/* Returns -1 if dynamic WebAssembly.Module compilation is disallowed (e.g. Cloudflare Workers / CSP).
 * Otherwise returns capability bitmask:
 *   bit 0 (1): wasmMemory is shared (SharedArrayBuffer)
 *   bit 1 (2): return_call_indirect + importing wasmTable supported for cross-module tail chaining */
EM_JS(int, wjit_probe_js, (void), {
  var root = (typeof Module !== 'undefined' && Module) ? Module : globalThis;
  try {
    if (root.__wjitDisabled) return -1;
    new WebAssembly.Module(new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]));
    var buf = wasmMemory.buffer;
    var flags = (typeof SharedArrayBuffer !== 'undefined' && buf instanceof SharedArrayBuffer) ? 1 : 0;
    if (typeof wasmTable !== 'undefined' && typeof wasmTable.grow === 'function') {
      try {
        var pm = new WebAssembly.Module(new Uint8Array([
          0x00,0x61,0x73,0x6d,0x01,0x00,0x00,0x00,
          0x01,0x04,0x01,0x60,0x00,0x00,
          0x02,0x09,0x01,0x01,0x65,0x01,0x74,0x01,0x70,0x00,0x00,
          0x03,0x02,0x01,0x00,
          0x0a,0x09,0x01,0x07,0x00,0x41,0x00,0x13,0x00,0x00,0x0b
        ]));
        new WebAssembly.Instance(pm, { e: { t: wasmTable } });
        flags |= 2;
      } catch (e2) {}
    }
    return flags;
  } catch (e) {
    root.__wjitDisabled = true;
    return -1;
  }
});

/* Compiles a Wasm module and returns:
 *   > 0  : wasmTable slot index (callable directly as wjit_fn_t via call_indirect)
 *  <= -2 : JS table handle (call via wjit_call_js(-(handle + 2), m, blk, budget))
 *   -1   : compilation failed / disallowed by embedder */
EM_JS(int, wjit_compile_js, (const u8 *bytes, int len), {
  var root = (typeof Module !== 'undefined' && Module) ? Module : globalThis;
  try {
    if (root.__wjitDisabled) return -1;
    var copy = new Uint8Array(len);
    copy.set(HEAPU8.subarray(bytes, bytes + len));
    var mod = new WebAssembly.Module(copy);
    var helper = (typeof wasmExports !== 'undefined' && wasmExports.WasmJitTlbFill)
        ? wasmExports.WasmJitTlbFill
        : _WasmJitTlbFill;
    var env = { memory: wasmMemory, f: helper };
    if (typeof wasmTable !== 'undefined') env.t = wasmTable;
    var inst = new WebAssembly.Instance(mod, { env: env });
    var fn = inst.exports.r;
    if (typeof wasmTable !== 'undefined' && wasmTable.grow) {
      try {
        if (root.__wjitBase === undefined) {
          root.__wjitBase = wasmTable.length;
          root.__wjitNext = wasmTable.length;
        }
        var slot = root.__wjitNext;
        if (slot >= wasmTable.length) {
          wasmTable.grow(slot - wasmTable.length + 1);
        }
        wasmTable.set(slot, fn);
        root.__wjitNext = slot + 1;
        return slot;
      } catch (e) {}
    }
    var fns = root.__wjitFns || (root.__wjitFns = []);
    var id = fns.length;
    fns.push(fn);
    return -(id + 2);
  } catch (e) {
    if (e && e.name === 'CompileError' && /disallowed|CSP|eval/i.test(String(e))) {
      root.__wjitDisabled = true;
    } else if (!root.__wjitLoggedErr) {
      root.__wjitLoggedErr = true;
      console.error('[wjit] compile/link failed:', e);
    }
    return -1;
  }
});

EM_JS(int, wjit_call_js, (int id, struct Machine *m, u32 blk, u32 budget), {
  var root = (typeof Module !== 'undefined' && Module) ? Module : globalThis;
  return root.__wjitFns[id](m, blk, budget) | 0;
});

EM_JS(void, wjit_release_js, (int reset_cursor), {
  var root = (typeof Module !== 'undefined' && Module) ? Module : globalThis;
  if (typeof wasmTable !== 'undefined' && root.__wjitBase !== undefined) {
    var end = root.__wjitNext !== undefined ? root.__wjitNext : wasmTable.length;
    if (end > wasmTable.length) end = wasmTable.length;
    for (var i = root.__wjitBase; i < end; i++) {
      try { wasmTable.set(i, null); } catch (e) {}
    }
    if (reset_cursor) root.__wjitNext = root.__wjitBase;
  }
  if (root.__wjitFns) root.__wjitFns = null;
});

/* -------------------------------------------------------------------------- */
/* Per-Machine (Thread-Local) JIT Cache                                       */
/* -------------------------------------------------------------------------- */

struct WjitSlot {
  u64 pc;
  int handle; /* >0: wasmTable slot; <=-2: JS handle; 0: empty; -1: blacklisted */
  u32 blk;
};

_Static_assert(sizeof(struct WjitSlot) == 16, "WjitSlot must be 16 bytes for shift-4 indexing");
_Static_assert(offsetof(struct WjitSlot, pc) == 0, "WjitSlot.pc offset");
_Static_assert(offsetof(struct WjitSlot, handle) == 8, "WjitSlot.handle offset");
_Static_assert(offsetof(struct WjitSlot, blk) == 12, "WjitSlot.blk offset");

struct WjitState {
  u32 epoch;
  u32 modules;
  u32 table_modules;
  u32 js_modules;
  u64 hits;
  u32 mem_shared;
  u32 mem_max_pages;
  u16 hot_threshold;
  bool can_chain;
  bool disabled;
  bool stats;
  bool inited;
  u16 hot[WJIT_HOT_BUCKETS];
  struct WjitSlot cache[WJIT_CACHE_SLOTS];
};

struct WjitStats {
  _Atomic(u64) unhand[1024];
  _Atomic(u64) dyn_bl_mop[1024];
  _Atomic(u64) dyn_zp_mop[1024];
  _Atomic(u64) dyn_step_one;
  _Atomic(u64) dyn_step_bl;
  _Atomic(u64) dyn_step_zp;
  _Atomic(u64) unhand_lock;
  _Atomic(u64) unhand_rep;
  _Atomic(u64) unhand_sego;
  _Atomic(u64) unhand_vex;
  _Atomic(u64) trim_shift;
  _Atomic(u64) trim_imul;
  _Atomic(u64) total_hits;
  _Atomic(u64) total_mods;
  _Atomic(u64) total_wasm_bytes;
  _Atomic(u32) chain_enabled;
};

static struct WjitStats g_wjit_stats;
static _Atomic(int) g_wjit_atexit_set;
static _Atomic(int) g_wjit_stats_enabled;
static _Atomic(int) g_wjit_stats_dumped;

void WasmJitDumpStats(void) {
  if (!atomic_load_explicit(&g_wjit_stats_enabled, memory_order_relaxed)) return;
  if (atomic_exchange(&g_wjit_stats_dumped, 1) != 0) return;
  fprintf(stderr,
          "[wjit] SUMMARY mods=%llu hits=%llu step1=%llu(bl=%llu,zp=%llu) chain=%u wasm=%lluB lock=%llu rep=%llu sego=%llu vex=%llu trim_sh=%llu trim_im=%llu\n",
          (unsigned long long)atomic_load_explicit(&g_wjit_stats.total_mods, memory_order_relaxed),
          (unsigned long long)atomic_load_explicit(&g_wjit_stats.total_hits, memory_order_relaxed),
          (unsigned long long)atomic_load_explicit(&g_wjit_stats.dyn_step_one, memory_order_relaxed),
          (unsigned long long)atomic_load_explicit(&g_wjit_stats.dyn_step_bl, memory_order_relaxed),
          (unsigned long long)atomic_load_explicit(&g_wjit_stats.dyn_step_zp, memory_order_relaxed),
          (unsigned)atomic_load_explicit(&g_wjit_stats.chain_enabled, memory_order_relaxed),
          (unsigned long long)atomic_load_explicit(&g_wjit_stats.total_wasm_bytes, memory_order_relaxed),
          (unsigned long long)atomic_load_explicit(&g_wjit_stats.unhand_lock, memory_order_relaxed),
          (unsigned long long)atomic_load_explicit(&g_wjit_stats.unhand_rep, memory_order_relaxed),
          (unsigned long long)atomic_load_explicit(&g_wjit_stats.unhand_sego, memory_order_relaxed),
          (unsigned long long)atomic_load_explicit(&g_wjit_stats.unhand_vex, memory_order_relaxed),
          (unsigned long long)atomic_load_explicit(&g_wjit_stats.trim_shift, memory_order_relaxed),
          (unsigned long long)atomic_load_explicit(&g_wjit_stats.trim_imul, memory_order_relaxed));
  u64 tmp[1024];
  for (int i = 0; i < 1024; i++) tmp[i] = atomic_load_explicit(&g_wjit_stats.unhand[i], memory_order_relaxed);
  for (int k = 0; k < 10; k++) {
    u64 best = 0;
    int bi = -1;
    for (int i = 0; i < 1024; i++) {
      if (tmp[i] > best) { best = tmp[i]; bi = i; }
    }
    if (bi < 0) break;
    fprintf(stderr, "[wjit] unhand mop=%#03x count=%llu\n", bi, (unsigned long long)best);
    tmp[bi] = 0;
  }
  for (int i = 0; i < 1024; i++) tmp[i] = atomic_load_explicit(&g_wjit_stats.dyn_bl_mop[i], memory_order_relaxed);
  for (int k = 0; k < 10; k++) {
    u64 best = 0;
    int bi = -1;
    for (int i = 0; i < 1024; i++) {
      if (tmp[i] > best) { best = tmp[i]; bi = i; }
    }
    if (bi < 0) break;
    fprintf(stderr, "[wjit] dyn_bl mop=%#03x count=%llu\n", bi, (unsigned long long)best);
    tmp[bi] = 0;
  }
  for (int i = 0; i < 1024; i++) tmp[i] = atomic_load_explicit(&g_wjit_stats.dyn_zp_mop[i], memory_order_relaxed);
  for (int k = 0; k < 10; k++) {
    u64 best = 0;
    int bi = -1;
    for (int i = 0; i < 1024; i++) {
      if (tmp[i] > best) { best = tmp[i]; bi = i; }
    }
    if (bi < 0) break;
    fprintf(stderr, "[wjit] dyn_zp mop=%#03x count=%llu\n", bi, (unsigned long long)best);
    tmp[bi] = 0;
  }
  fflush(stderr);
}

static _Thread_local struct WjitState *g_wjit;
static _Atomic(int) g_wjit_globally_disabled;

static struct WjitState *wjit_get_state(struct Machine *m) {
  if (UNLIKELY(atomic_load_explicit(&g_wjit_globally_disabled, memory_order_relaxed))) {
    return 0;
  }
  struct WjitState *st = g_wjit;
  if (UNLIKELY(!st)) {
    const char *env = getenv("BLINK_NO_WASM_JIT");
    if (env && env[0] && env[0] != '0') {
      atomic_store_explicit(&g_wjit_globally_disabled, 1, memory_order_relaxed);
      return 0;
    }
    int caps = wjit_probe_js();
    if (caps < 0) {
      atomic_store_explicit(&g_wjit_globally_disabled, 1, memory_order_relaxed);
      return 0;
    }
    st = (struct WjitState *)calloc(1, sizeof(*st));
    if (!st) return 0;
    const char *se = getenv("BLINK_WASM_JIT_STATS");
    st->stats = (se && se[0] && se[0] != '0');
    if (st->stats) {
      atomic_store_explicit(&g_wjit_stats_enabled, 1, memory_order_relaxed);
      if (atomic_exchange(&g_wjit_atexit_set, 1) == 0) {
        atexit(WasmJitDumpStats);
      }
    }
    st->mem_shared = (u32)(caps & 1);
    const char *nc = getenv("BLINK_WASM_JIT_NO_CHAIN");
    st->can_chain = ((caps & 2) != 0) && !(nc && nc[0] && nc[0] != '0');
    if (st->can_chain) atomic_store_explicit(&g_wjit_stats.chain_enabled, 1, memory_order_relaxed);
    st->mem_max_pages = 65536u; /* matches any wasm32 memory (actual.max <= 65536) */
    st->hot_threshold = WJIT_HOT_THRESHOLD;
    {
      const char *ht = getenv("BLINK_WASM_JIT_HOT");
      if (ht && ht[0]) {
        int v = atoi(ht);
        if (v >= 1 && v <= 65535) st->hot_threshold = (u16)v;
      }
    }
    st->epoch = atomic_load_explicit(&m->system->wjit_epoch, memory_order_acquire);
    st->inited = true;
    g_wjit = st;
  }
  u32 cur_epoch = atomic_load_explicit(&m->system->wjit_epoch, memory_order_acquire);
  if (UNLIKELY(st->epoch != cur_epoch)) {
    memset(st->cache, 0, sizeof(st->cache));
    memset(st->hot, 0, sizeof(st->hot));
    st->modules = 0;
    st->table_modules = 0;
    st->js_modules = 0;
    wjit_release_js(1);
    st->epoch = cur_epoch;
  }
  return st;
}

void WasmJitShutdown(void) {
  if (g_wjit) {
    wjit_release_js(1);
    free(g_wjit);
    g_wjit = 0;
  }
}

static inline u32 wjit_hash(u64 pc) {
  u64 x = pc ^ (pc >> 16);
  x *= 0x9e3779b97f4a7c15ULL;
  return (u32)(x >> 32);
}

static struct WjitSlot *wjit_find(struct WjitState *st, u64 pc) {
  u32 idx = wjit_hash(pc) & (WJIT_CACHE_SLOTS - 1);
  for (int p = 0; p < 8; p++) {
    struct WjitSlot *s = &st->cache[(idx + p) & (WJIT_CACHE_SLOTS - 1)];
    if (s->pc == pc) {
      /* Promote deep-probe hits to slot 0 so return_call_indirect's 2-way probe hits directly */
      if (UNLIKELY(p >= 2 && s->handle > 0)) {
        u32 home0 = wjit_hash(st->cache[idx].pc) & (WJIT_CACHE_SLOTS - 1);
        if (((idx + (u32)p - home0) & (WJIT_CACHE_SLOTS - 1)) < 8u) {
          struct WjitSlot tmp = st->cache[idx];
          st->cache[idx] = *s;
          *s = tmp;
          return &st->cache[idx];
        }
      }
      return s;
    }
    if (s->pc == 0) return s;
  }
  return &st->cache[idx];
}

static void wjit_insert(struct WjitState *st, u64 pc, int handle, u32 blk) {
  u32 idx = wjit_hash(pc) & (WJIT_CACHE_SLOTS - 1);
  for (int p = 0; p < 8; p++) {
    struct WjitSlot *s = &st->cache[(idx + p) & (WJIT_CACHE_SLOTS - 1)];
    if (s->pc == 0 || s->pc == pc) {
      s->pc = pc;
      s->handle = handle;
      s->blk = blk;
      return;
    }
  }
  st->cache[idx].pc = pc;
  st->cache[idx].handle = handle;
  st->cache[idx].blk = blk;
}

/* -------------------------------------------------------------------------- */
/* Bytecode Buffer & Wasm MVP Emitter                                         */
/* -------------------------------------------------------------------------- */

struct WBuf {
  u8 *data;
  u32 len;
  u32 cap;
  bool oom;
};

static void wb_init(struct WBuf *b, u32 cap) {
  b->data = (u8 *)malloc(cap);
  b->len = 0;
  b->cap = b->data ? cap : 0;
  b->oom = !b->data;
}

static void wb_free(struct WBuf *b) {
  free(b->data);
  b->data = 0;
  b->len = b->cap = 0;
}

static void wb_grow(struct WBuf *b, u32 need) {
  if (b->oom || b->len + need <= b->cap) return;
  u32 ncap = b->cap ? b->cap * 2 : 4096;
  while (ncap < b->len + need) ncap *= 2;
  u8 *p = (u8 *)realloc(b->data, ncap);
  if (!p) { b->oom = true; return; }
  b->data = p;
  b->cap = ncap;
}

static inline void wb_u8(struct WBuf *b, u8 v) {
  if (UNLIKELY(b->len >= b->cap)) wb_grow(b, 1);
  if (!b->oom) b->data[b->len++] = v;
}

static void wb_bytes(struct WBuf *b, const void *src, u32 n) {
  wb_grow(b, n);
  if (!b->oom) {
    memcpy(b->data + b->len, src, n);
    b->len += n;
  }
}

static void wb_uleb(struct WBuf *b, u32 v) {
  do {
    u8 byte = v & 0x7fu;
    v >>= 7;
    if (v) byte |= 0x80u;
    wb_u8(b, byte);
  } while (v);
}

static void wb_sleb32(struct WBuf *b, i32 v) {
  for (;;) {
    u8 byte = (u8)(v & 0x7f);
    v >>= 7;
    if ((v == 0 && !(byte & 0x40)) || (v == -1 && (byte & 0x40))) {
      wb_u8(b, byte);
      return;
    }
    wb_u8(b, byte | 0x80u);
  }
}

static void wb_sleb64(struct WBuf *b, i64 v) {
  for (;;) {
    u8 byte = (u8)(v & 0x7f);
    v >>= 7;
    if ((v == 0 && !(byte & 0x40)) || (v == -1 && (byte & 0x40))) {
      wb_u8(b, byte);
      return;
    }
    wb_u8(b, byte | 0x80u);
  }
}

static void wb_str(struct WBuf *b, const char *s) {
  u32 n = (u32)strlen(s);
  wb_uleb(b, n);
  wb_bytes(b, s, n);
}

static void wb_section(struct WBuf *mod, u8 id, const struct WBuf *sec) {
  wb_u8(mod, id);
  wb_uleb(mod, sec->len);
  wb_bytes(mod, sec->data, sec->len);
}

/* Wasm instruction helpers */
static inline void op_block(struct WBuf *b, u8 bt) { wb_u8(b, 0x02); wb_u8(b, bt); }
static inline void op_loop(struct WBuf *b, u8 bt)  { wb_u8(b, 0x03); wb_u8(b, bt); }
static inline void op_if(struct WBuf *b, u8 bt)    { wb_u8(b, 0x04); wb_u8(b, bt); }
static inline void op_else(struct WBuf *b)         { wb_u8(b, 0x05); }
static inline void op_end(struct WBuf *b)          { wb_u8(b, 0x0B); }
static inline void op_br(struct WBuf *b, u32 d)    { wb_u8(b, 0x0C); wb_uleb(b, d); }
static inline void op_br_if(struct WBuf *b, u32 d) { wb_u8(b, 0x0D); wb_uleb(b, d); }
static inline void op_call(struct WBuf *b, u32 f)  { wb_u8(b, 0x10); wb_uleb(b, f); }
static inline void op_select(struct WBuf *b)       { wb_u8(b, 0x1B); }
static inline void op_lget(struct WBuf *b, u32 l)  { wb_u8(b, 0x20); wb_uleb(b, l); }
static inline void op_lset(struct WBuf *b, u32 l)  { wb_u8(b, 0x21); wb_uleb(b, l); }
static inline void op_ltee(struct WBuf *b, u32 l)  { wb_u8(b, 0x22); wb_uleb(b, l); }
static inline void op_i32c(struct WBuf *b, i32 v)  { wb_u8(b, 0x41); wb_sleb32(b, v); }
static inline void op_i64c(struct WBuf *b, i64 v)  { wb_u8(b, 0x42); wb_sleb64(b, v); }
static inline void op_mem(struct WBuf *b, u8 opc, u32 off) {
  wb_u8(b, opc); wb_u8(b, 0); wb_uleb(b, off);
}
static inline void op_v128_load(struct WBuf *b, u32 off) {
  wb_u8(b, 0xFD); wb_uleb(b, 0x00); wb_u8(b, 0); wb_uleb(b, off);
}
static inline void op_v128_store(struct WBuf *b, u32 off) {
  wb_u8(b, 0xFD); wb_uleb(b, 0x0B); wb_u8(b, 0); wb_uleb(b, off);
}
static inline void op_v128_zero(struct WBuf *b) {
  static const u8 z16[16] = {0};
  wb_u8(b, 0xFD); wb_uleb(b, 0x0C); wb_bytes(b, z16, 16);
}
static inline void op_v128_op(struct WBuf *b, u32 simd_opc) {
  wb_u8(b, 0xFD); wb_uleb(b, simd_opc);
}
static inline void op_v128_shuffle(struct WBuf *b, const u8 lanes[16]) {
  wb_u8(b, 0xFD); wb_uleb(b, 0x0D); wb_bytes(b, lanes, 16);
}

/* -------------------------------------------------------------------------- */
/* x86-64 Instruction Classification & Region CFG Builder                     */
/* -------------------------------------------------------------------------- */

enum {
  WK_NONE = 0,
  WK_MOV,       /* mov r/m, r | mov r, r/m | mov r, imm | mov r/m, imm */
  WK_MOVZX,     /* movzx r, r/m8|16 */
  WK_MOVSX,     /* movsx r, r/m8|16, movsxd r64, r/m32 */
  WK_LEA,       /* lea r, [ea] */
  WK_ALU,       /* add/or/adc/sbb/and/sub/xor */
  WK_CMP,       /* cmp */
  WK_TEST,      /* test */
  WK_INCDEC,    /* inc/dec */
  WK_NOT,       /* not */
  WK_NEG,       /* neg */
  WK_SHIFT,     /* rol/ror/shl/shr/sar (when flags dead) */
  WK_DSHIFT,    /* shld/shrd (when flags dead) */
  WK_IMUL,      /* imul r, r/m [, imm] (when flags dead) */
  WK_MUL,       /* 1-op mul / imul r/m (RDX:RAX = RAX * rm) */
  WK_XCHG,      /* xchg r, r | xchg rax, r */
  WK_LEAVE,     /* leave */
  WK_BITSCAN,   /* bsf / bsr */
  WK_BIT,       /* bt / bts / btr / btc */
  WK_CFOP,      /* clc / stc / cmc */
  WK_JCC,       /* jcc rel8/rel32 */
  WK_JMP,       /* jmp rel8/rel32 */
  WK_JMP_IND,   /* jmp r/m64 */
  WK_CMOVCC,    /* cmovcc r, r/m */
  WK_SETCC,     /* setcc r/m8 */
  WK_PUSH,      /* push r64 | push r/m64 | push imm */
  WK_POP,       /* pop r64 */
  WK_NOP,       /* nop / multi-byte nop */
  WK_SAX,       /* cbw/cwde/cdqe (0x98) */
  WK_CONVERT,   /* cwd/cdq/cqo (0x99) */
  WK_BSWAP,     /* bswap r32/r64 */
  WK_CALL,      /* call rel32 */
  WK_CALL_IND,  /* call r/m64 */
  WK_RET,       /* ret [imm16] */
  WK_XMM_MOV,   /* movaps/movups/movdqa/movdqu 128-bit load/store/reg */
  WK_XMM_MOVG,  /* movd/movq xmm <-> r/m32|64 */
  WK_XMM_MOVQ,  /* movq xmm <-> xmm/m64 (F3 0F 7E / 66 0F D6) */
  WK_XMM_XOR,   /* pxor/xorps/xorpd xmm, xmm/m128 */
  WK_XMM_BIN,   /* pand/pandn/por/punpck/padd/psub/pcmpeq xmm, xmm/m128 */
  WK_XMM_SHUF,  /* pshufd xmm, xmm/m128, imm8 */
  WK_XMM_SHIFT, /* pslld/psrld/psrad/psllq/psrlq/pslldq/psrldq xmm, imm8 */
  WK_XMM_PMOVMSKB, /* pmovmskb r32, xmm */
  WK_POPCNT,    /* popcnt r, r/m */
  WK_XADD,      /* xadd r/m, r */
  WK_CMPXCHG,   /* cmpxchg r/m, r */
};

enum {
  WOP_ADD = 0, WOP_OR = 1, WOP_ADC = 2, WOP_SBB = 3,
  WOP_AND = 4, WOP_SUB = 5, WOP_XOR = 6, WOP_CMP = 7,
};

struct WInsn {
  u64 pc;
  u64 next_pc;
  u64 rde;
  i64 disp;
  u64 uimm0;
  u8 kind;
  u8 subop;      /* ALU op 0..7, shift op 0..7, cc 0..15, inc=0/dec=1 */
  u8 width;      /* operand size in bytes: 1, 2, 4, 8 */
  u8 src_width;  /* for movzx/movsx */
  u8 form;       /* 0: rm<-reg, 1: reg<-rm, 2: rm<-imm, 3: reg<-imm, 4: ax<-imm */
  u8 fused_jcc;  /* 1 if fused with immediately following jcc */
  u32 reads_fl;  /* flag mask read (CF|ZF|SF|OF|AF|PF — OF is 1<<11!) */
  u32 writes_fl; /* flag mask written */
  u32 clob_fl;   /* flag mask unconditionally overwritten */
  u32 needed_fl; /* computed by backward liveness */
};

struct WBlock {
  u64 start_pc;
  u64 end_pc;
  u16 first_insn;
  u16 num_insns;
  i16 succ[2];      /* internal block index, or -1 if external exit */
  u64 exit_pc[2];   /* target PCs for succ[0] (fallthrough/uncond) and succ[1] (taken) */
  u32 live_in_fl;
  u32 live_out_fl;
};

struct WRegion {
  struct WBlock blocks[WJIT_MAX_BLOCKS];
  struct WInsn insns[WJIT_MAX_INSNS];
  u32 nblocks;
  u32 ninsns;
  u16 reg_read;
  u16 reg_write;
  bool uses_flags;
  bool writes_flags;
  u16 ret_blks[WJIT_MAX_RET_BLKS];
  u32 n_ret_blks;
  u64 ret_pc_min;
  u64 ret_pc_max;
};

static u32 cc_flag_deps(u8 cc) {
  switch (cc & 15) {
    case 0: case 1: return OF;
    case 2: case 3: return CF;
    case 4: case 5: return ZF;
    case 6: case 7: return CF | ZF;
    case 8: case 9: return SF;
    case 10: case 11: return PF;
    case 12: case 13: return SF | OF;
    case 14: case 15: return ZF | SF | OF;
  }
  return 0;
}

static inline u8 word_width(u64 rde) {
  if (Rexw(rde)) return 8;
  return Osz(rde) ? 2 : 4;
}

static bool classify_insn(const struct XedDecodedInst *x, u64 pc, struct WInsn *out, bool stats) {
  u64 rde = x->op.rde;
  u32 mop = (u32)Mopcode(rde);
  memset(out, 0, sizeof(*out));
  out->pc = pc;
  out->next_pc = pc + Oplength(rde);
  out->rde = rde;
  out->disp = x->op.disp;
  out->uimm0 = x->op.uimm0;

  /* Bail out on prefixes that need interpreter semantics.
   * In 64-bit long mode, ES/CS/SS/DS (sego 1..4) are base-0 no-ops; FS(5) and GS(6) add base. */
  if (Asz(rde) || IsVex(rde)) {
    if (UNLIKELY(stats) && IsVex(rde)) {
      atomic_fetch_add_explicit(&g_wjit_stats.unhand_vex, 1, memory_order_relaxed);
    }
    return false;
  }

  const u32 ALL_FL = CF | ZF | SF | OF | AF | PF;
  u32 rep = (u32)Rep(rde);
  bool has_lock = !!Lock(rde);

  if (has_lock) {
#ifdef VINE_COOP_THREADS
    /* Single-threaded Wasm: LOCK on memory RMW ops is inherently atomic. */
    if (IsModrmRegister(rde) || rep != 0) {
      if (UNLIKELY(stats)) atomic_fetch_add_explicit(&g_wjit_stats.unhand_lock, 1, memory_order_relaxed);
      return false;
    }
#else
    if (UNLIKELY(stats)) atomic_fetch_add_explicit(&g_wjit_stats.unhand_lock, 1, memory_order_relaxed);
    return false;
#endif
  }

  /* Mandatory F3 (rep==3) / F2 (rep==2) opcodes before rejecting string REP prefixes */
  if (rep != 0) {
    if (rep == 3) {
      if (mop == 0x16F) { /* movdqu xmm, xmm/m128 */
        out->kind = WK_XMM_MOV; out->form = 1; out->subop = 0; return true;
      }
      if (mop == 0x17F) { /* movdqu xmm/m128, xmm */
        out->kind = WK_XMM_MOV; out->form = 0; out->subop = 0; return true;
      }
      if (mop == 0x17E) { /* movq xmm, xmm/m64 */
        out->kind = WK_XMM_MOVQ; out->form = 1; return true;
      }
      if (mop == 0x1B8) { /* popcnt r, r/m */
        u8 ww = word_width(rde);
        if (ww == 4 || ww == 8) {
          out->kind = WK_POPCNT; out->width = ww;
          out->writes_fl = out->clob_fl = ALL_FL;
          return true;
        }
      }
      if (mop == 0x1BC || mop == 0x1BD) { /* tzcnt / lzcnt */
        u8 ww = word_width(rde);
        if (ww == 4 || ww == 8) {
          out->kind = WK_BITSCAN; out->subop = (mop == 0x1BD) ? 3 : 2;
          out->width = ww;
          out->writes_fl = CF | ZF; out->clob_fl = ALL_FL;
          return true;
        }
      }
#ifndef VINE_COOP_THREADS
      if (mop == 0x090) { /* PAUSE -> NOP on pthreads (under coop, let OpPause yield!) */
        out->kind = WK_NOP; return true;
      }
#endif
    }
    if (UNLIKELY(stats)) atomic_fetch_add_explicit(&g_wjit_stats.unhand_rep, 1, memory_order_relaxed);
    return false;
  }

  /* If LOCK is set (VINE_COOP_THREADS only), restrict to legal LOCK RMW opcodes */
  if (has_lock) {
    bool ok_lock = (mop == 0x000 || mop == 0x001 || mop == 0x008 || mop == 0x009 ||
                    mop == 0x010 || mop == 0x011 || mop == 0x018 || mop == 0x019 ||
                    mop == 0x020 || mop == 0x021 || mop == 0x028 || mop == 0x029 ||
                    mop == 0x030 || mop == 0x031 ||
                    mop == 0x080 || mop == 0x081 || mop == 0x083 ||
                    mop == 0x086 || mop == 0x087 ||
                    mop == 0x0F6 || mop == 0x0F7 ||
                    mop == 0x0FE || mop == 0x0FF ||
                    mop == 0x1AB || mop == 0x1B3 || mop == 0x1BB || mop == 0x1BA ||
                    mop == 0x1B0 || mop == 0x1B1 || mop == 0x1C0 || mop == 0x1C1);
    if (!ok_lock) {
      if (UNLIKELY(stats)) atomic_fetch_add_explicit(&g_wjit_stats.unhand_lock, 1, memory_order_relaxed);
      return false;
    }
  }

  switch (mop) {
    /* ALU r/m, r and r, r/m and ax, imm */
    case 0x000: case 0x008: case 0x010: case 0x018:
    case 0x020: case 0x028: case 0x030:
      out->kind = WK_ALU; out->subop = (u8)((mop >> 3) & 7);
      out->width = 1; out->form = 0;
      out->reads_fl = (out->subop == WOP_ADC || out->subop == WOP_SBB) ? CF : 0;
      out->writes_fl = out->clob_fl = ALL_FL;
      return true;
    case 0x001: case 0x009: case 0x011: case 0x019:
    case 0x021: case 0x029: case 0x031:
      out->kind = WK_ALU; out->subop = (u8)((mop >> 3) & 7);
      out->width = word_width(rde); out->form = 0;
      out->reads_fl = (out->subop == WOP_ADC || out->subop == WOP_SBB) ? CF : 0;
      out->writes_fl = out->clob_fl = ALL_FL;
      return true;
    case 0x002: case 0x00A: case 0x012: case 0x01A:
    case 0x022: case 0x02A: case 0x032:
      out->kind = WK_ALU; out->subop = (u8)((mop >> 3) & 7);
      out->width = 1; out->form = 1;
      out->reads_fl = (out->subop == WOP_ADC || out->subop == WOP_SBB) ? CF : 0;
      out->writes_fl = out->clob_fl = ALL_FL;
      return true;
    case 0x003: case 0x00B: case 0x013: case 0x01B:
    case 0x023: case 0x02B: case 0x033:
      out->kind = WK_ALU; out->subop = (u8)((mop >> 3) & 7);
      out->width = word_width(rde); out->form = 1;
      out->reads_fl = (out->subop == WOP_ADC || out->subop == WOP_SBB) ? CF : 0;
      out->writes_fl = out->clob_fl = ALL_FL;
      return true;
    case 0x004: case 0x00C: case 0x014: case 0x01C:
    case 0x024: case 0x02C: case 0x034:
      out->kind = WK_ALU; out->subop = (u8)((mop >> 3) & 7);
      out->width = 1; out->form = 4;
      out->reads_fl = (out->subop == WOP_ADC || out->subop == WOP_SBB) ? CF : 0;
      out->writes_fl = out->clob_fl = ALL_FL;
      return true;
    case 0x005: case 0x00D: case 0x015: case 0x01D:
    case 0x025: case 0x02D: case 0x035:
      out->kind = WK_ALU; out->subop = (u8)((mop >> 3) & 7);
      out->width = word_width(rde); out->form = 4;
      out->reads_fl = (out->subop == WOP_ADC || out->subop == WOP_SBB) ? CF : 0;
      out->writes_fl = out->clob_fl = ALL_FL;
      return true;

    /* CMP */
    case 0x038: out->kind = WK_CMP; out->width = 1; out->form = 0; out->writes_fl = out->clob_fl = ALL_FL; return true;
    case 0x039: out->kind = WK_CMP; out->width = word_width(rde); out->form = 0; out->writes_fl = out->clob_fl = ALL_FL; return true;
    case 0x03A: out->kind = WK_CMP; out->width = 1; out->form = 1; out->writes_fl = out->clob_fl = ALL_FL; return true;
    case 0x03B: out->kind = WK_CMP; out->width = word_width(rde); out->form = 1; out->writes_fl = out->clob_fl = ALL_FL; return true;
    case 0x03C: out->kind = WK_CMP; out->width = 1; out->form = 4; out->writes_fl = out->clob_fl = ALL_FL; return true;
    case 0x03D: out->kind = WK_CMP; out->width = word_width(rde); out->form = 4; out->writes_fl = out->clob_fl = ALL_FL; return true;

    /* ALU / CMP imm */
    case 0x080: case 0x081: case 0x083: {
      u8 sub = (u8)ModrmReg(rde);
      if (has_lock && sub == WOP_CMP) break;
      out->width = (mop == 0x080) ? 1 : word_width(rde);
      out->form = 2;
      out->subop = sub;
      out->kind = (sub == WOP_CMP) ? WK_CMP : WK_ALU;
      out->reads_fl = (sub == WOP_ADC || sub == WOP_SBB) ? CF : 0;
      out->writes_fl = out->clob_fl = ALL_FL;
      return true;
    }

    /* TEST */
    case 0x084: out->kind = WK_TEST; out->width = 1; out->form = 0; out->writes_fl = out->clob_fl = ALL_FL; return true;
    case 0x085: out->kind = WK_TEST; out->width = word_width(rde); out->form = 0; out->writes_fl = out->clob_fl = ALL_FL; return true;
    case 0x0A8: out->kind = WK_TEST; out->width = 1; out->form = 4; out->writes_fl = out->clob_fl = ALL_FL; return true;
    case 0x0A9: out->kind = WK_TEST; out->width = word_width(rde); out->form = 4; out->writes_fl = out->clob_fl = ALL_FL; return true;

    /* MOV */
    case 0x088: out->kind = WK_MOV; out->width = 1; out->form = 0; return true;
    case 0x089: out->kind = WK_MOV; out->width = word_width(rde); out->form = 0; return true;
    case 0x08A: out->kind = WK_MOV; out->width = 1; out->form = 1; return true;
    case 0x08B: out->kind = WK_MOV; out->width = word_width(rde); out->form = 1; return true;
    case 0x0B0: case 0x0B1: case 0x0B2: case 0x0B3:
    case 0x0B4: case 0x0B5: case 0x0B6: case 0x0B7:
      out->kind = WK_MOV; out->width = 1; out->form = 3; return true;
    case 0x0B8: case 0x0B9: case 0x0BA: case 0x0BB:
    case 0x0BC: case 0x0BD: case 0x0BE: case 0x0BF:
      out->kind = WK_MOV; out->width = word_width(rde); out->form = 3; return true;
    case 0x0C6:
      if (ModrmReg(rde) != 0) return false;
      out->kind = WK_MOV; out->width = 1; out->form = 2; return true;
    case 0x0C7:
      if (ModrmReg(rde) != 0) return false;
      out->kind = WK_MOV; out->width = word_width(rde); out->form = 2; return true;

    /* LEA */
    case 0x08D:
      if (IsModrmRegister(rde)) return false;
      out->kind = WK_LEA; out->width = word_width(rde); return true;

    /* MOVZX / MOVSX / MOVSXD */
    case 0x1B6: out->kind = WK_MOVZX; out->width = word_width(rde); out->src_width = 1; return true;
    case 0x1B7: out->kind = WK_MOVZX; out->width = word_width(rde); out->src_width = 2; return true;
    case 0x1BE: out->kind = WK_MOVSX; out->width = word_width(rde); out->src_width = 1; return true;
    case 0x1BF: out->kind = WK_MOVSX; out->width = word_width(rde); out->src_width = 2; return true;
    case 0x063:
      if (Osz(rde)) return false;
      out->kind = WK_MOVSX; out->width = word_width(rde);
      out->src_width = 4;
      return true;

    /* F6 / F7: TEST, NOT, NEG, MUL, 1-op IMUL */
    case 0x0F6: case 0x0F7: {
      u8 sub = (u8)ModrmReg(rde);
      if (has_lock && sub != 2 && sub != 3) break;
      out->width = (mop == 0x0F6) ? 1 : word_width(rde);
      if (sub == 0 || sub == 1) {
        out->kind = WK_TEST; out->form = 2; out->writes_fl = out->clob_fl = ALL_FL; return true;
      }
      if (sub == 2) { out->kind = WK_NOT; return true; }
      if (sub == 3) { out->kind = WK_NEG; out->writes_fl = out->clob_fl = ALL_FL; return true; }
      if (mop == 0x0F7 && (sub == 4 || sub == 5) && (out->width == 4 || out->width == 8)) {
        out->kind = WK_MUL; out->subop = (u8)(sub - 4); /* 0=unsigned MUL, 1=signed IMUL */
        out->writes_fl = out->clob_fl = CF | OF;
        return true;
      }
      break;
    }

    /* FE / FF: INC, DEC, CALL r/m64, JMP r/m64, PUSH r/m64 */
    case 0x0FE: case 0x0FF: {
      u8 sub = (u8)ModrmReg(rde);
      if (has_lock && sub > 1) break;
      if (sub <= 1) {
        out->kind = WK_INCDEC; out->subop = sub;
        out->width = (mop == 0x0FE) ? 1 : word_width(rde);
        out->writes_fl = out->clob_fl = (OF | SF | ZF | AF | PF); /* INC/DEC preserve CF! */
        return true;
      }
      if (mop == 0x0FF && !Osz(rde)) {
        if (sub == 2) { out->kind = WK_CALL_IND; out->width = 8; return true; }
        if (sub == 4) { out->kind = WK_JMP_IND; out->width = 8; return true; }
        if (sub == 6) { out->kind = WK_PUSH; out->form = 1; out->width = 8; return true; }
      }
      break;
    }

    /* Double-precision shifts: SHLD (1A4/1A5) / SHRD (1AC/1AD) (when flags dead) */
    case 0x1A4: case 0x1A5: case 0x1AC: case 0x1AD: {
      u8 ww = word_width(rde);
      if (ww != 4 && ww != 8) break;
      out->kind = WK_DSHIFT;
      out->subop = (mop >= 0x1AC) ? 1 : 0; /* 0=SHLD, 1=SHRD */
      out->form = (mop & 1) ? 2 : 0;       /* 0=imm8, 2=CL */
      out->width = ww;
      out->writes_fl = ALL_FL;
      out->clob_fl = 0;
      return true;
    }

    /* XCHG reg-reg (and mem-reg under single-threaded VINE_COOP_THREADS) and XCHG rAX, reg */
    case 0x086:
#ifndef VINE_COOP_THREADS
      if (!IsModrmRegister(rde)) break;
#endif
      out->kind = WK_XCHG; out->width = 1; out->form = 0; return true;
    case 0x087:
#ifndef VINE_COOP_THREADS
      if (!IsModrmRegister(rde)) break;
#endif
      out->kind = WK_XCHG; out->width = word_width(rde); out->form = 0; return true;
    case 0x091: case 0x092: case 0x093: case 0x094:
    case 0x095: case 0x096: case 0x097:
      out->kind = WK_XCHG; out->width = word_width(rde); out->form = 1; return true;

    /* XADD / CMPXCHG */
    case 0x1C0:
      out->kind = WK_XADD; out->width = 1; out->writes_fl = out->clob_fl = ALL_FL; return true;
    case 0x1C1:
      out->kind = WK_XADD; out->width = word_width(rde); out->writes_fl = out->clob_fl = ALL_FL; return true;
    case 0x1B0:
      out->kind = WK_CMPXCHG; out->width = 1; out->writes_fl = out->clob_fl = ALL_FL; return true;
    case 0x1B1:
      out->kind = WK_CMPXCHG; out->width = word_width(rde); out->writes_fl = out->clob_fl = ALL_FL; return true;

    /* BSF / BSR */
    case 0x1BC: case 0x1BD: {
      u8 ww = word_width(rde);
      if (ww != 4 && ww != 8) break;
      out->kind = WK_BITSCAN; out->subop = (mop == 0x1BD) ? 1 : 0;
      out->width = ww;
      out->writes_fl = out->clob_fl = ZF;
      return true;
    }

    /* BT / BTS / BTR / BTC */
    case 0x1A3: case 0x1AB: case 0x1B3: case 0x1BB: {
      u8 ww = word_width(rde);
      if ((ww != 4 && ww != 8) || !IsModrmRegister(rde)) break;
      out->kind = WK_BIT; out->subop = (u8)((mop & 0x38) >> 3); /* 4..7 */
      out->form = 0; out->width = ww;
      out->writes_fl = out->clob_fl = CF;
      return true;
    }
    case 0x1BA: {
      u8 ww = word_width(rde);
      u8 sub = (u8)ModrmReg(rde);
      if ((ww != 4 && ww != 8) || sub < 4 || (has_lock && sub == 4)) break;
      out->kind = WK_BIT; out->subop = sub; /* 4..7 */
      out->form = 1; out->width = ww;
      out->writes_fl = out->clob_fl = CF;
      return true;
    }

    /* CLC / STC / CMC */
    case 0x0F8: out->kind = WK_CFOP; out->subop = 0; out->writes_fl = out->clob_fl = CF; return true;
    case 0x0F9: out->kind = WK_CFOP; out->subop = 1; out->writes_fl = out->clob_fl = CF; return true;
    case 0x0F5: out->kind = WK_CFOP; out->subop = 2; out->reads_fl = CF; out->writes_fl = out->clob_fl = CF; return true;

    /* Shifts & Rotates: ROL(0), ROR(1), SHL(4), SHR(5), SAR(7) */
    case 0x0C0: case 0x0C1: case 0x0D0: case 0x0D1: case 0x0D2: case 0x0D3: {
      u8 sub = (u8)ModrmReg(rde);
      if (sub == 2 || sub == 3 || sub == 6) return false;
      out->kind = WK_SHIFT; out->subop = sub;
      out->width = (mop == 0x0C0 || mop == 0x0D0 || mop == 0x0D2) ? 1 : word_width(rde);
      if (mop == 0x0C0 || mop == 0x0C1) out->form = 0;      /* imm8 */
      else if (mop == 0x0D0 || mop == 0x0D1) out->form = 1; /* 1 */
      else out->form = 2;                                   /* CL */
      if (out->form <= 1 && (sub == 4 || sub == 5 || sub == 7)) {
        u32 cnt = (out->form == 1) ? 1u : ((u32)out->uimm0 & (out->width == 8 ? 63u : 31u));
        if (cnt == 0) {
          out->writes_fl = 0;
          out->clob_fl = 0;
        } else {
          out->writes_fl = CF | ZF | SF | PF | (cnt == 1 ? OF : 0);
          out->clob_fl = ALL_FL;
        }
      } else {
        out->writes_fl = ALL_FL;
        out->clob_fl = 0;
      }
      return true;
    }

    /* IMUL (2-op / 3-op signed multiply with full CF|OF support) */
    case 0x1AF:
      out->kind = WK_IMUL; out->width = word_width(rde); out->form = 0;
      out->writes_fl = CF | OF; out->clob_fl = ALL_FL;
      return true;
    case 0x069: case 0x06B:
      out->kind = WK_IMUL; out->width = word_width(rde); out->form = 1;
      out->writes_fl = CF | OF; out->clob_fl = ALL_FL;
      return true;

    /* JCC / JMP */
    case 0x070: case 0x071: case 0x072: case 0x073:
    case 0x074: case 0x075: case 0x076: case 0x077:
    case 0x078: case 0x079: case 0x07A: case 0x07B:
    case 0x07C: case 0x07D: case 0x07E: case 0x07F:
    case 0x180: case 0x181: case 0x182: case 0x183:
    case 0x184: case 0x185: case 0x186: case 0x187:
    case 0x188: case 0x189: case 0x18A: case 0x18B:
    case 0x18C: case 0x18D: case 0x18E: case 0x18F:
      out->kind = WK_JCC; out->subop = (u8)(mop & 15);
      out->reads_fl = cc_flag_deps(out->subop);
      return true;
    case 0x0EB: case 0x0E9:
      out->kind = WK_JMP;
      return true;

    /* CMOVCC / SETCC */
    case 0x140: case 0x141: case 0x142: case 0x143:
    case 0x144: case 0x145: case 0x146: case 0x147:
    case 0x148: case 0x149: case 0x14A: case 0x14B:
    case 0x14C: case 0x14D: case 0x14E: case 0x14F:
      out->kind = WK_CMOVCC; out->subop = (u8)(mop & 15);
      out->width = word_width(rde);
      out->reads_fl = cc_flag_deps(out->subop);
      return true;
    case 0x190: case 0x191: case 0x192: case 0x193:
    case 0x194: case 0x195: case 0x196: case 0x197:
    case 0x198: case 0x199: case 0x19A: case 0x19B:
    case 0x19C: case 0x19D: case 0x19E: case 0x19F:
      out->kind = WK_SETCC; out->subop = (u8)(mop & 15);
      out->width = 1;
      out->reads_fl = cc_flag_deps(out->subop);
      return true;

    /* PUSH / POP r64, PUSH imm, LEAVE */
    case 0x050: case 0x051: case 0x052: case 0x053:
    case 0x054: case 0x055: case 0x056: case 0x057:
      if (Osz(rde)) break;
      out->kind = WK_PUSH; out->form = 0; out->width = 8; return true;
    case 0x068: case 0x06A:
      if (Osz(rde)) break;
      out->kind = WK_PUSH; out->form = 2; out->width = 8; return true;
    case 0x058: case 0x059: case 0x05A: case 0x05B:
    case 0x05C: case 0x05D: case 0x05E: case 0x05F:
      if (Osz(rde)) break;
      out->kind = WK_POP; out->width = 8; return true;
    case 0x0C9:
      if (Osz(rde)) break;
      out->kind = WK_LEAVE; out->width = 8; return true;

    /* NOP / XCHG rAX, r8 / SAX / CONVERT / BSWAP / CALL / RET */
    case 0x090:
      if (Rexb(rde)) {
        out->kind = WK_XCHG; out->width = word_width(rde); out->form = 1; return true;
      }
      out->kind = WK_NOP; return true;
    case 0x10D: case 0x118: case 0x11F:
      out->kind = WK_NOP; return true;
    case 0x098:
      out->kind = WK_SAX; out->width = word_width(rde); return true;
    case 0x099:
      out->kind = WK_CONVERT; out->width = word_width(rde); return true;
    case 0x1C8: case 0x1C9: case 0x1CA: case 0x1CB:
    case 0x1CC: case 0x1CD: case 0x1CE: case 0x1CF:
      if (Osz(rde) && !Rexw(rde)) break;
      out->kind = WK_BSWAP; out->width = Rexw(rde) ? 8 : 4; return true;
    case 0x0E8:
      if (Osz(rde)) break;
      out->kind = WK_CALL; return true;
    case 0x0C2:
      if (Osz(rde)) break;
      out->kind = WK_RET; out->form = 1; return true;
    case 0x0C3:
      if (Osz(rde)) break;
      out->kind = WK_RET; out->form = 0; return true;

    /* Common 128-bit XMM moves & xor (pure i64 MVP, no SIMD128 needed) */
    case 0x110: /* movups/movupd xmm, xmm/m128 (Rep==0 guaranteed) */
      out->kind = WK_XMM_MOV; out->form = 1; out->subop = 0; return true;
    case 0x111: /* movups/movupd xmm/m128, xmm */
      out->kind = WK_XMM_MOV; out->form = 0; out->subop = 0; return true;
    case 0x128: /* movaps/movapd xmm, xmm/m128 (aligned) */
      out->kind = WK_XMM_MOV; out->form = 1; out->subop = 1; return true;
    case 0x129: /* movaps/movapd xmm/m128, xmm (aligned) */
      out->kind = WK_XMM_MOV; out->form = 0; out->subop = 1; return true;
    case 0x16F: /* movdqa xmm, xmm/m128 (Osz required, else MMX) */
      if (!Osz(rde)) break;
      out->kind = WK_XMM_MOV; out->form = 1; out->subop = 1; return true;
    case 0x17F: /* movdqa xmm/m128, xmm */
      if (!Osz(rde)) break;
      out->kind = WK_XMM_MOV; out->form = 0; out->subop = 1; return true;
    case 0x16E: /* movd/movq xmm, r/m32|64 */
      if (!Osz(rde)) break;
      out->kind = WK_XMM_MOVG; out->form = 0; out->width = Rexw(rde) ? 8 : 4; return true;
    case 0x17E: /* movd/movq r/m32|64, xmm (66 0F 7E; F3 0F 7E handled above) */
      if (!Osz(rde)) break;
      out->kind = WK_XMM_MOVG; out->form = 1; out->width = Rexw(rde) ? 8 : 4; return true;
    case 0x1D6: /* movq xmm/m64, xmm (66 0F D6) */
      if (!Osz(rde)) break;
      out->kind = WK_XMM_MOVQ; out->form = 0; return true;
    case 0x157: /* xorps/xorpd xmm, xmm/m128 */
      out->kind = WK_XMM_XOR; out->subop = 1; return true;
    case 0x1EF: /* pxor xmm, xmm/m128 (Osz required, else MMX) */
      if (!Osz(rde)) break;
      out->kind = WK_XMM_XOR; out->subop = 1; return true;
    case 0x154: /* andps/andpd */
      out->kind = WK_XMM_BIN; out->subop = 0; return true;
    case 0x1DB: /* pand */
      if (!Osz(rde)) break;
      out->kind = WK_XMM_BIN; out->subop = 0; return true;
    case 0x155: /* andnps/andnpd */
      out->kind = WK_XMM_BIN; out->subop = 1; return true;
    case 0x1DF: /* pandn */
      if (!Osz(rde)) break;
      out->kind = WK_XMM_BIN; out->subop = 1; return true;
    case 0x156: /* orps/orpd */
      out->kind = WK_XMM_BIN; out->subop = 2; return true;
    case 0x1EB: /* por */
      if (!Osz(rde)) break;
      out->kind = WK_XMM_BIN; out->subop = 2; return true;
    case 0x16C: /* punpcklqdq */
      if (!Osz(rde)) break;
      out->kind = WK_XMM_BIN; out->subop = 3; return true;
    case 0x16D: /* punpckhqdq */
      if (!Osz(rde)) break;
      out->kind = WK_XMM_BIN; out->subop = 4; return true;
    case 0x160: /* punpcklbw */
      if (!Osz(rde)) break;
      out->kind = WK_XMM_BIN; out->subop = 5; return true;
    case 0x168: /* punpckhbw */
      if (!Osz(rde)) break;
      out->kind = WK_XMM_BIN; out->subop = 6; return true;
    case 0x161: /* punpcklwd */
      if (!Osz(rde)) break;
      out->kind = WK_XMM_BIN; out->subop = 7; return true;
    case 0x169: /* punpckhwd */
      if (!Osz(rde)) break;
      out->kind = WK_XMM_BIN; out->subop = 8; return true;
    case 0x162: /* punpckldq */
      if (!Osz(rde)) break;
      out->kind = WK_XMM_BIN; out->subop = 9; return true;
    case 0x16A: /* punpckhdq */
      if (!Osz(rde)) break;
      out->kind = WK_XMM_BIN; out->subop = 10; return true;
    case 0x1FC: /* paddb */
      if (!Osz(rde)) break;
      out->kind = WK_XMM_BIN; out->subop = 11; return true;
    case 0x1FD: /* paddw */
      if (!Osz(rde)) break;
      out->kind = WK_XMM_BIN; out->subop = 12; return true;
    case 0x1FE: /* paddd */
      if (!Osz(rde)) break;
      out->kind = WK_XMM_BIN; out->subop = 13; return true;
    case 0x1D4: /* paddq */
      if (!Osz(rde)) break;
      out->kind = WK_XMM_BIN; out->subop = 14; return true;
    case 0x1F8: /* psubb */
      if (!Osz(rde)) break;
      out->kind = WK_XMM_BIN; out->subop = 15; return true;
    case 0x1F9: /* psubw */
      if (!Osz(rde)) break;
      out->kind = WK_XMM_BIN; out->subop = 16; return true;
    case 0x1FA: /* psubd */
      if (!Osz(rde)) break;
      out->kind = WK_XMM_BIN; out->subop = 17; return true;
    case 0x1FB: /* psubq */
      if (!Osz(rde)) break;
      out->kind = WK_XMM_BIN; out->subop = 18; return true;
    case 0x174: /* pcmpeqb */
      if (!Osz(rde)) break;
      out->kind = WK_XMM_BIN; out->subop = 19; return true;
    case 0x175: /* pcmpeqw */
      if (!Osz(rde)) break;
      out->kind = WK_XMM_BIN; out->subop = 20; return true;
    case 0x176: /* pcmpeqd */
      if (!Osz(rde)) break;
      out->kind = WK_XMM_BIN; out->subop = 21; return true;
    case 0x170: /* pshufd xmm, xmm/m128, imm8 */
      if (!Osz(rde)) break;
      out->kind = WK_XMM_SHUF; return true;
    case 0x172: /* psrld(/2) / psrad(/4) / pslld(/6) xmm, imm8 */
      if (!Osz(rde) || !IsModrmRegister(rde)) break;
      {
        u8 sr = (u8)ModrmReg(rde);
        if (sr == 2) { out->kind = WK_XMM_SHIFT; out->subop = 0; return true; }
        if (sr == 4) { out->kind = WK_XMM_SHIFT; out->subop = 1; return true; }
        if (sr == 6) { out->kind = WK_XMM_SHIFT; out->subop = 2; return true; }
      }
      break;
    case 0x173: /* psrlq(/2) / psrldq(/3) / psllq(/6) / pslldq(/7) xmm, imm8 */
      if (!Osz(rde) || !IsModrmRegister(rde)) break;
      {
        u8 sr = (u8)ModrmReg(rde);
        if (sr == 2) { out->kind = WK_XMM_SHIFT; out->subop = 3; return true; }
        if (sr == 3) { out->kind = WK_XMM_SHIFT; out->subop = 4; return true; }
        if (sr == 6) { out->kind = WK_XMM_SHIFT; out->subop = 5; return true; }
        if (sr == 7) { out->kind = WK_XMM_SHIFT; out->subop = 6; return true; }
      }
      break;
    case 0x1D7: /* pmovmskb r32, xmm */
      if (!Osz(rde) || !IsModrmRegister(rde)) break;
      out->kind = WK_XMM_PMOVMSKB; return true;
  }
  if (UNLIKELY(stats)) {
    atomic_fetch_add_explicit(&g_wjit_stats.unhand[mop & 1023u], 1, memory_order_relaxed);
  }
  return false;
}

/* Decode one instruction from a read-only executable guest page. */
static bool decode_ro_insn(struct Machine *m, u64 pc, struct XedDecodedInst *x) {
  u64 vpage = pc & -4096ULL;
  u64 entry = FindPageTableEntry(m, vpage);
  if (!entry || (entry & (PAGE_XD | PAGE_RW)) != 0) return false;
  u8 *host = GetPageAddress(m->system, entry, false);
  if (!host) return false;
  u32 off = (u32)(pc & 4095u);
  u8 buf[15];
  const u8 *src;
  u32 avail;
  if (off + 15u <= 4096u) {
    src = host + off;
    avail = 15;
  } else {
    u32 first = 4096u - off;
    u64 entry2 = FindPageTableEntry(m, vpage + 4096ULL);
    if (!entry2 || (entry2 & (PAGE_XD | PAGE_RW)) != 0) return false;
    u8 *host2 = GetPageAddress(m->system, entry2, false);
    if (!host2) return false;
    memcpy(buf, host + off, first);
    memcpy(buf + first, host2, 15u - first);
    src = buf;
    avail = 15;
  }
  return DecodeInstruction(x, src, avail, XED_MODE_LONG) == 0;
}

static i32 find_block_by_pc(const struct WRegion *rg, u64 pc) {
  for (u32 i = 0; i < rg->nblocks; i++) {
    if (rg->blocks[i].start_pc == pc) return (i32)i;
  }
  return -1;
}

static bool in_window(u64 base, u64 pc) {
  return pc + WJIT_WINDOW_BACK >= base && pc <= base + WJIT_WINDOW_FWD;
}

/* Build CFG region by BFS, splitting blocks if a jump lands in the middle of one. */
static bool build_region(struct WjitState *st, struct Machine *m, u64 entry_pc, struct WRegion *rg) {
  bool stats = st->stats;
  memset(rg, 0, sizeof(*rg));
  u64 queue[WJIT_MAX_BLOCKS * 2];
  u32 qh = 0, qt = 0;
  queue[qt++] = entry_pc;

  while (qh < qt && rg->nblocks < WJIT_MAX_BLOCKS && rg->ninsns < WJIT_MAX_INSNS) {
    u64 pc = queue[qh++];
    if (!in_window(entry_pc, pc)) continue;
    if (find_block_by_pc(rg, pc) >= 0) continue;
    if (rg->nblocks > 0 && st->can_chain) {
      struct WjitSlot *ex = wjit_find(st, pc);
      if (ex->pc == pc && ex->handle > 0) continue;
    }

    /* Check if pc lands inside an existing block -> split that block */
    bool split_done = false;
    for (u32 bi = 0; bi < rg->nblocks; bi++) {
      struct WBlock *b = &rg->blocks[bi];
      if (pc > b->start_pc && pc < b->end_pc) {
        for (u32 ii = 1; ii < b->num_insns; ii++) {
          if (rg->insns[b->first_insn + ii].pc == pc) {
            if (rg->nblocks >= WJIT_MAX_BLOCKS) { split_done = true; break; }
            u32 nb = rg->nblocks++;
            struct WBlock *b2 = &rg->blocks[nb];
            b2->start_pc = pc;
            b2->end_pc = b->end_pc;
            b2->first_insn = (u16)(b->first_insn + ii);
            b2->num_insns = (u16)(b->num_insns - ii);
            b2->succ[0] = b->succ[0]; b2->succ[1] = b->succ[1];
            b2->exit_pc[0] = b->exit_pc[0]; b2->exit_pc[1] = b->exit_pc[1];
            b->end_pc = pc;
            b->num_insns = (u16)ii;
            b->succ[0] = (i16)nb; b->succ[1] = -1;
            b->exit_pc[0] = pc; b->exit_pc[1] = 0;
            split_done = true;
            break;
          }
        }
        if (split_done) break;
      }
    }
    if (split_done) continue;

    u32 bi = rg->nblocks;
    struct WBlock *b = &rg->blocks[bi];
    b->start_pc = pc;
    b->first_insn = (u16)rg->ninsns;
    b->num_insns = 0;
    b->succ[0] = b->succ[1] = -1;
    b->exit_pc[0] = b->exit_pc[1] = 0;

    u64 cur = pc;
    for (u32 step = 0; step < WJIT_MAX_BLK_INSNS && rg->ninsns < WJIT_MAX_INSNS; step++) {
      if (step > 0) {
        if (find_block_by_pc(rg, cur) >= 0) {
          b->exit_pc[0] = cur;
          break;
        }
        if (st->can_chain) {
          struct WjitSlot *ex = wjit_find(st, cur);
          if (ex->pc == cur && ex->handle > 0) {
            b->exit_pc[0] = cur;
            break;
          }
        }
      }
      struct XedDecodedInst x;
      struct WInsn insn;
      if (!decode_ro_insn(m, cur, &x)) {
        b->exit_pc[0] = cur;
        break;
      }
      if (!classify_insn(&x, cur, &insn, stats)) {
        b->exit_pc[0] = cur;
        /* Queue post-instruction PC so stepping 1 unsupported insn re-enters this module immediately! */
        u32 umop = (u32)Mopcode(x.op.rde);
        u64 after = cur + Oplength(x.op.rde);
        if (after > cur && in_window(entry_pc, after) && qt < ARRAYLEN(queue) &&
            umop != 0x0CC && umop != 0x10B && umop != 0x0F4 &&
            umop != 0x0EB && umop != 0x0E9 && umop != 0x0C3 && umop != 0x0C2 && umop != 0x0CF) {
          queue[qt++] = after;
        }
        break;
      }
      rg->insns[rg->ninsns++] = insn;
      b->num_insns++;
      cur = insn.next_pc;

      if (insn.kind == WK_JMP) {
        u64 tgt = insn.next_pc + (u64)insn.disp;
        b->exit_pc[0] = tgt;
        if (in_window(entry_pc, tgt) && qt < ARRAYLEN(queue)) queue[qt++] = tgt;
        break;
      } else if (insn.kind == WK_JCC) {
        u64 fall = insn.next_pc;
        u64 tgt = insn.next_pc + (u64)insn.disp;
        b->exit_pc[0] = fall;
        b->exit_pc[1] = tgt;
        if (in_window(entry_pc, fall) && qt < ARRAYLEN(queue)) queue[qt++] = fall;
        if (in_window(entry_pc, tgt) && qt < ARRAYLEN(queue)) queue[qt++] = tgt;
        break;
      } else if (insn.kind == WK_CALL) {
        u64 tgt = insn.next_pc + (u64)insn.disp;
        b->exit_pc[0] = tgt;
        /* Queue post-call return site first; skip inlining callees already compiled in cache */
        if (in_window(entry_pc, insn.next_pc) && qt < ARRAYLEN(queue)) queue[qt++] = insn.next_pc;
        if (in_window(entry_pc, tgt) && qt < ARRAYLEN(queue)) {
          struct WjitSlot *ts = wjit_find(st, tgt);
          if (!(ts->pc == tgt && ts->handle > 0)) {
            queue[qt++] = tgt;
          }
        }
        break;
      } else if (insn.kind == WK_CALL_IND) {
        b->exit_pc[0] = 0;
        if (in_window(entry_pc, insn.next_pc) && qt < ARRAYLEN(queue)) queue[qt++] = insn.next_pc;
        break;
      } else if (insn.kind == WK_RET || insn.kind == WK_JMP_IND) {
        b->exit_pc[0] = 0;
        break;
      }
    }
    b->end_pc = cur;
    if (b->num_insns == 0) {
      /* Empty block (entry itself was unsupported) */
      if (bi == 0) return false;
      continue;
    }
    {
      u8 lk = rg->insns[b->first_insn + b->num_insns - 1].kind;
      if (!b->exit_pc[0] && lk != WK_RET && lk != WK_JMP_IND && lk != WK_CALL_IND) {
        b->exit_pc[0] = cur;
        if (in_window(entry_pc, cur) && qt < ARRAYLEN(queue)) queue[qt++] = cur;
      }
    }
    rg->nblocks++;
  }

  if (rg->nblocks == 0 || rg->ninsns == 0) return false;

  /* Resolve internal successor indices */
  for (u32 bi = 0; bi < rg->nblocks; bi++) {
    struct WBlock *b = &rg->blocks[bi];
    b->succ[0] = b->exit_pc[0] ? (i16)find_block_by_pc(rg, b->exit_pc[0]) : -1;
    b->succ[1] = b->exit_pc[1] ? (i16)find_block_by_pc(rg, b->exit_pc[1]) : -1;
  }

  /* Collect internal post-CALL return sites for zero-exit intra-module WK_RET dispatch */
  rg->n_ret_blks = 0;
  rg->ret_pc_min = UINT64_MAX;
  rg->ret_pc_max = 0;
  for (u32 bi = 0; bi < rg->nblocks && rg->n_ret_blks < WJIT_MAX_RET_BLKS; bi++) {
    const struct WBlock *b = &rg->blocks[bi];
    if (b->num_insns == 0) continue;
    const struct WInsn *last = &rg->insns[b->first_insn + b->num_insns - 1];
    if (last->kind == WK_CALL || last->kind == WK_CALL_IND) {
      i32 rb = find_block_by_pc(rg, last->next_pc);
      if (rb >= 0 && rg->blocks[rb].num_insns > 0) {
        bool dup = false;
        for (u32 k = 0; k < rg->n_ret_blks; k++) {
          if (rg->ret_blks[k] == (u16)rb) { dup = true; break; }
        }
        if (!dup) {
          rg->ret_blks[rg->n_ret_blks++] = (u16)rb;
          u64 rpc = rg->blocks[rb].start_pc;
          if (rpc < rg->ret_pc_min) rg->ret_pc_min = rpc;
          if (rpc > rg->ret_pc_max) rg->ret_pc_max = rpc;
        }
      }
    }
  }

  /* Backward flag liveness analysis (fixed-point) */
  const u32 ALL_FL = CF | ZF | SF | OF | AF | PF;
  for (int pass = 0; pass < 2; pass++) {
    for (u32 bi = 0; bi < rg->nblocks; bi++) {
      rg->blocks[bi].live_in_fl = ALL_FL;
      rg->blocks[bi].live_out_fl = ALL_FL;
    }
    for (int iter = 0; iter < 16; iter++) {
      bool changed = false;
      for (int bi = (int)rg->nblocks - 1; bi >= 0; bi--) {
        struct WBlock *b = &rg->blocks[bi];
        if (b->num_insns == 0) {
          if (b->live_in_fl != ALL_FL || b->live_out_fl != ALL_FL) {
            b->live_in_fl = b->live_out_fl = ALL_FL;
            changed = true;
          }
          continue;
        }
        u32 out_fl = 0;
        struct WInsn *last = &rg->insns[b->first_insn + b->num_insns - 1];
        if (last->kind == WK_JCC) {
          out_fl |= (b->succ[0] >= 0) ? rg->blocks[b->succ[0]].live_in_fl : ALL_FL;
          out_fl |= (b->succ[1] >= 0) ? rg->blocks[b->succ[1]].live_in_fl : ALL_FL;
        } else if (last->kind == WK_RET || last->kind == WK_JMP_IND || last->kind == WK_CALL_IND) {
          out_fl = ALL_FL;
        } else {
          out_fl = (b->succ[0] >= 0) ? rg->blocks[b->succ[0]].live_in_fl : ALL_FL;
        }
        u32 live = out_fl;
        for (int ii = (int)b->num_insns - 1; ii >= 0; ii--) {
          struct WInsn *in = &rg->insns[b->first_insn + ii];
          in->needed_fl = live & in->writes_fl;
          live = (live & ~in->clob_fl) | in->reads_fl;
        }
        if (b->live_out_fl != out_fl || b->live_in_fl != live) {
          b->live_out_fl = out_fl;
          b->live_in_fl = live;
          changed = true;
        }
      }
      if (!changed) break;
    }

    if (pass == 1) break;

    /* Trim blocks at any shift/dshift that still needs live flags and isn't constant SHL/SHR/SAR */
    bool trimmed = false;
    for (u32 bi = 0; bi < rg->nblocks; bi++) {
      struct WBlock *b = &rg->blocks[bi];
      for (u32 ii = 0; ii < b->num_insns; ii++) {
        struct WInsn *in = &rg->insns[b->first_insn + ii];
        bool needs_trim = false;
        if (in->kind == WK_DSHIFT && in->needed_fl != 0) {
          needs_trim = true;
        } else if (in->kind == WK_SHIFT && in->needed_fl != 0) {
          if (!(in->form <= 1 && (in->subop == 4 || in->subop == 5 || in->subop == 7))) {
            needs_trim = true;
          }
        }
        if (needs_trim) {
          if (UNLIKELY(stats)) {
            atomic_fetch_add_explicit(&g_wjit_stats.trim_shift, 1, memory_order_relaxed);
          }
          if (ii == 0 && bi == 0) return false;
          b->num_insns = (u16)ii;
          b->end_pc = in->pc;
          b->exit_pc[0] = in->pc;
          b->exit_pc[1] = 0;
          b->succ[0] = -1;
          b->succ[1] = -1;
          trimmed = true;
          break;
        }
      }
    }
    if (!trimmed) break;
  }

  /* Detect cmp/test + jcc fusion */
  for (u32 bi = 0; bi < rg->nblocks; bi++) {
    struct WBlock *b = &rg->blocks[bi];
    if (b->num_insns >= 2) {
      struct WInsn *prev = &rg->insns[b->first_insn + b->num_insns - 2];
      struct WInsn *last = &rg->insns[b->first_insn + b->num_insns - 1];
      if (last->kind == WK_JCC && (b->live_out_fl & ALL_FL) == 0) {
        u8 cc = last->subop;
        if (prev->kind == WK_CMP &&
            (cc == 2 || cc == 3 || cc == 4 || cc == 5 || cc == 6 || cc == 7 ||
             cc == 12 || cc == 13 || cc == 14 || cc == 15)) {
          prev->fused_jcc = 1;
        } else if (prev->kind == WK_TEST &&
                   (cc == 4 || cc == 5 || cc == 8 || cc == 9 ||
                    cc == 12 || cc == 13 || cc == 14 || cc == 15)) {
          prev->fused_jcc = 1;
        }
      }
    }
  }

  /* Compute register & flag usage across the region */
  rg->reg_read = 0;
  rg->reg_write = 0;
  rg->uses_flags = false;
  rg->writes_flags = false;
  for (u32 bi = 0; bi < rg->nblocks; bi++) {
    struct WBlock *b = &rg->blocks[bi];
    for (u32 ii = 0; ii < b->num_insns; ii++) {
      struct WInsn *in = &rg->insns[b->first_insn + ii];
      if (!in->fused_jcc && in->needed_fl) {
        rg->uses_flags = true;
        rg->writes_flags = true;
      }
      if (in->reads_fl) {
        bool fused = (ii > 0 && rg->insns[b->first_insn + ii - 1].fused_jcc);
        if (!fused) rg->uses_flags = true;
      }
    }
  }
  /* Load/spill all 16 GPRs? Better: load all 16 is only 16 loads, or track exact masks.
   * Let's compute exact masks conservatively so small blocks spill fewer regs! */
  for (u32 bi = 0; bi < rg->nblocks; bi++) {
    struct WBlock *b = &rg->blocks[bi];
    for (u32 ii = 0; ii < b->num_insns; ii++) {
      const struct WInsn *in = &rg->insns[b->first_insn + ii];
      u64 rde = in->rde;
      /* Base/index registers for any memory operand */
      bool has_modrm = (in->kind == WK_MOV && (in->form <= 2)) ||
                       in->kind == WK_MOVZX || in->kind == WK_MOVSX ||
                       in->kind == WK_LEA ||
                       (in->kind == WK_ALU && in->form != 4) ||
                       (in->kind == WK_CMP && in->form != 4) ||
                       (in->kind == WK_TEST && in->form != 4) ||
                       in->kind == WK_INCDEC || in->kind == WK_NOT || in->kind == WK_NEG ||
                       in->kind == WK_SHIFT || in->kind == WK_DSHIFT ||
                       in->kind == WK_IMUL || in->kind == WK_MUL ||
                       (in->kind == WK_XCHG && in->form == 0) ||
                       in->kind == WK_BITSCAN || in->kind == WK_BIT ||
                       (in->kind == WK_PUSH && in->form == 1) ||
                       in->kind == WK_JMP_IND || in->kind == WK_CALL_IND ||
                       in->kind == WK_XMM_MOV || in->kind == WK_XMM_MOVG ||
                       in->kind == WK_XMM_MOVQ || in->kind == WK_XMM_XOR ||
                       in->kind == WK_XMM_BIN || in->kind == WK_XMM_SHUF ||
                       in->kind == WK_POPCNT || in->kind == WK_XADD || in->kind == WK_CMPXCHG ||
                       in->kind == WK_CMOVCC || in->kind == WK_SETCC;
      if (has_modrm) {
        if (!IsModrmRegister(rde)) {
          if (!SibExists(rde)) {
            if (!IsRipRelative(rde)) rg->reg_read |= (u16)(1u << RexbRm(rde));
          } else {
            if (SibHasBase(rde)) rg->reg_read |= (u16)(1u << RexbBase(rde));
            if (SibHasIndex(rde)) rg->reg_read |= (u16)(1u << (Rexx(rde) << 3 | SibIndex(rde)));
          }
        } else if (in->kind != WK_XMM_MOV && in->kind != WK_XMM_XOR &&
                   in->kind != WK_XMM_MOVQ && in->kind != WK_XMM_BIN && in->kind != WK_XMM_SHUF) {
          u32 rm = (in->width == 1 || in->src_width == 1)
                       ? (kByteReg[RexRexb(rde)] >> 3) : (u32)RexbRm(rde);
          rg->reg_read |= (u16)(1u << rm);
          rg->reg_write |= (u16)(1u << rm);
        }
        /* Reg field */
        if ((in->kind == WK_MOV && in->form <= 1) || in->kind == WK_MOVZX ||
            in->kind == WK_MOVSX || in->kind == WK_LEA ||
            (in->kind == WK_ALU && in->form <= 1) ||
            (in->kind == WK_CMP && in->form <= 1) ||
            (in->kind == WK_TEST && in->form == 0) ||
            in->kind == WK_IMUL || in->kind == WK_CMOVCC ||
            in->kind == WK_DSHIFT || (in->kind == WK_XCHG && in->form == 0) ||
            in->kind == WK_BITSCAN || in->kind == WK_POPCNT ||
            in->kind == WK_XADD || in->kind == WK_CMPXCHG ||
            (in->kind == WK_BIT && in->form == 0)) {
          u32 rg_i = (in->width == 1) ? (kByteReg[RexRexr(rde)] >> 3) : (u32)RexrReg(rde);
          rg->reg_read |= (u16)(1u << rg_i);
          rg->reg_write |= (u16)(1u << rg_i);
        }
      }
      if (in->kind == WK_CMPXCHG) {
        rg->reg_read |= 1u;
        rg->reg_write |= 1u;
      } else if (in->kind == WK_XMM_PMOVMSKB) {
        u32 rg_i = (u32)RexrReg(rde);
        rg->reg_read |= (u16)(1u << rg_i);
        rg->reg_write |= (u16)(1u << rg_i);
      }
      if (in->kind == WK_MOV && in->form == 3) {
        u32 r = (in->width == 1) ? (kByteReg[RexRexbSrm(rde)] >> 3) : (u32)RexbSrm(rde);
        rg->reg_read |= (u16)(1u << r);
        rg->reg_write |= (u16)(1u << r);
      } else if ((in->kind == WK_ALU || in->kind == WK_CMP || in->kind == WK_TEST) && in->form == 4) {
        rg->reg_read |= 1u;
        if (in->kind == WK_ALU) rg->reg_write |= 1u;
      } else if ((in->kind == WK_SHIFT || in->kind == WK_DSHIFT) && in->form == 2) {
        rg->reg_read |= (1u << 1); /* RCX / CL */
      } else if (in->kind == WK_MUL) {
        rg->reg_read |= 1u;
        rg->reg_write |= (1u | (1u << 2)); /* RAX, RDX */
      } else if (in->kind == WK_XCHG && in->form == 1) {
        u32 r = (u32)RexbSrm(rde);
        rg->reg_read |= (u16)(1u | (1u << r));
        rg->reg_write |= (u16)(1u | (1u << r));
      } else if (in->kind == WK_LEAVE) {
        rg->reg_read |= (u16)((1u << 4) | (1u << 5));
        rg->reg_write |= (u16)((1u << 4) | (1u << 5));
      } else if (in->kind == WK_PUSH) {
        rg->reg_read |= (1u << 4);
        rg->reg_write |= (1u << 4);
        if (in->form == 0) rg->reg_read |= (u16)(1u << RexbSrm(rde));
      } else if (in->kind == WK_POP) {
        u32 r = (u32)RexbSrm(rde);
        rg->reg_read |= (u16)((1u << 4) | (1u << r));
        rg->reg_write |= (u16)((1u << 4) | (1u << r));
      } else if (in->kind == WK_CALL || in->kind == WK_CALL_IND || in->kind == WK_RET) {
        rg->reg_read |= (1u << 4);
        rg->reg_write |= (1u << 4);
      } else if (in->kind == WK_SAX) {
        rg->reg_read |= 1u; rg->reg_write |= 1u;
      } else if (in->kind == WK_CONVERT) {
        rg->reg_read |= 1u; rg->reg_write |= (1u << 2); /* RDX */
        if (in->width == 2) rg->reg_read |= (1u << 2);
      } else if (in->kind == WK_BSWAP) {
        u32 r = (u32)RexbSrm(rde);
        rg->reg_read |= (u16)(1u << r);
        rg->reg_write |= (u16)(1u << r);
      }
    }
  }
  /* Any written reg might also be read on partial writes (8/16-bit), ensure loaded */
  rg->reg_read |= rg->reg_write;
  return true;
}

/* -------------------------------------------------------------------------- */
/* Wasm Codegen Helpers                                                       */
/* -------------------------------------------------------------------------- */

struct WEmit {
  struct WBuf *b;
  const struct WRegion *rg;
  u32 cur_blk;
  u32 extra_depth;
  bool self_loop;
};

static inline u32 depth_dispatch(const struct WEmit *e) {
  return (e->rg->nblocks - 1u - e->cur_blk) + e->extra_depth;
}

static inline u32 depth_exit(const struct WEmit *e) {
  return (e->rg->nblocks - e->cur_blk) + e->extra_depth;
}

/* Exit region cleanly to guest target_pc (constant).
 * kind: 0 = normal (may tail-chain), 1 = budget exhausted (return 0 to C), 2 = fault/bailout (return 1 to C). */
static void emit_exit_const(struct WEmit *e, u64 target_pc, i32 kind) {
  op_i64c(e->b, (i64)target_pc);
  op_lset(e->b, L_VA);
  op_i32c(e->b, kind);
  op_lset(e->b, L_T32);
  op_br(e->b, depth_exit(e));
}

/* Emit 1-branch QEMU-style addend TLB lookup for guest address currently in L_VA.
 * Leaves valid host pointer in L_HP; on fault or page-crossing exits at fault_pc!
 * Invariant: tlb[key].tag == (page | 1) for RO, (page | 3) for RW, or 0 for empty;
 * and ((page >> 12) & 255) == key. Thus matching (va + size - 1) & -4096 simultaneously
 * proves page match, permission check, AND no 4 KiB page crossing! */
static void emit_tlb_lookup(struct WEmit *e, u32 size, u32 writable, u64 fault_pc) {
  struct WBuf *b = e->b;

  /* L_T32B = m + (((i32.wrap_i64(L_VA) >> 7) & (TLB_MASK << 5))) */
  op_lget(b, L_M);
  op_lget(b, L_VA);
  wb_u8(b, 0xA7); /* i32.wrap_i64 */
  op_i32c(b, 7);
  wb_u8(b, 0x76); /* i32.shr_u */
  op_i32c(b, (i32)(TLB_MASK << 5));
  wb_u8(b, 0x71); /* i32.and */
  wb_u8(b, 0x6A); /* i32.add */
  op_ltee(b, L_T32B);

  /* (tlb.tag | (writable ? 0 : 2)) == (((va + (size - 1)) & -4096) | 3) */
  op_mem(b, 0x29, OFF_TLB + OFF_TLB_TAG); /* i64.load */
  if (!writable) {
    op_i64c(b, 2);
    wb_u8(b, 0x84); /* i64.or */
  }
  op_lget(b, L_VA);
  if (size > 1) {
    op_i64c(b, (i64)(size - 1));
    wb_u8(b, 0x7C); /* i64.add */
  }
  op_i64c(b, -4096LL);
  wb_u8(b, 0x83); /* i64.and */
  op_i64c(b, 3);
  wb_u8(b, 0x84); /* i64.or */
  wb_u8(b, 0x51); /* i64.eq */

  op_if(b, 0x40);
  e->extra_depth++;
  {
    op_lget(b, L_T32B);
    op_mem(b, 0x28, OFF_TLB + OFF_TLB_ADDEND); /* i32.load addend */
    op_lget(b, L_VA);
    wb_u8(b, 0xA7); /* i32.wrap_i64 */
    wb_u8(b, 0x6A); /* i32.add */
    op_lset(b, L_HP);
  }
  op_else(b);
  {
    op_lget(b, L_M);
    op_lget(b, L_VA);
    op_i32c(b, (i32)((size << 1) | (writable & 1u)));
    op_call(b, 2); /* internal helper func 2 = tlb_slow(m, va, sz_wr) */
    op_ltee(b, L_HP);
    wb_u8(b, 0x45); /* i32.eqz */
    op_if(b, 0x40);
    e->extra_depth++;
    {
      emit_exit_const(e, fault_pc, 2);
    }
    op_end(b);
    e->extra_depth--;
  }
  op_end(b);
  e->extra_depth--;
}

/* Compute guest effective address of ModRM memory operand into L_VA. */
static void emit_ea(struct WEmit *e, const struct WInsn *in) {
  struct WBuf *b = e->b;
  u64 rde = in->rde;
  u32 sego = (u32)Sego(rde);
  bool has = false;
  if (!SibExists(rde)) {
    if (IsRipRelative(rde)) {
      op_i64c(b, (i64)(in->next_pc + (u64)in->disp));
      has = true;
      goto add_seg;
    }
    op_lget(b, L_REG(RexbRm(rde)));
    has = true;
  } else {
    if (SibHasBase(rde)) {
      op_lget(b, L_REG(RexbBase(rde)));
      has = true;
    }
    if (SibHasIndex(rde)) {
      op_lget(b, L_REG(Rexx(rde) << 3 | SibIndex(rde)));
      u32 sc = (u32)SibScale(rde);
      if (sc) {
        op_i64c(b, (i64)sc);
        wb_u8(b, 0x86); /* i64.shl */
      }
      if (has) wb_u8(b, 0x7C); /* i64.add */
      has = true;
    }
  }
  if (in->disp != 0 || !has) {
    op_i64c(b, in->disp);
    if (has) wb_u8(b, 0x7C); /* i64.add */
  }
add_seg:
  if (in->kind != WK_LEA && (sego == 5 || sego == 6)) {
    op_lget(b, L_M);
    op_mem(b, 0x29, sego == 5 ? OFF_FS_BASE : OFF_GS_BASE);
    wb_u8(b, 0x7C); /* i64.add */
  }
  op_lset(b, L_VA);
}

/* Push unsigned value of register onto Wasm stack as i64 (zero-extended to 64 bits). */
static void emit_get_reg(struct WEmit *e, u32 reg_or_bkey, u8 width) {
  struct WBuf *b = e->b;
  if (width == 1) {
    u8 off = kByteReg[reg_or_bkey & 31];
    op_lget(b, L_REG(off >> 3));
    if (off & 1) {
      op_i64c(b, 8);
      wb_u8(b, 0x88); /* i64.shr_u */
    }
    op_i64c(b, 0xff);
    wb_u8(b, 0x83); /* i64.and */
  } else if (width == 2) {
    op_lget(b, L_REG(reg_or_bkey));
    op_i64c(b, 0xffff);
    wb_u8(b, 0x83);
  } else if (width == 4) {
    op_lget(b, L_REG(reg_or_bkey));
    op_i64c(b, 0xffffffffLL);
    wb_u8(b, 0x83);
  } else {
    op_lget(b, L_REG(reg_or_bkey));
  }
}

/* Pop i64 value from Wasm stack and write to register with exact x86 width semantics. */
static void emit_set_reg(struct WEmit *e, u32 reg_or_bkey, u8 width) {
  struct WBuf *b = e->b;
  if (width == 8) {
    op_lset(b, L_REG(reg_or_bkey));
  } else if (width == 4) {
    op_i64c(b, 0xffffffffLL);
    wb_u8(b, 0x83); /* zero-extend to 64 bits */
    op_lset(b, L_REG(reg_or_bkey));
  } else if (width == 2) {
    op_lset(b, L_TMP2);
    op_lget(b, L_REG(reg_or_bkey));
    op_i64c(b, (i64)~0xffffULL);
    wb_u8(b, 0x83);
    op_lget(b, L_TMP2);
    op_i64c(b, 0xffff);
    wb_u8(b, 0x83);
    wb_u8(b, 0x84); /* i64.or */
    op_lset(b, L_REG(reg_or_bkey));
  } else {
    u8 off = kByteReg[reg_or_bkey & 31];
    u32 r = off >> 3;
    op_lset(b, L_TMP2);
    op_lget(b, L_REG(r));
    if (off & 1) {
      op_i64c(b, (i64)~0xff00ULL);
      wb_u8(b, 0x83);
      op_lget(b, L_TMP2);
      op_i64c(b, 0xff);
      wb_u8(b, 0x83);
      op_i64c(b, 8);
      wb_u8(b, 0x86); /* shl 8 */
    } else {
      op_i64c(b, (i64)~0xffULL);
      wb_u8(b, 0x83);
      op_lget(b, L_TMP2);
      op_i64c(b, 0xff);
      wb_u8(b, 0x83);
    }
    wb_u8(b, 0x84); /* i64.or */
    op_lset(b, L_REG(r));
  }
}

/* Load unsigned i64 from host pointer L_HP. */
static void emit_mem_load(struct WEmit *e, u8 width) {
  struct WBuf *b = e->b;
  op_lget(b, L_HP);
  switch (width) {
    case 1: op_mem(b, 0x31, 0); break; /* i64.load8_u */
    case 2: op_mem(b, 0x33, 0); break; /* i64.load16_u */
    case 4: op_mem(b, 0x35, 0); break; /* i64.load32_u */
    case 8: op_mem(b, 0x29, 0); break; /* i64.load */
  }
}

/* Store i64 value (top of stack) into host pointer L_HP. */
static void emit_mem_store(struct WEmit *e, u8 width) {
  struct WBuf *b = e->b;
  op_lset(b, L_TMP2);
  op_lget(b, L_HP);
  op_lget(b, L_TMP2);
  switch (width) {
    case 1: op_mem(b, 0x3C, 0); break; /* i64.store8 */
    case 2: op_mem(b, 0x3D, 0); break; /* i64.store16 */
    case 4: op_mem(b, 0x3E, 0); break; /* i64.store32 */
    case 8: op_mem(b, 0x37, 0); break; /* i64.store */
  }
}

/* Mask i64 top-of-stack to width bits (unsigned). */
static void emit_mask(struct WEmit *e, u8 width) {
  if (width == 1) { op_i64c(e->b, 0xff); wb_u8(e->b, 0x83); }
  else if (width == 2) { op_i64c(e->b, 0xffff); wb_u8(e->b, 0x83); }
  else if (width == 4) { op_i64c(e->b, 0xffffffffLL); wb_u8(e->b, 0x83); }
}

/* Sign-extend i64 top-of-stack from src_width bytes to full 64 bits (pure MVP). */
static void emit_sext(struct WEmit *e, u8 src_width) {
  if (src_width == 8) return;
  u32 sh = (8u - src_width) * 8u;
  op_i64c(e->b, (i64)sh);
  wb_u8(e->b, 0x86); /* i64.shl */
  op_i64c(e->b, (i64)sh);
  wb_u8(e->b, 0x87); /* i64.shr_s */
}

/* Push i32 (0 or 1) evaluating x86 condition code `cc` from L_FLAGS. */
static void emit_eval_cc(struct WEmit *e, u8 cc) {
  struct WBuf *b = e->b;
  switch (cc & 15) {
    case 0: /* O */
      op_lget(b, L_FLAGS); op_i32c(b, FLAGS_OF); wb_u8(b, 0x76); op_i32c(b, 1); wb_u8(b, 0x71); break;
    case 1: /* NO */
      op_lget(b, L_FLAGS); op_i32c(b, FLAGS_OF); wb_u8(b, 0x76); op_i32c(b, 1); wb_u8(b, 0x71);
      wb_u8(b, 0x45); break;
    case 2: /* B / CF */
      op_lget(b, L_FLAGS); op_i32c(b, 1); wb_u8(b, 0x71); break;
    case 3: /* AE / !CF */
      op_lget(b, L_FLAGS); op_i32c(b, 1); wb_u8(b, 0x71); wb_u8(b, 0x45); break;
    case 4: /* E / ZF */
      op_lget(b, L_FLAGS); op_i32c(b, FLAGS_ZF); wb_u8(b, 0x76); op_i32c(b, 1); wb_u8(b, 0x71); break;
    case 5: /* NE / !ZF */
      op_lget(b, L_FLAGS); op_i32c(b, FLAGS_ZF); wb_u8(b, 0x76); op_i32c(b, 1); wb_u8(b, 0x71);
      wb_u8(b, 0x45); break;
    case 6: /* BE / CF|ZF */
      op_lget(b, L_FLAGS); op_i32c(b, CF | ZF); wb_u8(b, 0x71); op_i32c(b, 0); wb_u8(b, 0x47); break;
    case 7: /* A / !(CF|ZF) */
      op_lget(b, L_FLAGS); op_i32c(b, CF | ZF); wb_u8(b, 0x71); wb_u8(b, 0x45); break;
    case 8: /* S / SF */
      op_lget(b, L_FLAGS); op_i32c(b, FLAGS_SF); wb_u8(b, 0x76); op_i32c(b, 1); wb_u8(b, 0x71); break;
    case 9: /* NS / !SF */
      op_lget(b, L_FLAGS); op_i32c(b, FLAGS_SF); wb_u8(b, 0x76); op_i32c(b, 1); wb_u8(b, 0x71);
      wb_u8(b, 0x45); break;
    case 10: /* P (even parity of FLAGS_LP byte) */
      op_lget(b, L_FLAGS); op_i32c(b, 24); wb_u8(b, 0x76); wb_u8(b, 0x69); /* popcnt */
      op_i32c(b, 1); wb_u8(b, 0x71); wb_u8(b, 0x45); break;
    case 11: /* NP */
      op_lget(b, L_FLAGS); op_i32c(b, 24); wb_u8(b, 0x76); wb_u8(b, 0x69);
      op_i32c(b, 1); wb_u8(b, 0x71); break;
    case 12: /* L: SF != OF */
      op_lget(b, L_FLAGS); op_i32c(b, FLAGS_SF); wb_u8(b, 0x76);
      op_lget(b, L_FLAGS); op_i32c(b, FLAGS_OF); wb_u8(b, 0x76);
      wb_u8(b, 0x73); op_i32c(b, 1); wb_u8(b, 0x71); break;
    case 13: /* GE: SF == OF */
      op_lget(b, L_FLAGS); op_i32c(b, FLAGS_SF); wb_u8(b, 0x76);
      op_lget(b, L_FLAGS); op_i32c(b, FLAGS_OF); wb_u8(b, 0x76);
      wb_u8(b, 0x73); op_i32c(b, 1); wb_u8(b, 0x71); wb_u8(b, 0x45); break;
    case 14: /* LE: ZF || (SF != OF) */
      op_lget(b, L_FLAGS); op_i32c(b, FLAGS_ZF); wb_u8(b, 0x76);
      op_lget(b, L_FLAGS); op_i32c(b, FLAGS_SF); wb_u8(b, 0x76);
      op_lget(b, L_FLAGS); op_i32c(b, FLAGS_OF); wb_u8(b, 0x76);
      wb_u8(b, 0x73); wb_u8(b, 0x72); op_i32c(b, 1); wb_u8(b, 0x71); break;
    case 15: /* G: !ZF && (SF == OF) */
      op_lget(b, L_FLAGS); op_i32c(b, FLAGS_ZF); wb_u8(b, 0x76);
      op_lget(b, L_FLAGS); op_i32c(b, FLAGS_SF); wb_u8(b, 0x76);
      op_lget(b, L_FLAGS); op_i32c(b, FLAGS_OF); wb_u8(b, 0x76);
      wb_u8(b, 0x73); wb_u8(b, 0x72); op_i32c(b, 1); wb_u8(b, 0x71); wb_u8(b, 0x45); break;
  }
}

/* Update L_FLAGS for logic ops (AND/OR/XOR/TEST): result masked in L_TMP2. */
static void emit_flags_logic(struct WEmit *e, u8 width, u32 needed) {
  if (!needed) return;
  struct WBuf *b = e->b;
  u32 clr = (CF | OF | AF | ZF | SF | 0xff000000u);
  op_lget(b, L_FLAGS);
  op_i32c(b, (i32)~clr);
  wb_u8(b, 0x71); /* preserve non-ALU flags */

  if (needed & ZF) {
    op_lget(b, L_TMP2); wb_u8(b, 0x50); /* i64.eqz */
    op_i32c(b, FLAGS_ZF); wb_u8(b, 0x74); wb_u8(b, 0x72);
  }
  if (needed & SF) {
    op_lget(b, L_TMP2); op_i64c(b, (i64)(width * 8 - 1)); wb_u8(b, 0x88);
    wb_u8(b, 0xA7); op_i32c(b, 1); wb_u8(b, 0x71);
    op_i32c(b, FLAGS_SF); wb_u8(b, 0x74); wb_u8(b, 0x72);
  }
  if (needed & PF) {
    op_lget(b, L_TMP2); wb_u8(b, 0xA7);
    op_i32c(b, 24); wb_u8(b, 0x74); wb_u8(b, 0x72);
  }
  op_lset(b, L_FLAGS);
}

/* Update L_FLAGS for ADD/SUB/ADC/SBB/INC/DEC/NEG/CMP.
 * Inputs: L_TMP0 = x (masked), L_TMP1 = y (masked), L_TMP2 = z (masked),
 *         L_T32 = cf_out (0/1, only read if (needed & CF) && !preserve_cf). */
static void emit_flags_arith(struct WEmit *e, u8 width, bool is_sub, bool preserve_cf, u32 needed) {
  if (!needed) return;
  struct WBuf *b = e->b;
  u32 clr = (OF | AF | ZF | SF | 0xff000000u) | (preserve_cf ? 0u : (u32)CF);
  op_lget(b, L_FLAGS);
  op_i32c(b, (i32)~clr);
  wb_u8(b, 0x71);

  if (!preserve_cf && (needed & CF)) {
    op_lget(b, L_T32);
    wb_u8(b, 0x72); /* CF is bit 0 */
  }
  if (needed & ZF) {
    op_lget(b, L_TMP2); wb_u8(b, 0x50); /* i64.eqz */
    op_i32c(b, FLAGS_ZF); wb_u8(b, 0x74); wb_u8(b, 0x72);
  }
  if (needed & SF) {
    op_lget(b, L_TMP2); op_i64c(b, (i64)(width * 8 - 1)); wb_u8(b, 0x88);
    wb_u8(b, 0xA7); op_i32c(b, 1); wb_u8(b, 0x71);
    op_i32c(b, FLAGS_SF); wb_u8(b, 0x74); wb_u8(b, 0x72);
  }
  if (needed & OF) {
    /* ADD/ADC: (~(x ^ y) & (x ^ z)) >> (w-1); SUB/SBB: ((x ^ y) & (x ^ z)) >> (w-1) */
    op_lget(b, L_TMP0); op_lget(b, L_TMP1); wb_u8(b, 0x85); /* x ^ y */
    if (!is_sub) { op_i64c(b, -1LL); wb_u8(b, 0x85); }     /* ~(x ^ y) */
    op_lget(b, L_TMP0); op_lget(b, L_TMP2); wb_u8(b, 0x85); /* x ^ z */
    wb_u8(b, 0x83); /* & */
    op_i64c(b, (i64)(width * 8 - 1)); wb_u8(b, 0x88);
    wb_u8(b, 0xA7); op_i32c(b, 1); wb_u8(b, 0x71);
    op_i32c(b, FLAGS_OF); wb_u8(b, 0x74); wb_u8(b, 0x72);
  }
  if (needed & AF) {
    op_lget(b, L_TMP0); op_lget(b, L_TMP1); wb_u8(b, 0x85);
    op_lget(b, L_TMP2); wb_u8(b, 0x85);
    wb_u8(b, 0xA7); op_i32c(b, AF); wb_u8(b, 0x71);
    wb_u8(b, 0x72);
  }
  if (needed & PF) {
    op_lget(b, L_TMP2); wb_u8(b, 0xA7);
    op_i32c(b, 24); wb_u8(b, 0x74); wb_u8(b, 0x72);
  }
  op_lset(b, L_FLAGS);
}

/* Jump to internal block `target_blk` (direct forward br, fallthrough elision, or self-loop) or exit. */
static void emit_branch_to(struct WEmit *e, i16 target_blk, u64 target_pc, bool is_fallthrough_end) {
  struct WBuf *b = e->b;
  if (target_blk < 0) {
    emit_exit_const(e, target_pc, 0);
    return;
  }
  if ((u32)target_blk > e->cur_blk) {
    /* Forward edge: direct structured branch bypassing br_table! */
    if (is_fallthrough_end && (u32)target_blk == e->cur_blk + 1u &&
        e->extra_depth == (e->self_loop ? 1u : 0u)) {
      return; /* Falls straight through into block cur_blk + 1 */
    }
    u32 fwd_depth = ((u32)target_blk - e->cur_blk - 1u) + e->extra_depth;
    op_br(b, fwd_depth);
    return;
  }
  /* Backward edge: check budget so signals/attention/SMC never starve */
  op_lget(b, L_BUDGET);
  op_i32c(b, 1);
  wb_u8(b, 0x6B); /* i32.sub */
  op_ltee(b, L_BUDGET);
  op_i32c(b, 0);
  wb_u8(b, 0x4C); /* i32.le_s 0 */
  op_if(b, 0x40);
  e->extra_depth++;
  {
    emit_exit_const(e, target_pc, 1);
  }
  op_end(b);
  e->extra_depth--;
  if ((u32)target_blk == e->cur_blk && e->self_loop) {
    op_br(b, e->extra_depth - 1u); /* Direct self-loop branch, zero br_table! */
    return;
  }
  op_i32c(b, (i32)target_blk);
  op_lset(b, L_BLK);
  op_br(e->b, depth_dispatch(e));
}

/* Emit a fused cmp/test + jcc condition (leaves i32 0/1 on stack). */
static void emit_fused_cond(struct WEmit *e, const struct WInsn *prev, u8 cc) {
  struct WBuf *b = e->b;
  u8 w = prev->width;
  if (prev->kind == WK_CMP) {
    /* L_TMP0 = lhs (masked), L_TMP1 = rhs (masked) */
    bool is_signed = (cc >= 12);
    if (w == 8) {
      op_lget(b, L_TMP0);
      op_lget(b, L_TMP1);
      switch (cc) {
        case 2: wb_u8(b, 0x54); break; /* lt_u */
        case 3: wb_u8(b, 0x5A); break; /* ge_u */
        case 4: wb_u8(b, 0x51); break; /* eq */
        case 5: wb_u8(b, 0x52); break; /* ne */
        case 6: wb_u8(b, 0x58); break; /* le_u */
        case 7: wb_u8(b, 0x56); break; /* gt_u */
        case 12: wb_u8(b, 0x53); break; /* lt_s */
        case 13: wb_u8(b, 0x59); break; /* ge_s */
        case 14: wb_u8(b, 0x57); break; /* le_s */
        case 15: wb_u8(b, 0x55); break; /* gt_s */
      }
    } else {
      op_lget(b, L_TMP0);
      if (is_signed && w < 4) emit_sext(e, w);
      wb_u8(b, 0xA7); /* i32.wrap_i64 */
      op_lget(b, L_TMP1);
      if (is_signed && w < 4) emit_sext(e, w);
      wb_u8(b, 0xA7); /* i32.wrap_i64 */
      switch (cc) {
        case 2: wb_u8(b, 0x49); break; /* lt_u */
        case 3: wb_u8(b, 0x4F); break; /* ge_u */
        case 4: wb_u8(b, 0x46); break; /* eq */
        case 5: wb_u8(b, 0x47); break; /* ne */
        case 6: wb_u8(b, 0x4D); break; /* le_u */
        case 7: wb_u8(b, 0x4B); break; /* gt_u */
        case 12: wb_u8(b, 0x48); break; /* lt_s */
        case 13: wb_u8(b, 0x4E); break; /* ge_s */
        case 14: wb_u8(b, 0x4C); break; /* le_s */
        case 15: wb_u8(b, 0x4A); break; /* gt_s */
      }
    }
  } else {
    /* WK_TEST: L_TMP2 = (lhs & rhs) masked to w bytes */
    if (cc == 4) { op_lget(b, L_TMP2); wb_u8(b, 0x50); }             /* eqz */
    else if (cc == 5) { op_lget(b, L_TMP2); op_i64c(b, 0); wb_u8(b, 0x52); } /* ne 0 */
    else {
      /* Signed compare against 0 (OF=0 after test) */
      op_lget(b, L_TMP2);
      if (w < 8) emit_sext(e, w);
      op_i64c(b, 0);
      switch (cc) {
        case 8: case 12: wb_u8(b, 0x53); break; /* < 0 */
        case 9: case 13: wb_u8(b, 0x59); break; /* >= 0 */
        case 14: wb_u8(b, 0x57); break;         /* <= 0 */
        case 15: wb_u8(b, 0x55); break;         /* > 0 */
      }
    }
  }
}

/* Emit code for one instruction `in`. If `in->fused_jcc`, leaves operands in L_TMP0/1/2
 * and skips flag emission (consumed by immediately following WK_JCC). */
static void emit_insn(struct WEmit *e, const struct WInsn *in, const struct WBlock *blk,
                      const struct WInsn *prev_fused) {
  struct WBuf *b = e->b;
  u64 rde = in->rde;
  u8 w = in->width;

  switch (in->kind) {
    case WK_NOP:
      return;

    case WK_MOV:
      if (in->form == 0) { /* mov r/m, reg */
        u32 src = (w == 1) ? (u32)RexRexr(rde) : (u32)RexrReg(rde);
        if (IsModrmRegister(rde)) {
          u32 dst = (w == 1) ? (u32)RexRexb(rde) : (u32)RexbRm(rde);
          emit_get_reg(e, src, w);
          emit_set_reg(e, dst, w);
        } else {
          emit_ea(e, in);
          emit_tlb_lookup(e, w, 1, in->pc);
          emit_get_reg(e, src, w);
          emit_mem_store(e, w);
        }
      } else if (in->form == 1) { /* mov reg, r/m */
        u32 dst = (w == 1) ? (u32)RexRexr(rde) : (u32)RexrReg(rde);
        if (IsModrmRegister(rde)) {
          u32 src = (w == 1) ? (u32)RexRexb(rde) : (u32)RexbRm(rde);
          emit_get_reg(e, src, w);
        } else {
          emit_ea(e, in);
          emit_tlb_lookup(e, w, 0, in->pc);
          emit_mem_load(e, w);
        }
        emit_set_reg(e, dst, w);
      } else if (in->form == 2) { /* mov r/m, imm */
        if (IsModrmRegister(rde)) {
          u32 dst = (w == 1) ? (u32)RexRexb(rde) : (u32)RexbRm(rde);
          op_i64c(b, (i64)in->uimm0);
          emit_set_reg(e, dst, w);
        } else {
          emit_ea(e, in);
          emit_tlb_lookup(e, w, 1, in->pc);
          op_i64c(b, (i64)in->uimm0);
          emit_mem_store(e, w);
        }
      } else { /* form == 3: mov reg(Srm), imm */
        u32 dst = (w == 1) ? (u32)RexRexbSrm(rde) : (u32)RexbSrm(rde);
        op_i64c(b, (i64)in->uimm0);
        emit_set_reg(e, dst, w);
      }
      return;

    case WK_MOVZX:
    case WK_MOVSX: {
      u8 sw = in->src_width;
      if (IsModrmRegister(rde)) {
        u32 src = (sw == 1) ? (u32)RexRexb(rde) : (u32)RexbRm(rde);
        emit_get_reg(e, src, sw);
      } else {
        emit_ea(e, in);
        emit_tlb_lookup(e, sw, 0, in->pc);
        emit_mem_load(e, sw);
      }
      if (in->kind == WK_MOVSX) emit_sext(e, sw);
      emit_set_reg(e, (u32)RexrReg(rde), w);
      return;
    }

    case WK_LEA:
      emit_ea(e, in);
      op_lget(b, L_VA);
      emit_set_reg(e, (u32)RexrReg(rde), w);
      return;

    case WK_ALU:
    case WK_CMP:
    case WK_TEST: {
      /* Fast-zero idiom: xor/sub r32|r64, same_reg when flags are dead */
      if (in->kind == WK_ALU && (in->subop == WOP_XOR || in->subop == WOP_SUB) &&
          in->form <= 1 && IsModrmRegister(rde) && w >= 4 &&
          RexrReg(rde) == RexbRm(rde) && in->needed_fl == 0) {
        op_i64c(b, 0);
        op_lset(b, L_REG(RexrReg(rde)));
        return;
      }
      bool is_rm_dst = (in->kind == WK_ALU && (in->form == 0 || in->form == 2));
      bool is_mem = (in->form != 4 && !IsModrmRegister(rde));
      /* Resolve memory (with writable=is_rm_dst) BEFORE modifying state */
      if (is_mem) {
        emit_ea(e, in);
        emit_tlb_lookup(e, w, is_rm_dst ? 1u : 0u, in->pc);
      }
      /* Load lhs -> L_TMP0, rhs -> L_TMP1 (both unsigned-masked to w bytes) */
      if (in->form == 0) { /* rm op reg */
        if (is_mem) emit_mem_load(e, w);
        else emit_get_reg(e, (w == 1) ? (u32)RexRexb(rde) : (u32)RexbRm(rde), w);
        op_lset(b, L_TMP0);
        emit_get_reg(e, (w == 1) ? (u32)RexRexr(rde) : (u32)RexrReg(rde), w);
        op_lset(b, L_TMP1);
      } else if (in->form == 1) { /* reg op rm */
        emit_get_reg(e, (w == 1) ? (u32)RexRexr(rde) : (u32)RexrReg(rde), w);
        op_lset(b, L_TMP0);
        if (is_mem) emit_mem_load(e, w);
        else emit_get_reg(e, (w == 1) ? (u32)RexRexb(rde) : (u32)RexbRm(rde), w);
        op_lset(b, L_TMP1);
      } else if (in->form == 2) { /* rm op imm */
        if (is_mem) emit_mem_load(e, w);
        else emit_get_reg(e, (w == 1) ? (u32)RexRexb(rde) : (u32)RexbRm(rde), w);
        op_lset(b, L_TMP0);
        op_i64c(b, (i64)in->uimm0); emit_mask(e, w);
        op_lset(b, L_TMP1);
      } else { /* form == 4: al/ax/eax/rax op imm */
        emit_get_reg(e, 0, w);
        op_lset(b, L_TMP0);
        op_i64c(b, (i64)in->uimm0); emit_mask(e, w);
        op_lset(b, L_TMP1);
      }

      if (in->kind == WK_CMP) {
        if (in->fused_jcc) return;
        if (!in->needed_fl) return;
        op_lget(b, L_TMP0); op_lget(b, L_TMP1); wb_u8(b, 0x7D); /* sub */
        emit_mask(e, w); op_lset(b, L_TMP2);
        if (in->needed_fl & CF) {
          op_lget(b, L_TMP0); op_lget(b, L_TMP1); wb_u8(b, 0x54); /* lt_u */
          op_lset(b, L_T32);
        }
        emit_flags_arith(e, w, true, false, in->needed_fl);
        return;
      }

      if (in->kind == WK_TEST) {
        op_lget(b, L_TMP0); op_lget(b, L_TMP1); wb_u8(b, 0x83); /* and */
        op_lset(b, L_TMP2);
        if (!in->fused_jcc) emit_flags_logic(e, w, in->needed_fl);
        return;
      }

      /* WK_ALU */
      u8 sub = in->subop;
      if (sub == WOP_AND || sub == WOP_OR || sub == WOP_XOR) {
        op_lget(b, L_TMP0); op_lget(b, L_TMP1);
        wb_u8(b, sub == WOP_AND ? 0x83 : (sub == WOP_OR ? 0x84 : 0x85));
        op_lset(b, L_TMP2);
        emit_flags_logic(e, w, in->needed_fl);
      } else if (sub == WOP_ADD) {
        op_lget(b, L_TMP0); op_lget(b, L_TMP1); wb_u8(b, 0x7C);
        emit_mask(e, w); op_lset(b, L_TMP2);
        if (in->needed_fl & CF) {
          op_lget(b, L_TMP2); op_lget(b, L_TMP0); wb_u8(b, 0x54); /* z < x */
          op_lset(b, L_T32);
        }
        emit_flags_arith(e, w, false, false, in->needed_fl);
      } else if (sub == WOP_SUB) {
        op_lget(b, L_TMP0); op_lget(b, L_TMP1); wb_u8(b, 0x7D);
        emit_mask(e, w); op_lset(b, L_TMP2);
        if (in->needed_fl & CF) {
          op_lget(b, L_TMP0); op_lget(b, L_TMP1); wb_u8(b, 0x54); /* x < y */
          op_lset(b, L_T32);
        }
        emit_flags_arith(e, w, true, false, in->needed_fl);
      } else if (sub == WOP_ADC) {
        /* t = (x + y) masked; cf1 = (t < x); z = (t + cin) masked; cf = cf1 | (z < t) */
        op_lget(b, L_TMP0); op_lget(b, L_TMP1); wb_u8(b, 0x7C); emit_mask(e, w);
        op_ltee(b, L_TMP2);
        op_lget(b, L_TMP0); wb_u8(b, 0x54); op_lset(b, L_T32); /* cf1 */
        op_lget(b, L_TMP2);
        op_lget(b, L_FLAGS); op_i32c(b, 1); wb_u8(b, 0x71); wb_u8(b, 0xAD); /* i64.extend_i32_u(cf) */
        wb_u8(b, 0x7C); emit_mask(e, w);
        op_ltee(b, L_VA); /* reuse L_VA temporarily for z */
        op_lget(b, L_TMP2); wb_u8(b, 0x54); /* z < t */
        op_lget(b, L_T32); wb_u8(b, 0x72); op_lset(b, L_T32);
        op_lget(b, L_VA); op_lset(b, L_TMP2);
        emit_flags_arith(e, w, false, false, in->needed_fl);
      } else { /* WOP_SBB */
        /* t = (x - y) masked; cf1 = (x < y); z = (t - cin) masked; cf = cf1 | (t < cin) */
        op_lget(b, L_TMP0); op_lget(b, L_TMP1); wb_u8(b, 0x7D); emit_mask(e, w);
        op_lset(b, L_TMP2);
        op_lget(b, L_TMP0); op_lget(b, L_TMP1); wb_u8(b, 0x54); op_lset(b, L_T32);
        op_lget(b, L_FLAGS); op_i32c(b, 1); wb_u8(b, 0x71); wb_u8(b, 0xAD);
        op_lset(b, L_VA); /* cin in L_VA */
        op_lget(b, L_TMP2); op_lget(b, L_VA); wb_u8(b, 0x54);
        op_lget(b, L_T32); wb_u8(b, 0x72); op_lset(b, L_T32);
        op_lget(b, L_TMP2); op_lget(b, L_VA); wb_u8(b, 0x7D); emit_mask(e, w);
        op_lset(b, L_TMP2);
        emit_flags_arith(e, w, true, false, in->needed_fl);
      }

      /* Write back L_TMP2 */
      if (is_rm_dst) {
        if (is_mem) { op_lget(b, L_TMP2); emit_mem_store(e, w); }
        else { op_lget(b, L_TMP2); emit_set_reg(e, (w == 1) ? (u32)RexRexb(rde) : (u32)RexbRm(rde), w); }
      } else if (in->form == 1) {
        op_lget(b, L_TMP2);
        emit_set_reg(e, (w == 1) ? (u32)RexRexr(rde) : (u32)RexrReg(rde), w);
      } else {
        op_lget(b, L_TMP2);
        emit_set_reg(e, 0, w);
      }
      return;
    }

    case WK_INCDEC:
    case WK_NOT:
    case WK_NEG: {
      bool is_mem = !IsModrmRegister(rde);
      if (is_mem) { emit_ea(e, in); emit_tlb_lookup(e, w, 1, in->pc); emit_mem_load(e, w); }
      else emit_get_reg(e, (w == 1) ? (u32)RexRexb(rde) : (u32)RexbRm(rde), w);
      op_lset(b, L_TMP0);

      if (in->kind == WK_NOT) {
        op_lget(b, L_TMP0); op_i64c(b, -1LL); wb_u8(b, 0x85); emit_mask(e, w);
        op_lset(b, L_TMP2);
      } else if (in->kind == WK_NEG) {
        /* 0 - x: swap so L_TMP0=0, L_TMP1=x for exact sub flag formula */
        op_lget(b, L_TMP0); op_lset(b, L_TMP1);
        op_i64c(b, 0); op_lset(b, L_TMP0);
        op_i64c(b, 0); op_lget(b, L_TMP1); wb_u8(b, 0x7D); emit_mask(e, w);
        op_lset(b, L_TMP2);
        if (in->needed_fl & CF) {
          op_lget(b, L_TMP1); op_i64c(b, 0); wb_u8(b, 0x52); /* CF = (x != 0) */
          op_lset(b, L_T32);
        }
        emit_flags_arith(e, w, true, false, in->needed_fl);
      } else { /* INC (0) / DEC (1): preserves CF! */
        op_i64c(b, 1); op_lset(b, L_TMP1);
        op_lget(b, L_TMP0); op_i64c(b, 1);
        wb_u8(b, in->subop == 0 ? 0x7C : 0x7D);
        emit_mask(e, w); op_lset(b, L_TMP2);
        emit_flags_arith(e, w, in->subop != 0, true, in->needed_fl);
      }
      if (is_mem) { op_lget(b, L_TMP2); emit_mem_store(e, w); }
      else { op_lget(b, L_TMP2); emit_set_reg(e, (w == 1) ? (u32)RexRexb(rde) : (u32)RexbRm(rde), w); }
      return;
    }

    case WK_SHIFT: {
      /* Guaranteed needed_fl == 0 (trimmed otherwise) */
      bool is_mem = !IsModrmRegister(rde);
      if (is_mem) { emit_ea(e, in); emit_tlb_lookup(e, w, 1, in->pc); emit_mem_load(e, w); }
      else emit_get_reg(e, (w == 1) ? (u32)RexRexb(rde) : (u32)RexbRm(rde), w);
      op_lset(b, L_TMP0);

      /* Shift count -> L_TMP1 (masked to & 63 for 64-bit, & 31 for 8/16/32-bit) */
      if (in->form == 0) op_i64c(b, (i64)(in->uimm0 & (w == 8 ? 63u : 31u)));
      else if (in->form == 1) op_i64c(b, 1);
      else {
        op_lget(b, L_REG(1)); /* RCX */
        op_i64c(b, (i64)(w == 8 ? 63u : 31u));
        wb_u8(b, 0x83);
      }
      op_lset(b, L_TMP1);

      u8 sub = in->subop;
      if (w == 8) {
        op_lget(b, L_TMP0); op_lget(b, L_TMP1);
        switch (sub) {
          case 0: wb_u8(b, 0x89); break; /* rotl */
          case 1: wb_u8(b, 0x8A); break; /* rotr */
          case 4: wb_u8(b, 0x86); break; /* shl */
          case 5: wb_u8(b, 0x88); break; /* shr_u */
          case 7: wb_u8(b, 0x87); break; /* shr_s */
        }
        op_lset(b, L_TMP2);
      } else if (w == 4) {
        op_lget(b, L_TMP0); wb_u8(b, 0xA7);
        op_lget(b, L_TMP1); wb_u8(b, 0xA7);
        switch (sub) {
          case 0: wb_u8(b, 0x77); break; /* i32.rotl */
          case 1: wb_u8(b, 0x78); break; /* i32.rotr */
          case 4: wb_u8(b, 0x74); break; /* i32.shl */
          case 5: wb_u8(b, 0x76); break; /* i32.shr_u */
          case 7: wb_u8(b, 0x75); break; /* i32.shr_s */
        }
        wb_u8(b, 0xAD); /* i64.extend_i32_u */
        op_lset(b, L_TMP2);
      } else {
        /* 8-bit / 16-bit shifts & rotates */
        u32 bits = (u32)w * 8u;
        if (sub == 0 || sub == 1) {
          /* rol/ror by c % bits */
          op_lget(b, L_TMP1); op_i64c(b, (i64)(bits - 1)); wb_u8(b, 0x83); op_lset(b, L_TMP1);
          op_lget(b, L_TMP0); op_lget(b, L_TMP1);
          wb_u8(b, sub == 0 ? 0x86 : 0x88);
          op_lget(b, L_TMP0); op_i64c(b, (i64)bits); op_lget(b, L_TMP1); wb_u8(b, 0x7D);
          wb_u8(b, sub == 0 ? 0x88 : 0x86);
          wb_u8(b, 0x84); emit_mask(e, w); op_lset(b, L_TMP2);
        } else {
          op_lget(b, L_TMP0);
          if (sub == 7) emit_sext(e, w);
          op_lget(b, L_TMP1);
          wb_u8(b, sub == 4 ? 0x86 : (sub == 5 ? 0x88 : 0x87));
          emit_mask(e, w); op_lset(b, L_TMP2);
        }
      }
      if (in->needed_fl != 0 && in->form <= 1 && (sub == 4 || sub == 5 || sub == 7)) {
        u32 cnt = (in->form == 1) ? 1u : ((u32)in->uimm0 & (w == 8 ? 63u : 31u));
        if (cnt > 0) {
          u32 bits = (u32)w * 8u;
          u32 clr = (CF | OF | AF | ZF | SF | 0xff000000u);
          op_lget(b, L_FLAGS); op_i32c(b, (i32)~clr); wb_u8(b, 0x71);
          if (in->needed_fl & ZF) {
            op_lget(b, L_TMP2); wb_u8(b, 0x50);
            op_i32c(b, FLAGS_ZF); wb_u8(b, 0x74); wb_u8(b, 0x72);
          }
          if (in->needed_fl & SF) {
            op_lget(b, L_TMP2); op_i64c(b, (i64)(bits - 1u)); wb_u8(b, 0x88);
            wb_u8(b, 0xA7); op_i32c(b, 1); wb_u8(b, 0x71);
            op_i32c(b, FLAGS_SF); wb_u8(b, 0x74); wb_u8(b, 0x72);
          }
          if (in->needed_fl & PF) {
            op_lget(b, L_TMP2); wb_u8(b, 0xA7);
            op_i32c(b, 24); wb_u8(b, 0x74); wb_u8(b, 0x72);
          }
          if (in->needed_fl & CF) {
            if (sub == 4) { /* SHL */
              if (cnt <= bits) {
                op_lget(b, L_TMP0);
                if (bits > cnt) { op_i64c(b, (i64)(bits - cnt)); wb_u8(b, 0x88); }
                wb_u8(b, 0xA7); op_i32c(b, 1); wb_u8(b, 0x71);
                wb_u8(b, 0x72);
              }
            } else if (sub == 5) { /* SHR */
              if (cnt <= bits) {
                op_lget(b, L_TMP0);
                if (cnt > 1) { op_i64c(b, (i64)(cnt - 1u)); wb_u8(b, 0x88); }
                wb_u8(b, 0xA7); op_i32c(b, 1); wb_u8(b, 0x71);
                wb_u8(b, 0x72);
              }
            } else { /* SAR */
              u32 bitpos = (cnt < bits) ? (cnt - 1u) : (bits - 1u);
              op_lget(b, L_TMP0);
              if (bitpos > 0) { op_i64c(b, (i64)bitpos); wb_u8(b, 0x88); }
              wb_u8(b, 0xA7); op_i32c(b, 1); wb_u8(b, 0x71);
              wb_u8(b, 0x72);
            }
          }
          if ((in->needed_fl & OF) && cnt == 1) {
            if (sub == 4) { /* SHL by 1: OF = msb(res) ^ msb(orig) */
              op_lget(b, L_TMP2); op_lget(b, L_TMP0); wb_u8(b, 0x85);
              op_i64c(b, (i64)(bits - 1u)); wb_u8(b, 0x88);
              wb_u8(b, 0xA7); op_i32c(b, 1); wb_u8(b, 0x71);
              op_i32c(b, FLAGS_OF); wb_u8(b, 0x74); wb_u8(b, 0x72);
            } else if (sub == 5) { /* SHR by 1: OF = msb(orig) */
              op_lget(b, L_TMP0); op_i64c(b, (i64)(bits - 1u)); wb_u8(b, 0x88);
              wb_u8(b, 0xA7); op_i32c(b, 1); wb_u8(b, 0x71);
              op_i32c(b, FLAGS_OF); wb_u8(b, 0x74); wb_u8(b, 0x72);
            }
            /* SAR by 1: OF = 0 (already cleared) */
          }
          op_lset(b, L_FLAGS);
        }
      }
      if (is_mem) { op_lget(b, L_TMP2); emit_mem_store(e, w); }
      else { op_lget(b, L_TMP2); emit_set_reg(e, (w == 1) ? (u32)RexRexb(rde) : (u32)RexbRm(rde), w); }
      return;
    }

    case WK_IMUL: {
      if (IsModrmRegister(rde)) emit_get_reg(e, (u32)RexbRm(rde), w);
      else { emit_ea(e, in); emit_tlb_lookup(e, w, 0, in->pc); emit_mem_load(e, w); }
      if (!(in->needed_fl & (CF | OF))) {
        if (in->form == 0) emit_get_reg(e, (u32)RexrReg(rde), w);
        else op_i64c(b, (i64)in->uimm0);
        wb_u8(b, 0x7E); /* i64.mul */
        emit_set_reg(e, (u32)RexrReg(rde), w);
        return;
      }
      if (w < 8) {
        emit_sext(e, w);
        op_lset(b, L_TMP0);
        if (in->form == 0) { emit_get_reg(e, (u32)RexrReg(rde), w); emit_sext(e, w); }
        else { op_i64c(b, (i64)in->uimm0); emit_sext(e, w); }
        op_lget(b, L_TMP0);
        wb_u8(b, 0x7E); /* i64.mul (exact signed product fits in i64) */
        op_ltee(b, L_TMP3);
        emit_set_reg(e, (u32)RexrReg(rde), w);
        op_lget(b, L_FLAGS); op_i32c(b, (i32)~(CF | OF)); wb_u8(b, 0x71);
        op_i32c(b, CF | OF); op_i32c(b, 0);
        op_lget(b, L_TMP3); op_lget(b, L_TMP3); emit_sext(e, w); wb_u8(b, 0x52);
        op_select(b); wb_u8(b, 0x72); op_lset(b, L_FLAGS);
      } else {
        /* 64-bit signed IMUL with exact 128-bit CF|OF check */
        op_lset(b, L_TMP0);
        if (in->form == 0) emit_get_reg(e, (u32)RexrReg(rde), 8);
        else op_i64c(b, (i64)in->uimm0);
        op_lset(b, L_TMP1);
        op_lget(b, L_TMP0); op_i64c(b, 0xffffffffLL); wb_u8(b, 0x83); op_lset(b, L_TMP2);
        op_lget(b, L_TMP0); op_i64c(b, 32); wb_u8(b, 0x88); op_lset(b, L_TMP3);
        op_lget(b, L_TMP1); op_i64c(b, 0xffffffffLL); wb_u8(b, 0x83); op_lset(b, L_TMP4);
        op_lget(b, L_TMP1); op_i64c(b, 32); wb_u8(b, 0x88); op_lset(b, L_VA);
        op_lget(b, L_TMP2); op_lget(b, L_TMP4); wb_u8(b, 0x7E); op_i64c(b, 32); wb_u8(b, 0x88);
        op_lget(b, L_TMP2); op_lget(b, L_VA); wb_u8(b, 0x7E); op_lset(b, L_TMP2);
        op_lget(b, L_TMP3); op_lget(b, L_TMP4); wb_u8(b, 0x7E); op_lset(b, L_TMP4);
        op_lget(b, L_TMP3); op_lget(b, L_VA); wb_u8(b, 0x7E); op_lset(b, L_TMP3);
        op_lget(b, L_TMP2); op_i64c(b, 0xffffffffLL); wb_u8(b, 0x83); wb_u8(b, 0x7C);
        op_lget(b, L_TMP4); op_i64c(b, 0xffffffffLL); wb_u8(b, 0x83); wb_u8(b, 0x7C);
        op_i64c(b, 32); wb_u8(b, 0x88);
        op_lget(b, L_TMP3); wb_u8(b, 0x7C);
        op_lget(b, L_TMP2); op_i64c(b, 32); wb_u8(b, 0x88); wb_u8(b, 0x7C);
        op_lget(b, L_TMP4); op_i64c(b, 32); wb_u8(b, 0x88); wb_u8(b, 0x7C);
        op_lget(b, L_TMP0); op_i64c(b, 63); wb_u8(b, 0x87); op_lget(b, L_TMP1); wb_u8(b, 0x83); wb_u8(b, 0x7D);
        op_lget(b, L_TMP1); op_i64c(b, 63); wb_u8(b, 0x87); op_lget(b, L_TMP0); wb_u8(b, 0x83); wb_u8(b, 0x7D);
        op_lset(b, L_TMP2); /* hi_s */
        op_lget(b, L_TMP0); op_lget(b, L_TMP1); wb_u8(b, 0x7E);
        op_ltee(b, L_TMP3);
        op_lset(b, L_REG(RexrReg(rde)));
        op_lget(b, L_FLAGS); op_i32c(b, (i32)~(CF | OF)); wb_u8(b, 0x71);
        op_i32c(b, CF | OF); op_i32c(b, 0);
        op_lget(b, L_TMP2); op_lget(b, L_TMP3); op_i64c(b, 63); wb_u8(b, 0x87); wb_u8(b, 0x52);
        op_select(b); wb_u8(b, 0x72); op_lset(b, L_FLAGS);
      }
      return;
    }

    case WK_DSHIFT: {
      /* Guaranteed w == 4 || w == 8 and needed_fl == 0 */
      bool is_mem = !IsModrmRegister(rde);
      if (is_mem) { emit_ea(e, in); emit_tlb_lookup(e, w, 1, in->pc); emit_mem_load(e, w); }
      else emit_get_reg(e, (u32)RexbRm(rde), w);
      op_lset(b, L_TMP0);
      emit_get_reg(e, (u32)RexrReg(rde), w);
      op_lset(b, L_TMP1);
      u32 cmask = (w == 8) ? 63u : 31u;
      if (in->form == 0) {
        op_i64c(b, (i64)(in->uimm0 & cmask));
      } else {
        op_lget(b, L_REG(1));
        op_i64c(b, (i64)cmask);
        wb_u8(b, 0x83);
      }
      op_ltee(b, L_TMP3);
      op_i64c(b, 0);
      wb_u8(b, 0x52); /* i64.ne (c != 0) */
      op_if(b, 0x40);
      e->extra_depth++;
      {
        if (w == 8) {
          op_lget(b, L_TMP0); op_lget(b, L_TMP3);
          wb_u8(b, in->subop == 0 ? 0x86 : 0x88); /* shl / shr_u */
          op_lget(b, L_TMP1);
          op_i64c(b, 64); op_lget(b, L_TMP3); wb_u8(b, 0x7D); /* 64 - c */
          wb_u8(b, in->subop == 0 ? 0x88 : 0x86); /* shr_u / shl */
          wb_u8(b, 0x84); /* i64.or */
        } else {
          op_lget(b, L_TMP0); wb_u8(b, 0xA7);
          op_lget(b, L_TMP3); wb_u8(b, 0xA7);
          wb_u8(b, in->subop == 0 ? 0x74 : 0x76); /* i32.shl / i32.shr_u */
          op_lget(b, L_TMP1); wb_u8(b, 0xA7);
          op_i32c(b, 32); op_lget(b, L_TMP3); wb_u8(b, 0xA7); wb_u8(b, 0x6B); /* 32 - c */
          wb_u8(b, in->subop == 0 ? 0x76 : 0x74); /* i32.shr_u / i32.shl */
          wb_u8(b, 0x72); /* i32.or */
          wb_u8(b, 0xAD); /* i64.extend_i32_u */
        }
        op_lset(b, L_TMP0);
      }
      op_end(b);
      e->extra_depth--;
      if (is_mem) { op_lget(b, L_TMP0); emit_mem_store(e, w); }
      else { op_lget(b, L_TMP0); emit_set_reg(e, (u32)RexbRm(rde), w); }
      return;
    }

    case WK_MUL: {
      /* 1-op MUL (subop=0) / IMUL (subop=1): RDX:RAX = RAX * rm (w == 4 || w == 8) */
      if (IsModrmRegister(rde)) emit_get_reg(e, (u32)RexbRm(rde), w);
      else { emit_ea(e, in); emit_tlb_lookup(e, w, 0, in->pc); emit_mem_load(e, w); }
      op_lset(b, L_TMP1);
      emit_get_reg(e, 0, w);
      op_lset(b, L_TMP0);

      if (w == 4) {
        op_lget(b, L_TMP0); if (in->subop == 1) emit_sext(e, 4);
        op_lget(b, L_TMP1); if (in->subop == 1) emit_sext(e, 4);
        wb_u8(b, 0x7E); /* i64.mul */
        op_ltee(b, L_TMP3);
        emit_set_reg(e, 0, 4); /* EAX = lo */
        op_lget(b, L_TMP3); op_i64c(b, 32); wb_u8(b, 0x88);
        op_ltee(b, L_TMP2);
        emit_set_reg(e, 2, 4); /* EDX = hi */
        if (in->needed_fl & (CF | OF)) {
          op_lget(b, L_FLAGS); op_i32c(b, (i32)~(CF | OF)); wb_u8(b, 0x71);
          op_i32c(b, CF | OF);
          op_i32c(b, 0);
          if (in->subop == 0) {
            op_lget(b, L_TMP2); op_i64c(b, 0); wb_u8(b, 0x52); /* hi != 0 */
          } else {
            op_lget(b, L_TMP3);
            op_lget(b, L_TMP3); emit_sext(e, 4);
            wb_u8(b, 0x52); /* prod != (i32)prod */
          }
          op_select(b);
          wb_u8(b, 0x72);
          op_lset(b, L_FLAGS);
        }
      } else {
        /* 64x64 -> 128-bit product using 4 32x32->64 products */
        op_lget(b, L_TMP0); op_i64c(b, 0xffffffffLL); wb_u8(b, 0x83); op_lset(b, L_TMP2); /* a0 */
        op_lget(b, L_TMP0); op_i64c(b, 32); wb_u8(b, 0x88); op_lset(b, L_TMP3);           /* a1 */
        op_lget(b, L_TMP1); op_i64c(b, 0xffffffffLL); wb_u8(b, 0x83); op_lset(b, L_TMP4); /* b0 */
        op_lget(b, L_TMP1); op_i64c(b, 32); wb_u8(b, 0x88); op_lset(b, L_VA);             /* b1 */

        /* stack: p00 >> 32 */
        op_lget(b, L_TMP2); op_lget(b, L_TMP4); wb_u8(b, 0x7E);
        op_i64c(b, 32); wb_u8(b, 0x88);
        /* L_TMP2 = p01 = a0 * b1 */
        op_lget(b, L_TMP2); op_lget(b, L_VA); wb_u8(b, 0x7E); op_lset(b, L_TMP2);
        /* L_TMP4 = p10 = a1 * b0 */
        op_lget(b, L_TMP3); op_lget(b, L_TMP4); wb_u8(b, 0x7E); op_lset(b, L_TMP4);
        /* L_TMP3 = p11 = a1 * b1 */
        op_lget(b, L_TMP3); op_lget(b, L_VA); wb_u8(b, 0x7E); op_lset(b, L_TMP3);

        /* mid >> 32 */
        op_lget(b, L_TMP2); op_i64c(b, 0xffffffffLL); wb_u8(b, 0x83); wb_u8(b, 0x7C);
        op_lget(b, L_TMP4); op_i64c(b, 0xffffffffLL); wb_u8(b, 0x83); wb_u8(b, 0x7C);
        op_i64c(b, 32); wb_u8(b, 0x88);
        /* hi_u = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32) */
        op_lget(b, L_TMP3); wb_u8(b, 0x7C);
        op_lget(b, L_TMP2); op_i64c(b, 32); wb_u8(b, 0x88); wb_u8(b, 0x7C);
        op_lget(b, L_TMP4); op_i64c(b, 32); wb_u8(b, 0x88); wb_u8(b, 0x7C);
        if (in->subop == 1) {
          /* hi_s = hi_u - ((a >>s 63) & b) - ((b >>s 63) & a) */
          op_lget(b, L_TMP0); op_i64c(b, 63); wb_u8(b, 0x87); op_lget(b, L_TMP1); wb_u8(b, 0x83);
          wb_u8(b, 0x7D);
          op_lget(b, L_TMP1); op_i64c(b, 63); wb_u8(b, 0x87); op_lget(b, L_TMP0); wb_u8(b, 0x83);
          wb_u8(b, 0x7D);
        }
        op_ltee(b, L_TMP2);
        op_lset(b, L_REG(2)); /* RDX = hi */
        op_lget(b, L_TMP0); op_lget(b, L_TMP1); wb_u8(b, 0x7E);
        op_ltee(b, L_TMP3);
        op_lset(b, L_REG(0)); /* RAX = lo */

        if (in->needed_fl & (CF | OF)) {
          op_lget(b, L_FLAGS); op_i32c(b, (i32)~(CF | OF)); wb_u8(b, 0x71);
          op_i32c(b, CF | OF);
          op_i32c(b, 0);
          op_lget(b, L_TMP2);
          if (in->subop == 0) {
            op_i64c(b, 0);
          } else {
            op_lget(b, L_TMP3); op_i64c(b, 63); wb_u8(b, 0x87);
          }
          wb_u8(b, 0x52); /* hi != expected_sign_ext */
          op_select(b);
          wb_u8(b, 0x72);
          op_lset(b, L_FLAGS);
        }
      }
      return;
    }

    case WK_XCHG: {
      if (in->form == 0 && !IsModrmRegister(rde)) {
        u32 r1 = (w == 1) ? (u32)RexRexr(rde) : (u32)RexrReg(rde);
        emit_ea(e, in);
        emit_tlb_lookup(e, w, 1, in->pc);
        emit_mem_load(e, w); op_lset(b, L_TMP1);
        emit_get_reg(e, r1, w); op_lset(b, L_TMP0);
        op_lget(b, L_TMP0); emit_mem_store(e, w);
        op_lget(b, L_TMP1); emit_set_reg(e, r1, w);
        return;
      }
      u32 r1, r2;
      if (in->form == 0) {
        r1 = (w == 1) ? (u32)RexRexr(rde) : (u32)RexrReg(rde);
        r2 = (w == 1) ? (u32)RexRexb(rde) : (u32)RexbRm(rde);
      } else {
        r1 = 0;
        r2 = (u32)RexbSrm(rde);
      }
      emit_get_reg(e, r1, w); op_lset(b, L_TMP0);
      emit_get_reg(e, r2, w); op_lset(b, L_TMP1);
      op_lget(b, L_TMP1); emit_set_reg(e, r1, w);
      op_lget(b, L_TMP0); emit_set_reg(e, r2, w);
      return;
    }

    case WK_XADD: {
      bool is_mem = !IsModrmRegister(rde);
      u32 rsrc = (w == 1) ? (u32)RexRexr(rde) : (u32)RexrReg(rde);
      if (is_mem) {
        emit_ea(e, in);
        emit_tlb_lookup(e, w, 1, in->pc);
        emit_mem_load(e, w);
      } else {
        emit_get_reg(e, (w == 1) ? (u32)RexRexb(rde) : (u32)RexbRm(rde), w);
      }
      op_lset(b, L_TMP0); /* old dst */
      emit_get_reg(e, rsrc, w); op_lset(b, L_TMP1); /* src */
      op_lget(b, L_TMP0); op_lget(b, L_TMP1); wb_u8(b, 0x7C); /* i64.add */
      emit_mask(e, w); op_lset(b, L_TMP3); /* sum (L_TMP2 is clobbered by emit_set_reg/mem_store) */
      op_lget(b, L_TMP0); emit_set_reg(e, rsrc, w);
      if (is_mem) { op_lget(b, L_TMP3); emit_mem_store(e, w); }
      else { op_lget(b, L_TMP3); emit_set_reg(e, (w == 1) ? (u32)RexRexb(rde) : (u32)RexbRm(rde), w); }
      op_lget(b, L_TMP3); op_lset(b, L_TMP2);
      if (in->needed_fl & CF) {
        op_lget(b, L_TMP2); op_lget(b, L_TMP0); wb_u8(b, 0x54); /* lt_u */
        op_lset(b, L_T32);
      }
      emit_flags_arith(e, w, false, false, in->needed_fl);
      return;
    }

    case WK_CMPXCHG: {
      bool is_mem = !IsModrmRegister(rde);
      u32 rsrc = (w == 1) ? (u32)RexRexr(rde) : (u32)RexrReg(rde);
      if (is_mem) {
        emit_ea(e, in);
        emit_tlb_lookup(e, w, 1, in->pc);
        emit_mem_load(e, w);
      } else {
        emit_get_reg(e, (w == 1) ? (u32)RexRexb(rde) : (u32)RexbRm(rde), w);
      }
      op_lset(b, L_TMP1); /* cur dst */
      emit_get_reg(e, 0, w); op_lset(b, L_TMP0); /* acc */
      emit_get_reg(e, rsrc, w); op_lset(b, L_TMP3); /* replacement src */
      if (in->needed_fl) {
        op_lget(b, L_TMP0); op_lget(b, L_TMP1); wb_u8(b, 0x7D); /* sub */
        emit_mask(e, w); op_lset(b, L_TMP2);
        if (in->needed_fl & CF) {
          op_lget(b, L_TMP0); op_lget(b, L_TMP1); wb_u8(b, 0x54);
          op_lset(b, L_T32);
        }
        emit_flags_arith(e, w, true, false, in->needed_fl);
      }
      op_lget(b, L_TMP0); op_lget(b, L_TMP1); wb_u8(b, 0x51); /* i64.eq */
      op_if(b, 0x40);
      e->extra_depth++;
      {
        if (is_mem) { op_lget(b, L_TMP3); emit_mem_store(e, w); }
        else { op_lget(b, L_TMP3); emit_set_reg(e, (w == 1) ? (u32)RexRexb(rde) : (u32)RexbRm(rde), w); }
      }
      op_else(b);
      {
        op_lget(b, L_TMP1); emit_set_reg(e, 0, w);
      }
      op_end(b);
      e->extra_depth--;
      return;
    }

    case WK_POPCNT: {
      if (IsModrmRegister(rde)) emit_get_reg(e, (u32)RexbRm(rde), w);
      else { emit_ea(e, in); emit_tlb_lookup(e, w, 0, in->pc); emit_mem_load(e, w); }
      op_ltee(b, L_TMP0);
      wb_u8(b, 0x7B); /* i64.popcnt */
      emit_set_reg(e, (u32)RexrReg(rde), w);
      if (in->needed_fl) {
        op_lget(b, L_FLAGS); op_i32c(b, (i32)~(CF | ZF | SF | OF | AF | PF)); wb_u8(b, 0x71);
        if (in->needed_fl & ZF) {
          op_i32c(b, ZF); op_i32c(b, 0);
          op_lget(b, L_TMP0); wb_u8(b, 0x50); /* eqz */
          op_select(b);
          wb_u8(b, 0x72);
        }
        op_lset(b, L_FLAGS);
      }
      return;
    }

    case WK_LEAVE: {
      op_lget(b, L_REG(5)); op_lset(b, L_VA);
      emit_tlb_lookup(e, 8, 0, in->pc);
      emit_mem_load(e, 8); op_lset(b, L_TMP0);
      op_lget(b, L_REG(5)); op_i64c(b, 8); wb_u8(b, 0x7C); op_lset(b, L_REG(4));
      op_lget(b, L_TMP0); op_lset(b, L_REG(5));
      return;
    }

    case WK_BITSCAN: {
      if (IsModrmRegister(rde)) emit_get_reg(e, (u32)RexbRm(rde), w);
      else { emit_ea(e, in); emit_tlb_lookup(e, w, 0, in->pc); emit_mem_load(e, w); }
      op_ltee(b, L_TMP0);
      if (in->subop >= 2) {
        /* TZCNT (2) / LZCNT (3): Wasm ctz/clz natively return 32/64 on 0! */
        if (w == 4) {
          wb_u8(b, 0xA7); /* i32.wrap_i64 */
          wb_u8(b, in->subop == 2 ? 0x68 : 0x67); /* i32.ctz / i32.clz */
          wb_u8(b, 0xAD); /* i64.extend_i32_u */
        } else {
          wb_u8(b, in->subop == 2 ? 0x7A : 0x79); /* i64.ctz / i64.clz */
        }
        op_ltee(b, L_TMP1);
        emit_set_reg(e, (u32)RexrReg(rde), w);
        if (in->needed_fl & (CF | ZF)) {
          op_lget(b, L_FLAGS); op_i32c(b, (i32)~(CF | ZF)); wb_u8(b, 0x71);
          if (in->needed_fl & CF) {
            op_lget(b, L_TMP0); wb_u8(b, 0x50); /* CF = (src == 0) */
            wb_u8(b, 0x72);
          }
          if (in->needed_fl & ZF) {
            op_i32c(b, ZF); op_i32c(b, 0);
            op_lget(b, L_TMP1); wb_u8(b, 0x50); /* ZF = (res == 0) */
            op_select(b);
            wb_u8(b, 0x72);
          }
          op_lset(b, L_FLAGS);
        }
        return;
      }
      wb_u8(b, 0x50); /* i64.eqz */
      op_if(b, 0x40);
      e->extra_depth++;
      {
        op_i64c(b, 0);
        emit_set_reg(e, (u32)RexrReg(rde), w);
        if (in->needed_fl & ZF) {
          op_lget(b, L_FLAGS); op_i32c(b, ZF); wb_u8(b, 0x72); op_lset(b, L_FLAGS);
        }
      }
      op_else(b);
      {
        if (in->subop == 0) {
          op_lget(b, L_TMP0); wb_u8(b, 0x7A); /* i64.ctz */
        } else {
          op_i64c(b, 63); op_lget(b, L_TMP0); wb_u8(b, 0x79); wb_u8(b, 0x7D); /* 63 - clz */
        }
        emit_set_reg(e, (u32)RexrReg(rde), w);
        if (in->needed_fl & ZF) {
          op_lget(b, L_FLAGS); op_i32c(b, ~ZF); wb_u8(b, 0x71); op_lset(b, L_FLAGS);
        }
      }
      op_end(b);
      e->extra_depth--;
      return;
    }

    case WK_BIT: {
      bool is_mem = !IsModrmRegister(rde);
      bool is_write = (in->subop != 4);
      if (is_mem) {
        emit_ea(e, in);
        emit_tlb_lookup(e, w, is_write ? 1u : 0u, in->pc);
        emit_mem_load(e, w);
      } else {
        emit_get_reg(e, (u32)RexbRm(rde), w);
      }
      op_lset(b, L_TMP0);

      /* L_TMP1 = 1ULL << (bit & (w*8 - 1)) */
      op_i64c(b, 1);
      if (in->form == 0) {
        op_lget(b, L_REG(RexrReg(rde)));
        op_i64c(b, (i64)(w * 8u - 1u));
        wb_u8(b, 0x83);
      } else {
        op_i64c(b, (i64)(in->uimm0 & (w * 8u - 1u)));
      }
      wb_u8(b, 0x86); /* i64.shl */
      op_lset(b, L_TMP1);

      if (in->needed_fl & CF) {
        op_lget(b, L_FLAGS); op_i32c(b, ~CF); wb_u8(b, 0x71);
        op_lget(b, L_TMP0); op_lget(b, L_TMP1); wb_u8(b, 0x83);
        op_i64c(b, 0); wb_u8(b, 0x52);
        wb_u8(b, 0x72);
        op_lset(b, L_FLAGS);
      }
      if (is_write) {
        op_lget(b, L_TMP0);
        if (in->subop == 5) {
          op_lget(b, L_TMP1); wb_u8(b, 0x84); /* BTS: | */
        } else if (in->subop == 6) {
          op_lget(b, L_TMP1); op_i64c(b, -1LL); wb_u8(b, 0x85); wb_u8(b, 0x83); /* BTR: & ~ */
        } else {
          op_lget(b, L_TMP1); wb_u8(b, 0x85); /* BTC: ^ */
        }
        if (is_mem) emit_mem_store(e, w);
        else emit_set_reg(e, (u32)RexbRm(rde), w);
      }
      return;
    }

    case WK_CFOP: {
      if (!(in->needed_fl & CF)) return;
      op_lget(b, L_FLAGS);
      if (in->subop == 0) { op_i32c(b, ~CF); wb_u8(b, 0x71); }      /* CLC */
      else if (in->subop == 1) { op_i32c(b, CF); wb_u8(b, 0x72); }  /* STC */
      else { op_i32c(b, CF); wb_u8(b, 0x73); }                      /* CMC */
      op_lset(b, L_FLAGS);
      return;
    }

    case WK_CMOVCC: {
      /* Note: on x86-64, CMOVcc ALWAYS evaluates memory operand (faults even if false)
       * and for 32-bit dest ALWAYS zero-extends upper 32 bits even if false! */
      if (IsModrmRegister(rde)) emit_get_reg(e, (u32)RexbRm(rde), w);
      else { emit_ea(e, in); emit_tlb_lookup(e, w, 0, in->pc); emit_mem_load(e, w); }
      op_lset(b, L_TMP0);
      emit_get_reg(e, (u32)RexrReg(rde), w);
      op_lset(b, L_TMP1);
      op_lget(b, L_TMP0); /* val if true */
      op_lget(b, L_TMP1); /* val if false */
      emit_eval_cc(e, in->subop);
      op_select(b);
      emit_set_reg(e, (u32)RexrReg(rde), w);
      return;
    }

    case WK_SETCC: {
      if (IsModrmRegister(rde)) {
        emit_eval_cc(e, in->subop);
        wb_u8(b, 0xAD); /* i64.extend_i32_u */
        emit_set_reg(e, (u32)RexRexb(rde), 1);
      } else {
        emit_ea(e, in);
        emit_tlb_lookup(e, 1, 1, in->pc);
        emit_eval_cc(e, in->subop);
        wb_u8(b, 0xAD);
        emit_mem_store(e, 1);
      }
      return;
    }

    case WK_PUSH: {
      if (in->form == 0) {
        op_lget(b, L_REG(RexbSrm(rde)));
      } else if (in->form == 1) {
        if (IsModrmRegister(rde)) emit_get_reg(e, (u32)RexbRm(rde), 8);
        else { emit_ea(e, in); emit_tlb_lookup(e, 8, 0, in->pc); emit_mem_load(e, 8); }
      } else {
        op_i64c(b, (i64)in->uimm0);
      }
      op_lset(b, L_TMP0);
      op_lget(b, L_REG(4)); op_i64c(b, 8); wb_u8(b, 0x7D); op_lset(b, L_VA);
      emit_tlb_lookup(e, 8, 1, in->pc);
      op_lget(b, L_TMP0); emit_mem_store(e, 8);
      op_lget(b, L_VA); op_lset(b, L_REG(4));
      return;
    }

    case WK_POP: {
      op_lget(b, L_REG(4)); op_lset(b, L_VA);
      emit_tlb_lookup(e, 8, 0, in->pc);
      emit_mem_load(e, 8); op_lset(b, L_TMP0);
      op_lget(b, L_REG(4)); op_i64c(b, 8); wb_u8(b, 0x7C); op_lset(b, L_REG(4));
      op_lget(b, L_TMP0); op_lset(b, L_REG(RexbSrm(rde)));
      return;
    }

    case WK_SAX: {
      u8 sw = (w == 8) ? 4 : (w == 4 ? 2 : 1);
      emit_get_reg(e, 0, sw);
      emit_sext(e, sw);
      emit_set_reg(e, 0, w);
      return;
    }

    case WK_CONVERT: {
      emit_get_reg(e, 0, w);
      emit_sext(e, w);
      op_i64c(b, 63); wb_u8(b, 0x87); /* i64.shr_s 63 -> 0 or -1 */
      emit_set_reg(e, 2, w); /* RDX */
      return;
    }

    case WK_BSWAP: {
      u32 r = (u32)RexbSrm(rde);
      if (w == 4) {
        op_lget(b, L_REG(r)); wb_u8(b, 0xA7); op_lset(b, L_T32);
        /* ((x&0xff)<<24)|((x&0xff00)<<8)|((x>>8)&0xff00)|(x>>24) */
        op_lget(b, L_T32); op_i32c(b, 24); wb_u8(b, 0x74);
        op_lget(b, L_T32); op_i32c(b, 0xff00); wb_u8(b, 0x71); op_i32c(b, 8); wb_u8(b, 0x74);
        wb_u8(b, 0x72);
        op_lget(b, L_T32); op_i32c(b, 8); wb_u8(b, 0x76); op_i32c(b, 0xff00); wb_u8(b, 0x71);
        wb_u8(b, 0x72);
        op_lget(b, L_T32); op_i32c(b, 24); wb_u8(b, 0x76);
        wb_u8(b, 0x72);
        wb_u8(b, 0xAD);
        op_lset(b, L_REG(r));
      } else {
        op_lget(b, L_REG(r)); op_lset(b, L_TMP0);
        op_i64c(b, 0);
        for (int i = 0; i < 8; i++) {
          op_lget(b, L_TMP0);
          if (i) { op_i64c(b, (i64)(i * 8)); wb_u8(b, 0x88); }
          op_i64c(b, 0xff); wb_u8(b, 0x83);
          if (7 - i) { op_i64c(b, (i64)((7 - i) * 8)); wb_u8(b, 0x86); }
          wb_u8(b, 0x84);
        }
        op_lset(b, L_REG(r));
      }
      return;
    }

    case WK_JMP:
      emit_branch_to(e, blk->succ[0], blk->exit_pc[0], true);
      return;

    case WK_JMP_IND: {
      if (IsModrmRegister(rde)) emit_get_reg(e, (u32)RexbRm(rde), 8);
      else { emit_ea(e, in); emit_tlb_lookup(e, 8, 0, in->pc); emit_mem_load(e, 8); }
      op_lset(b, L_TMP0);
      /* Fast intra-module dispatch when indirect jump targets entry or current block */
      op_lget(b, L_TMP0); op_i64c(b, (i64)e->rg->blocks[0].start_pc); wb_u8(b, 0x51);
      op_if(b, 0x40);
      e->extra_depth++;
      {
        emit_branch_to(e, 0, e->rg->blocks[0].start_pc, false);
      }
      op_end(b);
      e->extra_depth--;
      if (e->cur_blk != 0) {
        op_lget(b, L_TMP0); op_i64c(b, (i64)e->rg->blocks[e->cur_blk].start_pc); wb_u8(b, 0x51);
        op_if(b, 0x40);
        e->extra_depth++;
        {
          emit_branch_to(e, (i16)e->cur_blk, e->rg->blocks[e->cur_blk].start_pc, false);
        }
        op_end(b);
        e->extra_depth--;
      }
      op_lget(b, L_TMP0); op_lset(b, L_VA);
      op_i32c(b, 0); op_lset(b, L_T32);
      op_br(b, depth_exit(e));
      return;
    }

    case WK_JCC:
      if (prev_fused) emit_fused_cond(e, prev_fused, in->subop);
      else emit_eval_cc(e, in->subop);
      op_if(b, 0x40);
      e->extra_depth++;
      emit_branch_to(e, blk->succ[1], blk->exit_pc[1], false);
      op_end(b);
      e->extra_depth--;
      emit_branch_to(e, blk->succ[0], blk->exit_pc[0], true);
      return;

    case WK_CALL: {
      op_lget(b, L_REG(4)); op_i64c(b, 8); wb_u8(b, 0x7D); op_lset(b, L_VA);
      emit_tlb_lookup(e, 8, 1, in->pc);
      op_i64c(b, (i64)in->next_pc); emit_mem_store(e, 8);
      op_lget(b, L_VA); op_lset(b, L_REG(4));
      emit_branch_to(e, blk->succ[0], blk->exit_pc[0], true);
      return;
    }

    case WK_CALL_IND: {
      if (IsModrmRegister(rde)) emit_get_reg(e, (u32)RexbRm(rde), 8);
      else { emit_ea(e, in); emit_tlb_lookup(e, 8, 0, in->pc); emit_mem_load(e, 8); }
      op_lset(b, L_TMP0);
      op_lget(b, L_REG(4)); op_i64c(b, 8); wb_u8(b, 0x7D); op_lset(b, L_VA);
      emit_tlb_lookup(e, 8, 1, in->pc);
      op_i64c(b, (i64)in->next_pc); emit_mem_store(e, 8);
      op_lget(b, L_VA); op_lset(b, L_REG(4));
      op_lget(b, L_TMP0); op_lset(b, L_VA);
      op_i32c(b, 0); op_lset(b, L_T32);
      op_br(b, depth_exit(e));
      return;
    }

    case WK_RET: {
      op_lget(b, L_REG(4)); op_lset(b, L_VA);
      emit_tlb_lookup(e, 8, 0, in->pc);
      emit_mem_load(e, 8); op_lset(b, L_TMP0);
      op_lget(b, L_REG(4));
      op_i64c(b, (i64)(8u + (in->form ? (u32)(in->uimm0 & 0xffffu) : 0u)));
      wb_u8(b, 0x7C); op_lset(b, L_REG(4));
      /* Fast intra-module return dispatch when returning to a call site inside this region! */
      if (e->rg->n_ret_blks > 0) {
        op_lget(b, L_TMP0); op_i64c(b, (i64)e->rg->ret_pc_min); wb_u8(b, 0x5A); /* ge_u */
        op_lget(b, L_TMP0); op_i64c(b, (i64)e->rg->ret_pc_max); wb_u8(b, 0x58); /* le_u */
        wb_u8(b, 0x71); /* i32.and */
        op_if(b, 0x40);
        e->extra_depth++;
        {
          op_lget(b, L_BUDGET); op_i32c(b, 1); wb_u8(b, 0x6B);
          op_ltee(b, L_BUDGET); op_i32c(b, 0); wb_u8(b, 0x4A); /* i32.gt_s 0 */
          op_if(b, 0x40);
          e->extra_depth++;
          {
            for (u32 k = 0; k < e->rg->n_ret_blks; k++) {
              u32 rb = e->rg->ret_blks[k];
              op_lget(b, L_TMP0);
              op_i64c(b, (i64)e->rg->blocks[rb].start_pc);
              wb_u8(b, 0x51); /* i64.eq */
              op_if(b, 0x40);
              e->extra_depth++;
              if (rb > e->cur_blk) {
                op_br(b, (rb - e->cur_blk - 1u) + e->extra_depth);
              } else {
                op_i32c(b, (i32)rb);
                op_lset(b, L_BLK);
                op_br(b, depth_dispatch(e));
              }
              op_end(b);
              e->extra_depth--;
            }
          }
          op_end(b);
          e->extra_depth--;
        }
        op_end(b);
        e->extra_depth--;
      }
      op_lget(b, L_TMP0); op_lset(b, L_VA);
      op_i32c(b, 0); op_lset(b, L_T32);
      op_br(b, depth_exit(e));
      return;
    }

    case WK_XMM_MOV: {
      u32 xreg = (u32)RexrReg(rde);
      u32 xoff = OFF_XMM + xreg * 16u;
      if (IsModrmRegister(rde)) {
        u32 xrm = (u32)RexbRm(rde);
        u32 rmoff = OFF_XMM + xrm * 16u;
        u32 dst = (in->form == 1) ? xoff : rmoff;
        u32 src = (in->form == 1) ? rmoff : xoff;
        if (dst != src) {
          op_lget(b, L_M); op_lget(b, L_M); op_v128_load(b, src); op_v128_store(b, dst);
        }
      } else {
        emit_ea(e, in);
        if (in->subop == 1) {
          /* Aligned SSE move: exit to interpreter if (va & 15) != 0 */
          op_lget(b, L_VA); wb_u8(b, 0xA7); op_i32c(b, 15); wb_u8(b, 0x71);
          op_if(b, 0x40);
          e->extra_depth++;
          emit_exit_const(e, in->pc, 2);
          op_end(b);
          e->extra_depth--;
        }
        emit_tlb_lookup(e, 16, in->form == 0 ? 1u : 0u, in->pc);
        if (in->form == 1) {
          op_lget(b, L_M); op_lget(b, L_HP); op_v128_load(b, 0); op_v128_store(b, xoff);
        } else {
          op_lget(b, L_HP); op_lget(b, L_M); op_v128_load(b, xoff); op_v128_store(b, 0);
        }
      }
      return;
    }

    case WK_XMM_MOVG: {
      u32 xoff = OFF_XMM + (u32)RexrReg(rde) * 16u;
      if (in->form == 0) {
        /* movd/movq xmm, r/m32|64 */
        if (IsModrmRegister(rde)) emit_get_reg(e, (u32)RexbRm(rde), w);
        else { emit_ea(e, in); emit_tlb_lookup(e, w, 0, in->pc); emit_mem_load(e, w); }
        op_lset(b, L_TMP0);
        op_lget(b, L_M); op_lget(b, L_TMP0); op_mem(b, 0x37, xoff);
        op_lget(b, L_M); op_i64c(b, 0); op_mem(b, 0x37, xoff + 8u);
      } else {
        /* movd/movq r/m32|64, xmm */
        if (IsModrmRegister(rde)) {
          op_lget(b, L_M); op_mem(b, 0x29, xoff);
          if (w == 4) emit_mask(e, 4);
          emit_set_reg(e, (u32)RexbRm(rde), w);
        } else {
          emit_ea(e, in);
          emit_tlb_lookup(e, w, 1, in->pc);
          op_lget(b, L_M); op_mem(b, 0x29, xoff);
          emit_mem_store(e, w);
        }
      }
      return;
    }

    case WK_XMM_MOVQ: {
      u32 xoff = OFF_XMM + (u32)RexrReg(rde) * 16u;
      if (in->form == 1) {
        /* F3 0F 7E: movq xmm, xmm/m64 */
        if (IsModrmRegister(rde)) {
          u32 rmoff = OFF_XMM + (u32)RexbRm(rde) * 16u;
          op_lget(b, L_M); op_mem(b, 0x29, rmoff); op_lset(b, L_TMP0);
        } else {
          emit_ea(e, in); emit_tlb_lookup(e, 8, 0, in->pc); emit_mem_load(e, 8); op_lset(b, L_TMP0);
        }
        op_lget(b, L_M); op_lget(b, L_TMP0); op_mem(b, 0x37, xoff);
        op_lget(b, L_M); op_i64c(b, 0); op_mem(b, 0x37, xoff + 8u);
      } else {
        /* 66 0F D6: movq xmm/m64, xmm */
        if (IsModrmRegister(rde)) {
          u32 rmoff = OFF_XMM + (u32)RexbRm(rde) * 16u;
          op_lget(b, L_M); op_mem(b, 0x29, xoff); op_lset(b, L_TMP0);
          op_lget(b, L_M); op_lget(b, L_TMP0); op_mem(b, 0x37, rmoff);
          op_lget(b, L_M); op_i64c(b, 0); op_mem(b, 0x37, rmoff + 8u);
        } else {
          emit_ea(e, in); emit_tlb_lookup(e, 8, 1, in->pc);
          op_lget(b, L_M); op_mem(b, 0x29, xoff); emit_mem_store(e, 8);
        }
      }
      return;
    }

    case WK_XMM_BIN: {
      u32 xoff = OFF_XMM + (u32)RexrReg(rde) * 16u;
      bool is_reg = IsModrmRegister(rde);
      u32 rmoff = OFF_XMM + (u32)RexbRm(rde) * 16u;
      if (!is_reg) {
        emit_ea(e, in);
        op_lget(b, L_VA); wb_u8(b, 0xA7); op_i32c(b, 15); wb_u8(b, 0x71);
        op_if(b, 0x40);
        e->extra_depth++;
        emit_exit_const(e, in->pc, 2);
        op_end(b);
        e->extra_depth--;
        emit_tlb_lookup(e, 16, 0, in->pc);
      }
      op_lget(b, L_M); /* store dest base */
      if (in->subop == 1) {
        /* PANDN dst, src: (~dst) & src == v128.andnot(src, dst) */
        if (is_reg) { op_lget(b, L_M); op_v128_load(b, rmoff); }
        else { op_lget(b, L_HP); op_v128_load(b, 0); }
        op_lget(b, L_M); op_v128_load(b, xoff);
        op_v128_op(b, 0x4F); /* v128.andnot */
      } else {
        op_lget(b, L_M); op_v128_load(b, xoff); /* dst */
        if (is_reg) { op_lget(b, L_M); op_v128_load(b, rmoff); }
        else { op_lget(b, L_HP); op_v128_load(b, 0); }
        switch (in->subop) {
          case 0:  op_v128_op(b, 0x4E); break; /* v128.and */
          case 2:  op_v128_op(b, 0x50); break; /* v128.or */
          case 3:  { static const u8 l[16] = {0,1,2,3,4,5,6,7,16,17,18,19,20,21,22,23}; op_v128_shuffle(b, l); break; }
          case 4:  { static const u8 l[16] = {8,9,10,11,12,13,14,15,24,25,26,27,28,29,30,31}; op_v128_shuffle(b, l); break; }
          case 5:  { static const u8 l[16] = {0,16,1,17,2,18,3,19,4,20,5,21,6,22,7,23}; op_v128_shuffle(b, l); break; }
          case 6:  { static const u8 l[16] = {8,24,9,25,10,26,11,27,12,28,13,29,14,30,15,31}; op_v128_shuffle(b, l); break; }
          case 7:  { static const u8 l[16] = {0,1,16,17,2,3,18,19,4,5,20,21,6,7,22,23}; op_v128_shuffle(b, l); break; }
          case 8:  { static const u8 l[16] = {8,9,24,25,10,11,26,27,12,13,28,29,14,15,30,31}; op_v128_shuffle(b, l); break; }
          case 9:  { static const u8 l[16] = {0,1,2,3,16,17,18,19,4,5,6,7,20,21,22,23}; op_v128_shuffle(b, l); break; }
          case 10: { static const u8 l[16] = {8,9,10,11,24,25,26,27,12,13,14,15,28,29,30,31}; op_v128_shuffle(b, l); break; }
          case 11: op_v128_op(b, 0x6E); break; /* i8x16.add */
          case 12: op_v128_op(b, 0x8E); break; /* i16x8.add */
          case 13: op_v128_op(b, 0xAE); break; /* i32x4.add */
          case 14: op_v128_op(b, 0xCE); break; /* i64x2.add */
          case 15: op_v128_op(b, 0x71); break; /* i8x16.sub */
          case 16: op_v128_op(b, 0x91); break; /* i16x8.sub */
          case 17: op_v128_op(b, 0xB1); break; /* i32x4.sub */
          case 18: op_v128_op(b, 0xD1); break; /* i64x2.sub */
          case 19: op_v128_op(b, 0x23); break; /* i8x16.eq */
          case 20: op_v128_op(b, 0x2D); break; /* i16x8.eq */
          case 21: op_v128_op(b, 0x37); break; /* i32x4.eq */
        }
      }
      op_v128_store(b, xoff);
      return;
    }

    case WK_XMM_SHUF: {
      /* 66 0F 70: PSHUFD xmm, xmm/m128, imm8 */
      u32 xoff = OFF_XMM + (u32)RexrReg(rde) * 16u;
      u8 imm = (u8)in->uimm0;
      bool is_reg = IsModrmRegister(rde);
      u32 rmoff = OFF_XMM + (u32)RexbRm(rde) * 16u;
      if (!is_reg) {
        emit_ea(e, in);
        op_lget(b, L_VA); wb_u8(b, 0xA7); op_i32c(b, 15); wb_u8(b, 0x71);
        op_if(b, 0x40);
        e->extra_depth++;
        emit_exit_const(e, in->pc, 2);
        op_end(b);
        e->extra_depth--;
        emit_tlb_lookup(e, 16, 0, in->pc);
      }
      u8 lanes[16];
      for (u32 d = 0; d < 4; d++) {
        u32 sel = (imm >> (d * 2u)) & 3u;
        for (u32 k = 0; k < 4; k++) lanes[d * 4u + k] = (u8)(sel * 4u + k);
      }
      op_lget(b, L_M);
      if (is_reg) {
        op_lget(b, L_M); op_v128_load(b, rmoff);
        op_lget(b, L_M); op_v128_load(b, rmoff);
      } else {
        op_lget(b, L_HP); op_v128_load(b, 0);
        op_lget(b, L_HP); op_v128_load(b, 0);
      }
      op_v128_shuffle(b, lanes);
      op_v128_store(b, xoff);
      return;
    }

    case WK_XMM_SHIFT: {
      /* subop: 0=PSRLD, 1=PSRAD, 2=PSLLD, 3=PSRLQ, 4=PSRLDQ, 5=PSLLQ, 6=PSLLDQ */
      u32 xoff = OFF_XMM + (u32)RexbRm(rde) * 16u;
      u8 imm = (u8)in->uimm0;
      op_lget(b, L_M);
      if (in->subop == 0 || in->subop == 2) {
        if (imm >= 32) op_v128_zero(b);
        else {
          op_lget(b, L_M); op_v128_load(b, xoff);
          op_i32c(b, (i32)imm);
          op_v128_op(b, in->subop == 0 ? 0xAD : 0xAB);
        }
      } else if (in->subop == 1) {
        op_lget(b, L_M); op_v128_load(b, xoff);
        op_i32c(b, imm >= 32 ? 31 : (i32)imm);
        op_v128_op(b, 0xAC); /* i32x4.shr_s */
      } else if (in->subop == 3 || in->subop == 5) {
        if (imm >= 64) op_v128_zero(b);
        else {
          op_lget(b, L_M); op_v128_load(b, xoff);
          op_i32c(b, (i32)imm);
          op_v128_op(b, in->subop == 3 ? 0xCD : 0xCB);
        }
      } else if (in->subop == 4) { /* PSRLDQ */
        if (imm >= 16) op_v128_zero(b);
        else {
          u8 lanes[16];
          for (u32 i = 0; i < 16; i++) lanes[i] = (i + imm < 16u) ? (u8)(i + imm) : 16u;
          op_lget(b, L_M); op_v128_load(b, xoff);
          op_v128_zero(b);
          op_v128_shuffle(b, lanes);
        }
      } else { /* 6 = PSLLDQ */
        if (imm >= 16) op_v128_zero(b);
        else {
          u8 lanes[16];
          for (u32 i = 0; i < 16; i++) lanes[i] = (i < imm) ? 0u : (u8)(16u + i - imm);
          op_v128_zero(b);
          op_lget(b, L_M); op_v128_load(b, xoff);
          op_v128_shuffle(b, lanes);
        }
      }
      op_v128_store(b, xoff);
      return;
    }

    case WK_XMM_PMOVMSKB: {
      u32 rmoff = OFF_XMM + (u32)RexbRm(rde) * 16u;
      op_lget(b, L_M); op_v128_load(b, rmoff);
      op_v128_op(b, 0x64); /* i8x16.bitmask */
      wb_u8(b, 0xAD);      /* i64.extend_i32_u */
      op_lset(b, L_REG(RexrReg(rde)));
      return;
    }

    case WK_XMM_XOR: {
      u32 xreg = (u32)RexrReg(rde);
      u32 xoff = OFF_XMM + xreg * 16u;
      if (IsModrmRegister(rde)) {
        u32 xrm = (u32)RexbRm(rde);
        if (xrm == xreg) {
          op_lget(b, L_M); op_v128_zero(b); op_v128_store(b, xoff);
        } else {
          u32 rmoff = OFF_XMM + xrm * 16u;
          op_lget(b, L_M);
          op_lget(b, L_M); op_v128_load(b, xoff);
          op_lget(b, L_M); op_v128_load(b, rmoff);
          op_v128_op(b, 0x51); /* v128.xor */
          op_v128_store(b, xoff);
        }
      } else {
        emit_ea(e, in);
        op_lget(b, L_VA); wb_u8(b, 0xA7); op_i32c(b, 15); wb_u8(b, 0x71);
        op_if(b, 0x40);
        e->extra_depth++;
        emit_exit_const(e, in->pc, 2);
        op_end(b);
        e->extra_depth--;
        emit_tlb_lookup(e, 16, 0, in->pc);
        op_lget(b, L_M);
        op_lget(b, L_M); op_v128_load(b, xoff);
        op_lget(b, L_HP); op_v128_load(b, 0);
        op_v128_op(b, 0x51); /* v128.xor */
        op_v128_store(b, xoff);
      }
      return;
    }
  }
}

/* -------------------------------------------------------------------------- */
/* Assemble Full Wasm 1.0 MVP Module for a Region                             */
/* -------------------------------------------------------------------------- */

static bool emit_wasm_module(const struct WjitState *st, const struct WRegion *rg, struct WBuf *mod) {
  struct WBuf sec, body;
  wb_init(mod, 4096);
  wb_init(&sec, 512);
  wb_init(&body, 4096);

  /* Magic + version 1 */
  static const u8 hdr[8] = {0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00};
  wb_bytes(mod, hdr, 8);

  /* Section 1: Type
   *   type 0: (i32, i32, i32) -> (i32)              [run(m, blk, budget) -> fault_flag]
   *   type 1: (i32, i32, i32, i32, i32) -> (i32)    [WasmJitTlbFill]
   *   type 2: (i32, i64, i32) -> (i32)              [tlb_slow(m, va, sz_wr)] */
  wb_uleb(&sec, 3);
  wb_u8(&sec, 0x60); wb_uleb(&sec, 3); wb_u8(&sec, 0x7F); wb_u8(&sec, 0x7F); wb_u8(&sec, 0x7F); wb_uleb(&sec, 1); wb_u8(&sec, 0x7F);
  wb_u8(&sec, 0x60); wb_uleb(&sec, 5);
  for (int i = 0; i < 5; i++) wb_u8(&sec, 0x7F);
  wb_uleb(&sec, 1); wb_u8(&sec, 0x7F);
  wb_u8(&sec, 0x60); wb_uleb(&sec, 3); wb_u8(&sec, 0x7F); wb_u8(&sec, 0x7E); wb_u8(&sec, 0x7F); wb_uleb(&sec, 1); wb_u8(&sec, 0x7F);
  wb_section(mod, 1, &sec);

  /* Section 2: Import (env.memory, env.f, and optionally env.t for tail-call chaining) */
  sec.len = 0;
  wb_uleb(&sec, st->can_chain ? 3 : 2);
  wb_str(&sec, "env"); wb_str(&sec, "memory"); wb_u8(&sec, 0x02);
  if (st->mem_shared) {
    wb_u8(&sec, 0x03); /* has_max | shared */
    wb_uleb(&sec, 1);
    wb_uleb(&sec, st->mem_max_pages);
  } else {
    wb_u8(&sec, 0x00); /* min only */
    wb_uleb(&sec, 1);
  }
  wb_str(&sec, "env"); wb_str(&sec, "f"); wb_u8(&sec, 0x00); wb_uleb(&sec, 1);
  if (st->can_chain) {
    wb_str(&sec, "env"); wb_str(&sec, "t"); wb_u8(&sec, 0x01); wb_u8(&sec, 0x70); wb_u8(&sec, 0x00); wb_uleb(&sec, 0);
  }
  wb_section(mod, 2, &sec);

  /* Section 3: Function (func 1 = run [type 0], func 2 = tlb_slow [type 2]) */
  sec.len = 0;
  wb_uleb(&sec, 2); wb_uleb(&sec, 0); wb_uleb(&sec, 2);
  wb_section(mod, 3, &sec);

  /* Section 7: Export ("r" -> func 1) */
  sec.len = 0;
  wb_uleb(&sec, 1); wb_str(&sec, "r"); wb_u8(&sec, 0x00); wb_uleb(&sec, 1);
  wb_section(mod, 7, &sec);

  /* Build function body */
  /* Locals: 22 x i64 (3..24), 4 x i32 (25..28) */
  wb_uleb(&body, 2);
  wb_uleb(&body, 22); wb_u8(&body, 0x7E);
  wb_uleb(&body, 4);  wb_u8(&body, 0x7F);

  /* Prologue: load used GPRs, flags (budget is param L_BUDGET=2) */
  for (u32 r = 0; r < 16; r++) {
    if (rg->reg_read & (1u << r)) {
      op_lget(&body, L_M);
      op_mem(&body, 0x29, OFF_WEG + r * 8u);
      op_lset(&body, L_REG(r));
    }
  }
  if (rg->uses_flags) {
    op_lget(&body, L_M);
    op_mem(&body, 0x28, OFF_FLAGS);
    op_lset(&body, L_FLAGS);
  }

  /* Outer block $exit / loop $dispatch / nested block $b_(N-1)..$b_0 */
  op_block(&body, 0x40);
  op_loop(&body, 0x40);
  for (u32 i = 0; i < rg->nblocks; i++) op_block(&body, 0x40);

  /* Dispatch table */
  op_lget(&body, L_BLK);
  wb_u8(&body, 0x0E); /* br_table */
  wb_uleb(&body, rg->nblocks);
  for (u32 i = 0; i < rg->nblocks; i++) wb_uleb(&body, i);
  wb_uleb(&body, 0); /* default -> block 0 (L_BLK is always < nblocks) */

  struct WEmit em = { .b = &body, .rg = rg, .cur_blk = 0, .extra_depth = 0, .self_loop = false };
  for (u32 bi = 0; bi < rg->nblocks; bi++) {
    op_end(&body); /* closes $b_bi -> body of block bi begins here */
    const struct WBlock *blk = &rg->blocks[bi];
    bool self_loop = false;
    if (blk->num_insns > 0) {
      const struct WInsn *last = &rg->insns[blk->first_insn + blk->num_insns - 1];
      if (blk->succ[0] == (i16)bi || blk->succ[1] == (i16)bi || last->kind == WK_JMP_IND) {
        self_loop = true;
      }
    }
    em.cur_blk = bi;
    em.self_loop = self_loop;
    em.extra_depth = self_loop ? 1u : 0u;
    if (self_loop) op_loop(&body, 0x40);
    if (blk->num_insns == 0) {
      emit_exit_const(&em, blk->start_pc, 2);
      if (self_loop) op_end(&body);
      continue;
    }
    const struct WInsn *prev_fused = 0;
    for (u32 ii = 0; ii < blk->num_insns; ii++) {
      const struct WInsn *in = &rg->insns[blk->first_insn + ii];
      emit_insn(&em, in, blk, prev_fused);
      prev_fused = in->fused_jcc ? in : 0;
    }
    const struct WInsn *last = &rg->insns[blk->first_insn + blk->num_insns - 1];
    if (last->kind != WK_JMP && last->kind != WK_JCC &&
        last->kind != WK_CALL && last->kind != WK_RET &&
        last->kind != WK_JMP_IND && last->kind != WK_CALL_IND) {
      emit_branch_to(&em, blk->succ[0], blk->exit_pc[0], true);
    }
    if (self_loop) op_end(&body);
  }

  op_end(&body); /* end loop $dispatch */
  op_end(&body); /* end block $exit */

  /* Epilogue: spill written GPRs and flags */
  for (u32 r = 0; r < 16; r++) {
    if (rg->reg_write & (1u << r)) {
      op_lget(&body, L_M);
      op_lget(&body, L_REG(r));
      op_mem(&body, 0x37, OFF_WEG + r * 8u);
    }
  }
  if (rg->writes_flags) {
    op_lget(&body, L_M);
    op_lget(&body, L_FLAGS);
    op_mem(&body, 0x36, OFF_FLAGS);
  }
  if (st->can_chain) {
    u32 cache_base = (u32)(uintptr_t)&st->cache[0];
    op_lget(&body, L_T32);
    wb_u8(&body, 0x45); /* i32.eqz: chain only on normal exit (L_T32 == 0) */
    op_if(&body, 0x40);
    {
      op_lget(&body, L_BUDGET);
      op_i32c(&body, 1);
      wb_u8(&body, 0x6B); /* i32.sub */
      op_ltee(&body, L_BUDGET);
      op_i32c(&body, 0);
      wb_u8(&body, 0x4A); /* i32.gt_s */
      op_if(&body, 0x40);
      {
        op_lget(&body, L_VA);
        op_lget(&body, L_VA);
        op_i64c(&body, 16);
        wb_u8(&body, 0x88); /* i64.shr_u */
        wb_u8(&body, 0x85); /* i64.xor */
        op_i64c(&body, (i64)0x9e3779b97f4a7c15ULL);
        wb_u8(&body, 0x7E); /* i64.mul */
        op_i64c(&body, 32);
        wb_u8(&body, 0x88); /* i64.shr_u */
        wb_u8(&body, 0xA7); /* i32.wrap_i64 */
        op_i32c(&body, (i32)(WJIT_CACHE_SLOTS - 1));
        wb_u8(&body, 0x71); /* i32.and */
        op_lset(&body, L_T32B);

        /* Probe 0 */
        op_i32c(&body, (i32)cache_base);
        op_lget(&body, L_T32B);
        op_i32c(&body, 4);
        wb_u8(&body, 0x74); /* i32.shl */
        wb_u8(&body, 0x6A); /* i32.add */
        op_ltee(&body, L_HP);
        op_mem(&body, 0x29, 0); /* slot.pc */
        op_lget(&body, L_VA);
        wb_u8(&body, 0x51); /* i64.eq */
        op_if(&body, 0x40);
        {
          op_lget(&body, L_HP);
          op_mem(&body, 0x28, 8); /* slot.handle */
          op_ltee(&body, L_T32B);
          op_i32c(&body, 0);
          wb_u8(&body, 0x4A); /* i32.gt_s */
          op_if(&body, 0x40);
          {
            op_lget(&body, L_M);
            op_lget(&body, L_HP);
            op_mem(&body, 0x28, 12); /* slot.blk */
            op_lget(&body, L_BUDGET);
            op_lget(&body, L_T32B);
            wb_u8(&body, 0x13); wb_uleb(&body, 0); wb_uleb(&body, 0);
          }
          op_end(&body);
        }
        op_else(&body);
        {
          /* Probe 1 */
          op_i32c(&body, (i32)cache_base);
          op_lget(&body, L_T32B);
          op_i32c(&body, 1);
          wb_u8(&body, 0x6A); /* i32.add */
          op_i32c(&body, (i32)(WJIT_CACHE_SLOTS - 1));
          wb_u8(&body, 0x71); /* i32.and */
          op_i32c(&body, 4);
          wb_u8(&body, 0x74); /* i32.shl */
          wb_u8(&body, 0x6A); /* i32.add */
          op_ltee(&body, L_HP);
          op_mem(&body, 0x29, 0); /* slot.pc */
          op_lget(&body, L_VA);
          wb_u8(&body, 0x51); /* i64.eq */
          op_if(&body, 0x40);
          {
            op_lget(&body, L_HP);
            op_mem(&body, 0x28, 8); /* slot.handle */
            op_ltee(&body, L_T32B);
            op_i32c(&body, 0);
            wb_u8(&body, 0x4A); /* i32.gt_s */
            op_if(&body, 0x40);
            {
              op_lget(&body, L_M);
              op_lget(&body, L_HP);
              op_mem(&body, 0x28, 12); /* slot.blk */
              op_lget(&body, L_BUDGET);
              op_lget(&body, L_T32B);
              wb_u8(&body, 0x13); wb_uleb(&body, 0); wb_uleb(&body, 0);
            }
            op_end(&body);
          }
          op_end(&body);
        }
        op_end(&body);
      }
      op_end(&body);
    }
    op_end(&body);
  }
  op_lget(&body, L_M);
  op_lget(&body, L_VA);
  op_mem(&body, 0x37, OFF_IP); /* i64.store m->ip */
  op_lget(&body, L_T32);
  op_i32c(&body, 2);
  wb_u8(&body, 0x46); /* i32.eq -> 1 on fault/bailout, 0 on normal/budget */
  op_end(&body); /* end function */

  /* Build func 2: tlb_slow(i32 m, i64 va, i32 sz_wr) -> i32 */
  struct WBuf tlb_body;
  wb_init(&tlb_body, 64);
  wb_uleb(&tlb_body, 0); /* 0 locals */
  op_lget(&tlb_body, 0); /* m */
  op_lget(&tlb_body, 1); wb_u8(&tlb_body, 0xA7); /* va_lo */
  op_lget(&tlb_body, 1); op_i64c(&tlb_body, 32); wb_u8(&tlb_body, 0x88); wb_u8(&tlb_body, 0xA7); /* va_hi */
  op_lget(&tlb_body, 2); op_i32c(&tlb_body, 1); wb_u8(&tlb_body, 0x76); /* size = sz_wr >> 1 */
  op_lget(&tlb_body, 2); op_i32c(&tlb_body, 1); wb_u8(&tlb_body, 0x71); /* writable = sz_wr & 1 */
  op_call(&tlb_body, 0); /* WasmJitTlbFill */
  op_end(&tlb_body);

  /* Section 10: Code (2 bodies: func 1 = run, func 2 = tlb_slow) */
  sec.len = 0;
  wb_uleb(&sec, 2);
  wb_uleb(&sec, body.len);
  wb_bytes(&sec, body.data, body.len);
  wb_uleb(&sec, tlb_body.len);
  wb_bytes(&sec, tlb_body.data, tlb_body.len);
  wb_section(mod, 10, &sec);

  bool ok = !mod->oom && !sec.oom && !body.oom && !tlb_body.oom;
  wb_free(&tlb_body);
  wb_free(&sec);
  wb_free(&body);
  return ok;
}

/* -------------------------------------------------------------------------- */
/* Public Hook Called From Actor()                                            */
/* -------------------------------------------------------------------------- */

static void wjit_record_step_one(struct Machine *m, u64 pc, bool is_zp) {
  atomic_fetch_add_explicit(&g_wjit_stats.dyn_step_one, 1, memory_order_relaxed);
  if (is_zp) atomic_fetch_add_explicit(&g_wjit_stats.dyn_step_zp, 1, memory_order_relaxed);
  else atomic_fetch_add_explicit(&g_wjit_stats.dyn_step_bl, 1, memory_order_relaxed);
  struct XedDecodedInst x;
  if (decode_ro_insn(m, pc, &x)) {
    u32 mop = (u32)Mopcode(x.op.rde);
    if (is_zp) atomic_fetch_add_explicit(&g_wjit_stats.dyn_zp_mop[mop & 1023u], 1, memory_order_relaxed);
    else atomic_fetch_add_explicit(&g_wjit_stats.dyn_bl_mop[mop & 1023u], 1, memory_order_relaxed);
  }
}

/* Returns:
 *   0 (WJIT_COLD):     JIT disabled or cold uncompiled code -> run normal 64-insn interpreter burst
 *   1 (WJIT_RAN):      executed JIT code -> loop back to Actor() top
 *   2 (WJIT_STEP_ONE): stopped at blacklisted/faulting insn -> interpret 1 insn then re-enter JIT */
int WasmJitTryRun(struct Machine *m) {
  if (UNLIKELY(m->metal || m->mode.omode != XED_MODE_LONG || Cpl(m) != 3 ||
               m->insyscall || m->nofault)) {
    return 0;
  }
  struct WjitState *st = wjit_get_state(m);
  if (UNLIKELY(!st || st->disabled)) return 0;

  if (UNLIKELY(atomic_load_explicit(&m->invalidated, memory_order_acquire))) {
    ResetTlb(m);
    atomic_store_explicit(&m->invalidated, false, memory_order_relaxed);
  }

  bool ran = false;
#ifdef VINE_COOP_THREADS
  bool multi = CoopHasOtherRunnable(m);
  int max_chain = multi ? 16 : 256;
  u32 jit_budget = multi ? 4096u : WJIT_BUDGET;
#else
  int max_chain = 256;
  u32 jit_budget = WJIT_BUDGET;
#endif
  for (int chain = 0; chain < max_chain; chain++) {
    u64 pc = m->ip;
    struct WjitSlot *slot = wjit_find(st, pc);
    if (LIKELY(slot->pc == pc)) {
      if (UNLIKELY(slot->handle == -1)) {
        if (UNLIKELY(st->stats)) wjit_record_step_one(m, pc, false);
        return 2; /* step 1 unsupported insn then re-enter JIT immediately */
      }
      st->hits++;
      if (UNLIKELY(st->stats)) atomic_fetch_add_explicit(&g_wjit_stats.total_hits, 1, memory_order_relaxed);
      int fault;
      if (slot->handle > 0) {
        wjit_fn_t fn = (wjit_fn_t)(uintptr_t)slot->handle;
        fault = fn(m, slot->blk, jit_budget);
      } else {
        fault = wjit_call_js(-(slot->handle + 2), m, slot->blk, jit_budget);
      }
      if (UNLIKELY(fault != 0)) {
        /* Page-crossing, guard-page fault, or unaligned SSE at m->ip:
         * let Blink's interpreter execute 1 instruction before re-entering JIT. */
        if (UNLIKELY(st->stats)) wjit_record_step_one(m, m->ip, true);
        return 2;
      }
      ran = true;
      if (UNLIKELY(atomic_load_explicit(&m->attention, memory_order_acquire))) break;
      if (UNLIKELY(st->epoch != atomic_load_explicit(&m->system->wjit_epoch, memory_order_acquire))) break;
      continue;
    }

    if (st->modules >= WJIT_MAX_MODULES) break;

    u32 hk = wjit_hash(pc) & (WJIT_HOT_BUCKETS - 1);
    if (++st->hot[hk] < st->hot_threshold) break;
    st->hot[hk] = 0;

    /* Compile hot CFG region */
    struct WRegion *rg = (struct WRegion *)malloc(sizeof(*rg));
    if (!rg) break;
    if (!build_region(st, m, pc, rg)) {
      free(rg);
      wjit_insert(st, pc, -1, 0);
      if (UNLIKELY(st->stats)) wjit_record_step_one(m, pc, false);
      return 2;
    }

    struct WBuf mod;
    int handle = -1;
    if (emit_wasm_module(st, rg, &mod)) {
      handle = wjit_compile_js(mod.data, (int)mod.len);
    }
    u32 mod_bytes = mod.len;
    wb_free(&mod);

    if (handle == -1) {
      free(rg);
      wjit_insert(st, pc, -1, 0);
      if (UNLIKELY(st->stats)) wjit_record_step_one(m, pc, false);
      return 2;
    }

    st->modules++;
    if (handle > 0) st->table_modules++; else st->js_modules++;
    if (UNLIKELY(st->stats)) {
      atomic_fetch_add_explicit(&g_wjit_stats.total_mods, 1, memory_order_relaxed);
      atomic_fetch_add_explicit(&g_wjit_stats.total_wasm_bytes, mod_bytes, memory_order_relaxed);
      if (st->modules <= 12 || (st->modules & 63) == 0) {
        fprintf(stderr, "[wjit] mod#%u pc=%#llx blks=%u insns=%u rets=%u wasm=%uB mode=%s hits=%llu\n",
                st->modules, (unsigned long long)pc, rg->nblocks, rg->ninsns, rg->n_ret_blks, mod_bytes,
                handle > 0 ? "table" : "js", (unsigned long long)st->hits);
      }
    }
    for (u32 bi = 0; bi < rg->nblocks; bi++) {
      if (rg->blocks[bi].num_insns > 0) {
        if (bi > 0) {
          struct WjitSlot *ex = wjit_find(st, rg->blocks[bi].start_pc);
          if (ex->pc == rg->blocks[bi].start_pc && ex->handle > 0 && ex->blk == 0) continue;
        }
        wjit_insert(st, rg->blocks[bi].start_pc, handle, bi);
      }
    }
    free(rg);

    st->hits++;
    if (UNLIKELY(st->stats)) atomic_fetch_add_explicit(&g_wjit_stats.total_hits, 1, memory_order_relaxed);
    int fault;
    if (handle > 0) {
      wjit_fn_t fn = (wjit_fn_t)(uintptr_t)handle;
      fault = fn(m, 0, jit_budget);
    } else {
      fault = wjit_call_js(-(handle + 2), m, 0, jit_budget);
    }
    if (UNLIKELY(fault != 0)) {
      if (UNLIKELY(st->stats)) wjit_record_step_one(m, m->ip, true);
      return 2;
    }
    ran = true;
    if (UNLIKELY(atomic_load_explicit(&m->attention, memory_order_acquire))) break;
    if (UNLIKELY(st->epoch != atomic_load_explicit(&m->system->wjit_epoch, memory_order_acquire))) break;
  }
#ifdef VINE_COOP_THREADS
  if (multi && ran) g_coop_budget = 0;
#endif
  return ran ? 1 : 0;
}

#endif /* __EMSCRIPTEN__ && !VINE_NO_WASM_JIT */
