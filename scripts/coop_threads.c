/*
 * Cooperative user-space thread scheduler for single-threaded Blink builds
 * (-DDISABLE_THREADS -DVINE_COOP_THREADS).
 *
 * Enables multi-threaded x86-64 Linux guests (clone + futex + nanosleep) to
 * run inside a single WebAssembly instance with ZERO -pthread, ZERO
 * SharedArrayBuffer, and ZERO COOP/COEP headers — unlocking plain web pages,
 * Firefox extensions, Chrome MV3 Service Workers, and Cloudflare Workers.
 *
 * When VINE_COOP_STEP=1 is set in the environment, main() loads the guest
 * binary and returns immediately; JS drives execution via _vine_st_step()
 * and can cleanly await async fetch() calls while the guest is paused idle.
 */
#ifdef VINE_COOP_THREADS

#include <errno.h>
#include <limits.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
#ifdef __EMSCRIPTEN__
#include <emscripten.h>
#else
#define EMSCRIPTEN_KEEPALIVE
#endif

#include "blink/assert.h"
#include "blink/atomic.h"
#include "blink/bus.h"
#include "blink/dll.h"
#include "blink/endian.h"
#include "blink/errno.h"
#include "blink/linux.h"
#include "blink/log.h"
#include "blink/machine.h"
#include "blink/macros.h"
#include "blink/signal.h"
#include "blink/syscall.h"
#include "blink/thread.h"
#include "blink/time.h"
#include "blink/timespec.h"
#include "blink/xlat.h"

enum {
  COOP_RUNNABLE = 0,
  COOP_FUTEX    = 1,
  COOP_SLEEP    = 2,
};

static struct Machine *g_coop_cur;
static struct Machine *g_coop_exiting;
static bool g_coop_step_mode;
static bool g_coop_done;
static bool g_coop_debug;
static int g_coop_exitcode;
static u64 g_coop_switches;
int g_coop_budget;
static int g_coop_clamped;
static bool g_coop_main_slept;

static void coop_clamp_budget(int cap) {
  if (g_coop_budget > cap) {
    g_coop_clamped += g_coop_budget - cap;
    g_coop_budget = cap;
  }
}

static void coop_dump_threads(struct System *s, const char *tag) {
  fprintf(stderr, "[coop] %s switches=%llu:", tag, (unsigned long long)g_coop_switches);
  struct Dll *e;
  for (e = dll_first(s->machines); e; e = dll_next(s->machines, e)) {
    struct Machine *t = MACHINE_CONTAINER(e);
    u32 fval = 0;
    if (t->coop_state == COOP_FUTEX) {
      u8 *p = LookupAddress(t, t->coop_futex_addr);
      if (p) fval = (u32)Load32(p);
    }
    fprintf(stderr, " [tid=%d st=%u ip=%#llx faddr=%#llx exp=%u cur=%u dl=%lld]",
            t->tid, t->coop_state, (unsigned long long)t->ip,
            (unsigned long long)t->coop_futex_addr, t->coop_expect, fval,
            (long long)t->coop_deadline_ns);
  }
  fprintf(stderr, "\n");
  fflush(stderr);
}

static i64 coop_now_ns(void) {
  struct timespec ts = GetTime();
  return (i64)ts.tv_sec * 1000000000LL + (i64)ts.tv_nsec;
}

int CoopSpawn(struct Machine *m, u64 flags, u64 stack, u64 ptid, u64 ctid,
              u64 tls, u64 func) {
  int tid;
  unsigned supported, mandatory, ignored;
  u8 *ptid_ptr = 0;
  u8 *ctid_ptr = 0;
  struct Machine *m2;
  (void)func;

  if ((flags & 255) != 0 && (flags & 255) != SIGCHLD_LINUX) {
    return einval();
  }
  flags &= ~255ULL;
  supported = CLONE_THREAD_LINUX | CLONE_VM_LINUX | CLONE_FS_LINUX |
              CLONE_FILES_LINUX | CLONE_SIGHAND_LINUX | CLONE_SETTLS_LINUX |
              CLONE_PARENT_SETTID_LINUX | CLONE_CHILD_CLEARTID_LINUX |
              CLONE_CHILD_SETTID_LINUX | CLONE_SYSVSEM_LINUX;
  mandatory = CLONE_THREAD_LINUX | CLONE_VM_LINUX | CLONE_FS_LINUX |
              CLONE_FILES_LINUX | CLONE_SIGHAND_LINUX;
  ignored = CLONE_DETACHED_LINUX | CLONE_IO_LINUX;
  flags &= ~ignored;
  if (flags & ~supported) return einval();
  if ((flags & mandatory) != mandatory) return einval();

  if (flags & CLONE_PARENT_SETTID_LINUX) {
    if ((ptid & 3) || !IsValidMemory(m, ptid, 4, PROT_READ | PROT_WRITE) ||
        !(ptid_ptr = LookupAddress(m, ptid))) {
      return efault();
    }
  }
  if (flags & CLONE_CHILD_SETTID_LINUX) {
    if ((ctid & 3) || !IsValidMemory(m, ctid, 4, PROT_READ | PROT_WRITE) ||
        !(ctid_ptr = LookupAddress(m, ctid))) {
      return efault();
    }
  }

  m->threaded = true;
  if (!(m2 = NewMachine(m->system, m))) return eagain();
  tid = m2->tid;
  if (flags & CLONE_SETTLS_LINUX) m2->fs.base = tls;
  if (flags & CLONE_CHILD_CLEARTID_LINUX) m2->ctid = ctid;
  if (flags & CLONE_CHILD_SETTID_LINUX) Store32(ctid_ptr, (u32)tid);
  Put64(m2->ax, 0);
  Put64(m2->sp, stack);
  m2->coop_state = COOP_RUNNABLE;
  m2->coop_expect = 0;
  m2->coop_futex_addr = 0;
  m2->coop_deadline_ns = 0;
  if (flags & CLONE_PARENT_SETTID_LINUX) Store32(ptid_ptr, (u32)tid);
  coop_clamp_budget(4);
  if (g_coop_debug) {
    fprintf(stderr, "[coop] spawn tid=%d from tid=%d ip=%#llx sp=%#llx tls=%#llx\n",
            tid, m->tid, (unsigned long long)m2->ip, (unsigned long long)stack, (unsigned long long)tls);
    fflush(stderr);
  }
  return tid;
}

int CoopFutexWake(struct Machine *m, i64 uaddr, u32 count) {
  struct Dll *e;
  u32 woken = 0;
  if (!count) return 0;
  for (e = dll_first(m->system->machines); e;
       e = dll_next(m->system->machines, e)) {
    struct Machine *t = MACHINE_CONTAINER(e);
    if (t->coop_state == COOP_FUTEX && t->coop_futex_addr == uaddr) {
      t->coop_state = COOP_RUNNABLE;
      t->coop_deadline_ns = 0;
      Put64(t->ax, 0);
      if (++woken >= count) break;
    }
  }
  if (woken > 0) coop_clamp_budget(4);
  return (int)woken;
}

int CoopFutexWait(struct Machine *m, i64 uaddr, i32 op, u32 expect,
                  i64 timeout_addr) {
  u8 *mem;
  i64 deadline_ns = 0;
  (void)op;

  if (timeout_addr) {
    const struct timespec_linux *gt =
        (const struct timespec_linux *)SchlepR(m, timeout_addr, sizeof(*gt));
    if (!gt) return -1;
    i64 sec = (i64)Read64(gt->sec);
    i64 nsec = (i64)Read64(gt->nsec);
    if (sec < 0 || nsec < 0 || nsec >= 1000000000LL) return einval();
    if (sec > 31536000LL) sec = 31536000LL;
    deadline_ns = coop_now_ns() + sec * 1000000000LL + nsec;
    if (deadline_ns <= 0) deadline_ns = 1;
  }

  if (!(mem = LookupAddress(m, uaddr))) return -1;
  if (Load32(mem) != expect) return eagain();

  if (m->sigdepth > 0 || IsOrphan(m)) {
    if (deadline_ns > 0) {
      errno = ETIMEDOUT;
      return -1;
    }
    return eagain();
  }

  m->coop_state = COOP_FUTEX;
  m->coop_futex_addr = uaddr;
  m->coop_expect = expect;
  m->coop_deadline_ns = deadline_ns;
  Put64(m->ax, 0);
  m->oplen = 0;
  siglongjmp(m->onhalt, kMachineCoopYield);
}

int CoopSleepNs(struct Machine *m, i64 ns) {
  if (m->sigdepth > 0) return 0;
  i64 dl = coop_now_ns() + (ns > 0 ? ns : 1);
  if (dl <= 0) dl = 1;
  m->coop_state = COOP_SLEEP;
  m->coop_deadline_ns = dl;
  if (g_coop_step_mode && m->tid == m->system->pid) {
    g_coop_main_slept = true;
  }
  Put64(m->ax, 0);
  m->oplen = 0;
  siglongjmp(m->onhalt, kMachineCoopYield);
}

void CoopYield(struct Machine *m) {
  if (m->sigdepth > 0 || IsOrphan(m)) return;
  Put64(m->ax, 0);
  m->oplen = 0;
  siglongjmp(m->onhalt, kMachineCoopYield);
}

static bool coop_has_other_runnable(struct System *s, struct Machine *cur);

bool CoopHasOtherRunnable(struct Machine *m) {
  return coop_has_other_runnable(m->system, m);
}

void CoopPauseYield(struct Machine *m) {
  if (m->sigdepth > 0 || !coop_has_other_runnable(m->system, m)) return;
  m->oplen = 0;
  siglongjmp(m->onhalt, kMachineCoopYield);
}

_Noreturn void CoopThreadExit(struct Machine *m, int rc) {
  if (IsOrphan(m)) {
    SysExitGroup(m, rc);
  }
  if (m->ctid) {
    u8 *p = LookupAddress(m, m->ctid);
    if (p) Store32(p, 0);
    CoopFutexWake(m, m->ctid, INT_MAX);
  }
  g_coop_exiting = m;
  m->oplen = 0;
  siglongjmp(m->onhalt, kMachineCoopYield);
}

void CoopKillOtherThreads(struct System *s) {
  RemoveOtherThreads(s);
}

static bool coop_has_other_runnable(struct System *s, struct Machine *cur) {
  struct Dll *e;
  for (e = dll_first(s->machines); e; e = dll_next(s->machines, e)) {
    struct Machine *t = MACHINE_CONTAINER(e);
    if (t != cur && t->coop_state == COOP_RUNNABLE) return true;
  }
  return false;
}

static struct Machine *coop_pick_next(struct System *s, struct Machine *after,
                                      i64 now, bool wake_sleep) {
  struct Dll *e;
  /* Refresh futex waiters and sleepers */
  for (e = dll_first(s->machines); e; e = dll_next(s->machines, e)) {
    struct Machine *t = MACHINE_CONTAINER(e);
    if (t->coop_state == COOP_FUTEX) {
      u8 *mem = LookupAddress(t, t->coop_futex_addr);
      if (!mem || Load32(mem) != t->coop_expect) {
        t->coop_state = COOP_RUNNABLE;
        t->coop_deadline_ns = 0;
        Put64(t->ax, 0);
      } else if (t->coop_deadline_ns > 0 && now >= t->coop_deadline_ns) {
        t->coop_state = COOP_RUNNABLE;
        t->coop_deadline_ns = 0;
        Put64(t->ax, -ETIMEDOUT_LINUX);
      }
    } else if (t->coop_state == COOP_SLEEP) {
      if (wake_sleep || (t->coop_deadline_ns > 0 && now >= t->coop_deadline_ns)) {
        t->coop_state = COOP_RUNNABLE;
        t->coop_deadline_ns = 0;
        Put64(t->ax, 0);
      }
    }
  }

  /* Round-robin starting strictly after `after` */
  struct Dll *start = 0;
  if (after) {
    start = dll_next(s->machines, &after->elem);
  }
  if (!start) start = dll_first(s->machines);
  if (!start) return 0;

  e = start;
  for (;;) {
    struct Machine *t = MACHINE_CONTAINER(e);
    if (t->coop_state == COOP_RUNNABLE) return t;
    e = dll_next(s->machines, e);
    if (!e) e = dll_first(s->machines);
    if (e == start) break;
  }
  return 0;
}

static int CoopRun(int max_quanta, int wake_sleep) {
  if (g_coop_done) return 2 + (g_coop_exitcode & 0xff);
  if (!g_coop_cur) return -1;

  struct System *volatile s = g_coop_cur->system;
  int volatile remaining = (max_quanta > 0) ? max_quanta : 100000;
  bool volatile allow_wake_sleep = (wake_sleep != 0);
  struct Machine *volatile m = 0;
  bool volatile keep_cur = false;

  for (;;) {
    if (!keep_cur) {
      i64 now = coop_now_ns();
      m = coop_pick_next(s, g_coop_cur, now, allow_wake_sleep);
      allow_wake_sleep = false;
      if (!m) {
        /* Check sleepers / timed futexes */
        bool has_sleep = false;
        struct Machine *earliest_futex = 0;
        i64 min_dl = 0;
        struct Dll *e;
        for (e = dll_first(s->machines); e; e = dll_next(s->machines, e)) {
          struct Machine *t = MACHINE_CONTAINER(e);
          if (t->coop_state == COOP_SLEEP) {
            has_sleep = true;
            if (t->coop_deadline_ns > 0 && (!min_dl || t->coop_deadline_ns < min_dl)) {
              min_dl = t->coop_deadline_ns;
            }
          } else if (t->coop_state == COOP_FUTEX && t->coop_deadline_ns > 0) {
            if (!earliest_futex || t->coop_deadline_ns < earliest_futex->coop_deadline_ns) {
              earliest_futex = t;
            }
            if (!min_dl || t->coop_deadline_ns < min_dl) {
              min_dl = t->coop_deadline_ns;
            }
          }
        }
        if (has_sleep) {
          if (g_coop_step_mode) return 0; /* IDLE: let JS handle RPC/network */
          if (min_dl > now) {
            i64 us = (min_dl - now) / 1000LL;
            if (us > 5000) us = 5000;
            if (us < 100) us = 100;
            usleep((useconds_t)us);
          }
          continue;
        }
        if (earliest_futex) {
          if (earliest_futex->coop_deadline_ns > now) {
            if (g_coop_step_mode) return 0; /* IDLE: let JS event loop / clock advance */
            i64 us = (earliest_futex->coop_deadline_ns - now) / 1000LL;
            if (us > 5000) us = 5000;
            if (us < 100) us = 100;
            usleep((useconds_t)us);
            continue;
          }
          /* Deadline reached: wake earliest timed futex waiter */
          earliest_futex->coop_state = COOP_RUNNABLE;
          earliest_futex->coop_deadline_ns = 0;
          Put64(earliest_futex->ax, -ETIMEDOUT_LINUX);
          m = earliest_futex;
        } else {
          return -1; /* Deadlock: all threads waiting on infinite futex */
        }
      }
    }
    keep_cur = false;
    g_coop_switches++;
    if (g_coop_debug && (g_coop_switches <= 20 || (g_coop_switches & 4095) == 0)) {
      coop_dump_threads(s, "run");
    }

    g_coop_cur = m;
    g_machine = m;
    int volatile slice = coop_has_other_runnable(s, m)
                             ? (remaining < 64 ? remaining : 64)
                             : remaining;
    if (slice < 1) slice = 1;
    g_coop_clamped = 0;
    g_coop_budget = slice;

    int rc = sigsetjmp(m->onhalt, 1);
    if (rc == 0) {
      m->canhalt = true;
      Actor(m);
    }

    m->sysdepth = 0;
    m->sigdepth = 0;
    m->canhalt = false;
    m->nofault = false;
    m->insyscall = false;
    CollectPageLocks(m);
    CollectGarbage(m, 0);

    int used = slice - g_coop_budget - g_coop_clamped;
    if (used < 1) used = 1;
    remaining -= used;

    if (rc == kMachineExitTrap) {
#if defined(__EMSCRIPTEN__) && !defined(VINE_NO_WASM_JIT)
      WasmJitDumpStats();
#endif
      int code = s->exitcode;
      FreeMachine(m);
#if defined(__EMSCRIPTEN__) && !defined(VINE_NO_WASM_JIT)
      WasmJitDumpStats();
      WasmJitShutdown();
#endif
      g_coop_cur = 0;
      g_coop_done = true;
      g_coop_exitcode = code;
      return 2 + (code & 0xff);
    }

    if (rc == kMachineCoopYield) {
      if (g_coop_exiting) {
        struct Machine *ex = g_coop_exiting;
        g_coop_exiting = 0;
        struct Dll *nxt = dll_next(s->machines, &ex->elem);
        if (!nxt) nxt = dll_first(s->machines);
        g_coop_cur = (nxt && MACHINE_CONTAINER(nxt) != ex)
                         ? MACHINE_CONTAINER(nxt)
                         : 0;
        FreeMachine(ex);
        if (!g_coop_cur) {
#if defined(__EMSCRIPTEN__) && !defined(VINE_NO_WASM_JIT)
          WasmJitDumpStats();
          WasmJitShutdown();
#endif
          g_coop_done = true;
          g_coop_exitcode = 0;
          return 2;
        }
      }
      if (g_coop_main_slept) {
        g_coop_main_slept = false;
        return 1; /* Main thread finished RPC/poll and slept: let JS check /rpc/ immediately */
      }
      if (remaining <= 0) return 1;
      continue;
    }

    if (rc == kMachineFatalSystemSignal) {
      HandleFatalSystemSignal(m, &g_siginfo);
    }
    keep_cur = true;
    if (remaining <= 0) return 1;
  }
}

void CoopBlink(struct Machine *m) {
  g_coop_cur = m;
  g_coop_exiting = 0;
  g_coop_done = false;
  g_coop_exitcode = 0;
  g_coop_switches = 0;
  g_coop_main_slept = false;
  const char *dbg = getenv("VINE_COOP_DEBUG");
  g_coop_debug = (dbg && dbg[0] && dbg[0] != '0');
  const char *step = getenv("VINE_COOP_STEP");
  if (step && step[0] && step[0] != '0') {
    g_coop_step_mode = true;
    m->system->trapexit = true;
    return;
  }
  g_coop_step_mode = false;
  m->system->trapexit = true;
  for (;;) {
    int r = CoopRun(1000000, 0);
    if (r >= 2) {
      int code = r - 2;
      if (code != 0) exit(code);
      return;
    }
    if (r < 0) exit(1);
  }
}

EMSCRIPTEN_KEEPALIVE
int vine_st_step(int max_quanta, int wake_sleep) {
  return CoopRun(max_quanta, wake_sleep);
}

EMSCRIPTEN_KEEPALIVE
int vine_st_exit_code(void) {
  return g_coop_done ? g_coop_exitcode : -1;
}

#endif /* VINE_COOP_THREADS */
