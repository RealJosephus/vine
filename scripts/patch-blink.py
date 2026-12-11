"""Patch upstream jart/blink source for PR_SET_SYSCALL_USER_DISPATCH (+ Emscripten/macOS fixes)."""
from __future__ import annotations

import os
import re
import shutil
import sys
from pathlib import Path


def patch_common(root: Path) -> None:
    mh = root / "blink" / "machine.h"
    t = mh.read_text(encoding="utf-8")
    assert "bool traprdtsc;" in t
    if "bool sud_enabled;" not in t:
        t = t.replace(
            "bool traprdtsc;",
            "bool traprdtsc;\n  bool sud_enabled;\n  u64 sud_allow_off;\n  u64 sud_allow_len;\n  i64 sud_sel;",
            1,
        )
        mh.write_text(t, encoding="utf-8")

    sc = root / "blink" / "syscall.c"
    t = sc.read_text(encoding="utf-8")
    if "PR_SET_SYSCALL_USER_DISPATCH" not in t:
        pr_hook = "    case PR_SET_TSC_LINUX:\n      return SysPrctlSetTsc(m, arg2);"
        assert pr_hook in t
        t = t.replace(
            pr_hook,
            pr_hook
            + """
    case 59: /* PR_SET_SYSCALL_USER_DISPATCH */
      if (arg2 == 0) {
        m->sud_enabled = false;
        return 0;
      }
      if (arg2 == 1) {
        m->sud_enabled = true;
        m->sud_allow_off = (u64)arg3;
        m->sud_allow_len = (u64)arg4;
        m->sud_sel = (i64)arg5;
        return 0;
      }
      return einval();""",
            1,
        )
        op_hook = "void OpSyscall(P) {\n  size_t mark;\n  u64 ax, di, si, dx, r0, r8, r9;\n  unassert(!m->nofault);"
        assert op_hook in t
        t = t.replace(
            op_hook,
            op_hook
            + """
  if (m->sud_enabled &&
      (m->ip < m->sud_allow_off ||
       m->ip >= m->sud_allow_off + m->sud_allow_len)) {
    u8 sel = 1;
    if (!m->sud_sel ||
        (CopyFromUserRead(m, &sel, m->sud_sel, 1) == 0 && sel != 0)) {
      DeliverSignal(m, SIGSYS_LINUX, 2);
      return;
    }
  }""",
            1,
        )
        sc.write_text(t, encoding="utf-8")


def patch_native(root: Path) -> None:
    uop = root / "blink" / "uop.c"
    pre, post = uop.read_text(encoding="utf-8").split("#else  /* !X86_INTRINSICS */", 1)
    for bits, ty in ((32, "u32"), (16, "u16"), (8, "u8")):
        for op in ("Sub", "Add", "Adc", "Sbb"):
            old = f"Fast{op}{bits}(struct Machine *m, u64 x, u64 y) {{"
            new = f"Fast{op}{bits}(struct Machine *m, u64 x64, u64 y64) {{\n  {ty} x = x64, y = y64;"
            if old in post:
                post = post.replace(old, new, 1)
    uop.write_text(pre + "#else  /* !X86_INTRINSICS */" + post, encoding="utf-8")


def patch_ripprof(root: Path) -> None:
    """Opt-in guest profiler (VINE_BLINK_RIPPROF=1, build with -DVINE_RIPPROF): histogram of executed guest
    instruction addresses (16-byte buckets) and syscall numbers, dumped to stderr at exit_group."""
    mc = root / "blink" / "machine.c"
    t = mc.read_text(encoding="utf-8")
    marker = "void JitlessDispatch(P) {\n"
    assert marker in t
    if "VineRipProfDump" not in t:
        prof = r'''#ifdef VINE_RIPPROF
#include <stdio.h>
#define RP_N (1u << 22)
static u32 g_rp_hist[RP_N];
static u64 g_rp_last[RP_N];
u64 g_rp_sys[512];
void VineRipProfDump(void) {
  static int done;
  if (__atomic_exchange_n(&done, 1, __ATOMIC_SEQ_CST)) return;
  u64 total = 0;
  for (u32 i = 0; i < RP_N; i++) total += g_rp_hist[i];
  fprintf(stderr, "RIPPROF total=%llu\n", (unsigned long long)total);
  for (int n = 0; n < 150; n++) {
    u32 best = 0, bi = 0;
    for (u32 i = 0; i < RP_N; i++)
      if (g_rp_hist[i] > best) { best = g_rp_hist[i]; bi = i; }
    if (!best) break;
    fprintf(stderr, "RIPPROF bucket %#llx %u\n", (unsigned long long)g_rp_last[bi], best);
    g_rp_hist[bi] = 0;
  }
  for (int n = 0; n < 24; n++) {
    u64 best = 0; int bi = 0;
    for (int i = 0; i < 512; i++)
      if (g_rp_sys[i] > best) { best = g_rp_sys[i]; bi = i; }
    if (!best) break;
    fprintf(stderr, "RIPPROF syscall %d %llu\n", bi, (unsigned long long)best);
    g_rp_sys[bi] = 0;
  }
  fflush(stderr);
}
#endif

'''
        t = t.replace(marker, prof + marker, 1)
        hook = "  COSTLY_STATISTIC(++instructions_dispatched);\n  LoadInstruction(m, GetPc(m));"
        assert hook in t
        t = t.replace(
            hook,
            "#ifdef VINE_RIPPROF\n"
            "  { u64 rp_ip = GetPc(m); u32 rp_k = (u32)(rp_ip >> 4) & (RP_N - 1);\n"
            "    g_rp_hist[rp_k]++; g_rp_last[rp_k] = rp_ip; }\n"
            "#endif\n" + hook,
            1,
        )
        mc.write_text(t, encoding="utf-8")
    sc = root / "blink" / "syscall.c"
    t = sc.read_text(encoding="utf-8")
    if "VineRipProfDump" not in t:
        old = "_Noreturn void SysExitGroup(struct Machine *m, int rc) {\n"
        assert old in t
        t = t.replace(
            old,
            "#ifdef VINE_RIPPROF\nextern void VineRipProfDump(void);\nextern u64 g_rp_sys[512];\n#endif\n" + old
            + "#ifdef VINE_RIPPROF\n  VineRipProfDump();\n#endif\n",
            1,
        )
        hook = "void OpSyscall(P) {\n  size_t mark;\n  u64 ax, di, si, dx, r0, r8, r9;\n  unassert(!m->nofault);\n"
        assert hook in t
        t = t.replace(hook, hook + "#ifdef VINE_RIPPROF\n  g_rp_sys[Get64(m->ax) & 511]++;\n#endif\n", 1)
        sc.write_text(t, encoding="utf-8")


def patch_wasm_fast(root: Path, entries: int) -> None:
    """Fast-path optimizations for Wasm32 Blink (no dynamic Wasm needed; helps browsers, extensions,
    Node.js, and serverless runtimes alike):
      1. Enable CAN_64BIT on wasm32 (native i64.atomic.*) while keeping NOLINEAR and no HAVE_SKEW,
         removing LockBus/UnlockBus and LoadPte32_ mutexes from every 64-bit load/store/PTE walk.
      2. Cache host page pointer inside struct MachineTlb (256 entries) so TLB hits skip FindHostPage
         and its two seq_cst atomic loads.
      3. Cache guest pc + decoded handler pointer in OpCache for read-only code pages and run a
         64-instruction burst loop in Actor() to avoid per-instruction atomic attention loads,
         IsOpcodeEqual(), and GetOpForRde() table lookups (syscalls & RWX pages stay on slow path).
      4. Fast register paths in OpAluw/AluEvqp/OpMovGvqpEvqp and (unless -DVINE_STRICT_BUS) plain
         non-atomic Read*/Write* for non-LOCK Load*/Store* in bus.c so normal guest stores do not
         emit seq_cst XCHG/STLR barriers on every instruction."""
    # 1. CAN_64BIT on wasm32 + NOLINEAR + no HAVE_SKEW
    bh = root / "blink" / "builtin.h"
    t = bh.read_text(encoding="utf-8")
    if "defined(__wasm__)" not in t:
        t = t.replace("#elif LONG_BIT >= 64\n", "#elif LONG_BIT >= 64 || defined(__wasm__)\n", 1)
        t = t.replace("#define HAVE_INT128\n", "#ifndef HAVE_INT128\n#define HAVE_INT128\n#endif\n", 1)
        bh.write_text(t, encoding="utf-8")

    th = root / "blink" / "tunables.h"
    t = th.read_text(encoding="utf-8")
    if "!defined(__wasm__)" not in t:
        old = "#if CAN_64BIT\n"
        assert old in t
        t = t.replace(old, "#if CAN_64BIT && !defined(NOLINEAR) && !defined(__wasm__)\n", 1)
        th.write_text(t, encoding="utf-8")

    # 2 & 3. MachineTlb (with cached host pointer, 256 entries) + OpCache fast pc/op arrays
    mh = root / "blink" / "machine.h"
    t = mh.read_text(encoding="utf-8")
    if "defined(__wasm__)" not in t:
        old = "#if defined(NOLINEAR) || defined(__SANITIZE_THREAD__)"
        assert old in t
        t = t.replace(old, "#if defined(NOLINEAR) || defined(__wasm__) || defined(__SANITIZE_THREAD__)", 1)
    if "u8 *host;" not in t:
        old_tlb = "struct MachineTlb {\n  i64 page;\n  u64 entry;\n};"
        assert old_tlb in t
        t = t.replace(
            old_tlb,
            "struct MachineTlb {\n"
            "  i64 page;\n"
            "  u64 entry;\n"
            "  u8 *host;\n"
            "  u32 addend;\n"
            "  u64 tag;\n"
            "};",
            1,
        )
    t, n = re.subn(r"struct MachineTlb tlb\[\d+\];", "struct MachineTlb tlb[8192];", t)
    assert n == 1
    if "wjit_epoch;" not in t:
        old_sys = "  _Atomic(bool) killer;"
        assert old_sys in t
        t = t.replace(old_sys, "  _Atomic(bool) killer;\n  _Atomic(u32) wjit_epoch;", 1)
    if "WasmJitTryRun(" not in t:
        old_rst = "void ResetTlb(struct Machine *);"
        assert old_rst in t
        t = t.replace(
            old_rst,
            old_rst + "\nint WasmJitTryRun(struct Machine *);\nvoid WasmJitDumpStats(void);\nvoid WasmJitShutdown(void);",
            1,
        )
    if "icache_pc[" not in t:
        old_ic = f"u64 icache[{entries}][kInstructionBytes / 8];"
        assert old_ic in t
        t = t.replace(
            old_ic,
            f"bool code_ro;\n  {old_ic}\n  u64 icache_pc[{entries}];\n  nexgen32e_f icache_op[{entries}];",
            1,
        )
    mh.write_text(t, encoding="utf-8")

    # Cached TLB host pointer in memory.c
    mem = root / "blink" / "memory.c"
    t = mem.read_text(encoding="utf-8")
    if "m->tlb[tlbkey].host =" not in t:
        old_fill = "  m->tlb[tlbkey].page = page;\n  m->tlb[tlbkey].entry = entry;\n  return entry;"
        assert old_fill in t
        t = t.replace(
            old_fill,
            "  {\n"
            "    u8 *h = GetPageAddress(m->system, entry, false);\n"
            "    u64 tag = 0;\n"
            "    if (h && ((entry & (PAGE_V | PAGE_U)) == (PAGE_V | PAGE_U))) {\n"
            "      tag = (u64)page | ((entry & PAGE_RW) ? 3ULL : 1ULL);\n"
            "    }\n"
            "    m->tlb[tlbkey].page = page;\n"
            "    m->tlb[tlbkey].entry = entry;\n"
            "    m->tlb[tlbkey].host = h;\n"
            "    m->tlb[tlbkey].addend = h ? ((u32)(uintptr_t)h - (u32)page) : 0;\n"
            "    m->tlb[tlbkey].tag = tag;\n"
            "  }\n"
            "  return entry;",
            1,
        )
        old_lu = (
            "u8 *LookupAddress2(struct Machine *m, i64 virt, u64 mask, u64 need) {\n"
            "  u8 *host;\n"
            "  u64 entry;\n"
            "  m->faultwrite = !!(need & PAGE_RW);"
        )
        assert old_lu in t
        t = t.replace(
            old_lu,
            old_lu
            + "\n"
            "  if (LIKELY(!m->metal)) {\n"
            "    u64 page = virt & -4096;\n"
            "    if (UNLIKELY(atomic_load_explicit(&m->invalidated, memory_order_acquire))) {\n"
            "      ResetTlb(m);\n"
            "      atomic_store_explicit(&m->invalidated, false, memory_order_relaxed);\n"
            "    }\n"
            "    long tlbkey = (page >> 12) & (ARRAYLEN(m->tlb) - 1);\n"
            "    if (LIKELY(m->tlb[tlbkey].page == page &&\n"
            "               ((entry = m->tlb[tlbkey].entry) & PAGE_V))) {\n"
            "      if (LIKELY((entry & mask) == need)) {\n"
            "        if (LIKELY((host = m->tlb[tlbkey].host) != 0))\n"
            "          return host + (virt & 4095);\n"
            "      } else {\n"
            "        m->segvcode = SEGV_ACCERR_LINUX;\n"
            "        return (u8 *)efault0();\n"
            "      }\n"
            "    }\n"
            "  }",
            1,
        )
        mem.write_text(t, encoding="utf-8")

    # ResetTlb / ResetInstructionCache
    rc_file = root / "blink" / "reset.c"
    t = rc_file.read_text(encoding="utf-8")
    if "icache_pc" not in t:
        old_rt = "  m->opcache->codevirt = 0;\n  m->opcache->codehost = 0;\n}"
        assert t.count(old_rt) == 2
        t = t.replace(
            old_rt,
            "  m->opcache->codevirt = 0;\n  m->opcache->codehost = 0;\n  m->opcache->code_ro = false;\n}",
            1,
        )
        old_ri = "  memset(m->opcache->icache, 0, sizeof(m->opcache->icache));"
        assert old_ri in t
        t = t.replace(
            old_ri,
            old_ri + "\n  memset(m->opcache->icache_pc, 0, sizeof(m->opcache->icache_pc));\n  m->opcache->code_ro = false;",
            1,
        )
        rc_file.write_text(t, encoding="utf-8")

    # InvalidateSystem: flush current thread synchronously and wake other threads via m->attention;
    # only bump wjit_epoch and flush icache when executable code actually changed (icache == true).
    mm = root / "blink" / "memorymalloc.c"
    t = mm.read_text(encoding="utf-8")
    old_pv = "if (!(pt & PAGE_XD) && (pt2 & PAGE_XD) && !(pt & PAGE_RSRV)) {"
    if old_pv in t:
        t = t.replace(
            old_pv,
            "if (!(pt & PAGE_XD) && !(pt & PAGE_RSRV) &&\n"
            "              ((pt2 & PAGE_XD) || (!(pt & PAGE_RW) && (pt2 & PAGE_RW)))) {",
            1,
        )
    old_inv = (
        "      if (tlb) {\n"
        "        atomic_store_explicit(&m->invalidated, true, memory_order_release);\n"
        "      }\n"
        "      if (icache) {\n"
        "        atomic_store_explicit(&m->opcache->invalidated, true,\n"
        "                              memory_order_release);\n"
        "      }"
    )
    if old_inv in t:
        t = t.replace(
            "  if (tlb || icache) {\n    LOCK(&s->machines_lock);",
            "  if (tlb || icache) {\n    if (icache) atomic_fetch_add_explicit(&s->wjit_epoch, 1, memory_order_release);\n    LOCK(&s->machines_lock);",
            1,
        )
        t = t.replace(
            old_inv,
            "      if (m == g_machine) {\n"
            "        if (tlb) ResetTlb(m);\n"
            "        if (icache) ResetInstructionCache(m);\n"
            "      } else {\n"
            "        if (tlb) atomic_store_explicit(&m->invalidated, true, memory_order_release);\n"
            "        if (icache) atomic_store_explicit(&m->opcache->invalidated, true, memory_order_release);\n"
            "        atomic_store_explicit(&m->attention, true, memory_order_release);\n"
            "      }",
            1,
        )
        mm.write_text(t, encoding="utf-8")

    # CheckForSignals: apply deferred TLB/icache invalidation before clearing m->attention
    sig = root / "blink" / "signal.c"
    t = sig.read_text(encoding="utf-8")
    if "ResetInstructionCache(m);" not in t:
        old_cfs = "void CheckForSignals(struct Machine *m) {\n  int sig;"
        assert old_cfs in t
        t = t.replace(
            old_cfs,
            old_cfs
            + "\n"
            "  if (atomic_load_explicit(&m->invalidated, memory_order_acquire)) {\n"
            "    ResetTlb(m);\n"
            "    atomic_store_explicit(&m->invalidated, false, memory_order_relaxed);\n"
            "  }\n"
            "  if (atomic_load_explicit(&m->opcache->invalidated, memory_order_acquire)) {\n"
            "    ResetInstructionCache(m);\n"
            "    atomic_store_explicit(&m->opcache->invalidated, false, memory_order_relaxed);\n"
            "  }",
            1,
        )
        sig.write_text(t, encoding="utf-8")

    # LoadInstruction2: track code_ro and populate icache_pc + icache_op
    inst = root / "blink" / "instruction.c"
    t = inst.read_text(encoding="utf-8")
    if "icache_pc" not in t:
        t = t.replace('#include "blink/x86.h"\n', '#include "blink/likely.h"\n#include "blink/syscall.h"\n#include "blink/x86.h"\n', 1)
        old_li = (
            "  if ((pc & 4095) + 15 <= 4096) {\n"
            "    if (pc - (pc & 4095) == m->opcache->codevirt && m->opcache->codehost) {\n"
            "      addr = m->opcache->codehost + (pc & 4095);\n"
            "    } else if ((page = LookupAddress2(m, pc - (pc & 4095), PAGE_XD, 0))) {\n"
            "      m->opcache->codevirt = pc - (pc & 4095);\n"
            "      m->opcache->codehost = page;\n"
            "      addr = page + (pc & 4095);\n"
            "    } else {\n"
            "      return kMachineSegmentationFault;\n"
            "    }\n"
            "    if (IsOpcodeEqual(m->xedd, addr)) {\n"
            "      STATISTIC(++instructions_cached);\n"
            "      return 0;\n"
            "    } else {\n"
            "      return ReadInstruction(m, addr, 15);\n"
            "    }\n"
            "  } else {\n"
            "    return LoadInstructionSlow(m, pc);\n"
            "  }"
        )
        assert old_li in t
        new_li = (
            "  if ((pc & 4095) + 15 <= 4096) {\n"
            "    u64 vpage = pc - (pc & 4095);\n"
            "    if (vpage == m->opcache->codevirt && m->opcache->codehost) {\n"
            "      addr = m->opcache->codehost + (pc & 4095);\n"
            "    } else {\n"
            "      if (LIKELY(!m->metal && m->mode.omode == XED_MODE_LONG)) {\n"
            "        m->faultwrite = false;\n"
            "        u64 entry = FindPageTableEntry(m, vpage);\n"
            "        if (!entry) return kMachineSegmentationFault;\n"
            "        if ((entry & PAGE_XD) != 0) {\n"
            "          m->segvcode = SEGV_ACCERR_LINUX;\n"
            "          return kMachineSegmentationFault;\n"
            "        }\n"
            "        if (!(page = GetPageAddress(m->system, entry, false))) {\n"
            "          m->segvcode = SEGV_MAPERR_LINUX;\n"
            "          return kMachineSegmentationFault;\n"
            "        }\n"
            "        m->opcache->code_ro = !(entry & PAGE_RW);\n"
            "      } else {\n"
            "        if (!(page = LookupAddress2(m, vpage, PAGE_XD, 0)))\n"
            "          return kMachineSegmentationFault;\n"
            "        m->opcache->code_ro = false;\n"
            "      }\n"
            "      m->opcache->codevirt = vpage;\n"
            "      m->opcache->codehost = page;\n"
            "      addr = page + (pc & 4095);\n"
            "    }\n"
            "    int rc;\n"
            "    if (IsOpcodeEqual(m->xedd, addr)) {\n"
            "      STATISTIC(++instructions_cached);\n"
            "      rc = 0;\n"
            "    } else {\n"
            "      m->opcache->icache_pc[key] = 0;\n"
            "      rc = ReadInstruction(m, addr, 15);\n"
            "    }\n"
            "    if (rc == 0) {\n"
            "      nexgen32e_f op = GetOpForRde(m->xedd->op.rde);\n"
            "      m->opcache->icache_op[key] = op;\n"
            "      m->opcache->icache_pc[key] =\n"
            "          (m->opcache->code_ro && m->mode.omode == XED_MODE_LONG && op != OpSyscall)\n"
            "              ? pc : 0;\n"
            "    }\n"
            "    return rc;\n"
            "  } else {\n"
            "    m->opcache->icache_pc[key] = 0;\n"
            "    return LoadInstructionSlow(m, pc);\n"
            "  }"
        )
        t = t.replace(old_li, new_li, 1)
        inst.write_text(t, encoding="utf-8")

    # Actor() fast burst loop + OpMovGvqpEvqp register fast path
    mc = root / "blink" / "machine.c"
    t = mc.read_text(encoding="utf-8")
    if "icache_pc[key] == pc" not in t:
        old_act = (
            "    if (!atomic_load_explicit(&m->attention, memory_order_acquire)) {\n"
            "      ExecuteInstruction(m);\n"
            "    } else {\n"
            "      CheckForSignals(m);\n"
            "    }"
        )
        assert old_act in t
        new_act = (
            "#if !defined(HAVE_JIT) && !defined(VINE_RIPPROF)\n"
            "    if (UNLIKELY(atomic_load_explicit(&m->attention, memory_order_acquire))) {\n"
            "      CheckForSignals(m);\n"
            "      continue;\n"
            "    }\n"
            "    if (LIKELY(m->mode.omode == XED_MODE_LONG)) {\n"
            "#if defined(__EMSCRIPTEN__) && !defined(VINE_NO_WASM_JIT)\n"
            "      int wjr = WasmJitTryRun(m);\n"
            "      if (wjr == 1) continue;\n"
            "      int burst = (wjr == 2) ? 1 : 64;\n"
            "#else\n"
            "      int burst = 64;\n"
            "#endif\n"
            "      for (; burst--;) {\n"
            "        u64 pc = m->ip;\n"
            "        unsigned key = (unsigned)pc & (ARRAYLEN(m->opcache->icache) - 1);\n"
            "        if (LIKELY(pc && m->opcache->icache_pc[key] == pc)) {\n"
            "          struct XedDecodedInst *x = (struct XedDecodedInst *)m->opcache->icache[key];\n"
            "          u64 rde = x->op.rde;\n"
            "          u8 oplen = Oplength(rde);\n"
            "          m->xedd = x;\n"
            "          m->oplen = oplen;\n"
            "          m->ip = pc + oplen;\n"
            "          m->opcache->icache_op[key](m, rde, x->op.disp, x->op.uimm0);\n"
            "          if (UNLIKELY(m->stashaddr)) CommitStash(m);\n"
            "          m->oplen = 0;\n"
            "        } else {\n"
            "          JitlessDispatch(DISPATCH_NOTHING);\n"
            "          break;\n"
            "        }\n"
            "      }\n"
            "    } else {\n"
            "      JitlessDispatch(DISPATCH_NOTHING);\n"
            "    }\n"
            "#else\n"
            + old_act
            + "\n#endif"
        )
        t = t.replace(old_act, new_act, 1)
        old_mov = (
            "static void OpMovGvqpEvqp(P) {\n"
            "  WriteRegister(rde, RegRexrReg(m, rde),\n"
            "                ReadMemory(rde, GetModrmRegisterWordPointerReadOszRexw(A)));"
        )
        assert old_mov in t
        new_mov = (
            "static void OpMovGvqpEvqp(P) {\n"
            "  u64 v = IsModrmRegister(rde)\n"
            "              ? ReadRegister(rde, RegRexbRm(m, rde))\n"
            "              : ReadMemory(rde, GetModrmRegisterWordPointerReadOszRexw(A));\n"
            "  WriteRegister(rde, RegRexrReg(m, rde), v);"
        )
        t = t.replace(old_mov, new_mov, 1)
        mc.write_text(t, encoding="utf-8")

    # Fast register paths in alu2.c and alu1.c (avoids atomic Load*/Store* on guest registers even under VINE_STRICT_BUS)
    a2 = root / "blink" / "alu2.c"
    t = a2.read_text(encoding="utf-8")
    old_a2 = "  t = (Opcode(rde) & 070) >> 3;\n  f = kAlu[t][RegLog2(rde)];\n  if (Rexw(rde)) {"
    if old_a2 in t and "/* reg fast */" not in t:
        t = t.replace(
            old_a2,
            "  t = (Opcode(rde) & 070) >> 3;\n"
            "  f = kAlu[t][RegLog2(rde)];\n"
            "  if (IsModrmRegister(rde)) { /* reg fast */\n"
            "    p = RegRexbRm(m, rde);\n"
            "    if (Rexw(rde)) Put64(p, f(m, Get64(p), Get64(q)));\n"
            "    else if (!Osz(rde)) Put64(p, (u32)f(m, Get32(p), Get32(q)));\n"
            "    else Put16(p, f(m, Get16(p), Get16(q)));\n"
            "    return;\n"
            "  }\n"
            "  if (Rexw(rde)) {",
            1,
        )
        a2.write_text(t, encoding="utf-8")

    a1 = root / "blink" / "alu1.c"
    t = a1.read_text(encoding="utf-8")
    old_a1 = "  f = ops[WordLog2(rde)];\n  if (Rexw(rde)) {"
    if old_a1 in t and "/* reg fast */" not in t:
        t = t.replace(
            old_a1,
            "  f = ops[WordLog2(rde)];\n"
            "  if (IsModrmRegister(rde)) { /* reg fast */\n"
            "    p = RegRexbRm(m, rde);\n"
            "    if (Rexw(rde)) Put64(p, f(m, Get64(p), 0));\n"
            "    else if (!Osz(rde)) Put64(p, (u32)f(m, Get32(p), 0));\n"
            "    else Put16(p, f(m, Get16(p), 0));\n"
            "    return;\n"
            "  }\n"
            "  if (Rexw(rde)) {",
            1,
        )
        a1.write_text(t, encoding="utf-8")

    # 4. Hide AVX/AVX2/FMA/BMI2/ADX from guest CPUID & XGETBV on Emscripten JIT builds so
    # CPUID-dispatched libraries take 100% JIT-compiled SSE2/SSE4.2/GPR paths instead of
    # falling back to Blink's VEX interpreter (which stays intact as a safe fallback).
    cpuid = root / "blink" / "cpuid.c"
    t = cpuid.read_text(encoding="utf-8")
    if "VINE_NO_WASM_JIT" not in t:
        old_c1 = "#ifndef DISABLE_AVX\n      cx |= 1 << 28;  // avx\n      cx |= 1 << 12;  // fma\n#endif"
        assert old_c1 in t
        t = t.replace(old_c1, "#if !defined(DISABLE_AVX) && (!defined(__EMSCRIPTEN__) || defined(VINE_NO_WASM_JIT))\n      cx |= 1 << 28;  // avx\n      cx |= 1 << 12;  // fma\n#endif", 1)
        old_c7a = "#ifndef DISABLE_AVX\n          bx |= 1 << 5;  // avx2\n#endif"
        assert old_c7a in t
        t = t.replace(old_c7a, "#if !defined(DISABLE_AVX) && (!defined(__EMSCRIPTEN__) || defined(VINE_NO_WASM_JIT))\n          bx |= 1 << 5;  // avx2\n#endif", 1)
        old_c7b = "#ifndef DISABLE_AVX\n#ifndef DISABLE_BMI2\n          bx |= 1 << 8;   // bmi2\n          bx |= 1 << 19;  // adx\n#endif\n#endif"
        assert old_c7b in t
        t = t.replace(old_c7b, "#if !defined(DISABLE_AVX) && !defined(DISABLE_BMI2) && (!defined(__EMSCRIPTEN__) || defined(VINE_NO_WASM_JIT))\n          bx |= 1 << 8;   // bmi2\n          bx |= 1 << 19;  // adx\n#endif", 1)
        old_cd = "          ax = 7;    // x87, sse, and avx state are supported\n          bx = 832;  // size of xsave area for enabled components\n          cx = 832;  // size of xsave area for all components"
        assert old_cd in t
        t = t.replace(
            old_cd,
            "#if defined(__EMSCRIPTEN__) && !defined(VINE_NO_WASM_JIT)\n"
            "          ax = 3;    // x87 and sse state\n"
            "          bx = 576;\n"
            "          cx = 576;\n"
            "#else\n"
            + old_cd
            + "\n#endif",
            1,
        )
        cpuid.write_text(t, encoding="utf-8")

    op101 = root / "blink" / "op101.c"
    t = op101.read_text(encoding="utf-8")
    if "VINE_NO_WASM_JIT" not in t:
        old_xg = "  Put64(m->ax, 7);  // xcr0: x87, sse, and avx state are enabled"
        assert old_xg in t
        t = t.replace(
            old_xg,
            "#if defined(__EMSCRIPTEN__) && !defined(VINE_NO_WASM_JIT)\n"
            "  Put64(m->ax, 3);  // xcr0: x87 and sse state\n"
            "#else\n"
            + old_xg
            + "\n#endif",
            1,
        )
        op101.write_text(t, encoding="utf-8")

    # 5. Install dynamic x86-64 -> WebAssembly JIT backend
    jit_src = Path(__file__).resolve().parent / "wasm_jit.c"
    if jit_src.exists():
        shutil.copyfile(jit_src, root / "blink" / "wasm_jit.c")


def patch_coop_threads(root: Path) -> None:
    """Install cooperative single-threaded scheduler (active only when built with -DVINE_COOP_THREADS)."""
    coop_src = Path(__file__).resolve().parent / "coop_threads.c"
    if not coop_src.exists():
        return
    shutil.copyfile(coop_src, root / "blink" / "coop_threads.c")

    # 1. machine.h: kMachineCoopYield, per-machine coop fields, declarations
    mh = root / "blink" / "machine.h"
    t = mh.read_text(encoding="utf-8")
    if "kMachineCoopYield" not in t:
        old_sig = "#define kMachineFatalSystemSignal    -11"
        assert old_sig in t
        t = t.replace(old_sig, old_sig + "\n#define kMachineCoopYield            -12", 1)
        old_tid = "  int tid;"
        assert old_tid in t
        t = t.replace(
            old_tid,
            old_tid
            + "\n#ifdef VINE_COOP_THREADS\n"
            "  u8 coop_state;\n"
            "  u32 coop_expect;\n"
            "  i64 coop_futex_addr;\n"
            "  i64 coop_deadline_ns;\n"
            "#endif",
            1,
        )
        old_decl = "void WasmJitDumpStats(void);"
        assert old_decl in t
        t = t.replace(
            old_decl,
            old_decl
            + "\n#ifdef VINE_COOP_THREADS\n"
            "extern int g_coop_budget;\n"
            "int CoopSpawn(struct Machine *, u64, u64, u64, u64, u64, u64);\n"
            "int CoopFutexWait(struct Machine *, i64, i32, u32, i64);\n"
            "int CoopFutexWake(struct Machine *, i64, u32);\n"
            "int CoopSleepNs(struct Machine *, i64);\n"
            "void CoopYield(struct Machine *);\n"
            "bool CoopHasOtherRunnable(struct Machine *);\n"
            "void CoopPauseYield(struct Machine *);\n"
            "_Noreturn void CoopThreadExit(struct Machine *, int);\n"
            "void CoopKillOtherThreads(struct System *);\n"
            "void CoopBlink(struct Machine *);\n"
            "#endif",
            1,
        )
        mh.write_text(t, encoding="utf-8")

    # 2. machine.c: quantum check inside Actor()
    mc = root / "blink" / "machine.c"
    t = mc.read_text(encoding="utf-8")
    if "g_coop_budget" not in t:
        old_loop = "  for (g_machine = mm, m = mm;;) {"
        assert old_loop in t
        t = t.replace(
            old_loop,
            old_loop
            + "\n#ifdef VINE_COOP_THREADS\n"
            "    if (UNLIKELY(g_coop_budget <= 0)) {\n"
            "      siglongjmp(m->onhalt, kMachineCoopYield);\n"
            "    }\n"
            "    g_coop_budget--;\n"
            "#endif",
            1,
        )
        mc.write_text(t, encoding="utf-8")

    # 3. blink.c: call CoopBlink(m) in Exec()
    bc = root / "blink" / "blink.c"
    t = bc.read_text(encoding="utf-8")
    if "CoopBlink(" not in t:
        old_exec = "  Blink(m);\n}"
        assert old_exec in t
        t = t.replace(
            old_exec,
            "#ifdef VINE_COOP_THREADS\n"
            "  CoopBlink(m);\n"
            "  return 0;\n"
            "#else\n"
            "  Blink(m);\n"
            "#endif\n}",
            1,
        )
        bc.write_text(t, encoding="utf-8")

    # 4. memorymalloc.c: enable RemoveOtherThreads & KillOtherThreads under VINE_COOP_THREADS
    mm = root / "blink" / "memorymalloc.c"
    t = mm.read_text(encoding="utf-8")
    if "CoopKillOtherThreads" not in t and "VINE_COOP_THREADS" not in t:
        old_kot = "void KillOtherThreads(struct System *s) {\n#ifdef HAVE_THREADS"
        assert old_kot in t
        t = t.replace(
            old_kot,
            "void KillOtherThreads(struct System *s) {\n"
            "#ifdef VINE_COOP_THREADS\n"
            "  RemoveOtherThreads(s);\n"
            "#elif defined(HAVE_THREADS)",
            1,
        )
        old_rot = "void RemoveOtherThreads(struct System *s) {\n#ifdef HAVE_THREADS"
        assert old_rot in t
        t = t.replace(
            old_rot,
            "void RemoveOtherThreads(struct System *s) {\n#if defined(HAVE_THREADS) || defined(VINE_COOP_THREADS)",
            1,
        )
        mm.write_text(t, encoding="utf-8")

    # 5. syscall.c: hook clone, futex, exit, nanosleep, clock_nanosleep, sched_yield, tkill/tgkill
    sc = root / "blink" / "syscall.c"
    t = sc.read_text(encoding="utf-8")
    if "CoopFutexWake(" not in t:
        old_fw = "static int SysFutexWake(struct Machine *m, i64 uaddr, u32 count) {\n  int rc;"
        assert old_fw in t
        t = t.replace(
            old_fw,
            "static int SysFutexWake(struct Machine *m, i64 uaddr, u32 count) {\n"
            "#ifdef VINE_COOP_THREADS\n"
            "  return CoopFutexWake(m, uaddr, count);\n"
            "#endif\n"
            "  int rc;",
            1,
        )
        old_ctid = "static void ClearChildTid(struct Machine *m) {\n#if defined(HAVE_FORK) || defined(HAVE_THREADS)"
        assert old_ctid in t
        t = t.replace(
            old_ctid,
            "static void ClearChildTid(struct Machine *m) {\n#if defined(HAVE_FORK) || defined(HAVE_THREADS) || defined(VINE_COOP_THREADS)",
            1,
        )
        old_exit = "_Noreturn void SysExit(struct Machine *m, int rc) {\n#ifdef HAVE_THREADS"
        assert old_exit in t
        t = t.replace(
            old_exit,
            "_Noreturn void SysExit(struct Machine *m, int rc) {\n"
            "#ifdef VINE_COOP_THREADS\n"
            "  CoopThreadExit(m, rc);\n"
            "#elif defined(HAVE_THREADS)",
            1,
        )
        old_clone = "#ifdef HAVE_THREADS\n  return SysSpawn(m, flags, stack, ptid, ctid, tls, func);"
        assert old_clone in t
        t = t.replace(
            old_clone,
            "#ifdef VINE_COOP_THREADS\n"
            "  return CoopSpawn(m, flags, stack, ptid, ctid, tls, func);\n"
            "#elif defined(HAVE_THREADS)\n"
            "  return SysSpawn(m, flags, stack, ptid, ctid, tls, func);",
            1,
        )
        old_fwait = "static int SysFutexWait(struct Machine *m,  //\n                        i64 uaddr,          //\n                        i32 op,             //\n                        u32 expect,         //\n                        i64 timeout_addr) {"
        assert old_fwait in t
        t = t.replace(
            old_fwait,
            old_fwait
            + "\n#ifdef VINE_COOP_THREADS\n"
            "  return CoopFutexWait(m, uaddr, op, expect, timeout_addr);\n"
            "#endif",
            1,
        )
        old_ns = "  if (!(0 <= ts.tv_nsec && ts.tv_nsec < 1000000000))\n    return einval();\n  deadline = AddTime(now, ts);"
        assert old_ns in t
        t = t.replace(
            old_ns,
            "  if (!(0 <= ts.tv_nsec && ts.tv_nsec < 1000000000))\n"
            "    return einval();\n"
            "#ifdef VINE_COOP_THREADS\n"
            "  return CoopSleepNs(m, (i64)ts.tv_sec * 1000000000LL + (i64)ts.tv_nsec);\n"
            "#endif\n"
            "  deadline = AddTime(now, ts);",
            1,
        )
        old_cns = "  req.tv_sec = Read64(gtimespec.sec);\n  req.tv_nsec = Read64(gtimespec.nsec);\nTryAgain:"
        assert old_cns in t
        t = t.replace(
            old_cns,
            "  req.tv_sec = Read64(gtimespec.sec);\n"
            "  req.tv_nsec = Read64(gtimespec.nsec);\n"
            "#ifdef VINE_COOP_THREADS\n"
            "  if (req.tv_sec < 0 || req.tv_nsec < 0 || req.tv_nsec >= 1000000000L)\n"
            "    return einval();\n"
            "  if (!(flags & TIMER_ABSTIME_LINUX)) {\n"
            "    return CoopSleepNs(m, (i64)req.tv_sec * 1000000000LL + (i64)req.tv_nsec);\n"
            "  } else {\n"
            "    struct timespec cnow;\n"
            "    if (!clock_gettime(sysclock, &cnow) && CompareTime(cnow, req) < 0) {\n"
            "      struct timespec diff = SubtractTime(req, cnow);\n"
            "      return CoopSleepNs(m, (i64)diff.tv_sec * 1000000000LL + (i64)diff.tv_nsec);\n"
            "    }\n"
            "    return 0;\n"
            "  }\n"
            "#endif\n"
            "TryAgain:",
            1,
        )
        old_sy = "static int SysSchedYield(struct Machine *m) {\n#ifdef HAVE_SCHED_YIELD"
        assert old_sy in t
        t = t.replace(
            old_sy,
            "static int SysSchedYield(struct Machine *m) {\n"
            "#ifdef VINE_COOP_THREADS\n"
            "  CoopYield(m);\n"
            "  return 0;\n"
            "#elif defined(HAVE_SCHED_YIELD)",
            1,
        )
        old_tk = "static int SysTkill(struct Machine *m, int tid, int sig) {\n#if defined(HAVE_FORK) || defined(HAVE_THREADS)"
        assert old_tk in t
        t = t.replace(
            old_tk,
            "static int SysTkill(struct Machine *m, int tid, int sig) {\n#if defined(HAVE_FORK) || defined(HAVE_THREADS) || defined(VINE_COOP_THREADS)",
            1,
        )
        old_tkl = "  err = 0;\n  found = 0;\n#ifndef DISABLE_THREADS"
        assert old_tkl in t
        t = t.replace(
            old_tkl,
            "  err = 0;\n  found = 0;\n#if !defined(DISABLE_THREADS) || defined(VINE_COOP_THREADS)",
            1,
        )
        old_tkp = "          err = m2->hasthread ? pthread_kill(m2->thread, SIGSYS) : 0;\n        } else {\n          err = m2->hasthread ? pthread_kill(m2->thread, 0) : 0;"
        assert old_tkp in t
        t = t.replace(
            old_tkp,
            "#ifdef VINE_COOP_THREADS\n"
            "          err = 0;\n"
            "        } else {\n"
            "          err = 0;\n"
            "#else\n"
            "          err = m2->hasthread ? pthread_kill(m2->thread, SIGSYS) : 0;\n"
            "        } else {\n"
            "          err = m2->hasthread ? pthread_kill(m2->thread, 0) : 0;\n"
            "#endif",
            1,
        )
        old_tgk = "  if (pid != m->system->pid)\n    return eperm();\n#ifdef HAVE_THREADS"
        assert old_tgk in t
        t = t.replace(
            old_tgk,
            "  if (pid != m->system->pid)\n    return eperm();\n#if defined(HAVE_THREADS) || defined(VINE_COOP_THREADS)",
            1,
        )
        old_disp = "#ifdef HAVE_THREADS\n    SYSCALL(6, 0x0CA, \"futex\", SysFutex, STRACE_FUTEX);\n#endif\n#if defined(HAVE_FORK) || defined(HAVE_THREADS)"
        assert old_disp in t
        t = t.replace(
            old_disp,
            "#if defined(HAVE_THREADS) || defined(VINE_COOP_THREADS)\n"
            "    SYSCALL(6, 0x0CA, \"futex\", SysFutex, STRACE_FUTEX);\n"
            "#endif\n"
            "#if defined(HAVE_FORK) || defined(HAVE_THREADS) || defined(VINE_COOP_THREADS)",
            1,
        )
        sc.write_text(t, encoding="utf-8")

    # 6. time.c: yield cleanly on PAUSE (F3 90) when another cooperative thread is runnable
    tc = root / "blink" / "time.c"
    t = tc.read_text(encoding="utf-8")
    if "CoopPauseYield(" not in t:
        old_pause = "void OpPause(P) {"
        assert old_pause in t
        t = t.replace(
            old_pause,
            "void OpPause(P) {\n"
            "#ifdef VINE_COOP_THREADS\n"
            "  CoopPauseYield(m);\n"
            "  return;\n"
            "#endif",
            1,
        )
        tc.write_text(t, encoding="utf-8")


def patch_wasm_memory(root: Path) -> None:
    """Memory footprint optimizations for Wasm32 Blink:
      1. Huge reserved PTEs (1 GiB / 2 MiB PAGE_PS | PAGE_RSRV) split lazily on commit/fault/unmap,
         preventing a 32 GiB VirtualAlloc(MEM_RESERVE, PAGE_NOACCESS) from allocating 64 MB of L1 page tables.
      2. 4 KB-aligned slab allocation (posix_memalign) + intrusive page freelist on Emscripten,
         eliminating 64 KB dlmalloc alignment holes (~25% tax) and per-page HostPage mallocs.
      3. SysMadvise(MADV_DONTNEED / MADV_FREE) reclaiming anonymous private pages back to g_allocator.pages.
      4. Header-only pread (64 KB) in CanEmulateImpl and LoadProgram for ELF binaries on Emscripten,
         avoiding transient 22 MB full-file VfsMmap allocations during startup."""
    # 1. machine.h: declare SplitHugeReservedPte and MadviseVirtual
    mh = root / "blink" / "machine.h"
    t = mh.read_text(encoding="utf-8")
    if "SplitHugeReservedPte(" not in t:
        old_decl = "int FreeVirtual(struct System *, i64, i64);"
        assert old_decl in t
        t = t.replace(
            old_decl,
            old_decl
            + "\nu64 SplitHugeReservedPte(struct System *, u8 *, u64, int);\n"
            + "int MadviseVirtual(struct System *, i64, i64, int);",
            1,
        )
        mh.write_text(t, encoding="utf-8")

    # 2. memorymalloc.c: intrusive freelist, 4 KB slabs, huge reserved PTEs, MadviseVirtual
    mm = root / "blink" / "memorymalloc.c"
    t = mm.read_text(encoding="utf-8")
    if "SplitHugeReservedPte(" not in t:
        # 2a. Wrap unused g_bssmachine and NewHostPage / FreeHostPage on Emscripten
        old_bss = "struct Machine g_bssmachine;"
        if old_bss in t:
            t = t.replace(old_bss, "#ifndef __EMSCRIPTEN__\n" + old_bss + "\n#endif", 1)
        old_nhp = (
            "static struct HostPage *NewHostPage(void) {\n"
            "  return (struct HostPage *)malloc(sizeof(struct HostPage));\n"
            "}\n\n"
            "static void FreeHostPage(struct HostPage *hp) {\n"
            "  free(hp);\n"
            "}"
        )
        assert old_nhp in t
        t = t.replace(old_nhp, "#ifndef __EMSCRIPTEN__\n" + old_nhp + "\n#endif", 1)

        # 2b. Intrusive freelist in FreeAnonymousPage (caller always passes a zeroed 4 KB page)
        old_fap = (
            "void FreeAnonymousPage(struct System *s, u8 *page) {\n"
            "  struct HostPage *h;\n"
            "  unassert((h = NewHostPage()));\n"
            "  LOCK(&g_allocator.lock);\n"
            "  h->page = page;\n"
            "  h->next = g_allocator.pages;\n"
            "  g_allocator.pages = h;\n"
            "  UNLOCK(&g_allocator.lock);\n"
            "}"
        )
        assert old_fap in t
        t = t.replace(
            old_fap,
            "void FreeAnonymousPage(struct System *s, u8 *page) {\n"
            "#ifdef __EMSCRIPTEN__\n"
            "  (void)s;\n"
            "  LOCK(&g_allocator.lock);\n"
            "  *(void **)page = g_allocator.pages;\n"
            "  g_allocator.pages = (struct HostPage *)page;\n"
            "  UNLOCK(&g_allocator.lock);\n"
            "#else\n"
            "  struct HostPage *h;\n"
            "  unassert((h = NewHostPage()));\n"
            "  LOCK(&g_allocator.lock);\n"
            "  h->page = page;\n"
            "  h->next = g_allocator.pages;\n"
            "  g_allocator.pages = h;\n"
            "  UNLOCK(&g_allocator.lock);\n"
            "#endif\n"
            "}",
            1,
        )

        # 2c. 4 KB-aligned 256 KB slabs + intrusive freelist pop in AllocateAnonymousPage
        old_aap = (
            "u64 AllocateAnonymousPage(struct System *s) {\n"
            "  u8 *page;\n"
            "  size_t i, n;\n"
            "  struct HostPage *h;\n"
            "  LOCK(&g_allocator.lock);\n"
            "  if ((h = g_allocator.pages)) {\n"
            "    g_allocator.pages = h->next;\n"
            "    UNLOCK(&g_allocator.lock);\n"
            "    page = h->page;\n"
            "    FreeHostPage(h);\n"
            "    goto Finished;\n"
            "  } else {\n"
            "    UNLOCK(&g_allocator.lock);\n"
            "  }\n"
            "  n = 64;\n"
            "  page = (u8 *)AllocateBig(n * 4096, PROT_READ | PROT_WRITE,\n"
            "                           MAP_ANONYMOUS_ | MAP_PRIVATE, -1, 0);\n"
            "  if (!page)\n"
            "    return -1;\n"
            "  LOCK(&g_allocator.lock);\n"
            "  for (i = n; i-- > 1;) {\n"
            "    unassert((h = NewHostPage()));\n"
            "    h->page = page + i * 4096;\n"
            "    h->next = g_allocator.pages;\n"
            "    g_allocator.pages = h;\n"
            "  }\n"
            "  UNLOCK(&g_allocator.lock);\n"
            "Finished:"
        )
        assert old_aap in t
        t = t.replace(
            old_aap,
            "u64 AllocateAnonymousPage(struct System *s) {\n"
            "  u8 *page;\n"
            "  size_t i, n;\n"
            "#ifdef __EMSCRIPTEN__\n"
            "  LOCK(&g_allocator.lock);\n"
            "  if ((page = (u8 *)g_allocator.pages)) {\n"
            "    g_allocator.pages = *(struct HostPage **)page;\n"
            "    UNLOCK(&g_allocator.lock);\n"
            "    *(void **)page = 0;\n"
            "    goto Finished;\n"
            "  } else {\n"
            "    UNLOCK(&g_allocator.lock);\n"
            "  }\n"
            "  n = 64;\n"
            "  if (posix_memalign((void **)&page, 4096, n * 4096))\n"
            "    return -1;\n"
            "  memset(page, 0, n * 4096);\n"
            "  LOCK(&g_allocator.lock);\n"
            "  for (i = n; i-- > 1;) {\n"
            "    u8 *sub = page + i * 4096;\n"
            "    *(void **)sub = g_allocator.pages;\n"
            "    g_allocator.pages = (struct HostPage *)sub;\n"
            "  }\n"
            "  UNLOCK(&g_allocator.lock);\n"
            "#else\n"
            "  struct HostPage *h;\n"
            "  LOCK(&g_allocator.lock);\n"
            "  if ((h = g_allocator.pages)) {\n"
            "    g_allocator.pages = h->next;\n"
            "    UNLOCK(&g_allocator.lock);\n"
            "    page = h->page;\n"
            "    FreeHostPage(h);\n"
            "    goto Finished;\n"
            "  } else {\n"
            "    UNLOCK(&g_allocator.lock);\n"
            "  }\n"
            "  n = 64;\n"
            "  page = (u8 *)AllocateBig(n * 4096, PROT_READ | PROT_WRITE,\n"
            "                           MAP_ANONYMOUS_ | MAP_PRIVATE, -1, 0);\n"
            "  if (!page)\n"
            "    return -1;\n"
            "  LOCK(&g_allocator.lock);\n"
            "  for (i = n; i-- > 1;) {\n"
            "    unassert((h = NewHostPage()));\n"
            "    h->page = page + i * 4096;\n"
            "    h->next = g_allocator.pages;\n"
            "    g_allocator.pages = h;\n"
            "  }\n"
            "  UNLOCK(&g_allocator.lock);\n"
            "#endif\n"
            "Finished:",
            1,
        )

        # 2d. FreeEmptyPageTables: treat PAGE_PS as a non-empty leaf
        old_fept = (
            "      if (pt & PAGE_V) {\n"
            "        if (FreeEmptyPageTables(s, pt, level + 1)) {\n"
            "          StorePte(mi + i * 8, 0);\n"
            "        } else {\n"
            "          isempty = false;\n"
            "        }"
        )
        assert old_fept in t
        t = t.replace(
            old_fept,
            "      if (pt & PAGE_V) {\n"
            "        if (pt & PAGE_PS) {\n"
            "          isempty = false;\n"
            "        } else if (FreeEmptyPageTables(s, pt, level + 1)) {\n"
            "          StorePte(mi + i * 8, 0);\n"
            "        } else {\n"
            "          isempty = false;\n"
            "        }",
            1,
        )

        # 2e. SplitHugeReservedPte right before RemoveVirtual
        old_rv_hdr = (
            "// removes page table entries. anonymous pages will be added to the\n"
            "// system's free list. mug pages will be freed one by one. linear pages\n"
            "// won't be freed, and will instead have their intervals pooled in the\n"
            "// ranges data structure; the caller is responsible for freeing those.\n"
            "static void RemoveVirtual("
        )
        assert old_rv_hdr in t
        split_fn = (
            "u64 SplitHugeReservedPte(struct System *s, u8 *mi, u64 pt, int level) {\n"
            "  int i;\n"
            "  u8 *table;\n"
            "  u64 child_pt, fill;\n"
            "  unassert(level == 30 || level == 21);\n"
            "  unassert((pt & (PAGE_V | PAGE_PS | PAGE_RSRV)) == (PAGE_V | PAGE_PS | PAGE_RSRV));\n"
            "  if ((child_pt = AllocatePageTable(s)) == (u64)-1) {\n"
            '    WriteErrorString("mmap() crisis: ran out of page table memory\\n");\n'
            "    exit(250);\n"
            "  }\n"
            "  table = GetPageAddress(s, child_pt, false);\n"
            "  fill = (level == 30) ? pt : (pt & ~PAGE_PS);\n"
            "  for (i = 0; i < 512; ++i) {\n"
            "    StorePte(table + i * 8, fill);\n"
            "  }\n"
            "  if (CasPte(mi, pt, child_pt)) {\n"
            "    return child_pt;\n"
            "  }\n"
            "  ClearPage(table);\n"
            "  FreePageTable(s, table);\n"
            "  return LoadPte(mi);\n"
            "}\n\n"
        )
        t = t.replace(old_rv_hdr, split_fn + old_rv_hdr, 1)

        # 2f. RemoveVirtual: handle PAGE_PS whole or partial unmap
        old_rv_mid = (
            "      pt = LoadPte(pp);\n"
            "      if (i > 12 && !(pt & PAGE_V))\n"
            "        break;\n"
            "      if (i > 12)\n"
            "        continue;"
        )
        assert old_rv_mid in t
        t = t.replace(
            old_rv_mid,
            "      pt = LoadPte(pp);\n"
            "      if (i > 12 && !(pt & PAGE_V))\n"
            "        break;\n"
            "      if (i > 12 && (pt & PAGE_PS)) {\n"
            "        u64 span = (u64)1 << i;\n"
            "        if (!(virt & (span - 1)) && (u64)(end - virt) >= span) {\n"
            "          for (;;) {\n"
            "            if (CasPte(pp, pt, 0)) {\n"
            "              long npages = (long)(span >> 12);\n"
            "              s->memstat.reserved -= npages;\n"
            "              *address_space_was_mutated = true;\n"
            "              *vss_delta -= npages;\n"
            "              break;\n"
            "            }\n"
            "            pt = LoadPte(pp);\n"
            "            if (!(pt & PAGE_V) || !(pt & PAGE_PS))\n"
            "              break;\n"
            "          }\n"
            "          if (!(pt & PAGE_V) || (pt & PAGE_PS))\n"
            "            break;\n"
            "          continue;\n"
            "        } else {\n"
            "          pt = SplitHugeReservedPte(s, pp, pt, (int)i);\n"
            "          if (!(pt & PAGE_V)) {\n"
            "            virt &= ~(i64)(span - 1);\n"
            "            break;\n"
            "          }\n"
            "          continue;\n"
            "        }\n"
            "      }\n"
            "      if (i > 12)\n"
            "        continue;",
            1,
        )

        # 2g. ReserveVirtual: emit 1 GiB / 2 MiB PAGE_PS | PAGE_RSRV for pure anonymous non-file mappings
        old_res_loop = (
            "  // add pml4t entries ensuring intermediary tables exist\n"
            "  for (result = virt, end = virt + size;;) {\n"
            "    for (pt = s->cr3, level = 39; level >= 12; level -= 9) {\n"
            "      ti = (virt >> level) & 511;\n"
            "      mi = GetPageAddress(s, pt, level == 39) + ti * 8;\n"
            "      if (level > 12) {\n"
            "        pt = LoadPte(mi);\n"
            "        if (!(pt & PAGE_V)) {\n"
            "          if ((pt = AllocatePageTable(s)) == -1) {\n"
            '            WriteErrorString("mmap() crisis: ran out of page table memory\\n");\n'
            "            exit(EXIT_FAILURE_MMAP_PANIC);\n"
            "          }\n"
            "          StorePte(mi, pt);\n"
            "        }\n"
            "        continue;\n"
            "      }"
        )
        assert old_res_loop in t
        t = t.replace(
            old_res_loop,
            "  bool can_huge = !HasLinearMapping() && fd == -1 && !shared && !(flags & PAGE_FILE);\n"
            "  // add pml4t entries ensuring intermediary tables exist\n"
            "  for (result = virt, end = virt + size;;) {\n"
            "    for (pt = s->cr3, level = 39; level >= 12; level -= 9) {\n"
            "      ti = (virt >> level) & 511;\n"
            "      mi = GetPageAddress(s, pt, level == 39) + ti * 8;\n"
            "      if (level > 12) {\n"
            "        if (can_huge && (level == 30 || level == 21)) {\n"
            "          u64 span = (u64)1 << level;\n"
            "          if (!(virt & (span - 1)) && (u64)(end - virt) >= span) {\n"
            "            pt = LoadPte(mi);\n"
            "            if (!(pt & PAGE_V) && CasPte(mi, 0, flags | PAGE_PS | PAGE_V)) {\n"
            "              if ((virt += (i64)span) >= end) {\n"
            "                s->rss += rss_delta;\n"
            "                s->vss += vss_delta;\n"
            "                InvalidateSystem(s, !!rss_delta,\n"
            "                                 executable_code_was_made_non_executable);\n"
            "                return result;\n"
            "              }\n"
            "              break;\n"
            "            }\n"
            "          }\n"
            "        }\n"
            "        pt = LoadPte(mi);\n"
            "        if (!(pt & PAGE_V)) {\n"
            "          if ((pt = AllocatePageTable(s)) == -1) {\n"
            '            WriteErrorString("mmap() crisis: ran out of page table memory\\n");\n'
            "            exit(EXIT_FAILURE_MMAP_PANIC);\n"
            "          }\n"
            "          StorePte(mi, pt);\n"
            "        } else if (pt & PAGE_PS) {\n"
            "          pt = SplitHugeReservedPte(s, mi, pt, (int)level);\n"
            "        }\n"
            "        continue;\n"
            "      }",
            1,
        )

        # 2h. FindVirtual: stop at PAGE_PS and advance aligned
        old_fv = (
            "      if (i == 12 || !(pt & PAGE_V))\n"
            "        break;\n"
            "    }\n"
            "    got += (u64)1 << i;"
        )
        assert old_fv in t
        t = t.replace(
            old_fv,
            "      if (i == 12 || !(pt & PAGE_V) || (pt & PAGE_PS))\n"
            "        break;\n"
            "    }\n"
            "    got += ((u64)1 << i) - ((virt + got) & (((u64)1 << i) - 1));",
            1,
        )

        # 2i. IsFullyMapped: accept PAGE_PS span
        old_ifm = (
            "      if (level > 12) {\n"
            "        if (!(pt & PAGE_V)) {\n"
            "          return false;\n"
            "        }\n"
            "        continue;\n"
            "      }"
        )
        assert old_ifm in t
        t = t.replace(
            old_ifm,
            "      if (level > 12) {\n"
            "        if (!(pt & PAGE_V)) {\n"
            "          return false;\n"
            "        }\n"
            "        if (pt & PAGE_PS) {\n"
            "          u64 span = (u64)1 << level;\n"
            "          virt = (virt & ~(i64)(span - 1)) + (i64)span;\n"
            "          if (virt >= end) {\n"
            "            return true;\n"
            "          }\n"
            "          break;\n"
            "        }\n"
            "        continue;\n"
            "      }",
            1,
        )

        # 2j. IsAnyAccessible & IsFullyUnmapped: handle PAGE_PS
        old_iaa = (
            "      } else if (i == 12) {\n"
            "        if (pt & PAGE_U) {\n"
            "          return true;\n"
            "        }\n"
            "        break;\n"
            "      }"
        )
        assert old_iaa in t
        t = t.replace(old_iaa, old_iaa.replace("i == 12", "i == 12 || (pt & PAGE_PS)"), 1)

        old_ifu = (
            "      } else if (i == 12) {\n"
            "        return false;\n"
            "      }"
        )
        assert old_ifu in t
        t = t.replace(old_ifu, old_ifu.replace("i == 12", "i == 12 || (pt & PAGE_PS)"), 1)

        # 2k. ProtectVirtual: update full PAGE_PS in place or split partial PAGE_PS lazily
        old_pv_l = (
            "      if (level > 12) {\n"
            "        if (!(pt & PAGE_V)) {\n"
            "          goto MemoryDisappeared;\n"
            "        }\n"
            "        continue;\n"
            "      }"
        )
        assert t.count(old_pv_l) == 2  # ProtectVirtual and SyncVirtual
        t = t.replace(
            old_pv_l,
            "      if (level > 12) {\n"
            "        if (!(pt & PAGE_V)) {\n"
            "          goto MemoryDisappeared;\n"
            "        }\n"
            "        if (pt & PAGE_PS) {\n"
            "          u64 span = (u64)1 << level;\n"
            "          if (!(virt & (span - 1)) && (u64)(end - virt) >= span) {\n"
            "            if (!hostonly) {\n"
            "              for (;;) {\n"
            "                pt2 = (pt & ~(PAGE_U | PAGE_RW | PAGE_XD)) | key;\n"
            "                if (CasPte(mi, pt, pt2)) {\n"
            "                  if ((virt += (i64)span) >= end) {\n"
            "                    goto FinishedCrawling;\n"
            "                  }\n"
            "                  break;\n"
            "                }\n"
            "                pt = LoadPte(mi);\n"
            "                if (!(pt & PAGE_V)) {\n"
            "                  goto MemoryDisappeared;\n"
            "                }\n"
            "                if (!(pt & PAGE_PS)) {\n"
            "                  break;\n"
            "                }\n"
            "              }\n"
            "              if (pt & PAGE_PS) {\n"
            "                break;\n"
            "              }\n"
            "            } else {\n"
            "              if ((virt += (i64)span) >= end) {\n"
            "                goto FinishedCrawling;\n"
            "              }\n"
            "              break;\n"
            "            }\n"
            "          } else {\n"
            "            pt = SplitHugeReservedPte(s, mi, pt, (int)level);\n"
            "            if (!(pt & PAGE_V)) {\n"
            "              goto MemoryDisappeared;\n"
            "            }\n"
            "            if (pt & PAGE_PS) {\n"
            "              break;\n"
            "            }\n"
            "          }\n"
            "        }\n"
            "        continue;\n"
            "      }",
            1,
        )
        # Second occurrence is SyncVirtual: skip PAGE_PS reserved spans cleanly
        t = t.replace(
            old_pv_l,
            "      if (level > 12) {\n"
            "        if (!(pt & PAGE_V)) {\n"
            "          goto MemoryDisappeared;\n"
            "        }\n"
            "        if (pt & PAGE_PS) {\n"
            "          u64 span = (u64)1 << level;\n"
            "          virt = (virt & ~(i64)(span - 1)) + (i64)span;\n"
            "          if (virt >= end) {\n"
            "            goto FinishedCrawling;\n"
            "          }\n"
            "          break;\n"
            "        }\n"
            "        continue;\n"
            "      }",
            1,
        )

        # 2l. FindGuestAddr: do not recurse into PAGE_PS huge reserved entries
        old_fga = "} else if ((res = FindGuestAddr(s, hp, pte, lvl + 1, out_pte)) != -1) {"
        assert old_fga in t
        t = t.replace(
            old_fga,
            "} else if (pte & PAGE_PS) {\n"
            "          continue;\n"
            "        " + old_fga,
            1,
        )

        # 2m. Add MadviseVirtual at end of memorymalloc.c
        madv_fn = """
int MadviseVirtual(struct System *s, i64 virt, i64 size, int advice) {
  u8 *mi;
  u64 pt;
  i64 ti, end, level;
  bool reclaimed = false;
  bool executable_code_was_made_non_executable = false;
  (void)advice;
  if (HasLinearMapping()) {
    return 0;
  }
  if (!IsValidAddrSize(virt, size)) {
    return einval();
  }
  for (end = virt + size; virt < end;) {
    for (pt = s->cr3, level = 39; level >= 12; level -= 9) {
      ti = (virt >> level) & 511;
      mi = GetPageAddress(s, pt, level == 39) + ti * 8;
      pt = LoadPte(mi);
      if (level > 12) {
        if (!(pt & PAGE_V) || (pt & PAGE_PS)) {
          u64 span = (u64)1 << level;
          virt = (virt & ~(i64)(span - 1)) + (i64)span;
          break;
        }
        continue;
      }
      for (;;) {
        if ((pt & (PAGE_V | PAGE_HOST | PAGE_MAP | PAGE_MUG | PAGE_RSRV | PAGE_FILE)) ==
            (PAGE_V | PAGE_HOST)) {
          u64 rsrv_pt;
          for (;;) {
            if (pt & PAGE_LOCKS) {
              WaitForPageToNotBeLocked(s, virt, mi);
            } else {
              rsrv_pt = (pt & ~(PAGE_TA | PAGE_HOST | PAGE_LOCKS)) | PAGE_RSRV;
              if (CasPte(mi, pt, rsrv_pt)) {
                u8 *page = FindHostPage(pt);
                if (!(pt & PAGE_XD))
                  executable_code_was_made_non_executable = true;
                s->memstat.committed -= 1;
                s->memstat.reserved += 1;
                s->rss -= 1;
                ClearPage(page);
                FreeAnonymousPage(s, page);
                reclaimed = true;
                break;
              }
            }
            pt = LoadPte(mi);
            if ((pt & (PAGE_V | PAGE_HOST | PAGE_MAP | PAGE_MUG | PAGE_RSRV | PAGE_FILE)) !=
                (PAGE_V | PAGE_HOST)) {
              break;
            }
          }
        }
        if ((virt += 4096) >= end) {
          goto DoneMadvise;
        }
        if (++ti == 512)
          break;
        pt = LoadPte((mi += 8));
      }
    }
  }
DoneMadvise:
  if (reclaimed) {
    InvalidateSystem(s, true, executable_code_was_made_non_executable);
  }
  return 0;
}
"""
        t = t + madv_fn
        mm.write_text(t, encoding="utf-8")

    # 3. memory.c: lazy-split huge PAGE_RSRV on fault, and never commit PROT_NONE PAGE_RSRV
    mc = root / "blink" / "memory.c"
    t = mc.read_text(encoding="utf-8")
    if "SplitHugeReservedPte(" not in t:
        old_ps = (
            "    if ((entry & PAGE_PS) && level > 12) {\n"
            "      // huge (1 GiB or 2 MiB) page; \"rewrite\" the TLB copy of the page table\n"
            "      // entry, to point to the 4 KiB subpage being accessed\n"
            "      // TODO: if partial TLB flushes are implemented in the future, we will\n"
            "      // also need to somehow record the original huge page size in the TLB,\n"
            "      // so we can correctly invalidate all TLB entries for the huge page\n"
            "      u64 submask = ((u64)1 << level) - 4096;\n"
            "      entry &= ~submask;\n"
            "      entry |= page & submask;\n"
            "      break;\n"
            "    }\n"
            "  } while ((level -= 9) >= 12);\n"
            "  if ((entry & PAGE_RSRV) && !(entry = HandlePageFault(m, pslot, entry))) {\n"
            "    return 0;\n"
            "  }"
        )
        assert old_ps in t
        t = t.replace(
            old_ps,
            "    if ((entry & PAGE_PS) && level > 12) {\n"
            "      if (entry & PAGE_RSRV) {\n"
            "        if (!(entry & PAGE_U)) {\n"
            "          return entry;\n"
            "        }\n"
            "        if (m->nofault) {\n"
            "          m->segvcode = SEGV_MAPERR_LINUX;\n"
            "          errno = ENOBUFS;\n"
            "          return 0;\n"
            "        }\n"
            "        entry = SplitHugeReservedPte(m->system, pslot, entry, (int)level);\n"
            "        if (!(entry & PAGE_V))\n"
            "          goto MapError;\n"
            "        if (entry & PAGE_PS)\n"
            "          goto TryAgain;\n"
            "        continue;\n"
            "      }\n"
            "      u64 submask = ((u64)1 << level) - 4096;\n"
            "      entry &= ~submask;\n"
            "      entry |= page & submask;\n"
            "      break;\n"
            "    }\n"
            "  } while ((level -= 9) >= 12);\n"
            "  if (entry & PAGE_RSRV) {\n"
            "    if (!(entry & PAGE_U)) {\n"
            "      return entry;\n"
            "    }\n"
            "    if (!(entry = HandlePageFault(m, pslot, entry))) {\n"
            "      return 0;\n"
            "    }\n"
            "  }",
            1,
        )
        mc.write_text(t, encoding="utf-8")

    # 4. pml4t.c: handle PAGE_PS in FindContiguousMemoryRangesImpl
    pm = root / "blink" / "pml4t.c"
    t = pm.read_text(encoding="utf-8")
    if "entry & PAGE_PS" not in t:
        old_pm = (
            "    if (level == 12) {\n"
            "      if (ranges->i && page == ranges->p[ranges->i - 1].b) {\n"
            "        ranges->p[ranges->i - 1].b += 4096;\n"
            "      } else {\n"
            "        AppendContiguousMemoryRange(ranges, page, page + 4096);\n"
            "      }"
        )
        assert old_pm in t
        t = t.replace(
            old_pm,
            "    if (level == 12 || (entry & PAGE_PS)) {\n"
            "      i64 span = (i64)1 << level;\n"
            "      if (ranges->i && page == ranges->p[ranges->i - 1].b) {\n"
            "        ranges->p[ranges->i - 1].b += span;\n"
            "      } else {\n"
            "        AppendContiguousMemoryRange(ranges, page, page + span);\n"
            "      }",
            1,
        )
        pm.write_text(t, encoding="utf-8")

    # 5. syscall.c: wire SysMadvise(MADV_DONTNEED / MADV_FREE) -> MadviseVirtual
    sc = root / "blink" / "syscall.c"
    t = sc.read_text(encoding="utf-8")
    if "MadviseVirtual(" not in t:
        m_ma = re.search(
            r"static int SysMadvise\(struct Machine \*m, i64 addr, u64 len, int advice\) \{.*?\n\}",
            t,
            flags=re.S,
        )
        assert m_ma is not None
        t = (
            t[: m_ma.start()]
            + "static int SysMadvise(struct Machine *m, i64 addr, u64 len, int advice) {\n"
            + "  if (advice == 4 /* MADV_DONTNEED */ || advice == 8 /* MADV_FREE */) {\n"
            + "    int rc;\n"
            + "    if (!len)\n"
            + "      return 0;\n"
            + "    if (len > (u64)INT64_MAX - 4095)\n"
            + "      return einval();\n"
            + "    BEGIN_NO_PAGE_FAULTS;\n"
            + "    LOCK(&m->system->mmap_lock);\n"
            + "    rc = MadviseVirtual(m->system, addr, (i64)ROUNDUP(len, 4096), advice);\n"
            + "    UNLOCK(&m->system->mmap_lock);\n"
            + "    END_NO_PAGE_FAULTS;\n"
            + "    return rc;\n"
            + "  }\n"
            + "  return 0;\n"
            + "}"
            + t[m_ma.end() :]
        )
        sc.write_text(t, encoding="utf-8")

    # 5b. syscall.c: release JIT wasmTable slots on SysExitGroup
    t = sc.read_text(encoding="utf-8")
    if "WasmJitShutdown(" not in t:
        old_eg = "    FreeMachine(m);\n#ifdef HAVE_JIT"
        assert old_eg in t
        t = t.replace(
            old_eg,
            "    FreeMachine(m);\n"
            "#if defined(__EMSCRIPTEN__) && !defined(VINE_NO_WASM_JIT)\n"
            "    WasmJitShutdown();\n"
            "#endif\n"
            "#ifdef HAVE_JIT",
            1,
        )
        sc.write_text(t, encoding="utf-8")

    # 6. loader.c: avoid full-file 22 MB VfsMmap in CanEmulateImpl and LoadProgram on Emscripten
    ld = root / "blink" / "loader.c"
    t = ld.read_text(encoding="utf-8")
    if "map_is_hdr" not in t:
        old_ce = (
            "  img = VfsMmap(0, st.st_size, PROT_READ, MAP_SHARED, fd, 0);\n"
            "  VfsClose(fd);\n"
            "  if (img == MAP_FAILED)\n"
            "    goto CantEmulate;\n"
            "  res = !!CanEmulateData(m, prog, argv, isfirst, (char *)img, st.st_size);\n"
            "  unassert(!VfsMunmap(img, st.st_size));\n"
            "  return res;"
        )
        assert old_ce in t
        t = t.replace(
            old_ce,
            "#ifdef __EMSCRIPTEN__\n"
            "  {\n"
            "    size_t hdrlen = (size_t)MIN((u64)st.st_size, (u64)65536);\n"
            "    img = malloc(hdrlen);\n"
            "    if (!img) {\n"
            "      VfsClose(fd);\n"
            "      goto CantEmulate;\n"
            "    }\n"
            "    size_t got = 0;\n"
            "    while (got < hdrlen) {\n"
            "      ssize_t r = pread(fd, (char *)img + got, hdrlen - got, (off_t)got);\n"
            "      if (r <= 0)\n"
            "        break;\n"
            "      got += (size_t)r;\n"
            "    }\n"
            "    VfsClose(fd);\n"
            "    res = !!CanEmulateData(m, prog, argv, isfirst, (char *)img, got);\n"
            "    free(img);\n"
            "    return res;\n"
            "  }\n"
            "#else\n"
            + old_ce
            + "\n#endif",
            1,
        )

        old_lp_vars = "  size_t mapsize;\n  bool execstack;"
        assert old_lp_vars in t
        t = t.replace(old_lp_vars, "  size_t mapsize;\n  bool map_is_hdr;\n  bool execstack;", 1)

        old_lp_map = (
            "    if ((fd = VfsOpen(AT_FDCWD, prog, O_RDONLY, 0)) == -1 ||\n"
            "        VfsFstat(fd, &st) == -1 || CheckExecutableFile(m, prog, &st) == -1 ||\n"
            '        (map = Mmap(0, (mapsize = st.st_size), PROT_READ | PROT_WRITE,\n'
            '                    MAP_PRIVATE, fd, 0, "loader")) == MAP_FAILED) {'
        )
        assert old_lp_map in t
        t = t.replace(
            old_lp_map,
            "    map_is_hdr = false;\n"
            "    map = MAP_FAILED;\n"
            "    if ((fd = VfsOpen(AT_FDCWD, prog, O_RDONLY, 0)) != -1 &&\n"
            "        VfsFstat(fd, &st) != -1 && CheckExecutableFile(m, prog, &st) != -1) {\n"
            "      mapsize = st.st_size;\n"
            "#ifdef __EMSCRIPTEN__\n"
            "      if (!HasLinearMapping() && !IsBinFile(prog) && mapsize > 65536) {\n"
            "        size_t hdrlen = 65536;\n"
            "        u8 *hdr = (u8 *)malloc(hdrlen);\n"
            "        if (hdr) {\n"
            "          size_t got = 0;\n"
            "          while (got < hdrlen) {\n"
            "            ssize_t r = pread(fd, hdr + got, hdrlen - got, (off_t)got);\n"
            "            if (r <= 0)\n"
            "              break;\n"
            "            got += (size_t)r;\n"
            "          }\n"
            '          if (got >= sizeof(Elf64_Ehdr_) && READ32(hdr) == READ32("\\177ELF")) {\n'
            "            Elf64_Ehdr_ *eh = (Elf64_Ehdr_ *)hdr;\n"
            "            u64 phend = Read64(eh->phoff) + (u64)Read16(eh->phentsize) * Read16(eh->phnum);\n"
            "            bool ok = phend <= got;\n"
            "            for (unsigned pi = 0; ok && pi < Read16(eh->phnum); ++pi) {\n"
            "              Elf64_Phdr_ *ph = (Elf64_Phdr_ *)(hdr + Read64(eh->phoff) + (u64)Read16(eh->phentsize) * pi);\n"
            "              if (Read32(ph->type) == PT_INTERP_ &&\n"
            "                  Read64(ph->offset) + Read64(ph->filesz) > got) {\n"
            "                ok = false;\n"
            "              }\n"
            "            }\n"
            "            if (ok) {\n"
            "              map = hdr;\n"
            "              map_is_hdr = true;\n"
            "            }\n"
            "          }\n"
            "          if (!map_is_hdr)\n"
            "            free(hdr);\n"
            "        }\n"
            "      }\n"
            "#endif\n"
            "      if (map == MAP_FAILED) {\n"
            '        map = Mmap(0, mapsize, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0, "loader");\n'
            "      }\n"
            "    }\n"
            "    if (map == MAP_FAILED) {",
            1,
        )

        old_lp_unmap = "unassert(!VfsMunmap(map, mapsize));"
        assert t.count(old_lp_unmap) == 2
        t = t.replace(
            old_lp_unmap,
            "if (map_is_hdr) { free(map); } else { unassert(!VfsMunmap(map, mapsize)); }",
        )
        ld.write_text(t, encoding="utf-8")


def patch_wasm(root: Path) -> None:
    # Without a JIT, Blink decodes through a tiny 512-entry direct-mapped decode cache; large guest
    # loops (the CDM) thrash it and re-decode constantly. Grow it (power of two) to keep hot code decoded.
    entries = int(os.environ.get("VINE_BLINK_ICACHE", "16384"))
    assert entries > 0 and entries & (entries - 1) == 0
    mh = root / "blink" / "machine.h"
    t = mh.read_text(encoding="utf-8")
    t, n = re.subn(r"u64 icache\[\d+\]\[kInstructionBytes / 8\];", f"u64 icache[{entries}][kInstructionBytes / 8];", t)
    assert n == 1
    mh.write_text(t, encoding="utf-8")

    if os.environ.get("VINE_BLINK_FAST", "1") != "0":
        patch_wasm_fast(root, entries)

    patch_wasm_memory(root)

    patch_coop_threads(root)

    if os.environ.get("VINE_BLINK_RIPPROF"):
        patch_ripprof(root)

    sc = root / "blink" / "syscall.c"
    t = sc.read_text(encoding="utf-8")
    t = t.replace("emscripten_sleep(50);", "usleep(50000);")
    t = t.replace("unassert(!pthread_sigmask(", "(void)(pthread_sigmask(")
    sc.write_text(t, encoding="utf-8")

    ra = root / "blink" / "readansi.c"
    ra.write_text(
        ra.read_text(encoding="utf-8").replace("emscripten_sleep(50);", "usleep(50000);"),
        encoding="utf-8",
    )

    bc = root / "blink" / "blink.c"
    t = bc.read_text(encoding="utf-8")
    hs = "static void HandleSigs(void) {"
    assert hs in t
    if "#ifdef __EMSCRIPTEN__\n  return;\n#endif" not in t:
        t = t.replace(hs, hs + "\n#ifdef __EMSCRIPTEN__\n  return;\n#endif", 1)
    ex_old = (
        "#if defined(__EMSCRIPTEN__)\n"
        "void exit(int status) {\n"
        "  // main is called multiple times - don't perform cleanup\n"
        "  _exit(status);\n"
        "}\n"
        "#endif"
    )
    t = t.replace(ex_old, "", 1)
    bc.write_text(t, encoding="utf-8")

    # On Windows Node.js (NODERAWFS) and zip artifacts, ELF binaries have no POSIX +x bit.
    ld = root / "blink" / "loader.c"
    t = ld.read_text(encoding="utf-8")
    exec_chk = "  if (!IsWindows() && !(st->st_mode & 0111) && !IsBinFile(prog) &&"
    assert exec_chk in t
    t = t.replace(
        exec_chk,
        "#ifndef __EMSCRIPTEN__\n"
        + exec_chk,
        1,
    )
    exec_end = '    LOGF("execve needs chmod +x");\n    errno = EACCES;\n    return -1;\n  }'
    assert exec_end in t
    t = t.replace(exec_end, exec_end + "\n#endif", 1)
    ld.write_text(t, encoding="utf-8")

    cv = root / "blink" / "commandv.c"
    t = cv.read_text(encoding="utf-8")
    acc = "return !VfsAccess(AT_FDCWD, ps->path, X_OK, 0);"
    assert acc in t
    t = t.replace(
        acc,
        "#ifdef __EMSCRIPTEN__\n"
        "  return !VfsAccess(AT_FDCWD, ps->path, R_OK, 0);\n"
        "#else\n"
        "  return !VfsAccess(AT_FDCWD, ps->path, X_OK, 0);\n"
        "#endif",
        1,
    )
    cv.write_text(t, encoding="utf-8")

    mm = root / "blink" / "memorymalloc.c"
    t = mm.read_text(encoding="utf-8")
    if "em_privfile" not in t:
        old_mut = "  bool mutated;\n"
        assert old_mut in t
        t = t.replace(old_mut, "  bool mutated;\n#ifdef __EMSCRIPTEN__\n  bool em_privfile = false;\n#endif\n", 1)
        old_mug_branch = (
            "  } else if (fd != -1 || shared) {\n"
            "    vss_delta += pages;\n"
            "    s->memstat.reserved += pages;\n"
            "    flags |= PAGE_HOST | PAGE_MAP | PAGE_MUG | PAGE_RSRV;\n"
        )
        assert old_mug_branch in t
        t = t.replace(
            old_mug_branch,
            "#ifdef __EMSCRIPTEN__\n"
            "  } else if (fd != -1 && !shared) {\n"
            "    /* Emscripten pagesize is 64 KB, so PAGE_MUG would allocate >=64 KB per 4 KB\n"
            "       guest page (~16x RAM bloat + ~9x redundant pread). Pack private file pages\n"
            "       into Blink's 4 KB anonymous slab allocator instead. */\n"
            "    em_privfile = true;\n"
            "    vss_delta += pages;\n"
            "    s->memstat.committed += pages;\n"
            "    flags |= PAGE_HOST;\n"
            "#endif\n"
            + old_mug_branch,
            1,
        )
        old_loop_map = "        u64 real;\n        if (flags & PAGE_MAP) {"
        assert old_loop_map in t
        t = t.replace(
            old_loop_map,
            "        u64 real;\n"
            "#ifdef __EMSCRIPTEN__\n"
            "        if (em_privfile) {\n"
            "          u64 ap = AllocateAnonymousPage(s);\n"
            "          if (ap == (u64)-1) {\n"
            '            WriteErrorString("mmap() crisis: out of memory\\n");\n'
            "            PanicDueToMmap();\n"
            "          }\n"
            "          u8 *pg = FindHostPage(ap);\n"
            "          size_t want_n = (size_t)MIN(4096, end - virt);\n"
            "          size_t got = 0;\n"
            "          while (got < want_n) {\n"
            "            ssize_t r = pread(fd, pg + got, want_n - got, offset + (off_t)got);\n"
            "            if (r <= 0) break;\n"
            "            got += (size_t)r;\n"
            "          }\n"
            "          if (got < 4096) memset(pg + got, 0, 4096 - got);\n"
            "          real = ap & PAGE_TA;\n"
            "          offset += 4096;\n"
            "          entry = real | flags | PAGE_V;\n"
            "        } else\n"
            "#endif\n"
            "        if (flags & PAGE_MAP) {",
            1,
        )
    ab = 'void *AllocateBig(size_t n, int prot, int flags, int fd, off_t off) {\n  void *p = Mmap(0, n, prot, flags, fd, off, "big");'
    if ab in t and "pread(fd," not in t:
        t = t.replace(
            ab,
            "void *AllocateBig(size_t n, int prot, int flags, int fd, off_t off) {\n"
            "#ifdef __EMSCRIPTEN__\n"
            "  if (fd != -1 && !(flags & MAP_SHARED)) {\n"
            '    void *p = Mmap(0, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS_, -1, 0, "big");\n'
            "    if (p == MAP_FAILED) return 0;\n"
            "    memset(p, 0, n);\n"
            "    size_t got = 0;\n"
            "    while (got < n) {\n"
            "      ssize_t r = pread(fd, (char *)p + got, n - got, off + (off_t)got);\n"
            "      if (r <= 0) break;\n"
            "      got += (size_t)r;\n"
            "    }\n"
            "    return p;\n"
            "  }\n"
            "#endif\n"
            '  void *p = Mmap(0, n, prot, flags, fd, off, "big");',
            1,
        )
    t = t.replace("unassert(!Munmap(mug, real - mug + size));", "(void)Munmap(mug, real - mug + size);")
    t = t.replace("unassert(!Munmap(p, n));", "(void)Munmap(p, n);")
    mm.write_text(t, encoding="utf-8")

    cfg = (root / "config.h.in").read_text(encoding="utf-8")
    for macro in (
        "DISABLE_JIT",
        "DISABLE_OVERLAYS",
        "DISABLE_SOCKETS",
        "DISABLE_METAL",
        "DISABLE_ROM",
        "DISABLE_BCD",
        "DISABLE_DISASSEMBLER",
        "DISABLE_BACKTRACE",
        "DISABLE_ANCILLARY",
        "DISABLE_STRACE",
        "HAVE_INT128",
        "HAVE_MAP_ANONYMOUS",
        "HAVE_MAP_SHARED",
        "HAVE_GETENTROPY",
        "HAVE_DEV_URANDOM",
        "HAVE_SCHED_H",
        "HAVE_SCHED_YIELD",
        "HAVE_WCWIDTH",
        "HAVE_REALPATH",
        "HAVE_SEEKDIR",
        "HAVE_STRCHRNUL",
        "HAVE_VASPRINTF",
        "HAVE_MEMCCPY",
        "HAVE_PREADV",
        "HAVE_MKFIFO",
        "HAVE_FDATASYNC",
        "HAVE_STRUCT_TIMEZONE",
    ):
        cfg = cfg.replace(f"// #define {macro}", f"#define {macro}")
    (root / "config.h").write_text(cfg, encoding="utf-8")


def main() -> int:
    if len(sys.argv) != 3 or sys.argv[1] not in ("native", "wasm"):
        sys.stderr.write("usage: patch-blink.py <native|wasm> <blink_dir>\n")
        return 2
    mode, root = sys.argv[1], Path(sys.argv[2])
    patch_common(root)
    if mode == "native":
        patch_native(root)
    else:
        patch_wasm(root)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
