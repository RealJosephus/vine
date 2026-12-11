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
        t = t.replace(old_rst, old_rst + "\nint WasmJitTryRun(struct Machine *);\nvoid WasmJitDumpStats(void);", 1)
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
