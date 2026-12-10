"""Patch upstream jart/blink source for PR_SET_SYSCALL_USER_DISPATCH (+ Emscripten/macOS fixes)."""
from __future__ import annotations

import os
import re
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
        t = t.replace(old_tlb, "struct MachineTlb {\n  i64 page;\n  u64 entry;\n  u8 *host;\n};", 1)
    t, n = re.subn(r"struct MachineTlb tlb\[\d+\];", "struct MachineTlb tlb[256];", t)
    assert n == 1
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
            "  m->tlb[tlbkey].page = page;\n"
            "  m->tlb[tlbkey].entry = entry;\n"
            "  m->tlb[tlbkey].host = GetPageAddress(m->system, entry, false);\n"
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
            "#ifdef VINE_STRICT_BUS\n"
            "    if (UNLIKELY(atomic_load_explicit(&m->invalidated, memory_order_acquire))) {\n"
            "      ResetTlb(m);\n"
            "      atomic_store_explicit(&m->invalidated, false, memory_order_relaxed);\n"
            "    }\n"
            "#endif\n"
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

    # InvalidateSystem: flush current thread synchronously and wake other threads via m->attention
    mm = root / "blink" / "memorymalloc.c"
    t = mm.read_text(encoding="utf-8")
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
            old_inv,
            "      if (m == g_machine) {\n"
            "        if (tlb) ResetTlb(m);\n"
            "        ResetInstructionCache(m);\n"
            "      } else {\n"
            "        if (tlb) atomic_store_explicit(&m->invalidated, true, memory_order_release);\n"
            "        atomic_store_explicit(&m->opcache->invalidated, true, memory_order_release);\n"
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
            "      for (int burst = 64; burst--;) {\n"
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

    # 4. bus.c: avoid seq_cst Wasm atomic XCHG/STLR barriers on non-LOCK Load*/Store* unless -DVINE_STRICT_BUS
    bus = root / "blink" / "bus.c"
    t = bus.read_text(encoding="utf-8")
    if "VINE_STRICT_BUS" not in t:
        for old, repl in (
            (
                "i64 Load8(const u8 p[1]) {\n"
                "  return atomic_load_explicit((_Atomic(u8) *)p, memory_order_acquire);\n"
                "}",
                "i64 Load8(const u8 p[1]) {\n"
                "#if defined(__wasm__) && !defined(VINE_STRICT_BUS)\n"
                "  return p[0];\n"
                "#else\n"
                "  return atomic_load_explicit((_Atomic(u8) *)p, memory_order_acquire);\n"
                "#endif\n"
                "}",
            ),
            (
                "i64 Load16(const u8 p[2]) {\n  i64 z;",
                "i64 Load16(const u8 p[2]) {\n"
                "#if defined(__wasm__) && !defined(VINE_STRICT_BUS)\n"
                "  return Read16(p);\n"
                "#endif\n"
                "  i64 z;",
            ),
            (
                "i64 Load32(const u8 p[4]) {\n  i64 z;",
                "i64 Load32(const u8 p[4]) {\n"
                "#if defined(__wasm__) && !defined(VINE_STRICT_BUS)\n"
                "  return Read32(p);\n"
                "#endif\n"
                "  i64 z;",
            ),
            (
                "i64 Load64(const u8 p[8]) {\n  i64 z;",
                "i64 Load64(const u8 p[8]) {\n"
                "#if defined(__wasm__) && !defined(VINE_STRICT_BUS)\n"
                "  return Read64(p);\n"
                "#endif\n"
                "  i64 z;",
            ),
            (
                "void Store8(u8 p[1], u64 x) {\n"
                "  atomic_store_explicit((_Atomic(u8) *)p, x, memory_order_release);\n"
                "}",
                "void Store8(u8 p[1], u64 x) {\n"
                "#if defined(__wasm__) && !defined(VINE_STRICT_BUS)\n"
                "  p[0] = x;\n"
                "#else\n"
                "  atomic_store_explicit((_Atomic(u8) *)p, x, memory_order_release);\n"
                "#endif\n"
                "}",
            ),
            (
                "void Store16(u8 p[2], u64 x) {",
                "void Store16(u8 p[2], u64 x) {\n"
                "#if defined(__wasm__) && !defined(VINE_STRICT_BUS)\n"
                "  Write16(p, x);\n"
                "  return;\n"
                "#endif",
            ),
            (
                "void Store32(u8 p[4], u64 x) {",
                "void Store32(u8 p[4], u64 x) {\n"
                "#if defined(__wasm__) && !defined(VINE_STRICT_BUS)\n"
                "  Write32(p, x);\n"
                "  return;\n"
                "#endif",
            ),
            (
                "void Store64(u8 p[8], u64 x) {",
                "void Store64(u8 p[8], u64 x) {\n"
                "#if defined(__wasm__) && !defined(VINE_STRICT_BUS)\n"
                "  Write64(p, x);\n"
                "  return;\n"
                "#endif",
            ),
        ):
            assert old in t, f"missing anchor in bus.c: {old[:40]}"
            t = t.replace(old, repl, 1)
        bus.write_text(t, encoding="utf-8")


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
