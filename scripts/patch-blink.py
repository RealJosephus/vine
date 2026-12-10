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
