#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""add_loadcmd.py —— 纯 Python 给 Mach-O 追加 LC_LOAD_DYLIB（Windows/Linux/macOS 通用）

不需要 Xcode、insert_dylib、optool、lief。原理：
  64 位 Mach-O 头之后是 load commands（32 + sizeofcmds），__TEXT,__text 之前通常有大段零填充。
  在 load commands 末尾原地追加一条 LC_LOAD_DYLIB（24 + 路径长度，8 字节对齐），
  同时把 header 里的 ncmds +1、sizeofcmds += cmdsize。
  不移动任何段/节偏移，文件大小不变；FAT 双切片逐切片处理（只动 64 位 arm 切片）。
  修改后原代码签名作废，必须重签：macOS 用 codesign --force，越狱/TrollStore 用 ldid -S 或安装器重签。

用法：
  python3 add_loadcmd.py <binary> [load_path] [--out <path>] [--print]
  load_path 默认 "@executable_path/Frameworks/NBAGC.dylib"
"""
import struct
import sys

DEFAULT_LOAD = "@executable_path/Frameworks/NBAGC.dylib"

MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
LC_LOAD_DYLIB = 0x0C
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x8000001F
CPU_TYPE_ARM64 = 0x0100000C
S_ZEROFILL = 0x1


def align8(n: int) -> int:
    return (n + 7) & ~7


def make_load_dylib(name: str) -> bytes:
    raw = name.encode("utf-8") + b"\0"
    cmdsize = align8(24 + len(raw))
    # cmd, cmdsize, name_offset(24), timestamp, current_version, compatibility_version
    return struct.pack("<IIIIII", LC_LOAD_DYLIB, cmdsize, 24, 0, 0x10000, 0x10000) + raw.ljust(cmdsize - 24, b"\0")


def iter_load_commands(buf: bytearray, base: int):
    ncmds, sizeofcmds = struct.unpack_from("<II", buf, base + 16)
    off = base + 32
    end = off + sizeofcmds
    for _ in range(ncmds):
        if off + 8 > end:
            break
        cmd, cmdsize = struct.unpack_from("<II", buf, off)
        if cmdsize < 8:
            break
        yield off, cmd, cmdsize
        off += cmdsize


def existing_dylibs(buf: bytearray, base: int):
    names = []
    for off, cmd, cmdsize in iter_load_commands(buf, base):
        if cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB):
            name_off = struct.unpack_from("<I", buf, off + 8)[0]
            if 0 < name_off < cmdsize:
                raw = bytes(buf[off + name_off: off + cmdsize])
                names.append(raw.split(b"\0", 1)[0].decode("latin1", "replace"))
    return names


def first_content_offset(buf: bytearray, base: int):
    """返回 load commands 之后第一个真实文件内容的文件偏移（相对切片起点）；只用于确定可用零填充长度。"""
    min_off = None
    for off, cmd, cmdsize in iter_load_commands(buf, base):
        if cmd != 0x19:  # LC_SEGMENT_64
            continue
        nsects = struct.unpack_from("<I", buf, off + 64)[0]
        for j in range(nsects):
            so = off + 72 + j * 80
            if so + 80 > off + cmdsize:
                break
            size = struct.unpack_from("<Q", buf, so + 40)[0]
            fileoff = struct.unpack_from("<I", buf, so + 48)[0]
            flags = struct.unpack_from("<I", buf, so + 56)[0]
            sflags = flags & 0xFF
            if size == 0 or sflags == S_ZEROFILL or fileoff == 0:
                continue
            if min_off is None or fileoff < min_off:
                min_off = fileoff
    return min_off


def inject_slice(buf: bytearray, base: int, name: str) -> str:
    """原地给一个 64 位切片追加 LC_LOAD_DYLIB。返回状态描述。"""
    magic = struct.unpack_from("<I", buf, base)[0]
    if magic != MH_MAGIC_64:
        return "skip: not 64-bit little-endian Mach-O (magic=%#x)" % magic

    ncmds, sizeofcmds = struct.unpack_from("<II", buf, base + 16)
    cmds_end = base + 32 + sizeofcmds
    if name in existing_dylibs(buf, base):
        return "already present: %s" % name

    cmd_data = make_load_dylib(name)
    pad_end_rel = None
    min_off = first_content_offset(buf, base)
    if min_off is not None:
        pad_end_rel = min_off
    else:
        pad_end_rel = len(buf) - base

    if (cmds_end - base) + len(cmd_data) > pad_end_rel:
        return "FAIL: no zero padding room after load commands (need %d, have %d)" % (
            len(cmd_data), pad_end_rel - sizeofcmds - 32)
    if any(b != 0 for b in buf[cmds_end: cmds_end + len(cmd_data)]):
        return "FAIL: padding after load commands is not zero"

    buf[cmds_end: cmds_end + len(cmd_data)] = cmd_data
    struct.pack_into("<I", buf, base + 16, ncmds + 1)
    struct.pack_into("<I", buf, base + 20, sizeofcmds + len(cmd_data))
    return "ok: ncmds %d->%d sizeofcmds %#x->%#x cmdsize=%d" % (
        ncmds, ncmds + 1, sizeofcmds, sizeofcmds + len(cmd_data), len(cmd_data))


def process(path: str, name: str, out_path: str, show: bool = False) -> int:
    with open(path, "rb") as f:
        buf = bytearray(f.read())

    magic_be = struct.unpack_from(">I", buf, 0)[0]
    results = []
    if magic_be == FAT_MAGIC:
        nfat = struct.unpack_from(">I", buf, 4)[0]
        for i in range(nfat):
            eo = 8 + i * 20
            cputype, cpusubtype, offset, size, align = struct.unpack_from(">iiIII", buf, eo)
            if cputype != CPU_TYPE_ARM64:
                results.append("slice[%d] cpu=%#x skipped" % (i, cputype & 0xFFFFFFFF))
                continue
            r = inject_slice(buf, offset, name)
            results.append("slice[%d] arm64 @%#x -> %s" % (i, offset, r))
    elif magic_be == FAT_MAGIC_64:
        nfat = struct.unpack_from(">I", buf, 4)[0]
        for i in range(nfat):
            eo = 8 + i * 32
            cputype, cpusubtype, offset, size, align, reserved = struct.unpack_from(">iiQQII", buf, eo)
            if cputype != CPU_TYPE_ARM64:
                results.append("slice[%d] cpu=%#x skipped" % (i, cputype & 0xFFFFFFFF))
                continue
            r = inject_slice(buf, offset, name)
            results.append("slice[%d] arm64 @%#x -> %s" % (i, offset, r))
    else:
        r = inject_slice(buf, 0, name)
        results.append("thin -> %s" % r)

    with open(out_path, "wb") as f:
        f.write(buf)

    for line in results:
        print(line)

    if show:
        # 重新解析验证
        m = struct.unpack_from(">I", buf, 0)[0]
        if m in (FAT_MAGIC, FAT_MAGIC_64):
            nfat = struct.unpack_from(">I", buf, 4)[0]
            step = 20 if m == FAT_MAGIC else 32
            for i in range(nfat):
                off = struct.unpack_from(">I", buf, 8 + i * step + 8)[0]
                nm = struct.unpack_from("<I", buf, off)[0]
                if nm != MH_MAGIC_64:
                    continue
                print("[verify] slice[%d] dylibs:" % i)
                for d in existing_dylibs(buf, off):
                    if d == name or "Frameworks" in d:
                        print("          ", d)
        else:
            print("[verify] dylibs:")
            for d in existing_dylibs(buf, 0):
                if d == name or "Frameworks" in d:
                    print("          ", d)

    ok = all(("ok:" in r or "already present" in r or "skipped" in r) for r in results) and any(
        ("ok:" in r or "already present" in r) for r in results)
    return 0 if ok else 1


def main() -> int:
    args = [a for a in sys.argv[1:]]
    show = False
    if "--print" in args:
        show = True
        args.remove("--print")
    out_path = None
    if "--out" in args:
        i = args.index("--out")
        out_path = args[i + 1]
        del args[i:i + 2]
    if not args:
        print(__doc__)
        return 2
    binary = args[0]
    name = args[1] if len(args) > 1 else DEFAULT_LOAD
    if out_path is None:
        out_path = binary
    return process(binary, name, out_path, show=show)


if __name__ == "__main__":
    sys.exit(main())
