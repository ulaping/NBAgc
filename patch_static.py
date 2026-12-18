#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""patch_static.py —— 打包时静态改写主二进制里的 Game Center 验证/弹窗触发点

为什么不在运行时改：
  运行时 vm_protect(__TEXT) + 改指令会触发 iOS 代码签名页校验
  （crash: termination.namespace=CODESIGNING, indicator=Invalid Page）。
  所以改成在打包阶段直接改 IPA 里的主二进制，安装器重签时把新哈希签进去，
  运行时就不再碰任何代码页。

写入内容（ARM64）：
  布尔 getter -> `mov w0,#0/1 ; ret`
    IsSessionValidWithId               -> true
    HasVerifiedSessionWithId           -> true
    IsAppAttestPassedWithId            -> true
    IsGameCenterAuthenticatedWithId    -> true
    IsGameCenterAllowedAgeWithId       -> true
    GetIsSessionDisabledWithId         -> false
    GAMECENTERUTILITY_IsAuthenticatedWithId       -> true   (v5)
    GAMECENTERUTILITY_IsPlayerPhotoDisabledWithId -> true   (v5)
  void 展示方法 -> 单条 `ret`（v6：真正弹 Game Center 登录框的位置）
    -[GAMECENTER_MANAGER showDashboardView]                (0x1029343A8)
    -[VCONLINE_GAMECENTER_MANAGER showDashboardView]       (0x1001AC15C)
    -[GAMECENTER_MANAGER showLeaderboardView:]             (0x102934844)
    -[GAMECENTER_MANAGER showMatchmakerView:]              (0x1029363B4)
  反汇编证据：这四个函数都以
      [GKLocalPlayer localPlayer/local].isAuthenticated == YES
      -> alloc GKGameCenterViewController
      -> initWithState:-1 / init / initWithLeaderboardID:playerScope:timeScope:
      -> setCurrentGameCenterViewController:
      -> [parentViewController presentViewController:animated:completion:]
      -> 结束时没有任何返回值写入
  因为设备并未真正登录 Game Center，只要这个 VC 被 present，系统就弹
  「Sign in to Game Center」登录框。把入口方法改成 ret，弹窗从源头消失。

幂等：已经是目标指令序列就跳过。支持 thin 与 FAT（只处理 arm64 slice）。
"""
import os
import struct
import sys

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
LC_SEGMENT_64 = 0x19
CPU_TYPE_ARM64 = 0x0100000C

MOV_W0_1 = 0x52800020  # mov w0, #1
MOV_W0_0 = 0x52800000  # mov w0, #0
RET = 0xD65F03C0       # ret
# v9: AUTHENTICATED handler 里状态位置位指令
ORR_X10_X9_1 = 0xB240012A  # orr x10, x9, #1
ORR_X10_X9_3 = 0xB240052A  # orr x10, x9, #3  (bit0|bit1)

# 名字, 虚拟地址(主二进制未滑动的 vmaddr), 返回值
#   1 / 0 -> mov w0,#1/0 ; ret
#   None  -> 仅一条 ret（void 方法）
TARGETS = [
    ("IsSessionValidWithId",            0x10256E3B4, 1),
    ("HasVerifiedSessionWithId",        0x10256E7D4, 1),
    ("IsAppAttestPassedWithId",         0x10256E4BC, 1),
    ("IsGameCenterAuthenticatedWithId", 0x10256E16C, 1),
    ("IsGameCenterAllowedAgeWithId",    0x10256E2AC, 1),
    ("GetIsSessionDisabledWithId",      0x10256E8DC, 0),
    # v5: GAMECENTERUTILITY_COMPONENT 事件 getter（__DATA_CONST 事件表 @0xbc523f0 / 0xbc52480）
    ("GAMECENTERUTILITY_IsAuthenticatedWithId",      0x102582ED4, 1),
    ("GAMECENTERUTILITY_IsPlayerPhotoDisabledWithId", 0x102583604, 1),
    # v6: 真正 present GKGameCenterViewController 的四个入口（void -> ret）
    ("GC_MANAGER_showDashboardView",            0x1029343A8, None),
    ("VCONLINE_GC_MANAGER_showDashboardView",   0x1001AC15C, None),
    ("GC_MANAGER_showLeaderboardView",          0x102934844, None),
    ("GC_MANAGER_showMatchmakerView",           0x1029363B4, None),
    # v9: AUTHENTICATED handler 0x10293ba68 内的状态字置位指令。
    # 0x10eb9b000+0x6c 的 bit0=GC认证、bit1=身份签名。原版只置 bit0，
    # 在线状态机多处要求 bit0&&bit1 -> 恒假 -> 主用户无效 -> 弹登录框。
    # 这里改成同时置 bit0|bit1，让假认证同时点亮两个标志。
    # 三项元组: (name, va, (expect_word, want_word)) 走"精确单指令替换"分支。
    ("GC_AUTH_set_bit0_bit1", 0x10293BD84, (ORR_X10_X9_1, ORR_X10_X9_3)),
]


def _find_text_segment(f, base):
    """返回 (vmaddr, fileoff) 的 __TEXT 段；找不到返回 None。"""
    f.seek(base)
    hdr = f.read(32)
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, res = struct.unpack("<IiiIIIII", hdr)
    if magic != MH_MAGIC_64:
        return None
    off = base + 32
    for _ in range(ncmds):
        f.seek(off)
        cc, cs = struct.unpack("<II", f.read(8))
        if cs < 8:
            break
        if cc == LC_SEGMENT_64 and cs >= 72:
            body = f.read(64)
            segname = body[0:16].split(b"\0", 1)[0].decode("latin1")
            if segname == "__TEXT":
                vmaddr, vmsize, fileoff, filesize = struct.unpack("<QQQQ", body[16:48])
                return vmaddr, fileoff, vmsize, filesize
        off += cs
    return None


def _slice_bases(f, fsize):
    """返回 [(base, cputype)]"""
    f.seek(0)
    magic_be = struct.unpack(">I", f.read(4))[0]
    if magic_be == FAT_MAGIC:
        f.seek(0)
        m, nfat = struct.unpack(">II", f.read(8))
        out = []
        for i in range(nfat):
            cpu, sub, off, size, align = struct.unpack(">iiIII", f.read(20))
            out.append((off, cpu & 0xFFFFFFFF))
        return out
    if magic_be == FAT_MAGIC_64:
        f.seek(0)
        m, nfat = struct.unpack(">II", f.read(8))
        out = []
        for i in range(nfat):
            cpu, sub, off, size, align, res = struct.unpack(">iiQQII", f.read(32))
            out.append((off, cpu & 0xFFFFFFFF))
        return out
    return [(0, None)]


def apply(path, show=True, targets=None, dry_run=False):
    """就地改写主二进制。返回 0 成功，非 0 失败。"""
    targets = TARGETS if targets is None else targets
    fsize = os.path.getsize(path)
    patched = 0
    already = 0
    failed = 0
    with open(path, "r+b") as f:
        slices = _slice_bases(f, fsize)
        arm_bases = []
        for base, cpu in slices:
            if cpu is None or cpu == CPU_TYPE_ARM64:
                arm_bases.append(base)
        if not arm_bases:
            print("[!] patch_static: no arm64 slice in %s" % path)
            return 1

        for base in arm_bases:
            seg = _find_text_segment(f, base)
            if seg is None:
                print("[!] patch_static: __TEXT not found in slice @%#x" % base)
                failed += 1
                continue
            text_vm, text_foff, text_vsz, text_fsz = seg
            if show:
                print("[*] __TEXT vm=%#x file=%#x size=%#x" % (text_vm, text_foff, text_vsz))
            for name, va, ret_true in targets:
                if not (text_vm <= va < text_vm + text_vsz):
                    print("[!] %-34s va=%#x OUTSIDE __TEXT" % (name, va))
                    failed += 1
                    continue
                foff = text_foff + (va - text_vm)
                f.seek(foff)
                raw = f.read(16)
                if len(raw) < 16:
                    print("[!] %-34s short read @%#x" % (name, foff))
                    failed += 1
                    continue
                cur = struct.unpack("<IIII", raw)
                # 三元组模式: ret_true 是 (expect_word, want_word)，精确单指令替换 + 严格校验
                if isinstance(ret_true, tuple):
                    expect_word, want_word = ret_true
                    want = (want_word,)
                    expect = (expect_word,)
                    desc = "%08x -> %08x" % (expect_word, want_word)
                    if cur[0] != expect_word:
                        # 既不是原值也不是目标值 -> 地址对不上，拒绝写，避免改错位置
                        print("[!] %-34s UNEXPECTED @%#x  got=%08x expect=%08x (skip)" % (
                            name, foff, cur[0], expect_word))
                        failed += 1
                        continue
                elif ret_true is None:
                    want = (RET,)
                    desc = "ret"
                else:
                    want = (MOV_W0_1 if ret_true else MOV_W0_0, RET)
                    desc = "mov w0,#%d; ret" % ret_true
                if cur[:len(want)] == want:
                    if show:
                        print("[=] %-34s already patched @%#x" % (name, foff))
                    already += 1
                    continue
                if dry_run:
                    print("[dry] %-34s @%#x  %s -> %s" % (
                        name, foff, " ".join("%08x" % x for x in cur[:len(want)]),
                        " ".join("%08x" % x for x in want)))
                    patched += 1
                    continue
                f.seek(foff)
                f.write(struct.pack("<%dI" % len(want), *want))
                patched += 1
                if show:
                    print("[+] %-34s @%#x  %s -> %s (%s)" % (
                        name, foff, " ".join("%08x" % x for x in cur[:len(want)]),
                        " ".join("%08x" % x for x in want), desc))

    if show:
        print("[=] patch_static done: patched=%d already=%d failed=%d" % (patched, already, failed))
    return 0 if failed == 0 else 1


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    dry = "--dry" in sys.argv
    path = [a for a in sys.argv[1:] if not a.startswith("--")][0]
    return apply(path, show=True, dry_run=dry)


if __name__ == "__main__":
    sys.exit(main())
