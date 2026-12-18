#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""repack_no_mac.py —— 纯 Python 在 Windows / 任意平台把 NBAGC.dylib 注入 IPA（不重签）

用法：
  python repack_no_mac.py <input.ipa 或解包目录> <output.ipa> [--dylib NBAGC.dylib]

做的事：
  1. 定位 Payload/*.app 与可执行文件（读 Info.plist 的 CFBundleExecutable）
  2. 复制 NBAGC.dylib 到 App.app/Frameworks/NBAGC.dylib
  3. 用 add_loadcmd.py 给主二进制追加 LC_LOAD_DYLIB = @executable_path/Frameworks/NBAGC.dylib
  4. 重新打成标准 IPA（顶层 Payload/）

注意：
  - 输出的是「未重签」IPA。安装方式二选一：
    a) TrollStore（推荐）：它安装时会处理伪签名，可直接装
    b) 越狱机已装 AppSync Unified：可直接装伪签/未签应用
    c) 未越狱且无 TrollStore：用 Sideloadly / AltStore 在 Windows 上以个人 Apple ID 重签后安装
       （会丢失 game-center / appattest entitlement，但 NBAGC 已在客户端绕过验证）
  - 也可以先用 GitHub Actions 的 build_nbagc.yml 云编译出 NBAGC.dylib，再回到本机用本脚本注入。
"""
import argparse
import os
import plistlib
import shutil
import sys
import tempfile
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import add_loadcmd  # noqa: E402
import patch_static  # noqa: E402


def find_app_and_exec(root):
    candidates = []
    for dirpath, dirnames, filenames in os.walk(root):
        if dirpath.endswith(".app") and "Info.plist" in filenames:
            candidates.append(dirpath)
    for app in candidates:
        try:
            with open(os.path.join(app, "Info.plist"), "rb") as f:
                info = plistlib.load(f)
        except Exception:
            continue
        exe_name = info.get("CFBundleExecutable")
        if exe_name:
            exe = os.path.join(app, exe_name)
            if os.path.isfile(exe):
                return app, exe, info
    return None, None, None


def add_to_zip(zf, file_path, arcname, compresslevel=1):
    # 大文件（229MB 主二进制）用低压缩级别省时间
    zf.write(file_path, arcname, compress_type=zipfile.ZIP_DEFLATED, compresslevel=compresslevel)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("input", help="原始 IPA，或包含 Payload/ 的解包目录")
    ap.add_argument("output", help="输出 IPA 路径")
    ap.add_argument("--dylib", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "out", "NBAGC.dylib"))
    ap.add_argument("--load-path", default=None, help="默认 @executable_path/Frameworks/<dylib 文件名>")
    ap.add_argument("--no-static-patch", action="store_true",
                    help="跳过 patch_static.py（不写 6 个 ARCADEONLINE 会话状态 getter）")
    args = ap.parse_args()

    if not os.path.exists(args.dylib):
        print("[!] 找不到 dylib: %s" % args.dylib)
        print("    先在 macOS / GitHub Actions(macos-14) 跑 build_clang.sh 得到 NBAGC.dylib，或 --dylib 指定路径")
        return 1

    tmp_dir = tempfile.mkdtemp(prefix="nbagc_")
    src_root = tmp_dir
    if os.path.isdir(args.input):
        # 始终在临时目录的副本上操作，绝不改动原始解包目录
        payload_src = None
        for dirpath, dirnames, filenames in os.walk(args.input):
            if os.path.basename(dirpath) == "Payload":
                payload_src = dirpath
                break
        if payload_src is None:
            print("[!] %s 下没有 Payload/ 目录" % args.input)
            return 1
        print("[*] 复制 Payload 到临时目录 ...")
        shutil.copytree(payload_src, os.path.join(tmp_dir, "Payload"))
    else:
        print("[*] 解压 %s ..." % args.input)
        with zipfile.ZipFile(args.input) as zf:
            zf.extractall(tmp_dir)

    app_dir, exe_path, info = find_app_and_exec(src_root)
    if not app_dir:
        print("[!] 没在 %s 下找到 Payload/*.app" % src_root)
        return 1
    print("[+] app = %s" % app_dir)
    print("[+] bundle = %s, executable = %s, version = %s" % (
        info.get("CFBundleIdentifier"), info.get("CFBundleExecutable"), info.get("CFBundleShortVersionString")))

    # 打开 Documents 可见（"文件"App 里能看到 nbagc_trace.log）
    try:
        if not info.get("UIFileSharingEnabled"):
            info_path = os.path.join(app_dir, "Info.plist")
            info["UIFileSharingEnabled"] = True
            info["LSSupportsOpeningDocumentsInPlace"] = True
            with open(info_path, "wb") as f:
                plistlib.dump(info, f)
            print("[+] enabled UIFileSharingEnabled / LSSupportsOpeningDocumentsInPlace in Info.plist")
    except Exception as e:
        print("[!] Info.plist patch skipped: %s" % e)

    dylib_name = os.path.basename(args.dylib)
    load_path = args.load_path or ("@executable_path/Frameworks/%s" % dylib_name)

    frameworks = os.path.join(app_dir, "Frameworks")
    os.makedirs(frameworks, exist_ok=True)
    dst_dylib = os.path.join(frameworks, dylib_name)
    shutil.copyfile(args.dylib, dst_dylib)
    print("[+] copied dylib -> Frameworks/%s" % dylib_name)

    rc = add_loadcmd.process(exe_path, load_path, exe_path, show=True)
    if rc != 0:
        print("[!] add_loadcmd failed")
        return 1

    # 打包期静态补丁：8 个状态 getter + 4 个 GC 展示入口（运行时不碰 __TEXT，避开 codesign Invalid Page）
    if not args.no_static_patch:
        print("[*] 静态补丁（ARCADEONLINE/GCU getter + GC show* 展示入口）...", flush=True)
        rc2 = patch_static.apply(exe_path, show=True)
        if rc2 != 0:
            print("[!] patch_static failed")
            return 1

    out_abs = os.path.abspath(args.output)
    os.makedirs(os.path.dirname(out_abs), exist_ok=True)
    if os.path.exists(out_abs):
        os.remove(out_abs)

    print("[*] 重新打包 -> %s" % out_abs)
    count = 0
    with zipfile.ZipFile(out_abs, "w", zipfile.ZIP_DEFLATED, compresslevel=1) as zf:
        for dirpath, dirnames, filenames in os.walk(src_root):
            dirnames.sort()
            for fn in sorted(filenames):
                full = os.path.join(dirpath, fn)
                arc = os.path.relpath(full, src_root).replace("\\", "/")
                if arc.startswith("Payload/") or arc == "Payload":
                    add_to_zip(zf, full, arc)
                    count += 1
    print("[+] done: %d files, %.1f MB" % (count, os.path.getsize(out_abs) / 1024.0 / 1024.0))
    print("[!] 输出为未重签 IPA：TrollStore 可直接装；普通未越狱设备需 Sideloadly/AltStore 用 Apple ID 重签")
    if tmp_dir:
        shutil.rmtree(tmp_dir, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
