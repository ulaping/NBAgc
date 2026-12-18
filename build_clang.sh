#!/usr/bin/env bash
# build_clang.sh —— 在 macOS + Xcode 上直编 NBAGC.dylib（不依赖 Theos）
# 用法：
#   ./build_clang.sh            # 编 arm64 + arm64e，失败自动退回 arm64
#   ARCHS=arm64 ./build_clang.sh
set -uo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
OUT="$ROOT/out"
MIN_IOS="17.0"
mkdir -p "$OUT"

if ! command -v xcrun >/dev/null 2>&1; then
  echo "[!] 需要 macOS + Xcode Command Line Tools（xcrun / iphoneos SDK）" >&2
  exit 1
fi

SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
CLANG="$(xcrun --sdk iphoneos --find clang)"
echo "[*] SDK   = $SDK"
echo "[*] CLANG = $CLANG"

build_arch() {
  local arch="$1"
  local out="$OUT/NBAGC.$arch.dylib"
  local target="$arch-apple-ios$MIN_IOS"
  "$CLANG" -target "$target" \
    -isysroot "$SDK" \
    -fobjc-arc -O2 -Wall -Wno-unused-function \
    -dynamiclib \
    -install_name "@executable_path/Frameworks/NBAGC.dylib" \
    -framework Foundation -framework UIKit -framework GameKit \
    -Wl,-undefined,dynamic_lookup \
    -o "$out" "$ROOT/NBAGC.m"
}

ARCHS_TO_BUILD="${ARCHS:-arm64 arm64e}"
SLICES=()
for a in $ARCHS_TO_BUILD; do
  echo "[*] building $a ..."
  if build_arch "$a"; then
    SLICES+=("$OUT/NBAGC.$a.dylib")
    echo "[+] built $OUT/NBAGC.$a.dylib"
  else
    echo "[!] $a build failed, skip"
  fi
done

if [ "${#SLICES[@]}" -eq 0 ]; then
  echo "[!] no slice built" >&2
  exit 1
fi

FINAL="$OUT/NBAGC.dylib"
if [ "${#SLICES[@]}" -gt 1 ]; then
  lipo -create "${SLICES[@]}" -output "$FINAL"
else
  cp "${SLICES[0]}" "$FINAL"
fi
echo "[+] lipo -> $FINAL"
lipo -info "$FINAL" || true

if command -v ldid >/dev/null 2>&1; then
  ldid -S "$FINAL" && echo "[+] ldid -S (ad-hoc) ok"
elif command -v codesign >/dev/null 2>&1; then
  codesign --force --sign - "$FINAL" && echo "[+] codesign ad-hoc ok"
fi

echo "[+] done: $FINAL"
