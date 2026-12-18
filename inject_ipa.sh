#!/usr/bin/env bash
# inject_ipa.sh —— 把 out/NBAGC.dylib 注入解包后的 IPA 并重签（macOS）
# 依赖：unzip / zip / insert_dylib 或 optool / codesign（+ 可选 ldid）
# 用法：
#   ./inject_ipa.sh /path/to/nba2k27.ipa [/path/to/out.ipa]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
APP_NAME="NBA 2K27 Arcade Edition"
DYLIB="$ROOT/out/NBAGC.dylib"
LOAD_PATH="@executable_path/Frameworks/NBAGC.dylib"
IDENTITY="${CODESIGN_IDENTITY:--}"

IPA="${1:?usage: ./inject_ipa.sh input.ipa [output.ipa]}"
OUT_IPA="${2:-$ROOT/out/nba2k27_NBAGC.ipa}"
mkdir -p "$(dirname "$OUT_IPA")"
case "$OUT_IPA" in
  /*) ;;
  *) OUT_IPA="$(cd "$(dirname "$OUT_IPA")" && pwd)/$(basename "$OUT_IPA")" ;;
esac
case "$OUT_IPA" in
  /*) ;;
  *) OUT_IPA="$(cd "$(dirname "$OUT_IPA")" && pwd)/$(basename "$OUT_IPA")" ;;
esac

[ -f "$DYLIB" ] || { echo "[!] missing $DYLIB, run ./build_clang.sh first" >&2; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
unzip -q "$IPA" -d "$WORK"

APP="$WORK/Payload/$APP_NAME.app"
BIN="$APP/$APP_NAME"
[ -f "$BIN" ] || { echo "[!] executable not found: $BIN" >&2; exit 1; }

# 1) 放入 dylib
mkdir -p "$APP/Frameworks"
cp "$DYLIB" "$APP/Frameworks/NBAGC.dylib"
echo "[+] copied NBAGC.dylib -> Frameworks/"

# 2) 给主二进制加 LC_LOAD_DYLIB
if command -v insert_dylib >/dev/null 2>&1; then
  insert_dylib --strip-codesig --inplace "$LOAD_PATH" "$BIN"
elif command -v optool >/dev/null 2>&1; then
  optool install -c load -p "$LOAD_PATH" -t "$BIN"
else
  # 无第三方工具时用自带纯 Python 注入器（不依赖 Xcode/lief）
  python3 "$ROOT/add_loadcmd.py" "$BIN" "$LOAD_PATH" --print
fi
echo "[+] injected LC_LOAD_DYLIB: $LOAD_PATH"

# 3) 提取原 entitlements（保留 game-center / appattest / application-identifier）
ENT="$WORK/entitlements.plist"
if codesign -d --entitlements :- "$APP" > "$ENT" 2>/dev/null && [ -s "$ENT" ]; then
  echo "[+] extracted entitlements -> $(wc -c < "$ENT" | tr -d ' ') bytes"
else
  echo "[!] failed to extract entitlements, will sign without them"
  rm -f "$ENT"
fi

# 4) 逐个签 Frameworks 内的 dylib
while IFS= read -r f; do
  codesign --force --sign "$IDENTITY" "$f" >/dev/null
done < <(find "$APP/Frameworks" -type f -name "*.dylib")
echo "[+] re-signed Frameworks/*.dylib"

# 5) 签主 app（带 entitlements）
if [ -f "$ENT" ]; then
  codesign --force --sign "$IDENTITY" --entitlements "$ENT" "$APP"
else
  codesign --force --sign "$IDENTITY" "$APP"
fi
echo "[+] re-signed app bundle"

# 6) 打包
rm -f "$OUT_IPA"
( cd "$WORK" && zip -qry "$OUT_IPA" Payload )
echo "[+] output: $OUT_IPA"
