#!/usr/bin/env bash
# Make a fresh 64 MB HFS+ disk image on macOS for the write oracle.
#
# Usage: scripts/write-oracle/make-image.sh <type> <output.img>
#   type: hfsplus | hfsplus-journaled | hfsx | hfsx-journaled
#
# The volume gets a small macOS-written tree (same style as
# scripts/fixtures/make-fixtures.sh): Unicode names, a 300-entry folder
# (multi-node catalog), a fragmented file, a hard link, symlinks, a hidden
# file, an extended attribute and a compressed file. The output is a raw
# full-disk image (GPT + one volume).
set -euo pipefail

TYPE="${1:?type}"
OUT="${2:?output image}"
case "$TYPE" in
  hfsplus) FS="HFS+" ;;
  hfsplus-journaled) FS="Journaled HFS+" ;;
  hfsx) FS="Case-sensitive HFS+" ;;
  hfsx-journaled) FS="Case-sensitive Journaled HFS+" ;;
  *) echo "unknown type $TYPE" >&2; exit 2 ;;
esac

WORK="$(mktemp -d)"
MNT=""
cleanup() {
  if [ -n "$MNT" ]; then hdiutil detach -quiet "$MNT" 2>/dev/null || hdiutil detach -force "$MNT" || true; fi
  rm -rf "$WORK"
}
trap cleanup EXIT

hdiutil create -quiet -size 64m -fs "$FS" -volname ORCHARD -layout GPTSPUD -type UDIF "$WORK/v.dmg"
MNT="$(hdiutil attach -nobrowse -noverify -owners on "$WORK/v.dmg" | grep -o '/Volumes/.*' | tail -n 1)"
sudo chown "$(id -u)" "$MNT"

(
  cd "$MNT"
  python3 - <<'PY'
import os, random
r = random.Random(11)
open("hello.txt", "w").write("Hello, Orchard!\n")
open("empty.txt", "w").close()
os.makedirs("many", exist_ok=True)
for i in range(300):
    open(f"many/n{i:04}.txt", "w").write(f"{i}\n")
for n in ["café.txt", "日本語.txt", "emoji-😀.txt", "MiXeD-Case.TXT", "한국어.txt"]:
    open(n, "w").write(n + "\n")
os.makedirs("Ünïcödé dir/sub", exist_ok=True)
open("Ünïcödé dir/sub/inner.txt", "w").write("inner\n")
with open("fragmented.bin", "wb") as frag:
    for i in range(12):
        frag.write(r.randbytes(8192)); frag.flush(); os.fsync(frag.fileno())
        with open(f"many/filler{i:02}.bin", "wb") as f:
            f.write(r.randbytes(8192)); f.flush(); os.fsync(f.fileno())
open("big.bin", "wb").write(r.randbytes(700 * 1024))
PY
  printf 'shared\n' > hard-a.txt
  ln hard-a.txt hard-b.txt
  ln -s hello.txt link-to-hello
  ln -s does-not-exist dangling-link
  printf 'hidden\n' > hidden.txt
  chflags hidden hidden.txt
  xattr -w com.orchard.text "small value" hello.txt
  python3 -c "print('orchard ' * 2000, end='')" > "$WORK/comp.txt"
  ditto --hfsCompression "$WORK/comp.txt" compressed.txt
  sync
)

hdiutil detach -quiet "$MNT" || hdiutil detach -force "$MNT"
MNT=""
hdiutil convert -quiet "$WORK/v.dmg" -format UDTO -o "$WORK/raw"
mv "$WORK/raw.cdr" "$OUT"
ls -l "$OUT"
