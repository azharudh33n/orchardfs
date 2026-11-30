#!/usr/bin/env bash
# Build Orchard test fixtures on macOS.
#
# For each filesystem variant: create a GPT disk image with hdiutil, fill it
# with deterministic content, record a manifest while mounted, then export a
# raw full-disk image (gzip).
#
# Usage: scripts/fixtures/make-fixtures.sh <output-dir>
set -euo pipefail

OUT="$(cd "${1:?output dir}" && pwd)"
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

ENCRYPTED_PASSWORD="orchard-test-password"

mount_point_of() {
  # Last "/Volumes/..." field of hdiutil attach output.
  grep -o '/Volumes/.*' | tail -n 1
}

populate() {
  local root="$1" fs_kind="$2"
  cd "$root"

  printf 'Hello, Orchard!\n' > hello.txt
  : > empty.txt

  mkdir -p data
  python3 - <<'PY'
import random
r = random.Random(42)
open("data/random-256k.bin", "wb").write(r.randbytes(256 * 1024))
open("data/big-1m.bin", "wb").write(r.randbytes(1024 * 1024))
# Interleave growth of one file with new filler files to fragment it.
import os
os.makedirs("filler", exist_ok=True)
with open("fragmented.bin", "wb") as frag:
    for i in range(40):
        frag.write(r.randbytes(16 * 1024))
        frag.flush(); os.fsync(frag.fileno())
        with open(f"filler/f{i:02}.bin", "wb") as f:
            f.write(r.randbytes(16 * 1024))
            f.flush(); os.fsync(f.fileno())
# Many small files force multi-node catalog / fs-tree B-trees.
os.makedirs("many", exist_ok=True)
for i in range(600):
    open(f"many/file_{i:04}.txt", "w").write(f"{i}\n")
# Unicode and awkward names (Python writes NFC; the filesystem stores its own form).
names = ["café.txt", "日本語.txt", "emoji-😀.txt", "name with spaces & (parens).txt", "MiXeD-Case.TXT"]
for n in names:
    open(n, "w").write(n + "\n")
os.makedirs("Ünïcödé dir", exist_ok=True)
open("Ünïcödé dir/inner.txt", "w").write("inner\n")
PY

  mkdir -p deep/a/b/c/d/e/f/g/h
  printf 'leaf\n' > deep/a/b/c/d/e/f/g/h/leaf.txt

  ln -s hello.txt link-to-hello
  ln -s /tmp/orchard-absolute-target abs-link
  ln -s deep dir-link
  ln -s does-not-exist dangling-link

  printf 'shared by two names\n' > hard-a.txt
  ln hard-a.txt hard-b.txt

  xattr -w com.orchard.text "small value" hello.txt
  xattr -wx com.orchard.binary "00 01 02 FF FE" hello.txt
  python3 -c "print('x' * 5000, end='')" > /tmp/bigxattr
  xattr -w com.orchard.big "$(cat /tmp/bigxattr)" empty.txt

  printf 'data fork\n' > rsrc.txt
  printf 'resource fork contents\n' > rsrc.txt/..namedfork/rsrc

  printf 'hidden file\n' > hidden.txt
  chflags hidden hidden.txt

  # Compressed files (decmpfs). ditto chooses the codec macOS uses by default.
  mkdir -p /tmp/orchard-comp
  python3 - <<'PY'
import random
r = random.Random(7)
words = [b"apple", b"orchard", b"windows", b"disk", b"volume", b"extent", b"node"]
open("/tmp/orchard-comp/compressed-small.txt", "wb").write(b"orchard " * 300)
open("/tmp/orchard-comp/compressed-large.txt", "wb").write(b" ".join(r.choice(words) for _ in range(400_000)))
PY
  mkdir -p compressed
  ditto --hfsCompression /tmp/orchard-comp/compressed-small.txt compressed/compressed-small.txt
  ditto --hfsCompression /tmp/orchard-comp/compressed-large.txt compressed/compressed-large.txt
  rm -rf /tmp/orchard-comp

  if [ "$fs_kind" = apfs ]; then
    python3 -c "
f = open('sparse.bin', 'wb'); f.seek(8 * 1024 * 1024); f.write(b'end'); f.close()"
  fi

  sync
  cd - > /dev/null
}

make_fixture() {
  local name="$1" hdiutil_fs="$2" fs_kind="$3" case_sensitive="$4"
  local volname="ORCHARD"
  local img="$WORK/$name.dmg"

  echo "=== $name ($hdiutil_fs)"
  hdiutil create -quiet -size 64m -fs "$hdiutil_fs" -volname "$volname" -layout GPTSPUD -type UDIF "$img"
  local attach_out mnt
  attach_out="$(hdiutil attach -nobrowse -noverify -owners on "$img")"
  echo "$attach_out"
  mnt="$(echo "$attach_out" | mount_point_of)"
  sudo chown "$(id -u)" "$mnt"

  if [ "$name" = apfs-encrypted ]; then
    # A small container holds one volume: replace it with an encrypted one.
    local container volume_dev
    container="$(diskutil info -plist "$mnt" | plutil -extract APFSContainerReference raw -)"
    volume_dev="$(diskutil info -plist "$mnt" | plutil -extract DeviceIdentifier raw -)"
    sudo diskutil apfs deleteVolume "$volume_dev"
    sudo diskutil apfs addVolume "$container" APFS "$volname" -passphrase "$ENCRYPTED_PASSWORD"
    mnt="/Volumes/$volname"
    sudo chown "$(id -u)" "$mnt"
    printf 'top secret\n' > "$mnt/secret.txt"
    mkdir -p "$mnt/folder"
    printf 'inside\n' > "$mnt/folder/inner.txt"
    sync
  else
    populate "$mnt" "$fs_kind"
  fi
  python3 "$HERE/manifest.py" "$mnt" "$name" "$fs_kind" "$case_sensitive" "$volname" > "$OUT/$name.manifest.json"

  hdiutil detach -quiet "$mnt" || hdiutil detach -force "$mnt"
  hdiutil convert -quiet "$img" -format UDTO -o "$WORK/$name"
  gzip -9 -c "$WORK/$name.cdr" > "$OUT/$name.img.gz"
  ls -l "$OUT/$name.img.gz"
}

make_fixture hfsplus-basic "HFS+" hfsplus false
make_fixture hfsplus-journaled "Journaled HFS+" hfsplus false
make_fixture hfsx-cs "Case-sensitive Journaled HFS+" hfsx true
make_fixture apfs-basic "APFS" apfs false
make_fixture apfs-cs "Case-sensitive APFS" apfs true
make_fixture apfs-encrypted "APFS" apfs false

cat > "$OUT/SOURCE.md" <<EOF
Generated by scripts/fixtures/make-fixtures.sh on $(sw_vers -productName) $(sw_vers -productVersion) ($(uname -m)), $(date -u +%Y-%m-%dT%H:%M:%SZ).
apfs-encrypted volume is encrypted with password: $ENCRYPTED_PASSWORD
EOF
