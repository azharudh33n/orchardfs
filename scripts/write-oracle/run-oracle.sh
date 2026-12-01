#!/usr/bin/env bash
# macOS oracle for Orchard's HFS+ writer (runs on a macOS runner).
#
# Usage:
#   scripts/write-oracle/run-oracle.sh <orchard-writetest> <base.img> <work-dir> \
#       <failures-dir> <cases> <crash-every> <crash-cuts>
#
# For seed = 1..cases, `orchard-writetest export` runs a random operation
# sequence on a copy of <base.img> (checked against the model in process)
# and writes the final image, its manifest and, every <crash-every> seeds,
# <crash-cuts> crash-cut images. Then:
#
# Final image (cleanly unmounted by Orchard):
#   attach read-only, `fsck_hfs -fn` must say OK, mount read-only, every
#   file must match the manifest (scripts/write-oracle/compare.py).
#
# Crash images, by the mode the export recorded (research R1,
# org/research/hfs-write.md: the kernel replays a journal only when
# lastMountedVersion is 'HFSJ'):
#   journal  (HFSJ): 1) `fsck_hfs -fn` on the raw image (it simulates the
#            replay) must say OK. 2) On a disposable copy: attach, mount
#            read-write with mount_hfs so the kernel replays the journal as
#            on a Mac, unmount; lastMountedVersion must not be 'fsck' (no
#            repair happened); `fsck_hfs -fn` must say OK; mount read-only;
#            the "must" entries (state at the last sync) must be present.
#            3) Informative: mount the original read-only (no replay
#            possible on a read-only device) and log whether it mounts.
#            4) Orchard's recovered image (Orchard replayed and unmounted):
#            fsck OK and "must" entries present.
#   fsck     (safe mode 'ORCH' + inconsistent bit, or non-journaled): macOS
#            would run `fsck_hfs -y` before mounting. `fsck_hfs -fn` on the
#            raw image is logged (expected dirty). On a disposable copy:
#            `fsck_hfs -fy`, then `fsck_hfs -fn` must say OK, then the
#            "must" entries must be present (synced operations survived).
#   clean_flag: the volume claims to be clean: `fsck_hfs -fn` must say OK
#            and the "must" entries must be present.
# The original crash image is never attached read-write.
#
# Failing cases (images gzipped, logs, manifests) go to <failures-dir>.
set -uo pipefail

TOOL="${1:?tool}"
BASE="${2:?base image}"
WORK="${3:?work dir}"
FAILDIR="${4:?failures dir}"
CASES="${5:?cases}"
CRASH_EVERY="${6:?crash every}"
CRASH_CUTS="${7:?crash cuts}"
HERE="$(cd "$(dirname "$0")" && pwd)"

for n in "$CASES" "$CRASH_EVERY" "$CRASH_CUTS"; do
  case "$n" in ''|*[!0-9]*) echo "not a number: $n" >&2; exit 2 ;; esac
done
mkdir -p "$WORK" "$FAILDIR"
MNT="$WORK/mnt"
mkdir -p "$MNT"

ATTACHED=""
detach() {
  if [ -n "$ATTACHED" ]; then
    sudo umount "$MNT" 2>/dev/null || true
    hdiutil detach -quiet "$ATTACHED" 2>/dev/null || hdiutil detach -force "$ATTACHED" >/dev/null 2>&1 || true
    ATTACHED=""
  fi
}
trap detach EXIT

# attach <image> <ro|rw> -> sets ATTACHED (/dev/diskN) and PART (/dev/diskNsM).
attach() {
  local img="$1" mode="$2" out flags=(-imagekey diskimage-class=CRawDiskImage -nomount -nobrowse -noverify)
  [ "$mode" = ro ] && flags+=(-readonly)
  out="$(hdiutil attach "${flags[@]}" "$img")" || return 1
  ATTACHED="$(echo "$out" | awk 'NR==1 {print $1}')"
  PART="$(echo "$out" | awk '/Apple_HFS|48465300-0000-11AA-AA11-00306543ECAC/ {print $1; exit}')"
  [ -n "$PART" ] || { echo "no HFS partition in: $out"; return 1; }
}

# fsck_ok <log> : fsck_hfs -fn on $PART, 0 when the volume is OK.
fsck_ok() {
  local log="$1" rc
  sudo fsck_hfs -fn "${PART/disk/rdisk}" >"$log" 2>&1
  rc=$?
  [ $rc -eq 0 ] && grep -q "appears to be OK" "$log"
}

last_mounted() {
  sudo dd if="${PART/disk/rdisk}" bs=512 skip=2 count=1 2>/dev/null | dd bs=1 skip=8 count=4 2>/dev/null
}

# mount_check <manifest> <log> [rw] : mount $PART, compare, unmount.
mount_check() {
  local manifest="$1" log="$2" opts="rdonly,nobrowse"
  [ "${3:-}" = rw ] && opts="nobrowse"
  sudo mount -t hfs -o "$opts" "$PART" "$MNT" >>"$log" 2>&1 || { echo "mount ($opts) failed" >>"$log"; return 1; }
  if [ -n "$manifest" ]; then
    sudo python3 -I "$HERE/compare.py" "$MNT" "$manifest" >>"$log" 2>&1
    local rc=$?
    sudo umount "$MNT" >>"$log" 2>&1
    return $rc
  fi
  sudo umount "$MNT" >>"$log" 2>&1
}

check_final() {
  local img="$1" manifest="$2" log="$3"
  attach "$img" ro >>"$log" 2>&1 || return 1
  fsck_ok "$log.fsck" || { cat "$log.fsck" >>"$log"; detach; return 1; }
  mount_check "$manifest" "$log" || { detach; return 1; }
  detach
}

check_crash() {
  local img="$1" must="$2" log="$3" mode rec copy
  mode="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["crash_mode"])' "$must")"
  copy="$img.copy"
  echo "crash mode: $mode" >>"$log"
  case "$mode" in
    journal)
      attach "$img" ro >>"$log" 2>&1 || return 1
      fsck_ok "$log.fsck-raw" || { echo "fsck -fn on raw journal-mode image failed:" >>"$log"; cat "$log.fsck-raw" >>"$log"; detach; return 1; }
      if mount_check "$must" "$log.ro-mount"; then
        echo "info: read-only mount of the raw image matches the must list" >>"$log"
      else
        echo "info: read-only mount of the raw image does not match (no replay on a read-only device?)" >>"$log"
      fi
      detach
      cp "$img" "$copy"
      attach "$copy" rw >>"$log" 2>&1 || return 1
      mount_check "" "$log" rw || { echo "read-write mount (kernel journal replay) failed" >>"$log"; detach; return 1; }
      if [ "$(last_mounted)" = "fsck" ]; then echo "macOS repaired the volume during mount" >>"$log"; detach; return 1; fi
      fsck_ok "$log.fsck-replayed" || { cat "$log.fsck-replayed" >>"$log"; detach; return 1; }
      mount_check "$must" "$log" || { detach; return 1; }
      detach
      rm -f "$copy"
      rec="${img%.img}.recovered.img"
      if [ -f "$rec" ]; then
        attach "$rec" ro >>"$log" 2>&1 || return 1
        fsck_ok "$log.fsck-recovered" || { echo "Orchard-recovered image:" >>"$log"; cat "$log.fsck-recovered" >>"$log"; detach; return 1; }
        mount_check "$must" "$log" || { detach; return 1; }
        detach
      fi
      ;;
    fsck)
      attach "$img" ro >>"$log" 2>&1 || return 1
      fsck_ok "$log.fsck-raw" && echo "info: raw image already passes fsck" >>"$log"
      detach
      cp "$img" "$copy"
      attach "$copy" rw >>"$log" 2>&1 || return 1
      sudo fsck_hfs -fy "${PART/disk/rdisk}" >"$log.fsck-repair" 2>&1
      echo "fsck_hfs -fy exit $?" >>"$log"
      fsck_ok "$log.fsck-after" || { echo "volume not OK after repair:" >>"$log"; cat "$log.fsck-after" >>"$log"; detach; return 1; }
      mount_check "$must" "$log" || { detach; return 1; }
      detach
      rm -f "$copy"
      ;;
    clean_flag)
      check_final "$img" "$must" "$log" || return 1
      ;;
    *) echo "unknown crash mode $mode" >>"$log"; return 1 ;;
  esac
}

failures=0
crash_checked=0
for seed in $(seq 1 "$CASES"); do
  out="$WORK/case"
  rm -rf "$out"; mkdir -p "$out"
  cuts=0
  if [ "$CRASH_EVERY" -gt 0 ] && [ $((seed % CRASH_EVERY)) -eq 0 ]; then cuts="$CRASH_CUTS"; fi
  log="$out/oracle.log"
  ok=1
  if ! "$TOOL" export --image "$BASE" --seed "$seed" --out "$out" --crash-cuts "$cuts" >"$out/export.log" 2>&1; then
    echo "seed $seed: in-process check failed" | tee -a "$log"
    tail -n 40 "$out/export.log"
    ok=0
  fi
  name="$(basename "$(ls "$out"/*.manifest.json 2>/dev/null | head -n 1)" .manifest.json)"
  if [ -n "$name" ] && [ -f "$out/$name.img" ]; then
    if ! check_final "$out/$name.img" "$out/$name.manifest.json" "$log"; then
      echo "seed $seed: final image failed the macOS check" | tee -a "$log"
      ok=0
    fi
    for must in "$out"/"$name".crash*.must.json; do
      [ -f "$must" ] || continue
      crash_checked=$((crash_checked + 1))
      if ! check_crash "${must%.must.json}.img" "$must" "$log"; then
        echo "seed $seed: crash image $(basename "$must" .must.json) failed" | tee -a "$log"
        ok=0
      fi
    done
  elif [ $ok -eq 1 ]; then
    echo "seed $seed: no image exported" | tee -a "$log"
    ok=0
  fi
  if [ $ok -eq 0 ]; then
    failures=$((failures + 1))
    dest="$FAILDIR/seed-$seed"
    mkdir -p "$dest"
    for f in "$out"/*; do
      case "$f" in
        # Keep the images of the first 10 failing cases only (artifact size).
        *.img) [ "$failures" -le 10 ] && gzip -c "$f" >"$dest/$(basename "$f").gz" ;;
        *) cp "$f" "$dest/" ;;
      esac
    done
    cat "$log"
  fi
  rm -rf "$out"
  [ $((seed % 25)) -ne 0 ] || echo "progress: $seed/$CASES cases, $failures failing, $crash_checked crash images"
done

summary="$(basename "$BASE"): $CASES cases, $crash_checked crash images, $failures failing case(s)"
echo "$summary"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then echo "- $summary" >>"$GITHUB_STEP_SUMMARY"; fi
[ "$failures" -eq 0 ]
