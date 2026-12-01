#!/usr/bin/env python3
"""Compare a mounted volume with a manifest written by `orchard-writetest export`.

Usage:
  compare.py <mount-point> <manifest.json>
  compare.py --self-test

The manifest uses the fixture schema (tests/fixtures/README.md). Extra keys:
  subset: true        entries are a minimum (crash images): extra paths are OK
  hidden_flag: bool   Finder invisible flag (UF_HIDDEN on macOS)
  created, modified   Unix seconds (st_birthtime, st_mtime)
  crash_mode          informational

Checked per entry: type, size, SHA-256, symlink target, link count, hidden
flag, times; across entries: files that share a manifest "inode" share an
inode on the volume and the others do not. Paths are compared exactly (no
Unicode normalization): HFS+ must store the names Orchard was expected to
write.

Exit status: 0 match, 1 mismatch, 2 usage or I/O error.
"""

import hashlib
import json
import os
import stat
import sys
import tempfile

UF_HIDDEN = 0x8000
EXCLUDE = {
    ".Spotlight-V100",
    ".fseventsd",
    ".Trashes",
    ".journal",
    ".journal_info_block",
    ".HFS+ Private Directory Data\r",
    "\0\0\0\0HFS+ Private Data",
    ".DS_Store",
}


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def scan(root):
    """path -> (lstat result, full path) for everything below root."""
    out = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        if dirpath == root:
            dirnames[:] = [d for d in dirnames if d not in EXCLUDE]
            filenames = [f for f in filenames if f not in EXCLUDE]
        for n in dirnames + filenames:
            full = os.path.join(dirpath, n)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            out[rel] = (os.lstat(full), full)
    return out


def kind(st):
    if stat.S_ISLNK(st.st_mode):
        return "symlink"
    if stat.S_ISDIR(st.st_mode):
        return "dir"
    if stat.S_ISREG(st.st_mode):
        return "file"
    return "other"


def compare(root, manifest):
    problems = []
    actual = scan(root)
    subset = bool(manifest.get("subset"))
    groups = {}
    for e in manifest["entries"]:
        p = e["path"]
        if p not in actual:
            problems.append(f"missing: {p!r}")
            continue
        st, full = actual[p]
        k = kind(st)
        if k != e["type"]:
            problems.append(f"{p!r}: type {k}, expected {e['type']}")
            continue
        if k == "file":
            if st.st_size != e["size"]:
                problems.append(f"{p!r}: size {st.st_size}, expected {e['size']}")
            elif sha256(full) != e["sha256"]:
                problems.append(f"{p!r}: content differs")
            if "nlink" in e and st.st_nlink != e["nlink"]:
                problems.append(f"{p!r}: nlink {st.st_nlink}, expected {e['nlink']}")
            groups.setdefault(e.get("inode"), set()).add(st.st_ino)
        if k == "symlink" and os.readlink(full) != e.get("target"):
            problems.append(f"{p!r}: target {os.readlink(full)!r}, expected {e.get('target')!r}")
        if "hidden_flag" in e and hasattr(st, "st_flags"):
            hidden = bool(st.st_flags & UF_HIDDEN)
            if hidden != e["hidden_flag"]:
                problems.append(f"{p!r}: hidden flag {hidden}, expected {e['hidden_flag']}")
        if "modified" in e and int(st.st_mtime) != e["modified"]:
            problems.append(f"{p!r}: mtime {int(st.st_mtime)}, expected {e['modified']}")
        if "created" in e and hasattr(st, "st_birthtime") and int(st.st_birthtime) != e["created"]:
            problems.append(f"{p!r}: birthtime {int(st.st_birthtime)}, expected {e['created']}")
    seen = {}
    for g, inodes in groups.items():
        if len(inodes) != 1:
            problems.append(f"manifest inode {g}: files are not hard links of one file ({sorted(inodes)})")
        for ino in inodes:
            if ino in seen and seen[ino] != g:
                problems.append(f"volume inode {ino} shared by manifest inodes {seen[ino]} and {g}")
            seen[ino] = g
    if not subset:
        want = {e["path"] for e in manifest["entries"]}
        for p in sorted(set(actual) - want):
            problems.append(f"extra on volume: {p!r}")
    return problems


def self_test():
    with tempfile.TemporaryDirectory() as root:
        os.makedirs(os.path.join(root, "d", "e"))
        with open(os.path.join(root, "d", "a.txt"), "wb") as f:
            f.write(b"hello")
        os.link(os.path.join(root, "d", "a.txt"), os.path.join(root, "b.txt"))
        digest = hashlib.sha256(b"hello").hexdigest()
        m = {
            "entries": [
                {"path": "b.txt", "type": "file", "size": 5, "sha256": digest, "inode": 9, "nlink": 2},
                {"path": "d", "type": "dir", "inode": 1},
                {"path": "d/a.txt", "type": "file", "size": 5, "sha256": digest, "inode": 9, "nlink": 2},
                {"path": "d/e", "type": "dir", "inode": 2},
            ]
        }
        assert compare(root, m) == [], compare(root, m)
        bad = json.loads(json.dumps(m))
        bad["entries"][0]["sha256"] = "0" * 64
        bad["entries"][2]["inode"] = 10
        del bad["entries"][3]
        found = compare(root, bad)
        assert any("content" in p for p in found), found
        assert any("hard links" in p or "shared" in p for p in found), found
        assert any("extra" in p for p in found), found
        bad["subset"] = True
        assert not any("extra" in p for p in compare(root, bad))
    print("compare.py self-test ok")


def main():
    if sys.argv[1:] == ["--self-test"]:
        self_test()
        return 0
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    root, manifest_path = sys.argv[1:3]
    with open(manifest_path, encoding="utf-8") as f:
        manifest = json.load(f)
    problems = compare(root, manifest)
    for p in problems[:50]:
        print(p)
    if problems:
        print(f"{len(problems)} problem(s) comparing {root} with {manifest_path}")
        return 1
    print(f"ok: {len(manifest['entries'])} entries match {manifest_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
