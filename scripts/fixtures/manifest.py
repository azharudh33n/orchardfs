"""Record the contents of a mounted test volume as JSON (runs on macOS).

Usage: manifest.py <mount-point> <name> <fs> <case_sensitive true|false> <volume_name>
Schema: tests/fixtures/README.md
"""

import ctypes
import ctypes.util
import hashlib
import json
import os
import stat
import sys

UF_COMPRESSED = 0x20
XATTR_NOFOLLOW = 0x0001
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

libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
libc.listxattr.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int]
libc.listxattr.restype = ctypes.c_ssize_t
libc.getxattr.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int]
libc.getxattr.restype = ctypes.c_ssize_t


def xattrs(path):
    p = os.fsencode(path)
    size = libc.listxattr(p, None, 0, XATTR_NOFOLLOW)
    if size <= 0:
        return {}
    buf = ctypes.create_string_buffer(size)
    libc.listxattr(p, buf, size, XATTR_NOFOLLOW)
    out = {}
    for raw in buf.raw[:size].split(b"\0"):
        if not raw:
            continue
        n = libc.getxattr(p, raw, None, 0, 0, XATTR_NOFOLLOW)
        val = ctypes.create_string_buffer(max(n, 1))
        n = libc.getxattr(p, raw, val, n, 0, XATTR_NOFOLLOW)
        out[raw.decode("utf-8")] = val.raw[: max(n, 0)].hex()
    return out


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    root, name, fs, case_sensitive, volume_name = sys.argv[1:6]
    entries = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDE)
        for n in sorted(dirnames) + sorted(f for f in filenames if f not in EXCLUDE):
            full = os.path.join(dirpath, n)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            st = os.lstat(full)
            e = {"path": rel, "inode": st.st_ino, "nlink": st.st_nlink}
            if stat.S_ISLNK(st.st_mode):
                e.update(type="symlink", target=os.readlink(full))
            elif stat.S_ISDIR(st.st_mode):
                e.update(type="dir")
            else:
                e.update(
                    type="file",
                    size=st.st_size,
                    sha256=sha256(full),
                    compressed=bool(st.st_flags & UF_COMPRESSED),
                )
            x = xattrs(full)
            if x:
                e["xattrs"] = x
            entries.append(e)
    json.dump(
        {
            "name": name,
            "fs": fs,
            "case_sensitive": case_sensitive == "true",
            "volume_name": volume_name,
            "entries": entries,
        },
        sys.stdout,
        indent=1,
        ensure_ascii=False,
    )


main()
