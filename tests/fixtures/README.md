# Test fixtures

Real disk images made on macOS by `.github/workflows/fixtures.yml` (script: `scripts/fixtures/make-fixtures.sh`).

Each fixture is two files:

- `<name>.img.gz`: gzip of a raw full-disk image (GPT + one volume), made with `hdiutil convert -format UDTO`.
- `<name>.manifest.json`: what the volume contains, recorded on macOS while the image was mounted.

## Manifest schema

```json
{
  "name": "hfsplus-basic",
  "fs": "hfsplus | hfsx | apfs",
  "case_sensitive": false,
  "volume_name": "MMTEST",
  "entries": [
    {
      "path": "dir/file.txt",
      "type": "file | dir | symlink",
      "size": 123,
      "sha256": "hex, files only",
      "target": "symlink target, symlinks only",
      "inode": 1234,
      "nlink": 1,
      "compressed": false,
      "xattrs": { "name": "hex value" }
    }
  ]
}
```

- `path` is relative to the volume root, `/`-separated, with names exactly as the filesystem returns them on macOS (HFS+ stores NFD).
- System metadata (`.Spotlight-V100`, `.fseventsd`, `.Trashes`, `.HFS+ Private Directory Data\r`, `.journal`, `.journal_info_block`) is excluded.
- Files with the same `inode` are hard links to each other.
- `compressed` is true when macOS reports the `UF_COMPRESSED` flag.
