# Research R1: HFS+ write, journal trust, fsck_hfs invariants (2026-12-01)

Source: Lead Researcher (HFS+ internals). Sources [S1]-[S11] are listed at the end. Apple sources were read to understand behavior only. Do not copy code from them.

## Recommendation

**Core fact.** macOS replays a dirty journal only when `lastMountedVersion == 'HFSJ'`. With any other value, the kernel opens the journal with `JOURNAL_RESET`, which discards it, and fsck_hfs treats the volume as non-journaled [S1, S2, S4]. So a third-party journal is useful on a Mac only if the writer stamps `HFSJ`.

### (a) Journaled volumes, "journal mode" (recommended for v0.2)

1. **Refuse writing** if any of these is true:
   - `lastMountedVersion == 'FSK!'`.
   - Attribute bit 14 (`kHFSVolumeInconsistent`) or bit 30 (`kHFSContentProtection`) is set.
   - HFSX `version != 5`.
   - The journal info block (JIB) flags are not exactly `kJIJournalInFS` (0x1).
   - The journal is dirty and `lastMountedVersion != 'HFSJ'`. macOS would discard that journal, so the volume state is unknown.
2. **Dirty journal with `HFSJ`:** replay it to the disk, set `start = end`, and flush before the first write.
3. **First transaction after mount:** in the volume header, clear bit 8 (unmounted), keep bit 13 (journaled), set `lastMountedVersion = 0x4846534A ('HFSJ')`, `writeCount += 1`, and `modifyDate = now` (GMT). Commit it and checkpoint it at once. Apple flushes the header at mount [S2]. Do not set bit 14 (it forces a full fsck and read-only mounts after every crash).
4. **Journal header** (keep the existing values unless marked "write"):
   - Byte order: keep the order of the existing header (detect it with `endian`). When `kJIJournalNeedInit` is set, write little-endian. All Intel and Apple Silicon Macs write native (little-endian) order. Big-endian only comes from PowerPC [S3].
   - `magic 0x4A4E4C78`, `endian 0x12345678`.
   - `start` and `end`: byte offsets in `[jhdr_size, size)`, multiples of 512. The kernel rejects other values [S3]. Use multiples of `jhdr_size`.
   - `size` = JIB size. `blhdr_size` and `jhdr_size`: keep.
   - `checksum`: `calc_checksum` over bytes 0..43 with the checksum field set to zero (`JOURNAL_HEADER_CKSUM_SIZE = offsetof(sequence_num)`).
   - `sequence_num` (offset 44, not in the checksum): write the current transaction number.
5. **Block list header**, one per `blhdr_size` chunk:
   - `max_blocks = blhdr_size/16 - 1`.
   - `num_blocks` = number of entries + 1. It counts `binfo[0]`.
   - `bytes_used = blhdr_size + Σ bsize`.
   - `checksum`: `calc_checksum` over the first 32 bytes with the field set to zero. Compute it after the sequence number is set.
   - `flags = 0x3` (`CHECK_CHECKSUMS|FIRST_HEADER`) on the first list of a transaction. Continuation lists get `0x1`.
   - `binfo[0]`: `bnum = 0`, `bsize = 0`, last u32 = `sequence_num`. All lists of one transaction carry the same value.
   - `binfo[i]`: `bnum` = target byte offset / `jhdr_size` (relative to the volume), `bsize` = a multiple of `jhdr_size`, `cksum` = `calc_checksum` over the whole block. A value of 0 skips the check [S3].
   - Data follows contiguously and wraps from `size` back to `jhdr_size`.
   - Journal only whole sectors: whole B-tree nodes, whole bitmap blocks, and the sector(s) that hold the primary or alternate volume header.
6. **Sequence numbers.**
   - On the first write: `seq = jhdr.sequence_num + size/jhdr_size + rand(1..16384)` (u32, never 0). After that, +1 per transaction.
   - Why: the kernel replay continues past `end` while the next list has a valid checksum and a sequence number equal to the last one or the last one + 1. Stale lists after `end` would then be replayed. Apple jumps by the same amount after a reset [S3].
7. **Commit order** (one transaction at a time; FlushFileBuffers is the barrier; also open the disk with `FILE_FLAG_WRITE_THROUGH`):
   1. Make sure that the transaction fits in the free ring. Cap it at half the journal [S3]. If it does not fit, checkpoint first.
   2. Write the new file data. Allocate only blocks that were free at the last checkpoint. Never reuse blocks that an uncheckpointed transaction freed.
   3. Write the block lists and blocks at `end`. **Flush.**
   4. Write the header with the new `end` and `sequence_num`. **Flush.** This is the commit point. Apple issues `DKIOCSYNCHRONIZE` before the header write [S3].
   5. Write the home blocks. **Flush.**
   6. Set `start` = the end of the checkpointed transactions, write the header, **flush**. Apple flushes after a `start` update [S3].
8. **Clean unmount:**
   1. Checkpoint everything.
   2. Write a final transaction: the volume header with bit 8 set, final counts and dates, and the alternate volume header (AVH).
   3. Checkpoint it, so that `start == end`. Flush.

### (b) Non-journaled volumes, and "safe mode" on journaled volumes (journal not written)

1. **Journaled volumes in safe mode:**
   - Keep bit 13 set. Clearing it turns journaling off on the Mac.
   - The journal must be empty (`start == end`), or be replayed first under (a)2. Otherwise refuse.
   - Never touch the JIB or the journal again.
2. **At mount:**
   - Set `lastMountedVersion` = Orchard's own code, for example `'ORCH'` (0x4F524348). Never use `HFSJ`, `10.0`, `FSK!` or `fsck`.
   - Clear bit 8. **Set bit 14** (`kHFSVolumeInconsistent`).
   - Increment `writeCount`. Write and flush the header before any other write.
3. **Order of metadata writes:** data first, then allocate in the bitmap, then the B-tree leaf and index changes, then the volume header. Flush between steps. When you free blocks, unlink before you free.
4. **Clean unmount:** flush everything. Then set bit 8, clear bit 14, and write the primary and alternate volume headers. Flush.

**Why `HFSJ` is fatal in safe mode:** after a crash, `fsck_hfs -q` reports a journaled `HFSJ` volume "clean" ("We lie for journaled file systems") [S5]. The kernel then replays an empty journal and mounts an inconsistent volume without fsck.

**With our own code, after a clean unmount:** `CheckForClean` returns clean. The kernel resets the (already empty) journal and mounts. macOS then writes `HFSJ` again. No data loss [S1, S4].

**After an unclean unmount:**
- `CheckIfJournaled` returns 0 because the code is not `HFSJ` and bit 8 is clear (also because bit 14 is set). `-q` returns dirty, so a full check and repair runs.
- The kernel also refuses a read-write mount: of a dirty non-journaled volume ("cannot mount dirty non-journaled volumes"), and of any non-root volume with bit 14 set [S1, S2].
- Repair keeps what is on disk. Operations after the last flush are lost.
- The expected damage is "minor" (orphaned blocks, counts) if the ordering above is kept. This is an inference; it has not been tested.

## Invariants that fsck_hfs enforces (writer checklist)

**Volume header** [S4, S6]
- `freeBlocks` = the number of zero bits in the bitmap.
- The bitmap is exactly the union of all fork extents, the special files, the journal files, and the first 1536 and last 1024 bytes of the volume.
- `fileCount` and `folderCount`. `folderCount` excludes the root. The private folders and the journal files count.
- `nextCatalogID` > the largest CNID, unless bit 12 is set. Refuse writing near 2^32.
- `encodingsBitmap` ⊇ the bit of every `textEncoding & 0x7F`. Extra bits are allowed.
- `createDate` must be the same in the primary and the alternate header. fsck uses the alternate's value. The volume `createDate` is in local time; all other dates are GMT [S9].
- Clump sizes: multiples of the block size, and ≤ 1/4 of the volume.
- The special-file fork data (`totalBlocks`, extents) matches the B-trees.
- The alternate volume header must be valid.
- fsck does not compare `writeCount` or `lastMountedVersion`.

**B-trees** [S6]
- In the header node: `leafRecords`, `treeDepth`, `rootNode`, `firstLeafNode`, `lastLeafNode`, `totalNodes` and `freeNodes` are exact.
- The map-node chain covers `totalNodes`, and its trailing bits are zero.
- **Free nodes are zero-filled.**
- Keys are strictly ascending. Sibling links are correct. Node height = `depth - level + 1`. Each index key = the first key of its child. Key length ≤ `maxKeyLength`.
- On journaled volumes with `nodeSize > blockSize`, every extent of a B-tree file is a multiple of `nodeSize/blockSize` blocks. Otherwise fsck reports `E_BTreeSplitNode` and rebuilds the tree.

**Catalog** [S6, S8]
- Every file and folder has a thread record: an empty-name key and the correct `parentID` and name. Thread records are **variable-length**. A full-size record is flagged.
- Valence = the number of direct children.
- **HFSX only:** every folder has `kHFSHasFolderCountMask` (0x10), and `folderCount` = the number of child folders (directory links included).
- Folder `flags` must not contain 0x1 or 0x2. macOS sets `kHFSThreadExistsMask` (0x2) on HFS+ files.
- `fileMode` type matches the record, or is 0.
- Names: 1-255 units, and not `.` or `..`.
- `logicalSize` ≤ allocated size. `totalBlocks` = the sum of the extents.
- User CNIDs ≥ 16.
- The `kHFSHasAttributesMask` and `kHFSHasSecurityMask` flags match the attributes B-tree records (`E_IncorrectAttrCount`, `E_IncorrectSecurityCount`). Delete a file's xattrs with the file.
- `com.apple.FinderInfo` is the catalog `userInfo`/`finderInfo`. It is never an attributes B-tree record.

**Extents overflow B-tree**
- Key: `keyLength` 10, `forkType` (0x00 data, 0xFF resource), pad 0, `fileID`, `startBlock`. Order: `fileID`, then `forkType`, then `startBlock` [S9].
- `startBlock` is the file-relative block of the record's first extent.
- No overlaps between extents (`E_OvlExt`).

**Hard links** [S6, S8]
- A link record: type `hlnk`, creator `hfs+`, flag `kHFSHasLinkChainMask` (0x20). `iNodeNum` = the link reference. `hl_prevLinkID` and `hl_nextLinkID` are stored in `bsdInfo.ownerID` and `bsdInfo.groupID`.
- The inode `iNode<ref>` lives in `\0\0\0\0HFS+ Private Data`. Its `hl_firstLinkID` is in `reserved1`, and its `linkCount` = the number of links.
- Directory links use `.HFS+ Private Directory Data\r`, `dir_<id>`, and the parent flag `kHFSHasChildLinkMask` (0x40).
- v0.2: when a link is deleted, fix the chain and `linkCount`. Create no links. Never write into the private folders, except to remove an iNode whose `linkCount` reaches 0.

**Not checked by fsck**
- `date added` and `kHFSHasDateAddedMask` (0x80). Mirror macOS: set them on create.
- `textEncoding` values (only the bitmap is checked). Use 0 (MacRoman), which is what `cat_create` passes [S8].

## Findings

1. **Mount gate** (high). Early journal init (replay) runs only when `lastMountedVersion == 'HFSJ'` and bit 13 is set. Otherwise `hfs_late_journal_init` opens with `JOURNAL_RESET` (`start = end`): "throw away the journal because it is likely that someone else mucked with the disk". If the journal cannot be opened, the kernel writes `FSK!` [S1, S2, S3].
2. **fsck replay uses the same gate** (high). fsck replays through the `HFS_REPLAY_JOURNAL` sysctl, which calls `hfs_mountfs(journal_replay_only=1)` [S1, S7].
3. **fsck state checks** (high, read verbatim). `CheckIfJournaled` returns 0 on `FSK!`, on bit 14, or on (not `HFSJ` and bit 8 clear). `CheckForClean` reports dirty on bit 8 clear, bit 14 set, or `FSK!`. After a repair, fsck writes `'fsck'` [S4].
4. **Linux** (high). It writes `H+Lx`, clears bit 8, sets bit 11, and increments `writeCount`. It never writes the journal. Journaled volumes are read-only unless `force` is given [S10]. On a Mac: after a clean unmount the journal is reset and the volume mounts; after an unclean one, bit 8 forces fsck. macOS ignores bit 11.
5. **Paragon and MacDrive:** no public documentation of the value they write. Gap.
6. **Kernel replay checks** (medium-high): block list header checksum, sequence continuity, per-block checksum when not 0, and `start`/`end` in range, ≤ 1 GiB and multiples of 512. A bad header checksum is only logged. fsck's replay checks only block list header checksums, skips `bnum == ~0`, and aborts on `bsize == 0` [S3, S7].
7. **`fsck_hfs -n` differs from the kernel** (high). With a non-empty journal, `-n` simulates replay whatever `lastMountedVersion` is; the kernel would discard that journal [S5].

## Unicode (Q5)

- fsck checks strict key order with the tree's compare (FastUnicodeCompare on HFS+; `keyCompareType` 0xBC/0xCF on HFSX) [S6, S9]. `FixDecomps` fixes only legacy (Unicode 2.1 → 3.1) decompositions and combining-mark order. It does **not** detect NFC names [S6], so an NFC name usually passes fsck.
- But macOS decomposes lookup names before the catalog search. An NFC name is listed but cannot be opened by name, and a duplicate "same" name can be created next to it (medium confidence, kernel side from memory; this is why Linux has `nodecompose` [S10]).
- Use the TN1150 tables: Hangul becomes jamo; U+2000-2FFF, U+F900-FAFF and U+2F800-2FAFF stay as they are. Never use Windows `NormalizeString`.

## Contradictions

- **Creator code.** TN1150 says third parties "should place a registered creator code". But macOS trusts only `HFSJ`. For journal mode, `HFSJ` wins. Our own code stays correct for safe mode.
- **Inconsistent bit.** TN1150 documents bit 11 (`kHFSBootVolumeInconsistent`). Apple uses bit 14. Linux sets bit 11, which macOS ignores.
- **`binfo[0]`.** In TN1150, `binfo[0].next` marks a continuation. Apple stores `sequence_num` in that field and ignores the chain [S3].
- **Orchard's reader.** `crates/hfsplus/src/journal.rs` `JOURNAL_AWARE` replays journals stamped `10.0`, `FSK!` or `fsck`. macOS discards those journals. That is acceptable for a read-only overlay. The writer's pre-write replay must accept **only `HFSJ`**, or it may write stale blocks over fsck repairs.
- **Replay past `end`.** Orchard's replay stops at `end`; Apple's continues past it. Those transactions never reached their home blocks, so stopping is consistent, but the sequence jump in (a)6 is then mandatory.
- **fstool 0.4.2** (MIT) writes big-endian journals with no sequence numbers. It has not been validated against macOS [S11]. Do not use it as a reference.

## Gaps and assumptions

- The sources are `apple-oss-distributions/hfs` `main` (tree `d1bac2f`), fetched 2026-12-01. The shipped macOS may differ. Confirm on the macOS runner: crash images with `HFSJ` must be replayed by `hdiutil attach`, and `ORCH` images must be fsck'd.
- I assume that DiskArbitration runs `fsck_hfs -q` and then `-y` before it mounts. This is from memory. Verify it in the logs.
- The per-block checksum covers the full `bsize`. This comes from a summarized excerpt. Writing 0 is a safe fallback.
- FlushFileBuffers on a raw disk handle sends a device flush. Some USB bridges ignore it, and software cannot fix that.
- Paragon and MacDrive behavior: read bytes 0x0C-0x0F (`lastMountedVersion`) of a volume after a trial version of each writes to it.
- Crash harness: model the kernel (replay only with `HFSJ`). Do not trust `fsck_hfs -n` alone (finding 7).

## Sources (all fetched 2026-12-01)

- [S1] https://github.com/apple-oss-distributions/hfs/blob/main/core/hfs_vfsops.c (`hfs_mountfs`, `hfs_flushvolumeheader`, `hfs_journal_replay`). High.
- [S2] .../core/hfs_vfsutils.c (`hfs_MountHFSPlusVolume`, `hfs_late_journal_init`). High.
- [S3] .../core/hfs_journal.c, .../core/hfs_journal.h. Medium-high.
- [S4] .../lib_fsck_hfs/dfalib/SVerify1.c (`CheckIfJournaled`, `IsJournalEmpty`, `CheckForClean`, `VInfoChk`; read verbatim). High.
- [S5] .../lib_fsck_hfs/dfalib/SControl.c (`CheckHFS`, `ScavCtrl`; read verbatim). High.
- [S6] .../lib_fsck_hfs/dfalib/SVerify2.c, CatalogCheck.c, FixDecompsNotes.txt. Medium-high.
- [S7] .../lib_fsck_hfs/fsck_journal.c, .../lib_fsck_hfs/check.c. Medium.
- [S8] .../core/hfs_format.h, .../core/hfs_catalog.c. High.
- [S9] Apple TN1150, https://developer.apple.com/library/archive/technotes/tn/tn1150.html (2004). High.
- [S10] Linux: https://github.com/torvalds/linux/blob/master/fs/hfsplus/super.c, include/linux/hfs_common.h, Documentation/filesystems/hfsplus.rst. High.
- [S11] https://docs.rs/crate/fstool/0.4.2/source/src/fs/hfs_plus/journal.rs. Medium.
