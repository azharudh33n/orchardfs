use std::io::Write;

use super::*;

/// Compressible but non-trivial test data.
fn sample(len: usize) -> Vec<u8> {
    let mut x: u32 = 12345;
    (0..len)
        .map(|i| {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
            if i % 7 == 0 {
                (x >> 16) as u8
            } else {
                b"the quick brown fox "[i % 20]
            }
        })
        .collect()
}

fn header(kind: u32, size: u64) -> Vec<u8> {
    let mut h = Vec::new();
    h.extend_from_slice(b"fpmc");
    h.extend_from_slice(&kind.to_le_bytes());
    h.extend_from_slice(&size.to_le_bytes());
    h
}

fn zlib(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn lzfse(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    lzfse_rust::encode_bytes(data, &mut out).unwrap();
    out
}

/// Type 4 resource fork: resource header, resource length, chunk table.
fn zlib_fork(chunks: &[Vec<u8>]) -> Vec<u8> {
    let table_len = 4 + 8 * chunks.len();
    let mut body = Vec::new();
    body.extend_from_slice(&(chunks.len() as u32).to_le_bytes());
    let mut off = table_len;
    for c in chunks {
        body.extend_from_slice(&(off as u32).to_le_bytes());
        body.extend_from_slice(&(c.len() as u32).to_le_bytes());
        off += c.len();
    }
    for c in chunks {
        body.extend_from_slice(c);
    }
    let mut fork = vec![0u8; 0x100];
    fork[0..4].copy_from_slice(&0x100u32.to_be_bytes());
    fork[8..12].copy_from_slice(&((body.len() + 4) as u32).to_be_bytes());
    fork.extend_from_slice(&(body.len() as u32).to_be_bytes());
    fork.extend_from_slice(&body);
    // Resource map follows the data in a real fork.
    fork.extend_from_slice(&[0u8; 50]);
    fork
}

/// Type 8/12 resource fork: u32 offset table then chunks.
fn offset_fork(chunks: &[Vec<u8>]) -> Vec<u8> {
    let mut off = 4 * (chunks.len() + 1);
    let mut fork = Vec::new();
    fork.extend_from_slice(&(off as u32).to_le_bytes());
    for c in chunks {
        off += c.len();
        fork.extend_from_slice(&(off as u32).to_le_bytes());
    }
    for c in chunks {
        fork.extend_from_slice(c);
    }
    fork
}

fn decode(xattr: &[u8], rsrc: Option<&[u8]>) -> Result<Vec<u8>> {
    let rsrc = rsrc.as_ref().map(|r| r as &dyn ReadAt);
    Decmpfs::new(xattr, rsrc)?.decode_all(rsrc)
}

#[test]
fn header_parses() {
    let h = parse_header(&header(4, 99)).unwrap();
    assert_eq!(h.compression_type, 4);
    assert_eq!(h.uncompressed_size, 99);
    assert!(parse_header(b"fpmc").is_err());
    assert!(parse_header(&[0u8; 16]).is_err());
}

#[test]
fn type3_inline_zlib_and_stored() {
    let data = sample(3000);
    let mut x = header(3, data.len() as u64);
    x.extend_from_slice(&zlib(&data));
    assert_eq!(decode(&x, None).unwrap(), data);

    let mut x = header(3, 5);
    x.extend_from_slice(b"\xFFhello");
    assert_eq!(decode(&x, None).unwrap(), b"hello");
}

#[test]
fn type4_zlib_fork_multi_chunk_with_stored_chunk() {
    let data = sample(200_000);
    let mut chunks: Vec<Vec<u8>> = data.chunks(CHUNK_SIZE as usize).map(zlib).collect();
    // Second chunk stored raw behind the 0xFF marker.
    let mut stored = vec![0xFF];
    stored.extend_from_slice(&data[CHUNK_SIZE as usize..2 * CHUNK_SIZE as usize]);
    chunks[1] = stored;
    let fork = zlib_fork(&chunks);
    let x = header(4, data.len() as u64);
    assert_eq!(decode(&x, Some(&fork)).unwrap(), data);

    // Random access across a chunk boundary.
    let d = Decmpfs::new(&x, Some(&fork as &dyn ReadAt)).unwrap();
    assert_eq!(d.chunk_count(), 4);
    let mut buf = vec![0u8; 1000];
    let n = d.read_at(65_000, &mut buf, Some(&fork)).unwrap();
    assert_eq!(n, 1000);
    assert_eq!(buf, data[65_000..66_000]);
    let n = d.read_at(199_500, &mut buf, Some(&fork)).unwrap();
    assert_eq!(n, 500);
    assert_eq!(d.read_at(200_000, &mut buf, Some(&fork)).unwrap(), 0);
}

#[test]
fn type7_inline_lzvn_and_stored() {
    let data = sample(2000);
    let mut x = header(7, data.len() as u64);
    x.extend_from_slice(&lzvn::encode_raw(&data));
    assert_eq!(decode(&x, None).unwrap(), data);

    let mut x = header(7, 5);
    x.extend_from_slice(b"\x06hello");
    assert_eq!(decode(&x, None).unwrap(), b"hello");
}

#[test]
fn type8_matches_independent_lzvn_encoder() {
    // The lzvn crate writes the decmpfs wrapper itself, so this checks our
    // reading of the type 8 layout against a separate implementation.
    let data = sample(300_000);
    let enc = lzvn::encode_decmpfs(&data).unwrap();
    let fork = enc.resource_fork.expect("large input goes to the fork");
    assert_eq!(parse_header(&enc.xattr).unwrap().compression_type, 8);
    assert_eq!(decode(&enc.xattr, Some(&fork)).unwrap(), data);

    let small = lzvn::encode_decmpfs(b"hello hello hello").unwrap();
    assert_eq!(decode(&small.xattr, None).unwrap(), b"hello hello hello");
}

#[test]
fn type8_built_fork_with_stored_chunk() {
    let data = sample(140_000);
    let mut chunks: Vec<Vec<u8>> = data
        .chunks(CHUNK_SIZE as usize)
        .map(lzvn::encode_raw)
        .collect();
    let mut stored = vec![0x06];
    stored.extend_from_slice(&data[..CHUNK_SIZE as usize]);
    chunks[0] = stored;
    let fork = offset_fork(&chunks);
    assert_eq!(
        decode(&header(8, data.len() as u64), Some(&fork)).unwrap(),
        data
    );
}

#[test]
fn type11_and_type12_lzfse() {
    let data = sample(5000);
    let mut x = header(11, data.len() as u64);
    x.extend_from_slice(&lzfse(&data));
    assert_eq!(decode(&x, None).unwrap(), data);

    let data = sample(150_000);
    let chunks: Vec<Vec<u8>> = data.chunks(CHUNK_SIZE as usize).map(lzfse).collect();
    let fork = offset_fork(&chunks);
    assert_eq!(
        decode(&header(12, data.len() as u64), Some(&fork)).unwrap(),
        data
    );
}

#[test]
fn empty_file() {
    assert_eq!(decode(&header(3, 0), None).unwrap(), b"");
    assert_eq!(decode(&header(8, 0), Some(&offset_fork(&[]))).unwrap(), b"");
}

#[test]
fn unsupported_type_is_reported() {
    assert!(matches!(
        decode(&header(13, 10), None),
        Err(Error::Unsupported(_))
    ));
}

#[test]
fn corrupt_inputs_fail_cleanly() {
    let data = sample(100_000);
    let chunks: Vec<Vec<u8>> = data.chunks(CHUNK_SIZE as usize).map(zlib).collect();
    let fork = zlib_fork(&chunks);
    let x = header(4, data.len() as u64);

    // Missing fork, claimed size larger than the table, truncated fork.
    assert!(decode(&x, None).is_err());
    assert!(decode(&header(4, 10_000_000), Some(&fork)).is_err());
    for cut in [0, 10, 0x100, 0x108, 0x120, fork.len() - 60] {
        assert!(decode(&x, Some(&fork[..cut])).is_err(), "cut at {cut}");
    }
    // Garbage chunk data.
    let mut bad = fork.clone();
    for b in bad.iter_mut().skip(0x120).take(64) {
        *b = 0x5A;
    }
    assert!(decode(&x, Some(&bad)).is_err());

    // Offset table pointing backwards or past the end.
    let mut t = offset_fork(&[lzvn::encode_raw(&data[..1000])]);
    t[4..8].copy_from_slice(&1u32.to_le_bytes());
    assert!(decode(&header(8, 1000), Some(&t)).is_err());
    t[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(decode(&header(8, 1000), Some(&t)).is_err());

    // Inline payloads that decode short, or claim absurd sizes.
    let mut x = header(7, 50);
    x.extend_from_slice(&lzvn::encode_raw(b"short"));
    assert!(decode(&x, None).is_err());
    assert!(decode(&header(3, u64::MAX), None).is_err());
    let mut x = header(11, 100);
    x.extend_from_slice(b"bvx2garbagegarbagegarbage");
    assert!(decode(&x, None).is_err());
}

#[test]
fn fuzzish_random_bytes_never_panic() {
    let mut x: u32 = 7;
    let mut next = || {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (x >> 24) as u8
    };
    for kind in [3u32, 4, 7, 8, 11, 12] {
        for _ in 0..200 {
            let len = usize::from(next()) * 4;
            let junk: Vec<u8> = (0..len).map(|_| next()).collect();
            let mut xattr = header(kind, u64::from(next()) * 300);
            xattr.extend_from_slice(&junk);
            let _ = decode(&xattr, Some(&junk));
        }
    }
}

#[test]
fn chunk_cache_is_bounded_by_bytes_and_evicts_lru() {
    let chunk = |n: usize| Arc::new(vec![0u8; n]);
    let per = 1000 + CACHE_ENTRY_OVERHEAD;
    let cache = ChunkCache::new(3 * per);
    cache.insert((1, 0), chunk(1000));
    cache.insert((1, 1), chunk(1000));
    cache.insert((2, 0), chunk(1000));
    assert_eq!((cache.len(), cache.bytes()), (3, 3 * per));
    // Touch (1, 0): (1, 1) is now the least recently used.
    assert!(cache.get((1, 0)).is_some());
    cache.insert((3, 0), chunk(1000));
    assert!(cache.get((1, 1)).is_none());
    assert!(cache.get((1, 0)).is_some() && cache.get((3, 0)).is_some());
    assert_eq!(cache.bytes(), 3 * per);
    // A big chunk evicts as many as needed.
    cache.insert((4, 0), chunk(2500));
    assert_eq!(cache.len(), 1);
    assert!(cache.bytes() <= 3 * per);
    // Replacing a key keeps the accounting right.
    cache.insert((4, 0), chunk(10));
    assert_eq!(cache.bytes(), 10 + CACHE_ENTRY_OVERHEAD);
    // A chunk larger than the budget is not cached (and evicts nothing).
    cache.insert((5, 0), chunk(10));
    cache.insert((6, 0), chunk(4 * per));
    assert!(cache.get((6, 0)).is_none());
    assert_eq!(cache.len(), 2);
}

#[test]
fn chunk_cache_decodes_inline_payload_once() {
    // 64 MiB of zeros compress to about 64 KiB: the inline worst case.
    let size = 64u64 << 20;
    let mut xattr = header(3, size);
    xattr.extend_from_slice(&zlib(&vec![0u8; size as usize]));
    let d = Decmpfs::new(&xattr, None).unwrap();
    assert_eq!(d.chunk_count(), 1);
    let cache = ChunkCache::new(80 << 20);
    let decodes = std::cell::Cell::new(0);
    for _ in 0..3 {
        let c = cache
            .get_or_decode((7, 0), || {
                decodes.set(decodes.get() + 1);
                d.decode_chunk(0, None)
            })
            .unwrap();
        assert_eq!(c.len() as u64, size);
    }
    assert_eq!(decodes.get(), 1);
    // Errors are not cached.
    assert!(cache
        .get_or_decode((8, 0), || Err(Error::Corrupt("x".into())))
        .is_err());
    assert!(cache.get((8, 0)).is_none());
}
