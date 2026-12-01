//! Real WinFsp mounts. Ignored by default (they need WinFsp installed and
//! create a drive letter). Run with:
//!
//! ```text
//! cargo test -p orchardfs-winmount --test mount -- --ignored --test-threads=1
//! ```

#![cfg(windows)]

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use orchardfs_vfs::{
    DirEntry, Error, FileKind, Filesystem, FsType, Metadata, NodeId, Result, VolumeInfo,
};
use orchardfs_winmount::names::to_windows;
use orchardfs_winmount::{mount, mount_with_owner, MountOptions};
use sha2::{Digest, Sha256};

const FILE_ATTRIBUTE_READONLY: u32 = 0x1;
const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
const ERROR_WRITE_PROTECT: i32 = 19;

/// In-memory read-only filesystem for adapter tests.
struct MemFs {
    nodes: BTreeMap<NodeId, MemNode>,
}

struct MemNode {
    name: String,
    parent: NodeId,
    kind: FileKind,
    data: Vec<u8>,
    hidden: bool,
}

impl MemFs {
    fn new() -> Self {
        let mut fs = Self {
            nodes: BTreeMap::new(),
        };
        fs.nodes.insert(
            1,
            MemNode {
                name: String::new(),
                parent: 1,
                kind: FileKind::Directory,
                data: vec![],
                hidden: false,
            },
        );
        fs
    }

    fn add(&mut self, parent: NodeId, name: &str, kind: FileKind, data: Vec<u8>) -> NodeId {
        let id = self.nodes.len() as NodeId + 1;
        let hidden = name.starts_with('.');
        self.nodes.insert(
            id,
            MemNode {
                name: name.into(),
                parent,
                kind,
                data,
                hidden,
            },
        );
        id
    }

    fn node(&self, id: NodeId) -> Result<&MemNode> {
        self.nodes.get(&id).ok_or(Error::NotFound)
    }

    fn entry(&self, id: NodeId) -> DirEntry {
        let n = &self.nodes[&id];
        DirEntry {
            name: n.name.clone(),
            id,
            kind: n.kind,
        }
    }
}

fn fold(s: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    s.nfd().collect::<String>().to_lowercase()
}

impl Filesystem for MemFs {
    fn volume_info(&self) -> VolumeInfo {
        VolumeInfo {
            fs_type: FsType::HfsPlus,
            label: "MEMTEST".into(),
            uuid: None,
            total_bytes: 64 << 20,
            free_bytes: 10 << 20,
            block_size: 4096,
            case_sensitive: false,
        }
    }

    fn root(&self) -> NodeId {
        1
    }

    fn lookup(&self, parent: NodeId, name: &str) -> Result<Option<DirEntry>> {
        if self.node(parent)?.kind != FileKind::Directory {
            return Err(Error::NotADirectory);
        }
        let want = fold(name);
        Ok(self
            .nodes
            .iter()
            .find(|(&id, n)| id != 1 && n.parent == parent && fold(&n.name) == want)
            .map(|(&id, _)| self.entry(id)))
    }

    fn read_dir(&self, dir: NodeId) -> Result<Vec<DirEntry>> {
        if self.node(dir)?.kind != FileKind::Directory {
            return Err(Error::NotADirectory);
        }
        Ok(self
            .nodes
            .iter()
            .filter(|(&id, n)| id != 1 && n.parent == dir)
            .map(|(&id, _)| self.entry(id))
            .collect())
    }

    fn metadata(&self, node: NodeId) -> Result<Metadata> {
        let n = self.node(node)?;
        Ok(Metadata {
            id: node,
            kind: n.kind,
            size: n.data.len() as u64,
            allocated_size: n.data.len() as u64,
            created: Some(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000)),
            modified: Some(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_100)),
            accessed: None,
            changed: None,
            mode: 0o644,
            uid: 501,
            gid: 20,
            link_count: 1,
            hidden: n.hidden,
        })
    }

    fn read(&self, node: NodeId, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let n = self.node(node)?;
        if n.kind == FileKind::Directory {
            return Err(Error::IsADirectory);
        }
        let start = (offset as usize).min(n.data.len());
        // Return short reads on purpose: the adapter must loop.
        let len = buf.len().min(n.data.len() - start).min(5000);
        buf[..len].copy_from_slice(&n.data[start..start + len]);
        Ok(len)
    }

    fn read_link(&self, node: NodeId) -> Result<String> {
        let n = self.node(node)?;
        if n.kind != FileKind::Symlink {
            return Err(Error::Unsupported("not a link".into()));
        }
        Ok(String::from_utf8(n.data.clone()).unwrap())
    }

    fn list_xattrs(&self, _node: NodeId) -> Result<Vec<String>> {
        Ok(vec![])
    }

    fn get_xattr(&self, _node: NodeId, _name: &str) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 + i / 997) as u8).collect()
}

fn sha256(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
#[ignore = "needs WinFsp; mounts a drive letter"]
fn mount_memory_fs() {
    let mut m = MemFs::new();
    m.add(
        1,
        "hello.txt",
        FileKind::File,
        b"Hello, Orchard!\n".to_vec(),
    );
    m.add(1, "cafe\u{301}:x.txt", FileKind::File, b"colon".to_vec());
    m.add(1, "what?.", FileKind::File, b"q".to_vec());
    m.add(1, ".hidden", FileKind::File, b"h".to_vec());
    m.add(1, "big.bin", FileKind::File, pattern(3 << 20));
    m.add(1, "link", FileKind::Symlink, b"hello.txt".to_vec());
    let dir = m.add(1, "Dir", FileKind::Directory, vec![]);
    m.add(dir, "inner.txt", FileKind::File, b"inner".to_vec());
    let many = m.add(1, "many", FileKind::Directory, vec![]);
    for i in 0..700 {
        m.add(
            many,
            &format!("file_{i:04}_with_a_fairly_long_name_to_fill_buffers.txt"),
            FileKind::File,
            vec![],
        );
    }

    let handle = mount(Arc::new(m), MountOptions::default()).expect("mount");
    let root = PathBuf::from(format!("{}:\\", handle.letter()));
    eprintln!("mounted at {}", root.display());

    let mut names: Vec<String> = fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    let mut want = vec![
        "hello.txt".to_string(),
        "caf\u{e9}\u{F03A}x.txt".to_string(),
        "what\u{F03F}\u{F02E}".to_string(),
        ".hidden".to_string(),
        "big.bin".to_string(),
        "link".to_string(),
        "Dir".to_string(),
        "many".to_string(),
    ];
    want.sort();
    assert_eq!(names, want);

    assert_eq!(
        fs::read(root.join("hello.txt")).unwrap(),
        b"Hello, Orchard!\n"
    );
    assert_eq!(
        fs::read(root.join("HELLO.TXT")).unwrap(),
        b"Hello, Orchard!\n",
        "case-insensitive"
    );
    assert_eq!(
        fs::read(root.join("caf\u{e9}\u{F03A}x.txt")).unwrap(),
        b"colon"
    );
    assert_eq!(fs::read(root.join("what\u{F03F}\u{F02E}")).unwrap(), b"q");
    assert_eq!(
        fs::read(root.join("link")).unwrap(),
        b"hello.txt",
        "symlink shown as file"
    );
    assert_eq!(
        fs::read(root.join("dir").join("INNER.txt")).unwrap(),
        b"inner"
    );

    let big = fs::read(root.join("big.bin")).unwrap();
    assert_eq!(sha256(&big), sha256(&pattern(3 << 20)));
    let mut f = File::open(root.join("big.bin")).unwrap();
    f.seek(SeekFrom::Start(1_234_567)).unwrap();
    let mut chunk = vec![0u8; 70_001];
    f.read_exact(&mut chunk).unwrap();
    assert_eq!(chunk, pattern(3 << 20)[1_234_567..1_234_567 + 70_001]);

    assert_eq!(
        fs::read_dir(root.join("many")).unwrap().count(),
        700,
        "directory pagination"
    );

    let meta = fs::metadata(root.join("hello.txt")).unwrap();
    assert_eq!(meta.len(), 16);
    assert!(meta.permissions().readonly());
    assert_ne!(meta.file_attributes() & FILE_ATTRIBUTE_READONLY, 0);
    assert_eq!(meta.file_attributes() & FILE_ATTRIBUTE_HIDDEN, 0);
    let hidden = fs::metadata(root.join(".hidden")).unwrap();
    assert_ne!(hidden.file_attributes() & FILE_ATTRIBUTE_HIDDEN, 0);
    assert!(fs::metadata(root.join("Dir")).unwrap().is_dir());

    for (what, err) in [
        ("create", File::create(root.join("new.txt")).unwrap_err()),
        (
            "open for write",
            fs::OpenOptions::new()
                .write(true)
                .open(root.join("hello.txt"))
                .unwrap_err(),
        ),
        (
            "delete",
            fs::remove_file(root.join("hello.txt")).unwrap_err(),
        ),
        (
            "rename",
            fs::rename(root.join("hello.txt"), root.join("x.txt")).unwrap_err(),
        ),
        ("mkdir", fs::create_dir(root.join("newdir")).unwrap_err()),
        ("rmdir", fs::remove_dir(root.join("Dir")).unwrap_err()),
    ] {
        eprintln!("{what}: {err}");
        assert_eq!(
            err.raw_os_error(),
            Some(ERROR_WRITE_PROTECT),
            "{what}: {err}"
        );
    }
    assert_eq!(
        fs::read(root.join("missing.txt")).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );

    assert_eq!(filesystem_name(&root), "HFS+", "real file system name");

    handle.unmount();
    assert!(fs::metadata(&root).is_err(), "drive gone after unmount");
}

/// `GetVolumeInformationW` file system name of a drive root.
fn filesystem_name(root: &Path) -> String {
    use windows::core::HSTRING;
    use windows::Win32::Storage::FileSystem::GetVolumeInformationW;
    let mut name = [0u16; 64];
    // SAFETY: `name` is a live, writable buffer; other outputs are unused.
    unsafe {
        GetVolumeInformationW(
            &HSTRING::from(root.as_os_str()),
            None,
            None,
            None,
            None,
            Some(&mut name),
        )
    }
    .expect("GetVolumeInformationW");
    let len = name.iter().position(|&c| c == 0).unwrap_or(name.len());
    String::from_utf16_lossy(&name[..len])
}

/// String SID of the user running the test (`whoami /user`).
fn current_user_sid() -> String {
    let out = std::process::Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .expect("whoami");
    let text = String::from_utf8_lossy(&out.stdout);
    let sid = text.trim().rsplit(',').next().unwrap().trim_matches('"');
    assert!(sid.starts_with("S-1-"), "{text}");
    sid.to_string()
}

/// The test process is elevated (an administrator token).
fn elevated() -> bool {
    std::process::Command::new("net")
        .arg("session")
        .output()
        .is_ok_and(|o| o.status.success())
}

#[test]
#[ignore = "needs WinFsp; mounts a drive letter"]
fn owner_only_volume_denies_other_users() {
    let mut m = MemFs::new();
    m.add(1, "secret.txt", FileKind::File, b"top secret".to_vec());
    let m = Arc::new(m);

    // Owned by the current user: readable.
    let me = current_user_sid();
    let handle = mount_with_owner(m.clone(), MountOptions::default(), Some(&me)).expect("mount");
    let root = PathBuf::from(format!("{}:\\", handle.letter()));
    assert_eq!(fs::read(root.join("secret.txt")).unwrap(), b"top secret");
    handle.unmount();

    // Owned by another user: access denied (unless this process is an
    // elevated administrator, which the descriptor also allows).
    let other = "S-1-5-21-1111111111-2222222222-3333333333-1001";
    let handle = mount_with_owner(m.clone(), MountOptions::default(), Some(other)).expect("mount");
    let root = PathBuf::from(format!("{}:\\", handle.letter()));
    let result = fs::read(root.join("secret.txt"));
    if elevated() {
        eprintln!("elevated: administrators may read ({result:?})");
    } else {
        let err = result.expect_err("another user's volume must not be readable");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
        assert!(fs::read_dir(&root).is_err(), "directory listing denied too");
    }
    handle.unmount();

    // A malformed SID is refused before anything is mounted.
    assert!(mount_with_owner(m, MountOptions::default(), Some("S-1-5-18)(A;;FA;;;WD)")).is_err());
}

// ----- real fixtures -------------------------------------------------------

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures")
}

struct TempImage(PathBuf);

impl Drop for TempImage {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn gunzip(src: &Path, name: &str) -> io::Result<TempImage> {
    let dst = std::env::temp_dir().join(format!(
        "orchard-winmount-{name}-{}.img",
        std::process::id()
    ));
    let guard = TempImage(dst.clone());
    let mut dec = flate2::bufread::MultiGzDecoder::new(BufReader::new(File::open(src)?));
    let mut out = BufWriter::new(File::create(&dst)?);
    io::copy(&mut dec, &mut out)?;
    drop(out);
    Ok(guard)
}

/// Windows path of a manifest path (`/`-separated Mac names).
fn windows_path(root: &Path, mac_path: &str) -> PathBuf {
    mac_path
        .split('/')
        .fold(root.to_path_buf(), |p, c| p.join(to_windows(c)))
}

#[test]
#[ignore = "needs WinFsp and tests/fixtures; mounts a drive letter"]
fn mount_fixtures_match_manifests() {
    let dir = fixtures_dir();
    let mut manifests: Vec<PathBuf> = fs::read_dir(&dir)
        .map(|rd| rd.filter_map(|e| e.ok()).map(|e| e.path()).collect())
        .unwrap_or_default();
    manifests.retain(|p| p.to_string_lossy().ends_with(".manifest.json"));
    manifests.sort();
    assert!(!manifests.is_empty(), "no fixtures in {}", dir.display());

    for manifest_path in manifests {
        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
        let name = manifest["name"].as_str().unwrap().to_string();
        let gz = dir.join(format!("{name}.img.gz"));
        // Encrypted volumes can't be opened in v0.1 (the engine test checks
        // that they are listed and refused).
        if !gz.exists() || name.contains("encrypted") {
            continue;
        }
        let img = gunzip(&gz, &name).unwrap();
        let vols =
            orchardfs_engine::open_volumes(orchardfs_engine::open_image(&img.0).unwrap()).unwrap();
        let want_name = manifest["volume_name"].as_str().unwrap();
        let vol = vols
            .iter()
            .find(|v| v.name == want_name && v.fs.is_some())
            .unwrap_or_else(|| panic!("{name}: volume {want_name} not opened: {vols:?}"));
        let handle = mount(vol.fs.clone().unwrap(), MountOptions::default()).expect("mount");
        let root = PathBuf::from(format!("{}:\\", handle.letter()));
        eprintln!("{name}: mounted at {}", root.display());

        let mut checked = 0;
        for e in manifest["entries"].as_array().unwrap() {
            let path = windows_path(&root, e["path"].as_str().unwrap());
            match e["type"].as_str().unwrap() {
                "file" => {
                    let data = fs::read(&path)
                        .unwrap_or_else(|err| panic!("{name}: {}: {err}", path.display()));
                    assert_eq!(
                        data.len() as u64,
                        e["size"].as_u64().unwrap(),
                        "{}",
                        path.display()
                    );
                    assert_eq!(
                        sha256(&data),
                        e["sha256"].as_str().unwrap(),
                        "{}",
                        path.display()
                    );
                }
                "dir" => assert!(fs::metadata(&path).unwrap().is_dir(), "{}", path.display()),
                "symlink" => {
                    let data = fs::read(&path).unwrap();
                    assert_eq!(
                        data,
                        e["target"].as_str().unwrap().as_bytes(),
                        "{}",
                        path.display()
                    );
                }
                other => panic!("unknown entry type {other}"),
            }
            checked += 1;
        }
        eprintln!("{name}: {checked} entries match through {}", root.display());
        handle.unmount();
    }
}
