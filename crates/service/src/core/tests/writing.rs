//! Writable mounts: consent, refusals, and that every way out syncs and
//! closes the volume.

use super::*;

fn writing(on: bool) -> Request {
    Request::SetSettings {
        settings: Settings {
            allow_writing: on,
            ..Settings::default()
        },
    }
}

fn mount_rw(id: &str, letter: Option<char>) -> Request {
    Request::Mount {
        volume_id: id.into(),
        letter,
        writable: true,
    }
}

fn hfs(suffix: &str, name: &str, uuid: u8) -> OpenedVolume {
    OpenedVolume {
        fs_type: FsType::HfsPlus,
        ..readable(suffix, name, uuid)
    }
}

fn error_text(r: Response) -> String {
    match r {
        Response::Error { message } => message,
        other => panic!("expected an error, got {other:?}"),
    }
}

fn ipc_volume(core: &Core<FakePlatform>, id: &str) -> Volume {
    core.disks()
        .into_iter()
        .flat_map(|d| d.volumes)
        .find(|v| v.id == id)
        .unwrap()
}

/// Take what the writable fake volumes were asked to do so far.
fn log(fx: &Fixture) -> Vec<String> {
    let log = fx.os().log.clone();
    let taken = std::mem::take(&mut *log.lock().unwrap());
    taken
}

#[test]
fn writable_mount_needs_the_setting_and_an_explicit_request() {
    let fx = Fixture::new("consent");
    let mut core = fx.core();
    core.add_disk(disk("disk3", vec![hfs("p1", "Mac HD", 1)]), false);

    // Off by default: refused, the disk is not opened for writing.
    assert!(!core.settings().allow_writing);
    assert_eq!(
        error_text(core.handle(mount_rw("disk3/p1", None), &alice())),
        WRITING_OFF_REASON
    );
    assert!(fx.os().opened.is_empty());
    assert!(fx.os().mounted.is_empty());

    // On: the request mounts it writable, opening that disk's volume.
    assert_eq!(core.handle(writing(true), &alice()), Response::Ok);
    assert_eq!(
        core.handle(mount_rw("disk3/p1", Some('w')), &alice()),
        Response::Ok
    );
    assert_eq!(
        fx.os().opened,
        [(DiskSource::Physical(3), "p1".to_string())]
    );
    assert!(fx.os().writable.contains(&'W'));
    let v = ipc_volume(&core, "disk3/p1");
    assert!(v.writable);
    assert_eq!(v.state, VolumeState::Mounted { letter: 'W' });
    assert_eq!(v.write_refusal, None);

    // The service itself never mounts writable, and auto-mount is
    // read-only even with writing allowed.
    core.unmount("disk3/p1", &alice()).unwrap();
    assert!(core.mount("disk3/p1", None, None, true).is_err());
    core.add_disk(disk("disk4", vec![hfs("p1", "Other", 2)]), true);
    assert!(!ipc_volume(&core, "disk4/p1").writable);
    assert!(fx.os().writable.is_empty());
    assert_eq!(
        fx.os().opened.len(),
        1,
        "auto-mount opened nothing for writing"
    );
}

#[test]
fn writable_mount_refusals() {
    let fx = Fixture::new("refusals");
    let mut core = fx.core();
    core.handle(writing(true), &alice());
    core.add_disk(
        disk(
            "disk3",
            vec![hfs("p1", "A", 1), hfs("p2", "B", 2), encrypted("p3/v0")],
        ),
        false,
    );
    let mut d5 = disk("disk5", vec![readable("p1/v0", "Apfs", 5)]);
    d5.volumes[0].write_refusal = Some(orchardfs_engine::APFS_WRITE_REFUSAL.into());
    core.add_disk(d5, false);

    // APFS: refused with the engine's reason, shown in the volume list.
    assert!(
        error_text(core.handle(mount_rw("disk5/p1/v0", None), &alice()))
            .contains(orchardfs_engine::APFS_WRITE_REFUSAL)
    );
    assert_eq!(
        ipc_volume(&core, "disk5/p1/v0").write_refusal.as_deref(),
        Some(orchardfs_engine::APFS_WRITE_REFUSAL)
    );
    assert!(error_text(core.handle(mount_rw("disk3/p3/v0", None), &alice())).contains("unlock"));

    // Windows policy denies writing (reading stays allowed).
    fx.os().write_policy_denied = true;
    assert_eq!(
        error_text(core.handle(mount_rw("disk3/p1", None), &alice())),
        WRITE_POLICY_REASON
    );
    fx.os().write_policy_denied = false;

    // One writable volume per disk; read-only mounts beside it are fine.
    assert_eq!(
        core.handle(mount_rw("disk3/p1", None), &alice()),
        Response::Ok
    );
    assert!(
        error_text(core.handle(mount_rw("disk3/p2", None), &alice()))
            .contains("only one volume per disk")
    );
    assert!(core.mount("disk3/p2", None, Some(&alice()), false).is_ok());
    assert_eq!(fx.os().opened.len(), 1);

    // Opening for writing fails: nothing mounted.
    core.unmount("disk3/p1", &alice()).unwrap();
    log(&fx);
    fx.os().open_fails = Some("Windows is using a volume on disk 3".into());
    assert!(
        error_text(core.handle(mount_rw("disk3/p1", None), &alice()))
            .contains("Windows is using a volume")
    );
    assert_eq!(ipc_volume(&core, "disk3/p1").state, VolumeState::Unmounted);

    // WinFsp fails after the volume was opened: it is closed again.
    fx.os().open_fails = None;
    fx.os().mount_fails = true;
    assert_ne!(
        core.handle(mount_rw("disk3/p1", None), &alice()),
        Response::Ok
    );
    assert_eq!(log(&fx), ["unmount p1"]);
    assert_eq!(ipc_volume(&core, "disk3/p1").state, VolumeState::Unmounted);
}

#[test]
fn every_way_out_syncs_and_closes_the_writable_volume() {
    let fx = Fixture::new("flush");
    let mut core = fx.core();
    core.handle(writing(true), &alice());
    let add = |core: &mut Core<FakePlatform>| {
        core.add_disk(
            disk("disk3", vec![hfs("p1", "A", 1), hfs("p2", "B", 2)]),
            false,
        );
        assert_eq!(
            core.handle(mount_rw("disk3/p1", Some('W')), &alice()),
            Response::Ok
        );
        core.mount("disk3/p2", Some('R'), Some(&alice()), false)
            .unwrap();
    };

    // Unmount: closed cleanly, then the read-only view is opened again.
    add(&mut core);
    let unmount = Request::Unmount {
        volume_id: "disk3/p1".into(),
    };
    assert_eq!(core.handle(unmount, &alice()), Response::Ok);
    assert_eq!(log(&fx), ["unmount p1"]);
    assert_eq!(fx.os().reopened, ["p1"]);
    assert_eq!(ipc_volume(&core, "disk3/p1").state, VolumeState::Unmounted);
    assert!(!ipc_volume(&core, "disk3/p1").writable);
    // Mountable again (read-only) from the fresh view.
    core.mount("disk3/p1", None, Some(&alice()), false).unwrap();
    core.unmount("disk3/p1", &alice()).unwrap();
    assert!(log(&fx).is_empty(), "read-only mounts close nothing");

    // Sleep: only writable mounts are synced, and they stay mounted.
    core.handle(mount_rw("disk3/p1", Some('W')), &alice());
    core.sync_writable();
    assert_eq!(log(&fx), ["sync p1"]);
    assert!(fx.os().writable.contains(&'W'));

    // Eject, query-remove and surprise removal all go through remove_disk.
    core.remove_disk("disk3").unwrap();
    assert_eq!(log(&fx), ["unmount p1"]);
    assert!(fx.os().mounted.is_empty());

    // Service stop and system shutdown.
    add(&mut core);
    core.shutdown();
    assert_eq!(log(&fx), ["unmount p1"]);
    assert!(fx.os().mounted.is_empty());
}

#[test]
fn turning_writing_off_remounts_read_only_at_the_same_letter() {
    let fx = Fixture::new("writing-off");
    let mut core = fx.core();
    core.handle(writing(true), &alice());
    core.add_disk(disk("disk3", vec![hfs("p1", "A", 1)]), false);
    core.handle(mount_rw("disk3/p1", Some('W')), &alice());
    let (tx, rx) = mpsc::sync_channel(100);
    core.subscribe(tx);

    assert_eq!(core.handle(writing(false), &bob()), Response::Ok);
    assert_eq!(log(&fx), ["unmount p1"]);
    let v = ipc_volume(&core, "disk3/p1");
    assert_eq!(v.state, VolumeState::Mounted { letter: 'W' });
    assert!(!v.writable);
    assert!(fx.os().writable.is_empty());
    assert!(fx.os().mounted.contains_key(&'W'));
    let order: Vec<&str> = rx
        .try_iter()
        .filter_map(|e| match e {
            Event::Unmounted { .. } => Some("unmounted"),
            Event::Mounted { letter: 'W', .. } => Some("mounted"),
            _ => None,
        })
        .collect();
    assert_eq!(order, ["unmounted", "mounted"]);
    // Saved: a restart keeps writing off.
    assert!(!fx.store.load_settings().allow_writing);
}

#[test]
fn image_disks_are_opened_for_writing_by_path() {
    let fx = Fixture::new("image");
    let mut core = fx.core();
    core.handle(writing(true), &alice());
    let mut d = disk("img0", vec![hfs("p1", "A", 1)]);
    d.number = None;
    d.image = Some(PathBuf::from(r"C:\images\mac.img"));
    core.add_disk(d, false);
    assert_eq!(
        core.handle(mount_rw("img0/p1", None), &alice()),
        Response::Ok
    );
    assert_eq!(
        fx.os().opened,
        [(
            DiskSource::Image(PathBuf::from(r"C:\images\mac.img")),
            "p1".to_string()
        )]
    );
    // An image is not subject to the removable storage policy.
    core.unmount("img0/p1", &alice()).unwrap();
    fx.os().write_policy_denied = true;
    assert_eq!(
        core.handle(mount_rw("img0/p1", None), &alice()),
        Response::Ok
    );
}
