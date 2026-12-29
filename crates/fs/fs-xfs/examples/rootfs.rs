//! Exercise the native writer against disposable xfsprogs images only.
#[cfg(feature = "std")]
fn main() {
    use fs_xfs::{block_dev::FileBlockDevice, disk_fs::RootVolume};
    use std::{env, path::PathBuf};
    assert_eq!(env::var("ELYSIA_XFS_LINUX_TEST").as_deref(), Ok("1"));
    let path = PathBuf::from(env::args_os().nth(1).expect("fixture file"));
    assert!(path.symlink_metadata().unwrap().is_file());
    use fs_xfs::{block_dev::DeviceSet, disk_fs::DiskXfs};
    if let Some(mode @ ("external" | "realtime")) = env::args().nth(2).as_deref() {
        let aux = PathBuf::from(env::args_os().nth(3).unwrap());
        assert!(aux.symlink_metadata().unwrap().is_file());
        if mode == "external" {
            let mut v = RootVolume::mount(DeviceSet {
                data: FileBlockDevice::open(&path).unwrap(),
                log: Some(FileBlockDevice::open(aux).unwrap()),
                realtime: None,
            })
            .unwrap();
            let r = v.view().unwrap().superblock().rootino;
            v.transaction(|e| {
                let i = e.create(r, "external", 0o644)?;
                e.write(i, 0, b"external log")
            })
            .unwrap();
            v.unmount().unwrap();
        } else {
            let v = DiskXfs::mount(DeviceSet {
                data: FileBlockDevice::open_read_only(&path).unwrap(),
                log: None,
                realtime: Some(FileBlockDevice::open_read_only(&aux).unwrap()),
            })
            .unwrap();
            let ino = v.lookup(v.superblock().rootino, "rt").unwrap();
            assert_eq!(v.read(ino, 0, 4096).unwrap(), [65; 4096]);
            drop(v);
            let mut w = RootVolume::mount(DeviceSet {
                data: FileBlockDevice::open(&path).unwrap(),
                log: None,
                realtime: Some(FileBlockDevice::open(&aux).unwrap()),
            })
            .expect("mount realtime");
            let r = w.view().unwrap().superblock().rootino;
            assert_eq!(
                w.replace_realtime(r, "rt", &[66; 8192])
                    .expect("replace rt"),
                ino
            );
            let second = w
                .replace_realtime(r, "second", b"fresh")
                .expect("create rt");
            assert_eq!(w.view().unwrap().read(second, 0, 4096).unwrap(), b"fresh");
            w.unmount().unwrap();
        }
        return;
    }
    if env::args().nth(2).as_deref() == Some("repair") {
        assert!(RootVolume::mount(FileBlockDevice::open_read_only(&path).unwrap()).is_err());
        let d = RootVolume::repair_counters(FileBlockDevice::open(&path).unwrap()).unwrap();
        RootVolume::mount(d).unwrap().unmount().unwrap();
        return;
    }
    let mut v = RootVolume::mount(FileBlockDevice::open(path).unwrap()).expect("open root");
    let r = v.view().unwrap().superblock().rootino;
    if env::args().nth(2).as_deref() == Some("trim") {
        let before = v.view().unwrap().statfs();
        assert_eq!(v.trim_inode_clusters().unwrap(), 1);
        assert_eq!(v.view().unwrap().statfs().fdblocks, before.fdblocks + 4);
        v.unmount().unwrap();
        return;
    }
    if env::args().nth(2).as_deref() == Some("sparse-inodes") {
        v.transaction(|e| {
            for n in 0..40 {
                let i = e.create(r, &format!("member-{n}"), 0o644)?;
                e.write(i, 0, &[n])?;
            }
            Ok(())
        })
        .expect("allocate around sparse chunk");
        v.unmount().unwrap();
        return;
    }
    if env::args().nth(2).as_deref() == Some("quota") {
        let q = v.view().unwrap().user_quota(1234).expect("existing dquot");
        assert_eq!(q.block_limit, 4);
        let file = v
            .transaction(|e| {
                let i = e.create(r, "limited", 0o600)?;
                e.setattr(i, None, Some(1234), None)?;
                e.write(i, 0, b"quota")?;
                Ok(i)
            })
            .unwrap();
        assert_eq!(v.view().unwrap().user_quota(1234).unwrap().blocks, 1);
        assert_eq!(
            v.transaction(|e| e.write(file, 4096, &[0; 16384])),
            Err(fs_xfs::XfsError::NoSpace)
        );
        assert_eq!(v.view().unwrap().getattr(file).unwrap().size, 5);
        v.unmount().unwrap();
        return;
    }
    if env::args().nth(2).as_deref() == Some("grow") {
        let width = u64::from(v.view().unwrap().superblock().agblocks);
        v.grow(width * 3).unwrap();
        v.unmount().unwrap();
        return;
    }
    if env::args().nth(2).as_deref() == Some("unshare") {
        let i = v.view().unwrap().lookup(r, "segments").unwrap();
        v.transaction(|e| {
            e.unlink(r, "segments.copy")?;
            e.unlink(r, "filler")?;
            e.truncate(i, 1)
        })
        .unwrap();
        v.unmount().unwrap();
        return;
    }
    if env::args().nth(2).as_deref() == Some("share") {
        let file = v
            .transaction(|e| {
                let i = e.create(r, "original", 0o600)?;
                e.write(i, 0, &[99; 12288])?;
                e.set_times(i, None, Some((2_500_000_000, 123_456_789)), None)?;
                Ok(i)
            })
            .expect("create shared source");
        let original = v.view().unwrap().getattr(file).unwrap();
        assert_eq!(
            (original.mtime_sec, original.mtime_nsec),
            (2_500_000_000, 123_456_789)
        );
        let copy = v
            .transaction(|e| e.reflink(file, r, "clone", 0o600))
            .expect("reflink");
        v.transaction(|e| e.write(copy, 4096, b"cow"))
            .expect("unshare");
        assert_eq!(v.view().unwrap().read(file, 4096, 3).unwrap(), b"ccc");
        // Interleave two data streams to force more than 336 separate
        // shared runs and exercise internal rmap and refcount nodes.
        v.transaction(|e| {
            let first = e.create(r, "segments", 0o600)?;
            let filler = e.create(r, "filler", 0o600)?;
            for k in 0..360u64 {
                e.write(first, k * 4096, &[k as u8])?;
                e.write(filler, k * 4096, b"z")?;
            }
            e.reflink(first, r, "segments.copy", 0o600)
        })
        .expect("split ownership trees");
        v.unmount().unwrap();
        return;
    }
    if env::args().nth(2).as_deref() == Some("recover") {
        assert!(v.view().unwrap().lookup(r, "after").is_ok());
        v.unmount().unwrap();
        return;
    }
    if env::args().nth(2).as_deref() == Some("check-linux") {
        let ino = v.view().unwrap().lookup(r, "linux").unwrap();
        assert_eq!(v.view().unwrap().read(ino, 0, 64).unwrap(), b"linux data");
        v.transaction(|e| {
            e.write(ino, 6, b"edit")
                .expect("write previously created Linux file");
            Ok(())
        })
        .unwrap();
    } else {
        let holes = v
            .transaction(|e| {
                let i = e.create(r, "holes", 0o644)?;
                e.fallocate(i, 0, 1100 * 4096, false)?;
                for n in 0..540 {
                    e.punch_hole(i, n * 8192, 4096)?;
                }
                Ok(i)
            })
            .unwrap();
        assert_eq!(v.view().unwrap().getattr(holes).unwrap().size, 1100 * 4096);
        let d = v.transaction(|e| e.mkdir(r, "home", 0o755)).unwrap();
        for n in 0..52 {
            v.transaction(|e| {
                for i in 0..10 {
                    let ino = e.create(d, &format!("file-{n}-{i}"), 0o644)?;
                    e.write(ino, 0, b"init")?;
                }
                Ok(())
            })
            .expect("grow directory");
        }
        let ino = v.view().unwrap().lookup(d, "file-0-0").unwrap();
        v.transaction(|e| {
            e.write(ino, 0, b"rootfs")?;
            e.setxattr(ino, "user.origin", b"AgeNTOS")?;
            e.setxattr(ino, "user.large", &[42; 65536])?;
            e.rename(d, "file-0-0", d, "file-7-9", false)?;
            e.link(ino, r, "alias")?;
            e.set_times(ino, None, Some((1_700_000_000, 123_456_789)), None)?;
            e.unlink(d, "file-1-0")
        })
        .unwrap();
        v.fsync(ino).unwrap();
        let frag = v.transaction(|e| e.create(r, "sparse", 0o600)).unwrap();
        v.transaction(|e| {
            e.setxattr(frag, "user.type", b"fragmented")?;
            for i in 0..510u64 {
                e.write(frag, 8192 * i, &[i as u8])?;
            }
            Ok(())
        })
        .expect("multi-level extents");
    }
    v.unmount().unwrap();
}
#[cfg(not(feature = "std"))]
fn main() {
    std::process::exit(77)
}
