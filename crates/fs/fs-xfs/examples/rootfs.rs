//! Exercise the native writer against disposable xfsprogs images only.
#[cfg(feature = "std")]
fn main() {
    use fs_xfs::{block_dev::FileBlockDevice, disk_fs::RootVolume};
    use std::{env, path::PathBuf};
    assert_eq!(env::var("ELYSIA_XFS_LINUX_TEST").as_deref(), Ok("1"));
    let path = PathBuf::from(env::args_os().nth(1).expect("fixture file"));
    assert!(path.symlink_metadata().unwrap().is_file());
    let mut v = RootVolume::mount(FileBlockDevice::open(path).unwrap()).expect("open root");
    let r = v.view().unwrap().superblock().rootino;
    if env::args().nth(2).as_deref() == Some("check-linux") {
        let ino = v.view().unwrap().lookup(r, "linux").unwrap();
        assert_eq!(v.view().unwrap().read(ino, 0, 64).unwrap(), b"linux data");
        v.transaction(|e| {
            e.write(ino, 6, b"edit")?;
            Ok(())
        })
        .unwrap();
    } else {
        let d = v.transaction(|e| e.mkdir(r, "home", 0o755)).unwrap();
        for n in 0..8 {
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
            e.rename(d, "file-0-0", d, "file-7-9", false)?;
            e.unlink(d, "file-1-0")
        })
        .unwrap();
        v.fsync(ino).unwrap();
    }
    v.unmount().unwrap();
}
#[cfg(not(feature = "std"))]
fn main() {
    std::process::exit(77)
}
