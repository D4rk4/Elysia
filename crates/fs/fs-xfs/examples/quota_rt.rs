//! Exercise the private images prepared by tests/quota_rt.sh.
#[cfg(feature = "std")]
use fs_xfs::{
    XfsError,
    block_dev::{DeviceSet, FileBlockDevice},
    disk_fs::RootVolume,
};

#[cfg(feature = "std")]
fn quota(data: FileBlockDevice) {
    let mut volume = RootVolume::mount(data).expect("mount quotas");
    let fs = volume.view().unwrap();
    let root = fs.superblock().rootino;
    assert_eq!(fs.group_quota(3333).unwrap().block_limit, 1);
    assert_eq!(fs.project_quota(4444).unwrap().inode_limit, 1);
    assert_eq!(fs.user_quota(5001), Err(XfsError::NotFound));
    assert_eq!(fs.group_quota(6001), Err(XfsError::NotFound));
    assert_eq!(fs.project_quota(70001), Err(XfsError::NotFound));

    let ino = volume
        .transaction(|e| {
            let ino = e.create(root, "charged", 0o600)?;
            e.setattr(ino, None, Some(5001), Some(3333))?;
            e.set_project(ino, 4444)?;
            e.write(ino, 0, b"checked")?;
            Ok(ino)
        })
        .unwrap();
    assert_eq!(
        volume.transaction(|e| e.write(ino, 4096, b"past group limit")),
        Err(XfsError::NoSpace)
    );
    assert_eq!(
        volume.transaction(|e| {
            let other = e.create(root, "denied", 0o600)?;
            e.setattr(other, None, Some(5501), None)?;
            e.set_project(other, 4444)
        }),
        Err(XfsError::NoSpace)
    );
    let fs = volume.view().unwrap();
    assert_eq!(fs.lookup(root, "denied"), Err(XfsError::NotFound));
    assert_eq!(fs.user_quota(5501), Err(XfsError::NotFound));
    assert_eq!(fs.user_quota(5001).unwrap().blocks, 1);
    assert_eq!(fs.read(ino, 0, 8192).unwrap(), b"checked");

    volume
        .transaction(|e| {
            e.setattr(ino, None, None, Some(6001))?;
            e.set_project(ino, 70001)?;
            e.write(ino, 4096, b"moved")
        })
        .unwrap();
    let volume = RootVolume::mount(volume.unmount().unwrap()).unwrap();
    let fs = volume.view().unwrap();
    assert_eq!(fs.group_quota(3333).unwrap().blocks, 0);
    assert_eq!(fs.project_quota(4444).unwrap().inodes, 0);
    assert_eq!(fs.user_quota(5001).unwrap().blocks, 2);
    for q in [
        fs.group_quota(6001).unwrap(),
        fs.project_quota(70001).unwrap(),
    ] {
        assert_eq!((q.blocks, q.inodes), (2, 1));
    }
    volume.unmount().unwrap();
}

#[cfg(feature = "std")]
fn realtime(data: FileBlockDevice, rt: FileBlockDevice) {
    let mut volume = RootVolume::mount(DeviceSet {
        data,
        log: None,
        realtime: Some(rt),
    })
    .expect("mount large realtime image");
    let fs = volume.view().unwrap();
    let root = fs.superblock().rootino;
    let linux = fs.lookup(root, "linux").unwrap();
    assert_eq!(fs.getattr(linux).unwrap().nblocks, 65536);
    let ino = volume
        .replace_realtime(root, "rust", &[0x5a; 8193])
        .unwrap();
    assert_eq!(volume.view().unwrap().getattr(ino).unwrap().nblocks, 4);
    volume.replace_realtime(root, "linux", b"").unwrap();
    volume.replace_realtime(root, "linux", b"short").unwrap();
    let volume = RootVolume::mount(volume.unmount().unwrap()).unwrap();
    let fs = volume.view().unwrap();
    assert_eq!(fs.read(ino, 0, 9000).unwrap(), [0x5a; 8193]);
    assert_eq!(fs.read(linux, 0, 8192).unwrap(), b"short");
    assert_eq!(fs.getattr(linux).unwrap().nblocks, 2);
    volume.unmount().unwrap();
}

#[cfg(feature = "std")]
fn main() {
    use std::{env, path::PathBuf};
    assert_eq!(env::var("ELYSIA_XFS_LINUX_TEST").as_deref(), Ok("1"));
    let open = |name| {
        let path = PathBuf::from(name);
        assert!(path.symlink_metadata().unwrap().is_file());
        FileBlockDevice::open(path).unwrap()
    };
    let mut args = env::args_os().skip(1);
    let data = open(args.next().unwrap());
    match args.next() {
        Some(rt) => realtime(data, open(rt)),
        None => quota(data),
    }
}
#[cfg(not(feature = "std"))]
fn main() {}
