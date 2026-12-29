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
    let mut volume = volume;
    let (tree, sub, child) = volume
        .transaction(|e| {
            let tree = e.mkdir(root, "tree", 0o755)?;
            e.set_project_inheritance(tree, 80001)?;
            let sub = e.mkdir(tree, "sub", 0o755)?;
            let child = e.create(sub, "new", 0o600)?;
            e.write(child, 0, b"x")?;
            Ok((tree, sub, child))
        })
        .unwrap();
    assert_eq!(
        volume.transaction(|e| e.set_project_inheritance(tree, 300)),
        Err(XfsError::NotEmpty)
    );
    assert_eq!(
        volume.transaction(|e| e.link(ino, sub, "bad")),
        Err(XfsError::CrossProject)
    );
    assert_eq!(
        volume.transaction(|e| e.rename(root, "charged", sub, "new", false)),
        Err(XfsError::CrossProject)
    );
    assert_eq!(
        volume.transaction(|e| e.write(child, 4096, b"y")),
        Err(XfsError::UnsupportedVersion)
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    volume
        .transaction_at(now, |e| e.write(child, 4096, b"y"))
        .unwrap();
    assert_eq!(
        volume.transaction_at(now + 604805, |e| e.write(child, 8192, b"z")),
        Err(XfsError::NoSpace)
    );
    volume.transaction(|e| e.truncate(child, 1)).unwrap();
    // A replacement in the same slot must be charged to the new owner
    // even when the allocator reuses its inode in this transaction.
    volume
        .transaction(|e| {
            e.create(root, "upper", 0o600)?;
            e.rename_whiteout(root, "upper", root, "moved", true)?;
            Ok(())
        })
        .unwrap();
    let replacement = volume
        .transaction_at(now, |e| {
            e.unlink(sub, "new")?;
            let i = e.create(sub, "new", 0o600)?;
            e.setattr(i, None, Some(5002), None)?;
            e.write(i, 0, b"x")?;
            e.write(i, 4096, b"y")?;
            Ok(i)
        })
        .unwrap();
    let volume = RootVolume::mount(volume.unmount().unwrap()).unwrap();
    let fs = volume.view().unwrap();
    assert_eq!(fs.project(sub).unwrap(), (80001, true));
    assert_eq!(fs.project(replacement).unwrap(), (80001, false));
    assert_eq!(fs.user_quota(5002).unwrap().blocks, 2);
    let q = fs.project_quota(80001).unwrap();
    assert_eq!((q.blocks, q.inodes), (2, 3));
    fs.fsck_invariants().unwrap();
    let mut volume = volume;
    let ino = volume
        .transaction(|e| e.create(root, "attrs", 0o600))
        .unwrap();
    for i in 0..16u8 {
        volume
            .transaction(|e| e.setxattr(ino, &format!("user.item{i}"), &[i; 1000]))
            .unwrap();
    }
    volume
        .transaction(|e| e.setxattr(ino, "user.remote", &[0xa6; 65536]))
        .unwrap();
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
