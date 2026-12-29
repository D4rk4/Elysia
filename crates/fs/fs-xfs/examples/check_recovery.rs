//! Read the Linux interop fixture without allowing writes to its image.

#[cfg(feature = "std")]
fn main() {
    use fs_xfs::{XfsError, block_dev::FileBlockDevice, disk_fs::DiskXfs};
    use std::io::Write;
    use std::path::PathBuf;

    let mut args = std::env::args_os().skip(1);
    let image = PathBuf::from(args.next().expect("expected an XFS fixture image"));
    let (present, absent, dirty) = match args.next().as_deref().and_then(|s| s.to_str()) {
        Some("clean") => ("before", "after", false),
        Some("dirty") => ("after", "before", true),
        _ => panic!("expected clean or dirty"),
    };
    assert!(args.next().is_none() && image.is_file());

    let dev = FileBlockDevice::open_read_only(&image).expect("open fixture");
    let fs = DiskXfs::mount(dev).expect("mount Linux XFS");
    assert!(fs.is_read_only());
    assert_eq!(fs.replayed_sectors() > 0, dirty, "unexpected replay count");
    let root = fs.superblock().rootino;
    let ino = fs.lookup(root, present).expect("expected directory entry");
    assert_eq!(fs.lookup(root, absent), Err(XfsError::NotFound));
    let expected = b"elysia-xfs-recovery\n";
    let bytes = fs.read(ino, 0, expected.len() + 1).expect("read fixture");
    assert_eq!(bytes, expected);
    std::io::stdout().write_all(&bytes).expect("write fixture");
}

#[cfg(not(feature = "std"))]
fn main() {
    eprintln!("SKIP check_recovery requires the std feature");
    std::process::exit(77);
}
