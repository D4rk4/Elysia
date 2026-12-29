//! Produce a committed, uncheckpointed XLOG for the opt-in Linux loop test.
//! Only disposable, newly formatted regular files from linux_recovery.sh.
#[cfg(feature = "std")]
fn main() {
    use fs_xfs::{
        XfsError,
        block_dev::{FileBlockDevice, XfsBlockDevice},
        disk_fs::DiskXfs,
    };
    use std::{env, path::PathBuf};
    struct StopAfterCommit {
        file: FileBlockDevice,
        flushes: u8,
    }
    impl XfsBlockDevice for StopAfterCommit {
        fn size_bytes(&self) -> u64 {
            self.file.size_bytes()
        }
        fn read_bytes(&self, off: u64, buf: &mut [u8]) -> Result<(), XfsError> {
            self.file.read_bytes(off, buf)
        }
        fn write_bytes(&mut self, off: u64, data: &[u8]) -> Result<(), XfsError> {
            self.file.write_bytes(off, data)
        }
        fn flush(&mut self) -> Result<(), XfsError> {
            self.file.flush()?;
            self.flushes += 1;
            if self.flushes == 3 {
                return Err(XfsError::InvalidLogRecord);
            }
            Ok(())
        }
    }
    let path = PathBuf::from(env::args_os().nth(1).expect("fixture file"));
    assert!(path.symlink_metadata().unwrap().is_file());
    assert_eq!(env::var("ELYSIA_XFS_LINUX_TEST").as_deref(), Ok("1"));
    let dev = StopAfterCommit {
        file: FileBlockDevice::open(&path).unwrap(),
        flushes: 0,
    };
    let res = DiskXfs::populate_classic_image(dev, |fs| {
        let ino = fs.create(fs.superblock().rootino, "after", 0o644)?;
        fs.write(ino, 0, b"elysia-xfs-recovery\n")?;
        Ok(())
    });
    assert!(matches!(res, Err(XfsError::InvalidLogRecord)));
    // A preflight refusal with the same error must never count as a crash.
    let fs = DiskXfs::mount(FileBlockDevice::open_read_only(path).unwrap()).unwrap();
    assert!(fs.replayed_sectors() > 0);
    assert!(fs.lookup(fs.superblock().rootino, "after").is_ok());
}
#[cfg(not(feature = "std"))]
fn main() {
    std::process::exit(77)
}
