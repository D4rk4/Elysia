//! Stop after a commit on the second cycle of an internal log.
#[cfg(feature = "std")]
fn main() {
    use fs_xfs::{
        XfsError,
        block_dev::{FileBlockDevice, XfsBlockDevice},
        disk_fs::RootVolume,
    };
    use std::cell::Cell;
    use std::{env, path::PathBuf};
    assert_eq!(env::var("ELYSIA_XFS_LINUX_TEST").as_deref(), Ok("1"));
    let path = PathBuf::from(env::args_os().nth(1).unwrap());
    assert!(path.symlink_metadata().unwrap().is_file());
    struct Device {
        file: FileBlockDevice,
        journal: u64,
        wrapped: bool,
        stop: Cell<Option<u8>>,
    }
    impl XfsBlockDevice for Device {
        fn size_bytes(&self) -> u64 {
            self.file.size_bytes()
        }
        fn read_bytes(&self, off: u64, out: &mut [u8]) -> Result<(), XfsError> {
            self.file.read_bytes(off, out)
        }
        fn write_bytes(&mut self, off: u64, data: &[u8]) -> Result<(), XfsError> {
            if off == self.journal {
                self.wrapped = true;
            }
            self.file.write_bytes(off, data)
        }
        fn flush(&mut self) -> Result<(), XfsError> {
            self.file.flush()?;
            if let Some(n) = self.stop.get() {
                if n == 1 {
                    return Err(XfsError::InvalidLogRecord);
                }
                self.stop.set(Some(n - 1));
            }
            Ok(())
        }
    }
    let file = FileBlockDevice::open(path).unwrap();
    let mut sb = [0; 512];
    file.read_bytes(0, &mut sb).unwrap();
    let start = u64::from_be_bytes(sb[48..56].try_into().unwrap());
    let width = u32::from_be_bytes(sb[84..88].try_into().unwrap()) as u64;
    let journal = ((start >> sb[124]) * width + (start % (1 << sb[124]))) * 4096;
    let mut v = RootVolume::mount(Device {
        file,
        journal,
        wrapped: false,
        stop: Cell::new(None),
    })
    .unwrap();
    let root = v.view().unwrap().superblock().rootino;
    if env::args().nth(2).as_deref() == Some("upgrade") {
        let (etc, staging, old) = v
            .transaction(|edit| {
                let etc = edit.mkdir(root, "etc", 0o755)?;
                let staging = edit.mkdir(root, "staging", 0o700)?;
                let old = edit.create(etc, "boot.conf", 0o644)?;
                edit.write(old, 0, b"previous")?;
                edit.symlink(root, "config", "etc/boot.conf")?;
                Ok((etc, staging, old))
            })
            .unwrap();
        v.pin(old).unwrap();
        let pending = v
            .transaction(|edit| {
                let file = edit.create(staging, "new", 0o644)?;
                edit.write(file, 0, b"next")?;
                edit.setxattr(file, "user.version", b"2")?;
                Ok(file)
            })
            .unwrap();
        v.fsync(pending).unwrap();
        v.view().unwrap().device().stop.set(Some(3));
        let result = v.transaction(|e| e.rename(staging, "new", etc, "boot.conf", false));
        assert!(result.is_err() && v.is_shutdown());
        return;
    }
    let i = v.transaction(|e| e.create(root, "state", 0o600)).unwrap();
    for n in 0..2500u32 {
        v.transaction(|e| e.write(i, 0, &n.to_le_bytes())).unwrap();
        if v.view().unwrap().device().wrapped {
            break;
        }
    }
    let d = v.view().unwrap().device();
    assert!(d.wrapped);
    d.stop.set(Some(3));
    let err = v.transaction(|e| {
        e.write(i, 0, b"wrapped")?;
        e.rename(root, "state", root, "final", true)
    });
    assert!(err.is_err() && v.is_shutdown());
}
#[cfg(not(feature = "std"))]
fn main() {
    std::process::exit(77)
}
