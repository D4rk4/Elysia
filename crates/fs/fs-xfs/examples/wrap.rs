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
