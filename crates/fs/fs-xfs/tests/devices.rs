//! Exercise exact device boundaries, cache invalidation and open modes.
use fs_xfs::{
    XfsError,
    block_dev::{CachedDevice, MemBlockDevice, XfsBlockDevice},
};
use std::cell::RefCell;

struct Probe<'a>(MemBlockDevice, &'a RefCell<Vec<(u64, usize)>>);
impl XfsBlockDevice for Probe<'_> {
    fn size_bytes(&self) -> u64 {
        self.0.size_bytes()
    }
    fn read_bytes(&self, off: u64, buf: &mut [u8]) -> Result<(), XfsError> {
        self.1.borrow_mut().push((off, buf.len()));
        self.0.read_bytes(off, buf)
    }
    fn write_bytes(&mut self, off: u64, buf: &[u8]) -> Result<(), XfsError> {
        self.0.write_bytes(off, buf)
    }
    fn flush(&mut self) -> Result<(), XfsError> {
        self.0.flush()
    }
}

#[test]
fn partial_final_page_and_exact_invalidation() {
    let mut bytes: Vec<_> = (0..8229).map(|i| (i % 251) as u8).collect();
    assert_eq!(MemBlockDevice::from_vec(bytes.clone()).flush_count(), 0);
    let reads = RefCell::default();
    let mut d =
        CachedDevice::new(Probe(MemBlockDevice::from_vec(bytes.clone()), &reads), 3).unwrap();
    let mut buf = vec![0; bytes.len() - 4087];
    d.read_bytes(4087, &mut buf).unwrap();
    assert_eq!(buf, &bytes[4087..]);
    assert_eq!(reads.take(), [(0, 4096), (4096, 4096), (8192, 37)]);
    d.write_bytes(0, &[]).unwrap();
    d.write_bytes(4095, &[8]).unwrap();
    bytes[4095] = 8;
    d.read_bytes(4087, &mut buf).unwrap();
    assert_eq!(buf, &bytes[4087..]);
    assert_eq!(reads.take(), [(0, 4096)]);
    d.write_bytes(4095, &[11; 4098]).unwrap();
    bytes[4095..8193].fill(11);
    d.read_bytes(4087, &mut buf).unwrap();
    assert_eq!(buf, &bytes[4087..]);
    assert_eq!(reads.take(), [(0, 4096), (4096, 4096), (8192, 37)]);
    assert_eq!(d.read_bytes(8229, &mut [0]), Err(XfsError::InvalidGeometry));
    assert_eq!(d.write_bytes(u64::MAX, &[3]), Err(XfsError::Overflow));
    let mut direct = CachedDevice::new(MemBlockDevice::new(32), 0).unwrap();
    direct.write_bytes(31, b"z").unwrap();
    direct.read_bytes(31, &mut buf[..1]).unwrap();
    assert_eq!(buf[0], b'z');
    assert_eq!(direct.into_inner().flush_count(), 0);
}

#[cfg(feature = "std")]
#[test]
fn file_access_mode_is_enforced_by_device() {
    use fs_xfs::block_dev::FileBlockDevice;
    let path = std::env::temp_dir().join(format!(
        "elysia-test-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    assert!(FileBlockDevice::open_read_only(&path).is_err());
    let f = std::fs::File::create_new(&path).unwrap();
    f.set_len(4).unwrap();
    drop(f);
    let mut rw = FileBlockDevice::open(&path).unwrap();
    rw.write_bytes(0, b"test").unwrap();
    rw.flush().unwrap();
    let mut ro = FileBlockDevice::open_read_only(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    assert_eq!(ro.size_bytes(), 4);
    assert!(ro.write_bytes(0, b"bad").is_err());
    let mut buf = [0; 4];
    ro.read_bytes(0, &mut buf).unwrap();
    assert_eq!(&buf, b"test");
}
