//! Exercise the classic XFS realtime bitmap and summary through RootVolume.
use fs_xfs::{
    XfsError,
    block_dev::{CachedDevice, DeviceSet, MemBlockDevice, XfsBlockDevice},
    crc32c::{crc32c, xfs_write_crc},
    disk_fs::{DiskXfs, RootVolume},
    extent::{Extent, ExtentState},
};

const BS: usize = 4096;
const BITS: usize = 8 * BS;
const ROOT: u64 = 64;
const LOG: usize = 16 * BS;

// Expose a large realtime device while backing just the range we'll write.
// Any access outside this window is an error, even if within the device.
struct Window {
    size: u64,
    base: u64,
    bytes: MemBlockDevice,
}

impl XfsBlockDevice for Window {
    fn size_bytes(&self) -> u64 {
        self.size
    }
    fn read_bytes(&self, off: u64, buf: &mut [u8]) -> Result<(), XfsError> {
        self.bytes.read_bytes(
            off.checked_sub(self.base)
                .ok_or(XfsError::InvalidGeometry)?,
            buf,
        )
    }
    fn write_bytes(&mut self, off: u64, buf: &[u8]) -> Result<(), XfsError> {
        self.bytes.write_bytes(
            off.checked_sub(self.base)
                .ok_or(XfsError::InvalidGeometry)?,
            buf,
        )
    }
    fn flush(&mut self) -> Result<(), XfsError> {
        self.bytes.flush()
    }
}

// Minimal Linux XLOG v2 unmount marker, independent of the native writer.
fn clean_log(image: &mut [u8]) {
    let (front, log) = image.split_at_mut(LOG);
    let (header, data) = log[..1024].split_at_mut(512);
    for (p, value) in [
        (0, 0xfeed_babe_u32),
        (4, 1),
        (8, 2),
        (12, 512),
        (16, 1),
        (24, 1),
        (40, 1),
        (44, 7),
        (300, 1),
        (320, 32768),
    ] {
        header[p..p + 4].copy_from_slice(&value.to_be_bytes());
    }
    header[304..320].copy_from_slice(&front[32..48]);
    data[..14].copy_from_slice(&[0, 0, 0, 1, 0, 0, 0, 8, 0xaa, 32, 0, 0, 0x6e, 0x55]);
    let crc = crc32c(&[&header[..328], data].concat());
    header[32..36].copy_from_slice(&crc.to_le_bytes());
}

// A single free run extends from 'used' to the end of the realtime volume.
fn fixture(total: usize, width: usize, used: usize) -> DeviceSet<Window> {
    let mut fs = DiskXfs::format(MemBlockDevice::new(128 * BS), 4096, 512, 1, 128, 32).unwrap();
    let bm = fs.create(ROOT, "bitmap", 0o600).unwrap();
    let sm = fs.create(ROOT, "summary", 0o600).unwrap();
    let file = fs.create(ROOT, "prefix", 0o600).unwrap();
    let pages = total.div_ceil(BITS);
    let mut bits = vec![0; pages * BS];
    for i in used..total {
        bits[i / 8] |= 1 << (i % 8);
    }
    let mut summary = vec![0; ((total.ilog2() as usize + 1) * pages * 4).next_multiple_of(BS)];
    summary[4 * ((total - used).ilog2() as usize * pages + used / BITS)] = 1;
    fs.write(bm, 0, &bits).unwrap();
    fs.write(sm, 0, &summary).unwrap();
    fs.fsync().unwrap();
    let mut image = fs.into_device().into_inner();
    if used != 0 {
        let start = file as usize * 512;
        let inode = &mut image[start..start + 512];
        inode[91] |= 1;
        let blocks = used * width;
        inode[56..64].copy_from_slice(&((blocks * BS) as u64).to_be_bytes());
        inode[64..72].copy_from_slice(&(blocks as u64).to_be_bytes());
        inode[79] = 1;
        inode[176..192].copy_from_slice(
            &Extent {
                start_off: 0,
                start_block: 0,
                block_count: blocks as u32,
                state: ExtentState::Normal,
            }
            .encode()
            .unwrap(),
        );
        xfs_write_crc(inode, 100);
    }
    for (p, n) in [
        (16, (total * width) as u64),
        (24, total as u64),
        (64, bm),
        (72, sm),
        (152, (total - used) as u64),
    ] {
        image[p..p + 8].copy_from_slice(&n.to_be_bytes());
    }
    image[80..84].copy_from_slice(&(width as u32).to_be_bytes());
    image[92..96].copy_from_slice(&(pages as u32).to_be_bytes());
    image[125] = total.ilog2() as u8;
    xfs_write_crc(&mut image[..512], 224);
    clean_log(&mut image);
    DeviceSet {
        data: Window {
            size: image.len() as u64,
            base: 0,
            bytes: MemBlockDevice::from_vec(image),
        },
        log: None,
        realtime: Some(Window {
            size: (total * width * BS) as u64,
            base: (used * width * BS) as u64,
            bytes: MemBlockDevice::from_vec(vec![0xa5; ((total - used) * width).min(16) * BS]),
        }),
    }
}

#[test]
fn commit_across_bitmap_pages_moves_only_the_run_start_in_the_summary() {
    let dev = fixture(64 * BITS, 1, BITS - 1);
    let mut vol = RootVolume::mount(CachedDevice::new(dev, 8).unwrap()).unwrap();
    let payload = vec![0x6a; BS + 7];
    let ino = vol.replace_realtime(ROOT, "cross", &payload).unwrap();
    let dev = vol.unmount().unwrap().into_inner();
    let stored = dev.realtime.as_ref().unwrap().bytes.as_slice();
    assert_eq!(&stored[..payload.len()], &payload);
    assert!(stored[payload.len()..2 * BS].iter().all(|&b| b == 0));
    assert_eq!(stored[2 * BS], 0xa5);
    let fs = DiskXfs::mount(dev).unwrap();
    fs.fsck_invariants().unwrap();
    assert_eq!(fs.read(ino, 0, 2 * BS).unwrap(), payload);
    let bitmap = fs.lookup(ROOT, "bitmap").unwrap();
    let summary = fs.lookup(ROOT, "summary").unwrap();
    assert_eq!(
        fs.read(bitmap, (BS - 1) as u64, 3).unwrap(),
        [0, 0xfe, 0xff]
    );
    let mut expected = vec![0; 2 * BS];
    expected[(20 * 64 + 1) * 4] = 1;
    assert_eq!(fs.read(summary, 0, 2 * BS).unwrap(), expected);
}

#[test]
fn replacement_is_copy_on_write_and_empty_replacement_releases_storage() {
    let mut vol = RootVolume::mount(fixture(3, 2, 0)).unwrap();
    let ino = vol.replace_realtime(ROOT, "file", b"one").unwrap();
    let next = vec![0x35; 2 * BS + 1];
    assert_eq!(vol.replace_realtime(ROOT, "file", &next), Ok(ino));
    assert_eq!(vol.view().unwrap().getattr(ino).unwrap().nblocks, 4);
    assert_eq!(
        vol.replace_realtime(ROOT, "file", &next),
        Err(XfsError::NoSpace)
    );
    assert_eq!(vol.view().unwrap().read(ino, 0, 4 * BS).unwrap(), next);
    let dev = vol.unmount().unwrap();
    let stored = dev.realtime.as_ref().unwrap().bytes.as_slice();
    assert_eq!(&stored[..3], b"one");
    assert!(stored[3..2 * BS].iter().all(|&b| b == 0));
    assert_eq!(&stored[2 * BS..2 * BS + next.len()], &next);
    assert!(stored[2 * BS + next.len()..].iter().all(|&b| b == 0));
    let mut vol = RootVolume::mount(dev).unwrap();
    assert_eq!(vol.replace_realtime(ROOT, "file", b""), Ok(ino));
    let fs = DiskXfs::mount(vol.unmount().unwrap()).unwrap();
    fs.fsck_invariants().unwrap();
    assert!(fs.read(ino, 0, 32).unwrap().is_empty());
    assert_eq!(fs.getattr(ino).unwrap().nblocks, 0);
    assert_eq!(
        fs.read(fs.lookup(ROOT, "bitmap").unwrap(), 0, 1).unwrap(),
        [7]
    );
}

#[test]
fn rejected_edits_restore_bitmap_counters_inodes_and_device_bytes() {
    let mut vol = RootVolume::mount(fixture(2, 8, 0)).unwrap();
    let ino = vol.replace_realtime(ROOT, "live", b"before").unwrap();
    let dev = vol.unmount().unwrap();
    let data = dev.data.bytes.clone();
    let rt = dev.realtime.as_ref().unwrap().bytes.clone();
    let mut vol = RootVolume::mount(dev).unwrap();
    // The full eight-block realtime extent is charged, including slack.
    vol.set_staging_limit(32 * 1024);
    assert_eq!(
        vol.replace_realtime(ROOT, "live", b"after"),
        Err(XfsError::NoSpace)
    );
    assert_eq!(
        vol.replace_realtime(ROOT, "new", b"after"),
        Err(XfsError::NoSpace)
    );
    let fs = vol.view().unwrap();
    fs.fsck_invariants().unwrap();
    assert_eq!(fs.lookup(ROOT, "new"), Err(XfsError::NotFound));
    assert_eq!(fs.read(ino, 0, 64).unwrap(), b"before");
    let dev = vol.unmount().unwrap();
    assert_eq!(dev.data.bytes.as_slice(), data.as_slice());
    assert_eq!(dev.realtime.unwrap().bytes.as_slice(), rt.as_slice());
}

#[test]
fn unsupported_targets_leave_the_existing_file_alone() {
    let mut vol = RootVolume::mount(fixture(8, 1, 0)).unwrap();
    assert_eq!(
        vol.replace_realtime(ROOT, "prefix", b"convert"),
        Err(XfsError::UnsupportedVersion)
    );
    assert_eq!(
        vol.replace_realtime(ROOT, "bad/name", b"x"),
        Err(XfsError::InvalidName)
    );
    let fs = vol.view().unwrap();
    let file = fs.lookup(ROOT, "prefix").unwrap();
    assert_eq!(fs.getattr(file).unwrap().size, 0);
    assert_eq!(
        vol.replace_realtime(file, "bad-parent", b"x"),
        Err(XfsError::InvalidFileType)
    );
}

fn altered_image(change: impl FnOnce(&mut [u8])) -> DeviceSet<Window> {
    let mut dev = fixture(8, 1, 1);
    let mut image = dev.data.bytes.into_inner();
    change(&mut image);
    xfs_write_crc(&mut image[..512], 224);
    dev.data.bytes = MemBlockDevice::from_vec(image);
    dev
}

#[test]
fn mount_refuses_inconsistent_realtime_geometry_or_accounting() {
    for (offset, value) in [(95, 2), (125, 2), (79, 65), (177, 1), (215, 2), (215, 4)] {
        let dev = altered_image(|image| image[offset] = value);
        assert_eq!(
            RootVolume::mount(dev).err(),
            Some(XfsError::UnsupportedVersion),
            "offset {offset}"
        );
    }
    for dev in [
        altered_image(|image| image[159] -= 1),
        altered_image(|image| image[5 * BS + 8] = 2),
        altered_image(|image| {
            let inode = &mut image[67 * 512..68 * 512];
            inode[56..80].fill(0);
            xfs_write_crc(inode, 100);
        }),
    ] {
        assert_eq!(
            RootVolume::mount(dev).err(),
            Some(XfsError::ConservationViolation)
        );
    }
}

#[test]
fn metadata_must_be_fully_mapped_written_and_the_expected_size() {
    for (offset, error) in [
        (63, XfsError::UnsupportedVersion),
        (176, XfsError::InvalidGeometry),
    ] {
        let dev = altered_image(|image| {
            let inode = &mut image[65 * 512..66 * 512];
            inode[offset] ^= 0x80;
            xfs_write_crc(inode, 100);
        });
        assert_eq!(RootVolume::mount(dev).err(), Some(error));
    }
}
