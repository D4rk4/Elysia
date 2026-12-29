//! Independent single-sector XLOG v2 intent records on disposable images.
use fs_xfs::{
    block_dev::MemBlockDevice,
    crc32c::{crc32c, xfs_write_crc},
    disk_fs::{DiskXfs, RootVolume},
    extent::Extent,
};

const BS: usize = 4096;
const LOG: usize = 16 * BS;

fn record(image: &mut [u8], items: &[Vec<u8>]) {
    let mut body = Vec::new();
    let mut op = |flags, data: &[u8]| {
        body.extend_from_slice(&7u32.to_be_bytes());
        body.extend_from_slice(&(data.len() as u32).to_be_bytes());
        body.extend_from_slice(&[0x69, flags, 0, 0]);
        body.extend_from_slice(data);
    };
    op(1, &[]);
    let mut header = [0; 16];
    header[..4].copy_from_slice(&0x5452414eu32.to_le_bytes());
    header[12] = items.len() as u8;
    op(0, &header);
    for item in items {
        op(0, item);
    }
    op(2, &[]);
    assert!(body.len() <= 512);
    body.resize(512, 0);
    image[LOG..LOG + 32 * BS].fill(0);
    let mut h = [0u8; 512];
    h[..4].copy_from_slice(&0xfeed_babeu32.to_be_bytes());
    for (p, n) in [
        (4, 1u32),
        (8, 2),
        (12, 512),
        (16, 1),
        (24, 1),
        (40, 3 + items.len() as u32),
        (300, 1),
        (320, 32768),
    ] {
        h[p..p + 4].copy_from_slice(&n.to_be_bytes());
    }
    h[304..320].copy_from_slice(&image[32..48]);
    h[44..48].copy_from_slice(&body[..4]);
    body[..4].copy_from_slice(&1u32.to_be_bytes());
    let crc = crc32c(&[&h[..328], &body].concat());
    h[32..36].copy_from_slice(&crc.to_le_bytes());
    image[LOG..LOG + 512].copy_from_slice(&h);
    image[LOG + 512..LOG + 1024].copy_from_slice(&body);
}

fn intent(magic: u16, start: u64, count: u32) -> Vec<u8> {
    let mut bytes = vec![0; 16];
    bytes[..2].copy_from_slice(&magic.to_le_bytes());
    bytes[2] = 1;
    bytes[4] = 1;
    bytes[8] = 42;
    bytes.extend_from_slice(&start.to_le_bytes());
    bytes.extend_from_slice(&count.to_le_bytes());
    bytes
}

fn fixture() -> (Vec<u8>, u64, u64) {
    let mut fs = DiskXfs::format(MemBlockDevice::new(BS * 128), 4096, 512, 1, 128, 32).unwrap();
    let i = fs.create(fs.superblock().rootino, "a", 0o600).unwrap();
    assert_eq!(
        fs.create(fs.superblock().rootino, "b", 0o600).unwrap(),
        i + 1
    );
    fs.write(i, 0, b"hello").unwrap();
    fs.fsync().unwrap();
    let image = fs.into_device().into_inner();
    let p = i as usize * 512 + 176;
    let extent = Extent::decode(image[p..p + 16].try_into().unwrap()).unwrap();
    (image, i, extent.start_block)
}

fn unmap(image: &mut [u8], i: u64) {
    let p = i as usize * 512;
    let inode = &mut image[p..p + 512];
    inode[56..72].fill(0);
    inode[76..80].fill(0);
    inode[176..192].fill(0);
    xfs_write_crc(inode, 100);
}

#[test]
fn packed_efi_recovers_once() {
    let (mut image, i, block) = fixture();
    unmap(&mut image, i);
    record(&mut image, &[intent(0x1236, block, 1)]);
    let fs = DiskXfs::mount(MemBlockDevice::from_vec(image)).unwrap();
    let before = fs.statfs().fdblocks;
    let v = RootVolume::mount(fs.into_device()).unwrap();
    assert_eq!(v.view().unwrap().statfs().fdblocks, before + 1);
    let v = RootVolume::mount(v.unmount().unwrap()).unwrap();
    assert_eq!(v.view().unwrap().statfs().fdblocks, before + 1);
}

fn cui(block: u64, flags: u32) -> Vec<u8> {
    let mut op = intent(0x1242, block, 1);
    op.extend_from_slice(&flags.to_le_bytes());
    op
}
fn rui(i: u64, block: u64, flags: u32) -> Vec<u8> {
    let mut op = intent(0x1240, i, 0);
    op.truncate(24);
    op.extend_from_slice(&block.to_le_bytes());
    op.extend_from_slice(&0u64.to_le_bytes());
    op.extend_from_slice(&1u32.to_le_bytes());
    op.extend_from_slice(&flags.to_le_bytes());
    op
}

// The two last blocks of this one-AG image hold rmapbt and refcountbt.
// Start with the one data mapping in the reverse map, then model a crash
// between an inode update and the corresponding deferred tree updates.
fn sharing(owners: u8, old_refs: u32) -> (Vec<u8>, u64, u64) {
    let (mut image, i, block) = fixture();
    assert_eq!(block, 4);
    let p = i as usize * 512;
    image[p + 127] |= 2;
    xfs_write_crc(&mut image[p..p + 512], 100);
    if owners == 0 {
        unmap(&mut image, i);
    }
    if owners == 2 {
        image.copy_within(p + 56..p + 192, p + 512 + 56);
        let clone = &mut image[p + 512..p + 1024];
        clone[152..160].copy_from_slice(&(i + 1).to_be_bytes());
        xfs_write_crc(clone, 100);
    }
    image[215] = 6;
    image[151] -= 2;
    xfs_write_crc(&mut image[..512], 224);
    let agf = &mut image[512..1024];
    agf[55] -= 2;
    agf[59] -= 2;
    for (p, n) in [(27, 126), (39, 1), (83, 1), (87, 1), (91, 127), (95, 1)] {
        agf[p] = n;
    }
    xfs_write_crc(agf, 216);
    for b in [1, 2] {
        let leaf = &mut image[b * BS..(b + 1) * BS];
        assert_eq!(leaf[71], 80);
        leaf[71] -= 2;
        xfs_write_crc(leaf, 52);
    }
    for (b, magic) in [(126usize, 0x524d4233u32), (127, 0x52334643)] {
        image.copy_within(BS..BS + 56, b * BS);
        let leaf = &mut image[b * BS..(b + 1) * BS];
        leaf[..4].copy_from_slice(&magic.to_be_bytes());
        leaf[16..24].copy_from_slice(&(b as u64 * 8).to_be_bytes());
        leaf[7] = 0;
        if b == 126 {
            let m = u64::MAX;
            for (start, count, owner) in [
                (0u32, 1u32, m - 2),
                (1, 2, m - 4),
                (3, 1, m - 5),
                (4, 1, i),
                (8, 8, m - 6),
                (16, 32, m - 3),
                (126, 1, m - 4),
                (127, 1, m - 7),
            ] {
                let at = 56 + leaf[7] as usize * 24;
                leaf[at..at + 4].copy_from_slice(&start.to_be_bytes());
                leaf[at + 4..at + 8].copy_from_slice(&count.to_be_bytes());
                leaf[at + 8..at + 16].copy_from_slice(&owner.to_be_bytes());
                leaf[7] += 1;
            }
        } else if old_refs > 1 {
            leaf[7] = 1;
            leaf[59] = 4;
            leaf[63] = 1;
            leaf[64..68].copy_from_slice(&old_refs.to_be_bytes());
        }
        xfs_write_crc(leaf, 52);
    }
    (image, i, block)
}

#[test]
fn shared_map_and_increase_recover_together() {
    let (mut image, i, block) = sharing(2, 1);
    record(&mut image, &[cui(block, 1), rui(i + 1, block, 2)]);
    let fs = DiskXfs::mount(MemBlockDevice::from_vec(image)).unwrap();
    assert!(fs.fsck_invariants().is_err());
    let v = RootVolume::mount(fs.into_device()).unwrap();
    let v = RootVolume::mount(v.unmount().unwrap()).unwrap();
    let fs = v.view().unwrap();
    fs.fsck_invariants().unwrap();
    assert_eq!(fs.read(i + 1, 0, 5).unwrap(), b"hello");
}

#[test]
fn decrease_keeps_one_reference_and_frees_the_last() {
    for owners in [1, 0] {
        let (mut image, i, block) = sharing(owners, 1 + u32::from(owners));
        let mut items = vec![cui(block, 2)];
        if owners == 0 {
            items.push(rui(i, block, 4));
        }
        record(&mut image, &items);
        let fs = DiskXfs::mount(MemBlockDevice::from_vec(image)).unwrap();
        let before = fs.statfs().fdblocks;
        let v = RootVolume::mount(fs.into_device()).unwrap();
        let v = RootVolume::mount(v.unmount().unwrap()).unwrap();
        let fs = v.view().unwrap();
        assert_eq!(fs.statfs().fdblocks, before + u64::from(owners == 0));
        if owners == 1 {
            assert_eq!(fs.read(i, 0, 5).unwrap(), b"hello");
        }
    }
}

#[test]
fn unrelated_refcount_damage_cannot_be_cleared_by_an_intent() {
    let (mut image, i, block) = sharing(2, 3);
    record(&mut image, &[cui(block, 1), rui(i + 1, block, 2)]);
    assert!(RootVolume::mount(MemBlockDevice::from_vec(image)).is_err());
}

struct Trace {
    dev: MemBlockDevice,
    writes: Vec<(usize, Vec<u8>)>,
}

impl fs_xfs::block_dev::XfsBlockDevice for &mut Trace {
    fn size_bytes(&self) -> u64 {
        self.dev.size_bytes()
    }
    fn read_bytes(&self, off: u64, bytes: &mut [u8]) -> Result<(), fs_xfs::XfsError> {
        self.dev.read_bytes(off, bytes)
    }
    fn write_bytes(&mut self, off: u64, bytes: &[u8]) -> Result<(), fs_xfs::XfsError> {
        self.dev.write_bytes(off, bytes)?;
        self.writes.push((off as usize, bytes.to_vec()));
        Ok(())
    }
    fn flush(&mut self) -> Result<(), fs_xfs::XfsError> {
        Ok(())
    }
}

fn trace(image: &[u8]) -> Trace {
    Trace {
        dev: MemBlockDevice::from_vec(image.to_vec()),
        writes: Vec::new(),
    }
}

#[test]
fn combined_intents_remount_after_each_recovery_write() {
    for owners in [2, 0] {
        let (mut image, i, b) = sharing(owners, 1);
        let work = if owners == 2 {
            [cui(b, 1), rui(i + 1, b, 2)]
        } else {
            [intent(0x1236, b, 1), rui(i, b, 4)]
        };
        record(&mut image, &work);
        let mut dev = trace(&image);
        let volume = RootVolume::mount(&mut dev).unwrap();
        let expected = volume.view().unwrap().statfs().fdblocks;
        volume.unmount().unwrap();
        assert!(dev.writes.len() > 3);
        for (off, bytes) in dev.writes {
            image[off..off + bytes.len()].copy_from_slice(&bytes);
            let restored = RootVolume::mount(MemBlockDevice::from_vec(image.clone())).unwrap();
            let fs = restored.view().unwrap();
            fs.fsck_invariants().unwrap();
            assert_eq!(fs.statfs().fdblocks, expected);
            if owners == 2 {
                assert_eq!(fs.read(i + 1, 0, 5).unwrap(), b"hello");
            }
        }
    }
}

fn must_refuse(image: &mut [u8], items: &[Vec<u8>]) {
    record(image, items);
    let mut dev = trace(image);
    assert!(
        RootVolume::mount(&mut dev).is_err(),
        "unexpectedly recovered {items:?}"
    );
    assert!(dev.writes.is_empty());
}

#[test]
fn malformed_or_unsafe_intents_submit_no_writes() {
    let (mut image, i, b) = sharing(1, 1);
    let mut duplicate = intent(0x1236, b, 1);
    duplicate[8] += 1;
    let mut short_done = intent(0x1237, b, 1);
    short_done.truncate(16);
    for work in [
        vec![cui(b, 3)],
        vec![cui(b, 4)],
        vec![cui(b, 0x101)],
        vec![cui(b, 1)],
        vec![rui(i, b, 5)],
        vec![rui(i, b, 0x80000001)],
        vec![rui(i, b, 4)],
        vec![intent(0x1236, b, 1)],
        vec![intent(0x1236, b, 1), duplicate],
        vec![intent(0x1236, b, 1), short_done],
        vec![intent(0x1236, 0, 1)],
        vec![intent(0x1236, 5, 1)],
        vec![intent(0x1236, 8, 1)],
        vec![intent(0x1236, 16, 1)],
        vec![intent(0x1236, 126, 1)],
        vec![intent(0x1236, 127, 2)],
        vec![intent(0x1236, 128, 1)],
        vec![intent(0x1236, u64::MAX, 1)],
    ] {
        must_refuse(&mut image, &work);
    }
}

#[test]
fn mismatched_map_or_missing_release_submits_no_writes() {
    let (mut image, i, b) = sharing(2, 1);
    let mut wrong = rui(i + 1, b, 2);
    wrong[32] = 1;
    must_refuse(&mut image, &[cui(b, 1), wrong]);
    must_refuse(&mut image, &[cui(b, 1), rui(i, b, 2)]);
    let (mut image, i, b) = sharing(0, 1);
    must_refuse(&mut image, &[rui(i, b, 4)]);
}

#[test]
fn ordinary_map_and_unmap_with_rmapbt() {
    for map in [true, false] {
        let (mut image, i, b) = sharing(u8::from(map), 1);
        let inode = &mut image[i as usize * 512..(i as usize + 1) * 512];
        inode[127] &= !2;
        xfs_write_crc(inode, 100);
        if map {
            let leaf = &mut image[126 * BS..127 * BS];
            leaf.copy_within(56 + 4 * 24..56 + 8 * 24, 56 + 3 * 24);
            leaf[7] -= 1;
            xfs_write_crc(leaf, 52);
            record(&mut image, &[rui(i, b, 1)]);
        } else {
            record(&mut image, &[rui(i, b, 3), intent(0x1236, b, 1)]);
        }
        let fs = DiskXfs::mount(MemBlockDevice::from_vec(image)).unwrap();
        let before = fs.statfs().fdblocks;
        let v = RootVolume::mount(fs.into_device()).unwrap();
        let fs = v.view().unwrap();
        fs.fsck_invariants().unwrap();
        assert_eq!(fs.statfs().fdblocks, before + u64::from(!map));
        if map {
            assert_eq!(fs.read(i, 0, 5).unwrap(), b"hello");
        }
    }
}

#[test]
fn recovered_reflink_breaks_sharing_on_first_write() {
    let (mut image, i, block) = sharing(2, 1);
    record(&mut image, &[cui(block, 1), rui(i + 1, block, 2)]);
    let mut v = RootVolume::mount(MemBlockDevice::from_vec(image)).unwrap();
    let root = v.view().unwrap().superblock().rootino;
    let before = v.view().unwrap().statfs().fdblocks;
    let clone = v
        .transaction(|e| e.reflink(i, root, "clone", 0o640))
        .unwrap();
    assert_eq!(v.view().unwrap().statfs().fdblocks, before);
    assert_eq!(
        v.transaction(|e| e.reflink(root, root, "bad", 0o640)),
        Err(fs_xfs::XfsError::InvalidFileType)
    );
    let mut v = RootVolume::mount(v.unmount().unwrap()).unwrap();
    v.transaction(|e| e.write(clone, 1, b"u")).unwrap();
    let v = RootVolume::mount(v.unmount().unwrap()).unwrap();
    let fs = v.view().unwrap();
    fs.fsck_invariants().unwrap();
    assert_eq!(fs.read(clone, 0, 5).unwrap(), b"hullo");
    for id in [i, i + 1] {
        assert_eq!(fs.read(id, 0, 5).unwrap(), b"hello");
    }
    assert_eq!(fs.statfs().fdblocks, before - 1);
}
