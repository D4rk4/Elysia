//! Geometry and inode fork validation on an in-memory device.
use super::*;
use crate::block_dev::MemBlockDevice;

fn fixture() -> DiskXfs<MemBlockDevice> {
    DiskXfs::format(MemBlockDevice::new(4 * 128 * 4096), 4096, 512, 2, 128, 32).unwrap()
}

#[test]
fn agi_counts_include_root_and_only_nonfull_free_inode_leaves() {
    let mut fs = fixture();
    fs.sb.features_ro_compat = 9;
    fs.has_finobt = true;
    let mut ag = fs.ags[0].clone();
    ag.finobt_level = 1;
    let mut header = [0; 512];
    let mut check = |fs: &DiskXfs<MemBlockDevice>, ag: &AgState, expected: (u32, u32)| {
        header.fill(0xa5);
        fs.encode_inode_counts(ag, &mut header).unwrap();
        assert_eq!(
            (read_be_u32(&header, 336), read_be_u32(&header, 340)),
            expected
        );
        assert!(
            header[..336]
                .iter()
                .chain(&header[344..])
                .all(|&b| b == 0xa5)
        );
    };
    check(&fs, &ag, (1, 1));
    let template = ag.inobt_recs[0];
    ag.inobt_level = 2;
    ag.finobt_level = 2;
    for i in 1..=504 {
        ag.inobt_recs.push(InobtRec {
            startino: template.startino + 64 * i,
            ..template
        });
    }
    check(&fs, &ag, (4, 4));
    for r in &mut ag.inobt_recs[..253] {
        r.freecount = 0;
        r.free_bitmap = 0;
    }
    check(&fs, &ag, (4, 2));
    fs.has_finobt = false;
    ag.finobt_level = 0;
    check(&fs, &ag, (4, 0));
    for (ino, free) in [(3, 1), (1, 3)] {
        ag.inobt_level = ino;
        ag.finobt_level = free;
        assert_eq!(
            fs.encode_inode_counts(&ag, &mut header),
            Err(XfsError::NoSpace)
        );
    }
}

#[test]
fn free_inode_leaf_can_be_rebuilt_after_a_torn_write() {
    let mut fs = fixture();
    fs.has_finobt = true;
    let ag = &mut fs.ags[1];
    ag.finobt_root = 7;
    ag.finobt_level = 1;
    ag.inobt_recs = alloc::vec![
        InobtRec {
            startino: 64,
            holemask: 0,
            count: 64,
            free_bitmap: 0,
            freecount: 0
        },
        InobtRec {
            startino: 128,
            holemask: 0,
            count: 64,
            free_bitmap: 1,
            freecount: 1
        }
    ];
    let base = 128 * 4096;
    let offset = base + 7 * 4096;
    let inodes = ag.inobt_recs.clone();
    fs.persist_free_inodes(1, base, &inodes).unwrap();
    let mut raw = [0; 4096];
    fs.dev.read_bytes(offset, &mut raw).unwrap();
    assert!(xfs_check_crc(
        &raw,
        crate::btree::XFS_BTREE_SBLOCK_CRC_OFFSET
    ));
    assert_eq!(read_be_u64(&raw, 16), offset / 512);
    assert_eq!(read_be_u16(&raw, 6), 1);
    assert_eq!(read_be_u32(&raw, 56), 128);
    assert_eq!(
        fs.index_repair(&fs.ags[1], base, 7, XFS_FIBT_CRC_MAGIC)
            .unwrap(),
        None
    );
    let mut damaged = raw;
    damaged[60] ^= 1;
    fs.dev.write_bytes(offset, &damaged).unwrap();
    let (at, repair) = fs
        .index_repair(&fs.ags[1], base, 7, XFS_FIBT_CRC_MAGIC)
        .unwrap()
        .unwrap();
    assert_eq!(at, offset);
    assert_eq!(&repair[..], &raw[..]);
    damaged[32] ^= 1;
    fs.dev.write_bytes(offset, &damaged).unwrap();
    assert_eq!(
        fs.index_repair(&fs.ags[1], base, 7, XFS_FIBT_CRC_MAGIC),
        Err(XfsError::InvalidGeometry)
    );
}

#[test]
fn partial_last_group_and_new_group_headers() {
    let mut fs = fixture();
    let last = &mut fs.ags[1];
    last.length = 100;
    last.free_tree = FreeExtentTree::new(36, 64);
    let before = fs.sb.fdblocks;
    fs.complete_last_group(128).unwrap();
    assert_eq!(fs.ags[1].length, 128);
    assert_eq!(fs.ags[1].free_tree.runs(), &[(36, 92)]);
    assert_eq!(fs.sb.fdblocks, before + 28);
    fs.sb.features_ro_compat = 6;
    fs.append_group(2, 128).unwrap();
    let mut raw = [0; 512];
    fs.dev.read_bytes(2 * 128 * 4096 + 512, &mut raw).unwrap();
    assert_eq!(read_be_u32(&raw, 24), 4);
    assert_eq!(read_be_u32(&raw, 88), 5);
    assert_eq!(fs.ags[2].fl_blocks, [6, 7, 8, 9]);
    assert_eq!(fs.ags[2].free_tree.runs(), &[(10, 118)]);
}

#[test]
fn wide_extent_counts_keep_the_inode_forks_separate() {
    let mut fs = fixture();
    let ino = fs.create(fs.sb.rootino, "forks", 0o644).unwrap();
    let mut di = fs.read_inode(ino).unwrap();
    di.format = 3;
    di.dfork = alloc::vec![0, 0, 1, 0, 2, 0, 0];
    assert_eq!(used_dfork_len(&di), 5);
    di.dfork.fill(0);
    assert_eq!(used_dfork_len(&di), 0);
    di.nextents = 0x12345678;
    di.anextents = 0x4321;
    let mut old = di.encode(512, fs.meta_uuid).unwrap();
    old[127] |= 16;
    let mut raw = old.clone();
    raw[80..82].fill(0xff);
    DiskXfs::<MemBlockDevice>::preserve_inode_fields(&di, &old, &mut raw);
    assert_eq!(read_be_u64(&raw, 24), 0x12345678);
    assert_eq!(read_be_u32(&raw, 76), 0x4321);
    assert_eq!(read_be_u16(&raw, 80), 0);
    assert!(xfs_check_crc(&raw, XFS_DINODE_CRC_OFFSET));
}

#[test]
fn empty_ranges_and_last_xattr_removal_preserve_file() {
    let mut fs = fixture();
    let ino = fs.create(fs.sb.rootino, "file", 0o600).unwrap();
    fs.write(ino, 0, b"keep").unwrap();
    let before = fs.statfs().fdblocks;
    assert_eq!(fs.write(ino, u64::MAX, b""), Ok(0));
    assert_eq!(fs.punch_hole(ino, 0, 0), Ok(0));
    fs.setxattr(ino, "user.key", b"value", true, false).unwrap();
    assert_ne!(fs.read_inode(ino).unwrap().forkoff, 0);
    fs.removexattr(ino, "user.key").unwrap();
    fs.fsync().unwrap();
    let fs = DiskXfs::mount(fs.into_device()).unwrap();
    assert_eq!(fs.read_inode(ino).unwrap().forkoff, 0);
    assert!(fs.listxattr(ino).unwrap().is_empty());
    assert_eq!(fs.read(ino, 0, 16).unwrap(), b"keep");
    assert_eq!(fs.statfs().fdblocks, before);
}
