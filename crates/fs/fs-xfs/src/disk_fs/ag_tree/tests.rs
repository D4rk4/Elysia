use super::*;
use crate::block_dev::MemBlockDevice;

fn mapping(start: u32, length: u32, owner: u64, offset: u64) -> Record {
    let mut r = [0; 44];
    r[..4].copy_from_slice(&start.to_be_bytes());
    r[4..8].copy_from_slice(&length.to_be_bytes());
    r[8..16].copy_from_slice(&owner.to_be_bytes());
    r[16..24].copy_from_slice(&offset.to_be_bytes());
    r
}

#[test]
fn reverse_map_keys_preserve_metadata_offsets_and_mask_unwritten() {
    for (owner, offset, end) in [
        (64, 12 | (1 << 61), 15),
        (64, 1 << 62, 1 << 62),
        (u64::MAX - 4, 0, 0),
    ] {
        let keys = rmap_keys(&mapping(5, 4, owner, offset)).unwrap();
        assert_eq!(read_be_u32(&keys, 0), 5);
        assert_eq!(read_be_u64(&keys, 4), owner);
        assert_eq!(read_be_u64(&keys, 12), offset & !(1 << 61));
        assert_eq!(read_be_u32(&keys, 20), 8);
        assert_eq!(read_be_u64(&keys, 24), owner);
        assert_eq!(read_be_u64(&keys, 32), end);
    }
    assert_eq!(
        rmap_keys(&mapping(5, 0, 64, 0)),
        Err(XfsError::InvalidGeometry)
    );
    assert_eq!(
        rmap_keys(&mapping(u32::MAX, 2, 64, 0)),
        Err(XfsError::Overflow)
    );
}

#[test]
fn overlapping_three_level_rmap_uses_largest_end_and_roundtrips_all_leaves() {
    let fs = DiskXfs::format(MemBlockDevice::new(BS * 128), 4096, 512, 1, 128, 0).unwrap();
    let mut dev = View::private(MemBlockDevice::new(BS * 128));
    let tree = Tree {
        root: 1,
        magic: RMAP,
        height: 3,
    };
    // 168 leaf records per block, 91 key pairs per internal block.
    // The highest end belongs to the first record, not the last child.
    let mut entries = alloc::vec![mapping(1, 120, 64, 3)];
    for i in 0..168 * 91 {
        entries.push(mapping(2, 1, 65 + i, 0));
    }
    let raw: Vec<u8> = entries
        .iter()
        .flat_map(|r| r[..24].iter().copied())
        .collect();
    assert_eq!(tree.extra(entries.len()), 94);
    let mut writer = Builder {
        dev: &mut dev,
        uuid: fs.meta_uuid,
        base: 0,
        seq: 0,
        pool: (2..=95).collect(),
    };
    assert_eq!(writer.write(tree, entries), Ok(3));
    assert!(writer.pool.is_empty());
    let mut root = [0; BS];
    dev.read_bytes(BS as u64, &mut root).unwrap();
    assert_eq!(read_be_u16(&root, 4), 2);
    assert_eq!(read_be_u16(&root, 6), 2);
    assert_eq!(read_be_u32(&root, 56 + 20), 120);
    assert_eq!(read_be_u64(&root, 56 + 24), 64);
    assert_eq!(read_be_u64(&root, 56 + 32), 122);
    assert_eq!(read_be_u32(&root, 56 + 91 * 40), 94);
    let mut pool = BTreeSet::new();
    let mut found = Vec::new();
    tree.collect(&dev, 0, &fs.ags[0], &fs.meta_uuid, &mut pool, &mut found)
        .unwrap();
    assert_eq!(pool, (1..=95).collect());
    assert_eq!(found, raw);
}
