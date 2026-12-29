use super::*;

#[test]
fn full_slot_array_and_invalid_frontiers() {
    let mut pending = Vec::new();
    let mut slots = [0; 32];
    slots[15] = 4;
    assert_eq!(
        push_bmbt_children(&mut pending, &slots, 0, 1, None, 1),
        Err(XfsError::InvalidGeometry)
    );
    assert_eq!(
        push_bmbt_children(&mut pending, &slots, 3, 1, None, 4),
        Err(XfsError::InvalidGeometry)
    );
    assert_eq!(
        push_bmbt_children(&mut pending, &slots, 2, 1, None, 1),
        Err(XfsError::InvalidGeometry)
    );
    push_bmbt_children(&mut pending, &slots, 2, 1, Some(0), 2).unwrap();
    assert_eq!(pending.len(), 2);
    pending.clear();
    slots[15] = 0;
    assert_eq!(
        push_bmbt_children(&mut pending, &slots, 2, 1, None, 2),
        Err(XfsError::InvalidGeometry)
    );
}

#[test]
fn inclusive_device_and_logical_limits() {
    let mut dev = MemBlockDevice::new(44 * 1024);
    let mut root = [0; 36];
    let last = (1u64 << 54) - 2;
    branch(&mut root, 1, &[(0, 9), (last, 40)]);
    let expected = [extent(0, 22), extent(last, 50)];
    for (block, rec) in [(9, expected[0]), (32, expected[1])] {
        put(
            &mut dev,
            block,
            encode_bmbt_leaf(1024, block * 2, 0, UUID, INO, &[rec]).unwrap(),
        );
    }
    assert_eq!(read(&dev, &root, 2).unwrap(), expected);
    let short = MemBlockDevice::from_vec(dev.as_slice()[..44 * 1024 - 1].to_vec());
    assert_eq!(read(&short, &root, 2), Err(XfsError::InvalidGeometry));
    let mut sb = Superblock::new(1024, 512, 2, 24).unwrap();
    sb.dblocks = 44;
    for (bs, width, shift) in [(1024, 24, 4), (768, 24, 5), (256, 24, 5), (1024, 1, 0)] {
        sb.blocksize = bs;
        sb.agblocks = width;
        assert_eq!(
            read_bmbt(&dev, &sb, shift, &root, INO, &UUID, 2),
            Err(XfsError::InvalidGeometry)
        );
    }
    sb.blocksize = 1024;
    sb.agblocks = 24;
    sb.agcount = 1;
    assert_eq!(
        read_bmbt(&dev, &sb, 5, &root, INO, &UUID, 2),
        Err(XfsError::InvalidGeometry)
    );
    assert_eq!(read(&dev, &root[..4], 2), Err(XfsError::InvalidGeometry));
    for (start, block) in [(last + 1, 50), (last, 51)] {
        branch(&mut root, 1, &[(0, 9), (start, 40)]);
        put(
            &mut dev,
            32,
            encode_bmbt_leaf(1024, 64, 0, UUID, INO, &[extent(start, block)]).unwrap(),
        );
        assert_eq!(read(&dev, &root, 2), Err(XfsError::InvalidGeometry));
    }
}

#[test]
fn empty_or_oversubscribed_leaves_fail_before_decode() {
    let (mut dev, root) = tree();
    for count in [0u16, 2] {
        let mut leaf = encode_bmbt_leaf(1024, 18, 0, UUID, INO, &[]).unwrap();
        leaf[6..8].copy_from_slice(&count.to_be_bytes());
        put(&mut dev, 9, leaf);
        assert_eq!(read(&dev, &root, 2), Err(XfsError::InvalidGeometry));
    }
    // A final empty leaf cannot stand in for the expected last record.
    let mut root = [0; 20];
    branch(&mut root, 1, &[(0, 9)]);
    put(
        &mut dev,
        9,
        encode_bmbt_leaf(1024, 18, 0, UUID, INO, &[]).unwrap(),
    );
    assert_eq!(read(&dev, &root, 1), Err(XfsError::InvalidGeometry));
}

#[test]
fn minimum_group_geometry_and_two_internal_levels() {
    let mut dev = MemBlockDevice::new(8 * 1024);
    let mut sb = Superblock::new(1024, 512, 4, 16).unwrap();
    sb.agblocks = 2;
    sb.dblocks = 8;
    let mut root = [0; 36];
    branch(&mut root, 2, &[(0, 1), (2, 3)]);
    for (i, key, leaf) in [(1, 0, 5), (3, 2, 7)] {
        let mut node = encode_bmbt_leaf(1024, i * 2, 0, UUID, INO, &[]).unwrap();
        branch(&mut node, 1, &[(key, leaf)]);
        put(&mut dev, i, node);
        let rec = Extent {
            block_count: 1,
            ..extent(key, 1)
        };
        put(
            &mut dev,
            leaf,
            encode_bmbt_leaf(1024, leaf * 2, 0, UUID, INO, &[rec]).unwrap(),
        );
    }
    assert_eq!(
        read_bmbt(&dev, &sb, 1, &root, INO, &UUID, 2).unwrap().len(),
        2
    );
}
