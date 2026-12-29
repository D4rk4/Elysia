use super::*;
use crate::block_dev::MemBlockDevice;

#[test]
fn narrow_inode_fork_spills_to_two_levels_and_reclaims_the_tree() {
    let mut fs = DiskXfs::format(MemBlockDevice::new(512 * BS), 4096, 512, 1, 512, 0).unwrap();
    let ino = fs.create(fs.sb.rootino, "narrow", 0o600).unwrap();
    let mut di = fs.read_inode(ino).unwrap();
    // A three-unit data fork fits one inline extent or one root pointer.
    di.forkoff = 3;
    let (start, _) = fs.alloc_blocks_any_ag(0, 252).unwrap();
    let extents: Vec<_> = (0..252)
        .map(|i| Extent {
            start_block: start + i,
            start_off: 2 * i,
            block_count: 1,
            state: ExtentState::Normal,
        })
        .collect();
    let free = fs.statfs().fdblocks;
    fs.rebuild_maps(&mut di, &extents).unwrap();
    assert_eq!(di.format, 3);
    assert_eq!(read_be_u16(&di.dfork, 0), 2);
    assert_eq!(di.nblocks, 255);
    assert_eq!(fs.statfs().fdblocks, free - 3);
    assert_eq!(fs.load_data_extents(&di).unwrap(), extents);
    let blocks = fs.map_blocks(&di).unwrap();
    fs.rebuild_maps(&mut di, &extents).unwrap();
    assert_eq!(fs.map_blocks(&di).unwrap(), blocks);
    fs.rebuild_maps(&mut di, &extents[..251]).unwrap();
    assert_eq!(read_be_u16(&di.dfork, 0), 1);
    assert_eq!(fs.load_data_extents(&di).unwrap(), extents[..251]);
    assert_eq!(fs.statfs().fdblocks, free - 1);
    fs.rebuild_maps(&mut di, &extents[..1]).unwrap();
    assert_eq!(di.format, 2);
    assert_eq!(di.nblocks, 1);
    assert_eq!(fs.statfs().fdblocks, free);
    assert_eq!(fs.load_data_extents(&di).unwrap(), extents[..1]);
    di.forkoff = 2;
    assert_eq!(
        fs.rebuild_maps(&mut di, &extents[..2]),
        Err(XfsError::NoSpace)
    );
}
