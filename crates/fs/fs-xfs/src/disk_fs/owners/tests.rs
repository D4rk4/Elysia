use super::*;
use crate::{
    block_dev::MemBlockDevice,
    recovery::{Action, Pending},
};

fn volume() -> DiskXfs<MemBlockDevice> {
    DiskXfs::format(MemBlockDevice::new(4096 * 256), 4096, 512, 2, 128, 0).unwrap()
}

fn extent(start_block: u64, block_count: u32) -> Extent {
    Extent {
        state: ExtentState::Normal,
        start_off: 0,
        start_block,
        block_count,
    }
}

#[test]
fn shared_runs_merge_across_owner_changes_and_stop_at_group_end() {
    let fs = volume();
    let mut owners = fs.ownership().unwrap();
    let shift = fs.agblklog;
    for (start, len, ino) in [
        (124, 4, 65),
        (124, 4, 66),
        (250, 6, 67),
        (250, 3, 68),
        (253, 3, 69),
    ] {
        owners.add(shift, extent(start, len), ino, 0, true).unwrap();
    }
    for (ag, start, len) in [(&fs.ags[0], 124u32, 4u32), (&fs.ags[1], 122, 6)] {
        assert_eq!(
            owners.refcounts(shift, ag).unwrap(),
            [start.to_be_bytes(), len.to_be_bytes(), 2u32.to_be_bytes()].concat()
        );
    }
    assert_eq!(
        owners.add(shift, extent(126, 3), 70, 0, true),
        Err(XfsError::InvalidGeometry)
    );
    assert_eq!(
        owners.add(shift, extent(256, 1), 70, 0, true),
        Err(XfsError::InvalidGeometry)
    );
    assert_eq!(
        owners
            .released(alloc::vec![(122, 6), (122, 6), (250, 6)])
            .unwrap(),
        [(122, 2)]
    );
    assert_eq!(
        owners.released(alloc::vec![(u64::MAX, 1)]),
        Err(XfsError::Overflow)
    );
    owners.check_exclusive().unwrap();
    owners.add(shift, extent(255, 1), 70, 0, false).unwrap();
    assert_eq!(owners.check_exclusive(), Err(XfsError::ExtentOverlap));
}

#[test]
fn agfl_blocks_coalesce_with_other_ag_metadata_but_not_inode_btrees() {
    let mut fs = volume();
    let owners = fs.ownership().unwrap();
    let ag = &mut fs.ags[1];
    ag.fl_blocks = alloc::vec![4, 5];
    let records = owners
        .reverse(
            ag,
            None,
            &[(1, XFS_IBT_CRC_MAGIC), (2, RMAP), (3, XFS_ABTB_CRC_MAGIC)],
        )
        .unwrap();
    assert_eq!(records.len(), 3 * 24);
    for (r, (start, len, owner)) in
        records
            .as_chunks::<24>()
            .0
            .iter()
            .zip([(0, 1, 2), (1, 1, 5), (2, 4, 4)])
    {
        assert_eq!(read_be_u32(r, 0), start);
        assert_eq!(read_be_u32(r, 4), len);
        assert_eq!(read_be_u64(r, 8), u64::MAX - owner);
        assert_eq!(read_be_u64(r, 16), 0);
    }
}

#[test]
fn undoing_an_interior_map_retains_both_neighbors_with_their_logical_offsets() {
    let mut fs = volume();
    let ino = fs.create(fs.sb.rootino, "mapped", 0o600).unwrap();
    fs.write(ino, 0, &[0x5a; 4 * 4096]).unwrap();
    fs.sb.features_ro_compat = XFS_SB_FEAT_RO_COMPAT_RMAPBT;
    let mut owners = fs.ownership().unwrap();
    let ag = &fs.ags[0];
    let nodes = [1, 2, 3].into_iter().collect();
    let request = |owner, offset, shared| Pending {
        start: 5,
        count: 2,
        action: Action::Reverse {
            owner,
            offset,
            shared,
            map: true,
        },
    };
    for bad in [
        request(0, 1, false),
        request(u64::MAX, 1, false),
        request(ino, 1, true),
        request(fs.sb.rootino, 1, false),
        request(ino, (1 << 54) - 1, false),
        request(ino, 2, false),
    ] {
        assert_eq!(
            owners.check_deferred(&fs, ag, &nodes, &[bad]),
            Err(XfsError::InvalidLogRecord)
        );
    }
    owners
        .check_deferred(&fs, ag, &nodes, &[request(ino, 1, false)])
        .unwrap();
    let rows = owners.reverse(ag, None, &[]).unwrap();
    let mapping: Vec<_> = rows
        .as_chunks::<24>()
        .0
        .iter()
        .filter(|r| read_be_u64(*r, 8) == ino)
        .map(|r| (read_be_u32(r, 0), read_be_u32(r, 4), read_be_u64(r, 16)))
        .collect();
    assert_eq!(mapping, [(4, 1, 0), (7, 1, 3)]);
}
