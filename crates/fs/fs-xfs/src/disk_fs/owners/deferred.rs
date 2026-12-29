//! Validate all deferred changes before the first recovery write.
use super::*;
use crate::{
    extent::ranges_overlap,
    recovery::{Action, Pending},
};
use alloc::collections::BTreeSet;

fn check_storage<D: XfsBlockDevice>(
    fs: &DiskXfs<D>,
    ag: &AgState,
    nodes: &BTreeSet<u32>,
    r: Pending,
) -> Result<u32> {
    let block = r.start & ((1u64 << fs.agblklog) - 1);
    let stop = block + r.count;
    let free = ag.free_tree.runs();
    let at = free.partition_point(|&(b, n)| b + n <= block);
    if block == 0
        || stop > u64::from(ag.length)
        || free.get(at).is_some_and(|&(b, _)| b < stop)
        || nodes.range(block as u32..stop as u32).next().is_some()
        || ag
            .fl_blocks
            .iter()
            .any(|&b| (block..stop).contains(&u64::from(b)))
        || (fs.logstart != 0
            && ranges_overlap(r.start, r.count, fs.logstart, u64::from(fs.sb.logblocks)))
    {
        return Err(XfsError::InvalidLogRecord);
    }
    Ok(block as u32)
}

fn check_owner<D: XfsBlockDevice>(fs: &DiskXfs<D>, owner: u64, shared: bool) -> Result<()> {
    if owner == 0 || owner >> 63 != 0 {
        return Err(XfsError::InvalidLogRecord);
    }
    fs.validate_inode(owner, true)?;
    let di = fs.read_inode(owner)?;
    if di.ftype() != FileType::Regular || (shared && !di.shared) {
        return Err(XfsError::InvalidLogRecord);
    }
    Ok(())
}

impl Owners {
    pub(in crate::disk_fs) fn check_deferred<D: XfsBlockDevice>(
        &mut self,
        fs: &DiskXfs<D>,
        ag: &AgState,
        nodes: &BTreeSet<u32>,
        ranges: &[Pending],
    ) -> Result<()> {
        if read_be_u16(&fs.sb_raw, 176) != 0 {
            return Err(XfsError::UnsupportedVersion);
        }
        for &r in ranges {
            let start = check_storage(fs, ag, nodes, r)?;
            self.check_reverse(fs, ag, start, ranges, r)?;
        }
        for &r in ranges {
            if !matches!(r.action, Action::Reverse { .. }) {
                self.undo_count(r, fs.shared_enabled())?;
            }
        }
        Ok(())
    }

    fn check_reverse<D: XfsBlockDevice>(
        &mut self,
        fs: &DiskXfs<D>,
        ag: &AgState,
        start: u32,
        ranges: &[Pending],
        r: Pending,
    ) -> Result<()> {
        let Action::Reverse {
            owner,
            offset,
            map,
            shared,
        } = r.action
        else {
            return Ok(());
        };
        if !fs.rmap_enabled() || (shared && !fs.shared_enabled()) || offset > (1u64 << 54) - r.count
        {
            return Err(XfsError::InvalidLogRecord);
        }
        check_owner(fs, owner, shared)?;
        let mapping = Mapping {
            start,
            len: r.count as u32,
            owner,
            offset,
        };
        self.undo_reverse(ag, mapping, map, ranges, r)
    }

    /// Check the final number of shareable mappings on every subinterval.
    fn covered(&self, r: Pending, test: impl Fn(i64) -> bool) -> bool {
        let mut count: i64 = self.changes.range(..=r.start).map(|(_, n)| n).sum();
        test(count)
            && self
                .changes
                .range(r.start + 1..r.start + r.count)
                .all(|(_, n)| {
                    count += n;
                    test(count)
                })
    }

    fn undo_count(&mut self, r: Pending, shared: bool) -> Result<()> {
        if self
            .unique
            .iter()
            .any(|&(s, e)| ranges_overlap(r.start, r.count, s, e - s))
        {
            return Err(XfsError::InvalidLogRecord);
        }
        let adjustment = match r.action {
            Action::Free if self.covered(r, |n| n == 0) => return Ok(()),
            Action::Increase if shared && self.covered(r, |n| n >= 2) => -1,
            Action::Decrease if shared && self.covered(r, |n| n < i64::from(u32::MAX) - 1) => 1,
            _ => return Err(XfsError::InvalidLogRecord),
        };
        *self.changes.entry(r.start).or_default() += adjustment;
        *self.changes.entry(r.start + r.count).or_default() -= adjustment;
        Ok(())
    }

    fn undo_reverse(
        &mut self,
        ag: &AgState,
        requested: Mapping,
        map: bool,
        ranges: &[Pending],
        r: Pending,
    ) -> Result<()> {
        let idx = ag.seqno as usize;
        if !map {
            // An unmap either retains a live share or has a corresponding
            // release. Do not silently leave allocated blocks unowned.
            let released = ranges.iter().any(|op| {
                matches!(op.action, Action::Decrease | Action::Free)
                    && op.start <= r.start
                    && r.start + r.count <= op.start + op.count
            });
            if !released && !self.covered(r, |n| n > 0) {
                return Err(XfsError::InvalidLogRecord);
            }
            if self.maps[idx].iter().any(|m| {
                m.owner == requested.owner
                    && ranges_overlap(
                        m.start.into(),
                        m.len.into(),
                        requested.start.into(),
                        requested.len.into(),
                    )
                    && u64::from(m.start) + requested.offset
                        == u64::from(requested.start) + m.offset
            }) {
                return Err(XfsError::InvalidLogRecord);
            }
            self.maps[idx].push(requested);
            return Ok(());
        }
        self.remove_mapping(idx, requested)
    }

    fn remove_mapping(&mut self, idx: usize, requested: Mapping) -> Result<()> {
        // The logged map must be present in the final data fork. It may
        // have coalesced with the preceding or following mapping.
        let maps = &mut self.maps[idx];
        let end = requested.start + requested.len;
        let pos = maps
            .iter()
            .position(|m| {
                m.owner == requested.owner
                    && m.start <= requested.start
                    && end <= m.start + m.len
                    && m.offset + u64::from(requested.start - m.start) == requested.offset
            })
            .ok_or(XfsError::InvalidLogRecord)?;
        let m = maps.swap_remove(pos);
        if m.start < requested.start {
            maps.push(Mapping {
                len: requested.start - m.start,
                ..m
            });
        }
        if end < m.start + m.len {
            maps.push(Mapping {
                start: end,
                len: m.start + m.len - end,
                offset: m.offset + u64::from(end - m.start),
                ..m
            });
        }
        Ok(())
    }
}

impl<D: XfsBlockDevice> DiskXfs<D> {
    /// Tree packing derives final refcounts and reverse maps from inodes.
    /// For a decrease the normal release pass retains any surviving shares.
    pub(in crate::disk_fs) fn complete_frees(&mut self) -> Result<()> {
        let work = &self
            .dev
            .batch
            .as_ref()
            .ok_or(XfsError::InvalidLogRecord)?
            .deferred;
        for r in work.ranges.clone() {
            self.touch_ag((r.start >> self.agblklog) as usize);
            if matches!(r.action, Action::Free | Action::Decrease) {
                self.free_blocks_fsbno(r.start, r.count)?;
            }
        }
        self.dirty = true;
        Ok(())
    }
}
