//! Verify extent ownership, count shared references and compute reverse maps.
use super::*;

type Result<T> = core::result::Result<T, XfsError>;
pub(super) const REF: u32 = 0x52334643;
pub(super) const RMAP: u32 = 0x524d4233;
const INODES: u64 = u64::MAX - 6;
const UNWRITTEN: u64 = 1 << 61;
const BMBT: u64 = 1 << 62;
const ATTR: u64 = 1 << 63;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Mapping {
    start: u32,
    len: u32,
    owner: u64,
    offset: u64,
}
#[derive(Default)]
pub(super) struct Owners {
    // Filesystem block (encoded AG and AG block) -> delta at range boundary.
    changes: BTreeMap<u64, i64>,
    unique: Vec<(u64, u64)>,
    maps: Vec<Vec<Mapping>>,
}
#[derive(Default)]
struct Delta {
    shared: i64,
    private: i64,
    removed: i64,
}

impl Mapping {
    fn continues(&self, next: &Self) -> bool {
        if self.owner != next.owner || self.start.checked_add(self.len) != Some(next.start) {
            return false;
        }
        if self.owner >> 63 != 0 || self.offset & BMBT != 0 {
            self.offset == next.offset
        } else {
            self.offset + u64::from(self.len) == next.offset
        }
    }
}

impl Owners {
    fn add(&mut self, shift: u8, e: Extent, owner: u64, flags: u64, shared: bool) -> Result<()> {
        let ag = (e.start_block >> shift) as usize;
        let start = e.start_block & ((1u64 << shift) - 1);
        let end = e.start_block + u64::from(e.block_count);
        if start + u64::from(e.block_count) > 1u64 << shift {
            return Err(XfsError::InvalidGeometry);
        }
        let map = self.maps.get_mut(ag).ok_or(XfsError::InvalidGeometry)?;
        map.push(Mapping {
            start: start as u32,
            len: e.block_count,
            owner,
            offset: flags | e.start_off,
        });
        if shared {
            *self.changes.entry(e.start_block).or_default() += 1;
            *self.changes.entry(end).or_default() -= 1;
        } else {
            self.unique.push((e.start_block, end));
        }
        Ok(())
    }
    fn boundaries(&self) -> BTreeMap<u64, Delta> {
        let mut events = BTreeMap::<u64, Delta>::new();
        for (&p, &delta) in &self.changes {
            events.entry(p).or_default().shared = delta;
        }
        for &(start, end) in &self.unique {
            events.entry(start).or_default().private += 1;
            events.entry(end).or_default().private -= 1;
        }
        events
    }

    /// Keep surviving references allocated, even if several names disappear
    /// in this transaction. Never decrement storage more than once.
    pub(super) fn released(&self, freed: Vec<(u64, u64)>) -> Result<Vec<(u64, u64)>> {
        let mut events = self.boundaries();
        for (start, n) in freed {
            events.entry(start).or_default().removed += 1;
            events
                .entry(start.checked_add(n).ok_or(XfsError::Overflow)?)
                .or_default()
                .removed -= 1;
        }
        let (mut active, mut removed, mut prev) = (0, 0, 0);
        let mut out = Vec::new();
        for (p, delta) in events {
            if removed > 0 && active == 0 && p > prev {
                out.push((prev, p - prev));
            }
            active += delta.shared + delta.private;
            removed += delta.removed;
            prev = p;
        }
        Ok(out)
    }
    pub(super) fn refcounts(&self, shift: u8, ag: &AgState) -> Result<Vec<u8>> {
        let base = u64::from(ag.seqno) << shift;
        let last = base + u64::from(ag.length);
        let mut records = Vec::new();
        let mut n = 0i64;
        let mut prev = base;
        // Include the group end to close a shared run ending on its last block.
        for (&p, &d) in self
            .changes
            .range(..last)
            .chain(core::iter::once((&last, &0)))
        {
            if p < base {
                n += d;
                continue;
            }
            if d == 0 && p != last {
                continue;
            }
            if n > 1 && p > prev {
                records.extend_from_slice(&((prev - base) as u32).to_be_bytes());
                records.extend_from_slice(&((p - prev) as u32).to_be_bytes());
                records.extend_from_slice(&(n as u32).to_be_bytes());
            }
            n += d;
            prev = p;
        }
        Ok(records)
    }
}
impl<D: XfsBlockDevice> DiskXfs<D> {
    pub(super) fn shared_enabled(&self) -> bool {
        self.sb.features_ro_compat & XFS_SB_FEAT_RO_COMPAT_REFLINK != 0
    }
    pub(super) fn rmap_enabled(&self) -> bool {
        self.sb.features_ro_compat & XFS_SB_FEAT_RO_COMPAT_RMAPBT != 0
    }
    pub(super) fn chunk_inodes(
        &self,
        ag: &AgState,
        chunk: InobtRec,
    ) -> impl Iterator<Item = Result<RawDinode>> + '_ {
        let base = u64::from(ag.seqno) << (self.agblklog + self.inopblog);
        (0..INODE_CHUNK_SIZE)
            .filter(move |bit| chunk.free_bitmap & (1u64 << bit) == 0)
            .map(move |bit| self.read_inode(base + u64::from(chunk.startino + bit)))
    }

    pub(super) fn ownership(&self) -> Result<Owners> {
        let mut owners = Owners {
            maps: alloc::vec![Vec::new();self.ags.len()],
            ..Default::default()
        };
        for ag in &self.ags {
            let base = u64::from(ag.seqno) << self.agblklog;
            for &chunk in &ag.inobt_recs {
                owners.add_chunk(self.agblklog, base, chunk)?;
                for inode in self.chunk_inodes(ag, chunk) {
                    self.record_inode(&mut owners, &inode?)?;
                }
            }
        }
        owners.check_exclusive()?;
        Ok(owners)
    }

    fn record_inode(&self, owners: &mut Owners, di: &RawDinode) -> Result<()> {
        if di.mode == 0 || di.shared && !self.shared_enabled() {
            return Err(XfsError::UnsupportedVersion);
        }
        // Device and realtime data do not occupy blocks on the data volume.
        // Their attribute forks still do.
        self.record_data(owners, di)?;
        if let Some(e) = di.attr_mapping()? {
            owners.add(self.agblklog, e, di.ino, ATTR, false)?;
        }
        Ok(())
    }

    fn record_data(&self, owners: &mut Owners, di: &RawDinode) -> Result<()> {
        if di.format == 0 || di.realtime {
            return Ok(());
        }
        for e in self.load_data_extents(di)? {
            owners.add_data(self.agblklog, di, e)?;
        }
        for block in self.map_blocks(di)? {
            owners.add_metadata(self.agblklog, block, 1, di.ino, BMBT)?;
        }
        Ok(())
    }
}

impl Owners {
    fn add_data(&mut self, shift: u8, di: &RawDinode, e: Extent) -> Result<()> {
        let flags = match e.state {
            ExtentState::Normal => 0,
            ExtentState::Unwritten => UNWRITTEN,
        };
        let shared = di.ftype() == FileType::Regular && di.shared && flags == 0;
        self.add(shift, e, di.ino, flags, shared)
    }

    fn add_metadata(
        &mut self,
        shift: u8,
        start_block: u64,
        block_count: u32,
        owner: u64,
        flags: u64,
    ) -> Result<()> {
        let extent = Extent {
            state: ExtentState::Normal,
            start_off: 0,
            start_block,
            block_count,
        };
        self.add(shift, extent, owner, flags, false)
    }

    fn add_chunk(&mut self, shift: u8, base: u64, chunk: InobtRec) -> Result<()> {
        for half in 0..2 {
            match (chunk.holemask >> (half * 8)) & 0xff {
                0 => self.add_metadata(
                    shift,
                    base + u64::from(chunk.startino / 8) + 4 * half,
                    4,
                    INODES,
                    0,
                )?,
                0xff => (),
                _ => return Err(XfsError::UnsupportedVersion),
            }
        }
        Ok(())
    }

    // Unshared mappings may not intersect each other or any shared data.
    fn check_exclusive(&self) -> Result<()> {
        let (mut shared, mut private) = (0, 0);
        for delta in self.boundaries().into_values() {
            shared += delta.shared;
            private += delta.private;
            if private > 1 || (private > 0 && shared > 0) {
                return Err(XfsError::ExtentOverlap);
            }
        }
        Ok(())
    }

    // Reject metadata, free and journal blocks claimed by an inode. Check
    // disjointness of the reserved intervals themselves before binary search.
    pub(super) fn check_reserved(
        &self,
        ag: &AgState,
        log: Option<(u32, u32)>,
        nodes: &alloc::collections::BTreeSet<u32>,
    ) -> Result<()> {
        let mut reserved = ag.free_tree.runs().to_vec();
        reserved.push((0, 1));
        reserved.extend(
            nodes
                .iter()
                .chain(&ag.fl_blocks)
                .map(|&b| (u64::from(b), 1)),
        );
        if let Some((b, n)) = log {
            reserved.push((u64::from(b), u64::from(n)));
        }
        reserved.sort_unstable();
        let mut end = 0;
        for &(start, n) in &reserved {
            if start < end || start + n > u64::from(ag.length) {
                return Err(XfsError::ExtentOverlap);
            }
            end = start + n;
        }
        for r in &self.maps[ag.seqno as usize] {
            let start = u64::from(r.start);
            let stop = start + u64::from(r.len);
            let idx = reserved.partition_point(|&(b, n)| b + n <= start);
            if stop > u64::from(ag.length) || reserved.get(idx).is_some_and(|&(b, _)| b < stop) {
                return Err(XfsError::ExtentOverlap);
            }
        }
        Ok(())
    }
    // One owner for every block in each AG btree, including the rmap
    // tree itself. Active entries on the AGFL still belong to OWN_AG.
    pub(super) fn reverse(
        &self,
        ag: &AgState,
        log: Option<(u32, u32)>,
        nodes: &[(u32, u32)],
    ) -> Result<Vec<u8>> {
        let mut list = self.maps[ag.seqno as usize].clone();
        let mut add = |start, len, owner| {
            list.push(Mapping {
                start,
                len,
                owner,
                offset: 0,
            })
        };
        add(0, 1, u64::MAX - 2);
        if let Some((start, n)) = log {
            add(start, n, u64::MAX - 3);
        }
        for &b in &ag.fl_blocks {
            add(b, 1, u64::MAX - 4);
        }
        for &(b, kind) in nodes {
            let owner = match kind {
                XFS_IBT_CRC_MAGIC | XFS_FIBT_CRC_MAGIC => u64::MAX - 5,
                REF => u64::MAX - 7,
                _ => u64::MAX - 4,
            };
            add(b, 1, owner);
        }
        Self::encode_reverse(list)
    }

    fn encode_reverse(mut list: Vec<Mapping>) -> Result<Vec<u8>> {
        list.sort_unstable_by_key(|r| {
            (
                r.owner,
                r.offset & (ATTR | BMBT | UNWRITTEN),
                r.start,
                r.offset,
            )
        });
        let mut merged = Vec::<Mapping>::new();
        for r in list {
            if let Some(last) = merged.last_mut()
                && last.continues(&r)
            {
                last.len = last.len.checked_add(r.len).ok_or(XfsError::Overflow)?;
            } else {
                merged.push(r);
            }
        }
        merged.sort_unstable_by_key(|r| (r.start, r.owner, r.offset & !UNWRITTEN));
        let mut out = Vec::new();
        for r in merged {
            out.extend_from_slice(&r.start.to_be_bytes());
            out.extend_from_slice(&r.len.to_be_bytes());
            out.extend_from_slice(&r.owner.to_be_bytes());
            out.extend_from_slice(&r.offset.to_be_bytes());
        }
        Ok(out)
    }
}

mod deferred;

#[cfg(test)]
mod tests;
