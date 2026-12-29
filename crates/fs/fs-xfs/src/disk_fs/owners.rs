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
    /// Keep surviving references allocated, even if several names disappear
    /// in this transaction. Never decrement storage more than once.
    pub(super) fn released(&self, freed: Vec<(u64, u64)>) -> Result<Vec<(u64, u64)>> {
        let mut events: BTreeMap<u64, (i64, i64)> = BTreeMap::new();
        for (&p, &delta) in &self.changes {
            events.entry(p).or_default().0 += delta;
        }
        for &(a, b) in &self.unique {
            events.entry(a).or_default().0 += 1;
            events.entry(b).or_default().0 -= 1;
        }
        for (start, n) in freed {
            events.entry(start).or_default().1 += 1;
            events
                .entry(start.checked_add(n).ok_or(XfsError::Overflow)?)
                .or_default()
                .1 -= 1;
        }
        let (mut active, mut removed, mut prev) = (0, 0, 0);
        let mut out = Vec::new();
        for (p, (delta, sub)) in events {
            if removed > 0 && active == 0 && p > prev {
                out.push((prev, p - prev));
            }
            active += delta;
            removed += sub;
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
        for (&p, &d) in self.changes.range(..last) {
            if p < base {
                n += d;
                continue;
            }
            if d == 0 {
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
        if n > 1 && last > prev {
            records.extend_from_slice(&((prev - base) as u32).to_be_bytes());
            records.extend_from_slice(&((last - prev) as u32).to_be_bytes());
            records.extend_from_slice(&(n as u32).to_be_bytes());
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
    pub(super) fn ownership(&self) -> Result<Owners> {
        let mut o = Owners {
            maps: alloc::vec![Vec::new();self.ags.len()],
            ..Default::default()
        };
        let shift = self.agblklog;
        for ag in &self.ags {
            let base = u64::from(ag.seqno) << shift;
            for r in &ag.inobt_recs {
                for half in 0..2 {
                    match (r.holemask >> (half * 8)) & 0xff {
                        0 => o.add(
                            shift,
                            Extent {
                                state: ExtentState::Normal,
                                start_off: 0,
                                start_block: base + u64::from(r.startino / 8) + 4 * half,
                                block_count: 4,
                            },
                            INODES,
                            0,
                            false,
                        )?,
                        0xff => (),
                        _ => return Err(XfsError::UnsupportedVersion),
                    }
                }
                for bit in 0..64 {
                    if r.free_bitmap & (1 << bit) != 0 {
                        continue;
                    }
                    let ino = (base << 3) + u64::from(r.startino + bit);
                    let di = self.read_inode(ino)?;
                    if di.mode == 0 || di.shared && !self.shared_enabled() {
                        return Err(XfsError::UnsupportedVersion);
                    }
                    if di.format == 0 || di.realtime {
                        if let Some(e) = di.attr_mapping()? {
                            o.add(shift, e, ino, ATTR, false)?;
                        }
                        continue;
                    }
                    for e in self.load_data_extents(&di)? {
                        let flags = if e.state == ExtentState::Normal {
                            0
                        } else {
                            UNWRITTEN
                        };
                        o.add(
                            shift,
                            e,
                            ino,
                            flags,
                            di.ftype() == FileType::Regular && flags == 0 && di.shared,
                        )?;
                    }
                    for block in self.map_blocks(&di)? {
                        o.add(
                            shift,
                            Extent {
                                state: ExtentState::Normal,
                                start_off: 0,
                                start_block: block,
                                block_count: 1,
                            },
                            ino,
                            BMBT,
                            false,
                        )?;
                    }
                    if let Some(e) = di.attr_mapping()? {
                        o.add(shift, e, ino, ATTR, false)?;
                    }
                }
            }
        }
        // Unshared mappings may not intersect each other or any shared data.
        let mut events = o.changes.clone();
        let mut unique = BTreeMap::<u64, i64>::new();
        for &(start, end) in &o.unique {
            *unique.entry(start).or_default() += 1;
            *unique.entry(end).or_default() -= 1;
            events.entry(start).or_default();
            events.entry(end).or_default();
        }
        let (mut shared, mut private) = (0, 0);
        for (p, d) in events {
            shared += d;
            private += unique.get(&p).copied().unwrap_or(0);
            if private > 1 || (private > 0 && shared > 0) {
                return Err(XfsError::ExtentOverlap);
            }
        }
        Ok(o)
    }
}

impl Owners {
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
                && last.owner == r.owner
                && last.start.checked_add(last.len) == Some(r.start)
                && if r.owner >> 63 != 0 || r.offset & BMBT != 0 {
                    last.offset == r.offset
                } else {
                    last.offset + u64::from(last.len) == r.offset
                }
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

impl<D: XfsBlockDevice> DiskXfs<D> {
    /// Only finish EFI records when all metadata reservations are known.
    pub(super) fn complete_frees(&mut self) -> Result<()> {
        use crate::extent::ranges_overlap;
        if self.shared_enabled() || self.rmap_enabled() || read_be_u16(&self.sb_raw, 176) != 0 {
            return Err(XfsError::UnsupportedVersion);
        }
        let owners = self.ownership()?;
        let ranges = self.dev.batch.as_ref().unwrap().deferred.ranges.clone();
        for (start, count) in ranges {
            let idx = (start >> self.agblklog) as usize;
            let block = start & ((1u64 << self.agblklog) - 1);
            let ag = self.ags.get(idx).ok_or(XfsError::InvalidGeometry)?;
            if block == 0
                || count == 0
                || block + count > u64::from(ag.length)
                || (self.logstart != 0
                    && ranges_overlap(start, count, self.logstart, u64::from(self.sb.logblocks)))
                || self
                    .metadata_blocks(ag)?
                    .iter()
                    .chain(&ag.fl_blocks)
                    .any(|&b| ranges_overlap(block, count, u64::from(b), 1))
                || owners
                    .unique
                    .iter()
                    .any(|&(s, e)| ranges_overlap(start, count, s, e - s))
            {
                return Err(XfsError::InvalidLogRecord);
            }
            self.free_blocks_fsbno(start, count)?;
        }
        self.dirty = true;
        Ok(())
    }
}
