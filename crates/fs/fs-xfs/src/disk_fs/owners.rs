//! Rebuild small refcount and reverse-map leaves from validated ownership.
//! Files with more complex ownership or trees must keep using read-only mount.
use super::*;
use crate::btree::ShortBtreeHeader;
type Result<T> = core::result::Result<T, XfsError>;
const REF: u32 = 0x52334643;
const RMAP: u32 = 0x524d4233;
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
    fn refcounts(&self, shift: u8, ag: &AgState) -> Result<Vec<u8>> {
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
                o.add(
                    shift,
                    Extent {
                        state: ExtentState::Normal,
                        start_off: 0,
                        start_block: base + u64::from(r.startino / 8),
                        block_count: 8,
                    },
                    INODES,
                    0,
                    false,
                )?;
                for bit in 0..64 {
                    if r.free_bitmap & (1 << bit) != 0 {
                        continue;
                    }
                    let ino = (base << 3) + u64::from(r.startino + bit);
                    let di = self.read_inode(ino)?;
                    if di.realtime || di.mode == 0 {
                        return Err(XfsError::UnsupportedVersion);
                    }
                    if di.format == 0 {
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

    fn owner_leaf(&self, ag: &AgState, magic: u32) -> Result<(u64, Vec<u8>)> {
        let base = u64::from(ag.seqno) * u64::from(self.sb.agblocks) * 4096;
        let mut agf = [0; 512];
        self.dev.read_bytes(base + 512, &mut agf)?;
        let (ptr, height, blocks) = if magic == REF {
            (88, 92, 84)
        } else {
            (24, 36, 80)
        };
        let blk = read_be_u32(&agf, ptr);
        if blk == 0
            || blk >= ag.length
            || read_be_u32(&agf, height) != 1
            || read_be_u32(&agf, blocks) != 1
        {
            return Err(XfsError::UnsupportedVersion);
        }
        let off = base + u64::from(blk) * 4096;
        let mut buf = alloc::vec![0;4096];
        self.dev.read_bytes(off, &mut buf)?;
        let h = ShortBtreeHeader::decode_and_verify(&buf, magic, ag.seqno, &self.meta_uuid)?;
        if h.level != 0 || h.blkno != off / 512 {
            return Err(XfsError::InvalidGeometry);
        }
        Ok((off, buf))
    }
    pub(super) fn check_shared(&self) -> Result<()> {
        let o = self.ownership()?;
        for ag in &self.ags {
            if self.shared_enabled() {
                let (_, buf) = self.owner_leaf(ag, REF)?;
                let n = read_be_u16(&buf, 6) as usize;
                if buf.get(56..56 + n * 12) != Some(o.refcounts(self.agblklog, ag)?.as_slice()) {
                    return Err(XfsError::ConservationViolation);
                }
            }
            if self.rmap_enabled() {
                let (_, buf) = self.owner_leaf(ag, RMAP)?;
                if ag.btreeblks != 0 || ag.inobt_level != 1 || ag.finobt_level > 1 {
                    return Err(XfsError::UnsupportedVersion);
                }
                let data = reverse_map(&buf, &o.maps[ag.seqno as usize])?;
                if buf.get(56..56 + read_be_u16(&buf, 6) as usize * 24) != Some(data.as_slice()) {
                    return Err(XfsError::ConservationViolation);
                }
            }
        }
        Ok(())
    }
    pub(super) fn persist_owners(&mut self, o: &Owners) -> Result<()> {
        for ag in &self.ags {
            for (magic, enabled, width) in [
                (REF, self.shared_enabled(), 12),
                (RMAP, self.rmap_enabled(), 24),
            ] {
                if !enabled {
                    continue;
                }
                let (off, mut buf) = self.owner_leaf(ag, magic)?;
                let data = if magic == REF {
                    o.refcounts(self.agblklog, ag)?
                } else {
                    if ag.btreeblks != 0 || ag.inobt_level != 1 || ag.finobt_level > 1 {
                        return Err(XfsError::NoSpace);
                    }
                    reverse_map(&buf, &o.maps[ag.seqno as usize])?
                };
                if data.len() > 4096 - 56 {
                    return Err(XfsError::NoSpace);
                }
                buf[6..8].copy_from_slice(&((data.len() / width) as u16).to_be_bytes());
                buf[24..32].fill(0);
                buf[56..].fill(0);
                buf[56..56 + data.len()].copy_from_slice(&data);
                xfs_write_crc(&mut buf, 52);
                self.dev.write_bytes(off, &buf)?;
            }
        }
        Ok(())
    }
}
fn reverse_map(buf: &[u8], maps: &[Mapping]) -> Result<Vec<u8>> {
    let mut list = maps.to_vec();
    let n = read_be_u16(buf, 6) as usize;
    for r in buf
        .get(56..56 + n * 24)
        .ok_or(XfsError::InvalidGeometry)?
        .chunks_exact(24)
    {
        let owner = read_be_u64(r, 8);
        if owner == u64::MAX - 8 {
            return Err(XfsError::UnsupportedVersion);
        }
        if owner >> 63 != 0 && owner != INODES {
            list.push(Mapping {
                start: read_be_u32(r, 0),
                len: read_be_u32(r, 4),
                owner,
                offset: read_be_u64(r, 16),
            });
        }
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
                || ag.bnolevel != 1
                || ag.cntlevel != 1
                || ag.inobt_level != 1
                || ag.finobt_level > 1
                || (self.logstart != 0
                    && ranges_overlap(start, count, self.logstart, u64::from(self.sb.logblocks)))
                || [ag.bnoroot, ag.cntroot, ag.inobt_root, ag.finobt_root]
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
