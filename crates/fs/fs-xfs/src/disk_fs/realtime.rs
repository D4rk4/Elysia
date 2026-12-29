//! Classic little-endian realtime volumes. One bit covers an entire realtime
//! extent. A free run contributes once to the summary, at its starting page.
use super::*;
type Result<T> = core::result::Result<T, XfsError>;
const BS: usize = 4096;
const BITS: usize = 8 * BS;
// Bound scratch memory before following any on-disk block counts.
const MAX_BITMAP_BLOCKS: usize = 1024;

struct Scan {
    free: usize,
    start: Option<usize>,
    summary: Vec<u8>,
}

fn summary_size(total: usize) -> usize {
    let levels = total.ilog2() as usize + 1;
    (levels * total.div_ceil(BITS) * 4).next_multiple_of(BS)
}

fn scan_bitmap(bitmap: &[u8], total: usize, needed: usize) -> Scan {
    let mut scan = Scan {
        free: 0,
        start: (needed == 0).then_some(0),
        summary: alloc::vec![0;summary_size(total)],
    };
    let mut run = 0usize;
    for i in 0..=total {
        if i < total && bitmap[i / 8] & (1 << (i % 8)) != 0 {
            run += 1;
            continue;
        }
        if run == 0 {
            continue;
        }
        let first = i - run;
        if run >= needed && scan.start.is_none() {
            scan.start = Some(first);
        }
        scan.free += run;
        let index = run.ilog2() as usize * total.div_ceil(BITS) + first / BITS;
        let cell = &mut scan.summary[4 * index..4 * index + 4];
        let count = u32::from_le_bytes(cell[..].try_into().unwrap());
        cell.copy_from_slice(&(count + 1).to_le_bytes());
        run = 0;
    }
    scan
}

#[derive(Clone, Copy)]
struct Geometry {
    total: usize,
    width: usize,
}

impl Geometry {
    fn parse(sb: &[u8]) -> Result<Self> {
        let total = usize::try_from(read_be_u64(sb, 24)).map_err(|_| XfsError::Overflow)?;
        let width = read_be_u32(sb, 80) as usize;
        if !(1..=MAX_BITMAP_BLOCKS * BITS).contains(&total)
            || !(1..=4096).contains(&width)
            || read_be_u64(sb, 16) / width as u64 != total as u64
            || read_be_u32(sb, 92) as usize != total.div_ceil(BITS)
            || sb[125] != total.ilog2() as u8
        {
            return Err(XfsError::UnsupportedVersion);
        }
        Ok(Self { total, width })
    }

    // A logical realtime extent may contain adjacent written and unwritten
    // mappings. Their physical ranges must still cover integral extents.
    fn aligned(&self, e: &Extent, next: u64, logical: u64) -> bool {
        let width = self.width as u64;
        if next.is_multiple_of(width) {
            e.start_block.is_multiple_of(width)
                && e.start_off.is_multiple_of(width)
                && e.start_off >= logical
        } else {
            e.start_block == next && e.start_off == logical
        }
    }

    fn release(&self, bitmap: &mut [u8], exts: &[Extent]) -> Result<()> {
        let width = self.width as u64;
        let mut next = 0u64;
        let mut logical = 0;
        for e in exts {
            if !self.aligned(e, next, logical) {
                return Err(XfsError::UnsupportedVersion);
            }
            next = e.start_block + u64::from(e.block_count);
            logical = e.start_off + u64::from(e.block_count);
            if next > self.total as u64 * width {
                return Err(XfsError::InvalidGeometry);
            }
            for i in (e.start_block / width) as usize..(next / width) as usize {
                let mask = 1 << (i % 8);
                if bitmap[i / 8] & mask != 0 {
                    return Err(XfsError::ExtentOverlap);
                }
                bitmap[i / 8] |= mask;
            }
        }
        if !next.is_multiple_of(width) {
            return Err(XfsError::UnsupportedVersion);
        }
        Ok(())
    }
}

impl<D: XfsBlockDevice> RootVolume<D> {
    /// Replace the contents of a realtime file, or create one. New storage
    /// on the realtime device is durable before logging the bitmap switch.
    /// Requires a contiguous run of free realtime extents.
    pub fn replace_realtime(&mut self, parent: u64, name: &str, bytes: &[u8]) -> Result<u64> {
        self.transaction(|edit| edit.run(parent, |fs| fs.replace_rt(parent, name, bytes)))
    }
}

struct Metadata {
    offsets: Vec<u64>,
    bytes: Vec<u8>,
}

impl<D: XfsBlockDevice> DiskXfs<D> {
    fn rt_meta(&self, field: usize, len: usize) -> Result<Metadata> {
        let di = self.read_inode(read_be_u64(&self.sb_raw, field))?;
        if di.realtime || di.size != len as u64 || !matches!(di.format, 2 | 3) {
            return Err(XfsError::UnsupportedVersion);
        }
        let exts = self.load_data_extents(&di)?;
        let mut offsets = Vec::with_capacity(len / BS);
        let mut bytes = alloc::vec![0;len];
        for (i, page) in bytes.as_chunks_mut::<BS>().0.iter_mut().enumerate() {
            let Some((block, false)) = find_extent_for_lblk(&exts, i as u64) else {
                return Err(XfsError::InvalidGeometry);
            };
            let off = fsbno_to_byte(block, self.agblklog, self.sb.agblocks, BS as u64)?;
            self.dev.read_bytes(off, page)?;
            offsets.push(off);
        }
        Ok(Metadata { offsets, bytes })
    }

    fn write_rt_meta(&mut self, meta: &Metadata, updated: &[u8], kind: u16) -> Result<()> {
        for (i, page) in updated.as_chunks::<BS>().0.iter().enumerate() {
            if page != &meta.bytes[i * BS..(i + 1) * BS] {
                let off = meta.offsets[i];
                let batch = self.dev.batch.as_mut().ok_or(XfsError::InvalidLogRecord)?;
                batch.buffer_types.insert(off, kind);
                self.dev.write_bytes(off, page)?;
            }
        }
        Ok(())
    }

    pub(super) fn check_rt_geometry(&self) -> Result<()> {
        if self.dev.inner.realtime().is_none() {
            return Ok(());
        }
        if self.shared_enabled()
            || self.rmap_enabled()
            || read_be_u16(&self.sb_raw, 176) != 0
            || read_be_u64(&self.sb_raw, 64) == read_be_u64(&self.sb_raw, 72)
        {
            return Err(XfsError::UnsupportedVersion);
        }
        Geometry::parse(&self.sb_raw)?;
        Ok(())
    }

    fn rt_file(&mut self, parent: u64, name: &str) -> Result<RawDinode> {
        let (ino, new) = match self.lookup(parent, name) {
            Ok(i) => (i, false),
            Err(XfsError::NotFound) => (self.create(parent, name, 0o600)?, true),
            Err(e) => return Err(e),
        };
        let di = self.read_inode(ino)?;
        if (!new && !di.realtime)
            || di.ftype() != FileType::Regular
            || di.format != 2
            || di.anextents != 0
            || di.nlink != 1
            || di.max_dfork_len(512) < 16
        {
            return Err(XfsError::UnsupportedVersion);
        }
        Ok(di)
    }

    fn switch_rt(&mut self, g: Geometry, di: &RawDinode, needed: usize) -> Result<usize> {
        let bm = self.rt_meta(64, g.total.div_ceil(BITS) * BS)?;
        let sm = self.rt_meta(72, summary_size(g.total))?;
        let before = scan_bitmap(&bm.bytes, g.total, needed);
        if before.free as u64 != read_be_u64(&self.sb_raw, 152) || before.summary != sm.bytes {
            return Err(XfsError::ConservationViolation);
        }
        // Select storage before returning the old mapping to the free pool.
        let first = before.start.ok_or(XfsError::NoSpace)?;
        let mut bitmap = bm.bytes.clone();
        g.release(&mut bitmap, &self.load_data_extents(di)?)?;
        for i in first..first + needed {
            bitmap[i / 8] &= !(1 << (i % 8));
        }
        let after = scan_bitmap(&bitmap, g.total, 0);
        self.sb_raw[152..160].copy_from_slice(&(after.free as u64).to_be_bytes());
        self.write_rt_meta(&bm, &bitmap, 19)?;
        self.write_rt_meta(&sm, &after.summary, 20)?;
        Ok(first * g.width)
    }

    fn replace_rt(&mut self, parent: u64, name: &str, bytes: &[u8]) -> Result<u64> {
        if self.dev.inner.realtime().is_none() {
            return Err(XfsError::UnsupportedVersion);
        }
        let g = Geometry::parse(&self.sb_raw)?;
        let needed = bytes.len().div_ceil(g.width * BS);
        let blocks = needed * g.width;
        if blocks > 4096 {
            return Err(XfsError::NoSpace);
        }
        let mut di = self.rt_file(parent, name)?;
        let first = self.switch_rt(g, &di, needed)?;
        di.realtime = true;
        di.size = bytes.len() as u64;
        di.nblocks = blocks as u64;
        di.nextents = u32::from(needed > 0);
        di.dfork.clear();
        if needed > 0 {
            let batch = self.dev.batch.as_mut().ok_or(XfsError::InvalidLogRecord)?;
            let off = first as u64 * BS as u64;
            if blocks == bytes.len().div_ceil(BS) {
                batch.stage_rt(off, bytes)?;
            } else {
                // Zero every allocated block past EOF before publishing it.
                let mut padded = alloc::vec![0;blocks*BS];
                padded[..bytes.len()].copy_from_slice(bytes);
                batch.stage_rt(off, &padded)?;
            }
            di.dfork.extend_from_slice(
                &Extent {
                    state: ExtentState::Normal,
                    start_off: 0,
                    start_block: first as u64,
                    block_count: blocks as u32,
                }
                .encode()?,
            );
        }
        self.write_inode(&di)?;
        self.log_txn(di.ino, b"rt")?;
        Ok(di.ino)
    }

    fn account_rt_files(&self, g: Geometry, bitmap: &mut [u8]) -> Result<()> {
        for ag in &self.ags {
            let base = u64::from(ag.seqno) << (self.agblklog + self.inopblog);
            for chunk in &ag.inobt_recs {
                for bit in 0..64 {
                    if chunk.free_bitmap & (1 << bit) != 0 {
                        continue;
                    }
                    let di = self.read_inode(base + u64::from(chunk.startino + bit))?;
                    if di.realtime {
                        g.release(bitmap, &self.load_data_extents(&di)?)?;
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn check_realtime_bitmap(&self) -> Result<()> {
        if self.dev.inner.realtime().is_none() {
            return Ok(());
        }
        self.check_rt_geometry()?;
        let g = Geometry::parse(&self.sb_raw)?;
        let mut bitmap = self.rt_meta(64, g.total.div_ceil(BITS) * BS)?.bytes;
        let scan = scan_bitmap(&bitmap, g.total, 0);
        if scan.free as u64 != read_be_u64(&self.sb_raw, 152)
            || self.rt_meta(72, scan.summary.len())?.bytes != scan.summary
        {
            return Err(XfsError::ConservationViolation);
        }
        self.account_rt_files(g, &mut bitmap)?;
        if (0..g.total).any(|i| bitmap[i / 8] & (1 << (i % 8)) == 0) {
            return Err(XfsError::ConservationViolation);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_spanning_two_bitmap_blocks_is_counted_once() {
        let n = BITS + 13;
        let mut bitmap = alloc::vec![0;BS*2];
        for i in BITS - 3..BITS + 5 {
            bitmap[i / 8] |= 1 << (i % 8);
        }
        bitmap[BS + 1] = 0b1111_0011;
        let scan = scan_bitmap(&bitmap, n, 8);
        assert_eq!(scan.start, Some(BITS - 3));
        assert_eq!(scan.free, 11);
        assert_eq!(scan.summary[(3 * 2) * 4], 1);
        assert_eq!(scan.summary[(2 + 1) * 4], 1);
        assert_eq!(scan.summary[4], 1);
        assert_eq!(
            scan.summary.iter().map(|&x| usize::from(x)).sum::<usize>(),
            3
        );
        assert_eq!(scan_bitmap(&bitmap, n, 9).start, None);
    }

    #[test]
    fn summary_can_cross_a_block_boundary() {
        let b = alloc::vec![0xff;64*BS];
        let scan = scan_bitmap(&b, b.len() * 8, 1);
        assert_eq!(scan.summary.len(), 2 * BS);
        assert_eq!(scan.summary[21 * 64 * 4], 1);
        assert_eq!(scan.free, 64 * BITS);
    }

    #[test]
    fn release_tracks_partial_mappings_and_rejects_gaps() {
        let g = Geometry { total: 8, width: 2 };
        let first = Extent {
            start_block: 6,
            start_off: 0,
            block_count: 1,
            state: ExtentState::Normal,
        };
        let rest = Extent {
            start_block: 7,
            start_off: 1,
            block_count: 3,
            state: ExtentState::Unwritten,
        };
        let mut bits = [0_u8; 1];
        assert_eq!(
            g.release(&mut bits, &[first]),
            Err(XfsError::UnsupportedVersion)
        );
        assert!(
            g.release(
                &mut bits,
                &[
                    first,
                    Extent {
                        start_block: 8,
                        ..rest
                    }
                ]
            )
            .is_err()
        );
        assert_eq!(bits, [0]);
        g.release(&mut bits, &[first, rest]).unwrap();
        assert_eq!(bits, [0b11000]);
        assert_eq!(
            g.release(&mut bits, &[first, rest]),
            Err(XfsError::ExtentOverlap)
        );
    }

    #[test]
    fn geometry_checks_page_count_and_extent_size() {
        let mut sb = [0; 512];
        sb[16..24].copy_from_slice(&((BITS as u64 + 1) * 2).to_be_bytes());
        sb[24..32].copy_from_slice(&(BITS as u64 + 1).to_be_bytes());
        sb[80..84].copy_from_slice(&2_u32.to_be_bytes());
        sb[92..96].copy_from_slice(&2_u32.to_be_bytes());
        sb[125] = 15;
        assert_eq!(Geometry::parse(&sb).unwrap().total, BITS + 1);
        sb[95] = 1;
        assert!(Geometry::parse(&sb).is_err());
        sb[95] = 2;
        sb[83] = 0;
        assert!(Geometry::parse(&sb).is_err());
    }
}
