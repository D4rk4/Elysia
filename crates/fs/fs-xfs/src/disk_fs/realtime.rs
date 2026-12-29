//! Classic realtime bitmap with one 4 KiB bitmap block and one summary
//! block. Legacy RT words are native endian. Only little-endian v5 layouts.
use super::*;
type Result<T> = core::result::Result<T, XfsError>;
const BS: usize = 4096;

impl<D: XfsBlockDevice> RootVolume<D> {
    /// Replace the contents of a realtime file, or create one. New storage
    /// on the realtime device is durable before logging the bitmap switch.
    /// Requires a contiguous run of free realtime extents.
    pub fn replace_realtime(&mut self, parent: u64, name: &str, bytes: &[u8]) -> Result<u64> {
        self.transaction(|edit| edit.run(parent, |fs| fs.replace_rt(parent, name, bytes)))
    }
}
impl<D: XfsBlockDevice> DiskXfs<D> {
    fn rt_meta(&self, field: usize) -> Result<u64> {
        let di = self.read_inode(read_be_u64(&self.sb_raw, field))?;
        let exts = self.load_data_extents(&di)?;
        if exts.len() != 1
            || exts[0].start_off != 0
            || exts[0].block_count != 1
            || exts[0].state != ExtentState::Normal
        {
            return Err(XfsError::UnsupportedVersion);
        }
        fsbno_to_byte(exts[0].start_block, self.agblklog, self.sb.agblocks, 4096)
    }
    pub(super) fn check_rt_geometry(&self) -> Result<()> {
        if self.dev.inner.realtime().is_none() {
            return Ok(());
        }
        let total = read_be_u64(&self.sb_raw, 16);
        if !(1..=32768).contains(&total)
            || read_be_u64(&self.sb_raw, 24) != total
            || read_be_u32(&self.sb_raw, 80) != 1
            || read_be_u32(&self.sb_raw, 92) != 1
            || self.shared_enabled()
            || self.rmap_enabled()
            || read_be_u16(&self.sb_raw, 176) != 0
            || self.rt_meta(64)? == self.rt_meta(72)?
        {
            return Err(XfsError::UnsupportedVersion);
        }
        Ok(())
    }
    fn replace_rt(&mut self, parent: u64, name: &str, bytes: &[u8]) -> Result<u64> {
        let total = read_be_u64(&self.sb_raw, 16) as usize;
        if self.dev.inner.realtime().is_none() || total == 0 {
            return Err(XfsError::UnsupportedVersion);
        }
        let (ino, new) = match self.lookup(parent, name) {
            Ok(i) => (i, false),
            Err(XfsError::NotFound) => (self.create(parent, name, 0o600)?, true),
            Err(e) => return Err(e),
        };
        let mut di = self.read_inode(ino)?;
        if (!new && !di.realtime)
            || di.ftype() != FileType::Regular
            || di.format != 2
            || di.anextents != 0
            || di.nlink != 1
            || di.max_dfork_len(512) < 16
        {
            return Err(XfsError::UnsupportedVersion);
        }
        let bm = self.rt_meta(64)?;
        let sm = self.rt_meta(72)?;
        let mut bitmap = alloc::vec![0;BS];
        self.dev.read_bytes(bm, &mut bitmap)?;
        let needed = bytes.len().div_ceil(BS);
        if needed > 4096 {
            return Err(XfsError::NoSpace);
        }
        let free = |i: usize| bitmap[i / 8] & (1 << (i % 8)) != 0;
        let mut run = 0usize;
        let mut start = None;
        let mut count = 0u64;
        for i in 0..total {
            if free(i) {
                run += 1;
                count += 1;
            } else {
                run = 0;
            }
            if start.is_none() && run >= needed {
                start = Some(i + 1 - needed);
            }
        }
        if count != read_be_u64(&self.sb_raw, 152) {
            return Err(XfsError::ConservationViolation);
        }
        let first = start.ok_or(XfsError::NoSpace)?;
        for e in self.load_data_extents(&di)? {
            let end = e.start_block + u64::from(e.block_count);
            if end > total as u64 {
                return Err(XfsError::InvalidGeometry);
            }
            for i in e.start_block as usize..end as usize {
                let mask = 1 << (i % 8);
                if bitmap[i / 8] & mask != 0 {
                    return Err(XfsError::ConservationViolation);
                }
                bitmap[i / 8] |= mask;
                count += 1;
            }
        }
        for i in first..first + needed {
            bitmap[i / 8] &= !(1 << (i % 8));
        }
        count -= needed as u64;
        self.sb_raw[152..160].copy_from_slice(&count.to_be_bytes());
        let mut summary = alloc::vec![0;BS];
        run = 0;
        for i in 0..=total {
            if i < total && bitmap[i / 8] & (1 << (i % 8)) != 0 {
                run += 1;
            } else if run > 0 {
                let at = run.ilog2() as usize * 4;
                let n = u32::from_le_bytes(summary[at..at + 4].try_into().unwrap());
                summary[at..at + 4].copy_from_slice(&(n + 1).to_le_bytes());
                run = 0;
            }
        }
        let batch = self.dev.batch.as_mut().unwrap();
        batch.rt_metadata.insert(bm, 19);
        batch.rt_metadata.insert(sm, 20);
        if needed > 0 {
            batch.stage_rt(first as u64 * 4096, bytes)?;
        }
        self.dev.write_bytes(bm, &bitmap)?;
        self.dev.write_bytes(sm, &summary)?;
        di.realtime = true;
        di.size = bytes.len() as u64;
        di.nblocks = needed as u64;
        di.nextents = u32::from(needed > 0);
        di.dfork.clear();
        if needed > 0 {
            di.dfork.extend_from_slice(
                &Extent {
                    state: ExtentState::Normal,
                    start_off: 0,
                    start_block: first as u64,
                    block_count: needed as u32,
                }
                .encode()?,
            );
        }
        self.write_inode(&di)?;
        self.log_txn(ino, b"rt")?;
        Ok(ino)
    }
}

impl<D: XfsBlockDevice> DiskXfs<D> {
    pub(super) fn check_realtime_bitmap(&self) -> Result<()> {
        if self.dev.inner.realtime().is_none() {
            return Ok(());
        }
        self.check_rt_geometry()?;
        let n = read_be_u64(&self.sb_raw, 16) as usize;
        let mut bitmap = alloc::vec![0;BS];
        self.dev.read_bytes(self.rt_meta(64)?, &mut bitmap)?;
        let mut busy = 0;
        for ag in &self.ags {
            for chunk in &ag.inobt_recs {
                for bit in 0..64 {
                    if chunk.free_bitmap & (1 << bit) != 0 {
                        continue;
                    }
                    let ino = (u64::from(ag.seqno) << (self.agblklog + 3))
                        + u64::from(chunk.startino + bit);
                    let di = self.read_inode(ino)?;
                    if !di.realtime {
                        continue;
                    }
                    for e in self.load_data_extents(&di)? {
                        let end = e.start_block + u64::from(e.block_count);
                        if end > n as u64 {
                            return Err(XfsError::InvalidGeometry);
                        }
                        for i in e.start_block as usize..end as usize {
                            let mask = 1 << (i % 8);
                            if bitmap[i / 8] & mask != 0 {
                                return Err(XfsError::ExtentOverlap);
                            }
                            bitmap[i / 8] |= mask;
                            busy += 1;
                        }
                    }
                }
            }
        }
        if (0..n).any(|i| bitmap[i / 8] & (1 << (i % 8)) == 0)
            || n as u64 - busy != read_be_u64(&self.sb_raw, 152)
        {
            return Err(XfsError::ConservationViolation);
        }
        Ok(())
    }
}
