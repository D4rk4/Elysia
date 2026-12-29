//! Native Linux XLOG recovery. Only an explicit writable open can checkpoint.

use crate::{
    XfsError,
    block_dev::XfsBlockDevice,
    disk_fs::{XFS_SB_FEAT_INCOMPAT_BIGTIME, XFS_SB_FEAT_INCOMPAT_META_UUID, fsbno_to_byte},
    sb::{Superblock as DiskSuperblock, read_be_u32, read_be_u64},
};
mod log;
mod replay;
mod write;
pub(crate) use replay::{Action, Pending};
pub(crate) use write::Batch;

type Result<T> = core::result::Result<T, XfsError>;

trait BlockRead {
    type Error;
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> core::result::Result<(), Self::Error>;
}

impl<D: XfsBlockDevice + ?Sized> BlockRead for &D {
    type Error = XfsError;
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.read_bytes(offset, buf)
    }
}

mod be {
    pub(super) fn bytes<const N: usize>(b: &[u8], p: usize) -> Option<[u8; N]> {
        b.get(p..)?.first_chunk().copied()
    }
    pub(super) fn u16_at(b: &[u8], p: usize) -> Option<u16> {
        bytes(b, p).map(u16::from_be_bytes)
    }
    pub(super) fn u32_at(b: &[u8], p: usize) -> Option<u32> {
        bytes(b, p).map(u32::from_be_bytes)
    }
    pub(super) fn u64_at(b: &[u8], p: usize) -> Option<u64> {
        bytes(b, p).map(u64::from_be_bytes)
    }
}

mod crc {
    use crate::crc32c::{crc32c_update, xfs_verify_crc_value};
    pub(super) struct Digest(u32);
    pub(super) fn digest() -> Digest {
        Digest(u32::MAX)
    }
    impl Digest {
        pub(super) fn update(&mut self, buf: &[u8]) {
            self.0 = crc32c_update(self.0, buf);
        }
        pub(super) fn finalize(self) -> u32 {
            !self.0
        }
    }
    pub(super) fn checksum(b: &[u8], p: usize) -> u32 {
        xfs_verify_crc_value(b, p).unwrap_or_default()
    }
}

// Only validated v5 geometry reaches this adapter.
struct Superblock {
    disk: DiskSuperblock,
    metadata_uuid: [u8; 16],
    logstart: u64,
    blocklog: u8,
    agblklog: u8,
    inopblog: u8,
    log_incompat: u32,
}

impl core::ops::Deref for Superblock {
    type Target = DiskSuperblock;
    fn deref(&self) -> &DiskSuperblock {
        &self.disk
    }
}

impl Superblock {
    fn from_disk(disk: DiskSuperblock, raw: &[u8; 512]) -> Self {
        Self {
            metadata_uuid: disk.uuid,
            disk,
            logstart: read_be_u64(raw, 48),
            blocklog: raw[120],
            agblklog: raw[124],
            inopblog: raw[123],
            log_incompat: read_be_u32(raw, 220),
        }
    }

    fn validate_geometry(&self, inner: &dyn XfsBlockDevice, realtime_blocks: u64) -> Result<u64> {
        let bs = u64::from(self.blocksize);
        let capacity = self.dblocks.checked_mul(bs).ok_or(XfsError::Overflow)?;
        if capacity > inner.size_bytes()
            || self.agblklog != (32 - (self.agblocks - 1).leading_zeros()) as u8
            || self.inopblog != (self.blocksize / u32::from(self.inodesize)).trailing_zeros() as u8
            || self.blocklog != self.blocksize.trailing_zeros() as u8
        {
            return Err(XfsError::InvalidGeometry);
        }
        check_realtime(inner.realtime(), realtime_blocks, bs)?;
        Ok(capacity)
    }

    fn private_format(&self) -> bool {
        self.uuid == crate::sb::FORMAT_UUID && self.sectsize == 512
    }

    // A validated private image needs no native replay. For native images,
    // return exactly the device whose journal bounds were just checked.
    fn native_journal<'a>(
        &self,
        inner: &'a dyn XfsBlockDevice,
        realtime_blocks: u64,
    ) -> Result<Option<&'a dyn XfsBlockDevice>> {
        let capacity = self.validate_geometry(inner, realtime_blocks)?;
        let external = inner.external_log();
        if self.no_journal(external.is_some())? {
            return Ok(None);
        }
        let journal = external.unwrap_or(inner);
        if self.private_journal(journal, capacity)? {
            return Ok(None);
        }
        Ok(Some(journal))
    }

    fn no_journal(&self, external: bool) -> Result<bool> {
        if self.logblocks == 0 {
            if self.private_format() && self.logstart == 0 && !external {
                return Ok(true);
            }
            return Err(XfsError::UnsupportedVersion);
        }
        // An external log must be supplied separately and have zero logstart.
        if (self.logstart == 0) != external {
            return Err(XfsError::UnsupportedVersion);
        }
        Ok(false)
    }

    fn journal_range(&self, journal: &dyn XfsBlockDevice, capacity: u64) -> Result<(u64, u64)> {
        let bs = u64::from(self.blocksize);
        let base = fsbno_to_byte(self.logstart, self.agblklog, self.agblocks, bs)?;
        let len = u64::from(self.logblocks) * bs;
        let limit = if self.logstart == 0 {
            journal.size_bytes()
        } else {
            capacity
        };
        let width = u64::from(self.agblocks);
        if base.checked_add(len).is_none_or(|end| end > limit)
            || len < 1024
            || self.logstart != 0 && (base / bs) % width + u64::from(self.logblocks) > width
        {
            return Err(XfsError::InvalidGeometry);
        }
        Ok((base, len))
    }

    fn private_journal(&self, journal: &dyn XfsBlockDevice, capacity: u64) -> Result<bool> {
        let (base, len) = self.journal_range(journal, capacity)?;
        let mut first = [0; 512];
        journal.read_bytes(base, &mut first)?;
        if first == [0; 512] {
            check_blank_tail(journal, base, len)?;
            return Ok(self.private_format() && self.logstart != 0);
        }
        // A private frame lacks before/after images. It must not be interpreted
        // as a Linux cycle stamp or silently discarded.
        if read_be_u32(&first, 0) == crate::log::XLOG_HEADER_MAGIC_NUM {
            return Err(XfsError::InvalidLogRecord);
        }
        Ok(false)
    }

    fn bigtime(&self) -> bool {
        self.features_incompat & XFS_SB_FEAT_INCOMPAT_BIGTIME != 0
    }
    fn fsblock_byte_offset(&self, fsb: u64) -> u64 {
        fsbno_to_byte(fsb, self.agblklog, self.agblocks, u64::from(self.blocksize))
            .unwrap_or(u64::MAX)
    }
    #[cfg(test)]
    fn for_log_tests(logstart: u64, logblocks: u32) -> Self {
        let mut disk = DiskSuperblock::new(4096, 512, 1, 128).unwrap();
        disk.logblocks = logblocks;
        disk.uuid = [0; 16];
        Self {
            disk,
            metadata_uuid: [0; 16],
            logstart,
            blocklog: 12,
            agblklog: 7,
            inopblog: 3,
            log_incompat: 0,
        }
    }
}

fn check_realtime(device: Option<&dyn XfsBlockDevice>, blocks: u64, bs: u64) -> Result<()> {
    match (blocks, device) {
        (0, None) => Ok(()),
        (0, Some(_)) | (_, None) => Err(XfsError::InvalidGeometry),
        (_, Some(rt)) => {
            if blocks
                .checked_mul(bs)
                .is_none_or(|bytes| bytes > rt.size_bytes())
            {
                return Err(XfsError::InvalidGeometry);
            }
            Ok(())
        }
    }
}

// An interrupted private checkpoint can leave an empty first sector
// followed by live frames. A blank prefix alone cannot authorize RW.
fn check_blank_tail(journal: &dyn XfsBlockDevice, base: u64, len: u64) -> Result<()> {
    let mut chunk = alloc::vec![0;65536];
    let mut pos = 512;
    while pos < len {
        let n = (len - pos).min(chunk.len() as u64) as usize;
        journal.read_bytes(base + pos, &mut chunk[..n])?;
        if chunk[..n].iter().any(|b| *b != 0) {
            return Err(XfsError::InvalidLogRecord);
        }
        pos += n as u64;
    }
    Ok(())
}

/// All metadata reads (including AG trees and the primary superblock) must
/// see the same post-recovery snapshot.
pub(crate) struct View<D> {
    pub(crate) inner: D,
    overlay: replay::Overlay,
    prepared: Option<(write::Cursor, bool, replay::Deferred)>,
    pub(crate) native: bool,
    pub(crate) batch: Option<Batch>,
}

impl<D: XfsBlockDevice> View<D> {
    /// Identify committed intents before checking the pre-recovery trees.
    /// No home blocks or log records are written until validation succeeds.
    pub(crate) fn prepare_recovery(&mut self, disk: DiskSuperblock, raw: &[u8; 512]) -> Result<()> {
        self.prepared = Some(self.scan_log(disk, raw)?);
        Ok(())
    }

    pub(crate) fn pending(&self) -> &[Pending] {
        self.prepared
            .as_ref()
            .map_or(&[], |(_, _, work)| &work.ranges)
    }

    fn scan_log(
        &self,
        disk: DiskSuperblock,
        raw: &[u8; 512],
    ) -> Result<(write::Cursor, bool, replay::Deferred)> {
        if !self.native || self.batch.is_some() {
            return Err(XfsError::UnsupportedVersion);
        }
        let sb = Superblock::from_disk(disk, raw);
        log::cursor(&mut self.inner.external_log().unwrap_or(&self.inner), &sb)
    }

    pub(crate) fn begin(
        &mut self,
        disk: DiskSuperblock,
        raw: &[u8; 512],
        recover: bool,
    ) -> Result<Batch> {
        let (pos, clean, work) = match (self.prepared.take(), recover) {
            (Some(plan), true) => plan,
            (None, false) => self.scan_log(disk, raw)?,
            _ => return Err(XfsError::InvalidLogRecord),
        };
        let base = fsbno_to_byte(
            read_be_u64(raw, 48),
            raw[124],
            disk.agblocks,
            u64::from(disk.blocksize),
        )?;
        if !clean {
            if !recover {
                return Err(XfsError::InvalidLogRecord);
            }
            return self.finish_recovery(base, disk.uuid, pos, work);
        }
        if self.replayed_sectors() != 0 {
            return Err(XfsError::InvalidLogRecord);
        }
        Ok(Batch::resume(base, disk.uuid, pos))
    }

    fn flush_overlay(&mut self, base: u64, capacity: u32) -> Result<()> {
        // Check the whole write set before touching any home block.
        let end = base + u64::from(capacity) * 512;
        if base != 0
            && self
                .overlay
                .sectors
                .keys()
                .any(|s| (base..end).contains(&(s * 512)))
        {
            return Err(XfsError::InvalidLogRecord);
        }
        for (s, bytes) in &self.overlay.sectors {
            self.inner.write_bytes(s * 512, &bytes[..])?;
        }
        self.inner.flush()
    }

    fn finish_recovery(
        &mut self,
        base: u64,
        uuid: [u8; 16],
        mut pos: write::Cursor,
        work: replay::Deferred,
    ) -> Result<Batch> {
        let marker = pos.clean(uuid)?;
        self.flush_overlay(base, pos.capacity)?;
        if !work.is_empty() {
            // Deferred intents keep the previous tail pinned through commit.
            self.overlay = replay::Overlay::default();
            let mut batch = Batch::resume(base, uuid, pos);
            batch.deferred = work;
            return Ok(batch);
        }
        pos.submit(&mut self.inner, base, &marker)?;
        self.inner.flush()?;
        self.overlay = replay::Overlay::default();
        pos.advance(2)?;
        Ok(Batch::resume(base, uuid, pos))
    }

    pub(crate) fn write_data(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        if let Some(batch) = &mut self.batch {
            return batch.stage(&self.inner, offset, data, true);
        }
        self.write_bytes(offset, data)
    }
    pub(crate) fn private(inner: D) -> Self {
        Self {
            inner,
            overlay: replay::Overlay::default(),
            native: false,
            prepared: None,
            batch: None,
        }
    }
    pub(crate) fn replayed_sectors(&self) -> usize {
        self.overlay.len()
    }

    pub(crate) fn open(inner: D, disk: DiskSuperblock, raw: &[u8; 512]) -> Result<Self> {
        let mut sb = Superblock::from_disk(disk, raw);
        let Some(mut journal) = sb.native_journal(&inner, read_be_u64(raw, 16))? else {
            return Ok(Self::private(inner));
        };
        if sb.features_incompat & XFS_SB_FEAT_INCOMPAT_META_UUID != 0 {
            sb.metadata_uuid.copy_from_slice(&raw[248..264]);
        }
        if sb.log_incompat & !1 != 0 {
            return Err(XfsError::UnsupportedVersion);
        }
        let state = log::state(&mut journal, &sb)?;
        let overlay = replay::recover(&mut &inner, &sb, state)?;
        Ok(Self {
            inner,
            overlay,
            native: true,
            prepared: None,
            batch: None,
        })
    }
}

impl<D: XfsBlockDevice> XfsBlockDevice for View<D> {
    fn size_bytes(&self) -> u64 {
        self.inner.size_bytes()
    }
    fn read_bytes(&self, offset: u64, out: &mut [u8]) -> Result<()> {
        self.inner.read_bytes(offset, out)?;
        self.overlay.patch(offset, out);
        if let Some(batch) = &self.batch {
            batch.patch(offset, out);
        }
        Ok(())
    }
    fn write_bytes(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        if let Some(batch) = &mut self.batch {
            return batch.stage(&self.inner, offset, data, false);
        }
        if self.native {
            return Err(XfsError::UnsupportedVersion);
        }
        self.inner.write_bytes(offset, data)
    }
    fn flush(&mut self) -> Result<()> {
        if self.native {
            return Err(XfsError::UnsupportedVersion);
        }
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_dev::MemBlockDevice;

    #[test]
    fn geometry_checks_each_device_and_superblock_shift() {
        let mut disk = DiskSuperblock::new(1024, 512, 2, 24).unwrap();
        let mut raw = disk.encode();
        raw[124] = 5;
        let device = MemBlockDevice::new(48 * 1024);
        let validate =
            |disk, raw: &[u8; 512]| Superblock::from_disk(disk, raw).validate_geometry(&device, 0);
        assert_eq!(validate(disk, &raw), Ok(48 * 1024));
        for offset in [120, 123, 124] {
            let mut bad = raw;
            bad[offset] ^= 1;
            assert_eq!(validate(disk, &bad), Err(XfsError::InvalidGeometry));
        }
        disk.dblocks = 49;
        assert_eq!(validate(disk, &raw), Err(XfsError::InvalidGeometry));
        disk.dblocks = u64::MAX;
        assert_eq!(validate(disk, &raw), Err(XfsError::Overflow));
        assert_eq!(check_realtime(Some(&device), 48, 1024), Ok(()));
        assert_eq!(
            check_realtime(None, 1, 1024),
            Err(XfsError::InvalidGeometry)
        );
        for count in [0, 49, u64::MAX] {
            assert_eq!(
                check_realtime(Some(&device), count, 1024),
                Err(XfsError::InvalidGeometry)
            );
        }
    }

    #[test]
    fn journal_location_and_capacity_are_checked_before_reading() {
        let mut sb = Superblock::for_log_tests(0, 2);
        let external = MemBlockDevice::new(8192);
        assert_eq!(sb.no_journal(false), Err(XfsError::UnsupportedVersion));
        assert_eq!(sb.no_journal(true), Ok(false));
        assert_eq!(sb.journal_range(&external, 4096), Ok((0, 8192)));
        sb.disk.logblocks = 3;
        assert_eq!(
            sb.journal_range(&external, 16384),
            Err(XfsError::InvalidGeometry)
        );
        sb.logstart = 126;
        assert_eq!(sb.no_journal(true), Err(XfsError::UnsupportedVersion));
        assert_eq!(
            sb.journal_range(&external, 256 * 4096),
            Err(XfsError::InvalidGeometry)
        );
        sb.disk.logblocks = 2;
        assert_eq!(
            sb.journal_range(&external, 128 * 4096),
            Ok((126 * 4096, 8192))
        );
        sb.disk.logblocks = 0;
        assert_eq!(sb.no_journal(false), Err(XfsError::UnsupportedVersion));
        sb.logstart = 0;
        sb.disk.uuid = crate::sb::FORMAT_UUID;
        assert_eq!(sb.no_journal(false), Ok(true));
        assert_eq!(sb.no_journal(true), Err(XfsError::UnsupportedVersion));
    }

    #[test]
    fn private_checkpoint_requires_a_completely_blank_journal() {
        let mut sb = Superblock::for_log_tests(2, 17);
        sb.disk.uuid = crate::sb::FORMAT_UUID;
        let size = 19 * 4096;
        let mut dev = MemBlockDevice::new(size);
        assert_eq!(sb.private_journal(&dev, size as u64), Ok(true));
        dev.write_bytes(size as u64 - 1, &[1]).unwrap();
        assert_eq!(
            sb.private_journal(&dev, size as u64),
            Err(XfsError::InvalidLogRecord)
        );
        dev.write_bytes(8192, &crate::log::XLOG_HEADER_MAGIC_NUM.to_be_bytes())
            .unwrap();
        assert_eq!(
            sb.private_journal(&dev, size as u64),
            Err(XfsError::InvalidLogRecord)
        );
    }

    #[test]
    fn overlay_preflight_checks_every_sector_before_writing() {
        let mut view = View::private(MemBlockDevice::new(4096));
        for sector in [1, 3, 5] {
            view.overlay
                .sectors
                .insert(sector, alloc::boxed::Box::new([7; 512]));
        }
        let original = view.inner.clone();
        assert_eq!(view.flush_overlay(1536, 2), Err(XfsError::InvalidLogRecord));
        assert_eq!(view.inner, original);
        view.overlay.sectors.remove(&3);
        view.flush_overlay(1536, 2).unwrap();
        assert_eq!(&view.inner.as_slice()[512..1024], &[7; 512]);
        assert_eq!(&view.inner.as_slice()[2560..3072], &[7; 512]);
        assert_eq!(view.inner.flush_count(), 1);
    }
}
