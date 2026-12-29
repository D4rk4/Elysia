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
        let sb = Superblock {
            metadata_uuid: disk.uuid,
            disk,
            logstart: read_be_u64(raw, 48),
            blocklog: raw[120],
            agblklog: raw[124],
            inopblog: raw[123],
            log_incompat: read_be_u32(raw, 220),
        };
        log::cursor(&mut self.inner.external_log().unwrap_or(&self.inner), &sb)
    }

    pub(crate) fn begin(
        &mut self,
        disk: DiskSuperblock,
        raw: &[u8; 512],
        recover: bool,
    ) -> Result<Batch> {
        let (mut pos, clean, work) = match (self.prepared.take(), recover) {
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
            let marker = pos.clean(disk.uuid)?;
            let end = base + u64::from(pos.capacity) * 512;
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
            self.inner.flush()?;
            if !work.is_empty() {
                self.overlay = replay::Overlay::default();
                let mut batch = Batch::resume(base, disk.uuid, pos);
                batch.deferred = work;
                return Ok(batch);
            }
            pos.submit(&mut self.inner, base, &marker)?;
            self.inner.flush()?;
            self.overlay = replay::Overlay::default();
            pos.advance(2)?;
        }
        if self.replayed_sectors() != 0 {
            return Err(XfsError::InvalidLogRecord);
        }
        Ok(Batch::resume(base, disk.uuid, pos))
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
        let bs = u64::from(disk.blocksize);
        let capacity = disk.dblocks.checked_mul(bs).ok_or(XfsError::Overflow)?;
        let logstart = read_be_u64(raw, 48);
        let agblklog = raw[124];
        if capacity > inner.size_bytes()
            || agblklog != (32 - (disk.agblocks - 1).leading_zeros()) as u8
            || raw[123] != (disk.blocksize / u32::from(disk.inodesize)).trailing_zeros() as u8
            || raw[120] != disk.blocksize.trailing_zeros() as u8
            || match (read_be_u64(raw, 16), inner.realtime()) {
                (0, None) => false,
                (0, Some(_)) | (_, None) => true,
                (blocks, Some(rt)) => blocks.checked_mul(bs).is_none_or(|n| n > rt.size_bytes()),
            }
        {
            return Err(XfsError::InvalidGeometry);
        }
        let private_uuid = disk.uuid == crate::sb::FORMAT_UUID && disk.sectsize == 512;
        if (logstart == 0) != inner.external_log().is_some() || disk.logblocks == 0 {
            // External log devices cannot be recovered through a single device.
            if private_uuid
                && logstart == 0
                && disk.logblocks == 0
                && inner.external_log().is_none()
            {
                return Ok(Self::private(inner));
            }
            return Err(XfsError::UnsupportedVersion);
        }
        let base = fsbno_to_byte(logstart, agblklog, disk.agblocks, bs)?;
        let len = u64::from(disk.logblocks) * bs;
        let journal = inner.external_log().unwrap_or(&inner);
        let limit = if logstart == 0 {
            journal.size_bytes()
        } else {
            capacity
        };
        if base.checked_add(len).is_none_or(|end| end > limit)
            || len < 1024
            || logstart != 0
                && (base / bs) % u64::from(disk.agblocks) + u64::from(disk.logblocks)
                    > u64::from(disk.agblocks)
        {
            return Err(XfsError::InvalidGeometry);
        }
        let mut first = [0; 512];
        journal.read_bytes(base, &mut first)?;
        // An interrupted private checkpoint can leave an empty first sector
        // followed by live frames. A blank prefix alone cannot authorize RW.
        if first == [0; 512] {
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
            if private_uuid && logstart != 0 {
                return Ok(Self::private(inner));
            }
        }
        // A private frame lacks before/after images. It must not be interpreted
        // as a Linux cycle stamp or silently discarded.
        if read_be_u32(&first, 0) == crate::log::XLOG_HEADER_MAGIC_NUM {
            return Err(XfsError::InvalidLogRecord);
        }
        let metadata_uuid = if disk.features_incompat & XFS_SB_FEAT_INCOMPAT_META_UUID != 0 {
            raw[248..264]
                .try_into()
                .map_err(|_| XfsError::InvalidGeometry)?
        } else {
            disk.uuid
        };
        let sb = Superblock {
            disk,
            metadata_uuid,
            logstart,
            blocklog: raw[120],
            agblklog,
            inopblog: raw[123],
            log_incompat: read_be_u32(raw, 220),
        };
        if sb.log_incompat & !1 != 0 {
            return Err(XfsError::UnsupportedVersion);
        }
        let state = log::state(&mut &*journal, &sb)?;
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
