//! Single-writer native XFS v5 mount. One transaction at a time, synchronous
//! commit and checkpoint. The ordinary DiskXfs mount remains read-only.
use super::*;
type Result<T> = core::result::Result<T, XfsError>;

/// Experimental root volume. The supplied partition must be exclusively
/// owned and its flush must reach stable media. Use disposable images only.
pub struct RootVolume<D: XfsBlockDevice> {
    fs: Option<DiskXfs<D>>,
    pins: BTreeMap<u64, u32>,
    staging_limit: usize,
}

/// Scoped transaction. Even an ignored mutation error aborts the transaction.
pub struct Edit<'a, D: XfsBlockDevice> {
    fs: &'a mut DiskXfs<D>,
    failure: Option<XfsError>,
}

impl<D: XfsBlockDevice> RootVolume<D> {
    /// Mount a classic native v5 image. Check all supported geometry before
    /// checkpointing recoverable transactions. Finish supported extent frees.
    pub fn mount(dev: D) -> Result<Self> {
        let mut fs = DiskXfs::mount(dev)?;
        fs.dev.prepare_recovery(fs.sb, &fs.sb_raw)?;
        let orphans = fs.check_profile()?;
        fs.dev.inner.flush()?;
        let recovery = fs.dev.begin(fs.sb, &fs.sb_raw, true)?;
        let complete = !recovery.deferred.is_empty();
        if complete {
            fs.dev.batch = Some(recovery);
        }
        fs.read_only = false;
        let mut v = Self {
            fs: Some(fs),
            pins: BTreeMap::new(),
            staging_limit: 64 * 1024 * 1024,
        };
        v.finish_recovery(complete, orphans)?;
        Ok(v)
    }

    fn finish_recovery(
        &mut self,
        complete: bool,
        orphans: alloc::collections::BTreeSet<u64>,
    ) -> Result<()> {
        if complete || !orphans.is_empty() {
            self.transaction(|edit| {
                if complete {
                    edit.fs.complete_frees()?;
                }
                for i in orphans {
                    edit.fs.reap(i)?;
                }
                Ok(())
            })?;
        }
        Ok(())
    }
    /// Access reads without exposing any mutable DiskXfs escape hatch.
    pub fn view(&self) -> Result<&DiskXfs<D>> {
        self.fs.as_ref().ok_or(XfsError::InvalidLogRecord)
    }
    /// After an ambiguous I/O failure, all reads and writes require a remount.
    pub fn is_shutdown(&self) -> bool {
        self.fs.is_none()
    }
    /// Set the byte budget for staged data and metadata. The default is
    /// 64 MiB. The journal must also have room for the metadata transaction.
    pub fn set_staging_limit(&mut self, bytes: usize) {
        self.staging_limit = bytes;
    }
    /// Commit all changes atomically. No home data is overwritten before
    /// commit. Failed edits and preflight errors submit no writes.
    pub fn transaction<T>(&mut self, f: impl FnOnce(&mut Edit<'_, D>) -> Result<T>) -> Result<T> {
        self.transaction_inner(None, f)
    }
    /// Submit with trusted wall-clock seconds since the Unix epoch. Use for
    /// transactions that can start a quota grace period or grow past a soft
    /// limit. A clockless transaction refuses any change requiring the time.
    pub fn transaction_at<T>(
        &mut self,
        unix_seconds: u64,
        f: impl FnOnce(&mut Edit<'_, D>) -> Result<T>,
    ) -> Result<T> {
        self.transaction_inner(Some(unix_seconds), f)
    }
    fn transaction_inner<T>(
        &mut self,
        now: Option<u64>,
        f: impl FnOnce(&mut Edit<'_, D>) -> Result<T>,
    ) -> Result<T> {
        let mut fs = self.fs.take().ok_or(XfsError::InvalidLogRecord)?;
        let backup = (fs.sb, fs.sb_raw, fs.ags.len());
        let build = self.stage(&mut fs, &backup.0, now, f);
        let batch = fs.dev.batch.take();
        match build {
            Ok(value) => {
                if fs.dirty {
                    batch
                        .ok_or(XfsError::InvalidLogRecord)?
                        .finish(&mut fs.dev.inner)?;
                    fs.dirty = false;
                }
                fs.undo.clear();
                self.fs = Some(fs);
                Ok(value)
            }
            Err(err) => {
                fs.sb = backup.0;
                fs.sb_raw = backup.1;
                for (idx, ag) in core::mem::take(&mut fs.undo) {
                    fs.ags[idx] = ag;
                }
                fs.ags.truncate(backup.2);
                fs.dirty = false;
                self.fs = Some(fs);
                Err(err)
            }
        }
    }
    fn stage<T>(
        &self,
        fs: &mut DiskXfs<D>,
        before: &Superblock,
        now: Option<u64>,
        f: impl FnOnce(&mut Edit<'_, D>) -> Result<T>,
    ) -> Result<T> {
        if fs.dev.batch.is_none() {
            fs.dev.batch = Some(fs.dev.begin(fs.sb, &fs.sb_raw, false)?);
        }
        fs.dev.batch.as_mut().unwrap().limit = self.staging_limit;
        fs.dev.batch.as_mut().unwrap().pinned = self.pins.keys().copied().collect();
        let mut edit = Edit { fs, failure: None };
        let value = f(&mut edit)?;
        if let Some(err) = edit.failure {
            return Err(err);
        }
        if fs.dirty {
            fs.apply_quotas(now)?;
            fs.prepare_commit(before)?;
            fs.dev.batch.as_ref().unwrap().check_space()?;
        }
        Ok(value)
    }

    /// Transactions already include a stable commit and checkpoint.
    pub fn sync(&mut self) -> Result<()> {
        let mut fs = self.fs.take().ok_or(XfsError::InvalidLogRecord)?;
        fs.dev.inner.flush()?;
        self.fs = Some(fs);
        Ok(())
    }
    /// Flush the whole synchronous volume, including directory changes.
    pub fn fsync(&mut self, ino: u64) -> Result<()> {
        self.view()?.getattr(ino)?;
        self.sync()
    }
    /// Ensure all acknowledged writes are on disk before releasing the device.
    pub fn unmount(mut self) -> Result<D> {
        for ino in self.pins.keys().copied().collect::<Vec<_>>() {
            self.pins.insert(ino, 1);
            self.close(ino)?;
        }
        self.sync()?;
        Ok(self.fs.take().unwrap().into_device())
    }
}

impl<D: XfsBlockDevice> Edit<'_, D> {
    pub(super) fn run<T>(
        &mut self,
        ino: u64,
        op: impl FnOnce(&mut DiskXfs<D>) -> Result<T>,
    ) -> Result<T> {
        if let Some(err) = self.failure {
            return Err(err);
        }
        let result = self.fs.check_user_inode(ino).and_then(|_| op(self.fs));
        self.failure = result.as_ref().err().copied();
        result
    }
    /// Read staged changes.
    pub fn view(&self) -> &DiskXfs<D> {
        self.fs
    }
    /// Add a regular file.
    pub fn create(&mut self, parent: u64, name: &str, mode: u16) -> Result<u64> {
        self.run(parent, |fs| fs.create(parent, name, mode))
    }
    /// Add a directory.
    pub fn mkdir(&mut self, parent: u64, name: &str, mode: u16) -> Result<u64> {
        self.run(parent, |fs| fs.mkdir(parent, name, mode))
    }
    /// Add an inline symbolic link.
    pub fn symlink(&mut self, parent: u64, name: &str, target: &str) -> Result<u64> {
        self.run(parent, |fs| fs.symlink(parent, name, target))
    }
    /// Write file bytes, preserving previous contents until the commit.
    pub fn write(&mut self, ino: u64, offset: u64, bytes: &[u8]) -> Result<usize> {
        self.run(ino, |fs| fs.write(ino, offset, bytes))
    }
    /// Shrink or extend a regular file.
    pub fn truncate(&mut self, ino: u64, len: u64) -> Result<()> {
        self.run(ino, |fs| fs.truncate(ino, len))
    }
    /// Add an unwritten mapping.
    pub fn fallocate(&mut self, ino: u64, off: u64, len: u64, keep: bool) -> Result<()> {
        self.run(ino, |fs| fs.fallocate(ino, off, len, keep))
    }
    /// Deallocate mappings or zero partial blocks.
    pub fn punch_hole(&mut self, ino: u64, off: u64, len: u64) -> Result<u64> {
        self.run(ino, |fs| fs.punch_hole(ino, off, len))
    }
    /// Set an extended attribute up to 64 KiB.
    pub fn setxattr(&mut self, ino: u64, name: &str, value: &[u8]) -> Result<()> {
        self.run(ino, |fs| fs.setxattr(ino, name, value, false, false))
    }
    /// Remove an extended attribute.
    pub fn removexattr(&mut self, ino: u64, name: &str) -> Result<()> {
        self.run(ino, |fs| fs.removexattr(ino, name))
    }
    /// Remove one name.
    pub fn unlink(&mut self, parent: u64, name: &str) -> Result<()> {
        self.run(parent, |fs| {
            fs.check_user_inode(fs.lookup(parent, name)?)?;
            fs.unlink(parent, name)
        })
    }
    /// Atomically exchange two existing entries, including directories of
    /// different types. All three moves are staged in one transaction. The
    /// scratch name is never part of a committed directory or log record.
    pub fn exchange(&mut self, parent: u64, name: &str, to: u64, other: &str) -> Result<()> {
        self.run(parent, |fs| {
            let (a, b) = fs.exchange_pair(parent, name, to, other)?;
            if a == b {
                return Ok(());
            }
            let temporary = fs.exchange_name(parent)?;
            fs.rename(parent, name, parent, &temporary, true)?;
            fs.rename(to, other, parent, name, true)?;
            fs.rename(parent, &temporary, to, other, true)
        })
    }

    /// Privileged overlay rename. Leave a character device with dev_t 0:0
    /// in place of the old name. The caller must enforce creation privileges.
    pub fn rename_whiteout(
        &mut self,
        parent: u64,
        name: &str,
        to: u64,
        other: &str,
        no_replace: bool,
    ) -> Result<Option<u64>> {
        let same = self.run(parent, |fs| {
            let from = fs.lookup(parent, name)?;
            fs.check_user_inode(to)?;
            match fs.lookup(to, other) {
                Ok(ino) => Ok(ino == from),
                Err(XfsError::NotFound) => Ok(false),
                Err(e) => Err(e),
            }
        })?;
        self.rename(parent, name, to, other, no_replace)?;
        if same {
            return Ok(None);
        }
        self.run(parent, |fs| {
            fs.create_entry(parent, name, FileType::Character, 0, None)
                .map(Some)
        })
    }

    /// Atomically move an entry, optionally replacing the destination.
    pub fn rename(
        &mut self,
        parent: u64,
        name: &str,
        to: u64,
        new_name: &str,
        no_replace: bool,
    ) -> Result<()> {
        self.run(parent, |fs| {
            fs.check_user_inode(to)?;
            fs.check_user_inode(fs.lookup(parent, name)?)?;
            match fs.lookup(to, new_name) {
                Ok(victim) => fs.check_user_inode(victim)?,
                Err(XfsError::NotFound) => (),
                Err(e) => return Err(e),
            }
            fs.rename(parent, name, to, new_name, no_replace)
        })
    }
}

impl RawDinode {
    pub(super) fn whiteout(&self) -> bool {
        self.ftype() == FileType::Character
            && self.format == 0
            && self.size == 0
            && self.nextents == 0
            && self.nblocks == 0
            && self.forkoff == 0
            && self.dfork.get(..4) == Some(&[0; 4])
    }
}

impl<D: XfsBlockDevice> DiskXfs<D> {
    pub(super) fn ongoing(&self) -> bool {
        self.dev.batch.as_ref().is_some_and(|b| b.reusable)
    }
    fn check_profile(&self) -> Result<alloc::collections::BTreeSet<u64>> {
        let mut orphans = alloc::collections::BTreeSet::new();
        self.check_rt_geometry()?;
        self.check_write_geometry()?;
        for ag in &self.ags {
            self.check_write_group(ag, &mut orphans)?;
        }
        self.fsck_invariants()?;
        self.check_user_inode(self.sb.rootino)?;
        Ok(orphans)
    }
    fn check_write_geometry(&self) -> Result<()> {
        let sb = &self.sb;
        if !self.dev.native
            || (sb.blocksize, sb.sectsize, sb.inodesize) != (4096, 512, 512)
            || !self.write_features_supported()
            || self.sb_raw[126] != 0
            || sb.agblocks % 4 != 0
        {
            return Err(XfsError::UnsupportedVersion);
        }
        Ok(())
    }
    fn write_features_supported(&self) -> bool {
        let sb = &self.sb;
        !(sb.features_ro_compat & !15 != 0
            || sb.features_incompat
                & !(XFS_SB_FEAT_INCOMPAT_FTYPE
                    | XFS_SB_FEAT_INCOMPAT_SPINODES
                    | XFS_SB_FEAT_INCOMPAT_BIGTIME
                    | XFS_SB_FEAT_INCOMPAT_NREXT64)
                != 0
            || self.features_log_incompat != 0
            || self.sb_raw[192] != 0
            || read_be_u32(&self.sb_raw, 196) > 1
            || !self.supported_quota_flags())
    }
    fn valid_chunk_shape(&self, r: &InobtRec) -> bool {
        let sparse = self.sb.features_incompat & XFS_SB_FEAT_INCOMPAT_SPINODES != 0;
        if sparse {
            r.startino % 64 == 0
                && matches!(r.holemask, 0 | 0xff | 0xff00)
                && (r.holemask == 0 || read_be_u32(&self.sb_raw, 228) == 4)
                && u32::from(r.count) == r.present().count_ones()
        } else {
            r.holemask == 0 && r.startino % 32 == 0
        }
    }
    fn valid_chunk(&self, r: &InobtRec) -> bool {
        let present = r.present();
        self.valid_chunk_shape(r)
            && r.startino.checked_add(63).is_some()
            && !present & !r.free_bitmap == 0
            && u32::from(r.freecount) == (r.free_bitmap & present).count_ones()
    }
    fn valid_freelist(ag: &AgState) -> bool {
        ag.flfirst < 119
            && ag.fllast < 119
            && (ag.flcount == 0 || (ag.flfirst + ag.flcount - 1) % 119 == ag.fllast)
    }
    fn check_write_group(
        &self,
        ag: &AgState,
        orphans: &mut alloc::collections::BTreeSet<u64>,
    ) -> Result<()> {
        let sb = &self.sb;
        let base = u64::from(ag.seqno) * u64::from(sb.agblocks) * 4096;
        if ag.flcount as usize != ag.fl_blocks.len()
            || !ag.inobt_recs.iter().all(|r| self.valid_chunk(r))
        {
            return Err(XfsError::UnsupportedVersion);
        }
        let agi = self.group_headers(ag, base)?;
        self.collect_orphans(ag, &agi, orphans)?;
        self.check_group_counts(ag, base)
    }

    fn group_headers(&self, ag: &AgState, base: u64) -> Result<[u8; 512]> {
        let mut agi = [0; 512];
        let mut agf = [0; 512];
        let mut agfl = [0; 512];
        self.dev.read_bytes(base + 512, &mut agf)?;
        self.dev.read_bytes(base + 1024, &mut agi)?;
        self.dev.read_bytes(base + 1536, &mut agfl)?;
        if [&agi[296..312], &agf[64..80], &agfl[8..24]]
            .into_iter()
            .any(|id| id != self.meta_uuid)
        {
            return Err(XfsError::InvalidGeometry);
        }
        self.check_group_bounds(ag, base, read_be_u32(&agi, 12), read_be_u32(&agf, 52))?;
        Ok(agi)
    }
    fn check_group_bounds(&self, ag: &AgState, base: u64, len: u32, free: u32) -> Result<()> {
        let sb = &self.sb;
        let remaining = sb
            .dblocks
            .checked_sub(base / 4096)
            .ok_or(XfsError::InvalidGeometry)?;
        if remaining.min(u64::from(sb.agblocks)) != u64::from(ag.length)
            || len != ag.length
            || u64::from(free) != ag.free_tree.free_blocks()
            || !Self::valid_freelist(ag)
        {
            return Err(XfsError::InvalidGeometry);
        }
        Ok(())
    }
    fn collect_orphans(
        &self,
        ag: &AgState,
        agi: &[u8],
        orphans: &mut alloc::collections::BTreeSet<u64>,
    ) -> Result<()> {
        for bucket in 0..64 {
            let mut next = read_be_u32(agi, 40 + 4 * bucket);
            while next != NULLAGINO {
                let ino =
                    (u64::from(ag.seqno) << (self.agblklog + self.inopblog)) | u64::from(next);
                if next as usize % 64 != bucket
                    || next / 8 >= ag.length
                    || !orphans.insert(ino)
                    || orphans.len() > 4096
                {
                    return Err(XfsError::InvalidGeometry);
                }
                next = self.orphan_successor(ino)?;
            }
        }
        Ok(())
    }
    fn orphan_successor(&self, ino: u64) -> Result<u32> {
        self.validate_inode(ino, true)?;
        let di = self.read_inode(ino)?;
        self.check_orphan(&di)?;
        let mut raw = [0; 512];
        self.dev
            .read_bytes(self.ino_to_byte_offset(ino)?, &mut raw)?;
        Ok(read_be_u32(&raw, 96))
    }
    fn check_group_counts(&self, ag: &AgState, base: u64) -> Result<()> {
        let cnt = load_alloc_btree(
            &self.dev,
            base,
            4096,
            ag.cntroot,
            XFS_ABTC_CRC_MAGIC,
            ag.seqno,
            &self.meta_uuid,
        )?;
        if cnt != to_cntbt_order(&free_tree_to_recs(&ag.free_tree)?)
            || ag
                .inobt_recs
                .iter()
                .map(|r| u64::from(r.present().count_ones()))
                .sum::<u64>()
                != u64::from(ag.icount)
            || ag
                .inobt_recs
                .iter()
                .map(|r| u64::from(r.freecount))
                .sum::<u64>()
                != u64::from(ag.ifree)
        {
            return Err(XfsError::ConservationViolation);
        }
        Ok(())
    }
    fn exchange_pair(&self, parent: u64, name: &str, to: u64, other: &str) -> Result<(u64, u64)> {
        validate_name(name)?;
        validate_name(other)?;
        self.check_user_inode(to)?;
        let a = self.lookup(parent, name)?;
        let b = self.lookup(to, other)?;
        self.check_user_inode(a)?;
        self.check_user_inode(b)?;
        Ok((a, b))
    }
    fn exchange_name(&self, parent: u64) -> Result<String> {
        let entries = self.readdir_with_parent(parent)?.1;
        let used = entries
            .iter()
            .map(|e| e.name.as_str())
            .collect::<alloc::collections::BTreeSet<_>>();
        let temporary = (0..=used.len())
            .map(|n| alloc::format!(".exchange-{n:x}"))
            .find(|s| !used.contains(s.as_str()))
            .ok_or(XfsError::NoSpace)?;
        Ok(temporary)
    }
    fn share_extents(&mut self, src: &RawDinode, ino: u64) -> Result<()> {
        let runs = self
            .load_data_extents(src)?
            .into_iter()
            .filter(|e| e.state == ExtentState::Normal)
            .collect::<Vec<_>>();
        let mut clone = self.read_inode(ino)?;
        clone.size = src.size;
        self.rebuild_maps(&mut clone, &runs)?;
        self.write_inode(&clone)?;
        self.mark_shared(src.ino)?;
        self.mark_shared(ino)?;
        Ok(())
    }
    fn mark_shared(&mut self, i: u64) -> Result<()> {
        let off = self.ino_to_byte_offset(i)?;
        let mut raw = [0; 512];
        self.dev.read_bytes(off, &mut raw)?;
        raw[127] |= 2;
        xfs_write_crc(&mut raw, XFS_DINODE_CRC_OFFSET);
        self.dev.write_bytes(off, &raw)?;
        Ok(())
    }
    fn link_source(&self, ino: u64) -> Result<RawDinode> {
        let file = self.read_inode(ino)?;
        if file.ftype() == FileType::Directory || file.nlink == 0 {
            return Err(XfsError::InvalidFileType);
        }
        if file.nlink >= i32::MAX as u32 {
            return Err(XfsError::NoSpace);
        }
        Ok(file)
    }
    fn check_user_inode(&self, ino: u64) -> Result<()> {
        self.validate_inode(ino, self.pinned(ino))?;
        if self.pinned(ino) {
            let di = self.read_inode(ino)?;
            if di.ftype() == FileType::Directory && di.nlink == 0 {
                return Err(XfsError::NotFound);
            }
        }
        Ok(())
    }
    fn check_allocated(&self, ino: u64) -> Result<()> {
        if self.is_internal_inode(ino) {
            return Err(XfsError::InvalidFileType);
        }
        let ag = &self.ags[self.ino_to_ag(ino)?];
        let rel = (ino & ((1u64 << (self.agblklog + self.inopblog)) - 1)) as u32;
        if !ag.inobt_recs.iter().any(|r| {
            rel >= r.startino
                && rel - r.startino < 64
                && r.free_bitmap & (1 << (rel - r.startino)) == 0
        }) {
            return Err(XfsError::NotFound);
        }
        Ok(())
    }
    fn valid_inode_type(di: &RawDinode) -> bool {
        let regular = matches!(di.mode & 0o170000, 0o040000 | 0o100000 | 0o120000);
        (regular || di.whiteout()) && (di.ftype() != FileType::Symlink || di.format == 1)
    }
    fn valid_attr_fork(di: &RawDinode) -> bool {
        di.forkoff == 0 || di.aformat == 1 || (di.aformat == 2 && di.anextents <= 1)
    }
    pub(super) fn validate_inode(&self, ino: u64, orphan: bool) -> Result<()> {
        self.check_allocated(ino)?;
        let di = self.read_inode(ino)?;
        if di.anextents != 0 {
            self.read_attrs(&di)?;
        }
        Self::validate_write_layout(&di, orphan)
    }
    fn validate_write_layout(di: &RawDinode, orphan: bool) -> Result<()> {
        if di.realtime
            || (di.nlink == 0 && !orphan)
            || !Self::valid_inode_type(di)
            || !Self::valid_attr_fork(di)
        {
            return Err(XfsError::UnsupportedVersion);
        }
        Ok(())
    }
}

impl<D: XfsBlockDevice> DiskXfs<D> {
    // Keep old file blocks allocated until the end of the transaction. Data
    // writes can then precede the log commit without destroying the old file.
    pub(super) fn overwrite(
        &mut self,
        exts: &mut Vec<Extent>,
        lblk: u64,
        phys: u64,
        inner: usize,
        data: &[u8],
    ) -> Result<()> {
        let bs = u64::from(self.sb.blocksize);
        let old = fsbno_to_byte(phys, self.agblklog, self.sb.agblocks, bs)?;
        if !self.ongoing()
            || (!self.shared_enabled() && self.dev.batch.as_ref().is_some_and(|b| b.has_data(old)))
        {
            return self.dev.write_data(old + inner as u64, data);
        }
        let (new, _) = self.alloc_blocks_any_ag((phys >> self.agblklog) as usize, 1)?;
        self.copy_block(old, new, inner, data)?;
        let (mut kept, _) = split_remove_logical_range(exts, lblk, lblk + 1);
        insert_or_merge_extent(
            &mut kept,
            Extent {
                state: ExtentState::Normal,
                start_off: lblk,
                start_block: new,
                block_count: 1,
            },
        )?;
        *exts = kept;
        self.free_blocks_fsbno(phys, 1)
    }

    fn copy_block(&mut self, old: u64, new: u64, inner: usize, data: &[u8]) -> Result<()> {
        let bs = u64::from(self.sb.blocksize);
        let mut block = alloc::vec![0;bs as usize];
        if data.len() != block.len() {
            self.dev.read_bytes(old, &mut block)?;
        }
        block[inner..inner + data.len()].copy_from_slice(data);
        self.dev.write_data(
            fsbno_to_byte(new, self.agblklog, self.sb.agblocks, bs)?,
            &block,
        )?;
        Ok(())
    }

    fn init_chunk(&mut self, fsb: u64) -> Result<()> {
        let off = fsbno_to_byte(fsb, self.agblklog, self.sb.agblocks, 4096)?;
        for i in 0..64u64 {
            let mut raw = [0; 512];
            raw[..2].copy_from_slice(b"IN");
            raw[4] = 3;
            raw[96..100].fill(255);
            raw[152..160].copy_from_slice(&(fsb * 8 + i).to_be_bytes());
            raw[160..176].copy_from_slice(&self.meta_uuid);
            xfs_write_crc(&mut raw, XFS_DINODE_CRC_OFFSET);
            self.dev.write_bytes(off + i * 512, &raw)?;
        }
        Ok(())
    }

    /// Initialize two complete 16 KiB inode clusters in logged buffers. A
    /// free v3 inode also needs its owner, UUID, unlinked terminator and CRC.
    pub(super) fn new_chunk(&mut self, preferred: usize) -> Result<(u64, usize)> {
        for step in 0..self.ags.len() {
            let idx = (preferred + step) % self.ags.len();
            let runs = self.ags[idx].free_tree.runs();
            let Some(&(start, _)) = runs
                .iter()
                .find(|&&(s, n)| n >= 8 + s.next_multiple_of(8) - s)
            else {
                continue;
            };
            let aligned = start.next_multiple_of(8);
            let mut free = FreeExtentTree::new(0, 0);
            for &(s, n) in runs {
                if s != start {
                    free.free(s, n)?;
                } else {
                    free.free(s, aligned - s)?;
                    free.free(aligned + 8, s + n - aligned - 8)?;
                }
            }
            self.touch_ag(idx);
            self.ags[idx].free_tree = free;
            self.sb.fdblocks = self
                .sb
                .fdblocks
                .checked_sub(8)
                .ok_or(XfsError::ConservationViolation)?;
            let fsb = ((idx as u64) << self.agblklog) | aligned;
            self.init_chunk(fsb)?;
            return Ok((fsb, idx));
        }
        Err(XfsError::NoSpace)
    }
}

impl<D: XfsBlockDevice> RootVolume<D> {
    /// Hold a regular file or directory for one open description, even after unlink.
    pub fn pin(&mut self, ino: u64) -> Result<()> {
        let fs = self.view()?;
        fs.check_user_inode(ino)?;
        if !matches!(
            fs.getattr(ino)?.ftype,
            FileType::Regular | FileType::Directory
        ) {
            return Err(XfsError::InvalidFileType);
        }
        let count = self.pins.entry(ino).or_default();
        *count = count.checked_add(1).ok_or(XfsError::Overflow)?;
        Ok(())
    }
    /// Drop an open description. Last close of an orphan reclaims it in a
    /// transaction together with the AGI unlinked-list update.
    pub fn close(&mut self, ino: u64) -> Result<()> {
        let count = self.pins.get_mut(&ino).ok_or(XfsError::NotFound)?;
        if *count > 1 {
            *count -= 1;
            return Ok(());
        }
        if self.view()?.getattr(ino)?.nlink == 0 {
            self.transaction(|e| {
                e.fs.dev.batch.as_mut().unwrap().pinned.remove(&ino);
                e.fs.reap(ino)
            })?;
        }
        self.pins.remove(&ino);
        Ok(())
    }
}
impl<D: XfsBlockDevice> DiskXfs<D> {
    fn check_orphan(&self, di: &RawDinode) -> Result<()> {
        if di.nlink != 0 {
            return Err(XfsError::InvalidGeometry);
        }
        match di.ftype() {
            FileType::Regular => Ok(()),
            FileType::Directory
                if di.ino != self.sb.rootino && self.read_dir_entries(di)?.1.is_empty() =>
            {
                Ok(())
            }
            _ => Err(XfsError::UnsupportedVersion),
        }
    }

    fn reap(&mut self, ino: u64) -> Result<()> {
        let di = self.read_inode(ino)?;
        self.check_orphan(&di)?;
        self.release_unlinked(&di)?;
        self.log_txn(ino, b"close")
    }
    pub(super) fn pinned(&self, ino: u64) -> bool {
        self.dev
            .batch
            .as_ref()
            .is_some_and(|b| b.pinned.contains(&ino))
    }
    // Rebuild all 64 buckets from the live pin set. Startup has already
    // validated and reclaimed orphaned inodes from the previous mount.
    pub(super) fn link_orphans(&mut self, agno: usize, agi: &mut [u8]) -> Result<()> {
        let pins = self.dev.batch.as_ref().unwrap().pinned.clone();
        let mask = (1u64 << (self.agblklog + self.inopblog)) - 1;
        for ino in pins {
            if self.ino_to_ag(ino)? != agno || self.read_inode(ino)?.nlink != 0 {
                continue;
            }
            let agino = (ino & mask) as u32;
            let head = 40 + (agino as usize % 64) * 4;
            let off = self.ino_to_byte_offset(ino)?;
            let mut raw = [0; 512];
            self.dev.read_bytes(off, &mut raw)?;
            raw[96..100].copy_from_slice(&agi[head..head + 4]);
            xfs_write_crc(&mut raw, XFS_DINODE_CRC_OFFSET);
            self.dev.write_bytes(off, &raw)?;
            agi[head..head + 4].copy_from_slice(&agino.to_be_bytes());
        }
        Ok(())
    }
}

impl<D: XfsBlockDevice> RootVolume<D> {
    /// Extend the last AG and/or add whole AGs on a pre-expanded device.
    /// New metadata beyond the old EOF is flushed before the geometry commit.
    /// The caller must own the entire additional range.
    pub fn grow(&mut self, blocks: u64) -> Result<()> {
        self.transaction(|edit| {
            let fs = &mut edit.fs;
            let width = u64::from(fs.sb.agblocks);
            let count = fs.growth_size(blocks, width)?;
            fs.complete_last_group(width)?;
            for seqno in fs.sb.agcount..count {
                fs.append_group(seqno, width)?;
            }
            fs.sb.agcount = count;
            fs.sb.dblocks = blocks;
            fs.dirty = true;
            Ok(())
        })
    }

    /// On an offline copy, repair summary counters, secondary superblock CRCs,
    /// and damaged single-leaf cntbt/finobt indexes. Requires a clean log,
    /// valid primary, bnobt and inobt. Full verification precedes submission.
    pub fn repair_counters(dev: D) -> Result<D> {
        let mut fs = DiskXfs::mount(dev)?;
        fs.stage_repair()?;
        if !fs.check_profile()?.is_empty() {
            return Err(XfsError::UnsupportedVersion);
        }
        fs.dev.inner.flush()?;
        fs.dev.batch.take().unwrap().finish(&mut fs.dev.inner)?;
        Ok(fs.into_device())
    }
}

impl<D: XfsBlockDevice> Edit<'_, D> {
    /// Clone written data extents into a new regular file, sharing storage
    /// until either side changes. Names, permissions and attributes are separate.
    pub fn reflink(&mut self, source: u64, parent: u64, name: &str, mode: u16) -> Result<u64> {
        self.run(source, |fs| {
            if !fs.shared_enabled() {
                return Err(XfsError::UnsupportedVersion);
            }
            fs.check_user_inode(parent)?;
            let src = fs.regular_inode(source)?;
            let ino = fs.create(parent, name, mode)?;
            fs.share_extents(&src, ino)?;
            Ok(ino)
        })
    }
}

impl<D: XfsBlockDevice> Edit<'_, D> {
    /// Link a regular file or symlink into another directory on this volume.
    pub fn link(&mut self, ino: u64, parent: u64, name: &str) -> Result<()> {
        self.run(ino, |fs| {
            validate_name(name)?;
            fs.check_user_inode(parent)?;
            let mut file = fs.link_source(ino)?;
            let mut dir = fs.vacant_directory(parent, name)?;
            dir.inode.check_project(&file)?;
            dir.insert(ino, file.ftype(), name);
            file.nlink += 1;
            fs.save_directory(dir)?;
            fs.write_inode(&file)?;
            fs.log_txn(ino, b"link")
        })
    }

    fn update_times(
        raw: &mut [u8],
        big: bool,
        convert: bool,
        times: [Option<(i64, u32)>; 3],
    ) -> Result<()> {
        let [access, modify, change] = times;
        for (p, time) in [(32, access), (40, modify), (48, change), (144, None)] {
            let (s, ns) = match time {
                Some(v) => v,
                None if convert => (
                    i64::from(read_be_u32(raw, p) as i32),
                    read_be_u32(raw, p + 4),
                ),
                None => continue,
            };
            Self::put_time(raw, p, s, ns, big || convert)?;
        }
        Ok(())
    }
    fn put_time(raw: &mut [u8], p: usize, s: i64, ns: u32, big: bool) -> Result<()> {
        if ns >= 1_000_000_000 {
            return Err(XfsError::InvalidGeometry);
        }
        if big {
            let v = (i128::from(s) + (1i128 << 31)) * 1_000_000_000 + i128::from(ns);
            let v = u64::try_from(v).map_err(|_| XfsError::Overflow)?;
            raw[p..p + 8].copy_from_slice(&v.to_be_bytes());
        } else {
            let s = i32::try_from(s).map_err(|_| XfsError::Overflow)?;
            raw[p..p + 4].copy_from_slice(&s.to_be_bytes());
            raw[p + 4..p + 8].copy_from_slice(&ns.to_be_bytes());
        }
        Ok(())
    }
    /// Set timestamps supplied by the VFS as (Unix seconds, nanoseconds).
    /// Omitted timestamps keep their old values. Allows import with exact
    /// timestamps without requiring a clock inside a no_std storage library.
    pub fn set_times(
        &mut self,
        ino: u64,
        access: Option<(i64, u32)>,
        modify: Option<(i64, u32)>,
        change: Option<(i64, u32)>,
    ) -> Result<()> {
        self.run(ino, |fs| {
            let off = fs.ino_to_byte_offset(ino)?;
            let mut raw = [0; 512];
            fs.dev.read_bytes(off, &mut raw)?;
            let big = read_be_u64(&raw, 120) & 8 != 0;
            let convert = !big && fs.sb.features_incompat & XFS_SB_FEAT_INCOMPAT_BIGTIME != 0;
            Self::update_times(&mut raw, big, convert, [access, modify, change])?;
            if convert {
                raw[127] |= 8;
            }
            xfs_write_crc(&mut raw, XFS_DINODE_CRC_OFFSET);
            fs.dev.write_bytes(off, &raw)?;
            fs.log_txn(ino, b"times")
        })
    }
}

impl<D: XfsBlockDevice> RootVolume<D> {
    /// Return empty 16 KiB inode clusters to the free-space trees on
    /// spinodes volumes. Keep at least one cluster in each chunk.
    /// Returns the number of clusters reclaimed.
    pub fn trim_inode_clusters(&mut self) -> Result<usize> {
        self.transaction(|edit| {
            let fs = &mut edit.fs;
            if fs.sb.features_incompat & XFS_SB_FEAT_INCOMPAT_SPINODES == 0
                || read_be_u32(&fs.sb_raw, 228) != 4
            {
                return Err(XfsError::UnsupportedVersion);
            }
            let mut freed = Vec::new();
            for idx in 0..fs.ags.len() {
                fs.touch_ag(idx);
                fs.trim_group(idx, &mut freed)?;
            }
            for &block in &freed {
                fs.free_blocks_fsbno(block, 4)?;
            }
            fs.dirty = !freed.is_empty();
            Ok(freed.len())
        })
    }
}

impl<D: XfsBlockDevice> DiskXfs<D> {
    // Keep an undo entry on the first change, not a deep copy of every
    // allocation and inode tree for every transaction.
    pub(super) fn touch_ag(&mut self, idx: usize) {
        if self.ongoing() {
            self.undo
                .entry(idx)
                .or_insert_with(|| self.ags[idx].clone());
        }
    }

    fn growth_size(&self, blocks: u64, width: u64) -> Result<u32> {
        let old = self.sb.dblocks;

        if blocks <= old
            || blocks > self.dev.size_bytes() / 4096
            || !blocks.is_multiple_of(width)
            || blocks / width > u64::from(u32::MAX - 1)
        {
            return Err(XfsError::InvalidGeometry);
        }
        let count = (blocks / width) as u32;
        if count - self.sb.agcount > 128 {
            return Err(XfsError::NoSpace);
        }
        Ok(count)
    }
    fn complete_last_group(&mut self, width: u64) -> Result<()> {
        self.touch_ag(
            self.ags
                .len()
                .checked_sub(1)
                .ok_or(XfsError::InvalidGeometry)?,
        );
        let last = self.ags.last_mut().ok_or(XfsError::InvalidGeometry)?;
        if last.length < self.sb.agblocks {
            let extra = width - u64::from(last.length);
            last.free_tree.free(u64::from(last.length), extra)?;
            last.length = self.sb.agblocks;
            self.sb.fdblocks += extra;
        }
        Ok(())
    }
    fn append_group(&mut self, seqno: u32, width: u64) -> Result<()> {
        let map_root = 4 + u32::from(self.has_finobt);
        let ref_root = map_root + u32::from(self.rmap_enabled());
        let first = ref_root + u32::from(self.shared_enabled());
        if width <= u64::from(first + 4) {
            return Err(XfsError::InvalidGeometry);
        }
        if self.rmap_enabled() || self.shared_enabled() {
            let mut agf = [0; 512];
            if self.rmap_enabled() {
                agf[24..28].copy_from_slice(&map_root.to_be_bytes());
            }
            if self.shared_enabled() {
                agf[88..92].copy_from_slice(&ref_root.to_be_bytes());
            }
            self.dev
                .write_bytes(u64::from(seqno) * width * 4096 + 512, &agf)?;
        }
        self.ags.push(AgState {
            seqno,
            length: self.sb.agblocks,
            bnoroot: 1,
            cntroot: 2,
            bnolevel: 1,
            cntlevel: 1,
            flfirst: 1,
            fllast: 4,
            flcount: 4,
            fl_blocks: (first..first + 4).collect(),
            free_tree: FreeExtentTree::new(u64::from(first + 4), width - u64::from(first + 4)),
            inobt_root: 3,
            inobt_level: 1,
            finobt_root: if self.has_finobt { 4 } else { 0 },
            finobt_level: u32::from(self.has_finobt),
            inobt_recs: Vec::new(),
            icount: 0,
            ifree: 0,
            newino: NULLAGINO,
            dirino: NULLAGINO,
            btreeblks: 0,
        });
        self.sb.fdblocks += width - u64::from(first);
        Ok(())
    }
    fn stage_repair(&mut self) -> Result<()> {
        self.sb.icount = self.ags.iter().map(|a| u64::from(a.icount)).sum();
        self.sb.ifree = self.ags.iter().map(|a| u64::from(a.ifree)).sum();
        self.sb.fdblocks = self
            .ags
            .iter()
            .map(|a| a.free_tree.free_blocks() + u64::from(a.flcount) + u64::from(a.btreeblks))
            .sum();
        if (self.sb.blocksize, self.sb.sectsize) != (4096, 512) {
            return Err(XfsError::UnsupportedVersion);
        }
        self.dev.batch = Some(self.dev.begin(self.sb, &self.sb_raw, false)?);
        self.persist_superblocks()?;
        self.repair_secondaries()?;
        self.stage_index_repairs()?;
        Ok(())
    }
    fn repair_secondaries(&mut self) -> Result<()> {
        // Never replace a foreign secondary. A damaged checksum with
        // matching UUID, AG geometry and log location can be reconstructed
        // from the verified primary. All writes remain staged until checked.
        for ag in self.ags.iter().skip(1) {
            let address = u64::from(ag.seqno) * u64::from(self.sb.agblocks) * 4096;
            let mut raw = [0; 512];
            self.dev.read_bytes(address, &mut raw)?;
            let fields = [0..16, 32..56, 84..92, 96..100, 102..108];
            if fields.into_iter().any(|r| raw[r.clone()] != self.sb_raw[r]) {
                return Err(XfsError::InvalidGeometry);
            }
            if !xfs_check_crc(&raw, XFS_SB_CRC_OFFSET) {
                self.dev.write_bytes(address, &self.sb_raw)?;
            }
        }
        Ok(())
    }
    fn unused_half(rec: &InobtRec) -> Option<u64> {
        if rec.holemask != 0 {
            None
        } else if rec.free_bitmap >> 32 == u64::from(u32::MAX) {
            Some(1)
        } else if rec.free_bitmap as u32 == u32::MAX {
            Some(0)
        } else {
            None
        }
    }
    fn trim_group(&mut self, idx: usize, freed: &mut Vec<u64>) -> Result<()> {
        let ag = &mut self.ags[idx];
        for rec in &mut ag.inobt_recs {
            let Some(half) = Self::unused_half(rec) else {
                continue;
            };
            rec.holemask = 0xff << (8 * half);
            rec.count = 32;
            rec.freecount = rec
                .freecount
                .checked_sub(32)
                .ok_or(XfsError::InvalidGeometry)?;
            ag.icount = ag.icount.checked_sub(32).ok_or(XfsError::InvalidGeometry)?;
            ag.ifree = ag.ifree.checked_sub(32).ok_or(XfsError::InvalidGeometry)?;
            self.sb.icount = self
                .sb
                .icount
                .checked_sub(32)
                .ok_or(XfsError::InvalidGeometry)?;
            self.sb.ifree = self
                .sb
                .ifree
                .checked_sub(32)
                .ok_or(XfsError::InvalidGeometry)?;
            freed.push(
                (u64::from(ag.seqno) << self.agblklog) + u64::from(rec.startino / 8) + 4 * half,
            );
        }
        Ok(())
    }
    fn prepare_commit(&mut self, old: &Superblock) -> Result<()> {
        let owners = self.release_unowned()?;
        let shared = owners.is_some();
        let growth = self.sb.dblocks > old.dblocks;
        self.write_changed_groups(owners.as_ref(), growth)?;
        if shared || growth || self.dev.inner.realtime().is_some() {
            self.fsck_invariants()?;
        } else {
            self.check_changed_groups(old)?;
        }
        if growth {
            self.dev
                .batch
                .as_mut()
                .unwrap()
                .prepare_growth(old.dblocks * 4096);
        }
        Ok(())
    }

    fn release_unowned(&mut self) -> Result<Option<owners::Owners>> {
        let released = core::mem::take(&mut self.dev.batch.as_mut().unwrap().freed);
        let shared = self.shared_enabled() || self.rmap_enabled();
        let owners = shared.then(|| self.ownership()).transpose()?;
        let released = match &owners {
            Some(o) => o.released(released)?,
            None => released,
        };
        for (start, n) in released {
            self.release_blocks(start, n)?;
        }
        Ok(owners)
    }
    fn write_changed_groups(
        &mut self,
        owners: Option<&owners::Owners>,
        growth: bool,
    ) -> Result<()> {
        // A reflink can change every reference count without allocating a
        // new data block. Include all ownership trees for those profiles.
        let groups: Vec<_> = if owners.is_some() || growth {
            (0..self.ags.len()).collect()
        } else {
            self.undo.keys().copied().collect()
        };
        for idx in groups {
            self.touch_ag(idx);
            self.repack_ag(idx, owners)?;
            self.persist_ag(idx)?;
        }
        self.persist_superblocks()?;
        Ok(())
    }
    fn check_changed_groups(&self, old: &Superblock) -> Result<()> {
        let mut counters = [old.fdblocks, old.icount, old.ifree];
        for (&idx, prev) in &self.undo {
            let ag = &self.ags[idx];
            let counts = |a: &AgState| {
                [
                    a.free_tree.free_blocks() + u64::from(a.flcount) + u64::from(a.btreeblks),
                    u64::from(a.icount),
                    u64::from(a.ifree),
                ]
            };
            for ((total, prior), current) in counters.iter_mut().zip(counts(prev)).zip(counts(ag)) {
                *total = total
                    .checked_sub(prior)
                    .and_then(|v| v.checked_add(current))
                    .ok_or(XfsError::ConservationViolation)?;
            }
            self.validate_allocation(idx)?;
        }
        if counters != [self.sb.fdblocks, self.sb.icount, self.sb.ifree] {
            return Err(XfsError::ConservationViolation);
        }
        Ok(())
    }
    fn check_reserved_blocks(&self, ag: &AgState) -> Result<()> {
        let mut reserved = self.metadata_blocks(ag)?;
        reserved.extend(ag.fl_blocks.iter().copied());
        let runs = ag.free_tree.runs();
        for &(start, n) in runs {
            if start == 0
                || start + n > u64::from(ag.length)
                || reserved
                    .range(start as u32..(start + n) as u32)
                    .next()
                    .is_some()
            {
                return Err(XfsError::ExtentOverlap);
            }
            let fsb = (u64::from(ag.seqno) << self.agblklog) + start;
            if self.logstart != 0
                && crate::extent::ranges_overlap(
                    fsb,
                    n,
                    self.logstart,
                    u64::from(self.sb.logblocks),
                )
            {
                return Err(XfsError::ExtentOverlap);
            }
        }
        Ok(())
    }
    fn validate_allocation(&self, idx: usize) -> Result<()> {
        let ag = &self.ags[idx];
        let base = u64::from(ag.seqno) * u64::from(self.sb.agblocks) * 4096;
        self.check_reserved_blocks(ag)?;
        let reload = |root, magic| {
            load_alloc_btree(
                &self.dev,
                base,
                4096,
                root,
                magic,
                ag.seqno,
                &self.meta_uuid,
            )
        };
        let recs = free_tree_to_recs(&ag.free_tree)?;
        if reload(ag.bnoroot, XFS_ABTB_CRC_MAGIC)? != recs
            || reload(ag.cntroot, XFS_ABTC_CRC_MAGIC)? != to_cntbt_order(&recs)
        {
            return Err(XfsError::ConservationViolation);
        }
        Ok(())
    }
}

impl<D: XfsBlockDevice> DiskXfs<D> {
    fn rebuilt_leaf(&self, ag: &AgState, offset: u64, magic: u32) -> Result<Vec<u8>> {
        if magic == XFS_ABTC_CRC_MAGIC {
            let free = to_cntbt_order(&free_tree_to_recs(&ag.free_tree)?);
            encode_alloc_btree_leaf(
                4096,
                magic,
                offset / 512,
                0,
                self.meta_uuid,
                ag.seqno,
                &free,
            )
        } else {
            let free: Vec<_> = ag
                .inobt_recs
                .iter()
                .copied()
                .filter(|r| r.freecount > 0)
                .collect();
            encode_inobt_leaf(
                4096,
                magic,
                offset / 512,
                0,
                self.meta_uuid,
                ag.seqno,
                &free,
            )
        }
    }
    fn leaf_needs_repair(raw: &[u8], expected: &[u8], magic: u32) -> Result<bool> {
        if raw[..6] != expected[..6]
            || raw[8..24] != expected[8..24]
            || raw[32..52] != expected[32..52]
        {
            return Err(XfsError::InvalidGeometry);
        }
        if xfs_check_crc(raw, crate::btree::XFS_BTREE_SBLOCK_CRC_OFFSET) {
            let width = if magic == XFS_ABTC_CRC_MAGIC { 8 } else { 16 };
            let end = 56 + usize::from(read_be_u16(expected, 6)) * width;
            if raw[6..8] != expected[6..8] || raw[56..end] != expected[56..end] {
                return Err(XfsError::ConservationViolation);
            }
            return Ok(false);
        }
        Ok(true)
    }
    fn index_repair(
        &self,
        ag: &AgState,
        base: u64,
        root: u32,
        magic: u32,
    ) -> Result<Option<(u64, Vec<u8>)>> {
        if root == 0 || root >= ag.length {
            return Err(XfsError::InvalidGeometry);
        }
        let offset = base + u64::from(root) * 4096;
        let mut raw = [0; 4096];
        self.dev.read_bytes(offset, &mut raw)?;
        let expected = self.rebuilt_leaf(ag, offset, magic)?;
        Ok(Self::leaf_needs_repair(&raw, &expected, magic)?.then_some((offset, expected)))
    }

    // Rebuild only redundant leaf roots. The original owner, UUID, block
    // address, level and sibling pointers have to identify the target. An
    // intact checksum with contradictory contents needs manual arbitration.
    fn stage_index_repairs(&mut self) -> Result<()> {
        for ag in &self.ags {
            let base = u64::from(ag.seqno) * u64::from(self.sb.agblocks) * 4096;
            for (root, height, magic) in [
                (ag.cntroot, ag.cntlevel, XFS_ABTC_CRC_MAGIC),
                (ag.finobt_root, ag.finobt_level, XFS_FIBT_CRC_MAGIC),
            ] {
                if height != 1 || (magic == XFS_FIBT_CRC_MAGIC && !self.has_finobt) {
                    continue;
                }
                if let Some((offset, expected)) = self.index_repair(ag, base, root, magic)? {
                    self.dev.write_bytes(offset, &expected)?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
