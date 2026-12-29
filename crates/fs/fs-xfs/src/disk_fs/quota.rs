//! Checked v5 quotas. Charge the transaction's net inode and block deltas,
//! including attribute forks and bmap btrees. A missing chunk is initialized
//! in the same journal transaction as the first charge.
use super::*;
type Result<T> = core::result::Result<T, XfsError>;
type Counts = (u64, u64);
type Usage = BTreeMap<(Domain, u32), Counts>;
const DQSIZE: usize = 136;
const PER_BLOCK: u32 = 4096 / DQSIZE as u32;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) struct Domain {
    inode_field: usize,
    account: u16,
    enforce: u16,
    checked: u16,
    tag: u8,
    log_type: u16,
}

// The superblock flags, dquot tags and log buffer types are separate
// namespaces (xfs_log_format.h and xfs_format.h).
const USER: Domain = Domain {
    inode_field: 160,
    account: 1,
    enforce: 2,
    checked: 4,
    tag: 1,
    log_type: 1,
};
const GROUP: Domain = Domain {
    inode_field: 168,
    account: 0x40,
    enforce: 0x80,
    checked: 0x100,
    tag: 4,
    log_type: 3,
};
const PROJECT: Domain = Domain {
    inode_field: 232,
    account: 8,
    enforce: 0x200,
    checked: 0x400,
    tag: 2,
    log_type: 2,
};
const DOMAINS: [Domain; 3] = [USER, GROUP, PROJECT];

fn checked_domains(mut flags: u16) -> bool {
    for d in DOMAINS {
        if flags & d.account != 0 && flags & d.checked != 0 {
            flags &= !(d.account | d.enforce | d.checked);
        }
    }
    flags == 0
}

/// Persisted group or project quota. Zero means no explicit limit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Quota {
    /// Numeric group or project ID.
    pub id: u32,
    /// Allocated filesystem blocks.
    pub blocks: u64,
    /// Number of allocated inodes.
    pub inodes: u64,
    /// Hard limit in filesystem blocks.
    pub block_limit: u64,
    /// Hard limit in inodes.
    pub inode_limit: u64,
}

/// Persisted values, in filesystem blocks and inodes. A zero limit is unset.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserQuota {
    /// Inode owner's numeric user ID.
    pub uid: u32,
    /// Allocated filesystem blocks charged to this user.
    pub blocks: u64,
    /// Number of inodes charged to this user.
    pub inodes: u64,
    /// Hard block limit.
    pub block_limit: u64,
    /// Hard inode limit.
    pub inode_limit: u64,
}

fn new_chunk(domain: Domain, id: u32, uuid: [u8; 16], bigtime: bool) -> Result<Vec<u8>> {
    let first = id - id % PER_BLOCK;
    let mut buf = alloc::vec![0;4096];
    for (i, d) in buf.as_chunks_mut::<DQSIZE>().0.iter_mut().enumerate() {
        let cur = first.checked_add(i as u32).ok_or(XfsError::Overflow)?;
        d[..3].copy_from_slice(b"DQ\x01");
        d[3] = domain.tag | if cur != 0 && bigtime { 0x80 } else { 0 };
        d[4..8].copy_from_slice(&cur.to_be_bytes());
        d[120..136].copy_from_slice(&uuid);
        xfs_write_crc(d, 108);
    }
    Ok(buf)
}

fn record_offset(id: u32) -> usize {
    (id % PER_BLOCK) as usize * DQSIZE
}

// Root stores grace period durations. Other IDs store absolute expiry
// times, which cannot be updated without an independent wall clock.
fn requires_grace(d: &[u8], defaults: &[u8]) -> bool {
    read_be_u64(d, 56) != 0
        || [16, 32]
            .iter()
            .any(|&p| read_be_u64(d, p) != 0 || read_be_u64(defaults, p) != 0)
}

fn charge(
    d: &mut [u8],
    defaults: &[u8],
    id: u32,
    enforce: bool,
    delta: (Counts, Counts),
) -> Result<()> {
    let ((blocks, files), (now, inodes)) = delta;
    if id != 0 && requires_grace(d, defaults) {
        return Err(XfsError::UnsupportedVersion);
    }
    for (prev, next, count, hard) in [(blocks, now, 40, 8), (files, inodes, 48, 24)] {
        let stored = read_be_u64(d, count);
        let value = stored
            .checked_sub(prev)
            .and_then(|v| v.checked_add(next))
            .ok_or(XfsError::ConservationViolation)?;
        let limit = match read_be_u64(d, hard) {
            0 => read_be_u64(defaults, hard),
            v => v,
        };
        if id != 0 && enforce && limit != 0 && value > limit && value > stored {
            return Err(XfsError::NoSpace);
        }
        d[count..count + 8].copy_from_slice(&value.to_be_bytes());
    }
    d[112..120].fill(0);
    xfs_write_crc(d, 108);
    Ok(())
}

impl<D: XfsBlockDevice> DiskXfs<D> {
    pub(super) fn supported_quota_flags(&self) -> bool {
        checked_domains(read_be_u16(&self.sb_raw, 176))
    }

    fn quota_inode(&self, domain: Domain) -> Result<RawDinode> {
        if read_be_u16(&self.sb_raw, 176) & domain.account == 0 || self.sb.blocksize != 4096 {
            return Err(XfsError::UnsupportedVersion);
        }
        let inode = self.read_inode(read_be_u64(&self.sb_raw, domain.inode_field))?;
        if inode.realtime
            || inode.shared
            || !matches!(inode.format, 2 | 3)
            || inode.ftype() != FileType::Regular
        {
            return Err(XfsError::UnsupportedVersion);
        }
        Ok(inode)
    }

    fn quota_chunk(&self, domain: Domain, id: u32) -> Result<(u64, Vec<u8>)> {
        let inode = self.quota_inode(domain)?;
        let logical = u64::from(id / PER_BLOCK);
        let block = match find_extent_for_lblk(&self.load_data_extents(&inode)?, logical) {
            Some((b, false)) => b,
            Some((_, true)) => return Err(XfsError::UnsupportedVersion),
            None => return Err(XfsError::NotFound),
        };
        let off = fsbno_to_byte(block, self.agblklog, self.sb.agblocks, 4096)?;
        let mut buf = alloc::vec![0;4096];
        self.dev.read_bytes(off, &mut buf)?;
        let first = id - id % PER_BLOCK;
        for (i, dq) in buf.as_chunks::<DQSIZE>().0.iter().enumerate() {
            if &dq[..3] != b"DQ\x01"
                || dq[3] & 0x7f != domain.tag
                || read_be_u32(dq, 4) != first.checked_add(i as u32).ok_or(XfsError::Overflow)?
                || dq[120..136] != self.meta_uuid
                || !xfs_check_crc(dq, 108)
            {
                return Err(XfsError::InvalidGeometry);
            }
        }
        Ok((off, buf))
    }

    fn allocate_chunk(&mut self, domain: Domain, id: u32) -> Result<(u64, Vec<u8>)> {
        let mut inode = self.quota_inode(domain)?;
        let mut exts = self.load_data_extents(&inode)?;
        let bigtime = self.sb.features_incompat & XFS_SB_FEAT_INCOMPAT_BIGTIME != 0;
        let buf = new_chunk(domain, id, self.meta_uuid, bigtime)?;
        let (block, _) = self.alloc_blocks_any_ag(self.ino_to_ag(inode.ino)?, 1)?;
        insert_or_merge_extent(
            &mut exts,
            Extent {
                state: ExtentState::Normal,
                start_off: u64::from(id / PER_BLOCK),
                start_block: block,
                block_count: 1,
            },
        )?;
        // Classic Linux quota inodes map chunks beyond EOF without growing i_size.
        self.rebuild_maps(&mut inode, &exts)?;
        self.write_inode(&inode)?;
        Ok((
            fsbno_to_byte(block, self.agblklog, self.sb.agblocks, 4096)?,
            buf,
        ))
    }

    fn quota(&self, domain: Domain, id: u32) -> Result<Quota> {
        let (_, buf) = self.quota_chunk(domain, id)?;
        let d = &buf[record_offset(id)..];
        Ok(Quota {
            id,
            blocks: read_be_u64(d, 40),
            inodes: read_be_u64(d, 48),
            block_limit: read_be_u64(d, 8),
            inode_limit: read_be_u64(d, 24),
        })
    }

    /// Read one initialized Linux user dquot.
    pub fn user_quota(&self, uid: u32) -> Result<UserQuota> {
        let q = self.quota(USER, uid)?;
        Ok(UserQuota {
            uid,
            blocks: q.blocks,
            inodes: q.inodes,
            block_limit: q.block_limit,
            inode_limit: q.inode_limit,
        })
    }
    /// Read one initialized Linux group dquot.
    pub fn group_quota(&self, gid: u32) -> Result<Quota> {
        self.quota(GROUP, gid)
    }
    /// Read one initialized Linux project dquot.
    pub fn project_quota(&self, project: u32) -> Result<Quota> {
        self.quota(PROJECT, project)
    }

    fn inode_usage(&self, map: &mut Usage, ino: u64, flags: u16) -> Result<()> {
        if [64, 72, 160, 168, 232]
            .iter()
            .any(|&o| read_be_u64(&self.sb_raw, o) == ino)
        {
            return Ok(());
        }
        let mut raw = [0; 512];
        self.dev
            .read_bytes(self.ino_to_byte_offset(ino)?, &mut raw)?;
        let di = RawDinode::decode(&raw, ino, &self.meta_uuid)?;
        let mut project = 0;
        if flags & PROJECT.account != 0 {
            if read_be_u16(&raw, 90) & (1 << 9) != 0 {
                // Inherited project IDs also constrain links and renames.
                return Err(XfsError::UnsupportedVersion);
            }
            project = u32::from(read_be_u16(&raw, 20)) | (u32::from(read_be_u16(&raw, 22)) << 16);
        }
        for (domain, id) in [(USER, di.uid), (GROUP, di.gid), (PROJECT, project)] {
            if flags & domain.account != 0 {
                let (blocks, files) = map.entry((domain, id)).or_default();
                *blocks = blocks.checked_add(di.nblocks).ok_or(XfsError::Overflow)?;
                *files += 1;
            }
        }
        Ok(())
    }

    pub(super) fn usage(&self) -> Result<Usage> {
        let mut map = Usage::new();
        let flags = read_be_u16(&self.sb_raw, 176);
        if flags == 0 {
            return Ok(map);
        }
        for ag in &self.ags {
            let base = u64::from(ag.seqno) << (self.agblklog + self.inopblog);
            for rec in &ag.inobt_recs {
                for bit in 0..64 {
                    if rec.free_bitmap & (1 << bit) == 0 {
                        self.inode_usage(&mut map, base + u64::from(rec.startino + bit), flags)?;
                    }
                }
            }
        }
        Ok(map)
    }

    fn apply_charge(
        &mut self,
        domain: Domain,
        id: u32,
        prev: Counts,
        next: Counts,
        defaults: &[u8],
    ) -> Result<()> {
        let (off, mut buf) = match self.quota_chunk(domain, id) {
            Err(XfsError::NotFound) if prev == (0, 0) => self.allocate_chunk(domain, id)?,
            other => other?,
        };
        let pos = record_offset(id);
        let enforce = read_be_u16(&self.sb_raw, 176) & domain.enforce != 0;
        charge(
            &mut buf[pos..pos + DQSIZE],
            defaults,
            id,
            enforce,
            (prev, next),
        )?;
        self.dev
            .batch
            .as_mut()
            .ok_or(XfsError::InvalidLogRecord)?
            .buffer_types
            .insert(off, domain.log_type);
        self.dev.write_bytes(off, &buf)
    }

    pub(super) fn apply_quotas(&mut self, mut old: Usage) -> Result<()> {
        if read_be_u16(&self.sb_raw, 176) == 0 {
            return Ok(());
        }
        let new = self.usage()?;
        for key in new.keys() {
            old.entry(*key).or_default();
        }
        let mut defaults = BTreeMap::new();
        for ((domain, id), prev) in old {
            let next = new.get(&(domain, id)).copied().unwrap_or_default();
            if prev == next {
                continue;
            }
            if let alloc::collections::btree_map::Entry::Vacant(slot) = defaults.entry(domain) {
                slot.insert(self.quota_chunk(domain, 0)?.1);
            }
            self.apply_charge(domain, id, prev, next, &defaults[&domain])?;
        }
        Ok(())
    }
}

impl<D: XfsBlockDevice> Edit<'_, D> {
    /// Change ownership or permission bits, charging changes on commit.
    pub fn setattr(
        &mut self,
        ino: u64,
        mode: Option<u16>,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<()> {
        self.run(ino, |fs| fs.setattr(ino, mode, uid, gid))
    }

    /// Move a singly linked regular file to a different project on a
    /// checked project quota volume. Directory inheritance is unsupported.
    pub fn set_project(&mut self, ino: u64, id: u32) -> Result<()> {
        self.run(ino, |fs| {
            let di = fs.read_inode(ino)?;
            if read_be_u16(&fs.sb_raw, 176) & PROJECT.account == 0
                || di.ftype() != FileType::Regular
                || di.nlink != 1
                || (id > u16::MAX as u32 && fs.features2 & 0x80 == 0)
            {
                return Err(XfsError::UnsupportedVersion);
            }
            let off = fs.ino_to_byte_offset(ino)?;
            let mut raw = [0; 512];
            fs.dev.read_bytes(off, &mut raw)?;
            raw[20..22].copy_from_slice(&(id as u16).to_be_bytes());
            raw[22..24].copy_from_slice(&((id >> 16) as u16).to_be_bytes());
            xfs_write_crc(&mut raw, XFS_DINODE_CRC_OFFSET);
            fs.dev.write_bytes(off, &raw)?;
            fs.log_txn(ino, b"project")
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_checked_quota_domains() {
        for flags in [0, 5, 7, 0x140, 0x608, 0x7cf] {
            assert!(checked_domains(flags));
        }
        for flags in [1, 2, 4, 8, 0x1f, 0x7f, 0x200, 0xffff] {
            assert!(!checked_domains(flags));
        }
    }

    #[test]
    fn new_chunks_match_linux_dquot_format() {
        for (domain, tag) in [(USER, 1), (GROUP, 4), (PROJECT, 2)] {
            let uuid = [0x6a; 16];
            let buf = new_chunk(domain, 91, uuid, true).unwrap();
            assert_eq!(buf.len(), 4096);
            for (i, d) in buf.as_chunks::<DQSIZE>().0.iter().enumerate() {
                assert_eq!(&d[..3], b"DQ\x01");
                assert_eq!(d[3], 0x80 | tag);
                assert_eq!(read_be_u32(d, 4), 90 + i as u32);
                assert_eq!(&d[120..], &uuid);
                assert!(xfs_check_crc(d, 108));
            }
            assert_eq!(new_chunk(domain, 0, uuid, true).unwrap()[3], tag);
            assert!(new_chunk(domain, u32::MAX, uuid, false).is_err());
        }
    }

    #[test]
    fn corrupted_neighbor_is_not_a_missing_quota_chunk() {
        let device = crate::block_dev::MemBlockDevice::new(256 * 4096);
        let mut fs = DiskXfs::format(device, 4096, 512, 2, 128, 32).unwrap();
        let ino = fs.create(fs.sb.rootino, "groups", 0o600).unwrap();
        let buf = new_chunk(GROUP, 32, fs.meta_uuid, false).unwrap();
        fs.write(ino, 4096, &buf).unwrap();
        fs.sb_raw[168..176].copy_from_slice(&ino.to_be_bytes());
        fs.sb_raw[176..178].copy_from_slice(&0x140u16.to_be_bytes());
        assert_eq!(fs.group_quota(32).unwrap().id, 32);
        assert_eq!(fs.group_quota(65), Err(XfsError::NotFound));
        fs.write(ino, 4096 + 108, &[0; 4]).unwrap();
        assert_eq!(fs.group_quota(32), Err(XfsError::InvalidGeometry));
    }

    #[test]
    fn hard_limits_and_grace_periods() {
        let mut d = [0u8; DQSIZE];
        let mut defaults = [0u8; DQSIZE];
        defaults[8..16].copy_from_slice(&2_u64.to_be_bytes());
        let delta = ((0, 0), (3, 1));
        assert_eq!(
            charge(&mut d, &defaults, 47, true, delta),
            Err(XfsError::NoSpace)
        );
        assert!(charge(&mut d, &defaults, 47, false, delta).is_ok());
        assert_eq!(read_be_u64(&d, 40), 3);
        assert_eq!(read_be_u64(&d, 48), 1);
        defaults[23] = 1;
        assert_eq!(
            charge(&mut d, &defaults, 47, true, delta),
            Err(XfsError::UnsupportedVersion)
        );
    }
}
