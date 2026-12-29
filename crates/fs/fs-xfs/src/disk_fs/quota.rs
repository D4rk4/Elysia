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

// The root record stores durations in seconds. Other dquots hold
// absolute expirations, rounded up to four seconds for bigtime.
fn expiry(now: u64, duration: u32, big: bool) -> Result<u32> {
    let interval = if duration == 0 {
        7 * 86400
    } else {
        u64::from(duration)
    };
    let end = now.checked_add(interval).ok_or(XfsError::Overflow)?;
    if big {
        let ticks = end.div_ceil(4);
        if ticks > 4_074_815_106 {
            return Err(XfsError::Overflow);
        }
        Ok(ticks as u32)
    } else {
        u32::try_from(end).map_err(|_| XfsError::Overflow)
    }
}

fn exceeds_limit(d: &[u8], defaults: &[u8], offset: usize, value: u64) -> bool {
    let limit = match read_be_u64(d, offset) {
        0 => read_be_u64(defaults, offset),
        v => v,
    };
    limit != 0 && value > limit
}

fn enforce_growth(
    hard: bool,
    soft: bool,
    deadline: u32,
    big: bool,
    clock: Option<u64>,
) -> Result<()> {
    if hard {
        return Err(XfsError::NoSpace);
    }
    if soft && deadline != 0 {
        let until = u64::from(deadline) * if big { 4 } else { 1 };
        if clock.ok_or(XfsError::UnsupportedVersion)? > until {
            return Err(XfsError::NoSpace);
        }
    }
    Ok(())
}

fn update_timer(
    d: &mut [u8],
    defaults: &[u8],
    hard: usize,
    timer: usize,
    value: u64,
    enforce: bool,
    clock: Option<u64>,
) -> Result<()> {
    let over_hard = exceeds_limit(d, defaults, hard, value);
    let over_soft = exceeds_limit(d, defaults, hard + 8, value);
    let big = d[3] & 0x80 != 0;
    let mut deadline = read_be_u32(d, timer);
    if enforce {
        enforce_growth(over_hard, over_soft, deadline, big, clock)?;
    }
    if !over_soft && !over_hard {
        deadline = 0;
    } else if deadline == 0 {
        deadline = expiry(
            clock.ok_or(XfsError::UnsupportedVersion)?,
            read_be_u32(defaults, timer),
            big,
        )?;
    }
    d[timer..timer + 4].copy_from_slice(&deadline.to_be_bytes());
    Ok(())
}

fn charge(
    d: &mut [u8],
    defaults: &[u8],
    id: u32,
    enforce: bool,
    delta: (Counts, Counts),
    clock: Option<u64>,
) -> Result<()> {
    let ((blocks, files), (now, inodes)) = delta;
    for (prev, next, count, hard, timer) in [(blocks, now, 40, 8, 60), (files, inodes, 48, 24, 56)]
    {
        let stored = read_be_u64(d, count);
        let value = stored
            .checked_sub(prev)
            .and_then(|v| v.checked_add(next))
            .ok_or(XfsError::ConservationViolation)?;
        if id != 0 && value != stored {
            update_timer(
                d,
                defaults,
                hard,
                timer,
                value,
                enforce && value > stored,
                clock,
            )?;
        }
        d[count..count + 8].copy_from_slice(&value.to_be_bytes());
    }
    d[112..120].fill(0);
    xfs_write_crc(d, 108);
    Ok(())
}

impl RawDinode {
    fn add_usage(&self, flags: u16, usage: &mut Usage) -> Result<()> {
        if self.mode == 0 || self.realtime {
            return Err(XfsError::UnsupportedVersion);
        }
        for (domain, id) in [(USER, self.uid), (GROUP, self.gid), (PROJECT, self.project)] {
            if flags & domain.account != 0 {
                let (blocks, files) = usage.entry((domain, id)).or_default();
                *blocks = blocks.checked_add(self.nblocks).ok_or(XfsError::Overflow)?;
                *files += 1;
            }
        }
        Ok(())
    }

    pub(super) fn check_project(&self, file: &Self) -> Result<()> {
        if self.inherit_project && self.project != file.project {
            return Err(XfsError::CrossProject);
        }
        Ok(())
    }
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
        self.verify_quota_chunk(domain, id, &buf)?;
        Ok((off, buf))
    }

    fn verify_quota_chunk(&self, domain: Domain, id: u32, buf: &[u8]) -> Result<()> {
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
        Ok(())
    }

    fn allocate_chunk(&mut self, domain: Domain, id: u32) -> Result<(u64, Vec<u8>)> {
        let mut inode = self.quota_inode(domain)?;
        let mut exts = self.load_data_extents(&inode)?;
        let bigtime = self.sb.features_incompat & XFS_SB_FEAT_INCOMPAT_BIGTIME != 0;
        let buf = new_chunk(domain, id, self.meta_uuid, bigtime)?;
        let block = self.map_quota_chunk(&mut inode, &mut exts, id)?;
        let off = fsbno_to_byte(block, self.agblklog, self.sb.agblocks, 4096)?;
        Ok((off, buf))
    }

    fn map_quota_chunk(
        &mut self,
        inode: &mut RawDinode,
        exts: &mut Vec<Extent>,
        id: u32,
    ) -> Result<u64> {
        let (block, _) = self.alloc_blocks_any_ag(self.ino_to_ag(inode.ino)?, 1)?;
        insert_or_merge_extent(
            exts,
            Extent {
                state: ExtentState::Normal,
                start_off: u64::from(id / PER_BLOCK),
                start_block: block,
                block_count: 1,
            },
        )?;
        // Classic Linux quota inodes map chunks beyond EOF without growing i_size.
        self.rebuild_maps(inode, exts)?;
        self.write_inode(inode)?;
        Ok(block)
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

    /// Return the inode project number and directory inheritance flag.
    pub fn project(&self, ino: u64) -> Result<(u32, bool)> {
        let di = self.read_inode(ino)?;
        Ok((di.project, di.inherit_project))
    }

    pub(super) fn is_internal_inode(&self, ino: u64) -> bool {
        [
            64,
            72,
            USER.inode_field,
            GROUP.inode_field,
            PROJECT.inode_field,
        ]
        .iter()
        .any(|&field| read_be_u64(&self.sb_raw, field) == ino)
    }

    fn original_inode(&self, ino: u64) -> Result<RawDinode> {
        let mut raw = [0; 512];
        self.dev
            .inner
            .read_bytes(self.ino_to_byte_offset(ino)?, &mut raw)?;
        RawDinode::decode(&raw, ino, &self.meta_uuid)
    }

    // The device still contains the original inode images until commit.
    // Consult the original allocation bitmap too: a new chunk may contain
    // unrelated old bytes, and free+reuse can change the owner in one edit.
    fn quota_delta(&self, flags: u16) -> Result<(Usage, Usage)> {
        let mut old = Usage::new();
        let mut new = Usage::new();
        let batch = self.dev.batch.as_ref().ok_or(XfsError::InvalidLogRecord)?;
        for &ino in &batch.quota_inodes {
            if self.is_internal_inode(ino) {
                continue;
            }
            self.account_inode(ino, flags, &mut old, &mut new)?;
        }
        Ok((old, new))
    }

    fn account_inode(&self, ino: u64, flags: u16, old: &mut Usage, new: &mut Usage) -> Result<()> {
        let idx = self.ino_to_ag(ino)?;
        let rel = (ino & ((1u64 << (self.agblklog + self.inopblog)) - 1)) as u32;
        let current = &self.ags[idx];
        let original = self.undo.get(&idx).unwrap_or(current);
        let allocated = |ag: &AgState| ag.inobt_recs.iter().any(|rec| rec.is_allocated(rel));
        if allocated(original) {
            self.original_inode(ino)?.add_usage(flags, old)?;
        }
        if allocated(current) {
            self.read_inode(ino)?.add_usage(flags, new)?;
        }
        Ok(())
    }

    fn check_project_target(&self, di: &RawDinode, inherit: bool) -> Result<()> {
        if inherit {
            if di.ftype() != FileType::Directory {
                return Err(XfsError::InvalidFileType);
            }
            if !self.read_dir_entries(di)?.1.is_empty() {
                return Err(XfsError::NotEmpty);
            }
        } else if di.ftype() != FileType::Regular || di.nlink != 1 {
            return Err(XfsError::UnsupportedVersion);
        }
        Ok(())
    }

    fn apply_charge(
        &mut self,
        domain: Domain,
        id: u32,
        delta: (Counts, Counts),
        now: Option<u64>,
        defaults: &[u8],
    ) -> Result<()> {
        let (off, mut buf) = match self.quota_chunk(domain, id) {
            Err(XfsError::NotFound) if delta.0 == (0, 0) => self.allocate_chunk(domain, id)?,
            other => other?,
        };
        let pos = record_offset(id);
        let enforce = read_be_u16(&self.sb_raw, 176) & domain.enforce != 0;
        charge(
            &mut buf[pos..pos + DQSIZE],
            defaults,
            id,
            enforce,
            delta,
            now,
        )?;
        self.dev
            .batch
            .as_mut()
            .ok_or(XfsError::InvalidLogRecord)?
            .buffer_types
            .insert(off, domain.log_type);
        self.dev.write_bytes(off, &buf)
    }

    pub(super) fn apply_quotas(&mut self, now: Option<u64>) -> Result<()> {
        let flags = read_be_u16(&self.sb_raw, 176);
        if flags == 0 {
            return Ok(());
        }
        let (mut old, new) = self.quota_delta(flags)?;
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
            self.apply_charge(domain, id, (prev, next), now, &defaults[&domain])?;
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

    /// Move a singly linked regular file to a different project.
    pub fn set_project(&mut self, ino: u64, id: u32) -> Result<()> {
        self.assign_project(ino, id, false)
    }

    /// Assign an empty directory to a project. New subdirectories inherit
    /// the restriction, and links or moves from other projects are rejected.
    pub fn set_project_inheritance(&mut self, dir: u64, id: u32) -> Result<()> {
        self.assign_project(dir, id, true)
    }

    fn assign_project(&mut self, ino: u64, id: u32, inherit: bool) -> Result<()> {
        self.run(ino, |fs| {
            let mut di = fs.read_inode(ino)?;
            if read_be_u16(&fs.sb_raw, 176) & PROJECT.account == 0
                || (id > u16::MAX as u32 && fs.features2 & 0x80 == 0)
            {
                return Err(XfsError::UnsupportedVersion);
            }
            fs.check_project_target(&di, inherit)?;
            di.project = id;
            di.inherit_project = inherit;
            fs.write_inode(&di)?;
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
    fn user_quota_reports_persisted_counts_and_per_user_limits() {
        let device = crate::block_dev::MemBlockDevice::new(128 * 4096);
        let mut fs = DiskXfs::format(device, 4096, 512, 1, 128, 0).unwrap();
        let ino = fs.create(fs.sb.rootino, "users", 0o600).unwrap();
        let mut buf = new_chunk(USER, 29, fs.meta_uuid, false).unwrap();
        let dq = &mut buf[29 * DQSIZE..30 * DQSIZE];
        for (off, value) in [(8, 41u64), (24, 17), (40, 22), (48, 4)] {
            dq[off..off + 8].copy_from_slice(&value.to_be_bytes());
        }
        xfs_write_crc(dq, 108);
        fs.write(ino, 0, &buf).unwrap();
        fs.sb_raw[160..168].copy_from_slice(&ino.to_be_bytes());
        fs.sb_raw[176..178].copy_from_slice(&5u16.to_be_bytes());
        assert_eq!(
            fs.user_quota(29),
            Ok(UserQuota {
                uid: 29,
                blocks: 22,
                inodes: 4,
                block_limit: 41,
                inode_limit: 17,
            })
        );
        assert_eq!(fs.user_quota(30), Err(XfsError::NotFound));
        assert_eq!(fs.group_quota(29), Err(XfsError::UnsupportedVersion));
    }

    #[test]
    fn hard_limits_and_grace_periods() {
        let mut d = [0u8; DQSIZE];
        let mut defaults = [0u8; DQSIZE];
        defaults[8..16].copy_from_slice(&2_u64.to_be_bytes());
        let delta = ((0, 0), (3, 1));
        assert_eq!(
            charge(&mut d, &defaults, 47, true, delta, None),
            Err(XfsError::NoSpace)
        );
        assert!(charge(&mut d, &defaults, 47, false, delta, Some(100)).is_ok());
        assert_eq!(read_be_u64(&d, 40), 3);
        assert_eq!(read_be_u64(&d, 48), 1);
        defaults[15] = 0;
        defaults[23] = 1;
        assert_eq!(
            charge(&mut d, &defaults, 47, true, delta, None),
            Err(XfsError::UnsupportedVersion)
        );
    }

    #[test]
    fn quota_expirations_round_up_and_cannot_be_extended_by_writes() {
        for big in [false, true] {
            for blocks in [true, false] {
                let mut d = [0; DQSIZE];
                let mut defaults = [0; DQSIZE];
                d[3] = if big { 0x81 } else { 1 };
                let (soft, timer) = if blocks { (16, 60) } else { (32, 56) };
                defaults[soft + 7] = 1;
                defaults[timer + 3] = 7;
                let amounts = |n| if blocks { (n, 0) } else { (0, n) };
                let mut change = |delta, clock| {
                    let result =
                        charge(&mut d, &defaults, 91, true, ((0, 0), amounts(delta)), clock);
                    (result, read_be_u32(&d, timer))
                };
                assert_eq!(change(1, None), (Ok(()), 0));
                assert_eq!(change(1, None), (Err(XfsError::UnsupportedVersion), 0));
                let deadline = if big { 27 } else { 107 };
                let end = if big { 108 } else { 107 };
                assert_eq!(change(1, Some(100)), (Ok(()), deadline));
                assert_eq!(change(1, Some(end)), (Ok(()), deadline));
                assert_eq!(change(1, Some(end + 1)), (Err(XfsError::NoSpace), deadline));
                charge(&mut d, &defaults, 91, true, (amounts(2), (0, 0)), None).unwrap();
                assert_eq!(read_be_u32(&d, timer), 0);
                assert!(xfs_check_crc(&d, 108));
            }
        }
        assert_eq!(expiry(1, 0, false), Ok(604801));
        assert_eq!(expiry(u64::MAX, 1, true), Err(XfsError::Overflow));
        assert_eq!(
            expiry(u64::from(u32::MAX), 1, false),
            Err(XfsError::Overflow)
        );
        assert_eq!(expiry(4_074_815_106 * 4, 1, true), Err(XfsError::Overflow));
    }

    #[test]
    fn raw_project_flags_and_directory_constraints() {
        let dev = crate::block_dev::MemBlockDevice::new(256 * 4096);
        let mut fs = DiskXfs::format(dev, 4096, 512, 2, 128, 32).unwrap();
        let root = fs.sb.rootino;
        let outside = fs.create(root, "plain", 0o600).unwrap();
        let top = fs.mkdir(root, "inherited", 0o755).unwrap();
        let mut di = fs.read_inode(top).unwrap();
        di.project = 0x1234_5678;
        di.inherit_project = true;
        fs.write_inode(&di).unwrap();
        let sub = fs.mkdir(top, "sub", 0o755).unwrap();
        let child = fs.create(sub, "file", 0o644).unwrap();
        let link = fs.symlink(sub, "alias", "file").unwrap();
        assert_eq!(fs.project(sub), Ok((di.project, true)));
        for ino in [child, link] {
            assert_eq!(fs.project(ino), Ok((di.project, false)));
        }
        assert_eq!(
            fs.rename(root, "plain", sub, "file", false),
            Err(XfsError::CrossProject)
        );
        assert_eq!(fs.lookup(root, "plain"), Ok(outside));
        assert_eq!(fs.lookup(sub, "file"), Ok(child));
        fs.rename(sub, "file", top, "moved", true).unwrap();
        assert_eq!(fs.project(child), Ok((di.project, false)));
    }
}
