//! User quota changes for existing, checked v5 quota records. Compute
//! transaction deltas from inode ownership including fork and btree blocks.
use super::*;
type Result<T> = core::result::Result<T, XfsError>;
type Usage = BTreeMap<u32, (u64, u64)>;
const DQSIZE: usize = 136;
const PER_BLOCK: u32 = 4096 / DQSIZE as u32;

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

impl<D: XfsBlockDevice> DiskXfs<D> {
    fn quota_record(&self, uid: u32) -> Result<(u64, Vec<u8>, usize)> {
        if read_be_u16(&self.sb_raw, 176) & 1 == 0 || self.sb.blocksize != 4096 {
            return Err(XfsError::UnsupportedVersion);
        }
        let inode = self.read_inode(read_be_u64(&self.sb_raw, 160))?;
        let logical = u64::from(uid / PER_BLOCK);
        let Some((block, false)) = find_extent_for_lblk(&self.load_data_extents(&inode)?, logical)
        else {
            return Err(XfsError::NotFound);
        };
        let off = fsbno_to_byte(block, self.agblklog, self.sb.agblocks, 4096)?;
        let mut buf = alloc::vec![0;4096];
        self.dev.read_bytes(off, &mut buf)?;
        let pos = (uid % PER_BLOCK) as usize * DQSIZE;
        let dq = &buf[pos..pos + DQSIZE];
        if &dq[..3] != b"DQ\x01"
            || dq[3] & 7 != 1
            || read_be_u32(dq, 4) != uid
            || dq[120..136] != self.meta_uuid
            || !xfs_check_crc(dq, 108)
        {
            return Err(XfsError::InvalidGeometry);
        }
        Ok((off, buf, pos))
    }
    /// Read one initialized Linux user dquot.
    pub fn user_quota(&self, uid: u32) -> Result<UserQuota> {
        let (_, buf, pos) = self.quota_record(uid)?;
        let d = &buf[pos..];
        Ok(UserQuota {
            uid,
            blocks: read_be_u64(d, 40),
            inodes: read_be_u64(d, 48),
            block_limit: read_be_u64(d, 8),
            inode_limit: read_be_u64(d, 24),
        })
    }
    pub(super) fn usage(&self) -> Result<Usage> {
        let mut map = Usage::new();
        if read_be_u16(&self.sb_raw, 176) & 1 == 0 {
            return Ok(map);
        }
        for ag in &self.ags {
            for rec in &ag.inobt_recs {
                for bit in 0..64 {
                    if rec.free_bitmap & (1 << bit) != 0 {
                        continue;
                    }
                    let ino = (u64::from(ag.seqno) << (self.agblklog + self.inopblog))
                        + u64::from(rec.startino + bit);
                    if [64, 72, 160, 168, 232]
                        .iter()
                        .any(|&off| read_be_u64(&self.sb_raw, off) == ino)
                    {
                        continue;
                    }
                    let di = self.read_inode(ino)?;
                    let (blocks, files) = map.entry(di.uid).or_default();
                    *blocks = blocks.checked_add(di.nblocks).ok_or(XfsError::Overflow)?;
                    *files += 1;
                }
            }
        }
        Ok(map)
    }
    pub(super) fn apply_quotas(&mut self, mut old: Usage) -> Result<()> {
        if read_be_u16(&self.sb_raw, 176) & 1 == 0 {
            return Ok(());
        }
        let new = self.usage()?;
        for uid in new.keys() {
            old.entry(*uid).or_default();
        }
        let defaults = self.user_quota(0)?;
        for (uid, (blocks, files)) in old {
            let (now, inodes) = new.get(&uid).copied().unwrap_or_default();
            if (blocks, files) == (now, inodes) {
                continue;
            }
            let (off, mut buf, pos) = self.quota_record(uid)?;
            let d = &mut buf[pos..pos + DQSIZE];
            for (prev, next, count, hard, default) in [
                (blocks, now, 40, 8, defaults.block_limit),
                (files, inodes, 48, 24, defaults.inode_limit),
            ] {
                let stored = read_be_u64(d, count);
                let value = stored
                    .checked_add(next)
                    .and_then(|v| v.checked_sub(prev))
                    .ok_or(XfsError::ConservationViolation)?;
                let limit = match read_be_u64(d, hard) {
                    0 => default,
                    v => v,
                };
                // Timed grace periods require an independent wall clock.
                if uid != 0
                    && (read_be_u64(d, hard + 8) != 0
                        || read_be_u32(d, 56) != 0
                        || read_be_u32(d, 60) != 0)
                {
                    return Err(XfsError::UnsupportedVersion);
                }
                if uid != 0
                    && limit != 0
                    && value > limit
                    && value > stored
                    && read_be_u16(&self.sb_raw, 176) & 2 != 0
                {
                    return Err(XfsError::NoSpace);
                }
                d[count..count + 8].copy_from_slice(&value.to_be_bytes());
            }
            d[112..120].fill(0);
            xfs_write_crc(d, 108);
            self.dev.write_bytes(off, &buf)?;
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
}
