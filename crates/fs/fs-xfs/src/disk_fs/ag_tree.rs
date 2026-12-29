//! Native short-format allocation trees. Repack at checkpoint, after the
//! transaction has stopped allocating data. Keep each root address fixed.
use super::*;
use crate::btree::ShortBtreeHeader;
use alloc::collections::BTreeSet;
type Result<T> = core::result::Result<T, XfsError>;
const BS: usize = 4096;
const HEADER: usize = 56;
const USABLE: usize = BS - HEADER;

#[derive(Clone, Copy)]
struct Tree {
    root: u32,
    magic: u32,
    height: u32,
}

impl Tree {
    fn inode(self) -> bool {
        matches!(self.magic, XFS_IBT_CRC_MAGIC | XFS_FIBT_CRC_MAGIC)
    }
    fn key(self) -> usize {
        if self.inode() { 4 } else { 8 }
    }
    fn width(self) -> usize {
        if self.inode() { 16 } else { 8 }
    }
    fn fanout(self) -> usize {
        USABLE / (self.key() + 4)
    }
    fn extra(self, items: usize) -> usize {
        let mut blocks = items.div_ceil(USABLE / self.width());
        let mut n = 0;
        while blocks > 1 {
            n += blocks;
            blocks = blocks.div_ceil(self.fanout());
        }
        n
    }
    fn collect<D: XfsBlockDevice>(
        self,
        dev: &D,
        base: u64,
        ag: &AgState,
        uuid: &[u8; 16],
        pool: &mut BTreeSet<u32>,
    ) -> Result<()> {
        if !(1..=9).contains(&self.height) {
            return Err(XfsError::InvalidGeometry);
        }
        let mut pending = alloc::vec![(self.root, self.height - 1)];
        let mut buf = alloc::vec![0;BS];
        while let Some((b, level)) = pending.pop() {
            if b == 0 || b >= ag.length || pool.len() >= 4096 || !pool.insert(b) {
                return Err(XfsError::InvalidGeometry);
            }
            let off = base + u64::from(b) * 4096;
            dev.read_bytes(off, &mut buf)?;
            let h = ShortBtreeHeader::decode_and_verify(&buf, self.magic, ag.seqno, uuid)?;
            if h.blkno != off / 512 || u32::from(h.level) != level {
                return Err(XfsError::InvalidGeometry);
            }
            if level != 0 {
                let count = usize::from(h.numrecs);
                if count == 0 || count > self.fanout() {
                    return Err(XfsError::InvalidGeometry);
                }
                let ptr = HEADER + self.fanout() * self.key();
                for i in 0..count {
                    pending.push((read_be_u32(&buf, ptr + 4 * i), level - 1));
                }
            }
        }
        Ok(())
    }
}

struct Builder<'a, D> {
    dev: &'a mut View<D>,
    uuid: [u8; 16],
    base: u64,
    seq: u32,
    pool: BTreeSet<u32>,
}
impl<D: XfsBlockDevice> Builder<'_, D> {
    fn write(&mut self, tree: Tree, mut records: Vec<[u8; 16]>) -> Result<u32> {
        let mut level = 0u16;
        loop {
            let cap = if level == 0 {
                USABLE / tree.width()
            } else {
                tree.fanout()
            };
            let n = records.len().div_ceil(cap).max(1);
            let mut ids = Vec::with_capacity(n);
            for _ in 0..n {
                ids.push(if n == 1 {
                    tree.root
                } else {
                    self.pool.pop_first().ok_or(XfsError::NoSpace)?
                });
            }
            let mut upper = Vec::new();
            for (i, &id) in ids.iter().enumerate() {
                let part = &records[i * records.len() / n..(i + 1) * records.len() / n];
                let off = self.base + u64::from(id) * 4096;
                let mut buf = alloc::vec![0;BS];
                ShortBtreeHeader {
                    magic: tree.magic,
                    level,
                    numrecs: part.len() as u16,
                    leftsib: if i == 0 { NULLAGBLOCK } else { ids[i - 1] },
                    rightsib: ids.get(i + 1).copied().unwrap_or(NULLAGBLOCK),
                    blkno: off / 512,
                    lsn: 0,
                    uuid: self.uuid,
                    owner: self.seq,
                }
                .write_into(&mut buf);
                let key = tree.key();
                for (j, rec) in part.iter().enumerate() {
                    let width = if level == 0 { tree.width() } else { key };
                    let at = HEADER + j * width;
                    buf[at..at + width].copy_from_slice(&rec[..width]);
                    if level > 0 {
                        let ptr = HEADER + cap * key + j * 4;
                        buf[ptr..ptr + 4].copy_from_slice(&rec[8..12]);
                    }
                }
                xfs_write_crc(&mut buf, 52);
                self.dev.write_bytes(off, &buf)?;
                if n > 1 {
                    let mut rec = [0; 16];
                    rec[..key].copy_from_slice(&part[0][..key]);
                    rec[8..12].copy_from_slice(&id.to_be_bytes());
                    upper.push(rec);
                }
            }
            level += 1;
            if n == 1 {
                return Ok(u32::from(level));
            }
            records = upper;
        }
    }
}

fn extent_record(r: &AllocRec) -> [u8; 16] {
    let mut b = [0; 16];
    b[..4].copy_from_slice(&r.startblock.to_be_bytes());
    b[4..8].copy_from_slice(&r.blockcount.to_be_bytes());
    b
}
fn inode_record(r: &InobtRec, sparse: bool) -> [u8; 16] {
    let mut b = [0; 16];
    b[..4].copy_from_slice(&r.startino.to_be_bytes());
    b[4..8].copy_from_slice(&u32::from(r.freecount).to_be_bytes());
    if sparse {
        b[6] = 64;
    }
    b[8..].copy_from_slice(&r.free_bitmap.to_be_bytes());
    b
}

impl<D: XfsBlockDevice> DiskXfs<D> {
    pub(super) fn repack_ag(&mut self, idx: usize) -> Result<()> {
        let sparse = self.sb.features_incompat & XFS_SB_FEAT_INCOMPAT_SPINODES != 0;
        let ag = &mut self.ags[idx];
        let base = u64::from(ag.seqno) * u64::from(self.sb.agblocks) * 4096;
        let bno = Tree {
            root: ag.bnoroot,
            magic: XFS_ABTB_CRC_MAGIC,
            height: ag.bnolevel,
        };
        let cnt = Tree {
            root: ag.cntroot,
            magic: XFS_ABTC_CRC_MAGIC,
            height: ag.cntlevel,
        };
        let ino = Tree {
            root: ag.inobt_root,
            magic: XFS_IBT_CRC_MAGIC,
            height: ag.inobt_level,
        };
        let fino = Tree {
            root: ag.finobt_root,
            magic: XFS_FIBT_CRC_MAGIC,
            height: ag.finobt_level,
        };
        let mut pool = BTreeSet::new();
        let trees = if self.has_finobt {
            &[bno, cnt, ino, fino][..]
        } else {
            &[bno, cnt, ino][..]
        };
        if ag.seqno < read_be_u32(&self.sb_raw, 88) {
            for tree in trees {
                tree.collect(&self.dev, base, ag, &self.meta_uuid, &mut pool)?;
            }
            for tree in trees {
                pool.remove(&tree.root);
            }
        }
        let old_inode = pool
            .len()
            .checked_sub(ag.btreeblks as usize)
            .ok_or(XfsError::ConservationViolation)?;
        let mut inode_blocks = ino.extra(ag.inobt_recs.len());
        let free_inodes = ag
            .inobt_recs
            .iter()
            .filter(|r| r.freecount != 0)
            .map(|r| inode_record(r, sparse))
            .collect::<Vec<_>>();
        if self.has_finobt {
            inode_blocks += fino.extra(free_inodes.len());
        }
        // Allocating a node may consume an entire free run. Re-evaluate the
        // required size after reserving blocks, with a bound on oscillation.
        let mut done = false;
        for _ in 0..16 {
            let target = 2 * bno.extra(ag.free_tree.runs().len()) + inode_blocks;
            if target > 1020 {
                return Err(XfsError::NoSpace);
            }
            if pool.len() == target {
                done = true;
                break;
            }
            while pool.len() < target {
                let b = ag.free_tree.alloc(1)? as u32;
                if !pool.insert(b) {
                    return Err(XfsError::ExtentOverlap);
                }
            }
            while pool.len() > target {
                let b = pool.pop_last().ok_or(XfsError::InvalidGeometry)?;
                ag.free_tree.free(u64::from(b), 1)?;
            }
        }
        if !done {
            return Err(XfsError::NoSpace);
        }
        self.sb.fdblocks = self
            .sb
            .fdblocks
            .checked_add(old_inode as u64)
            .and_then(|v| v.checked_sub(inode_blocks as u64))
            .ok_or(XfsError::NoSpace)?;
        ag.btreeblks = (pool.len() - inode_blocks) as u32;
        let mut writer = Builder {
            dev: &mut self.dev,
            uuid: self.meta_uuid,
            base,
            seq: ag.seqno,
            pool,
        };
        let runs = free_tree_to_recs(&ag.free_tree)?;
        ag.bnolevel = writer.write(bno, runs.iter().map(extent_record).collect())?;
        ag.cntlevel = writer.write(
            cnt,
            to_cntbt_order(&runs).iter().map(extent_record).collect(),
        )?;
        ag.inobt_level = writer.write(
            ino,
            ag.inobt_recs
                .iter()
                .map(|r| inode_record(r, sparse))
                .collect(),
        )?;
        if self.has_finobt {
            ag.finobt_level = writer.write(fino, free_inodes)?;
        }
        if !writer.pool.is_empty() {
            return Err(XfsError::ConservationViolation);
        }
        Ok(())
    }
}
