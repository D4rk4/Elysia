//! Native short-format allocation trees. Repack at checkpoint, after the
//! transaction has stopped allocating data. Keep each root address fixed.
use super::owners::{Owners, REF, RMAP};
use super::*;
type Record = [u8; 44];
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
        if self.magic == RMAP {
            40
        } else if self.inode() || self.magic == REF {
            4
        } else {
            8
        }
    }
    fn width(self) -> usize {
        match self.magic {
            RMAP => 24,
            REF => 12,
            _ if self.inode() => 16,
            _ => 8,
        }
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
        records: &mut Vec<u8>,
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
                for i in (0..count).rev() {
                    pending.push((read_be_u32(&buf, ptr + 4 * i), level - 1));
                }
            } else if matches!(self.magic, REF | RMAP) {
                let end = HEADER + usize::from(h.numrecs) * self.width();
                records.extend_from_slice(buf.get(HEADER..end).ok_or(XfsError::InvalidGeometry)?);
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
    fn write(&mut self, tree: Tree, mut records: Vec<Record>) -> Result<u32> {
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
                        buf[ptr..ptr + 4].copy_from_slice(&rec[40..44]);
                    }
                }
                xfs_write_crc(&mut buf, 52);
                self.dev.write_bytes(off, &buf)?;
                if n > 1 {
                    let mut rec = [0; 44];
                    if tree.magic == RMAP {
                        // Overlapping ranges need the largest end key among
                        // all children. It need not belong to the last record.
                        let mut high = [0u8; 20];
                        for (j, child) in part.iter().enumerate() {
                            let keys = if level == 0 {
                                rmap_keys(child)?
                            } else {
                                *child
                            };
                            if j == 0 {
                                rec[..20].copy_from_slice(&keys[..20]);
                            }
                            if high[..] < keys[20..40] {
                                high.copy_from_slice(&keys[20..40]);
                            }
                        }
                        rec[20..40].copy_from_slice(&high);
                    } else {
                        rec[..key].copy_from_slice(&part[0][..key]);
                    }
                    rec[40..44].copy_from_slice(&id.to_be_bytes());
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

fn extent_record(r: &AllocRec) -> Record {
    let mut b = [0; 44];
    b[..4].copy_from_slice(&r.startblock.to_be_bytes());
    b[4..8].copy_from_slice(&r.blockcount.to_be_bytes());
    b
}
fn inode_record(r: &InobtRec, sparse: bool) -> Record {
    let mut b = [0; 44];
    b[..4].copy_from_slice(&r.startino.to_be_bytes());
    b[4..8].copy_from_slice(&u32::from(r.freecount).to_be_bytes());
    if sparse {
        b[4..6].copy_from_slice(&r.holemask.to_be_bytes());
        b[6] = r.count;
    }
    b[8..16].copy_from_slice(&r.free_bitmap.to_be_bytes());
    b
}

fn rmap_keys(rec: &Record) -> Result<Record> {
    let b = read_be_u32(rec, 0);
    let adj = read_be_u32(rec, 4)
        .checked_sub(1)
        .ok_or(XfsError::InvalidGeometry)?;
    let owner = read_be_u64(rec, 8);
    let offset = read_be_u64(rec, 16) & !(1 << 61);
    let mut keys = [0; 44];
    for (p, n) in [(0, 0), (20, adj)] {
        let delta = if owner >> 63 == 0 && offset & (1 << 62) == 0 {
            u64::from(n)
        } else {
            0
        };
        keys[p..p + 4].copy_from_slice(&b.checked_add(n).ok_or(XfsError::Overflow)?.to_be_bytes());
        keys[p + 4..p + 12].copy_from_slice(&owner.to_be_bytes());
        keys[p + 12..p + 20].copy_from_slice(
            &offset
                .checked_add(delta)
                .ok_or(XfsError::Overflow)?
                .to_be_bytes(),
        );
    }
    Ok(keys)
}

fn records(raw: &[u8], width: usize) -> Vec<Record> {
    raw.chunks_exact(width)
        .map(|r| {
            let mut b = [0; 44];
            b[..width].copy_from_slice(r);
            b
        })
        .collect()
}

#[derive(Default)]
struct Inventory {
    trees: Vec<Tree>,
    blocks: BTreeSet<u32>,
    nodes: Vec<(u32, u32)>,
    refs: Vec<u8>,
    reverse: Vec<u8>,
    charged: usize,
}
impl<D: XfsBlockDevice> DiskXfs<D> {
    fn ag_log(&self, ag: &AgState) -> Option<(u32, u32)> {
        (self.logstart != 0 && self.logstart >> self.agblklog == u64::from(ag.seqno)).then_some((
            (self.logstart & ((1 << self.agblklog) - 1)) as u32,
            self.sb.logblocks,
        ))
    }
    fn inventory(&self, ag: &AgState) -> Result<Inventory> {
        let base = u64::from(ag.seqno) * u64::from(self.sb.agblocks) * 4096;
        let mut agf = [0; 512];
        if self.shared_enabled() || self.rmap_enabled() {
            self.dev.read_bytes(base + 512, &mut agf)?;
        }
        let mut inv = Inventory::default();
        for (root, magic, height) in [
            (ag.bnoroot, XFS_ABTB_CRC_MAGIC, ag.bnolevel),
            (ag.cntroot, XFS_ABTC_CRC_MAGIC, ag.cntlevel),
            (ag.inobt_root, XFS_IBT_CRC_MAGIC, ag.inobt_level),
            (ag.finobt_root, XFS_FIBT_CRC_MAGIC, ag.finobt_level),
            (read_be_u32(&agf, 88), REF, read_be_u32(&agf, 92)),
            (read_be_u32(&agf, 24), RMAP, read_be_u32(&agf, 36)),
        ] {
            if (magic == XFS_FIBT_CRC_MAGIC && !self.has_finobt)
                || (magic == REF && !self.shared_enabled())
                || (magic == RMAP && !self.rmap_enabled())
            {
                continue;
            }
            let tree = Tree {
                root,
                magic,
                height,
            };
            inv.trees.push(tree);
            if ag.seqno >= read_be_u32(&self.sb_raw, 88) {
                continue;
            }
            let mut ids = BTreeSet::new();
            let mut raw = Vec::new();
            tree.collect(&self.dev, base, ag, &self.meta_uuid, &mut ids, &mut raw)?;
            match magic {
                REF => {
                    if ids.len() != read_be_u32(&agf, 84) as usize {
                        return Err(XfsError::ConservationViolation);
                    }
                    inv.refs = raw;
                }
                RMAP => {
                    if ids.len() != read_be_u32(&agf, 80) as usize {
                        return Err(XfsError::ConservationViolation);
                    }
                    inv.reverse = raw;
                }
                _ => (),
            }
            if tree.inode() || magic == REF {
                inv.charged += ids.len() - 1;
            }
            for b in ids {
                if !inv.blocks.insert(b) {
                    return Err(XfsError::ExtentOverlap);
                }
                inv.nodes.push((b, magic));
            }
        }
        if !inv.blocks.is_empty()
            && inv.blocks.len() != inv.trees.len() + inv.charged + ag.btreeblks as usize
        {
            return Err(XfsError::ConservationViolation);
        }
        Ok(inv)
    }
    pub(super) fn metadata_blocks(&self, ag: &AgState) -> Result<BTreeSet<u32>> {
        Ok(self.inventory(ag)?.blocks)
    }
    pub(super) fn check_ownership(&self) -> Result<()> {
        if self.sb.blocksize != 4096 || self.sb.inodesize != 512 {
            return Err(XfsError::UnsupportedVersion);
        }
        let mut owners = self.ownership()?;
        let mut pending = self.dev.pending();
        for ag in &self.ags {
            let inv = self.inventory(ag)?;
            owners.check_reserved(ag, self.ag_log(ag), &inv.blocks)?;
            // Compare against the exact tree state *before* unfinished
            // intents. At commit the preview is gone and checks are strict.
            let n = pending.partition_point(|r| r.start >> self.agblklog == u64::from(ag.seqno));
            if n > 0 {
                owners.check_deferred(self, ag, &inv.blocks, &pending[..n])?;
                pending = &pending[n..];
            }
            if self.shared_enabled() && owners.refcounts(self.agblklog, ag)? != inv.refs {
                return Err(XfsError::ConservationViolation);
            }
            if self.rmap_enabled()
                && owners.reverse(ag, self.ag_log(ag), &inv.nodes)? != inv.reverse
            {
                return Err(XfsError::ConservationViolation);
            }
        }
        if !pending.is_empty() {
            return Err(XfsError::InvalidLogRecord);
        }
        Ok(())
    }

    pub(super) fn repack_ag(&mut self, idx: usize, owners: Option<&Owners>) -> Result<()> {
        let sparse = self.sb.features_incompat & XFS_SB_FEAT_INCOMPAT_SPINODES != 0;
        let ag = &self.ags[idx];
        let base = u64::from(ag.seqno) * u64::from(self.sb.agblocks) * 4096;
        let log = self.ag_log(ag);
        let inv = self.inventory(ag)?;
        let mut pool = inv.blocks;
        let trees = inv.trees;
        for t in &trees {
            pool.remove(&t.root);
        }
        let refs = if self.shared_enabled() {
            owners
                .ok_or(XfsError::InvalidGeometry)?
                .refcounts(self.agblklog, ag)?
        } else {
            Vec::new()
        };
        let mut agf = [0; 512];
        let owner_trees = self.shared_enabled() || self.rmap_enabled();
        if owner_trees {
            self.dev.read_bytes(base + 512, &mut agf)?;
        }
        let ag = &mut self.ags[idx];
        let free_inodes = ag
            .inobt_recs
            .iter()
            .filter(|r| r.freecount != 0)
            .map(|r| inode_record(r, sparse))
            .collect::<Vec<_>>();
        let mut reverse = Vec::new();
        // Tree growth consumes free runs and the rmap tree describes its
        // own nodes. Reserve to a fixed point before writing any tree.
        let mut stable = false;
        let mut charged = 0;
        for _ in 0..32 {
            let mut nodes = Vec::new();
            let mut available = pool.iter().copied();
            let mut target = 0;
            charged = 0;
            for &t in &trees {
                let items = match t.magic {
                    XFS_IBT_CRC_MAGIC => ag.inobt_recs.len(),
                    XFS_FIBT_CRC_MAGIC => free_inodes.len(),
                    REF => refs.len() / 12,
                    RMAP => reverse.len() / 24,
                    _ => ag.free_tree.runs().len(),
                };
                let n = t.extra(items);
                if t.inode() || t.magic == REF {
                    charged += n;
                }
                target += n;
                nodes.push((t.root, t.magic));
                nodes.extend(available.by_ref().take(n).map(|b| (b, t.magic)));
            }
            if target > 1020 {
                return Err(XfsError::NoSpace);
            }
            if pool.len() == target {
                if let Some(t) = trees.iter().find(|t| t.magic == RMAP) {
                    let old = t.extra(reverse.len() / 24);
                    reverse = owners
                        .ok_or(XfsError::InvalidGeometry)?
                        .reverse(ag, log, &nodes)?;
                    if old != t.extra(reverse.len() / 24) {
                        continue;
                    }
                }
                stable = true;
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
        if !stable {
            return Err(XfsError::NoSpace);
        }
        self.sb.fdblocks = self
            .sb
            .fdblocks
            .checked_add(inv.charged as u64)
            .and_then(|v| v.checked_sub(charged as u64))
            .ok_or(XfsError::NoSpace)?;
        ag.btreeblks = (pool.len() - charged) as u32;
        let mut writer = Builder {
            dev: &mut self.dev,
            uuid: self.meta_uuid,
            base,
            seq: ag.seqno,
            pool,
        };
        let runs = free_tree_to_recs(&ag.free_tree)?;
        for t in trees {
            let entries = match t.magic {
                XFS_ABTB_CRC_MAGIC => runs.iter().map(extent_record).collect(),
                XFS_ABTC_CRC_MAGIC => to_cntbt_order(&runs).iter().map(extent_record).collect(),
                XFS_IBT_CRC_MAGIC => ag
                    .inobt_recs
                    .iter()
                    .map(|r| inode_record(r, sparse))
                    .collect(),
                XFS_FIBT_CRC_MAGIC => free_inodes.clone(),
                REF => records(&refs, 12),
                RMAP => records(&reverse, 24),
                _ => return Err(XfsError::BadMagic),
            };
            let blocks = 1 + t.extra(entries.len()) as u32;
            let height = writer.write(t, entries)?;
            match t.magic {
                XFS_ABTB_CRC_MAGIC => ag.bnolevel = height,
                XFS_ABTC_CRC_MAGIC => ag.cntlevel = height,
                XFS_IBT_CRC_MAGIC => ag.inobt_level = height,
                XFS_FIBT_CRC_MAGIC => ag.finobt_level = height,
                REF => {
                    agf[84..88].copy_from_slice(&blocks.to_be_bytes());
                    agf[92..96].copy_from_slice(&height.to_be_bytes());
                }
                RMAP => {
                    agf[80..84].copy_from_slice(&blocks.to_be_bytes());
                    agf[36..40].copy_from_slice(&height.to_be_bytes());
                }
                _ => return Err(XfsError::BadMagic),
            }
        }
        if !writer.pool.is_empty() {
            return Err(XfsError::ConservationViolation);
        }
        if owner_trees {
            self.dev.write_bytes(base + 512, &agf)?;
        }
        Ok(())
    }
}
