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
            claim_block(pool, b, ag.length)?;
            let off = base + u64::from(b) * 4096;
            dev.read_bytes(off, &mut buf)?;
            let h = ShortBtreeHeader::decode_and_verify(&buf, self.magic, ag.seqno, uuid)?;
            if h.blkno != off / 512 || u32::from(h.level) != level {
                return Err(XfsError::InvalidGeometry);
            }
            self.visit(&buf, &h, &mut pending, records)?;
        }
        Ok(())
    }

    fn visit(
        self,
        buf: &[u8],
        h: &ShortBtreeHeader,
        pending: &mut Vec<(u32, u32)>,
        records: &mut Vec<u8>,
    ) -> Result<()> {
        let count = usize::from(h.numrecs);
        if h.level != 0 {
            if count == 0 || count > self.fanout() {
                return Err(XfsError::InvalidGeometry);
            }
            let ptr = HEADER + self.fanout() * self.key();
            for i in (0..count).rev() {
                pending.push((read_be_u32(buf, ptr + 4 * i), u32::from(h.level) - 1));
            }
        } else if matches!(self.magic, REF | RMAP) {
            let end = HEADER + count * self.width();
            records.extend_from_slice(buf.get(HEADER..end).ok_or(XfsError::InvalidGeometry)?);
        }
        Ok(())
    }

    fn parent_record(self, level: u16, id: u32, part: &[Record]) -> Result<Record> {
        let mut rec = [0; 44];
        if self.magic == RMAP {
            // Overlapping ranges need the largest end key among all children.
            // It need not belong to the last record.
            for (j, child) in part.iter().enumerate() {
                let keys = if level == 0 {
                    rmap_keys(child)?
                } else {
                    *child
                };
                if j == 0 {
                    rec[..20].copy_from_slice(&keys[..20]);
                }
                if rec[20..40] < keys[20..40] {
                    rec[20..40].copy_from_slice(&keys[20..40]);
                }
            }
        } else {
            let key = self.key();
            rec[..key].copy_from_slice(&part[0][..key]);
        }
        rec[40..44].copy_from_slice(&id.to_be_bytes());
        Ok(rec)
    }

    fn encode_records(self, level: u16, buf: &mut [u8], part: &[Record]) {
        let width = if level == 0 { self.width() } else { self.key() };
        for (j, rec) in part.iter().enumerate() {
            let at = HEADER + j * width;
            buf[at..at + width].copy_from_slice(&rec[..width]);
            if level > 0 {
                let ptr = HEADER + self.fanout() * width + j * 4;
                buf[ptr..ptr + 4].copy_from_slice(&rec[40..44]);
            }
        }
    }
}

fn claim_block(pool: &mut BTreeSet<u32>, block: u32, length: u32) -> Result<()> {
    if block == 0 || block >= length || pool.len() >= 4096 || !pool.insert(block) {
        return Err(XfsError::InvalidGeometry);
    }
    Ok(())
}

struct Builder<'a, D> {
    dev: &'a mut View<D>,
    uuid: [u8; 16],
    base: u64,
    seq: u32,
    pool: BTreeSet<u32>,
}
impl<D: XfsBlockDevice> Builder<'_, D> {
    fn level_blocks(&mut self, root: u32, count: usize) -> Result<Vec<u32>> {
        if count == 1 {
            return Ok(alloc::vec![root]);
        }
        (0..count)
            .map(|_| self.pool.pop_first().ok_or(XfsError::NoSpace))
            .collect()
    }

    fn write_node(
        &mut self,
        tree: Tree,
        level: u16,
        ids: &[u32],
        i: usize,
        part: &[Record],
    ) -> Result<()> {
        let off = self.base + u64::from(ids[i]) * BS as u64;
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
        tree.encode_records(level, &mut buf, part);
        xfs_write_crc(&mut buf, 52);
        self.dev.write_bytes(off, &buf)
    }

    fn write(&mut self, tree: Tree, mut records: Vec<Record>) -> Result<u32> {
        let mut level = 0u16;
        loop {
            let cap = if level == 0 {
                USABLE / tree.width()
            } else {
                tree.fanout()
            };
            let n = records.len().div_ceil(cap).max(1);
            let ids = self.level_blocks(tree.root, n)?;
            let mut upper = Vec::new();
            for (i, &id) in ids.iter().enumerate() {
                let part = &records[i * records.len() / n..(i + 1) * records.len() / n];
                self.write_node(tree, level, &ids, i, part)?;
                if n > 1 {
                    upper.push(tree.parent_record(level, id, part)?);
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
    agf: Option<[u8; 512]>,
    trees: Vec<Tree>,
    blocks: BTreeSet<u32>,
    nodes: Vec<(u32, u32)>,
    refs: Vec<u8>,
    reverse: Vec<u8>,
    charged: usize,
}
impl Inventory {
    fn register(&mut self, tree: Tree, ids: BTreeSet<u32>, raw: Vec<u8>, agf: &[u8]) -> Result<()> {
        match tree.magic {
            REF => {
                if ids.len() != read_be_u32(agf, 84) as usize {
                    return Err(XfsError::ConservationViolation);
                }
                self.refs = raw;
            }
            RMAP => {
                if ids.len() != read_be_u32(agf, 80) as usize {
                    return Err(XfsError::ConservationViolation);
                }
                self.reverse = raw;
            }
            _ => (),
        }
        if tree.charged() {
            self.charged += ids.len() - 1;
        }
        for b in ids {
            if !self.blocks.insert(b) {
                return Err(XfsError::ExtentOverlap);
            }
            self.nodes.push((b, tree.magic));
        }
        Ok(())
    }
}

impl Tree {
    fn charged(self) -> bool {
        self.inode() || self.magic == REF
    }
}

impl<D: XfsBlockDevice> DiskXfs<D> {
    fn ag_log(&self, ag: &AgState) -> Option<(u32, u32)> {
        (self.logstart != 0 && self.logstart >> self.agblklog == u64::from(ag.seqno)).then_some((
            (self.logstart & ((1 << self.agblklog) - 1)) as u32,
            self.sb.logblocks,
        ))
    }
    fn ag_trees(&self, ag: &AgState, agf: &[u8]) -> Vec<Tree> {
        let mut trees = Vec::new();
        let mut add = |root, magic, height| {
            trees.push(Tree {
                root,
                magic,
                height,
            })
        };
        add(ag.bnoroot, XFS_ABTB_CRC_MAGIC, ag.bnolevel);
        add(ag.cntroot, XFS_ABTC_CRC_MAGIC, ag.cntlevel);
        add(ag.inobt_root, XFS_IBT_CRC_MAGIC, ag.inobt_level);
        if self.has_finobt {
            add(ag.finobt_root, XFS_FIBT_CRC_MAGIC, ag.finobt_level);
        }
        if self.shared_enabled() {
            add(read_be_u32(agf, 88), REF, read_be_u32(agf, 92));
        }
        if self.rmap_enabled() {
            add(read_be_u32(agf, 24), RMAP, read_be_u32(agf, 36));
        }
        trees
    }

    fn inventory(&self, ag: &AgState) -> Result<Inventory> {
        let base = u64::from(ag.seqno) * u64::from(self.sb.agblocks) * BS as u64;
        let mut agf = [0; 512];
        let mut inv = Inventory::default();
        if self.shared_enabled() || self.rmap_enabled() {
            self.dev.read_bytes(base + 512, &mut agf)?;
            inv.agf = Some(agf);
        }
        let trees = self.ag_trees(ag, &agf);
        if ag.seqno >= read_be_u32(&self.sb_raw, 88) {
            // New allocation groups have no on-disk nodes yet.
            inv.trees = trees;
            return Ok(inv);
        }
        for &tree in &trees {
            let mut ids = BTreeSet::new();
            let mut raw = Vec::new();
            tree.collect(&self.dev, base, ag, &self.meta_uuid, &mut ids, &mut raw)?;
            inv.register(tree, ids, raw, &agf)?;
        }
        inv.trees = trees;
        if inv.blocks.len() != inv.trees.len() + inv.charged + ag.btreeblks as usize {
            return Err(XfsError::ConservationViolation);
        }
        Ok(inv)
    }
    pub(super) fn metadata_blocks(&self, ag: &AgState) -> Result<BTreeSet<u32>> {
        Ok(self.inventory(ag)?.blocks)
    }
    fn check_ag_ownership(
        &self,
        ag: &AgState,
        owners: &mut Owners,
        pending: &[crate::recovery::Pending],
    ) -> Result<()> {
        let inv = self.inventory(ag)?;
        let log = self.ag_log(ag);
        owners.check_reserved(ag, log, &inv.blocks)?;
        // Compare against the exact tree state *before* unfinished
        // intents. At commit the preview is gone and checks are strict.
        if !pending.is_empty() {
            owners.check_deferred(self, ag, &inv.blocks, pending)?;
        }
        self.check_owner_trees(ag, owners, &inv)
    }

    fn check_owner_trees(&self, ag: &AgState, owners: &Owners, inv: &Inventory) -> Result<()> {
        let log = self.ag_log(ag);
        if self.shared_enabled() && owners.refcounts(self.agblklog, ag)? != inv.refs {
            return Err(XfsError::ConservationViolation);
        }
        if self.rmap_enabled() && owners.reverse(ag, log, &inv.nodes)? != inv.reverse {
            return Err(XfsError::ConservationViolation);
        }
        Ok(())
    }

    pub(super) fn check_ownership(&self) -> Result<()> {
        if self.sb.blocksize != 4096 || self.sb.inodesize != 512 {
            return Err(XfsError::UnsupportedVersion);
        }
        let mut owners = self.ownership()?;
        let mut pending = self.dev.pending();
        for ag in &self.ags {
            let n = pending.partition_point(|r| r.start >> self.agblklog == u64::from(ag.seqno));
            self.check_ag_ownership(ag, &mut owners, &pending[..n])?;
            pending = &pending[n..];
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
        let mut inv = self.inventory(ag)?;
        let prior_charge = inv.charged as u64;
        if self.shared_enabled() {
            inv.refs = owners
                .ok_or(XfsError::InvalidGeometry)?
                .refcounts(self.agblklog, ag)?;
        }
        let ag = &mut self.ags[idx];
        let free_inodes = ag
            .inobt_recs
            .iter()
            .filter(|r| r.freecount != 0)
            .map(|r| inode_record(r, sparse))
            .collect::<Vec<_>>();
        inv.reserve(ag, owners, log, free_inodes.len())?;
        self.sb.fdblocks = self
            .sb
            .fdblocks
            .checked_add(prior_charge)
            .and_then(|v| v.checked_sub(inv.charged as u64))
            .ok_or(XfsError::NoSpace)?;
        ag.btreeblks = (inv.blocks.len() - inv.charged) as u32;
        let mut writer = Builder {
            dev: &mut self.dev,
            uuid: self.meta_uuid,
            base,
            seq: ag.seqno,
            pool: core::mem::take(&mut inv.blocks),
        };
        writer.rebuild(ag, &mut inv, &free_inodes, sparse)
    }
}

impl Inventory {
    // Tree growth consumes free runs and the rmap tree describes its
    // own nodes. Reserve to a fixed point before writing any tree.
    fn reserve(
        &mut self,
        ag: &mut AgState,
        owners: Option<&Owners>,
        log: Option<(u32, u32)>,
        free_inodes: usize,
    ) -> Result<()> {
        for t in &self.trees {
            self.blocks.remove(&t.root);
        }
        self.reverse.clear();
        for _ in 0..32 {
            let target = self.plan(ag, free_inodes);
            if target > 1020 {
                return Err(XfsError::NoSpace);
            }
            if self.blocks.len() != target {
                self.resize_pool(ag, target)?;
            } else if self.reverse_fits(ag, owners, log)? {
                return Ok(());
            }
        }
        Err(XfsError::NoSpace)
    }

    fn plan(&mut self, ag: &AgState, free_inodes: usize) -> usize {
        self.nodes.clear();
        let mut available = self.blocks.iter().copied();
        let mut target = 0;
        self.charged = 0;
        for &t in &self.trees {
            let items = match t.magic {
                XFS_IBT_CRC_MAGIC => ag.inobt_recs.len(),
                XFS_FIBT_CRC_MAGIC => free_inodes,
                REF => self.refs.len() / 12,
                RMAP => self.reverse.len() / 24,
                _ => ag.free_tree.runs().len(),
            };
            let n = t.extra(items);
            if t.charged() {
                self.charged += n;
            }
            target += n;
            self.nodes.push((t.root, t.magic));
            self.nodes
                .extend(available.by_ref().take(n).map(|b| (b, t.magic)));
        }
        target
    }

    fn resize_pool(&mut self, ag: &mut AgState, target: usize) -> Result<()> {
        while self.blocks.len() < target {
            let b = ag.free_tree.alloc(1)? as u32;
            if !self.blocks.insert(b) {
                return Err(XfsError::ExtentOverlap);
            }
        }
        while self.blocks.len() > target {
            let b = self.blocks.pop_last().ok_or(XfsError::InvalidGeometry)?;
            ag.free_tree.free(u64::from(b), 1)?;
        }
        Ok(())
    }

    fn reverse_fits(
        &mut self,
        ag: &AgState,
        owners: Option<&Owners>,
        log: Option<(u32, u32)>,
    ) -> Result<bool> {
        let Some(t) = self.trees.iter().find(|t| t.magic == RMAP) else {
            return Ok(true);
        };
        let old = t.extra(self.reverse.len() / 24);
        self.reverse = owners
            .ok_or(XfsError::InvalidGeometry)?
            .reverse(ag, log, &self.nodes)?;
        Ok(old == t.extra(self.reverse.len() / 24))
    }

    fn entries(
        &self,
        t: Tree,
        ag: &AgState,
        runs: &[AllocRec],
        free_inodes: &[Record],
        sparse: bool,
    ) -> Result<Vec<Record>> {
        Ok(match t.magic {
            XFS_ABTB_CRC_MAGIC => runs.iter().map(extent_record).collect(),
            XFS_ABTC_CRC_MAGIC => to_cntbt_order(runs).iter().map(extent_record).collect(),
            XFS_IBT_CRC_MAGIC => ag
                .inobt_recs
                .iter()
                .map(|r| inode_record(r, sparse))
                .collect(),
            XFS_FIBT_CRC_MAGIC => free_inodes.to_vec(),
            REF => records(&self.refs, 12),
            RMAP => records(&self.reverse, 24),
            _ => return Err(XfsError::BadMagic),
        })
    }

    fn update_height(&mut self, ag: &mut AgState, t: Tree, height: u32, blocks: u32) -> Result<()> {
        match t.magic {
            XFS_ABTB_CRC_MAGIC => ag.bnolevel = height,
            XFS_ABTC_CRC_MAGIC => ag.cntlevel = height,
            XFS_IBT_CRC_MAGIC => ag.inobt_level = height,
            XFS_FIBT_CRC_MAGIC => ag.finobt_level = height,
            REF | RMAP => {
                let agf = self.agf.as_mut().ok_or(XfsError::InvalidGeometry)?;
                let (count, level) = if t.magic == REF { (84, 92) } else { (80, 36) };
                agf[count..count + 4].copy_from_slice(&blocks.to_be_bytes());
                agf[level..level + 4].copy_from_slice(&height.to_be_bytes());
            }
            _ => return Err(XfsError::BadMagic),
        }
        Ok(())
    }
}

impl<D: XfsBlockDevice> Builder<'_, D> {
    fn rebuild(
        &mut self,
        ag: &mut AgState,
        inv: &mut Inventory,
        free_inodes: &[Record],
        sparse: bool,
    ) -> Result<()> {
        let runs = free_tree_to_recs(&ag.free_tree)?;
        for t in core::mem::take(&mut inv.trees) {
            let entries = inv.entries(t, ag, &runs, free_inodes, sparse)?;
            let blocks = 1 + t.extra(entries.len()) as u32;
            let height = self.write(t, entries)?;
            inv.update_height(ag, t, height, blocks)?;
        }
        if !self.pool.is_empty() {
            return Err(XfsError::ConservationViolation);
        }
        if let Some(agf) = &inv.agf {
            self.dev.write_bytes(self.base + 512, agf)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
