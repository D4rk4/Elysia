//! Rebuild balanced v5 metadata trees inside the current transaction.
//! Reuse validated blocks of the same inode before allocating new blocks.
use super::*;
type Result<T> = core::result::Result<T, XfsError>;
const BS: usize = 4096;
const SLOTS: usize = (BS - 72) / 16;

fn pointers(buf: &mut [u8], children: &[(u64, u64)]) {
    let n = buf.len() / 16;
    for (i, &(key, addr)) in children.iter().enumerate() {
        buf[i * 8..i * 8 + 8].copy_from_slice(&key.to_be_bytes());
        buf[(n + i) * 8..(n + i + 1) * 8].copy_from_slice(&addr.to_be_bytes());
    }
}

impl<D: XfsBlockDevice> DiskXfs<D> {
    pub(super) fn map_blocks(&self, di: &RawDinode) -> Result<Vec<u64>> {
        if di.format != 3 {
            return Ok(Vec::new());
        }
        let (_, blocks) = crate::btree::walk_bmbt(
            &self.dev,
            &self.sb,
            self.agblklog,
            &di.dfork,
            di.ino,
            &self.meta_uuid,
            di.nextents,
        )?;
        Ok(blocks)
    }

    pub(super) fn drop_maps(&mut self, di: &RawDinode) -> Result<()> {
        for block in self.map_blocks(di)? {
            self.free_blocks_fsbno(block, 1)?;
        }
        Ok(())
    }

    fn media_offset(&self, block: u64) -> Result<u64> {
        fsbno_to_byte(block, self.agblklog, self.sb.agblocks, BS as u64)
    }

    pub(super) fn rebuild_maps(&mut self, di: &mut RawDinode, exts: &[Extent]) -> Result<()> {
        let mut available = self.map_blocks(di)?;
        let size = di.max_dfork_len(512);
        let capacity = size.saturating_sub(4) / 16;
        let mut allocated = 0;
        if exts.len() <= size / 16 {
            di.format = 2;
            di.dfork.clear();
            for e in exts {
                di.dfork.extend_from_slice(&e.encode()?);
            }
        } else {
            if capacity == 0 {
                return Err(XfsError::NoSpace);
            }
            let preferred = self.ino_to_ag(di.ino)?;
            let mut level = 0u16;
            let mut children = Vec::<(u64, u64)>::new();
            loop {
                let count = if level == 0 {
                    exts.len()
                } else {
                    children.len()
                };
                let n = count.div_ceil(SLOTS);
                if n > 4096 || level >= crate::btree::XFS_BTREE_MAXLEVELS - 1 {
                    return Err(XfsError::NoSpace);
                }
                let mut blocks = Vec::with_capacity(n);
                for _ in 0..n {
                    blocks.push(match available.pop() {
                        Some(b) => b,
                        None => self.alloc_blocks_any_ag(preferred, 1)?.0,
                    });
                }
                let mut next = Vec::with_capacity(n);
                for (i, &block) in blocks.iter().enumerate() {
                    let lo = count * i / n;
                    let hi = count * (i + 1) / n;
                    let off = self.media_offset(block)?;
                    let records = if level == 0 { &exts[lo..hi] } else { &[] };
                    let mut buf =
                        encode_bmbt_leaf(BS, off / 512, 0, self.meta_uuid, di.ino, records)?;
                    let key = if level == 0 {
                        exts[lo].start_off
                    } else {
                        buf[4..6].copy_from_slice(&level.to_be_bytes());
                        buf[6..8].copy_from_slice(&((hi - lo) as u16).to_be_bytes());
                        pointers(&mut buf[72..], &children[lo..hi]);
                        children[lo].0
                    };
                    if i > 0 {
                        buf[8..16].copy_from_slice(&blocks[i - 1].to_be_bytes());
                    }
                    if i + 1 < n {
                        buf[16..24].copy_from_slice(&blocks[i + 1].to_be_bytes());
                    }
                    xfs_write_crc(&mut buf, 64);
                    self.dev.write_bytes(off, &buf)?;
                    allocated += 1;
                    next.push((key, block));
                }
                level += 1;
                children = next;
                if n <= capacity {
                    break;
                }
            }
            di.format = 3;
            di.dfork = alloc::vec![0;size];
            di.dfork[..2].copy_from_slice(&level.to_be_bytes());
            di.dfork[2..4].copy_from_slice(&(children.len() as u16).to_be_bytes());
            pointers(&mut di.dfork[4..], &children);
        }
        for block in available {
            self.free_blocks_fsbno(block, 1)?;
        }
        di.nextents = u32::try_from(exts.len()).map_err(|_| XfsError::Overflow)?;
        di.nblocks = exts.iter().map(|e| u64::from(e.block_count)).sum::<u64>()
            + allocated
            + di.attr_blocks()?;
        Ok(())
    }
}

const LEAF: u32 = (crate::dir2::XFS_DIR2_LEAF_OFFSET / BS as u64) as u32;
const MAX_LEAF: usize = (BS - 64) / 8;

fn index_block(magic: u16, owner: u64, uuid: [u8; 16], entries: &[(u32, u32)]) -> Vec<u8> {
    let mut b = alloc::vec![0;BS];
    b[8..10].copy_from_slice(&magic.to_be_bytes());
    b[32..48].copy_from_slice(&uuid);
    b[48..56].copy_from_slice(&owner.to_be_bytes());
    b[56..58].copy_from_slice(&(entries.len() as u16).to_be_bytes());
    for (i, (hash, addr)) in entries.iter().enumerate() {
        let o = 64 + i * 8;
        b[o..o + 4].copy_from_slice(&hash.to_be_bytes());
        b[o + 4..o + 8].copy_from_slice(&addr.to_be_bytes());
    }
    b
}

fn directory_layout(
    di: &RawDinode,
    parent: u64,
    entries: &[DirEntry],
    uuid: [u8; 16],
) -> Result<Vec<(u32, Vec<u8>)>> {
    use crate::dir2::{dir_entry_aligned_len, encode_dir3_data_block, xfs_da_hashname};
    match encode_dir3_block(BS, 0, 0, uuid, di.ino, parent, entries) {
        Ok(block) => return Ok(alloc::vec![(0, block)]),
        Err(XfsError::NoSpace) => (),
        Err(e) => return Err(e),
    }
    let mut blocks = Vec::new();
    let mut index = Vec::new();
    let mut best = Vec::new();
    let mut all = alloc::vec![
        DirEntry {
            ino: di.ino,
            name: ".".into(),
            ftype: FileType::Directory
        },
        DirEntry {
            ino: parent,
            name: "..".into(),
            ftype: FileType::Directory
        }
    ];
    all.extend_from_slice(entries);
    let mut start = 0;
    while start < all.len() {
        let db = blocks.len() as u32;
        let mut end = start;
        let mut offset = 64;
        for entry in &all[start..] {
            let size = dir_entry_aligned_len(entry.name.len());
            if offset + size > BS {
                break;
            }
            index.push((
                xfs_da_hashname(entry.name.as_bytes()),
                (db * BS as u32 + offset as u32) / 8,
            ));
            offset += size;
            end += 1;
        }
        if end == start || best.len() + 2 > BS - 64 {
            return Err(XfsError::NoSpace);
        }
        let data = encode_dir3_data_block(BS, 0, 0, uuid, di.ino, &all[start..end])?;
        best.extend_from_slice(&data[50..52]);
        blocks.push((db, data));
        start = end;
    }
    index.sort_unstable();
    let dbs = blocks.len() as u32;
    if index.len() * 8 + 64 + best.len() + 4 <= BS {
        let mut leaf = index_block(0x3df1, di.ino, uuid, &index);
        leaf[BS - 4 - best.len()..BS - 4].copy_from_slice(&best);
        leaf[BS - 4..].copy_from_slice(&dbs.to_be_bytes());
        blocks.push((LEAF, leaf));
    } else {
        let n = index.len().div_ceil(MAX_LEAF).max(2);
        if n > MAX_LEAF {
            return Err(XfsError::NoSpace);
        }
        let mut keys = Vec::new();
        for i in 0..n {
            let addr = LEAF + 1 + i as u32;
            let chunk = &index[i * index.len() / n..(i + 1) * index.len() / n];
            let mut leaf = index_block(0x3dff, di.ino, uuid, chunk);
            if i + 1 < n {
                leaf[..4].copy_from_slice(&(addr + 1).to_be_bytes());
            }
            if i != 0 {
                leaf[4..8].copy_from_slice(&(addr - 1).to_be_bytes());
            }
            blocks.push((addr, leaf));
            keys.push((chunk[chunk.len() - 1].0, addr));
        }
        let mut node = index_block(0x3ebe, di.ino, uuid, &keys);
        node[58..60].copy_from_slice(&1u16.to_be_bytes());
        blocks.push((LEAF, node));
        let mut free = alloc::vec![0;BS];
        free[..4].copy_from_slice(b"XDF3");
        free[24..40].copy_from_slice(&uuid);
        free[40..48].copy_from_slice(&di.ino.to_be_bytes());
        free[52..56].copy_from_slice(&dbs.to_be_bytes());
        free[56..60].copy_from_slice(&dbs.to_be_bytes());
        free[64..64 + best.len()].copy_from_slice(&best);
        blocks.push((2 * LEAF, free));
        blocks.sort_unstable_by_key(|(n, _)| *n);
    }
    Ok(blocks)
}

impl<D: XfsBlockDevice> DiskXfs<D> {
    pub(super) fn rebuild_dir(
        &mut self,
        di: &mut RawDinode,
        parent: u64,
        entries: &[DirEntry],
    ) -> Result<()> {
        let old = self.load_data_extents(di)?;
        let mut existing = BTreeMap::new();
        for e in old {
            if e.state != ExtentState::Normal || existing.len() + e.block_count as usize > 4096 {
                return Err(XfsError::UnsupportedVersion);
            }
            for i in 0..u64::from(e.block_count) {
                existing.insert(e.start_off + i, e.start_block + i);
            }
        }
        let mut maps = Vec::new();
        let mut size = 0;
        for (addr, mut block) in directory_layout(di, parent, entries, self.meta_uuid)? {
            let logical = u64::from(addr);
            let phys = match existing.remove(&logical) {
                Some(v) => v,
                None => self.alloc_blocks_any_ag(self.ino_to_ag(di.ino)?, 1)?.0,
            };
            let off = self.media_offset(phys)?;
            if addr < LEAF || addr == 2 * LEAF {
                block[8..16].copy_from_slice(&(off / 512).to_be_bytes());
                xfs_write_crc(&mut block, 4);
                if addr < LEAF {
                    size += BS as u64;
                }
            } else {
                block[16..24].copy_from_slice(&(off / 512).to_be_bytes());
                xfs_write_crc(&mut block, 12);
            }
            self.dev.write_bytes(off, &block)?;
            insert_or_merge_extent(
                &mut maps,
                Extent {
                    state: ExtentState::Normal,
                    start_off: logical,
                    start_block: phys,
                    block_count: 1,
                },
            )?;
        }
        for (_, phys) in existing {
            self.free_blocks_fsbno(phys, 1)?;
        }
        self.rebuild_maps(di, &maps)?;
        di.size = size;
        Ok(())
    }
}
