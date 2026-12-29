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

enum MapLevel<'a> {
    Leaves(&'a [Extent]),
    Branches(u16, &'a [(u64, u64)]),
}

impl MapLevel<'_> {
    fn len(&self) -> usize {
        match self {
            Self::Leaves(extents) => extents.len(),
            Self::Branches(_, children) => children.len(),
        }
    }

    fn encode(
        &self,
        range: core::ops::Range<usize>,
        offset: u64,
        uuid: [u8; 16],
        ino: u64,
    ) -> Result<(u64, Vec<u8>)> {
        let leaf = |records: &[Extent]| encode_bmbt_leaf(BS, offset / 512, 0, uuid, ino, records);
        match self {
            Self::Leaves(extents) => {
                let part = &extents[range];
                Ok((part[0].start_off, leaf(part)?))
            }
            Self::Branches(level, children) => {
                let part = &children[range];
                let mut buf = leaf(&[])?;
                buf[4..6].copy_from_slice(&level.to_be_bytes());
                buf[6..8].copy_from_slice(&(part.len() as u16).to_be_bytes());
                pointers(&mut buf[72..], part);
                Ok((part[0].0, buf))
            }
        }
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
        self.release_metadata_blocks(self.map_blocks(di)?)
    }

    fn release_metadata_blocks(&mut self, blocks: impl IntoIterator<Item = u64>) -> Result<()> {
        for block in blocks {
            self.free_blocks_fsbno(block, 1)?;
        }
        Ok(())
    }

    fn media_offset(&self, block: u64) -> Result<u64> {
        fsbno_to_byte(block, self.agblklog, self.sb.agblocks, BS as u64)
    }

    fn map_level_blocks(
        &mut self,
        preferred: usize,
        available: &mut Vec<u64>,
        n: usize,
    ) -> Result<Vec<u64>> {
        let mut blocks = Vec::with_capacity(n);
        for _ in 0..n {
            blocks.push(match available.pop() {
                Some(b) => b,
                None => self.alloc_blocks_any_ag(preferred, 1)?.0,
            });
        }
        Ok(blocks)
    }

    fn write_map_level(
        &mut self,
        ino: u64,
        level: MapLevel<'_>,
        blocks: &[u64],
    ) -> Result<Vec<(u64, u64)>> {
        let n = blocks.len();
        let count = level.len();
        let mut next = Vec::with_capacity(n);
        for (i, &block) in blocks.iter().enumerate() {
            let range = count * i / n..count * (i + 1) / n;
            let off = self.media_offset(block)?;
            let (key, mut buf) = level.encode(range, off, self.meta_uuid, ino)?;
            if i > 0 {
                buf[8..16].copy_from_slice(&blocks[i - 1].to_be_bytes());
            }
            if i + 1 < n {
                buf[16..24].copy_from_slice(&blocks[i + 1].to_be_bytes());
            }
            xfs_write_crc(&mut buf, 64);
            self.dev.write_bytes(off, &buf)?;
            next.push((key, block));
        }
        Ok(next)
    }

    fn build_map_tree(
        &mut self,
        di: &mut RawDinode,
        exts: &[Extent],
        size: usize,
        available: &mut Vec<u64>,
    ) -> Result<u64> {
        let capacity = size.saturating_sub(4) / 16;
        if capacity == 0 {
            return Err(XfsError::NoSpace);
        }
        let preferred = self.ino_to_ag(di.ino)?;
        let mut allocated = 0;
        let mut children = Vec::new();
        for level in 0..crate::btree::XFS_BTREE_MAXLEVELS - 1 {
            let records = if level == 0 {
                MapLevel::Leaves(exts)
            } else {
                MapLevel::Branches(level, &children)
            };
            let n = records.len().div_ceil(SLOTS);
            if n > 4096 {
                return Err(XfsError::NoSpace);
            }
            let blocks = self.map_level_blocks(preferred, available, n)?;
            children = self.write_map_level(di.ino, records, &blocks)?;
            allocated += n as u64;
            if n <= capacity {
                di.format = 3;
                di.dfork = alloc::vec![0;size];
                di.dfork[..2].copy_from_slice(&(level + 1).to_be_bytes());
                di.dfork[2..4].copy_from_slice(&(n as u16).to_be_bytes());
                pointers(&mut di.dfork[4..], &children);
                return Ok(allocated);
            }
        }
        Err(XfsError::NoSpace)
    }

    pub(super) fn rebuild_maps(&mut self, di: &mut RawDinode, exts: &[Extent]) -> Result<()> {
        let mut available = self.map_blocks(di)?;
        let size = di.max_dfork_len(512);
        let allocated = if exts.len() <= size / 16 {
            di.format = 2;
            di.dfork.clear();
            for e in exts {
                di.dfork.extend_from_slice(&e.encode()?);
            }
            0
        } else {
            self.build_map_tree(di, exts, size, &mut available)?
        };
        self.release_metadata_blocks(available)?;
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

fn index_page(entries: &[DirEntry], db: u32, index: &mut Vec<(u32, u32)>) -> usize {
    use crate::dir2::{dir_entry_aligned_len, xfs_da_hashname};
    let mut offset = 64;
    let before = index.len();
    for entry in entries {
        let size = dir_entry_aligned_len(entry.name.len());
        if offset + size > BS {
            break;
        }
        index.push((
            xfs_da_hashname(entry.name.as_bytes()),
            (db * BS as u32 + offset as u32) / 8,
        ));
        offset += size;
    }
    index.len() - before
}

fn directory_layout(
    di: &RawDinode,
    parent: u64,
    entries: &[DirEntry],
    uuid: [u8; 16],
) -> Result<Vec<(u32, Vec<u8>)>> {
    use crate::dir2::encode_dir3_data_block;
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
        let end = start + index_page(&all[start..], db, &mut index);
        if end == start || best.len() + 2 > BS - 64 {
            return Err(XfsError::NoSpace);
        }
        let data = encode_dir3_data_block(BS, 0, 0, uuid, di.ino, &all[start..end])?;
        best.extend_from_slice(&data[50..52]);
        blocks.push((db, data));
        start = end;
    }
    index.sort_unstable();
    append_index(&mut blocks, &index, &best, di.ino, uuid)?;
    Ok(blocks)
}

fn append_index(
    blocks: &mut Vec<(u32, Vec<u8>)>,
    index: &[(u32, u32)],
    best: &[u8],
    owner: u64,
    uuid: [u8; 16],
) -> Result<()> {
    let dbs = blocks.len() as u32;
    if index.len() * 8 + 64 + best.len() + 4 <= BS {
        let mut leaf = index_block(0x3df1, owner, uuid, index);
        leaf[BS - 4 - best.len()..BS - 4].copy_from_slice(best);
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
            let mut leaf = index_block(0x3dff, owner, uuid, chunk);
            if i + 1 < n {
                leaf[..4].copy_from_slice(&(addr + 1).to_be_bytes());
            }
            if i != 0 {
                leaf[4..8].copy_from_slice(&(addr - 1).to_be_bytes());
            }
            blocks.push((addr, leaf));
            keys.push((chunk[chunk.len() - 1].0, addr));
        }
        let mut node = index_block(0x3ebe, owner, uuid, &keys);
        node[58..60].copy_from_slice(&1u16.to_be_bytes());
        blocks.push((LEAF, node));
        let mut free = alloc::vec![0;BS];
        free[..4].copy_from_slice(b"XDF3");
        free[24..40].copy_from_slice(&uuid);
        free[40..48].copy_from_slice(&owner.to_be_bytes());
        free[52..56].copy_from_slice(&dbs.to_be_bytes());
        free[56..60].copy_from_slice(&dbs.to_be_bytes());
        free[64..64 + best.len()].copy_from_slice(best);
        blocks.push((2 * LEAF, free));
        blocks.sort_unstable_by_key(|(n, _)| *n);
    }
    Ok(())
}

impl<D: XfsBlockDevice> DiskXfs<D> {
    fn existing_dir_blocks(&self, di: &RawDinode) -> Result<BTreeMap<u64, u64>> {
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
        Ok(existing)
    }

    fn write_dir_block(&mut self, addr: u32, phys: u64, block: &mut [u8]) -> Result<Extent> {
        let off = self.media_offset(phys)?;
        if addr < LEAF || addr == 2 * LEAF {
            block[8..16].copy_from_slice(&(off / 512).to_be_bytes());
            xfs_write_crc(block, 4);
        } else {
            block[16..24].copy_from_slice(&(off / 512).to_be_bytes());
            xfs_write_crc(block, 12);
        }
        self.dev.write_bytes(off, block)?;
        Ok(Extent {
            state: ExtentState::Normal,
            start_off: u64::from(addr),
            start_block: phys,
            block_count: 1,
        })
    }

    fn map_directory_blocks(
        &mut self,
        di: &RawDinode,
        blocks: Vec<(u32, Vec<u8>)>,
        existing: &mut BTreeMap<u64, u64>,
    ) -> Result<Vec<Extent>> {
        let preferred = self.ino_to_ag(di.ino)?;
        let mut maps = Vec::new();
        for (addr, mut block) in blocks {
            let phys = match existing.remove(&u64::from(addr)) {
                Some(v) => v,
                None => self.alloc_blocks_any_ag(preferred, 1)?.0,
            };
            let extent = self.write_dir_block(addr, phys, &mut block)?;
            insert_or_merge_extent(&mut maps, extent)?;
        }
        Ok(maps)
    }

    pub(super) fn rebuild_dir(
        &mut self,
        di: &mut RawDinode,
        parent: u64,
        entries: &[DirEntry],
    ) -> Result<()> {
        let mut existing = self.existing_dir_blocks(di)?;
        let blocks = directory_layout(di, parent, entries, self.meta_uuid)?;
        // The layout is sorted by logical block. Only data blocks count toward i_size.
        let size = blocks.partition_point(|(addr, _)| *addr < LEAF) as u64 * BS as u64;
        let maps = self.map_directory_blocks(di, blocks, &mut existing)?;
        self.release_metadata_blocks(existing.into_values())?;
        self.rebuild_maps(di, &maps)?;
        di.size = size;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
