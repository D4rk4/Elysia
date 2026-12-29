//! Native 4 KiB v5 attributes. One optional DA3 node indexes linked leaves.
use super::*;
use crate::{dir2::xfs_da_hashname, xattr::format_xattr_name};
type Result<T> = core::result::Result<T, XfsError>;
type Attrs = BTreeMap<String, Vec<u8>>;
const BS: usize = 4096;
const REMOTE: usize = BS - 56;
const NODE: u16 = 0x3ebe;
const LEAF: u16 = 0x3bee;
const MAX_LEAVES: usize = (BS - 64) / 8;
const MAX_BLOCKS: u32 = 4096;

fn check_header(b: &[u8], uuid: [u8; 16], ino: u64, off: u64) -> Result<()> {
    if !xfs_check_crc(b, 12)
        || b[32..48] != uuid
        || read_be_u64(b, 16) != off / 512
        || read_be_u64(b, 48) != ino
    {
        return Err(XfsError::InvalidGeometry);
    }
    Ok(())
}

fn header(b: &mut [u8], magic: u16, uuid: [u8; 16], ino: u64, off: u64) {
    b[8..10].copy_from_slice(&magic.to_be_bytes());
    b[16..24].copy_from_slice(&(off / 512).to_be_bytes());
    b[32..48].copy_from_slice(&uuid);
    b[48..56].copy_from_slice(&ino.to_be_bytes());
    xfs_write_crc(b, 12);
}

// Payload length includes the legacy on-disk alignment of remote entries.
fn entry_len(name: &[u8], value: &[u8]) -> (bool, usize) {
    let len = 3 + name.len() + value.len();
    if len < BS * 3 / 4 {
        (true, len)
    } else {
        (false, 11 + name.len())
    }
}

type Entry<'a> = (u32, u8, &'a [u8], &'a Vec<u8>);

fn split_leaves(entries: &[Entry<'_>]) -> Result<Vec<core::ops::Range<usize>>> {
    let mut groups = Vec::new();
    let mut start = 0;
    let mut used = 80;
    for (i, (_, _, name, value)) in entries.iter().enumerate() {
        let bytes = 8 + entry_len(name, value).1.next_multiple_of(4);
        if used + bytes > BS {
            groups.push(start..i);
            if groups.len() >= MAX_LEAVES {
                return Err(XfsError::NoSpace);
            }
            start = i;
            used = 80;
        }
        used += bytes;
    }
    groups.push(start..entries.len());
    Ok(groups)
}

impl RawDinode {
    pub(super) fn attr_mapping(&self) -> Result<Option<Extent>> {
        if self.anextents == 0 {
            return Ok(None);
        }
        if self.anextents != 1 || self.aformat != 2 || self.afork.len() < 16 {
            return Err(XfsError::UnsupportedVersion);
        }
        let e = Extent::decode(self.afork[..16].try_into().unwrap())?;
        if e.state != ExtentState::Normal || e.start_off != 0 {
            return Err(XfsError::UnsupportedVersion);
        }
        Ok(Some(e))
    }
    pub(super) fn attr_blocks(&self) -> Result<u64> {
        Ok(self.attr_mapping()?.map_or(0, |e| u64::from(e.block_count)))
    }
}

// The index grows upwards from the leaf header, the payloads downwards
// from the end of the block. The two regions can touch but never overlap.
fn leaf_entry_offset(count: usize) -> usize {
    80 + count * 8
}

fn blank_block() -> Vec<u8> {
    alloc::vec![0; BS]
}

struct AttrReader<'a, D: XfsBlockDevice> {
    fs: &'a DiskXfs<D>,
    ino: u64,
    ext: Extent,
    used: alloc::collections::BTreeSet<u32>,
    last_hash: Option<u32>,
    attrs: Attrs,
}

impl<D: XfsBlockDevice> AttrReader<'_, D> {
    // All blocks in the fork, including the root and remote chunks, have
    // disjoint roles. Claim each once before doing any I/O to its address.
    fn read_block(&mut self, n: u32, buf: &mut [u8]) -> Result<u64> {
        if n >= self.ext.block_count || !self.used.insert(n) {
            return Err(XfsError::InvalidGeometry);
        }
        let off = fsbno_to_byte(
            self.ext.start_block + u64::from(n),
            self.fs.agblklog,
            self.fs.sb.agblocks,
            4096,
        )?;
        self.fs.dev.read_bytes(off, buf)?;
        Ok(off)
    }

    fn read_da(&mut self, n: u32, buf: &mut [u8]) -> Result<()> {
        let off = self.read_block(n, buf)?;
        check_header(buf, self.fs.meta_uuid, self.ino, off)
    }

    fn read_tree(mut self) -> Result<Attrs> {
        let mut root = blank_block();
        self.read_da(0, &mut root)?;
        if read_be_u64(&root, 0) != 0 {
            return Err(XfsError::InvalidGeometry);
        }
        match read_be_u16(&root, 8) {
            LEAF => {
                self.decode_leaf(&root)?;
            }
            NODE if read_be_u16(&root, 58) == 1 => self.decode_node(&root)?,
            _ => return Err(XfsError::UnsupportedVersion),
        }
        if self.used.len() != self.ext.block_count as usize {
            return Err(XfsError::UnsupportedVersion);
        }
        Ok(self.attrs)
    }

    fn decode_node(&mut self, root: &[u8]) -> Result<()> {
        let count = usize::from(read_be_u16(root, 56));
        if !(1..=MAX_LEAVES).contains(&count) {
            return Err(XfsError::InvalidGeometry);
        }
        let (records, _) = root[64..64 + count * 8].as_chunks::<8>();
        let mut records = records.iter().peekable();
        let mut prev = 0;
        let mut leaf = blank_block();
        while let Some(record) = records.next() {
            let child = read_be_u32(record, 4);
            let next = records.peek().map_or(0, |r| read_be_u32(*r, 4));
            self.read_da(child, &mut leaf)?;
            if read_be_u16(&leaf, 8) != LEAF
                || read_be_u32(&leaf, 0) != next
                || read_be_u32(&leaf, 4) != prev
            {
                return Err(XfsError::InvalidGeometry);
            }
            if self.decode_leaf(&leaf)? != Some(read_be_u32(record, 0)) {
                return Err(XfsError::InvalidGeometry);
            }
            prev = child;
        }
        Ok(())
    }

    fn decode_leaf(&mut self, b: &[u8]) -> Result<Option<u32>> {
        let end = leaf_entry_offset(usize::from(read_be_u16(b, 56)));
        let index = b.get(80..end).ok_or(XfsError::InvalidGeometry)?;
        let mut high = None;
        let (slots, _) = index.as_chunks::<8>();
        for slot in slots {
            let hash = read_be_u32(slot, 0);
            if self.last_hash.is_some_and(|h| h > hash) {
                return Err(XfsError::InvalidGeometry);
            }
            let (key, val) = self.decode_entry(b, slot, hash, end)?;
            if self.attrs.insert(key, val).is_some() {
                return Err(XfsError::InvalidName);
            }
            self.last_hash = Some(hash);
            high = Some(hash);
        }
        Ok(high)
    }

    fn decode_entry(
        &mut self,
        b: &[u8],
        slot: &[u8],
        hash: u32,
        end: usize,
    ) -> Result<(String, Vec<u8>)> {
        let at = usize::from(read_be_u16(slot, 4));
        let flags = slot[6];
        if flags & !7 != 0 || at < end {
            return Err(XfsError::UnsupportedVersion);
        }
        let local = flags & 1 != 0;
        let payload = at + if local { 3 } else { 9 };
        let size = usize::from(*b.get(payload - 1).ok_or(XfsError::InvalidGeometry)?);
        let (name, data) = b[payload..]
            .split_at_checked(size)
            .ok_or(XfsError::InvalidName)?;
        let key = decode_key(flags, hash, name)?;
        let value = if local {
            let len = usize::from(read_be_u16(b, at));
            data.get(..len)
                .map(<[u8]>::to_vec)
                .ok_or(XfsError::InvalidGeometry)
        } else {
            self.read_remote(read_be_u32(b, at), read_be_u32(b, at + 4) as usize)
        }?;
        Ok((key, value))
    }

    fn read_remote(&mut self, first: u32, len: usize) -> Result<Vec<u8>> {
        if !(1..=65536).contains(&len) {
            return Err(XfsError::InvalidGeometry);
        }
        let mut value = Vec::with_capacity(len);
        let mut raw = blank_block();
        for i in 0..len.div_ceil(REMOTE) {
            let index = first.checked_add(i as u32).ok_or(XfsError::Overflow)?;
            let pos = self.read_block(index, &mut raw)?;
            let bytes = REMOTE.min(len - value.len());
            self.check_remote_header(&raw, pos, value.len(), bytes)?;
            value.extend_from_slice(&raw[56..56 + bytes]);
        }
        Ok(value)
    }

    fn check_remote_header(&self, raw: &[u8], pos: u64, offset: usize, bytes: usize) -> Result<()> {
        if &raw[..4] != b"XARM"
            || !xfs_check_crc(raw, 12)
            || raw[16..32] != self.fs.meta_uuid
            || read_be_u64(raw, 32) != self.ino
            || read_be_u64(raw, 40) != pos / 512
            || read_be_u32(raw, 4) as usize != offset
            || read_be_u32(raw, 8) as usize != bytes
        {
            return Err(XfsError::InvalidGeometry);
        }
        Ok(())
    }
}

fn decode_key(flags: u8, hash: u32, name: &[u8]) -> Result<String> {
    if name.is_empty() || xfs_da_hashname(name) != hash {
        return Err(XfsError::InvalidName);
    }
    let bare = core::str::from_utf8(name).map_err(|_| XfsError::InvalidName)?;
    Ok(format_xattr_name(flags, bare))
}

impl<D: XfsBlockDevice> DiskXfs<D> {
    pub(super) fn read_attrs(&self, di: &RawDinode) -> Result<Attrs> {
        if di.forkoff == 0 {
            return Ok(Attrs::new());
        }
        if di.aformat == 1 {
            return decode_attr_sf(&di.afork);
        }
        let Some(ext) = di.attr_mapping()? else {
            return Ok(Attrs::new());
        };
        if self.sb.blocksize != 4096 || ext.block_count > MAX_BLOCKS {
            return Err(XfsError::UnsupportedVersion);
        }
        AttrReader {
            fs: self,
            ino: di.ino,
            ext,
            used: alloc::collections::BTreeSet::new(),
            last_hash: None,
            attrs: Attrs::new(),
        }
        .read_tree()
    }

    fn release_attr_mapping(&mut self, di: &mut RawDinode) -> Result<()> {
        if let Some(old) = di.attr_mapping()? {
            self.free_blocks_fsbno(old.start_block, u64::from(old.block_count))?;
            di.nblocks = di
                .nblocks
                .checked_sub(u64::from(old.block_count))
                .ok_or(XfsError::ConservationViolation)?;
        }
        di.anextents = 0;
        Ok(())
    }

    pub(super) fn store_attrs(&mut self, di: &mut RawDinode, map: &Attrs) -> Result<()> {
        self.release_attr_mapping(di)?;
        if di.try_inline_attrs(map)? {
            return Ok(());
        }
        let attrs = sorted_entries(map)?;
        let ext = self.write_attr_blocks(di.ino, PackedAttrs::pack(&attrs)?)?;
        di.nblocks += u64::from(ext.block_count);
        di.aformat = 2;
        di.anextents = 1;
        di.afork = ext.encode()?.to_vec();
        Ok(())
    }

    fn write_attr_blocks(&mut self, ino: u64, packed: PackedAttrs<'_>) -> Result<Extent> {
        let total = packed.block_count()?;
        let (block, _) = self.alloc_blocks_any_ag(self.ino_to_ag(ino)?, total)?;
        let base = fsbno_to_byte(block, self.agblklog, self.sb.agblocks, 4096)?;
        for (i, (part, chunk)) in packed.remote.into_iter().enumerate() {
            let off = base + (i + packed.blocks.len()) as u64 * 4096;
            let mut raw = blank_block();
            raw[..4].copy_from_slice(b"XARM");
            raw[4..8].copy_from_slice(&((part * REMOTE) as u32).to_be_bytes());
            raw[8..12].copy_from_slice(&(chunk.len() as u32).to_be_bytes());
            raw[16..32].copy_from_slice(&self.meta_uuid);
            raw[32..40].copy_from_slice(&ino.to_be_bytes());
            raw[40..48].copy_from_slice(&(off / 512).to_be_bytes());
            raw[48..56].fill(255);
            raw[56..56 + chunk.len()].copy_from_slice(chunk);
            xfs_write_crc(&mut raw, 12);
            self.dev.write_data(off, &raw)?;
        }
        for (i, (magic, mut bytes)) in packed.blocks.into_iter().enumerate() {
            let off = base + (i * BS) as u64;
            header(&mut bytes, magic, self.meta_uuid, ino, off);
            self.dev.write_bytes(off, &bytes)?;
        }
        Ok(Extent {
            state: ExtentState::Normal,
            start_off: 0,
            start_block: block,
            block_count: total as u32,
        })
    }
}

impl RawDinode {
    fn reserve_attr_fork(&mut self) -> Result<usize> {
        let data = if self.forkoff != 0 {
            usize::from(self.forkoff) * FORKOFF_UNIT
        } else {
            if self.format == 3 {
                return Err(XfsError::NoSpace);
            }
            used_dfork_len(self).max(64).next_multiple_of(FORKOFF_UNIT)
        };
        // Always leave room for a single extent record if shortform overflows.
        if data > DINODE_V3_LITERAL_SIZE - 16 {
            return Err(XfsError::NoSpace);
        }
        self.forkoff = (data / FORKOFF_UNIT) as u8;
        self.dfork.truncate(data);
        Ok(DINODE_V3_LITERAL_SIZE - data)
    }

    fn try_inline_attrs(&mut self, map: &Attrs) -> Result<bool> {
        if map.is_empty() {
            if self.format == 3 {
                // Growing a btree data fork would change the root pointer layout.
                self.reserve_attr_fork()?;
            } else {
                self.forkoff = 0;
            }
            self.aformat = 2;
            self.afork.clear();
            return Ok(true);
        }
        let capacity = self.reserve_attr_fork()?;
        if let Ok(sf) = encode_attr_sf(map, capacity) {
            self.afork = sf;
            self.aformat = 1;
            return Ok(true);
        }
        Ok(false)
    }
}

fn sorted_entries(map: &Attrs) -> Result<Vec<Entry<'_>>> {
    let mut attrs = Vec::new();
    for (key, value) in map {
        let (flags, bare) = split_xattr_name(key)?;
        if value.len() > 65536 {
            return Err(XfsError::NoSpace);
        }
        attrs.push((
            xfs_da_hashname(bare.as_bytes()),
            flags,
            bare.as_bytes(),
            value,
        ));
    }
    attrs.sort_by_key(|e| e.0);
    Ok(attrs)
}

struct PackedAttrs<'a> {
    blocks: Vec<(u16, Vec<u8>)>,
    remote: Vec<(usize, &'a [u8])>,
}

impl<'a> PackedAttrs<'a> {
    fn pack(attrs: &[Entry<'a>]) -> Result<Self> {
        let groups = split_leaves(attrs)?;
        let indexed = groups.len() > 1;
        let metadata = groups.len() + usize::from(indexed);
        let mut blocks = Vec::with_capacity(metadata);
        if indexed {
            let mut node = blank_block();
            node[56..58].copy_from_slice(&(groups.len() as u16).to_be_bytes());
            node[58..60].copy_from_slice(&1u16.to_be_bytes());
            for (i, range) in groups.iter().enumerate() {
                let at = 64 + i * 8;
                node[at..at + 4].copy_from_slice(&attrs[range.end - 1].0.to_be_bytes());
                node[at + 4..at + 8].copy_from_slice(&((i + 1) as u32).to_be_bytes());
            }
            blocks.push((NODE, node));
        }
        let mut remote = Vec::new();
        for range in groups {
            let n = blocks.len();
            let mut leaf = pack_leaf(&attrs[range], metadata, &mut remote)?;
            if n > 0 {
                let next = if n + 1 < metadata { (n + 1) as u32 } else { 0 };
                leaf[..4].copy_from_slice(&next.to_be_bytes());
                leaf[4..8].copy_from_slice(&((n - 1) as u32).to_be_bytes());
            }
            blocks.push((LEAF, leaf));
        }
        Ok(Self { blocks, remote })
    }

    fn block_count(&self) -> Result<u64> {
        let total = (self.blocks.len() + self.remote.len()) as u64;
        if total > u64::from(MAX_BLOCKS) {
            return Err(XfsError::NoSpace);
        }
        Ok(total)
    }
}

fn pack_leaf<'a>(
    attrs: &[Entry<'a>],
    metadata: usize,
    remote: &mut Vec<(usize, &'a [u8])>,
) -> Result<Vec<u8>> {
    let mut b = blank_block();
    let index_end = leaf_entry_offset(attrs.len());
    let mut end = BS;
    for (n, (hash, flags, name, value)) in attrs.iter().enumerate() {
        let (local, len) = entry_len(name, value);
        end = end
            .checked_sub(len.next_multiple_of(4))
            .filter(|&v| v >= index_end)
            .ok_or(XfsError::NoSpace)?;
        let pos = leaf_entry_offset(n);
        b[pos..pos + 4].copy_from_slice(&hash.to_be_bytes());
        b[pos + 4..pos + 6].copy_from_slice(&(end as u16).to_be_bytes());
        b[pos + 6] = flags | u8::from(local);
        if local {
            b[end..end + 2].copy_from_slice(&(value.len() as u16).to_be_bytes());
            b[end + 2] = name.len() as u8;
            b[end + 3..end + 3 + name.len()].copy_from_slice(name);
            b[end + 3 + name.len()..end + len].copy_from_slice(value);
        } else {
            b[end..end + 4].copy_from_slice(&((remote.len() + metadata) as u32).to_be_bytes());
            b[end + 4..end + 8].copy_from_slice(&(value.len() as u32).to_be_bytes());
            b[end + 8] = name.len() as u8;
            b[end + 9..end + 9 + name.len()].copy_from_slice(name);
            remote.extend(value.chunks(REMOTE).enumerate());
        }
    }
    for (off, n) in [
        (56, attrs.len()),
        (58, BS - end),
        (60, end),
        (64, index_end),
        (66, end - index_end),
    ] {
        b[off..off + 2].copy_from_slice(&(n as u16).to_be_bytes());
    }
    Ok(b)
}

#[cfg(test)]
mod tests;
