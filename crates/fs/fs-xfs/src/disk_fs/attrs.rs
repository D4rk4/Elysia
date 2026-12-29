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
        if self.sb.blocksize != 4096 {
            return Err(XfsError::UnsupportedVersion);
        }
        let offset = |n: u32| -> Result<u64> {
            if n >= ext.block_count {
                return Err(XfsError::InvalidGeometry);
            }
            fsbno_to_byte(
                ext.start_block + u64::from(n),
                self.agblklog,
                self.sb.agblocks,
                4096,
            )
        };
        if ext.block_count > MAX_BLOCKS {
            return Err(XfsError::UnsupportedVersion);
        }
        let mut root = alloc::vec![0;BS];
        self.dev.read_bytes(offset(0)?, &mut root)?;
        check_header(&root, self.meta_uuid, di.ino, offset(0)?)?;
        if read_be_u64(&root, 0) != 0 {
            return Err(XfsError::InvalidGeometry);
        }
        let mut out = Attrs::new();
        let mut last = None;
        let mut used = alloc::collections::BTreeSet::from([0u32]);
        let mut visit = |b: &[u8], high: Option<u32>| -> Result<()> {
            let last_hash = self.decode_leaf(b, di.ino, &mut out, &mut last, &mut used, &offset)?;
            if high.is_some() && high != last_hash {
                return Err(XfsError::InvalidGeometry);
            }
            Ok(())
        };
        match read_be_u16(&root, 8) {
            LEAF => visit(&root, None)?,
            NODE if read_be_u16(&root, 58) == 1 => {
                let count = usize::from(read_be_u16(&root, 56));
                if !(1..=MAX_LEAVES).contains(&count) {
                    return Err(XfsError::InvalidGeometry);
                }
                let ptr = |i: usize| read_be_u32(&root, 68 + 8 * i);
                let mut leaf = alloc::vec![0;BS];
                for i in 0..count {
                    let child = ptr(i);
                    let off = offset(child)?;
                    self.dev.read_bytes(off, &mut leaf)?;
                    check_header(&leaf, self.meta_uuid, di.ino, off)?;
                    let prev = if i == 0 { 0 } else { ptr(i - 1) };
                    let next = if i + 1 == count { 0 } else { ptr(i + 1) };
                    if child == 0
                        || read_be_u16(&leaf, 8) != LEAF
                        || read_be_u32(&leaf, 0) != next
                        || read_be_u32(&leaf, 4) != prev
                    {
                        return Err(XfsError::InvalidGeometry);
                    }
                    visit(&leaf, Some(read_be_u32(&root, 64 + i * 8)))?;
                }
                for i in 0..count {
                    if !used.insert(ptr(i)) {
                        return Err(XfsError::InvalidGeometry);
                    }
                }
            }
            _ => return Err(XfsError::UnsupportedVersion),
        }
        if used.len() != ext.block_count as usize {
            return Err(XfsError::UnsupportedVersion);
        }
        Ok(out)
    }

    fn decode_leaf(
        &self,
        b: &[u8],
        ino: u64,
        out: &mut Attrs,
        last: &mut Option<u32>,
        used: &mut alloc::collections::BTreeSet<u32>,
        offset: &impl Fn(u32) -> Result<u64>,
    ) -> Result<Option<u32>> {
        let count = usize::from(read_be_u16(b, 56));
        if 80 + count * 8 > BS {
            return Err(XfsError::InvalidGeometry);
        }
        let mut high = None;
        for n in 0..count {
            let at = 80 + 8 * n;
            let hash = read_be_u32(b, at);
            if last.is_some_and(|h| h > hash) {
                return Err(XfsError::InvalidGeometry);
            }
            *last = Some(hash);
            high = Some(hash);
            let name_at = usize::from(read_be_u16(b, at + 4));
            let flags = b[at + 6];
            if flags & !7 != 0 || name_at < 80 + 8 * count {
                return Err(XfsError::UnsupportedVersion);
            }
            let local = flags & 1 != 0;
            let payload = name_at + if local { 3 } else { 9 };
            let size = usize::from(*b.get(payload - 1).ok_or(XfsError::InvalidGeometry)?);
            let name = b
                .get(payload..payload + size)
                .ok_or(XfsError::InvalidName)?;
            if size == 0 || xfs_da_hashname(name) != read_be_u32(b, at) {
                return Err(XfsError::InvalidName);
            }
            let key = format_xattr_name(
                flags,
                core::str::from_utf8(name).map_err(|_| XfsError::InvalidName)?,
            );
            let val = if local {
                let start = payload + size;
                let len = usize::from(read_be_u16(b, name_at));
                b.get(start..start + len)
                    .ok_or(XfsError::InvalidGeometry)?
                    .to_vec()
            } else {
                let first = read_be_u32(b, name_at);
                let len = read_be_u32(b, name_at + 4) as usize;
                if first == 0 || len == 0 || len > 65536 {
                    return Err(XfsError::InvalidGeometry);
                }
                let mut value = Vec::with_capacity(len);
                for i in 0..len.div_ceil(REMOTE) {
                    let index = first.checked_add(i as u32).ok_or(XfsError::Overflow)?;
                    if !used.insert(index) {
                        return Err(XfsError::InvalidGeometry);
                    }
                    let pos = offset(index)?;
                    let mut raw = alloc::vec![0;BS];
                    self.dev.read_bytes(pos, &mut raw)?;
                    let bytes = REMOTE.min(len - value.len());
                    if &raw[..4] != b"XARM"
                        || !xfs_check_crc(&raw, 12)
                        || raw[16..32] != self.meta_uuid
                        || read_be_u64(&raw, 32) != ino
                        || read_be_u64(&raw, 40) != pos / 512
                        || read_be_u32(&raw, 4) as usize != value.len()
                        || read_be_u32(&raw, 8) as usize != bytes
                    {
                        return Err(XfsError::InvalidGeometry);
                    }
                    value.extend_from_slice(&raw[56..56 + bytes]);
                }
                value
            };
            if out.insert(key, val).is_some() {
                return Err(XfsError::InvalidName);
            }
        }
        Ok(high)
    }

    pub(super) fn store_attrs(&mut self, di: &mut RawDinode, map: &Attrs) -> Result<()> {
        if let Some(old) = di.attr_mapping()? {
            self.free_blocks_fsbno(old.start_block, u64::from(old.block_count))?;
            di.nblocks = di
                .nblocks
                .checked_sub(u64::from(old.block_count))
                .ok_or(XfsError::ConservationViolation)?;
        }
        di.anextents = 0;
        if map.is_empty() && di.format != 3 {
            di.forkoff = 0;
            di.aformat = 2;
            di.afork.clear();
            return Ok(());
        }
        let data = if di.forkoff != 0 {
            usize::from(di.forkoff) * 8
        } else {
            if di.format == 3 {
                return Err(XfsError::NoSpace);
            }
            used_dfork_len(di).max(64).next_multiple_of(8)
        };
        if data > 320 {
            return Err(XfsError::NoSpace);
        }
        di.forkoff = (data / 8) as u8;
        di.dfork.truncate(data);
        if map.is_empty() {
            di.aformat = 2;
            di.afork.clear();
            return Ok(());
        }
        if let Ok(sf) = encode_attr_sf(map, 336 - data) {
            di.afork = sf;
            di.aformat = 1;
            return Ok(());
        }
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
        let groups = split_leaves(&attrs)?;
        let indexed = groups.len() > 1;
        let metadata = groups.len() + usize::from(indexed);
        let mut blocks = Vec::with_capacity(metadata);
        if indexed {
            let mut node = alloc::vec![0;BS];
            node[56..58].copy_from_slice(&(groups.len() as u16).to_be_bytes());
            node[58..60].copy_from_slice(&1u16.to_be_bytes());
            for (i, range) in groups.iter().enumerate() {
                let at = 64 + i * 8;
                node[at..at + 4].copy_from_slice(&attrs[range.end - 1].0.to_be_bytes());
                node[at + 4..at + 8].copy_from_slice(&((i + 1) as u32).to_be_bytes());
            }
            blocks.push(node);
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
            blocks.push(leaf);
        }
        let total = (metadata + remote.len()) as u64;
        if total > u64::from(MAX_BLOCKS) {
            return Err(XfsError::NoSpace);
        }
        let (block, _) = self.alloc_blocks_any_ag(self.ino_to_ag(di.ino)?, total)?;
        let base = fsbno_to_byte(block, self.agblklog, self.sb.agblocks, 4096)?;
        for (i, (part, chunk)) in remote.iter().enumerate() {
            let off = base + (i + metadata) as u64 * 4096;
            let mut raw = alloc::vec![0;BS];
            raw[..4].copy_from_slice(b"XARM");
            raw[4..8].copy_from_slice(&((*part * REMOTE) as u32).to_be_bytes());
            raw[8..12].copy_from_slice(&(chunk.len() as u32).to_be_bytes());
            raw[16..32].copy_from_slice(&self.meta_uuid);
            raw[32..40].copy_from_slice(&di.ino.to_be_bytes());
            raw[40..48].copy_from_slice(&(off / 512).to_be_bytes());
            raw[48..56].fill(255);
            raw[56..56 + chunk.len()].copy_from_slice(chunk);
            xfs_write_crc(&mut raw, 12);
            self.dev.write_data(off, &raw)?;
        }
        for (i, mut bytes) in blocks.into_iter().enumerate() {
            let off = base + (i * BS) as u64;
            let magic = if indexed && i == 0 { NODE } else { LEAF };
            header(&mut bytes, magic, self.meta_uuid, di.ino, off);
            self.dev.write_bytes(off, &bytes)?;
        }
        di.nblocks += total;
        di.aformat = 2;
        di.anextents = 1;
        di.afork = Extent {
            state: ExtentState::Normal,
            start_off: 0,
            start_block: block,
            block_count: total as u32,
        }
        .encode()?
        .to_vec();
        Ok(())
    }
}

fn pack_leaf<'a>(
    attrs: &[Entry<'a>],
    metadata: usize,
    remote: &mut Vec<(usize, &'a [u8])>,
) -> Result<Vec<u8>> {
    let mut b = alloc::vec![0;BS];
    let index_end = 80 + 8 * attrs.len();
    let mut end = BS;
    for (n, (hash, flags, name, value)) in attrs.iter().enumerate() {
        let (local, len) = entry_len(name, value);
        end = end
            .checked_sub(len.next_multiple_of(4))
            .filter(|&v| v >= index_end)
            .ok_or(XfsError::NoSpace)?;
        let pos = 80 + n * 8;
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
