//! Native 4 KiB v5 attribute leaf, with inline or remote values.
use super::*;
use crate::{dir2::xfs_da_hashname, xattr::format_xattr_name};
type Result<T> = core::result::Result<T, XfsError>;
type Attrs = BTreeMap<String, Vec<u8>>;
const BS: usize = 4096;
const REMOTE: usize = BS - 56;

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
        let mut b = alloc::vec![0;BS];
        self.dev.read_bytes(offset(0)?, &mut b)?;
        if !xfs_check_crc(&b, 12)
            || read_be_u16(&b, 8) != 0x3bee
            || b[32..48] != self.meta_uuid
            || read_be_u64(&b, 16) != offset(0)? / 512
            || read_be_u64(&b, 48) != di.ino
            || read_be_u64(&b, 0) != 0
        {
            return Err(XfsError::UnsupportedVersion);
        }
        let count = usize::from(read_be_u16(&b, 56));
        if 80 + count * 8 > BS {
            return Err(XfsError::InvalidGeometry);
        }
        let mut out = Attrs::new();
        for n in 0..count {
            let at = 80 + 8 * n;
            let name_at = usize::from(read_be_u16(&b, at + 4));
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
            if size == 0 || xfs_da_hashname(name) != read_be_u32(&b, at) {
                return Err(XfsError::InvalidName);
            }
            let key = format_xattr_name(
                flags,
                core::str::from_utf8(name).map_err(|_| XfsError::InvalidName)?,
            );
            let val = if local {
                let start = payload + size;
                let len = usize::from(read_be_u16(&b, name_at));
                b.get(start..start + len)
                    .ok_or(XfsError::InvalidGeometry)?
                    .to_vec()
            } else {
                let first = read_be_u32(&b, name_at);
                let len = read_be_u32(&b, name_at + 4) as usize;
                if first == 0 || len > 65536 {
                    return Err(XfsError::InvalidGeometry);
                }
                let mut value = Vec::with_capacity(len);
                for i in 0..len.div_ceil(REMOTE) {
                    let pos = offset(first.checked_add(i as u32).ok_or(XfsError::Overflow)?)?;
                    let mut raw = alloc::vec![0;BS];
                    self.dev.read_bytes(pos, &mut raw)?;
                    let bytes = REMOTE.min(len - value.len());
                    if &raw[..4] != b"XARM"
                        || !xfs_check_crc(&raw, 12)
                        || raw[16..32] != self.meta_uuid
                        || read_be_u64(&raw, 32) != di.ino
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
        Ok(out)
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
        let mut b = alloc::vec![0;BS];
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
        let index_end = 80 + 8 * attrs.len();
        if index_end > BS {
            return Err(XfsError::NoSpace);
        }
        let mut end = BS;
        let mut remote = Vec::new();
        for (n, (hash, flags, name, value)) in attrs.iter().enumerate() {
            let local = value.len() + name.len() + 3 < BS * 3 / 4;
            let len = if local {
                3 + name.len() + value.len()
            } else {
                11 + name.len()
            };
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
                b[end..end + 4].copy_from_slice(&((remote.len() + 1) as u32).to_be_bytes());
                b[end + 4..end + 8].copy_from_slice(&(value.len() as u32).to_be_bytes());
                b[end + 8] = name.len() as u8;
                b[end + 9..end + 9 + name.len()].copy_from_slice(name);
                remote.extend(value.chunks(REMOTE).enumerate());
            }
        }
        let total = 1 + remote.len() as u64;
        let (block, _) = self.alloc_blocks_any_ag(self.ino_to_ag(di.ino)?, total)?;
        let base = fsbno_to_byte(block, self.agblklog, self.sb.agblocks, 4096)?;
        for (i, (part, chunk)) in remote.iter().enumerate() {
            let off = base + (i + 1) as u64 * 4096;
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
        b[8..10].copy_from_slice(&0x3beeu16.to_be_bytes());
        b[16..24].copy_from_slice(&(base / 512).to_be_bytes());
        b[32..48].copy_from_slice(&self.meta_uuid);
        b[48..56].copy_from_slice(&di.ino.to_be_bytes());
        for (off, n) in [
            (56, attrs.len()),
            (58, BS - end),
            (60, end),
            (64, index_end),
            (66, end - index_end),
        ] {
            b[off..off + 2].copy_from_slice(&(n as u16).to_be_bytes());
        }
        xfs_write_crc(&mut b, 12);
        self.dev.write_bytes(base, &b)?;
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
