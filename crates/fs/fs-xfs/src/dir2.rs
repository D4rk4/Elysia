//! XFS v5 `dir2`/`dir3` directory codec (shortform `SF`, single-block `XDB3`, multi-block `XDD3`).

use crate::XfsError;
use crate::crc32c::{xfs_check_crc, xfs_write_crc};
use crate::dir::{DirEntry, FileType, validate_name};
use crate::sb::{read_be_u16, read_be_u32, read_be_u64};
use alloc::string::String;
use alloc::vec::Vec;

/// Magic for v3 single-block directory (`"XDB3"`).
pub const XFS_DIR3_BLOCK_MAGIC: u32 = 0x5844_4233;
/// Magic for v3 multi-block directory data block (`"XDD3"`).
pub const XFS_DIR3_DATA_MAGIC: u32 = 0x5844_4433;
/// Header size of v3 `XDB3` / `XDD3` blocks in bytes.
pub const XFS_DIR3_DATA_HDR_SIZE: usize = 64;
/// Byte offset of `hdr.crc` inside `XDB3` / `XDD3`.
pub const XFS_DIR3_DATA_CRC_OFFSET: usize = 4;
/// Unused directory slot tag (`0xFFFF`).
pub const XFS_DIR2_DATA_FREE_TAG: u16 = 0xffff;
/// Logical byte offset where `dir2` leaf blocks start (`32 GiB`).
pub const XFS_DIR2_LEAF_OFFSET: u64 = 32 * 1024 * 1024 * 1024;
/// Maximum byte offset allowed in shortform directory representation.
pub const XFS_DIR2_SF_MAX_BYTES: usize = 156;

/// Public XFS directory name hash (`xfs_da_hashname`).
#[must_use]
pub const fn xfs_da_hashname(name: &[u8]) -> u32 {
    let mut hash: u32 = 0;
    let mut i = 0usize;
    while i < name.len() {
        hash = hash.rotate_left(7) ^ name[i] as u32;
        i += 1;
    }
    hash
}

fn ftype_from_u8(v: u8) -> Result<FileType, XfsError> {
    match v {
        1 => Ok(FileType::Regular),
        2 => Ok(FileType::Directory),
        3 => Ok(FileType::Character),
        4 => Ok(FileType::Block),
        5 => Ok(FileType::Fifo),
        6 => Ok(FileType::Socket),
        7 => Ok(FileType::Symlink),
        _ => Err(XfsError::InvalidFileType),
    }
}

fn sf_ino_bytes(i8count: u8) -> usize {
    if i8count == 0 { 4 } else { 8 }
}

fn sf_size(entries: &[DirEntry], ino_bytes: usize) -> Result<usize, XfsError> {
    let mut size = 2 + ino_bytes;
    for entry in entries {
        validate_name(&entry.name)?;
        // One name length, two bytes of offset, then the name, type and inode.
        size = size
            .checked_add(4 + entry.name.len() + ino_bytes)
            .ok_or(XfsError::Overflow)?;
    }
    Ok(size)
}

fn decode_name(bytes: &[u8]) -> Result<String, XfsError> {
    let name = core::str::from_utf8(bytes).map_err(|_| XfsError::InvalidName)?;
    validate_name(name)?;
    Ok(String::from(name))
}

fn read_sf_ino(bytes: &[u8]) -> u64 {
    if bytes.len() == 8 {
        read_be_u64(bytes, 0)
    } else {
        u64::from(read_be_u32(bytes, 0))
    }
}

/// Encodes an XFS v2/v3 shortform directory (`ftype` enabled).
///
/// Chooses 4-byte (`i8count == 0`) or 8-byte (`i8count != 0`) inode encoding
/// automatically based on `parent_ino` and entry inode numbers.
///
/// # Errors
/// Returns [`XfsError::NoSpace`] if the encoded form exceeds `max_bytes` or either count exceeds 255.
pub fn encode_sf_dir(
    parent_ino: u64,
    entries: &[DirEntry],
    max_bytes: usize,
) -> Result<Vec<u8>, XfsError> {
    if entries.len() > u8::MAX as usize {
        return Err(XfsError::NoSpace);
    }
    // count excludes the parent. i8count includes it and selects one common
    // field width for all inode numbers in this directory.
    let i8count = usize::from(parent_ino > u32::MAX as u64)
        + entries.iter().filter(|e| e.ino > u32::MAX as u64).count();
    let i8count = u8::try_from(i8count).map_err(|_| XfsError::NoSpace)?;
    let ino_bytes = sf_ino_bytes(i8count);
    let size = sf_size(entries, ino_bytes)?;
    if size > max_bytes {
        return Err(XfsError::NoSpace);
    }
    let mut out = Vec::with_capacity(size);
    out.push(entries.len() as u8);
    out.push(i8count);
    let ino_start = 8 - ino_bytes;
    out.extend_from_slice(&parent_ino.to_be_bytes()[ino_start..]);
    // XFS dir3 shortform offset hints mirror block offsets after `.` (16 B at 64) and `..` (16 B at 80).
    let mut off_hint = (XFS_DIR3_DATA_HDR_SIZE
        + dir_entry_aligned_len(b".".len())
        + dir_entry_aligned_len(b"..".len())) as u16;
    for e in entries {
        out.push(e.name.len() as u8);
        out.extend_from_slice(&off_hint.to_be_bytes());
        out.extend_from_slice(e.name.as_bytes());
        out.push(e.ftype as u8);
        out.extend_from_slice(&e.ino.to_be_bytes()[ino_start..]);
        off_hint = off_hint.saturating_add(dir_entry_aligned_len(e.name.len()) as u16);
    }
    Ok(out)
}

/// Decodes an XFS v2/v3 shortform directory (`ftype` enabled), returning `(parent_ino, entries)`.
///
/// # Errors
/// Returns [`XfsError`] on truncation, invalid counts, invalid name, or unsupported file type.
pub fn decode_sf_dir(buf: &[u8]) -> Result<(u64, Vec<DirEntry>), XfsError> {
    if buf.len() < 6 {
        return Err(XfsError::BufferTooShort);
    }
    let count = usize::from(buf[0]);
    let i8count = buf[1];
    if usize::from(i8count) > count + 1 {
        return Err(XfsError::InvalidGeometry);
    }
    let ino_bytes = sf_ino_bytes(i8count);
    let (parent, mut rest) = buf[2..]
        .split_at_checked(ino_bytes)
        .ok_or(XfsError::BufferTooShort)?;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        entries.push(decode_sf_entry(&mut rest, ino_bytes)?);
    }
    Ok((read_sf_ino(parent), entries))
}

fn decode_sf_entry(bytes: &mut &[u8], ino_bytes: usize) -> Result<DirEntry, XfsError> {
    let (&[name_len, _, _], body) = bytes.split_first_chunk().ok_or(XfsError::BufferTooShort)?;
    if name_len == 0 {
        return Err(XfsError::BufferTooShort);
    }
    let (name, body) = body
        .split_at_checked(usize::from(name_len))
        .ok_or(XfsError::BufferTooShort)?;
    let (&kind, body) = body.split_first().ok_or(XfsError::BufferTooShort)?;
    let (ino, rest) = body
        .split_at_checked(ino_bytes)
        .ok_or(XfsError::BufferTooShort)?;
    let entry = DirEntry {
        name: decode_name(name)?,
        ftype: ftype_from_u8(kind)?,
        ino: read_sf_ino(ino),
    };
    *bytes = rest;
    Ok(entry)
}

#[inline]
pub(crate) const fn dir_entry_aligned_len(name_len: usize) -> usize {
    // 8 (ino) + 1 (namelen) + name_len + 1 (ftype) + 2 (tag), rounded up to 8 bytes.
    (8 + 1 + name_len + 1 + 2).next_multiple_of(8)
}

fn directory_buffer(size: usize) -> Vec<u8> {
    alloc::vec![0; size]
}

fn dir3_header(
    size: usize,
    magic: u32,
    blkno: u64,
    lsn: u64,
    uuid: [u8; 16],
    owner: u64,
) -> Vec<u8> {
    let mut buf = directory_buffer(size);
    buf[..4].copy_from_slice(&magic.to_be_bytes());
    buf[8..16].copy_from_slice(&blkno.to_be_bytes());
    buf[16..24].copy_from_slice(&lsn.to_be_bytes());
    buf[24..40].copy_from_slice(&uuid);
    buf[40..48].copy_from_slice(&owner.to_be_bytes());
    buf
}

fn dir3_leaf_bytes(count: usize) -> Result<usize, XfsError> {
    count
        .checked_mul(8)
        .and_then(|bytes| bytes.checked_add(8)) // block tail { count, stale }
        .ok_or(XfsError::Overflow)
}

fn write_dir3_entry(
    data: &mut [u8],
    off: usize,
    ino: u64,
    name: &[u8],
    ftype: FileType,
) -> Result<usize, XfsError> {
    let len = dir_entry_aligned_len(name.len());
    let end = off + len;
    let slot = data.get_mut(off..end).ok_or(XfsError::NoSpace)?;
    slot[..8].copy_from_slice(&ino.to_be_bytes());
    slot[8] = name.len() as u8;
    slot[9..9 + name.len()].copy_from_slice(name);
    slot[9 + name.len()] = ftype as u8;
    slot[len - 2..].copy_from_slice(&(off as u16).to_be_bytes());
    Ok(end)
}

// The slice ends at the embedded leaf array for XDB3, at block end for XDD3.
fn write_dir3_free(data: &mut [u8], off: usize) {
    let free = &mut data[off..];
    let len = free.len();
    if len >= 8 {
        free[..2].copy_from_slice(&XFS_DIR2_DATA_FREE_TAG.to_be_bytes());
        free[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        free[len - 2..].copy_from_slice(&(off as u16).to_be_bytes());
        // bestfree[0] points to this single unused slot.
        data[48..50].copy_from_slice(&(off as u16).to_be_bytes());
        data[50..52].copy_from_slice(&(len as u16).to_be_bytes());
    }
}

fn write_dir3_indexed_data(
    data: &mut [u8],
    self_ino: u64,
    parent_ino: u64,
    entries: &[DirEntry],
) -> Result<Vec<(u32, u32)>, XfsError> {
    let mut leaf = Vec::with_capacity(entries.len() + 2);
    let mut off = XFS_DIR3_DATA_HDR_SIZE;
    let mut add = |ino, name: &[u8], ftype| -> Result<(), XfsError> {
        let end = write_dir3_entry(data, off, ino, name, ftype)?;
        leaf.push((xfs_da_hashname(name), (off / 8) as u32));
        off = end;
        Ok(())
    };
    add(self_ino, b".", FileType::Directory)?;
    add(parent_ino, b"..", FileType::Directory)?;
    for entry in entries {
        validate_name(&entry.name)?;
        add(entry.ino, entry.name.as_bytes(), entry.ftype)?;
    }
    write_dir3_free(data, off);
    leaf.sort_unstable();
    Ok(leaf)
}

/// Encodes a single-block XFS v3 directory (`XDB3`) containing `.`, `..`, and `entries`,
/// complete with sorted hash leaf array, block tail, and CRC32C.
///
/// # Errors
/// Returns [`XfsError::NoSpace`] if all entries + leaf index do not fit inside `blocksize`.
pub fn encode_dir3_block(
    blocksize: usize,
    blkno: u64,
    lsn: u64,
    uuid: [u8; 16],
    self_ino: u64,
    parent_ino: u64,
    entries: &[DirEntry],
) -> Result<Vec<u8>, XfsError> {
    if blocksize < XFS_DIR3_DATA_HDR_SIZE + 64 {
        return Err(XfsError::InvalidGeometry);
    }
    let total_entries = entries.len().checked_add(2).ok_or(XfsError::Overflow)?;
    let leaf_bytes = dir3_leaf_bytes(total_entries)?;
    let data_limit = blocksize.checked_sub(leaf_bytes).ok_or(XfsError::NoSpace)?;
    let mut buf = dir3_header(blocksize, XFS_DIR3_BLOCK_MAGIC, blkno, lsn, uuid, self_ino);
    let (data, index) = buf.split_at_mut(data_limit);
    let leaf_items = write_dir3_indexed_data(data, self_ino, parent_ino, entries)?;
    for (slot, (hash, address)) in index.as_chunks_mut::<8>().0.iter_mut().zip(&leaf_items) {
        slot[..4].copy_from_slice(&hash.to_be_bytes());
        slot[4..].copy_from_slice(&address.to_be_bytes());
    }
    let tail_off = blocksize - 8;
    buf[tail_off..tail_off + 4].copy_from_slice(&(leaf_items.len() as u32).to_be_bytes());
    buf[tail_off + 4..tail_off + 8].copy_from_slice(&0u32.to_be_bytes()); // stale = 0

    if !xfs_write_crc(&mut buf, XFS_DIR3_DATA_CRC_OFFSET) {
        return Err(XfsError::InvalidGeometry);
    }
    Ok(buf)
}

/// Encodes a multi-block XFS v3 directory data block (`XDD3`) with CRC32C.
///
/// # Errors
/// Returns [`XfsError::NoSpace`] if `entries` exceed `blocksize`.
pub fn encode_dir3_data_block(
    blocksize: usize,
    blkno: u64,
    lsn: u64,
    uuid: [u8; 16],
    self_ino: u64,
    entries: &[DirEntry],
) -> Result<Vec<u8>, XfsError> {
    if blocksize < XFS_DIR3_DATA_HDR_SIZE + 16 {
        return Err(XfsError::InvalidGeometry);
    }
    let mut buf = dir3_header(blocksize, XFS_DIR3_DATA_MAGIC, blkno, lsn, uuid, self_ino);
    let mut off = XFS_DIR3_DATA_HDR_SIZE;
    for e in entries {
        if e.ftype != FileType::Directory || !matches!(e.name.as_str(), "." | "..") {
            validate_name(&e.name)?;
        }
        off = write_dir3_entry(&mut buf, off, e.ino, e.name.as_bytes(), e.ftype)?;
    }
    write_dir3_free(&mut buf, off);
    if !xfs_write_crc(&mut buf, XFS_DIR3_DATA_CRC_OFFSET) {
        return Err(XfsError::InvalidGeometry);
    }
    Ok(buf)
}

fn verify_dir3_header(
    buf: &[u8],
    expected_owner_ino: u64,
    expected_uuid: &[u8; 16],
) -> Result<u32, XfsError> {
    if buf.len() < XFS_DIR3_DATA_HDR_SIZE + 8 {
        return Err(XfsError::BufferTooShort);
    }
    let magic = read_be_u32(buf, 0);
    if magic != XFS_DIR3_BLOCK_MAGIC && magic != XFS_DIR3_DATA_MAGIC {
        return Err(XfsError::BadMagic);
    }
    if !xfs_check_crc(buf, XFS_DIR3_DATA_CRC_OFFSET) {
        return Err(XfsError::BadCrc);
    }
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&buf[24..40]);
    if &uuid != expected_uuid || read_be_u64(buf, 40) != expected_owner_ino {
        return Err(XfsError::InvalidGeometry);
    }
    Ok(magic)
}

fn dir3_data(buf: &[u8], magic: u32) -> Result<&[u8], XfsError> {
    let end = if magic == XFS_DIR3_BLOCK_MAGIC {
        let count = read_be_u32(buf, buf.len() - 8) as usize;
        buf.len()
            .checked_sub(dir3_leaf_bytes(count)?)
            .ok_or(XfsError::InvalidGeometry)?
    } else {
        buf.len()
    };
    buf.get(XFS_DIR3_DATA_HDR_SIZE..end)
        .ok_or(XfsError::InvalidGeometry)
}

fn decode_dir3_entry(
    data: &[u8],
    parent: &mut Option<u64>,
    entries: &mut Vec<DirEntry>,
) -> Result<usize, XfsError> {
    if data.len() < dir_entry_aligned_len(b".".len()) {
        return Err(XfsError::BufferTooShort);
    }
    let ino = read_be_u64(data, 0);
    let namelen = usize::from(data[8]);
    let step = dir_entry_aligned_len(namelen);
    if namelen == 0 || step > data.len() {
        return Err(XfsError::InvalidGeometry);
    }
    let ftype = ftype_from_u8(data[9 + namelen])?;
    match &data[9..9 + namelen] {
        b"." => {}
        b".." => *parent = Some(ino),
        name => entries.push(DirEntry {
            ino,
            ftype,
            name: decode_name(name)?,
        }),
    }
    Ok(step)
}

/// Decodes and CRC32C-verifies an `XDB3` or `XDD3` directory block.
///
/// Returns `(parent_ino_if_dotdot_found, entries_excluding_dot_and_dotdot)`.
///
/// # Errors
/// Returns [`XfsError`] on bad magic, CRC mismatch, owner/UUID mismatch, or corrupt entry bounds.
pub fn decode_dir3_block(
    buf: &[u8],
    expected_owner_ino: u64,
    expected_uuid: &[u8; 16],
) -> Result<(Option<u64>, Vec<DirEntry>), XfsError> {
    let magic = verify_dir3_header(buf, expected_owner_ino, expected_uuid)?;
    let mut data = dir3_data(buf, magic)?;
    let mut parent = None;
    let mut entries = Vec::new();
    while !data.is_empty() {
        if data.len() < 8 {
            return Err(XfsError::BufferTooShort);
        }
        let step = if read_be_u16(data, 0) == XFS_DIR2_DATA_FREE_TAG {
            let len = usize::from(read_be_u16(data, 2));
            if len < 4 || len > data.len() {
                return Err(XfsError::InvalidGeometry);
            }
            len
        } else {
            decode_dir3_entry(data, &mut parent, &mut entries)?
        };
        data = &data[step..];
    }
    Ok((parent, entries))
}

struct DirBlockReader<'a, D> {
    dev: &'a D,
    sb: &'a crate::sb::Superblock,
    agblklog: u8,
    span: u64,
    leaf: u64,
    block: Vec<u8>,
}

impl<'a, D: crate::block_dev::XfsBlockDevice> DirBlockReader<'a, D> {
    fn new(dev: &'a D, sb: &'a crate::sb::Superblock, dirblklog: u8) -> Result<Self, XfsError> {
        let bs = u64::from(sb.blocksize);
        let span = 1u64
            .checked_shl(u32::from(dirblklog))
            .ok_or(XfsError::InvalidGeometry)?;
        let dirsize = bs
            .checked_mul(span)
            .filter(|&size| bs != 0 && size <= u64::from(crate::sb::XFS_MAX_BLOCKSIZE))
            .ok_or(XfsError::InvalidGeometry)?;
        Ok(Self {
            dev,
            sb,
            span,
            agblklog: (u32::BITS - sb.agblocks.saturating_sub(1).leading_zeros()) as u8,
            leaf: XFS_DIR2_LEAF_OFFSET / bs,
            block: directory_buffer(dirsize as usize),
        })
    }

    fn data_range(
        &self,
        ext: &crate::extent::Extent,
        next: u64,
    ) -> Result<core::ops::Range<u64>, XfsError> {
        // Leaf, node and free-space blocks live in higher address regions.
        let start = ext.start_off;
        if start >= self.leaf || ext.state == crate::extent::ExtentState::Unwritten {
            return Ok(next..next);
        }
        // Holes may only separate complete directory blocks.
        if start < next
            || (start != next
                && (!next.is_multiple_of(self.span) || !start.is_multiple_of(self.span)))
        {
            return Err(XfsError::InvalidGeometry);
        }
        let count = u64::from(ext.block_count).min(self.leaf - start);
        Ok(start..start + count)
    }

    fn read_fragment(&mut self, ext: &crate::extent::Extent, logical: u64) -> Result<(), XfsError> {
        let bs = u64::from(self.sb.blocksize);
        let fsb = ext
            .start_block
            .checked_add(logical - ext.start_off)
            .ok_or(XfsError::Overflow)?;
        let offset = crate::disk_fs::fsbno_to_byte(fsb, self.agblklog, self.sb.agblocks, bs)?;
        if offset / bs >= self.sb.dblocks {
            return Err(XfsError::InvalidGeometry);
        }
        let pos = ((logical % self.span) * bs) as usize;
        self.dev
            .read_bytes(offset, &mut self.block[pos..pos + bs as usize])
    }
}

/// Read directory data in logical extent order. One directory block may
/// span multiple discontiguous filesystem extents, but has only one CRC.
pub(crate) fn read_dir_blocks<D: crate::block_dev::XfsBlockDevice>(
    dev: &D,
    sb: &crate::sb::Superblock,
    dirblklog: u8,
    exts: &[crate::extent::Extent],
    ino: u64,
    uuid: &[u8; 16],
) -> Result<(Option<u64>, Vec<DirEntry>), XfsError> {
    let mut reader = DirBlockReader::new(dev, sb, dirblklog)?;
    let mut next = 0;
    let mut parent = None;
    let mut entries = Vec::new();
    for ext in exts {
        let range = reader.data_range(ext, next)?;
        next = range.end;
        for logical in range {
            reader.read_fragment(ext, logical)?;
            if (logical + 1).is_multiple_of(reader.span) {
                let (p, items) = decode_dir3_block(&reader.block, ino, uuid)?;
                parent = p.or(parent);
                entries.extend(items);
            }
        }
    }
    if !next.is_multiple_of(reader.span) {
        return Err(XfsError::InvalidGeometry);
    }
    Ok((parent, entries))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_dev::{MemBlockDevice, XfsBlockDevice};
    use crate::extent::Extent;
    use crate::sb::Superblock;

    fn extent(start_off: u64, start_block: u64, block_count: u32) -> Extent {
        Extent {
            state: crate::extent::ExtentState::Normal,
            start_off,
            start_block,
            block_count,
        }
    }

    #[test]
    fn shortform_count_width_and_truncation_boundaries() {
        let limit = u64::from(u32::MAX);
        let empty = encode_sf_dir(limit, &[], 6).unwrap();
        assert_eq!(decode_sf_dir(&empty), Ok((limit, Vec::new())));
        let mut entries = alloc::vec![DirEntry {
            ino:limit, name:"n".into(), ftype:FileType::Regular,
        }; 255];
        let raw = encode_sf_dir(limit, &entries, 2301).unwrap();
        assert_eq!(&raw[..2], &[255, 0]);
        assert_eq!(decode_sf_dir(&raw), Ok((limit, entries.clone())));
        assert_eq!(encode_sf_dir(limit, &entries, 2300), Err(XfsError::NoSpace));
        entries.push(entries[0].clone());
        assert_eq!(
            encode_sf_dir(limit, &entries, usize::MAX),
            Err(XfsError::NoSpace)
        );
        entries.pop();
        for entry in &mut entries {
            entry.ino = limit + 1;
        }
        assert_eq!(
            encode_sf_dir(limit + 1, &entries, usize::MAX),
            Err(XfsError::NoSpace)
        );
        let raw = encode_sf_dir(limit + 1, &entries[..1], 23).unwrap();
        for n in 0..raw.len() {
            assert_eq!(decode_sf_dir(&raw[..n]), Err(XfsError::BufferTooShort));
        }
        for (off, value, error) in [
            (10, 0, XfsError::BufferTooShort),
            (13, 0xff, XfsError::InvalidName),
            (13, b'/', XfsError::InvalidName),
            (14, 8, XfsError::InvalidFileType),
        ] {
            let mut bad = raw.clone();
            bad[off] = value;
            assert_eq!(decode_sf_dir(&bad), Err(error));
        }
    }

    #[test]
    fn indexed_directory_uses_aligned_addresses_and_sorted_hashes() {
        let uuid = [7; 16];
        assert_eq!(xfs_da_hashname(b"abc"), 0x187163);
        assert_eq!(dir_entry_aligned_len(4), 16);
        assert_eq!(dir_entry_aligned_len(5), 24);
        assert_eq!(
            encode_dir3_block(127, 2, 3, uuid, 64, 42, &[]),
            Err(XfsError::InvalidGeometry)
        );
        let empty = encode_dir3_block(128, 2, 3, uuid, 64, 42, &[]).unwrap();
        assert_eq!(&empty[48..52], &[0, 96, 0, 8]);
        assert_eq!(&empty[96..104], &[255, 255, 0, 8, 0, 0, 0, 96]);
        assert_eq!(
            decode_dir3_block(&empty, 64, &uuid),
            Ok((Some(42), Vec::new()))
        );
        let entries = [DirEntry {
            ino: 68,
            name: "a".into(),
            ftype: FileType::Regular,
        }];
        assert_eq!(
            encode_dir3_block(143, 2, 3, uuid, 64, 42, &entries),
            Err(XfsError::NoSpace)
        );
        let mut full = encode_dir3_block(144, 2, 3, uuid, 64, 42, &entries).unwrap();
        assert_eq!(&full[48..64], &[0; 16]);
        assert_eq!(
            decode_dir3_block(&full, 64, &uuid),
            Ok((Some(42), entries.to_vec()))
        );
        let words: Vec<_> = full[112..]
            .as_chunks::<4>()
            .0
            .iter()
            .copied()
            .map(u32::from_be_bytes)
            .collect();
        assert_eq!(words, [46, 8, 97, 12, 5934, 10, 3, 0]);
        // A corrupt leaf count must not hide entries by overlapping the header.
        for count in [10u32, 18] {
            full[136..140].copy_from_slice(&count.to_be_bytes());
            assert!(xfs_write_crc(&mut full, 4));
            assert_eq!(
                decode_dir3_block(&full, 64, &uuid),
                Err(XfsError::InvalidGeometry)
            );
        }
    }

    #[test]
    fn data_directory_checks_header_free_slots_and_live_entries() {
        let uuid = [7; 16];
        let mut entry = DirEntry {
            ino: 68,
            name: "..".into(),
            ftype: FileType::Regular,
        };
        let encode = |size, entry: &DirEntry| {
            encode_dir3_data_block(size, 2, 3, uuid, 64, core::slice::from_ref(entry))
        };
        assert_eq!(encode(80, &entry), Err(XfsError::InvalidName));
        entry.ftype = FileType::Directory;
        assert_eq!(encode(79, &entry), Err(XfsError::InvalidGeometry));
        let full = encode(80, &entry).unwrap();
        assert_eq!(
            decode_dir3_block(&full, 64, &uuid),
            Ok((Some(68), Vec::new()))
        );
        assert_eq!(
            decode_dir3_block(&full, 64, &[8; 16]),
            Err(XfsError::InvalidGeometry)
        );
        assert_eq!(
            decode_dir3_block(&full[..71], 64, &uuid),
            Err(XfsError::BufferTooShort)
        );
        entry.name = "abcde".into();
        assert_eq!(encode(80, &entry), Err(XfsError::NoSpace));
        for (off, val, err) in [
            (0, 0, XfsError::BadMagic),
            (72, 0, XfsError::InvalidGeometry),
            (72, 5, XfsError::InvalidGeometry),
            (73, 0xff, XfsError::InvalidName),
            (75, 0, XfsError::InvalidFileType),
        ] {
            let mut bad = full.clone();
            bad[off] = val;
            assert!(xfs_write_crc(&mut bad, 4));
            assert_eq!(decode_dir3_block(&bad, 64, &uuid), Err(err));
        }
        let mut free = full[..72].to_vec();
        free[64..66].copy_from_slice(&XFS_DIR2_DATA_FREE_TAG.to_be_bytes());
        for (len, expected) in [
            (3u16, Err(XfsError::InvalidGeometry)),
            (4, Err(XfsError::BufferTooShort)),
            (8, Ok((None, Vec::new()))),
            (9, Err(XfsError::InvalidGeometry)),
        ] {
            free[66..68].copy_from_slice(&len.to_be_bytes());
            assert!(xfs_write_crc(&mut free, 4));
            assert_eq!(decode_dir3_block(&free, 64, &uuid), expected);
        }
    }

    #[test]
    fn directory_ranges_respect_geometry_and_skip_only_complete_holes() {
        let mut sb = Superblock::new(1024, 512, 2, 16).unwrap();
        let mut dev = MemBlockDevice::new(17 * 1024);
        let block = encode_dir3_block(1024, 32, 0, sb.uuid, 64, 42, &[]).unwrap();
        dev.write_bytes(16 * 1024, &block).unwrap();
        let extents = [extent(0, 16, 1)];
        assert_eq!(
            read_dir_blocks(&dev, &sb, 0, &extents, 64, &sb.uuid),
            Ok((Some(42), Vec::new()))
        );
        sb.dblocks = 16;
        assert_eq!(
            read_dir_blocks(&dev, &sb, 0, &extents, 64, &sb.uuid),
            Err(XfsError::InvalidGeometry)
        );

        let reader = DirBlockReader::new(&dev, &sb, 1).unwrap();
        assert_eq!(reader.data_range(&extent(reader.leaf, 99, 2), 4), Ok(4..4));
        for (next, start) in [(0, 1), (1, 2), (2, 0)] {
            assert_eq!(
                reader.data_range(&extent(start, 0, 2), next),
                Err(XfsError::InvalidGeometry)
            );
        }
        assert_eq!(reader.data_range(&extent(1, 8, 2), 1), Ok(1..3));
        assert_eq!(reader.data_range(&extent(4, 8, 2), 2), Ok(4..6));
        assert_eq!(
            DirBlockReader::new(&dev, &sb, 6).unwrap().block.len(),
            65536
        );
        assert!(DirBlockReader::new(&dev, &sb, 7).is_err());
        sb.blocksize = 0;
        assert!(DirBlockReader::new(&dev, &sb, 0).is_err());
    }

    #[test]
    fn read_fragmented_directory_blocks_and_skip_indexes() {
        let sb = Superblock::new(1024, 512, 2, 24).unwrap();
        let mut dev = MemBlockDevice::new(48 * 1024);
        let alpha = DirEntry {
            ino: 65,
            ftype: FileType::Regular,
            name: "alpha".into(),
        };
        let beta = DirEntry {
            ino: 66,
            ftype: FileType::Directory,
            name: "beta".into(),
        };
        let parent = DirEntry {
            ino: 42,
            ftype: FileType::Directory,
            name: "..".into(),
        };
        let first =
            encode_dir3_data_block(2048, 8, 0, sb.uuid, 64, &[parent, alpha.clone()]).unwrap();
        let second =
            encode_dir3_data_block(2048, 56, 0, sb.uuid, 64, core::slice::from_ref(&beta)).unwrap();
        dev.write_bytes(4 * 1024, &first[..1024]).unwrap();
        dev.write_bytes(27 * 1024, &first[1024..]).unwrap();
        dev.write_bytes(28 * 1024, &second).unwrap();

        // AG 1 starts at encoded FSB 32, physical block 24. Index mappings
        // deliberately point outside the device so even a speculative read fails.
        let leaf = XFS_DIR2_LEAF_OFFSET / 1024;
        let exts = [
            extent(0, 4, 1),
            extent(1, 35, 3),
            extent(leaf, 99, 2),
            extent(2 * leaf, 101, 2),
        ];
        assert_eq!(
            read_dir_blocks(&dev, &sb, 1, &exts, 64, &sb.uuid),
            Ok((Some(42), alloc::vec![alpha, beta]))
        );
        dev.write_bytes(29 * 1024, &[1]).unwrap();
        assert_eq!(
            read_dir_blocks(&dev, &sb, 1, &exts, 64, &sb.uuid),
            Err(XfsError::BadCrc)
        );
    }

    #[test]
    fn read_single_block_and_skip_leaf_and_free_space() {
        let sb = Superblock::new(4096, 512, 1, 16).unwrap();
        let block = encode_dir3_block(4096, 0, 0, sb.uuid, 64, 42, &[]).unwrap();
        let dev = MemBlockDevice::from_vec(block);
        let leaf = XFS_DIR2_LEAF_OFFSET / 4096;
        let exts = [extent(0, 0, 1), extent(leaf, 5, 1), extent(2 * leaf, 6, 1)];
        assert_eq!(
            read_dir_blocks(&dev, &sb, 0, &exts, 64, &sb.uuid),
            Ok((Some(42), Vec::new()))
        );
    }

    #[test]
    fn read_skips_whole_holes_and_clips_extents_at_the_leaf_boundary() {
        let sb = Superblock::new(1024, 512, 1, 16).unwrap();
        let block = encode_dir3_data_block(2048, 0, 0, sb.uuid, 64, &[]).unwrap();
        let dev = MemBlockDevice::from_vec(block);
        let leaf = XFS_DIR2_LEAF_OFFSET / 1024;
        let exts = [
            Extent {
                state: crate::extent::ExtentState::Unwritten,
                ..extent(0, 8, 2)
            },
            extent(leaf - 2, 0, 4),
        ];
        assert_eq!(
            read_dir_blocks(&dev, &sb, 1, &exts, 64, &sb.uuid),
            Ok((None, Vec::new()))
        );
        assert_eq!(
            read_dir_blocks(&dev, &sb, 1, &exts, 63, &sb.uuid),
            Err(XfsError::InvalidGeometry)
        );
    }

    #[test]
    fn read_rejects_partial_or_oversized_directory_blocks() {
        let sb = Superblock::new(4096, 512, 1, 16).unwrap();
        let block = encode_dir3_data_block(4096, 0, 0, sb.uuid, 64, &[]).unwrap();
        let dev = MemBlockDevice::from_vec(block);
        for log in [1, 5, u8::MAX] {
            assert_eq!(
                read_dir_blocks(&dev, &sb, log, &[extent(0, 0, 1)], 64, &sb.uuid),
                Err(XfsError::InvalidGeometry)
            );
        }
        let hole = [extent(0, 0, 1), extent(3, 0, 1)];
        assert_eq!(
            read_dir_blocks(&dev, &sb, 1, &hole, 64, &sb.uuid),
            Err(XfsError::InvalidGeometry)
        );
    }

    #[test]
    fn truncated_data_record_has_no_name_length() {
        let mut block = encode_dir3_data_block(1024, 0, 0, [0; 16], 64, &[]).unwrap();
        block[66..68].copy_from_slice(&952u16.to_be_bytes());
        assert!(xfs_write_crc(&mut block, XFS_DIR3_DATA_CRC_OFFSET));
        assert_eq!(
            decode_dir3_block(&block, 64, &[0; 16]),
            Err(XfsError::BufferTooShort)
        );
    }

    #[test]
    fn shortform_mixed_inode_widths_use_linux_counts() {
        let large = 0x1_0000_0042u64;
        // Two entries, only the second requires a wide inode. All three
        // inode fields (including the parent) are stored in eight bytes.
        let raw = [
            2, 1, 0, 0, 0, 0, 0, 0, 0, 64, 1, 0, 96, b'a', 1, 0, 0, 0, 0, 0, 0, 0, 65, 1, 0, 112,
            b'b', 2, 0, 0, 0, 1, 0, 0, 0, 66,
        ];
        let entries = alloc::vec![
            DirEntry {
                ino: 65,
                ftype: FileType::Regular,
                name: "a".into()
            },
            DirEntry {
                ino: large,
                ftype: FileType::Directory,
                name: "b".into()
            },
        ];
        assert_eq!(decode_sf_dir(&raw), Ok((64, entries.clone())));
        assert_eq!(encode_sf_dir(64, &entries, raw.len()).unwrap(), raw);
        let wide_parent = encode_sf_dir(large, &entries, raw.len()).unwrap();
        assert_eq!(&wide_parent[..2], &[2, 2]);
        assert_eq!(decode_sf_dir(&wide_parent), Ok((large, entries)));
    }

    #[test]
    fn shortform_empty_directory_counts_wide_parent() {
        let parent = 0x1_0000_0042u64;
        let raw = [0, 1, 0, 0, 0, 1, 0, 0, 0, 66];
        assert_eq!(decode_sf_dir(&raw), Ok((parent, Vec::new())));
        assert_eq!(encode_sf_dir(parent, &[], raw.len()).unwrap(), raw);
        let mut bad = raw;
        bad[1] = 2;
        assert_eq!(decode_sf_dir(&bad), Err(XfsError::InvalidGeometry));
    }

    #[test]
    fn dir2_sf_and_xdb3_roundtrip_and_crc_tamper() {
        let entries = alloc::vec![
            DirEntry {
                ino: 65,
                ftype: FileType::Regular,
                name: "alpha.txt".into(),
            },
            DirEntry {
                ino: 66,
                ftype: FileType::Directory,
                name: "sub".into(),
            },
        ];
        let sf = encode_sf_dir(64, &entries, XFS_DIR2_SF_MAX_BYTES).unwrap();
        let (parent, dec_sf) = decode_sf_dir(&sf).unwrap();
        assert_eq!(parent, 64);
        assert_eq!(dec_sf, entries);

        let uuid = [0xab; 16];
        let mut blk = encode_dir3_block(4096, 100, 1, uuid, 64, 64, &entries).unwrap();
        let (p2, dec_blk) = decode_dir3_block(&blk, 64, &uuid).unwrap();
        assert_eq!(p2, Some(64));
        assert_eq!(dec_blk, entries);

        blk[72] ^= 0xff;
        assert_eq!(decode_dir3_block(&blk, 64, &uuid), Err(XfsError::BadCrc));
    }
}
