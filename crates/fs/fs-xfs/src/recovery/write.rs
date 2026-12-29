//! Synchronous native v2 buffer transactions. Each commit is checkpointed
//! before another reservation can use its log space. No concurrent writers.
//! Layout: XFS Algorithms & Data Structures, Journaling Log, and the on-disk
//! xfs_log_format.h definitions for XFS_LI_BUF and XFS_TRANS_CHECKPOINT.

use super::{Result, crc};
use crate::{XfsError, block_dev::XfsBlockDevice, sb::read_be_u32};
use alloc::{collections::BTreeMap, vec, vec::Vec};

const BB: usize = 512;
const DATA_MAX: usize = 32 * 1024 - BB;
const TID: u32 = 0x45585953;
#[derive(Clone, Copy, Debug)]
pub(crate) struct Cursor {
    pub(super) previous: u32,
    pub(super) cycle: u32,
    pub(super) block: u32,
    pub(super) capacity: u32,
}
impl Cursor {
    fn lsn(self) -> u64 {
        (u64::from(self.cycle) << 32) | u64::from(self.block)
    }
    fn next_cycle(self) -> Result<u32> {
        let c = self.cycle.checked_add(1).ok_or(XfsError::Overflow)?;
        Ok(if c == crate::xlog::XLOG_NATIVE_HEADER_MAGIC {
            c + 1
        } else {
            c
        })
    }
    pub(super) fn advance(&mut self, n: u32) -> Result<()> {
        self.previous = self.block;
        self.block = self.block.checked_add(n).ok_or(XfsError::Overflow)?;
        if self.block >= self.capacity {
            self.block -= self.capacity;
            self.cycle = self.next_cycle()?;
        }
        Ok(())
    }
    pub(super) fn clean(self, uuid: [u8; 16]) -> Result<Vec<u8>> {
        let mut body = Body::default();
        body.op(0x20, &[0x6e, 0x55, 0, 0, 0, 0, 0, 0]);
        body.encode(uuid, self, self.lsn())
    }
    pub(super) fn submit<D: XfsBlockDevice>(
        self,
        dev: &mut D,
        base: u64,
        bytes: &[u8],
    ) -> Result<()> {
        let n = bytes.len().min((self.capacity - self.block) as usize * BB);
        let mut write = |off, buf: &[u8]| {
            if base == 0 {
                dev.write_external_log(off, buf)
            } else {
                dev.write_bytes(off, buf)
            }
        };
        write(base + u64::from(self.block) * 512, &bytes[..n])?;
        if n < bytes.len() {
            write(base, &bytes[n..])?;
        }
        Ok(())
    }
}

const BUILDER_LIMIT: usize = 16 * 1024 * 1024;

#[derive(Default)]
struct Body {
    ops: u32,
    bytes: Vec<u8>,
}

impl Body {
    fn op(&mut self, flags: u8, payload: &[u8]) {
        self.bytes.extend_from_slice(&TID.to_be_bytes());
        self.bytes
            .extend_from_slice(&(payload.len() as u32).to_be_bytes());
        let client = if flags == 0x20 { 0xaa } else { 0x69 };
        self.bytes.extend_from_slice(&[client, flags, 0, 0]);
        self.bytes.extend_from_slice(payload);
        self.ops += 1;
    }

    fn encode(mut self, uuid: [u8; 16], pos: Cursor, tail: u64) -> Result<Vec<u8>> {
        if self.bytes.is_empty() || self.bytes.len() > DATA_MAX {
            return Err(XfsError::NoSpace);
        }
        self.bytes.resize(self.bytes.len().next_multiple_of(BB), 0);
        let mut h = [0; BB];
        h[..4].copy_from_slice(&crate::xlog::XLOG_NATIVE_HEADER_MAGIC.to_be_bytes());
        h[4..8].copy_from_slice(&pos.cycle.to_be_bytes());
        h[8..12].copy_from_slice(&2u32.to_be_bytes());
        h[12..16].copy_from_slice(&(self.bytes.len() as u32).to_be_bytes());
        h[16..24].copy_from_slice(&pos.lsn().to_be_bytes());
        h[24..32].copy_from_slice(&tail.to_be_bytes());
        h[36..40].copy_from_slice(&pos.previous.to_be_bytes());
        h[40..44].copy_from_slice(&self.ops.to_be_bytes());
        h[300..304].copy_from_slice(&1u32.to_be_bytes());
        h[304..320].copy_from_slice(&uuid);
        h[320..324].copy_from_slice(&32768u32.to_be_bytes());
        for (i, bb) in self.bytes.as_chunks_mut::<BB>().0.iter_mut().enumerate() {
            h[44 + 4 * i..48 + 4 * i].copy_from_slice(&bb[..4]);
            let cycle = if i as u32 + 1 >= pos.capacity - pos.block {
                pos.next_cycle()?
            } else {
                pos.cycle
            };
            bb[..4].copy_from_slice(&cycle.to_be_bytes());
        }
        let mut checksum = crc::digest();
        checksum.update(&h[..328]);
        checksum.update(&self.bytes);
        h[32..36].copy_from_slice(&checksum.finalize().to_le_bytes());
        Ok([&h[..], &self.bytes].concat())
    }
}

// Buffer types are encoded in blf_flags[15:11]. Never infer a type from
// file contents: data writes take a separate path from metadata writes.
fn buffer_type(data: &[u8]) -> Result<u16> {
    match &data[..4] {
        b"AB3B" | b"AB3C" | b"IAB3" | b"FIB3" | b"BMA3" | b"RMB3" | b"R3FC" => Ok(4),
        b"XAGF" => Ok(5),
        b"XAFL" => Ok(6),
        b"XAGI" => Ok(7),
        b"XFSB" => Ok(18),
        _ if data.starts_with(b"IN") => Ok(8),
        _ => directory_buffer_type(data),
    }
}

// Directory data and free-space blocks use a 32-bit magic at byte 0.
// Directory and attribute index blocks use a 16-bit magic at byte 8.
fn directory_buffer_type(data: &[u8]) -> Result<u16> {
    match &data[..4] {
        b"XDB3" => Ok(10),
        b"XDD3" => Ok(11),
        b"XDF3" => Ok(12),
        _ if data[8..10] == [0x3d, 0xf1] => Ok(13),
        _ if data[8..10] == [0x3d, 0xff] => Ok(14),
        _ if data[8..10] == [0x3e, 0xbe] => Ok(15),
        _ if data[8..10] == [0x3b, 0xee] => Ok(16),
        _ => Err(XfsError::UnsupportedVersion),
    }
}

fn buffer_format(offset: u64, data: &[u8], kind: u16) -> Vec<u8> {
    let chunks = data.len() / 128;
    let words = chunks.div_ceil(32);
    let mut f = vec![0; 20 + 4 * words];
    f[0..2].copy_from_slice(&0x123cu16.to_le_bytes());
    f[2..4].copy_from_slice(&2u16.to_le_bytes());
    let flags = (kind << 11)
        | match kind {
            1..=3 => 1 << (kind + 1),
            _ => 0,
        };
    f[4..6].copy_from_slice(&flags.to_le_bytes());
    f[6..8].copy_from_slice(&((data.len() / BB) as u16).to_le_bytes());
    f[8..16].copy_from_slice(&(offset / BB as u64).to_le_bytes());
    f[16..20].copy_from_slice(&(words as u32).to_le_bytes());
    for i in 0..chunks {
        f[20 + i / 8] |= 1 << (i % 8);
    }
    f
}

fn initial_unmount(first: &[u8; 1024], uuid: [u8; 16]) -> bool {
    read_be_u32(first, 0) == crate::xlog::XLOG_NATIVE_HEADER_MAGIC
        && read_be_u32(first, 4) == 1
        && read_be_u32(first, 12) == 512
        && read_be_u32(first, 20) == 0
        && read_be_u32(first, 40) == 1
        && first[304..320] == uuid
        && first[520..522] == [0xaa, 0x20]
        && first[524..526] == [0x6e, 0x55]
}

fn staging_region(off: u64, buf: &[u8], data: bool) -> (u64, usize) {
    if data {
        (off & !4095, 4096)
    } else if buf.len() == 512 && buf.starts_with(b"IN") {
        (off & !16383, 16384)
    } else {
        (off, buf.len())
    }
}

pub(crate) struct Batch {
    rt: Option<(u64, Vec<u8>)>,
    pub(crate) buffer_types: BTreeMap<u64, u16>,
    pub(crate) deferred: super::replay::Deferred,
    base: u64,
    length: u64,
    uuid: [u8; 16],
    meta: BTreeMap<u64, Vec<u8>>,
    data: BTreeMap<u64, Vec<u8>>,
    bytes: usize,
    pub(crate) limit: usize,
    cursor: Cursor,
    pub(crate) reusable: bool,
    pub(crate) quota_inodes: alloc::collections::BTreeSet<u64>,
    pub(crate) pinned: alloc::collections::BTreeSet<u64>,
    pub(crate) freed: Vec<(u64, u64)>,
}

impl Batch {
    pub(crate) fn fresh<D: XfsBlockDevice>(
        dev: &D,
        base: u64,
        length: u64,
        uuid: [u8; 16],
    ) -> Result<Self> {
        let mut first = [0; 1024];
        dev.read_bytes(base, &mut first)?;
        // Insist on the exact geometry of an initial mkfs unmount. Mount has
        // already validated record boundaries, UUID and unmount status.
        if !initial_unmount(&first, uuid) {
            return Err(XfsError::UnsupportedVersion);
        }
        // No stale records, including after a zero sector or a torn append.
        let mut buf = vec![0; 65536];
        let mut off = 1024;
        while off < length {
            let n = (length - off).min(buf.len() as u64) as usize;
            dev.read_bytes(base + off, &mut buf[..n])?;
            if buf[..n].iter().any(|b| *b != 0) {
                return Err(XfsError::InvalidLogRecord);
            }
            off += n as u64;
        }
        let cursor = Cursor {
            block: 2,
            previous: 0,
            cycle: 1,
            capacity: u32::try_from(length / 512).map_err(|_| XfsError::Overflow)?,
        };
        let mut batch = Self::resume(base, uuid, cursor);
        batch.limit = BUILDER_LIMIT;
        batch.reusable = false;
        Ok(batch)
    }
    pub(crate) fn resume(base: u64, uuid: [u8; 16], cursor: Cursor) -> Self {
        Self {
            cursor,
            reusable: true,
            rt: None,
            buffer_types: BTreeMap::new(),
            deferred: Default::default(),
            quota_inodes: Default::default(),
            pinned: Default::default(),
            freed: Vec::new(),
            base,
            length: u64::from(cursor.capacity) * 512,
            uuid,
            meta: BTreeMap::new(),
            data: BTreeMap::new(),
            bytes: 0,
            limit: 64 * 1024 * 1024,
        }
    }

    pub(crate) fn has_data(&self, off: u64) -> bool {
        self.data.contains_key(&off)
    }
    fn check_region(
        &self,
        base: u64,
        len: usize,
        off: u64,
        size: usize,
        capacity: u64,
    ) -> Result<u64> {
        let end = crate::block_dev::check_io_bounds(base, len, capacity)?;
        if !matches!(len, 512 | 4096 | 16384)
            || base % 512 != 0
            || off - base + size as u64 > len as u64
            || (self.base != 0 && base < self.base + self.length && end > self.base)
        {
            return Err(XfsError::InvalidGeometry);
        }
        Ok(end)
    }

    fn check_overlap(&self, base: u64, len: usize, end: u64, data: bool) -> Result<()> {
        for (is_data, map) in [(false, &self.meta), (true, &self.data)] {
            if let Some((&p, v)) = map.range(..end).next_back()
                && p + v.len() as u64 > base
                && !(p == base && v.len() == len && is_data == data)
            {
                return Err(XfsError::ExtentOverlap);
            }
        }
        Ok(())
    }

    pub(crate) fn stage<D: XfsBlockDevice>(
        &mut self,
        dev: &D,
        off: u64,
        buf: &[u8],
        data: bool,
    ) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let (base, len) = staging_region(off, buf, data);
        let end = self.check_region(base, len, off, buf.len(), dev.size_bytes())?;
        self.check_overlap(base, len, end, data)?;
        use alloc::collections::btree_map::Entry;
        let map = if data { &mut self.data } else { &mut self.meta };
        let dest = match map.entry(base) {
            Entry::Occupied(slot) => slot.into_mut(),
            Entry::Vacant(slot) => {
                if len > self.limit.saturating_sub(self.bytes) {
                    return Err(XfsError::NoSpace);
                }
                let mut raw = vec![0; len];
                dev.read_bytes(base, &mut raw)?;
                self.bytes += len;
                slot.insert(raw)
            }
        };
        let inner = (off - base) as usize;
        dest[inner..inner + buf.len()].copy_from_slice(buf);
        Ok(())
    }

    pub(crate) fn patch(&self, off: u64, out: &mut [u8]) {
        let end = off + out.len() as u64;
        for map in [&self.meta, &self.data] {
            for (&p, v) in map.range(off.saturating_sub(16383)..end) {
                let lo = off.max(p);
                let hi = end.min(p + v.len() as u64);
                if lo < hi {
                    out[(lo - off) as usize..(hi - off) as usize]
                        .copy_from_slice(&v[(lo - p) as usize..(hi - p) as usize]);
                }
            }
        }
    }

    fn transaction_bodies(&self) -> Result<Vec<Body>> {
        let mut th = Vec::new();
        for field in [
            0x5452414eu32,
            40,
            TID,
            (self.meta.len() + self.deferred.done.len()) as u32,
        ] {
            th.extend_from_slice(&field.to_le_bytes());
        }
        let mut body = Body::default();
        body.op(1, &[]);
        body.op(0, &th);
        let mut bodies = Vec::new();
        for (&off, bytes) in &self.meta {
            let kind = match self.buffer_types.get(&off) {
                Some(t) => *t,
                None => buffer_type(bytes)?,
            };
            let format = buffer_format(off, bytes, kind);
            if body.bytes.len() + format.len() + bytes.len() + 24 > DATA_MAX {
                bodies.push(core::mem::take(&mut body));
            }
            body.op(0, &format);
            body.op(0, bytes);
        }
        for item in &self.deferred.done {
            if body.bytes.len() + item.len() + 12 > DATA_MAX {
                bodies.push(core::mem::take(&mut body));
            }
            body.op(0, item);
        }
        bodies.push(body);
        let mut commit = Body::default();
        commit.op(2, &[]);
        bodies.push(commit);
        Ok(bodies)
    }

    fn records(&self) -> Result<Vec<Vec<u8>>> {
        let bodies = self.transaction_bodies()?;
        let mut pos = self.cursor;
        let mut encoded = Vec::new();
        let mut reserved = 2u64 + self.deferred.live;
        let tail = if self.deferred.done.is_empty() {
            self.cursor.lsn()
        } else {
            self.deferred.tail
        };
        for body in bodies {
            let bytes = body.encode(self.uuid, pos, tail)?;
            let n = (bytes.len() / BB) as u32;
            reserved += u64::from(n);
            // Preserve the last valid unmount until the commit is durable.
            if reserved + 2 >= u64::from(self.cursor.capacity) {
                return Err(XfsError::NoSpace);
            }
            pos.advance(n)?;
            encoded.push(bytes);
        }
        encoded.push(pos.clean(self.uuid)?);
        pos.advance(2)?;
        Ok(encoded)
    }
    pub(crate) fn stage_rt(&mut self, off: u64, bytes: &[u8], extent_bytes: usize) -> Result<()> {
        // Charge and zero every allocated block past EOF before publishing it.
        let n = bytes.len().next_multiple_of(extent_bytes);
        if self.rt.is_some() || n > self.limit.saturating_sub(self.bytes) {
            return Err(XfsError::NoSpace);
        }
        let mut data = vec![0; n];
        data[..bytes.len()].copy_from_slice(bytes);
        self.rt = Some((off, data));
        self.bytes += n;
        Ok(())
    }
    pub(crate) fn prepare_growth(&mut self, old_end: u64) {
        // No mappings exist in the old filesystem for these blocks.
        self.data.append(&mut self.meta.split_off(&old_end));
    }
    pub(crate) fn check_space(&self) -> Result<()> {
        self.records().map(|_| ())
    }
    fn submit_data<D: XfsBlockDevice>(&self, dev: &mut D) -> Result<()> {
        if let Some((off, bytes)) = &self.rt {
            dev.write_realtime(*off, bytes)?;
        }
        checkpoint(dev, &self.data)
    }

    fn submit_log<D: XfsBlockDevice>(&self, dev: &mut D, log: &[Vec<u8>]) -> Result<Cursor> {
        let mut pos = self.cursor;
        for (i, bytes) in log.iter().enumerate() {
            if i + 1 == log.len() {
                dev.flush()?;
            }
            pos.submit(dev, self.base, bytes)?;
            pos.advance((bytes.len() / BB) as u32)?;
        }
        dev.flush()?;
        Ok(pos)
    }

    pub(crate) fn finish<D: XfsBlockDevice>(self, dev: &mut D) -> Result<()> {
        let records = self.records()?;
        let (clean, log) = records.split_last().ok_or(XfsError::InvalidLogRecord)?;
        self.submit_data(dev)?;
        let pos = self.submit_log(dev, log)?;
        checkpoint(dev, &self.meta)?;
        pos.submit(dev, self.base, clean)?;
        dev.flush()
    }
}

fn checkpoint<D: XfsBlockDevice>(dev: &mut D, blocks: &BTreeMap<u64, Vec<u8>>) -> Result<()> {
    for (&off, bytes) in blocks {
        dev.write_bytes(off, bytes)?;
    }
    dev.flush()
}

#[cfg(test)]
mod tests;
