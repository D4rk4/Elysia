//! One-shot population of a fresh classic v5 image. The log starts with the
//! two basic blocks written by mkfs. Never wrap, overwrite that record, or
//! resume after an I/O failure. Only complete v5 metadata buffers are logged.
//! Layout: XFS Algorithms & Data Structures, Journaling Log, and the on-disk
//! xfs_log_format.h definitions for XFS_LI_BUF and XFS_TRANS_CHECKPOINT.

use super::{Result, crc};
use crate::{XfsError, block_dev::XfsBlockDevice, sb::read_be_u32};
use alloc::{collections::BTreeMap, vec, vec::Vec};

const BB: usize = 512;
const DATA_MAX: usize = 32 * 1024 - BB;
const CYCLE: u32 = 1;
const TID: u32 = 1;
const START: u32 = 2;
const START_LSN: u64 = ((CYCLE as u64) << 32) | START as u64;
const STAGE_LIMIT: usize = 16 * 1024 * 1024;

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

    fn encode(mut self, uuid: [u8; 16], block: u32, previous: u32, tail: u64) -> Result<Vec<u8>> {
        if self.bytes.is_empty() || self.bytes.len() > DATA_MAX {
            return Err(XfsError::NoSpace);
        }
        self.bytes.resize(self.bytes.len().next_multiple_of(BB), 0);
        let mut h = [0; BB];
        h[..4].copy_from_slice(&crate::xlog::XLOG_NATIVE_HEADER_MAGIC.to_be_bytes());
        h[4..8].copy_from_slice(&CYCLE.to_be_bytes());
        h[8..12].copy_from_slice(&2u32.to_be_bytes());
        h[12..16].copy_from_slice(&(self.bytes.len() as u32).to_be_bytes());
        h[16..24].copy_from_slice(&((u64::from(CYCLE) << 32) | u64::from(block)).to_be_bytes());
        h[24..32].copy_from_slice(&tail.to_be_bytes());
        h[36..40].copy_from_slice(&previous.to_be_bytes());
        h[40..44].copy_from_slice(&self.ops.to_be_bytes());
        h[300..304].copy_from_slice(&1u32.to_be_bytes());
        h[304..320].copy_from_slice(&uuid);
        h[320..324].copy_from_slice(&32768u32.to_be_bytes());
        for (i, bb) in self.bytes.chunks_exact_mut(BB).enumerate() {
            h[44 + 4 * i..48 + 4 * i].copy_from_slice(&bb[..4]);
            bb[..4].copy_from_slice(&CYCLE.to_be_bytes());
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
        b"AB3B" | b"AB3C" | b"IAB3" | b"BMA3" => Ok(4),
        b"XAGF" => Ok(5),
        b"XAFL" => Ok(6),
        b"XAGI" => Ok(7),
        b"XDB3" => Ok(10),
        b"XFSB" => Ok(18),
        _ if data.starts_with(b"IN") => Ok(8),
        _ => Err(XfsError::UnsupportedVersion),
    }
}

fn buffer_format(offset: u64, data: &[u8]) -> Result<Vec<u8>> {
    let chunks = data.len() / 128;
    let words = chunks.div_ceil(32);
    let mut f = vec![0; 20 + 4 * words];
    f[0..2].copy_from_slice(&0x123cu16.to_le_bytes());
    f[2..4].copy_from_slice(&2u16.to_le_bytes());
    f[4..6].copy_from_slice(&(buffer_type(data)? << 11).to_le_bytes());
    f[6..8].copy_from_slice(&((data.len() / BB) as u16).to_le_bytes());
    f[8..16].copy_from_slice(&(offset / BB as u64).to_le_bytes());
    f[16..20].copy_from_slice(&(words as u32).to_le_bytes());
    for i in 0..chunks {
        f[20 + i / 8] |= 1 << (i % 8);
    }
    Ok(f)
}

pub(crate) struct Batch {
    base: u64,
    length: u64,
    uuid: [u8; 16],
    meta: BTreeMap<u64, Vec<u8>>,
    data: BTreeMap<u64, Vec<u8>>,
    bytes: usize,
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
        if read_be_u32(&first, 0) != crate::xlog::XLOG_NATIVE_HEADER_MAGIC
            || read_be_u32(&first, 4) != 1
            || read_be_u32(&first, 12) != 512
            || read_be_u32(&first, 20) != 0
            || read_be_u32(&first, 40) != 1
            || first[304..320] != uuid
            || first[520..522] != [0xaa, 0x20]
            || first[524..526] != [0x6e, 0x55]
        {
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
        Ok(Self {
            base,
            length,
            uuid,
            meta: BTreeMap::new(),
            data: BTreeMap::new(),
            bytes: 0,
        })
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
        let (base, len) = if data {
            (off & !4095, 4096)
        } else if buf.len() == 512 && buf.starts_with(b"IN") {
            (off & !16383, 16384)
        } else {
            (off, buf.len())
        };
        let end = crate::block_dev::check_io_bounds(base, len, dev.size_bytes())?;
        if !(len == 512 || len == 4096 || len == 16384)
            || base % 512 != 0
            || off - base + buf.len() as u64 > len as u64
            || (base < self.base + self.length && end > self.base)
        {
            return Err(XfsError::InvalidGeometry);
        }
        for (is_data, map) in [(false, &self.meta), (true, &self.data)] {
            if let Some((&p, v)) = map.range(..end).next_back()
                && p + v.len() as u64 > base
                && !(p == base && v.len() == len && is_data == data)
            {
                return Err(XfsError::ExtentOverlap);
            }
        }
        let map = if data { &mut self.data } else { &mut self.meta };
        if let alloc::collections::btree_map::Entry::Vacant(slot) = map.entry(base) {
            if self.bytes + len > STAGE_LIMIT {
                return Err(XfsError::NoSpace);
            }
            let mut raw = vec![0; len];
            dev.read_bytes(base, &mut raw)?;
            slot.insert(raw);
            self.bytes += len;
        }
        let inner = (off - base) as usize;
        let dest = map.get_mut(&base).ok_or(XfsError::InvalidGeometry)?;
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

    fn records(&self) -> Result<(Vec<Vec<u8>>, Vec<u8>)> {
        let mut th = Vec::new();
        for field in [0x5452414eu32, 40, TID, self.meta.len() as u32] {
            th.extend_from_slice(&field.to_le_bytes());
        }
        let mut body = Body::default();
        body.op(1, &[]);
        body.op(0, &th);
        let mut bodies = Vec::new();
        for (&off, bytes) in &self.meta {
            let format = buffer_format(off, bytes)?;
            if body.bytes.len() + format.len() + bytes.len() + 24 > DATA_MAX {
                bodies.push(core::mem::take(&mut body));
            }
            body.op(0, &format);
            body.op(0, bytes);
        }
        bodies.push(body);
        let mut commit = Body::default();
        commit.op(2, &[]);
        bodies.push(commit);
        let mut block = START;
        let mut previous = 0;
        let mut encoded = Vec::new();
        for body in bodies {
            let bytes = body.encode(self.uuid, block, previous, START_LSN)?;
            previous = block;
            block += (bytes.len() / BB) as u32;
            encoded.push(bytes);
        }
        let mut unmount = Body::default();
        unmount.op(0x20, &[0x6e, 0x55, 0, 0, 0, 0, 0, 0]);
        let clean = unmount.encode(self.uuid, block, previous, (1u64 << 32) | u64::from(block))?;
        if u64::from(block + 2) * 512 >= self.length {
            return Err(XfsError::NoSpace);
        }
        Ok((encoded, clean))
    }

    pub(crate) fn finish<D: XfsBlockDevice>(self, dev: &mut D) -> Result<()> {
        // Preflight *all* encodings and space before submitting the first write.
        let (records, clean) = self.records()?;
        for (&off, bytes) in &self.data {
            dev.write_bytes(off, bytes)?;
        }
        dev.flush()?;
        let mut pos = self.base + 1024;
        for (i, bytes) in records.iter().enumerate() {
            // Commit is a separate record. All earlier log bytes must be durable.
            if i + 1 == records.len() {
                dev.flush()?;
            }
            dev.write_bytes(pos, bytes)?;
            pos += bytes.len() as u64;
        }
        dev.flush()?;
        for (&off, bytes) in &self.meta {
            dev.write_bytes(off, bytes)?;
        }
        dev.flush()?;
        dev.write_bytes(pos, &clean)?;
        dev.flush()
    }
}
