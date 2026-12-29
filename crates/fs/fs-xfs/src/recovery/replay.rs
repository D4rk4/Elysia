// Adapted from lamxfs f7b48b88d46bafb9cf07a3c54fe398fd21c6de2b (src/replay.rs).
// Copyright (c) 2025-2026 Lamco Development LLC. See LICENSE-MIT.
//! Log recovery in memory: replay the committed transactions a dirty log still
//! holds onto an overlay of the metadata blocks they change, so reads see what
//! Linux shows after mounting the volume, while nothing is written to it.
//!
//! The rules follow the public on-disk format (the XFS Algorithms & Data
//! Structures book, "Journaling Log") as checked against Linux recovery on
//! crash images:
//! - Operations are grouped into transactions by id; a transaction applies at
//!   its commit, in commit order, and one started before the tail is skipped.
//! - A first pass counts the cancelled buffers (blocks freed and possibly
//!   reused). A change to a block whose cancel is still ahead is skipped.
//! - A v5 block or inode whose stored LSN is at or past the transaction's is
//!   already newer than the change and is left alone. Replayed v5 blocks get
//!   the transaction's LSN and a new CRC, as Linux writes them.
//! - Buffer items carry 128-byte chunks; inode items carry the inode core in
//!   the host's byte order plus the fork bytes; inode-create items stand for
//!   freshly initialised inodes.
//! - Intent and done items are passed over: Linux finishes an intent the crash
//!   interrupted after replay. Unfinished extent-free, rmap, refcount and
//!   attribute intents change nothing a read here sees, so the replayed view
//!   reads the same. An unfinished bmap or exchange-range intent would leave a
//!   file's mapping half-changed, so it refuses the volume.
//!
//! Only v5 filesystems are replayed. A v4 log that needs replay, an unknown
//! item, or a log that doesn't parse still refuses the volume with
//! `sb_dirty_log`.

use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    vec,
    vec::Vec,
};

use super::log::{self, LogState, Record};
use super::{BlockRead, Result, Superblock, be, crc};
use crate::XfsError as Error;

const BBSIZE: usize = 512;
/// The overlay's ceiling. A `/boot` log replays a handful of blocks; a busy
/// root filesystem's log could ask for far more than a bootloader should hold.
const MAX_OVERLAY_BYTES: usize = 128 * 1024 * 1024;
/// The largest block range one item may name. The largest real ones are an
/// inode chunk (64 inodes of 2 KiB) and a 64 KiB directory or attribute
/// block, far below this.
const MAX_ITEM_BBS: u32 = 2048;
/// `sb_features_log_incompat` bit for logged extended attribute updates. Its
/// intent items only change attributes, which nothing here reads.
const LOG_INCOMPAT_XATTRS: u32 = 0x1;

const XFS_TRANSACTION: u8 = 0x69;
const XFS_LOG: u8 = 0xAA;
const OP_START: u8 = 0x01;
const OP_COMMIT: u8 = 0x02;
const OP_CONTINUE: u8 = 0x04;
const OP_WAS_CONT: u8 = 0x08;
const OP_UNMOUNT: u8 = 0x20;
const OP_HEADER: usize = 12;
/// `th_magic` of the transaction header region, stored in the host's order.
const TRANS_MAGIC: u32 = 0x5452_414E;

const LI_INODE: u16 = 0x123b;
const LI_BUF: u16 = 0x123c;
const LI_ICREATE: u16 = 0x123f;
/// Intents whose unfinished work changes a file's mapping: bmap updates and
/// file range exchanges, each with its done item. Linux finishes them after
/// replay, so a volume left with one unfinished reads differently until it
/// does, and is refused.
const LI_MAPPING_INTENTS: [(u16, u16); 2] = [(0x1244, 0x1245), (0x1248, 0x1249)];
/// Items that change nothing a read sees: EFI/EFD, IUNLINK, dquot, quotaoff,
/// RUI/RUD, CUI/CUD, BUI/BUD, ATTRI/ATTRD, XMI/XMD.
const LI_PASSED_OVER: [u16; 15] = [
    0x1236, 0x1237, 0x1238, 0x123d, 0x123e, 0x1240, 0x1241, 0x1242, 0x1243, 0x1244, 0x1245, 0x1246,
    0x1247, 0x1248, 0x1249,
];

const BLF_INODE_BUF: u16 = 0x1;
const BLF_CANCEL: u16 = 0x2;
/// Bytes per bit of a buffer item's dirty map.
const BLF_CHUNK: usize = 128;

const ILOG_CORE: u32 = 0x1;
const ILOG_DDATA: u32 = 0x2;
const ILOG_DEXT: u32 = 0x4;
const ILOG_DBROOT: u32 = 0x8;
const ILOG_DEV: u32 = 0x10;
const ILOG_ADATA: u32 = 0x40;
const ILOG_AEXT: u32 = 0x80;
const ILOG_ABROOT: u32 = 0x100;
const ILOG_DFORK: u32 = ILOG_DDATA | ILOG_DEXT | ILOG_DBROOT;
const ILOG_AFORK: u32 = ILOG_ADATA | ILOG_AEXT | ILOG_ABROOT;

const DINODE_MAGIC: u16 = 0x494e;
/// v3 inode core length, which is also where the forks start.
const CORE_V3: usize = 176;
const DI_FORKOFF: usize = 82;
const DI_GEN: usize = 92;
const DI_NEXT_UNLINKED: usize = 96;
const DI_CRC: usize = 100;
const DI_LSN: usize = 112;
const DI_INO: usize = 152;
const DI_UUID: usize = 160;
/// Header of the long-format v5 bmbt block a logged btree root is.
const BMBT_V5_HEADER: usize = 72;

fn refuse() -> Error {
    Error::InvalidLogRecord
}

/// Replayed sectors, by 512-byte sector index.
#[derive(Default)]
pub(super) struct Overlay {
    pub(super) sectors: BTreeMap<u64, Box<[u8; BBSIZE]>>,
}

impl Overlay {
    pub(super) fn patch(&self, offset: u64, buf: &mut [u8]) {
        if buf.is_empty() || self.sectors.is_empty() {
            return;
        }
        let Some(end) = offset.checked_add(buf.len() as u64) else {
            return;
        };
        let first = offset / BBSIZE as u64;
        let last = (end - 1) / BBSIZE as u64;
        for (&sector, data) in self.sectors.range(first..=last) {
            let s_start = sector * BBSIZE as u64;
            let from = s_start.max(offset);
            let to = (s_start + BBSIZE as u64).min(end);
            buf[(from - offset) as usize..(to - offset) as usize]
                .copy_from_slice(&data[(from - s_start) as usize..(to - s_start) as usize]);
        }
    }

    pub(super) fn len(&self) -> usize {
        self.sectors.len()
    }
}

/// Replay the log, or return an empty overlay when it's clean.
pub(super) fn recover<R: BlockRead>(
    reader: &mut R,
    sb: &Superblock,
    state: LogState,
) -> Result<Overlay> {
    let records = match state {
        LogState::Clean => return Ok(Overlay::default()),
        LogState::Dirty(records) => records,
    };
    if sb.log_incompat & !LOG_INCOMPAT_XATTRS != 0 {
        return Err(refuse());
    }
    if records
        .iter()
        .any(|r| r.fmt != log::FMT_LINUX_LE && !r.is_unmount())
    {
        return Err(refuse());
    }
    let transactions = assemble(&records)?;
    let items = transactions
        .iter()
        .map(parse_items)
        .collect::<Result<Vec<_>>>()?;
    if unfinished_mapping_intent(&items) {
        return Err(refuse());
    }
    Replay::new(reader, sb).apply_transactions(&transactions, &items)
}

const LI_EFI: u16 = 0x1236;
const LI_RUI: u16 = 0x1240;
const LI_CUI: u16 = 0x1242;

/// Only ordinary data-fork reverse mappings and shared-domain refcounts.
/// The missing work is checked against inode mappings before any writes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Action {
    Free,
    Increase,
    Decrease,
    Reverse {
        owner: u64,
        offset: u64,
        map: bool,
        shared: bool,
    },
}

#[derive(Clone, Copy)]
pub(crate) struct Pending {
    pub(crate) start: u64,
    pub(crate) count: u64,
    pub(crate) action: Action,
}

/// Keep the original tail pinned until the matching EFD, CUD and RUD and
/// their associated allocation-tree updates have committed together.
#[derive(Default)]
pub(crate) struct Deferred {
    pub(crate) ranges: Vec<Pending>,
    pub(super) done: Vec<Vec<u8>>,
    pub(super) tail: u64,
    pub(super) live: u64,
}
impl Deferred {
    pub(crate) fn is_empty(&self) -> bool {
        self.done.is_empty()
    }

    fn add_intent(&mut self, kind: u16, format: &[u8]) -> Result<()> {
        let (n, width) = extent_layout(kind, format)?;
        if n > 128 || self.ranges.len() + n > 4096 {
            return Err(refuse());
        }
        let mut done = format[..16].to_vec();
        done[..2].copy_from_slice(&(kind + 1).to_le_bytes());
        if kind != LI_EFI {
            done[4..8].fill(0);
        }
        for e in format[16..].chunks_exact(width) {
            if kind == LI_EFI {
                // Both packed and aligned Linux EFIs get an aligned EFD.
                done.extend_from_slice(&e[..12]);
                done.extend_from_slice(&[0; 4]);
            }
            self.ranges.push(decode_extent(kind, e)?);
        }
        self.done.push(done);
        Ok(())
    }
}

fn extent_layout(kind: u16, format: &[u8]) -> Result<(usize, usize)> {
    let n = le32(format, 4).ok_or_else(refuse)? as usize;
    let bytes = format.len().checked_sub(16).ok_or_else(refuse)?;
    if le16(format, 2) != Some(1) || n == 0 || !bytes.is_multiple_of(n) {
        return Err(refuse());
    }
    let width = bytes / n;
    match (kind, width) {
        (LI_EFI, 12 | 16) | (LI_CUI, 16) | (LI_RUI, 32) => Ok((n, width)),
        _ => Err(refuse()),
    }
}

fn refcount_action(e: &[u8]) -> Result<Action> {
    match le32(e, 12) {
        Some(1) => Ok(Action::Increase),
        Some(2) => Ok(Action::Decrease),
        _ => Err(refuse()),
    }
}

fn reverse_action(e: &[u8]) -> Result<Action> {
    let flags = le32(e, 28).ok_or_else(refuse)?;
    if !(1..=4).contains(&flags) {
        return Err(refuse());
    }
    Ok(Action::Reverse {
        owner: le64(e, 0).ok_or_else(refuse)?,
        offset: le64(e, 16).ok_or_else(refuse)?,
        map: flags <= 2,
        shared: flags == 2 || flags == 4,
    })
}

fn decode_extent(kind: u16, e: &[u8]) -> Result<Pending> {
    match kind {
        LI_EFI => pending_range(e, 0, 8, Action::Free),
        LI_CUI => pending_range(e, 0, 8, refcount_action(e)?),
        LI_RUI => pending_range(e, 8, 24, reverse_action(e)?),
        _ => Err(refuse()),
    }
}

fn pending_range(e: &[u8], b: usize, n: usize, action: Action) -> Result<Pending> {
    let start = le64(e, b).ok_or_else(refuse)?;
    let count = u64::from(le32(e, n).ok_or_else(refuse)?);
    if count == 0 || start.checked_add(count).is_none() {
        return Err(refuse());
    }
    Ok(Pending {
        start,
        count,
        action,
    })
}

type OpenIntents = BTreeMap<(u16, u64), Vec<u8>>;

fn check_done(item: &Item<'_>) -> Result<()> {
    if item.magic == 0x1237 {
        extent_layout(LI_EFI, item.format())?;
    }
    if matches!(item.magic, 0x1241 | 0x1243)
        && (item.regions.len() != 1 || item.format().len() != 16)
    {
        return Err(refuse());
    }
    Ok(())
}

fn track_intent(pending: &mut OpenIntents, item: &Item<'_>) -> Result<()> {
    match item.magic {
        LI_BUF | LI_INODE | LI_ICREATE => return Ok(()),
        0x1236 | 0x1237 | 0x1240..=0x1249 => {}
        _ => return Err(refuse()),
    }
    let id = le64(item.format(), 8).ok_or_else(refuse)?;
    if item.magic & 1 == 0 {
        if pending
            .insert((item.magic, id), item.format().to_vec())
            .is_some()
        {
            return Err(refuse());
        }
    } else {
        check_done(item)?;
        pending.remove(&(item.magic - 1, id));
    }
    Ok(())
}

pub(super) fn deferred(records: &[Record]) -> Result<Deferred> {
    let mut pending = OpenIntents::new();
    for transaction in assemble(records)? {
        for item in parse_items(&transaction)? {
            track_intent(&mut pending, &item)?;
        }
    }
    let mut work = Deferred::default();
    for ((kind, _), format) in pending {
        work.add_intent(kind, &format)?;
    }
    check_ranges(&mut work.ranges)?;
    Ok(work)
}

fn check_ranges(ranges: &mut [Pending]) -> Result<()> {
    // Intersecting updates in the same tree require replay ordering that
    // cannot be inferred from intent IDs. Reject even duplicate frees.
    ranges.sort_unstable_by_key(|r| r.start);
    let mut ends = [0; 2];
    for r in ranges {
        let end = &mut ends[usize::from(matches!(r.action, Action::Reverse { .. }))];
        if r.start < *end {
            return Err(refuse());
        }
        *end = r.start + r.count;
    }
    Ok(())
}

/// Whether a bmap or exchange intent has no done item after it. Both carry
/// the intent's id at offset 8.
fn unfinished_mapping_intent(items: &[Vec<Item<'_>>]) -> bool {
    let mut open = BTreeSet::new();
    for item in items.iter().flatten() {
        let Some(id) = le64(item.format(), 8) else {
            continue;
        };
        for (intent, done) in LI_MAPPING_INTENTS {
            if item.magic == intent {
                open.insert((intent, id));
            } else if item.magic == done {
                open.remove(&(intent, id));
            }
        }
    }
    !open.is_empty()
}

/// One committed transaction's regions (operation payloads), in log order.
struct Transaction {
    start_lsn: u64,
    regions: Vec<Vec<u8>>,
}

struct Operation<'a> {
    tid: u32,
    flags: u8,
    payload: &'a [u8],
}

impl<'a> Operation<'a> {
    fn read(body: &mut &'a [u8], record: &Record) -> Result<Option<Self>> {
        let (header, bytes) = body.split_first_chunk::<OP_HEADER>().ok_or_else(refuse)?;
        let tid = be::u32_at(header, 0).ok_or_else(refuse)?;
        let len = be::u32_at(header, 4).ok_or_else(refuse)? as usize;
        let (payload, rest) = bytes.split_at_checked(len).ok_or_else(refuse)?;
        *body = rest;
        let (client, flags) = (header[8], header[9]);
        if client == XFS_LOG || flags & OP_UNMOUNT != 0 {
            if !record.is_unmount() {
                return Err(refuse());
            }
            return Ok(None);
        }
        if client != XFS_TRANSACTION {
            return Err(refuse());
        }
        Ok(Some(Self {
            tid,
            flags,
            payload,
        }))
    }
}

/// Group operations into transactions by id; keep those whose start and
/// commit both lie between the tail and the head, in commit order.
fn assemble(records: &[Record]) -> Result<Vec<Transaction>> {
    let mut open: BTreeMap<u32, Transaction> = BTreeMap::new();
    let mut partial: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    let mut done = Vec::new();
    for record in records {
        let mut body = record.body.as_slice();
        for _ in 0..record.num_ops {
            let Some(Operation {
                tid,
                flags,
                payload,
            }) = Operation::read(&mut body, record)?
            else {
                continue;
            };
            if flags & OP_START != 0 {
                open.insert(
                    tid,
                    Transaction {
                        start_lsn: record.lsn,
                        regions: Vec::new(),
                    },
                );
                continue;
            }
            if flags & OP_COMMIT != 0 {
                if partial.remove(&tid).is_some() {
                    return Err(refuse());
                }
                done.extend(open.remove(&tid));
                continue;
            }
            let Some(t) = open.get_mut(&tid) else {
                // Started before the tail: its earlier operations are gone.
                continue;
            };
            if (flags & OP_WAS_CONT != 0) != partial.contains_key(&tid) {
                return Err(refuse());
            }
            if let Some(region) = join_region(&mut partial, tid, flags, payload) {
                t.regions.push(region);
            }
        }
    }
    Ok(done)
}

/// Add an operation's payload to its transaction's region. A region too big
/// for one record continues in the next; it comes back once its last piece
/// has arrived.
fn join_region(
    partial: &mut BTreeMap<u32, Vec<u8>>,
    tid: u32,
    flags: u8,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let mut region = if flags & OP_WAS_CONT != 0 {
        partial.remove(&tid).unwrap_or_default()
    } else {
        Vec::new()
    };
    region.extend_from_slice(payload);
    if flags & OP_CONTINUE != 0 {
        partial.insert(tid, region);
        return None;
    }
    Some(region)
}

/// A log item: its magic and its regions, the format region first.
struct Item<'a> {
    magic: u16,
    regions: &'a [Vec<u8>],
}

impl Item<'_> {
    fn format(&self) -> &[u8] {
        &self.regions[0]
    }

    fn buffer_regions(&self) -> Result<Vec<(usize, &[u8])>> {
        let format = self.format();
        let map_size = le32(format, 16).ok_or_else(refuse)? as usize;
        let map_end = map_size
            .checked_mul(4)
            .and_then(|n| n.checked_add(20))
            .ok_or_else(refuse)?;
        let map = format.get(20..map_end).ok_or_else(refuse)?;
        place_regions(map, &self.regions[1..])
    }

    fn is_cancel(&self) -> bool {
        self.magic == LI_BUF && le16(self.format(), 4).is_some_and(|f| f & BLF_CANCEL != 0)
    }
}

/// Split a transaction's regions after its header into items. Each item's
/// first region starts with its magic and its region count.
fn parse_items(t: &Transaction) -> Result<Vec<Item<'_>>> {
    if t.regions.first().and_then(|header| le32(header, 0)) != Some(TRANS_MAGIC) {
        return Err(refuse());
    }
    let mut items = Vec::new();
    let mut i = 1;
    while i < t.regions.len() {
        let first = &t.regions[i];
        let magic = le16(first, 0).ok_or_else(refuse)?;
        let size = usize::from(le16(first, 2).ok_or_else(refuse)?);
        if size == 0 || i + size > t.regions.len() {
            return Err(refuse());
        }
        if !matches!(magic, LI_INODE | LI_BUF | LI_ICREATE) && !LI_PASSED_OVER.contains(&magic) {
            return Err(refuse());
        }
        items.push(Item {
            magic,
            regions: &t.regions[i..i + size],
        });
        i += size;
    }
    Ok(items)
}

struct Replay<'r, R> {
    reader: &'r mut R,
    sb: &'r Superblock,
    overlay: Overlay,
    /// Live cancels by (block, length), each with the cancels still ahead.
    cancels: BTreeMap<(i64, u32), u32>,
    /// The volume in 512-byte sectors, which every replayed block must fit in.
    sectors: u64,
}

impl<'r, R: BlockRead> Replay<'r, R> {
    fn new(reader: &'r mut R, sb: &'r Superblock) -> Self {
        let sectors = sb.dblocks.saturating_mul(u64::from(sb.blocksize)) / BBSIZE as u64;
        Replay {
            reader,
            sb,
            overlay: Overlay::default(),
            cancels: BTreeMap::new(),
            sectors,
        }
    }

    fn apply_transactions(
        mut self,
        transactions: &[Transaction],
        items: &[Vec<Item<'_>>],
    ) -> Result<Overlay> {
        self.count_cancels(items);
        for (t, its) in transactions.iter().zip(items) {
            // Cancels apply after the rest of their transaction, as Linux orders a
            // transaction's buffers.
            for item in its.iter().filter(|i| !i.is_cancel()) {
                self.apply(item, t.start_lsn)?;
            }
            for item in its.iter().filter(|i| i.is_cancel()) {
                self.apply(item, t.start_lsn)?;
            }
        }
        Ok(self.overlay)
    }

    fn count_cancels(&mut self, items: &[Vec<Item<'_>>]) {
        for item in items.iter().flatten().filter(|i| i.is_cancel()) {
            if let Some(key) = buf_key(item.format()) {
                *self.cancels.entry(key).or_insert(0) += 1;
            }
        }
    }

    fn apply(&mut self, item: &Item<'_>, lsn: u64) -> Result<()> {
        match item.magic {
            LI_BUF => self.apply_buf(item, lsn),
            LI_INODE => self.apply_inode(item, lsn),
            LI_ICREATE => self.apply_icreate(item),
            _ => Ok(()),
        }
    }

    /// Read `bbs` sectors from `daddr` as replay has left them so far.
    fn load(&mut self, daddr: i64, bbs: u32) -> Result<Vec<u8>> {
        let start = self.span(daddr, bbs)?;
        let mut buf = vec![0u8; bbs as usize * BBSIZE];
        let offset = start * BBSIZE as u64;
        self.reader
            .read_at(offset, &mut buf)
            .map_err(|_| Error::InvalidGeometry)?;
        self.overlay.patch(offset, &mut buf);
        Ok(buf)
    }

    /// Put the sectors of `buf` (loaded from `daddr`) that `range` touches
    /// into the overlay.
    fn store(&mut self, daddr: i64, buf: &[u8], range: core::ops::Range<usize>) -> Result<()> {
        if range.is_empty() {
            return Ok(());
        }
        let start = self.span(daddr, (buf.len() / BBSIZE) as u32)?;
        for s in range.start / BBSIZE..=(range.end - 1) / BBSIZE {
            let src = buf.get(s * BBSIZE..(s + 1) * BBSIZE).ok_or_else(refuse)?;
            let mut sector = Box::new([0u8; BBSIZE]);
            sector.copy_from_slice(src);
            self.overlay.sectors.insert(start + s as u64, sector);
        }
        if self.overlay.sectors.len() * BBSIZE > MAX_OVERLAY_BYTES {
            return Err(refuse());
        }
        Ok(())
    }

    /// First sector of a replayed range, refusing one outside the volume.
    fn span(&self, daddr: i64, bbs: u32) -> Result<u64> {
        let start = u64::try_from(daddr).map_err(|_| refuse())?;
        let end = start.checked_add(u64::from(bbs)).ok_or_else(refuse)?;
        if bbs == 0 || bbs > MAX_ITEM_BBS || end > self.sectors {
            return Err(refuse());
        }
        Ok(start)
    }

    fn skip_buf(&mut self, key: (i64, u32), flags: u16) -> bool {
        if flags & BLF_CANCEL != 0 {
            if let Some(count) = self.cancels.get_mut(&key) {
                *count -= 1;
                if *count == 0 {
                    self.cancels.remove(&key);
                }
            }
            return true;
        }
        self.cancels.contains_key(&key)
    }

    fn apply_buf(&mut self, item: &Item<'_>, lsn: u64) -> Result<()> {
        let format = item.format();
        let flags = le16(format, 4).ok_or_else(refuse)?;
        let key = buf_key(format).ok_or_else(refuse)?;
        if self.skip_buf(key, flags) {
            return Ok(());
        }
        let regions = item.buffer_regions()?;
        let buf = self.load(key.0, key.1)?;
        if flags & BLF_INODE_BUF != 0 {
            return self.apply_inode_buf(key.0, buf, &regions);
        }
        self.apply_metadata(key.0, buf, flags, &regions, lsn)
    }

    fn apply_metadata(
        &mut self,
        daddr: i64,
        mut buf: Vec<u8>,
        flags: u16,
        regions: &[(usize, &[u8])],
        lsn: u64,
    ) -> Result<()> {
        // Inode clusters, legacy realtime and quota buffers contain
        // raw words or per-record CRCs, not an XFS metadata header.
        let raw = matches!(flags >> 11, 1..=3 | 8 | 19 | 20);
        // The block as it stands says whether it already holds this change.
        if !raw
            && let Some((lsn_off, _)) = lsn_crc_offsets(&buf)
            && newer_or_same(be::u64_at(&buf, lsn_off), lsn)
        {
            return Ok(());
        }
        for &(at, region) in regions {
            let end = at.checked_add(region.len()).ok_or_else(refuse)?;
            buf.get_mut(at..end)
                .ok_or_else(refuse)?
                .copy_from_slice(region);
        }
        // The block as replayed says what it is now: a freshly allocated block
        // gets its type from the logged chunks.
        if !raw && let Some((lsn_off, crc_off)) = lsn_crc_offsets(&buf) {
            buf[lsn_off..lsn_off + 8].copy_from_slice(&lsn.to_be_bytes());
            let sum = crc::checksum(&buf, crc_off);
            buf[crc_off..crc_off + 4].copy_from_slice(&sum.to_le_bytes());
        }
        let len = buf.len();
        self.store(daddr, &buf, 0..len)
    }

    /// An inode cluster buffer is logged only for unlinked-list changes, so
    /// replay takes just the `di_next_unlinked` words its chunks carry; the
    /// rest of each inode comes from inode items.
    fn apply_inode_buf(
        &mut self,
        daddr: i64,
        mut buf: Vec<u8>,
        regions: &[(usize, &[u8])],
    ) -> Result<()> {
        let isize = usize::from(self.sb.inodesize);
        for &(start, region) in regions {
            let end = start + region.len();
            for slot in start / isize..=end.saturating_sub(1) / isize {
                let word = slot * isize + DI_NEXT_UNLINKED;
                if word < start || word + 4 > end || (slot + 1) * isize > buf.len() {
                    continue;
                }
                buf[word..word + 4].copy_from_slice(&region[word - start..word - start + 4]);
                let inode = &mut buf[slot * isize..(slot + 1) * isize];
                let sum = crc::checksum(inode, DI_CRC);
                inode[DI_CRC..DI_CRC + 4].copy_from_slice(&sum.to_le_bytes());
            }
        }
        let len = buf.len();
        self.store(daddr, &buf, 0..len)
    }

    fn apply_inode(&mut self, item: &Item<'_>, lsn: u64) -> Result<()> {
        let update = InodeUpdate::decode(item.format())?;
        let InodeUpdate {
            blkno, len, boff, ..
        } = update;
        if self.cancels.contains_key(&(blkno, len)) {
            return Ok(());
        }
        if item.regions.len() - 1 != update.region_count() {
            return Err(refuse());
        }
        let isize = usize::from(self.sb.inodesize);
        let mut cluster = self.load(blkno, len)?;
        let end = boff.checked_add(isize).ok_or_else(refuse)?;
        let inode = cluster.get_mut(boff..end).ok_or_else(refuse)?;
        if !update.write(inode, item, self.sb.bigtime(), lsn)? {
            return Ok(());
        }
        self.store(blkno, &cluster, boff..end)
    }

    /// Fresh inodes for a newly allocated chunk, as Linux initialises them.
    fn apply_icreate(&mut self, item: &Item<'_>) -> Result<()> {
        let create = InodeChunk::decode(item.format())?;
        let (daddr, bbs, ino_base) = create.location(self.sb)?;
        // The chunk is no larger than MAX_ITEM_BBS once loaded, so the slot
        // arithmetic below stays small.
        let mut chunk = self.load(daddr, bbs)?;
        let isize = create.isize as usize;
        let count = create.count as usize;
        let isize_bbs = (isize / BBSIZE).max(1) as i64;
        let mut touched: Option<(usize, usize)> = None;
        for n in 0..count {
            let slot_bb = daddr + (n * isize / BBSIZE) as i64;
            // A cluster freed later in the log may hold file data by now.
            if self
                .cancels
                .keys()
                .any(|&(b, l)| b <= slot_bb && slot_bb + isize_bbs <= b + i64::from(l))
            {
                continue;
            }
            let inode = &mut chunk[n * isize..(n + 1) * isize];
            create.initialize(inode, ino_base + n as u64, self.sb);
            touched = Some(touched.map_or((n, n), |(lo, _)| (lo, n)));
        }
        match touched {
            Some((lo, hi)) => self.store(daddr, &chunk, lo * isize..(hi + 1) * isize),
            None => Ok(()),
        }
    }
}

struct InodeUpdate {
    fields: u32,
    blkno: i64,
    len: u32,
    boff: usize,
}

impl InodeUpdate {
    fn decode(format: &[u8]) -> Result<Self> {
        let fields = le32(format, 4).ok_or_else(refuse)?;
        let blkno = le64(format, 40).ok_or_else(refuse)? as i64;
        let len = le32(format, 48).ok_or_else(refuse)?;
        let boff = le32(format, 52).ok_or_else(refuse)? as usize;
        if fields & ILOG_CORE == 0 {
            return Err(refuse());
        }
        Ok(Self {
            fields,
            blkno,
            len,
            boff,
        })
    }

    fn region_count(&self) -> usize {
        1 + usize::from(self.fields & ILOG_DFORK != 0) + usize::from(self.fields & ILOG_AFORK != 0)
    }

    fn write(&self, inode: &mut [u8], item: &Item<'_>, bigtime: bool, lsn: u64) -> Result<bool> {
        if be::u16_at(inode, 0) != Some(DINODE_MAGIC) {
            return Err(refuse());
        }
        if newer_or_same(be::u64_at(inode, DI_LSN), lsn) {
            return Ok(false);
        }

        let core = logged_core(&item.regions[1], bigtime)?;
        let mut next_unlinked = [0u8; 4];
        next_unlinked.copy_from_slice(&inode[DI_NEXT_UNLINKED..DI_NEXT_UNLINKED + 4]);
        inode[..CORE_V3].copy_from_slice(&core);
        inode[DI_NEXT_UNLINKED..DI_NEXT_UNLINKED + 4].copy_from_slice(&next_unlinked);

        self.write_forks(inode, item)?;
        inode[DI_LSN..DI_LSN + 8].copy_from_slice(&lsn.to_be_bytes());
        let sum = crc::checksum(inode, DI_CRC);
        inode[DI_CRC..DI_CRC + 4].copy_from_slice(&sum.to_le_bytes());
        Ok(true)
    }

    fn write_forks(&self, inode: &mut [u8], item: &Item<'_>) -> Result<()> {
        let fields = self.fields;
        let regions = &item.regions[1..];
        let (data, attr) = inode_forks(inode)?;
        let mut next = 1;
        if fields & ILOG_DFORK != 0 {
            put_fork(data, &regions[next], fields & ILOG_DBROOT != 0)?;
            next += 1;
        } else if fields & ILOG_DEV != 0 {
            let rdev = le32(item.format(), 24).ok_or_else(refuse)?;
            data[..4].copy_from_slice(&rdev.to_be_bytes());
        }
        if fields & ILOG_AFORK != 0 {
            if attr.is_empty() {
                return Err(refuse());
            }
            put_fork(attr, &regions[next], fields & ILOG_ABROOT != 0)?;
        }
        Ok(())
    }
}

fn inode_forks(inode: &mut [u8]) -> Result<(&mut [u8], &mut [u8])> {
    let isize = inode.len();
    let forkoff = usize::from(inode[DI_FORKOFF]) * 8;
    if CORE_V3 + forkoff >= isize {
        return Err(refuse());
    }
    let data_size = if forkoff == 0 {
        isize - CORE_V3
    } else {
        forkoff
    };
    Ok(inode[CORE_V3..].split_at_mut(data_size))
}

struct InodeChunk {
    ag: u32,
    agbno: u32,
    count: u32,
    isize: u32,
    length: u32,
    generation: u32,
}

impl InodeChunk {
    fn decode(f: &[u8]) -> Result<Self> {
        let field = |off| be::u32_at(f, off).ok_or_else(refuse);
        Ok(Self {
            ag: field(4)?,
            agbno: field(8)?,
            count: field(12)?,
            isize: field(16)?,
            length: field(20)?,
            generation: field(24)?,
        })
    }

    fn location(&self, sb: &Superblock) -> Result<(i64, u32, u64)> {
        let Self {
            ag,
            agbno,
            count,
            isize,
            length,
            ..
        } = *self;
        if isize != u32::from(sb.inodesize) || ag >= sb.agcount || agbno >= sb.agblocks {
            return Err(refuse());
        }
        let bb_per_block = sb.blocksize / BBSIZE as u32;
        let daddr =
            (u64::from(ag) * u64::from(sb.agblocks) + u64::from(agbno)) * u64::from(bb_per_block);
        let daddr = i64::try_from(daddr).map_err(|_| refuse())?;
        let bbs = length.checked_mul(bb_per_block).ok_or_else(refuse)?;
        if u64::from(count) * u64::from(isize) > u64::from(bbs) * BBSIZE as u64 {
            return Err(refuse());
        }
        let ino_base = (u64::from(ag) << (u32::from(sb.agblklog) + u32::from(sb.inopblog)))
            | (u64::from(agbno) << sb.inopblog);
        Ok((daddr, bbs, ino_base))
    }

    fn initialize(&self, inode: &mut [u8], ino: u64, sb: &Superblock) {
        inode.fill(0);
        inode[0..2].copy_from_slice(&DINODE_MAGIC.to_be_bytes());
        inode[4] = 3;
        inode[DI_GEN..DI_GEN + 4].copy_from_slice(&self.generation.to_be_bytes());
        inode[DI_NEXT_UNLINKED..DI_NEXT_UNLINKED + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        inode[DI_INO..DI_INO + 8].copy_from_slice(&ino.to_be_bytes());
        inode[DI_UUID..DI_UUID + 16].copy_from_slice(&sb.metadata_uuid);
        let sum = crc::checksum(inode, DI_CRC);
        inode[DI_CRC..DI_CRC + 4].copy_from_slice(&sum.to_le_bytes());
    }
}

/// `(blf_blkno, blf_len)` of a buffer item's format region.
fn buf_key(format: &[u8]) -> Option<(i64, u32)> {
    Some((le64(format, 8)? as i64, u32::from(le16(format, 6)?)))
}

/// Where in the buffer each logged region goes. A region starts at the next
/// dirty chunk in the map and covers as many chunks as it is long: a run of
/// dirty chunks is usually one region, but one split across a page boundary
/// arrives as several.
fn place_regions<'a>(map: &[u8], data: &'a [Vec<u8>]) -> Result<Vec<(usize, &'a [u8])>> {
    let dirty =
        |chunk: usize| le32(map, chunk / 32 * 4).is_some_and(|word| word >> (chunk % 32) & 1 == 1);
    let chunks = map.len() / 4 * 32;
    let mut placed = Vec::with_capacity(data.len());
    let mut chunk = 0;
    for region in data {
        chunk = (chunk..chunks).find(|&n| dirty(n)).ok_or_else(refuse)?;
        if region.is_empty()
            || !region.len().is_multiple_of(BLF_CHUNK)
            || !(chunk..chunk + region.len() / BLF_CHUNK).all(dirty)
        {
            return Err(refuse());
        }
        let at = chunk.checked_mul(BLF_CHUNK).ok_or_else(refuse)?;
        placed.push((at, region.as_slice()));
        chunk += region.len().div_ceil(BLF_CHUNK);
    }
    if (chunk..chunks).any(dirty) {
        return Err(refuse());
    }
    Ok(placed)
}

/// Whether a stored LSN means the block already holds this change or a later
/// one. Zero and all-ones mean "never written through the log".
fn newer_or_same(stored: Option<u64>, lsn: u64) -> bool {
    matches!(stored, Some(s) if s != 0 && s != u64::MAX && s >= lsn)
}

/// The superblock and allocation group headers each have a fixed layout.
fn allocation_offsets(magic: &[u8; 4]) -> Option<(usize, usize)> {
    match magic {
        b"XFSB" => Some((240, 224)),
        b"XAGF" => Some((208, 216)),
        b"XAGI" => Some((320, 312)),
        b"XAFL" => Some((24, 32)),
        _ => None,
    }
}

/// Where a v5 metadata block keeps its LSN and its CRC, by its magic.
fn lsn_crc_offsets(block: &[u8]) -> Option<(usize, usize)> {
    let magic = block.first_chunk::<4>()?;
    let (lsn, crc) = allocation_offsets(magic).or_else(|| metadata_offsets(magic, block))?;
    (lsn + 8 <= block.len() && crc + 4 <= block.len()).then_some((lsn, crc))
}

fn metadata_offsets(magic: &[u8; 4], block: &[u8]) -> Option<(usize, usize)> {
    match magic {
        // Short-format and long-format btree blocks.
        b"AB3B" | b"AB3C" | b"IAB3" | b"FIB3" | b"RMB3" | b"R3FC" => Some((24, 52)),
        b"BMA3" => Some((32, 64)),
        b"XDB3" | b"XDD3" | b"XDF3" => Some((16, 4)),
        b"XSLM" => Some((48, 12)),
        b"BMPZ" | b"SUMY" => Some((24, 4)),
        // Directory leaves, DA nodes and attribute leaves use a 16-bit magic.
        _ => match be::u16_at(block, 8) {
            Some(0x3DF1 | 0x3DFF | 0x3EBE | 0x3BEE) => Some((24, 12)),
            _ => None,
        },
    }
}

/// The on-disk v3 inode core from the logged one, which has the same layout
/// in the host's byte order (little-endian on every UEFI target).
fn logged_core(logged: &[u8], bigtime: bool) -> Result<[u8; CORE_V3]> {
    // (offset, width) of every multi-byte field; single bytes, the padding at
    // 132 and the UUID at 160 copy as they are, and the timestamps follow.
    const FIELDS: [(usize, usize); 24] = [
        (2, 2),
        (6, 2),
        (8, 4),
        (12, 4),
        (16, 4),
        (20, 2),
        (22, 2),
        (24, 8),
        (56, 8),
        (64, 8),
        (72, 4),
        (76, 4),
        (80, 2),
        (84, 4),
        (88, 2),
        (90, 2),
        (92, 4),
        (96, 4),
        (100, 4),
        (104, 8),
        (112, 8),
        (120, 8),
        (128, 4),
        (152, 8),
    ];
    let mut core = [0u8; CORE_V3];
    core.copy_from_slice(logged.get(..CORE_V3).ok_or_else(refuse)?);
    if core[..2] != DINODE_MAGIC.to_le_bytes() {
        return Err(refuse());
    }
    core[..2].copy_from_slice(&DINODE_MAGIC.to_be_bytes());
    for (off, width) in FIELDS {
        core[off..off + width].reverse();
    }
    // Timestamps: one 64-bit value each with bigtime, else seconds and
    // nanoseconds as two 32-bit values.
    for ts in [32, 40, 48, 144] {
        if bigtime {
            core[ts..ts + 8].reverse();
        } else {
            core[ts..ts + 4].reverse();
            core[ts + 4..ts + 8].reverse();
        }
    }
    Ok(core)
}

/// Write a logged fork into the inode's fork area. Extent and local forks are
/// stored as they are; a btree root arrives as a long-format bmbt block and is
/// rewritten into the inode's compact root, leaving other bytes in place.
fn put_fork(fork: &mut [u8], region: &[u8], btree_root: bool) -> Result<()> {
    if !btree_root {
        let n = region.len().min(fork.len());
        fork[..n].copy_from_slice(&region[..n]);
        return Ok(());
    }
    let level = be::u16_at(region, 4).ok_or_else(refuse)?;
    let numrecs = usize::from(be::u16_at(region, 6).ok_or_else(refuse)?);
    let maxrecs = fork.len().saturating_sub(4) / 16;
    if fork.len() < 4 || numrecs > maxrecs {
        return Err(refuse());
    }
    let keys = region
        .get(BMBT_V5_HEADER..BMBT_V5_HEADER + 8 * numrecs)
        .ok_or_else(refuse)?;
    let ptrs = region
        .get(BMBT_V5_HEADER + 8 * numrecs..BMBT_V5_HEADER + 16 * numrecs)
        .ok_or_else(refuse)?;
    fork[0..2].copy_from_slice(&level.to_be_bytes());
    fork[2..4].copy_from_slice(&(numrecs as u16).to_be_bytes());
    fork[4..4 + 8 * numrecs].copy_from_slice(keys);
    let ptr_at = 4 + 8 * maxrecs;
    fork[ptr_at..ptr_at + 8 * numrecs].copy_from_slice(ptrs);
    Ok(())
}

fn le16(b: &[u8], at: usize) -> Option<u16> {
    be::bytes(b, at).map(u16::from_le_bytes)
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    be::bytes(b, at).map(u32::from_le_bytes)
}

fn le64(b: &[u8], at: usize) -> Option<u64> {
    be::bytes(b, at).map(u64::from_le_bytes)
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use super::*;

    #[test]
    fn logged_core_comes_back_big_endian() {
        let mut logged = [0u8; CORE_V3];
        logged[0..2].copy_from_slice(&DINODE_MAGIC.to_le_bytes());
        logged[2..4].copy_from_slice(&0o100644u16.to_le_bytes());
        logged[4] = 3;
        logged[56..64].copy_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
        logged[32..40].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        logged[160] = 0xAB;
        let core = logged_core(&logged, true).unwrap();
        assert_eq!(be::u16_at(&core, 0), Some(DINODE_MAGIC));
        assert_eq!(be::u16_at(&core, 2), Some(0o100644));
        assert_eq!(core[4], 3);
        assert_eq!(be::u64_at(&core, 56), Some(0x0102_0304_0506_0708));
        // bigtime: one 64-bit value.
        assert_eq!(be::u64_at(&core, 32), Some(0x1122_3344_5566_7788));
        // The UUID copies as it is.
        assert_eq!(core[160], 0xAB);
    }

    #[test]
    fn logged_timestamps_without_bigtime_are_two_words() {
        let mut logged = [0u8; CORE_V3];
        assert!(logged_core(&logged, false).is_err());
        logged[..2].copy_from_slice(&DINODE_MAGIC.to_le_bytes());
        logged[32..36].copy_from_slice(&0x1122_3344u32.to_le_bytes());
        logged[36..40].copy_from_slice(&0x5566_7788u32.to_le_bytes());
        let core = logged_core(&logged, false).unwrap();
        assert_eq!(be::u32_at(&core, 32), Some(0x1122_3344));
        assert_eq!(be::u32_at(&core, 36), Some(0x5566_7788));
    }

    #[test]
    fn regions_follow_the_dirty_map() {
        // Chunks 0..2 and 5 dirty; the first run arrives split in two.
        let map = (0b10_0111u32).to_le_bytes();
        let data = vec![vec![1u8; 128], vec![2u8; 256], vec![3u8; 128]];
        let placed = place_regions(&map, &data).unwrap();
        let at: Vec<usize> = placed.iter().map(|p| p.0).collect();
        assert_eq!(at, [0, 128, 640]);
    }

    #[test]
    fn more_regions_than_dirty_chunks_refuses() {
        let map = 1u32.to_le_bytes();
        let data = vec![vec![1u8; 128], vec![2u8; 128]];
        assert!(place_regions(&map, &data).is_err());
    }

    #[test]
    fn logged_btree_root_becomes_the_inode_root() {
        // A v5 long-format block: level 1, two records.
        let mut region = vec![0u8; BMBT_V5_HEADER + 32];
        region[4..6].copy_from_slice(&1u16.to_be_bytes());
        region[6..8].copy_from_slice(&2u16.to_be_bytes());
        region[BMBT_V5_HEADER..BMBT_V5_HEADER + 16].fill(0x11);
        region[BMBT_V5_HEADER + 16..].fill(0x22);
        let mut fork = [0xEEu8; 68];
        put_fork(&mut fork, &region, true).unwrap();
        // maxrecs = (68 - 4) / 16 = 4: keys at 4, pointers at 4 + 8 * 4.
        assert_eq!(be::u16_at(&fork, 0), Some(1));
        assert_eq!(be::u16_at(&fork, 2), Some(2));
        assert!(fork[4..20].iter().all(|&b| b == 0x11));
        assert!(fork[20..36].iter().all(|&b| b == 0xEE));
        assert!(fork[36..52].iter().all(|&b| b == 0x22));
    }

    #[test]
    fn btree_root_too_big_for_the_fork_refuses() {
        let mut region = vec![0u8; BMBT_V5_HEADER + 80];
        region[6..8].copy_from_slice(&5u16.to_be_bytes());
        assert!(put_fork(&mut [0u8; 68], &region, true).is_err());
    }

    fn item(magic: u16, id: u64) -> Vec<u8> {
        let mut f = vec![0u8; 16];
        f[0..2].copy_from_slice(&magic.to_le_bytes());
        f[2..4].copy_from_slice(&1u16.to_le_bytes());
        f[8..16].copy_from_slice(&id.to_le_bytes());
        f
    }

    #[test]
    fn packed_efi_converts_each_extent_and_preserves_full_id() {
        let mut f = item(LI_EFI, 0x1234_5678_aabb_ccdd);
        f[4] = 2;
        for start in [43u64, 0x1234_0000_0000] {
            f.extend_from_slice(&start.to_le_bytes());
            f.extend_from_slice(&7u32.to_le_bytes());
        }
        let mut work = Deferred::default();
        work.add_intent(LI_EFI, &f).unwrap();
        let done = &work.done[0];
        assert_eq!(le16(done, 0), Some(0x1237));
        assert_eq!(&done[2..16], &f[2..16]);
        assert_eq!(done.len(), 48);
        assert_eq!(&done[16..28], &f[16..28]);
        assert_eq!(&done[32..44], &f[28..40]);
        assert_eq!(le32(done, 28), Some(0));
        assert_eq!(le32(done, 44), Some(0));
        assert_eq!(work.ranges[1].start, 0x1234_0000_0000);
        f.pop();
        assert!(work.add_intent(LI_EFI, &f).is_err());
    }

    #[test]
    fn count_and_reverse_done_have_no_extent_payload() {
        for kind in [LI_CUI, LI_RUI] {
            let mut f = item(kind, u64::MAX - 4);
            f[4] = 1;
            if kind == LI_RUI {
                f.extend_from_slice(&65u64.to_le_bytes());
            }
            f.extend_from_slice(&48u64.to_le_bytes());
            if kind == LI_RUI {
                f.extend_from_slice(&0u64.to_le_bytes());
            }
            f.extend_from_slice(&2u32.to_le_bytes());
            f.extend_from_slice(&1u32.to_le_bytes());
            let mut work = Deferred::default();
            work.add_intent(kind, &f).unwrap();
            assert_eq!(work.done[0], item(kind + 1, u64::MAX - 4));
            assert_eq!(work.ranges[0].start, 48);
            assert_eq!(work.ranges[0].count, 2);
        }
    }

    #[test]
    fn mapping_intent_without_done_is_unfinished() {
        let bui = [item(0x1244, 7)];
        let bud = [item(0x1245, 7)];
        let open = vec![vec![Item {
            magic: 0x1244,
            regions: &bui,
        }]];
        assert!(unfinished_mapping_intent(&open));
        let done = vec![
            vec![Item {
                magic: 0x1244,
                regions: &bui,
            }],
            vec![Item {
                magic: 0x1245,
                regions: &bud,
            }],
        ];
        assert!(!unfinished_mapping_intent(&done));
    }

    #[test]
    fn free_intents_left_open_do_not_matter() {
        let efi = [item(0x1236, 9)];
        let open = vec![vec![Item {
            magic: 0x1236,
            regions: &efi,
        }]];
        assert!(!unfinished_mapping_intent(&open));
    }

    #[test]
    fn stamp_offsets_by_block_type() {
        let mut block = [0; 512];
        for (magic, lsn, crc) in [
            (b"XFSB", 240, 224),
            (b"XAGF", 208, 216),
            (b"XAGI", 320, 312),
            (b"XAFL", 24, 32),
            (b"AB3B", 24, 52),
            (b"AB3C", 24, 52),
            (b"IAB3", 24, 52),
            (b"FIB3", 24, 52),
            (b"RMB3", 24, 52),
            (b"R3FC", 24, 52),
            (b"BMA3", 32, 64),
            (b"XDB3", 16, 4),
            (b"XDD3", 16, 4),
            (b"XDF3", 16, 4),
            (b"XSLM", 48, 12),
            (b"BMPZ", 24, 4),
            (b"SUMY", 24, 4),
        ] {
            block[..4].copy_from_slice(magic);
            let end = (lsn + 8).max(crc + 4);
            assert_eq!(lsn_crc_offsets(&block[..end]), Some((lsn, crc)));
            assert_eq!(lsn_crc_offsets(&block[..end - 1]), None);
        }
        block.fill(0);
        assert_eq!(lsn_crc_offsets(&block), None);
        for magic in [0x3df1u16, 0x3dff, 0x3ebe, 0x3bee] {
            block[8..10].copy_from_slice(&magic.to_be_bytes());
            assert_eq!(lsn_crc_offsets(&block), Some((24, 12)));
        }
        // A 32-bit block magic takes precedence over an incidental DA magic.
        block[..4].copy_from_slice(b"XAGI");
        assert_eq!(lsn_crc_offsets(&block), Some((320, 312)));
    }

    #[test]
    fn reverse_mapping_actions_decode_owner_offset_and_sharing() {
        let mut data = [0; 32];
        data[..8].copy_from_slice(&65u64.to_le_bytes());
        data[8..16].copy_from_slice(&300u64.to_le_bytes());
        data[16..24].copy_from_slice(&20u64.to_le_bytes());
        data[24..28].copy_from_slice(&7u32.to_le_bytes());
        for (flags, map, shared) in [
            (1, true, false),
            (2, true, true),
            (3, false, false),
            (4, false, true),
        ] {
            data[28] = flags;
            let pending = decode_extent(LI_RUI, &data).unwrap();
            assert_eq!((pending.start, pending.count), (300, 7));
            assert!(
                pending.action
                    == Action::Reverse {
                        owner: 65,
                        offset: 20,
                        map,
                        shared
                    }
            );
        }
        for flags in [0, 5] {
            data[28] = flags;
            assert!(decode_extent(LI_RUI, &data).is_err());
        }
    }

    #[test]
    fn dirty_regions_cannot_span_holes_or_leave_unconsumed_bits() {
        let data = [vec![1; 256]];
        assert!(place_regions(&5u32.to_le_bytes(), &data).is_err());
        assert!(place_regions(&7u32.to_le_bytes(), &data).is_err());
        let map = [0, 0, 0, 128, 1, 0, 0, 0];
        let placed = place_regions(&map, &data).unwrap();
        assert_eq!(placed[0].0, 31 * 128);
        assert_eq!(placed[0].1, data[0]);
    }

    #[test]
    fn stored_lsn_zero_or_unset_is_never_newer() {
        assert!(!newer_or_same(Some(0), 5));
        assert!(!newer_or_same(Some(u64::MAX), 5));
        assert!(newer_or_same(Some(5), 5));
        assert!(!newer_or_same(Some(4), 5));
    }
    #[test]
    fn initialized_cluster_skips_cancelled_slots_and_replays_both_forks() {
        let sb = Superblock::for_log_tests(1, 8);
        let mut dev = &crate::block_dev::MemBlockDevice::new(8192);
        let mut replay = Replay::new(&mut dev, &sb);
        let mut create = vec![0; 28];
        for (off, field) in [(8, 1u32), (12, 3), (16, 512), (20, 1), (24, 42)] {
            create[off..off + 4].copy_from_slice(&field.to_be_bytes());
        }
        replay.cancels.insert((8, 1), 1);
        replay
            .apply_icreate(&Item {
                magic: LI_ICREATE,
                regions: &[create],
            })
            .unwrap();
        assert_eq!(replay.overlay.len(), 2);
        let buf = replay.load(8, 3).unwrap();
        assert!(buf[..512].iter().all(|&b| b == 0));
        for n in [1, 2] {
            let inode = &buf[n * 512..(n + 1) * 512];
            assert_eq!(be::u32_at(inode, DI_GEN), Some(42));
            assert_eq!(be::u64_at(inode, DI_INO), Some(8 + n as u64));
            assert!(crate::crc32c::xfs_check_crc(inode, DI_CRC));
        }

        let mut format = vec![0; 56];
        format[4..8].copy_from_slice(&(ILOG_CORE | ILOG_DDATA | ILOG_ADATA).to_le_bytes());
        format[40] = 8;
        format[48] = 3;
        format[52..56].copy_from_slice(&512u32.to_le_bytes());
        let mut core = vec![0; CORE_V3];
        core[..2].copy_from_slice(&DINODE_MAGIC.to_le_bytes());
        core[DI_FORKOFF] = 4;
        let mut regions = [format, core, b"data".to_vec(), b"attr".to_vec()];
        let change = Item {
            magic: LI_INODE,
            regions: &regions,
        };
        replay.apply_inode(&change, 7).unwrap();
        let inode = replay.load(9, 1).unwrap();
        assert_eq!(&inode[176..180], b"data");
        assert_eq!(&inode[208..212], b"attr");
        assert_eq!(be::u64_at(&inode, DI_LSN), Some(7));
        assert_eq!(be::u32_at(&inode, DI_NEXT_UNLINKED), Some(u32::MAX));
        assert!(crate::crc32c::xfs_check_crc(&inode, DI_CRC));
        regions[1][DI_FORKOFF] = 0;
        let bad = Item {
            magic: LI_INODE,
            regions: &regions,
        };
        replay.apply_inode(&bad, 6).unwrap();
        assert_eq!(replay.apply_inode(&bad, 8), Err(refuse()));
        assert_eq!(replay.load(9, 1).unwrap(), inode);
    }

    #[test]
    fn buffer_cancels_precede_reuse_and_new_metadata_gets_its_own_stamp() {
        let sb = Superblock::for_log_tests(1, 8);
        let mut dev = &crate::block_dev::MemBlockDevice::new(4096);
        let mut replay = Replay::new(&mut dev, &sb);
        let mut format = vec![0; 24];
        format[6] = 1;
        format[8] = 3;
        format[16] = 1;
        format[20] = 1;
        let mut cancel = format.clone();
        cancel[4] = 2;
        let mut data = vec![0; 128];
        data[..4].copy_from_slice(b"XAGF");
        let regions = [format, data];
        let write = Item {
            magic: LI_BUF,
            regions: &regions,
        };
        replay.cancels.insert((3, 1), 1);
        replay.apply_buf(&write, 5).unwrap();
        assert_eq!(replay.overlay.len(), 0);
        replay
            .apply_buf(
                &Item {
                    magic: LI_BUF,
                    regions: &[cancel],
                },
                6,
            )
            .unwrap();
        replay.apply_buf(&write, 9).unwrap();
        replay.apply_buf(&write, 7).unwrap();
        let block = replay.load(3, 1).unwrap();
        assert_eq!(&block[..4], b"XAGF");
        assert_eq!(be::u64_at(&block, 208), Some(9));
        assert!(crate::crc32c::xfs_check_crc(&block, 216));
    }
    #[test]
    fn inode_cluster_buffer_only_updates_unlinked_word_and_checksum() {
        let sb = Superblock::for_log_tests(1, 8);
        let mut disk = vec![0x55; 512];
        disk[..2].copy_from_slice(b"IN");
        let mut dev = &crate::block_dev::MemBlockDevice::from_vec(disk);
        let mut replay = Replay::new(&mut dev, &sb);
        let mut format = vec![0; 24];
        format[4] = 1;
        format[6] = 1;
        format[16] = 1;
        format[20] = 5; // First and third chunks, only one contains di_next_unlinked.
        let mut change = vec![0xff; 128];
        change[96..100].copy_from_slice(&67u32.to_be_bytes());
        let regions = [format, change, vec![0; 128]];
        replay
            .apply(
                &Item {
                    magic: LI_BUF,
                    regions: &regions,
                },
                11,
            )
            .unwrap();
        let inode = replay.load(0, 1).unwrap();
        assert_eq!(&inode[..2], b"IN");
        assert!(inode[2..96].iter().chain(&inode[104..]).all(|&b| b == 0x55));
        assert_eq!(be::u32_at(&inode, DI_NEXT_UNLINKED), Some(67));
        assert!(crate::crc32c::xfs_check_crc(&inode, DI_CRC));
    }

    #[test]
    fn device_number_uses_the_log_format_without_an_extra_fork_region() {
        let sb = Superblock::for_log_tests(1, 8);
        let mut disk = vec![0; 512];
        disk[..2].copy_from_slice(b"IN");
        let mut dev = &crate::block_dev::MemBlockDevice::from_vec(disk);
        let mut replay = Replay::new(&mut dev, &sb);
        let mut format = vec![0; 56];
        format[4..8].copy_from_slice(&(ILOG_CORE | ILOG_DEV).to_le_bytes());
        format[24..28].copy_from_slice(&0x0102_0304u32.to_le_bytes());
        format[48] = 1;
        let mut core = vec![0; CORE_V3];
        core[..2].copy_from_slice(&DINODE_MAGIC.to_le_bytes());
        let mut regions = [format, core];
        replay
            .apply(
                &Item {
                    magic: LI_INODE,
                    regions: &regions,
                },
                9,
            )
            .unwrap();
        let inode = replay.load(0, 1).unwrap();
        assert_eq!(&inode[176..180], &[1, 2, 3, 4]);
        assert!(crate::crc32c::xfs_check_crc(&inode, DI_CRC));

        regions[1][DI_FORKOFF] = 42;
        assert_eq!(
            replay.apply(
                &Item {
                    magic: LI_INODE,
                    regions: &regions
                },
                10
            ),
            Err(refuse())
        );
        regions[0][4] = 0;
        assert_eq!(
            replay.apply(
                &Item {
                    magic: LI_INODE,
                    regions: &regions
                },
                10
            ),
            Err(refuse())
        );
        assert_eq!(replay.load(0, 1).unwrap(), inode);
    }
}
