//! XFS v5 over [`XfsBlockDevice`]. Native [`DiskXfs::mount`] replays into a
//! read-only overlay. [`RootVolume::mount`] may checkpoint and write to the
//! device. Use the latter only on exclusive, disposable test images.

mod ag_tree;
mod attrs;
mod layout;
mod owners;
mod quota;
mod realtime;
pub use quota::{Quota, UserQuota};
mod queue;
mod root;
use crate::XfsError;
use crate::ag::{XFS_AGF_CRC_OFFSET, XFS_AGF_MAGIC, XFS_AGI_CRC_OFFSET, XFS_AGI_MAGIC};
use crate::ag::{XFS_AGFL_CRC_OFFSET, XFS_AGFL_MAGIC};
use crate::block_dev::XfsBlockDevice;
use crate::btree::{
    AllocRec, InobtRec, NULLAGBLOCK, XFS_ABTB_CRC_MAGIC, XFS_ABTC_CRC_MAGIC, XFS_FIBT_CRC_MAGIC,
    XFS_IBT_CRC_MAGIC, alloc_recs_valid_bnobt, decode_alloc_btree_leaf, decode_alloc_btree_ptrs,
    decode_inobt_leaf, decode_inobt_ptrs, encode_alloc_btree_leaf, encode_bmbt_leaf,
    encode_inobt_leaf, to_cntbt_order,
};
use crate::crc32c::{xfs_check_crc, xfs_write_crc};
use crate::dir::{DirEntry, FileType, validate_name};
use crate::dir2::{XFS_DIR2_SF_MAX_BYTES, decode_sf_dir, encode_dir3_block, encode_sf_dir};
use crate::extent::{Extent, ExtentState, FreeExtentTree, has_any_overlap};
use crate::inode::{
    XFS_DINODE_CRC_OFFSET, XFS_DINODE_MAGIC, XFS_DINODE_SIZE_V3, XFS_DINODE_VERSION_3,
};
use crate::recovery::View;
use crate::sb::{
    Superblock, XFS_SB_CRC_OFFSET, XFS_SB_MAGIC, XFS_SB_SECTOR_SIZE, XFS_SB_VERSION_5,
    XFS_SB_VERSION_NUMBITS, read_be_u16, read_be_u32, read_be_u64,
};
use crate::xattr::{decode_attr_sf, encode_attr_sf, split_xattr_name};
use crate::xlog::XlogRing;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
pub use queue::WriteBatch;
#[cfg(feature = "std")]
pub use queue::{Receipt, WriteQueue, WriteSender};
pub use root::{Edit, RootVolume};

/// Null AG inode pointer (`NULLAGINO`).
pub const NULLAGINO: u32 = 0xffff_ffff;
/// Null 64-bit filesystem block pointer.
pub const NULLFSBLOCK: u64 = 0xffff_ffff_ffff_ffff;
/// XFS v5 `sb_features_incompat`: directory entry `ftype` byte enabled.
pub const XFS_SB_FEAT_INCOMPAT_FTYPE: u32 = 1 << 0;
/// XFS v5 `sb_features_incompat`: sparse inode chunks.
pub const XFS_SB_FEAT_INCOMPAT_SPINODES: u32 = 1 << 1;
/// XFS v5 `sb_features_incompat`: metadata UUID separate from `sb_uuid`.
pub const XFS_SB_FEAT_INCOMPAT_META_UUID: u32 = 1 << 2;
/// XFS v5 `sb_features_incompat`: 64-bit timestamps.
pub const XFS_SB_FEAT_INCOMPAT_BIGTIME: u32 = 1 << 3;
/// XFS v5 `sb_features_incompat`: requires offline repair.
pub const XFS_SB_FEAT_INCOMPAT_NEEDSREPAIR: u32 = 1 << 4;
/// XFS v5 `sb_features_incompat`: 64-bit extent counters.
pub const XFS_SB_FEAT_INCOMPAT_NREXT64: u32 = 1 << 5;
/// XFS v5 `sb_features_ro_compat`: free inode btree (`finobt`).
pub const XFS_SB_FEAT_RO_COMPAT_FINOBT: u32 = 1 << 0;
/// XFS v5 `sb_features_ro_compat`: reverse mapping btree (`rmapbt`).
pub const XFS_SB_FEAT_RO_COMPAT_RMAPBT: u32 = 1 << 1;
/// XFS v5 `sb_features_ro_compat`: reflink (`refcntbt`).
pub const XFS_SB_FEAT_RO_COMPAT_REFLINK: u32 = 1 << 2;

/// Inode v3 data fork start offset inside a 512-byte dinode.
const DINODE_V3_DFORK_OFF: usize = 176;
/// Inode v3 `di_forkoff` unit size (8 bytes).
const FORKOFF_UNIT: usize = 8;
/// Maximum inline bytes in a 512-byte v3 dinode literal area.
const DINODE_V3_LITERAL_SIZE: usize = XFS_DINODE_SIZE_V3 - DINODE_V3_DFORK_OFF;
/// Inode number chunk size (64 inodes per chunk).
const INODE_CHUNK_SIZE: u32 = 64;

/// On-disk XFS v3 inode attribute metadata returned by `getattr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskInodeAttr {
    /// Inode number.
    pub ino: u64,
    /// POSIX mode bits (including file type bits).
    pub mode: u16,
    /// Owner UID.
    pub uid: u32,
    /// Owner GID.
    pub gid: u32,
    /// Hard link count.
    pub nlink: u32,
    /// Logical file size in bytes.
    pub size: u64,
    /// Allocated data + metadata blocks.
    pub nblocks: u64,
    /// File type derived from mode bits.
    pub ftype: FileType,
    /// Access timestamp seconds.
    pub atime_sec: i64,
    /// Nanosecond fraction of the access timestamp.
    pub atime_nsec: u32,
    /// Modification timestamp seconds.
    pub mtime_sec: i64,
    /// Nanosecond fraction of the modification timestamp.
    pub mtime_nsec: u32,
    /// Status-change timestamp seconds.
    pub ctime_sec: i64,
    /// Nanosecond fraction of the status change timestamp.
    pub ctime_nsec: u32,
}

/// Filesystem-level statistics returned by `statfs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskStatFs {
    /// Filesystem block size in bytes.
    pub blocksize: u32,
    /// Total data blocks across all AGs.
    pub dblocks: u64,
    /// Free data blocks across all AGs.
    pub fdblocks: u64,
    /// Total allocated inodes.
    pub icount: u64,
    /// Free inodes available in allocated chunks.
    pub ifree: u64,
    /// Number of allocation groups.
    pub agcount: u32,
    /// Whether mounted read-only (e.g. `rmapbt`/`reflink` image).
    pub read_only: bool,
}

/// In-memory view of one Allocation Group's on-disk metadata state.
#[derive(Debug, Clone)]
struct AgState {
    seqno: u32,
    length: u32,
    bnoroot: u32,
    cntroot: u32,
    bnolevel: u32,
    cntlevel: u32,
    flfirst: u32,
    fllast: u32,
    flcount: u32,
    fl_blocks: Vec<u32>,
    free_tree: FreeExtentTree,
    inobt_root: u32,
    inobt_level: u32,
    finobt_root: u32,
    finobt_level: u32,
    inobt_recs: Vec<InobtRec>,
    icount: u32,
    ifree: u32,
    newino: u32,
    dirino: u32,
    btreeblks: u32,
}

/// Parsed v3 inode with raw literal area preserved.
#[derive(Debug, Clone)]
struct RawDinode {
    ino: u64,
    mode: u16,
    format: u8, // 1=local, 2=extents, 3=btree
    uid: u32,
    gid: u32,
    project: u32,
    inherit_project: bool,
    nlink: u32,
    size: u64,
    nblocks: u64,
    nextents: u32,
    anextents: u16,
    realtime: bool,
    shared: bool,
    forkoff: u8, // in 8-byte units; 0 means no attr fork
    aformat: u8,
    atime_sec: i64,
    atime_nsec: u32,
    mtime_sec: i64,
    mtime_nsec: u32,
    ctime_sec: i64,
    ctime_nsec: u32,
    dfork: Vec<u8>,
    afork: Vec<u8>,
}

struct DirectoryEdit {
    inode: RawDinode,
    parent: u64,
    entries: Vec<DirEntry>,
}

impl DirectoryEdit {
    fn position(&self, name: &str) -> Option<usize> {
        self.entries.iter().position(|e| e.name == name)
    }
    fn insert(&mut self, ino: u64, ftype: FileType, name: &str) {
        self.entries.push(DirEntry {
            ino,
            ftype,
            name: name.to_string(),
        });
        if ftype == FileType::Directory {
            self.inode.nlink = self.inode.nlink.saturating_add(1);
        }
    }
}

impl RawDinode {
    fn initial_fork(
        parent_ino: u64,
        ftype: FileType,
        mode: u16,
        symlink_target: Option<&[u8]>,
    ) -> Result<(u8, u64, Vec<u8>), XfsError> {
        Ok(match ftype {
            FileType::Directory => {
                let df = encode_sf_dir(parent_ino, &[], XFS_DIR2_SF_MAX_BYTES)?;
                (1u8, df.len() as u64, df)
            }
            FileType::Symlink => {
                let t = symlink_target.ok_or(XfsError::InvalidName)?;
                (1u8, t.len() as u64, t.to_vec())
            }
            FileType::Regular => (2u8, 0u64, Vec::new()),
            // Overlay whiteout. XFS_DINODE_FMT_DEV stores an inline dev_t.
            FileType::Character if mode == 0o020_000 => (0u8, 0u64, alloc::vec![0;4]),
            _ => return Err(XfsError::InvalidFileType),
        })
    }

    fn child(
        parent: &Self,
        new_ino: u64,
        ftype: FileType,
        mode: u16,
        symlink_target: Option<&[u8]>,
    ) -> Result<Self, XfsError> {
        let mode = ftype.mode(mode);
        let (format, size, dfork) = Self::initial_fork(parent.ino, ftype, mode, symlink_target)?;
        Ok(Self {
            ino: new_ino,
            mode,
            format,
            uid: 0,
            gid: 0,
            project: if parent.inherit_project {
                parent.project
            } else {
                0
            },
            inherit_project: parent.inherit_project && ftype == FileType::Directory,
            nlink: if ftype == FileType::Directory { 2 } else { 1 },
            size,
            nblocks: 0,
            nextents: 0,
            anextents: 0,
            realtime: false,
            shared: false,
            forkoff: 0,
            aformat: 2, // XFS_DINODE_FMT_EXTENTS (default empty attr fork)
            atime_sec: 0,
            atime_nsec: 0,
            mtime_sec: 0,
            mtime_nsec: 0,
            ctime_sec: 0,
            ctime_nsec: 0,
            dfork,
            afork: Vec::new(),
        })
    }

    fn ftype(&self) -> FileType {
        match self.mode & 0o170_000 {
            0o040_000 => FileType::Directory,
            0o120_000 => FileType::Symlink,
            0o010_000 => FileType::Fifo,
            0o020_000 => FileType::Character,
            0o060_000 => FileType::Block,
            0o140_000 => FileType::Socket,
            _ => FileType::Regular,
        }
    }

    fn max_dfork_len(&self, inodesize: usize) -> usize {
        let lit = inodesize.saturating_sub(DINODE_V3_DFORK_OFF);
        if self.forkoff == 0 {
            lit
        } else {
            (self.forkoff as usize * FORKOFF_UNIT).min(lit)
        }
    }

    fn encode(&self, inodesize: usize, uuid: [u8; 16]) -> Result<Vec<u8>, XfsError> {
        if inodesize < XFS_DINODE_SIZE_V3 {
            return Err(XfsError::InvalidGeometry);
        }
        let max_d = self.max_dfork_len(inodesize);
        if self.dfork.len() > max_d {
            return Err(XfsError::NoSpace);
        }
        let max_a = inodesize - DINODE_V3_DFORK_OFF - max_d;
        if self.afork.len() > max_a {
            return Err(XfsError::NoSpace);
        }
        let mut buf = alloc::vec![0u8; inodesize];
        buf[0..2].copy_from_slice(&XFS_DINODE_MAGIC.to_be_bytes());
        buf[2..4].copy_from_slice(&self.mode.to_be_bytes());
        buf[4] = XFS_DINODE_VERSION_3;
        buf[5] = self.format;
        buf[8..12].copy_from_slice(&self.uid.to_be_bytes());
        buf[12..16].copy_from_slice(&self.gid.to_be_bytes());
        buf[16..20].copy_from_slice(&self.nlink.to_be_bytes());
        buf[20..22].copy_from_slice(&(self.project as u16).to_be_bytes());
        buf[22..24].copy_from_slice(&((self.project >> 16) as u16).to_be_bytes());
        if self.inherit_project {
            buf[90..92].copy_from_slice(&(1u16 << 9).to_be_bytes());
        }
        buf[32..36].copy_from_slice(&(self.atime_sec as i32).to_be_bytes());
        buf[36..40].copy_from_slice(&self.atime_nsec.to_be_bytes());
        buf[40..44].copy_from_slice(&(self.mtime_sec as i32).to_be_bytes());
        buf[44..48].copy_from_slice(&self.mtime_nsec.to_be_bytes());
        buf[48..52].copy_from_slice(&(self.ctime_sec as i32).to_be_bytes());
        buf[52..56].copy_from_slice(&self.ctime_nsec.to_be_bytes());
        buf[56..64].copy_from_slice(&self.size.to_be_bytes());
        buf[64..72].copy_from_slice(&self.nblocks.to_be_bytes());
        buf[76..80].copy_from_slice(&self.nextents.to_be_bytes());
        buf[80..82].copy_from_slice(&self.anextents.to_be_bytes());
        buf[82] = self.forkoff;
        buf[83] = if self.aformat == 0 { 2 } else { self.aformat };
        buf[96..100].copy_from_slice(&NULLAGINO.to_be_bytes());
        buf[152..160].copy_from_slice(&self.ino.to_be_bytes());
        buf[160..176].copy_from_slice(&uuid);
        buf[DINODE_V3_DFORK_OFF..DINODE_V3_DFORK_OFF + self.dfork.len()]
            .copy_from_slice(&self.dfork);
        if !self.afork.is_empty() {
            let a_start = DINODE_V3_DFORK_OFF + self.forkoff as usize * FORKOFF_UNIT;
            buf[a_start..a_start + self.afork.len()].copy_from_slice(&self.afork);
        }
        xfs_write_crc(&mut buf, XFS_DINODE_CRC_OFFSET);
        Ok(buf)
    }

    fn checked_identity(
        buf: &[u8],
        expected_ino: u64,
        expected_uuid: &[u8; 16],
    ) -> Result<u64, XfsError> {
        if buf.len() < XFS_DINODE_SIZE_V3 {
            return Err(XfsError::BufferTooShort);
        }
        if read_be_u16(buf, 0) != XFS_DINODE_MAGIC {
            return Err(XfsError::BadMagic);
        }
        if buf[4] != XFS_DINODE_VERSION_3 {
            return Err(XfsError::UnsupportedVersion);
        }
        if !xfs_check_crc(buf, XFS_DINODE_CRC_OFFSET) {
            return Err(XfsError::BadCrc);
        }
        let ino = read_be_u64(buf, 152);
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&buf[160..176]);
        if ino != expected_ino || &uuid != expected_uuid {
            return Err(XfsError::InvalidGeometry);
        }
        Ok(ino)
    }

    fn split_forks(buf: &[u8], forkoff: u8) -> Result<(Vec<u8>, Vec<u8>), XfsError> {
        let literal = &buf[DINODE_V3_DFORK_OFF..];
        let split = if forkoff == 0 {
            literal.len()
        } else {
            usize::from(forkoff) * FORKOFF_UNIT
        };
        let (data, attrs) = literal
            .split_at_checked(split)
            .ok_or(XfsError::InvalidGeometry)?;
        Ok((data.to_vec(), attrs.to_vec()))
    }

    fn timestamp(buf: &[u8], off: usize) -> Result<(i64, u32), XfsError> {
        if read_be_u64(buf, 120) & 8 != 0 {
            let time = read_be_u64(buf, off);
            return Ok((
                (time / 1_000_000_000) as i64 - (1i64 << 31),
                (time % 1_000_000_000) as u32,
            ));
        }
        let ns = read_be_u32(buf, off + 4);
        if ns >= 1_000_000_000 {
            return Err(XfsError::InvalidGeometry);
        }
        Ok((i64::from(read_be_u32(buf, off) as i32), ns))
    }

    fn timestamps(buf: &[u8]) -> Result<[(i64, u32); 3], XfsError> {
        Ok([
            Self::timestamp(buf, 32)?,
            Self::timestamp(buf, 40)?,
            Self::timestamp(buf, 48)?,
        ])
    }
    fn decode(buf: &[u8], expected_ino: u64, expected_uuid: &[u8; 16]) -> Result<Self, XfsError> {
        let ino = Self::checked_identity(buf, expected_ino, expected_uuid)?;
        let forkoff = buf[82];
        let (dfork, afork) = Self::split_forks(buf, forkoff)?;
        let [
            (atime_sec, atime_nsec),
            (mtime_sec, mtime_nsec),
            (ctime_sec, ctime_nsec),
        ] = Self::timestamps(buf)?;
        Ok(Self {
            ino,
            mode: read_be_u16(buf, 2),
            format: buf[5],
            uid: read_be_u32(buf, 8),
            gid: read_be_u32(buf, 12),
            project: u32::from(read_be_u16(buf, 20)) | (u32::from(read_be_u16(buf, 22)) << 16),
            inherit_project: read_be_u16(buf, 90) & (1 << 9) != 0,
            nlink: read_be_u32(buf, 16),
            size: read_be_u64(buf, 56),
            nblocks: read_be_u64(buf, 64),
            anextents: if read_be_u64(buf, 120) & 16 != 0 {
                u16::try_from(read_be_u32(buf, 76)).map_err(|_| XfsError::Overflow)?
            } else {
                read_be_u16(buf, 80)
            },
            realtime: read_be_u16(buf, 90) & 1 != 0,
            shared: read_be_u64(buf, 120) & 2 != 0,
            nextents: if read_be_u64(buf, 120) & (1 << 4) != 0 {
                u32::try_from(read_be_u64(buf, 24)).map_err(|_| XfsError::Overflow)?
            } else {
                read_be_u32(buf, 76)
            },
            forkoff,
            aformat: buf[83],
            atime_sec,
            atime_nsec,
            mtime_sec,
            mtime_nsec,
            ctime_sec,
            ctime_nsec,
            dfork,
            afork,
        })
    }
}

/// On-disk XFS view. Native writes are available through [`RootVolume`].
pub struct DiskXfs<D: XfsBlockDevice> {
    dev: View<D>,
    sb: Superblock,
    sb_raw: [u8; XFS_SB_SECTOR_SIZE],
    meta_uuid: [u8; 16],
    logstart: u64,
    agblklog: u8,
    inopblog: u8,
    inoalignmt: u32,
    features2: u32,
    features_log_incompat: u32,
    has_finobt: bool,
    read_only: bool,
    ags: Vec<AgState>,
    undo: BTreeMap<usize, AgState>,
    xlog: Option<XlogRing>,
    /// Dirty metadata dirty flag (flushed on checkpoint / fsync).
    dirty: bool,
}

/// Restricted builder for a fresh classic XFS image. It cannot reach the
/// backing device or mutate the pre-existing metadata inodes.
pub struct ImageBuilder<'a, D: XfsBlockDevice> {
    fs: &'a mut DiskXfs<D>,
    created: alloc::collections::BTreeSet<u64>,
    failed: bool,
}

impl<D: XfsBlockDevice> ImageBuilder<'_, D> {
    /// Geometry of the fresh image, including its root inode.
    pub fn superblock(&self) -> &Superblock {
        self.fs.superblock()
    }

    fn run<T>(
        &mut self,
        ino: u64,
        allow_root: bool,
        f: impl FnOnce(&mut DiskXfs<D>) -> Result<T, XfsError>,
    ) -> Result<T, XfsError> {
        if self.failed
            || !(self.created.contains(&ino) || (allow_root && ino == self.fs.sb.rootino))
        {
            self.failed = true;
            return Err(XfsError::InvalidGeometry);
        }
        let result = f(self.fs);
        self.failed = result.is_err();
        result
    }

    /// Create a regular file. Any failure aborts the whole batch.
    pub fn create(&mut self, parent: u64, name: &str, mode: u16) -> Result<u64, XfsError> {
        let ino = self.run(parent, true, |fs| fs.create(parent, name, mode))?;
        self.created.insert(ino);
        Ok(ino)
    }

    /// Create a shortform directory. Any failure aborts the whole batch.
    pub fn mkdir(&mut self, parent: u64, name: &str, mode: u16) -> Result<u64, XfsError> {
        let ino = self.run(parent, true, |fs| fs.mkdir(parent, name, mode))?;
        self.created.insert(ino);
        Ok(ino)
    }

    /// Write file data. Only files created in this batch may be changed.
    pub fn write(&mut self, ino: u64, offset: u64, bytes: &[u8]) -> Result<usize, XfsError> {
        self.run(ino, false, |fs| fs.write(ino, offset, bytes))
    }

    /// Set a shortform extended attribute on a newly created inode.
    pub fn setxattr(
        &mut self,
        ino: u64,
        name: &str,
        value: &[u8],
        create: bool,
        replace: bool,
    ) -> Result<(), XfsError> {
        self.run(ino, false, |fs| {
            fs.setxattr(ino, name, value, create, replace)
        })
    }
}

impl<D: XfsBlockDevice> DiskXfs<D> {
    fn initialize_root(&mut self, root_chunk_blk: u32, chunk_blks: u32) -> Result<(), XfsError> {
        let blocksize = self.sb.blocksize;
        let bs = u64::from(blocksize);
        let rootino = self.sb.rootino;
        // Zero root inode chunk on disk and write root directory dinode.
        let chunk_off = u64::from(root_chunk_blk) * bs;
        let zeros = alloc::vec![0u8; chunk_blks as usize * blocksize as usize];
        self.dev.write_bytes(chunk_off, &zeros)?;
        let root_dfork = encode_sf_dir(rootino, &[], XFS_DIR2_SF_MAX_BYTES)?;
        let root_ino = RawDinode {
            ino: rootino,
            mode: 0o040_755,
            format: 1, // local shortform
            uid: 0,
            gid: 0,
            project: 0,
            inherit_project: false,
            nlink: 2,
            size: root_dfork.len() as u64,
            nblocks: 0,
            nextents: 0,
            anextents: 0,
            realtime: false,
            shared: false,
            forkoff: 0,
            aformat: 0,
            atime_sec: 0,
            atime_nsec: 0,
            mtime_sec: 0,
            mtime_nsec: 0,
            ctime_sec: 0,
            ctime_nsec: 0,
            dfork: root_dfork,
            afork: Vec::new(),
        };
        self.write_inode(&root_ino)?;

        Ok(())
    }
    fn persist_initial_state(&mut self) -> Result<(), XfsError> {
        // Persist all SBs, AG headers, and B+tree blocks.
        for agno in 0..self.ags.len() {
            self.persist_ag(agno)?;
        }
        self.persist_superblocks()?;
        self.dev.flush()?;
        self.dirty = false;
        Ok(())
    }
    fn initialize_log(
        dev: &mut D,
        sb: &Superblock,
        logstart: u64,
        agblklog: u8,
    ) -> Result<Option<XlogRing>, XfsError> {
        let (logblocks, agblocks, bs) = (sb.logblocks, sb.agblocks, u64::from(sb.blocksize));
        let xlog = if logblocks > 0 {
            let log_byte = fsbno_to_byte(logstart, agblklog, agblocks, bs)?;
            let mut ring = XlogRing::new(log_byte, u64::from(logblocks) * bs, sb.uuid)?;
            ring.zero_clean(dev)?;
            Some(ring)
        } else {
            None
        };

        Ok(xlog)
    }
    fn initial_groups(
        sb: &mut Superblock,
        log_ag: u32,
        root_chunk_blk: u32,
        chunk_blks: u32,
        inopblog: u8,
    ) -> Result<Vec<AgState>, XfsError> {
        let mut ags = Vec::with_capacity(sb.agcount as usize);
        sb.fdblocks = 0;
        for seqno in 0..sb.agcount {
            let log = if seqno == log_ag { sb.logblocks } else { 0 };
            let ag = Self::initial_group(
                seqno,
                sb.agblocks,
                log,
                root_chunk_blk,
                chunk_blks,
                inopblog,
            )?;
            sb.fdblocks = sb
                .fdblocks
                .checked_add(ag.free_tree.free_blocks())
                .ok_or(XfsError::Overflow)?;
            ags.push(ag);
        }
        Ok(ags)
    }
    fn initial_group(
        seqno: u32,
        agblocks: u32,
        log: u32,
        root_chunk_blk: u32,
        chunk_blks: u32,
        inopblog: u8,
    ) -> Result<AgState, XfsError> {
        // The first four blocks hold the group headers and the three tree roots.
        let (free_tree, inobt_recs, icount, ifree, newino) = if seqno == 0 {
            let mut free = FreeExtentTree::new(4, u64::from(root_chunk_blk - 4));
            let end = root_chunk_blk + chunk_blks + log;
            free.free(u64::from(end), u64::from(agblocks - end))?;
            let root = InobtRec {
                startino: root_chunk_blk << inopblog,
                holemask: 0,
                count: INODE_CHUNK_SIZE as u8,
                freecount: (INODE_CHUNK_SIZE - 1) as u8,
                free_bitmap: !1u64,
            };
            (
                free,
                alloc::vec![root],
                INODE_CHUNK_SIZE,
                INODE_CHUNK_SIZE - 1,
                root.startino,
            )
        } else {
            let end = 4 + log;
            (
                FreeExtentTree::new(u64::from(end), u64::from(agblocks - end)),
                Vec::new(),
                0,
                0,
                NULLAGINO,
            )
        };
        Ok(AgState {
            seqno,
            length: agblocks,
            bnoroot: 1,
            cntroot: 2,
            bnolevel: 1,
            cntlevel: 1,
            flfirst: 0,
            fllast: 0,
            flcount: 0,
            fl_blocks: Vec::new(),
            free_tree,
            inobt_root: 3,
            inobt_level: 1,
            finobt_root: 0,
            finobt_level: 0,
            inobt_recs,
            icount,
            ifree,
            newino,
            dirino: NULLAGINO,
            btreeblks: 0,
        })
    }
    fn format_geometry(
        dev: &D,
        blocksize: u32,
        sectsize: u16,
        agcount: u32,
        agblocks: u32,
    ) -> Result<Superblock, XfsError> {
        if sectsize != 512 {
            return Err(XfsError::UnsupportedVersion);
        }
        let sb = Superblock::new(blocksize, sectsize, agcount, agblocks)?;
        let bs = u64::from(blocksize);
        let total_bytes = sb.dblocks.checked_mul(bs).ok_or(XfsError::Overflow)?;
        if total_bytes > dev.size_bytes() {
            return Err(XfsError::InvalidGeometry);
        }
        Ok(sb)
    }
    /// Formats a fresh, `xfs_repair -n`-compatible multi-AG XFS v5 filesystem onto `dev`.
    ///
    /// # Errors
    /// Returns [`XfsError`] if geometry is invalid, `dev` is too small, or writes fail.
    pub fn format(
        mut dev: D,
        blocksize: u32,
        sectsize: u16,
        agcount: u32,
        agblocks: u32,
        logblocks: u32,
    ) -> Result<Self, XfsError> {
        let mut sb = Self::format_geometry(&dev, blocksize, sectsize, agcount, agblocks)?;
        let inodesize = 512u16;
        let inopblock = blocksize / u32::from(inodesize);
        let inopblog = inopblock.trailing_zeros() as u8;
        let agblklog = (32 - (agblocks - 1).leading_zeros()) as u8;
        let inoalignmt = (INODE_CHUNK_SIZE / inopblock).max(1);
        let root_chunk_blk = 8u32; // AG-relative start block of the 64-inode root chunk (inode 64)
        let chunk_blks = INODE_CHUNK_SIZE / inopblock; // 8 blocks for 4 KiB block / 512 B inode
        if u64::from(agblocks) < u64::from(root_chunk_blk + chunk_blks + 8) + u64::from(logblocks) {
            return Err(XfsError::InvalidGeometry);
        }

        // Place the internal journal inside AG 0 after the root inode chunk, or AG 1 when present.
        let log_ag = u32::from(agcount > 1);
        let log_ag_start_rel = if log_ag == 0 {
            root_chunk_blk + chunk_blks
        } else {
            4u32
        };
        let logstart = if logblocks > 0 {
            ((u64::from(log_ag)) << agblklog) | u64::from(log_ag_start_rel)
        } else {
            0u64
        };
        let rootino = u64::from(root_chunk_blk) << inopblog;

        sb.rootino = rootino;
        sb.inodesize = inodesize;
        sb.logblocks = logblocks;
        sb.versionnum = 0xb4b5;
        sb.features_compat = 0;
        sb.features_ro_compat = 0;
        sb.features_incompat = XFS_SB_FEAT_INCOMPAT_FTYPE;
        sb.icount = u64::from(INODE_CHUNK_SIZE);
        sb.ifree = u64::from(INODE_CHUNK_SIZE - 1);

        let ags = Self::initial_groups(&mut sb, log_ag, root_chunk_blk, chunk_blks, inopblog)?;
        let xlog = Self::initialize_log(&mut dev, &sb, logstart, agblklog)?;
        let mut fs = Self {
            dev: View::private(dev),
            sb,
            sb_raw: [0u8; XFS_SB_SECTOR_SIZE],
            meta_uuid: sb.uuid,
            logstart,
            agblklog,
            inopblog,
            inoalignmt,
            features2: 0x0000_018a, // standard v5 features2 flags
            features_log_incompat: 0,
            has_finobt: false,
            read_only: false,
            ags,
            undo: BTreeMap::new(),
            xlog,
            dirty: true,
        };

        fs.initialize_root(root_chunk_blk, chunk_blks)?;
        fs.persist_initial_state()?;
        Ok(fs)
    }

    /// Mounts an existing XFS v5 filesystem from `dev`, verifying SB + every AG header
    /// and B+tree CRC32C. Native Linux journals are replayed in memory and
    /// always mounted read-only. Only clean Elysia images allow private frames.
    ///
    /// Use [`RootVolume::mount`] to explicitly opt in to native writes.
    ///
    /// # Errors
    /// Returns [`XfsError`] if headers/CRCs/geometry are invalid or unsupported incompat flags exist.
    pub fn mount(dev: D) -> Result<Self, XfsError> {
        Self::open_volume(dev, false)
    }

    /// Read-only boot path. Replay the native log and fetch inode and directory
    /// blocks on demand without walking all allocation trees. Full invariants
    /// and all mutations require an ordinary mount.
    pub fn mount_lazy(dev: D) -> Result<Self, XfsError> {
        Self::open_volume(dev, true)
    }

    fn check_replay_geometry(
        raw: &[u8],
        sb_buf: &[u8],
        original: Superblock,
    ) -> Result<(), XfsError> {
        // A committed growth may expose preinitialized allocation groups.
        // AG width, journal location and all address translations stay fixed.
        let fixed = [0..8, 16..56, 84..88, 92..100, 102..108, 120..125, 248..264];
        if fixed
            .into_iter()
            .any(|field| raw[field.clone()] != sb_buf[field])
            || read_be_u64(sb_buf, 8) < original.dblocks
            || read_be_u32(sb_buf, 88) < original.agcount
        {
            return Err(XfsError::UnsupportedVersion);
        }
        Ok(())
    }
    fn open_recovered(dev: D) -> Result<(View<D>, Superblock, [u8; XFS_SB_SECTOR_SIZE]), XfsError> {
        let mut sb_buf = [0u8; XFS_SB_SECTOR_SIZE];
        dev.read_bytes(0, &mut sb_buf)?;
        let original = decode_sb_strict(&dev, 0, &sb_buf)?;
        let dev = View::open(dev, original, &sb_buf)?;
        let raw = sb_buf;
        dev.read_bytes(0, &mut sb_buf)?;
        Self::check_replay_geometry(&raw, &sb_buf, original)?;
        let sb = decode_sb_strict(&dev, 0, &sb_buf)?;
        Ok((dev, sb, sb_buf))
    }
    fn check_features(dev: &View<D>, sb: &Superblock) -> Result<(), XfsError> {
        let bs = u64::from(sb.blocksize);
        let total_needed = sb.dblocks.checked_mul(bs).ok_or(XfsError::Overflow)?;
        if total_needed > dev.size_bytes() {
            return Err(XfsError::InvalidGeometry);
        }
        // Exchange-range, parent pointers and metadata directories can be
        // traversed on read-only views. The writer maintains none of these.
        let supported_incompat = XFS_SB_FEAT_INCOMPAT_FTYPE
            | XFS_SB_FEAT_INCOMPAT_SPINODES
            | XFS_SB_FEAT_INCOMPAT_META_UUID
            | XFS_SB_FEAT_INCOMPAT_BIGTIME
            | XFS_SB_FEAT_INCOMPAT_NREXT64
            | if dev.native {
                (1 << 6) | (1 << 7) | (1 << 8)
            } else {
                0
            };
        if sb.features_incompat & XFS_SB_FEAT_INCOMPAT_FTYPE == 0
            || (sb.features_incompat & !supported_incompat) != 0
        {
            return Err(XfsError::UnsupportedVersion);
        }
        Ok(())
    }
    fn private_ring(
        dev: &View<D>,
        sb: &Superblock,
        logstart: u64,
        agblklog: u8,
        meta_uuid: [u8; 16],
        read_only: bool,
    ) -> Result<Option<XlogRing>, XfsError> {
        let bs = u64::from(sb.blocksize);
        let xlog = if sb.logblocks > 0 && !read_only {
            let log_byte = fsbno_to_byte(logstart, agblklog, sb.agblocks, bs)?;
            let mut ring = XlogRing::new(log_byte, u64::from(sb.logblocks) * bs, meta_uuid)?;
            if !ring.scan_pending(dev)?.is_empty() {
                return Err(XfsError::InvalidLogRecord);
            }
            Some(ring)
        } else {
            None
        };

        Ok(xlog)
    }

    fn validate_headers(agf: &[u8], agi: &[u8], agfl: &[u8], agno: u32) -> Result<(), XfsError> {
        for (raw, magic, crc) in [
            (agf, XFS_AGF_MAGIC, XFS_AGF_CRC_OFFSET),
            (agi, XFS_AGI_MAGIC, XFS_AGI_CRC_OFFSET),
            (agfl, XFS_AGFL_MAGIC, XFS_AGFL_CRC_OFFSET),
        ] {
            if read_be_u32(raw, 0) != magic || !xfs_check_crc(raw, crc) {
                return Err(XfsError::BadCrc);
            }
        }
        if [
            read_be_u32(agf, 8),
            read_be_u32(agi, 8),
            read_be_u32(agfl, 4),
        ] != [agno; 3]
        {
            return Err(XfsError::InvalidGeometry);
        }
        Ok(())
    }

    fn freelist(agfl_raw: &[u8], flcount: u32, flfirst: u32) -> Result<Vec<u32>, XfsError> {
        let sector = agfl_raw.len();
        // Parse active AGFL entries (sector offset 36..sectsize).
        let max_fl = (sector - 36) / 4;
        if flcount as usize > max_fl {
            return Err(XfsError::InvalidGeometry);
        }
        let mut fl_blocks = Vec::with_capacity(flcount as usize);
        for i in 0..flcount as usize {
            let idx = (flfirst as usize + i) % max_fl;
            let b = read_be_u32(agfl_raw, 36 + idx * 4);
            if b != NULLAGBLOCK {
                fl_blocks.push(b);
            }
        }

        Ok(fl_blocks)
    }
    fn free_space(
        bno_recs: &[AllocRec],
        read_only: bool,
        freeblks_hdr: u32,
    ) -> Result<FreeExtentTree, XfsError> {
        if !alloc_recs_valid_bnobt(bno_recs) {
            return Err(XfsError::ExtentOverlap);
        }
        let mut free_tree = FreeExtentTree::new(0, 0);
        for rec in bno_recs {
            free_tree.free(u64::from(rec.startblock), u64::from(rec.blockcount))?;
        }
        if !read_only && free_tree.free_blocks() != u64::from(freeblks_hdr) {
            return Err(XfsError::ConservationViolation);
        }

        Ok(free_tree)
    }
    fn load_group(
        dev: &View<D>,
        sb: &Superblock,
        agno: u32,
        meta_uuid: [u8; 16],
        read_only: bool,
        has_finobt: bool,
    ) -> Result<AgState, XfsError> {
        let bs = u64::from(sb.blocksize);
        let ag_base = u64::from(agno) * u64::from(sb.agblocks) * bs;
        let sector = usize::from(sb.sectsize);
        let mut headers = alloc::vec![0;3*sector];
        dev.read_bytes(ag_base + sector as u64, &mut headers)?;
        let (agf_raw, rest) = headers.split_at(sector);
        let (agi_raw, agfl_raw) = rest.split_at(sector);
        Self::validate_headers(agf_raw, agi_raw, agfl_raw, agno)?;
        let ag_len = read_be_u32(agf_raw, 12);
        let bnoroot = read_be_u32(agf_raw, 16);
        let cntroot = read_be_u32(agf_raw, 20);
        let bnolevel = read_be_u32(agf_raw, 28);
        let cntlevel = read_be_u32(agf_raw, 32);
        let flfirst = read_be_u32(agf_raw, 40);
        let fllast = read_be_u32(agf_raw, 44);
        let flcount = read_be_u32(agf_raw, 48);
        let freeblks_hdr = read_be_u32(agf_raw, 52);
        let btreeblks = read_be_u32(agf_raw, 60);

        let icount = read_be_u32(agi_raw, 16);
        let inobt_root = read_be_u32(agi_raw, 20);
        let inobt_level = read_be_u32(agi_raw, 24);
        let ifree = read_be_u32(agi_raw, 28);
        let newino = read_be_u32(agi_raw, 32);
        let dirino = read_be_u32(agi_raw, 36);
        let finobt_root = if has_finobt {
            read_be_u32(agi_raw, 328)
        } else {
            0
        };
        let finobt_level = if has_finobt {
            read_be_u32(agi_raw, 332)
        } else {
            0
        };

        let fl_blocks = Self::freelist(agfl_raw, flcount, flfirst)?;
        let bno_recs = load_alloc_btree(
            dev,
            ag_base,
            bs,
            bnoroot,
            XFS_ABTB_CRC_MAGIC,
            agno,
            &meta_uuid,
        )?;
        let free_tree = Self::free_space(&bno_recs, read_only, freeblks_hdr)?;
        // Walk real inobt on disk to rebuild inode chunk bitmaps.
        let inobt_recs = load_inobt(
            dev,
            ag_base,
            bs,
            inobt_root,
            XFS_IBT_CRC_MAGIC,
            agno,
            &meta_uuid,
        )?;

        Ok(AgState {
            seqno: agno,
            length: ag_len,
            bnoroot,
            cntroot,
            bnolevel,
            cntlevel,
            flfirst,
            fllast,
            flcount,
            fl_blocks,
            free_tree,
            inobt_root,
            inobt_level,
            finobt_root,
            finobt_level,
            inobt_recs,
            icount,
            ifree,
            newino,
            dirino,
            btreeblks,
        })
    }

    fn open_volume(dev: D, lazy: bool) -> Result<Self, XfsError> {
        let (dev, sb, sb_buf) = Self::open_recovered(dev)?;
        let logstart = read_be_u64(&sb_buf, 48);
        let agblklog = sb_buf[124];
        let inopblog = sb_buf[123];
        let inoalignmt = read_be_u32(&sb_buf, 180).max(1);
        let features2 = read_be_u32(&sb_buf, 200);
        let features_log_incompat = read_be_u32(&sb_buf, 220);
        let meta_uuid = if (sb.features_incompat & XFS_SB_FEAT_INCOMPAT_META_UUID) != 0 {
            let mut u = [0u8; 16];
            u.copy_from_slice(&sb_buf[248..264]);
            u
        } else {
            sb.uuid
        };
        Self::check_features(&dev, &sb)?;
        let has_finobt = (sb.features_ro_compat & XFS_SB_FEAT_RO_COMPAT_FINOBT) != 0;
        let has_rmap_or_reflink = (sb.features_ro_compat
            & (XFS_SB_FEAT_RO_COMPAT_RMAPBT | XFS_SB_FEAT_RO_COMPAT_REFLINK))
            != 0;
        let read_only = [
            lazy,
            dev.native,
            has_rmap_or_reflink,
            features_log_incompat != 0,
        ]
        .contains(&true);

        let mut ags = Vec::new();
        if !lazy {
            for agno in 0..sb.agcount {
                ags.push(Self::load_group(
                    &dev, &sb, agno, meta_uuid, read_only, has_finobt,
                )?);
            }
        }
        let xlog = Self::private_ring(&dev, &sb, logstart, agblklog, meta_uuid, read_only)?;
        Ok(Self {
            dev,
            sb,
            sb_raw: sb_buf,
            meta_uuid,
            logstart,
            agblklog,
            inopblog,
            inoalignmt,
            features2,
            features_log_incompat,
            has_finobt,
            read_only,
            ags,
            undo: BTreeMap::new(),
            xlog,
            dirty: false,
        })
    }

    /// Experimentally populate a **disposable, empty** classic mkfs.xfs image
    /// in a single transaction. Requires exclusive access and a real flush
    /// barrier. Only create new files/directories in the callback. Propagate
    /// all errors from the builder to the caller.
    /// No mutation is submitted until the callback and consistency checks pass.
    ///
    /// # Errors
    /// Refuses dirty, previously used, or extended layouts. A failed I/O during
    /// commit leaves an indeterminate outcome: reopen read-only for recovery.
    pub fn populate_classic_image(
        dev: D,
        edit: impl FnOnce(&mut ImageBuilder<'_, D>) -> Result<(), XfsError>,
    ) -> Result<D, XfsError> {
        let mut fs = Self::mount(dev)?;
        let sb = fs.sb;
        fs.check_empty_classic()?;
        let base = fsbno_to_byte(fs.logstart, fs.agblklog, sb.agblocks, 4096)?;
        let batch = crate::recovery::Batch::fresh(
            fs.device(),
            base,
            u64::from(sb.logblocks) * 4096,
            sb.uuid,
        )?;
        fs.dev.batch = Some(batch);
        fs.read_only = false;
        let mut builder = ImageBuilder {
            fs: &mut fs,
            created: alloc::collections::BTreeSet::new(),
            failed: false,
        };
        edit(&mut builder)?;
        if builder.failed {
            return Err(XfsError::InvalidGeometry);
        }
        fs.finish_population()
    }

    fn check_empty_classic(&self) -> Result<(), XfsError> {
        let sb = self.sb;
        if !self.dev.native
            || self.logstart == 0
            || self.dev.inner.realtime().is_some()
            || self.replayed_sectors() != 0
            || !self.classic_geometry()
            || !self.empty_tree_profile()
            || !self.readdir(sb.rootino)?.is_empty()
        {
            return Err(XfsError::UnsupportedVersion);
        }
        Ok(())
    }
    fn classic_geometry(&self) -> bool {
        let sb = self.sb;
        (sb.blocksize, sb.inodesize, sb.sectsize) == (4096, 512, 512)
            && sb.features_ro_compat == 0
            && sb.features_incompat == XFS_SB_FEAT_INCOMPAT_FTYPE
            && self.features_log_incompat == 0
            && self.sb_raw[192] == 0
            && read_be_u32(&self.sb_raw, 196) <= 1
    }
    fn empty_tree_profile(&self) -> bool {
        self.sb.agcount <= 4
            && self
                .ags
                .iter()
                .all(|ag| [ag.bnolevel, ag.cntlevel, ag.inobt_level] == [1; 3])
    }
    fn finish_population(mut self) -> Result<D, XfsError> {
        if !self.dirty {
            return Ok(self.into_device());
        }
        for agno in 0..self.ags.len() {
            self.persist_ag(agno)?;
        }
        self.persist_superblocks()?;
        self.fsck_invariants()?;
        let batch = self.dev.batch.take().ok_or(XfsError::InvalidLogRecord)?;
        batch.finish(&mut self.dev.inner)?;
        Ok(self.into_device())
    }

    /// Consumes the mounted filesystem and returns the underlying block device.
    #[must_use]
    pub fn into_device(self) -> D {
        self.dev.inner
    }

    /// Number of 512-byte sectors held in the volatile replay overlay.
    #[must_use]
    pub fn replayed_sectors(&self) -> usize {
        self.dev.replayed_sectors()
    }

    /// Borrows the raw device, without any in-memory recovery overlay.
    #[must_use]
    pub const fn device(&self) -> &D {
        &self.dev.inner
    }

    /// Mutably borrows the underlying block device (e.g. to drain dirty-block trackers).
    pub const fn device_mut(&mut self) -> &mut D {
        &mut self.dev.inner
    }

    /// Returns the filesystem superblock.
    #[must_use]
    pub const fn superblock(&self) -> &Superblock {
        &self.sb
    }

    /// Returns filesystem statistics (`statfs`).
    #[must_use]
    pub fn statfs(&self) -> DiskStatFs {
        DiskStatFs {
            blocksize: self.sb.blocksize,
            dblocks: self.sb.dblocks,
            fdblocks: self.sb.fdblocks,
            icount: self.sb.icount,
            ifree: self.sb.ifree,
            agcount: self.sb.agcount,
            read_only: self.read_only,
        }
    }

    /// Returns `true` if mounted read-only.
    #[must_use]
    pub const fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Returns metadata attributes for `ino`.
    ///
    /// # Errors
    /// Returns [`XfsError`] if `ino` is invalid or fails CRC32C verification.
    pub fn getattr(&self, ino: u64) -> Result<DiskInodeAttr, XfsError> {
        let di = self.read_inode(ino)?;
        Ok(DiskInodeAttr {
            ino: di.ino,
            mode: di.mode,
            uid: di.uid,
            gid: di.gid,
            nlink: di.nlink,
            size: di.size,
            nblocks: di.nblocks,
            ftype: di.ftype(),
            atime_sec: di.atime_sec,
            atime_nsec: di.atime_nsec,
            mtime_sec: di.mtime_sec,
            mtime_nsec: di.mtime_nsec,
            ctime_sec: di.ctime_sec,
            ctime_nsec: di.ctime_nsec,
        })
    }

    /// Updates mode, uid and gid on `ino`. See [`Edit::set_times`] for timestamps.
    ///
    /// # Errors
    /// Returns [`XfsError`] if read-only, invalid inode, or write fails.
    pub fn setattr(
        &mut self,
        ino: u64,
        mode: Option<u16>,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<(), XfsError> {
        self.require_rw()?;
        let mut di = self.read_inode(ino)?;
        if let Some(m) = mode {
            di.mode = (di.mode & 0o170_000) | (m & 0o7777);
        }
        if let Some(u) = uid {
            di.uid = u;
        }
        if let Some(g) = gid {
            di.gid = g;
        }
        self.write_inode(&di)?;
        self.log_txn(ino, b"setattr")?;
        Ok(())
    }

    /// Creates a regular file inside `parent_ino`.
    ///
    /// # Errors
    /// Returns [`XfsError`] on read-only mount, invalid name, duplicate entry, or out of space.
    pub fn create(&mut self, parent_ino: u64, name: &str, mode: u16) -> Result<u64, XfsError> {
        self.create_entry(parent_ino, name, FileType::Regular, mode, None)
    }

    /// Creates a subdirectory inside `parent_ino`.
    ///
    /// # Errors
    /// Returns [`XfsError`] on read-only mount, invalid name, duplicate entry, or out of space.
    pub fn mkdir(&mut self, parent_ino: u64, name: &str, mode: u16) -> Result<u64, XfsError> {
        self.create_entry(parent_ino, name, FileType::Directory, mode, None)
    }

    /// Creates an inline symbolic link inside `parent_ino` pointing to `target`.
    ///
    /// # Errors
    /// Returns [`XfsError`] on invalid name, target too large for inline fork, or space errors.
    pub fn symlink(&mut self, parent_ino: u64, name: &str, target: &str) -> Result<u64, XfsError> {
        if target.is_empty() || target.len() > DINODE_V3_LITERAL_SIZE {
            return Err(XfsError::InvalidName);
        }
        self.create_entry(
            parent_ino,
            name,
            FileType::Symlink,
            0o777,
            Some(target.as_bytes()),
        )
    }

    /// Reads the inline or remote symlink target of `ino`.
    ///
    /// # Errors
    /// Returns [`XfsError::InvalidFileType`] if `ino` is not a symlink.
    pub fn readlink(&self, ino: u64) -> Result<String, XfsError> {
        let di = self.read_inode(ino)?;
        if di.ftype() != FileType::Symlink {
            return Err(XfsError::InvalidFileType);
        }
        let sz = usize::try_from(di.size).map_err(|_| XfsError::Overflow)?;
        if sz == 0 || sz > 1024 {
            return Err(XfsError::InvalidGeometry);
        }
        if di.format != 1 {
            return self.remote_symlink(&di, sz);
        }
        if sz > di.dfork.len() {
            return Err(XfsError::BufferTooShort);
        }
        let s = core::str::from_utf8(&di.dfork[..sz]).map_err(|_| XfsError::InvalidName)?;
        Ok(s.to_string())
    }

    fn remote_symlink(&self, di: &RawDinode, sz: usize) -> Result<String, XfsError> {
        let mut bytes = Vec::with_capacity(sz);
        let bs = u64::from(self.sb.blocksize);
        for ext in self.load_data_extents(di)? {
            if ext.state != ExtentState::Normal || !(1..=2).contains(&ext.block_count) {
                return Err(XfsError::InvalidGeometry);
            }
            let off = fsbno_to_byte(ext.start_block, self.agblklog, self.sb.agblocks, bs)?;
            let mut buf = alloc::vec![0;bs as usize*ext.block_count as usize];
            self.dev.read_bytes(off, &mut buf)?;
            self.check_link_header(&buf, di.ino, off)?;
            bytes.extend_from_slice(Self::link_payload(&buf, bytes.len(), sz)?);
        }
        Self::decode_target(bytes, sz)
    }
    fn decode_target(bytes: Vec<u8>, sz: usize) -> Result<String, XfsError> {
        if bytes.len() != sz {
            return Err(XfsError::BufferTooShort);
        }
        String::from_utf8(bytes).map_err(|_| XfsError::InvalidName)
    }
    fn link_payload(buf: &[u8], offset: usize, sz: usize) -> Result<&[u8], XfsError> {
        let n = read_be_u32(buf, 8) as usize;

        if read_be_u32(buf, 4) as usize != offset
            || !(1..=(buf.len() - 56).min(sz - offset)).contains(&n)
        {
            return Err(XfsError::InvalidGeometry);
        }
        Ok(&buf[56..56 + n])
    }
    fn check_link_header(&self, buf: &[u8], ino: u64, off: u64) -> Result<(), XfsError> {
        if buf.len() < 56
            || &buf[..4] != b"XSLM"
            || !xfs_check_crc(buf, 12)
            || buf[16..32] != self.meta_uuid
            || read_be_u64(buf, 32) != ino
            || read_be_u64(buf, 40) != off / 512
        {
            return Err(XfsError::InvalidGeometry);
        }
        Ok(())
    }

    fn create_entry(
        &mut self,
        parent_ino: u64,
        name: &str,
        ftype: FileType,
        mode: u16,
        symlink_target: Option<&[u8]>,
    ) -> Result<u64, XfsError> {
        self.require_rw()?;
        validate_name(name)?;
        let mut dir = self.vacant_directory(parent_ino, name)?;
        let preferred_ag = self.ino_to_ag(parent_ino)?;
        let new_ino = self.alloc_inode(preferred_ag)?;
        let child = RawDinode::child(&dir.inode, new_ino, ftype, mode, symlink_target)?;
        self.write_inode(&child)?;

        dir.insert(new_ino, ftype, name);
        self.save_directory(dir)?;
        self.log_txn(new_ino, b"create").map(|()| new_ino)
    }

    /// Looks up `name` inside directory `parent_ino`.
    ///
    /// # Errors
    /// Returns [`XfsError::NotFound`] or [`XfsError::InvalidFileType`].
    pub fn lookup(&self, parent_ino: u64, name: &str) -> Result<u64, XfsError> {
        let (_, entries) = self.readdir_with_parent(parent_ino)?;
        entries
            .into_iter()
            .find(|e| e.name == name)
            .map(|e| e.ino)
            .ok_or(XfsError::NotFound)
    }

    /// Lists all entries (excluding `.` and `..`) inside `parent_ino`.
    ///
    /// # Errors
    /// Returns [`XfsError`] if `parent_ino` is not a directory or fails verification.
    pub fn readdir(&self, parent_ino: u64) -> Result<Vec<DirEntry>, XfsError> {
        Ok(self.readdir_with_parent(parent_ino)?.1)
    }

    /// Return the directory's recorded parent and entries in a single read.
    /// The parent can be absent on layouts without a decoded dot-dot record.
    pub fn readdir_with_parent(&self, ino: u64) -> Result<(Option<u64>, Vec<DirEntry>), XfsError> {
        let dir = self.read_inode(ino)?;
        if dir.ftype() != FileType::Directory {
            return Err(XfsError::InvalidFileType);
        }
        self.read_dir_entries(&dir)
    }

    /// Writes `payload` to regular file `ino` starting at `offset`.
    ///
    /// Converts any overlapping unwritten (`fallocate`) extents to `Normal` and
    /// allocates new blocks across available allocation groups.
    ///
    /// # Errors
    /// Returns [`XfsError`] on read-only mount, wrong type, overflow, or out of space.
    pub fn write(&mut self, ino: u64, offset: u64, payload: &[u8]) -> Result<usize, XfsError> {
        self.require_rw()?;
        let mut di = self.regular_inode(ino)?;
        if payload.is_empty() {
            return Ok(0);
        }
        let end = offset
            .checked_add(payload.len() as u64)
            .ok_or(XfsError::Overflow)?;
        let mut exts = self.load_data_extents(&di)?;
        self.write_blocks(&mut di, &mut exts, offset, payload)?;
        di.size = di.size.max(end);
        self.save_data(&mut di, &exts, b"write")?;
        Ok(payload.len())
    }

    fn regular_inode(&self, ino: u64) -> Result<RawDinode, XfsError> {
        let di = self.read_inode(ino)?;
        if di.ftype() != FileType::Regular {
            return Err(XfsError::InvalidFileType);
        }
        Ok(di)
    }
    fn save_data(
        &mut self,
        di: &mut RawDinode,
        exts: &[Extent],
        operation: &[u8],
    ) -> Result<(), XfsError> {
        self.store_data_extents(di, exts)?;
        self.write_inode(di)?;
        self.log_txn(di.ino, operation)
    }

    fn write_blocks(
        &mut self,
        di: &mut RawDinode,
        exts: &mut Vec<Extent>,
        mut offset: u64,
        mut payload: &[u8],
    ) -> Result<(), XfsError> {
        let bs = u64::from(self.sb.blocksize);
        while !payload.is_empty() {
            let lblk = offset / bs;
            let inner = (offset % bs) as usize;
            let take = payload.len().min(bs as usize - inner);
            let (part, rest) = payload.split_at(take);
            self.write_part(di, exts, lblk, inner, part)?;
            offset += take as u64;
            payload = rest;
        }
        Ok(())
    }

    fn write_part(
        &mut self,
        di: &mut RawDinode,
        exts: &mut Vec<Extent>,
        lblk: u64,
        inner: usize,
        part: &[u8],
    ) -> Result<(), XfsError> {
        match find_extent_for_lblk(exts, lblk) {
            Some((phys, false)) => self.overwrite(exts, lblk, phys, inner, part)?,
            Some((phys, true)) => {
                self.initial_write(phys, inner, part)?;
                mark_lblk_written(exts, lblk)?;
            }
            None => {
                let phys = self.add_block(di, exts, lblk, ExtentState::Normal)?;
                self.initial_write(phys, inner, part)?;
            }
        }
        Ok(())
    }
    fn add_block(
        &mut self,
        di: &mut RawDinode,
        exts: &mut Vec<Extent>,
        lblk: u64,
        state: ExtentState,
    ) -> Result<u64, XfsError> {
        let preferred = self.ino_to_ag(di.ino)?;
        let (phys, _) = self.alloc_blocks_any_ag(preferred, 1)?;
        insert_or_merge_extent(
            exts,
            Extent {
                state,
                start_block: phys,
                start_off: lblk,
                block_count: 1,
            },
        )?;
        di.nblocks = di.nblocks.saturating_add(1);
        Ok(phys)
    }

    // Holes and unwritten allocations must never expose an old prefix or suffix.
    fn initial_write(&mut self, phys: u64, inner: usize, data: &[u8]) -> Result<(), XfsError> {
        let bs = u64::from(self.sb.blocksize);
        let off = fsbno_to_byte(phys, self.agblklog, self.sb.agblocks, bs)?;
        let mut block = alloc::vec![0;bs as usize];
        block[inner..inner + data.len()].copy_from_slice(data);
        self.dev.write_data(off, &block)
    }

    /// Reads up to `len` bytes from regular file `ino` starting at `offset`.
    /// Sparse holes and unwritten (`fallocate`) extents read as zeroes.
    ///
    /// # Errors
    /// Returns [`XfsError`] if `ino` is not a regular file or metadata is corrupt.
    pub fn read(&self, ino: u64, offset: u64, len: usize) -> Result<Vec<u8>, XfsError> {
        let di = self.regular_inode(ino)?;
        if offset >= di.size || len == 0 {
            return Ok(Vec::new());
        }
        let to_read = (di.size - offset).min(len as u64) as usize;
        if di.realtime && di.format != 2 {
            return Err(XfsError::UnsupportedVersion);
        }
        let mut out = alloc::vec![0u8;to_read];
        self.read_blocks(&di, offset, &mut out)?;
        Ok(out)
    }

    fn read_blocks(
        &self,
        di: &RawDinode,
        mut offset: u64,
        mut out: &mut [u8],
    ) -> Result<(), XfsError> {
        let bs = u64::from(self.sb.blocksize);
        let exts = self.load_data_extents(di)?;
        while !out.is_empty() {
            let inner = (offset % bs) as usize;
            let take = out.len().min(bs as usize - inner);
            let (part, rest) = out.split_at_mut(take);
            if let Some((phys, false)) = find_extent_for_lblk(&exts, offset / bs) {
                self.read_part(di.realtime, phys, inner as u64, part)?;
            }
            offset += take as u64;
            out = rest;
        }
        Ok(())
    }

    fn read_part(
        &self,
        realtime: bool,
        phys: u64,
        inner: u64,
        out: &mut [u8],
    ) -> Result<(), XfsError> {
        let bs = u64::from(self.sb.blocksize);
        if realtime {
            let rt = self
                .dev
                .inner
                .realtime()
                .ok_or(XfsError::UnsupportedVersion)?;
            if phys >= read_be_u64(&self.sb_raw, 16) {
                return Err(XfsError::InvalidGeometry);
            }
            let off = phys
                .checked_mul(bs)
                .and_then(|base| base.checked_add(inner))
                .ok_or(XfsError::Overflow)?;
            return rt.read_bytes(off, out);
        }
        let off = fsbno_to_byte(phys, self.agblklog, self.sb.agblocks, bs)?;
        self.dev.read_bytes(off + inner, out)
    }

    /// Preallocates unwritten (`XFS_EXT_UNWRITTEN`) extents for `[offset, offset + len)`.
    ///
    /// # Errors
    /// Returns [`XfsError`] on read-only mount, wrong file type, or out of space.
    pub fn fallocate(
        &mut self,
        ino: u64,
        offset: u64,
        len: u64,
        keep_size: bool,
    ) -> Result<(), XfsError> {
        self.require_rw()?;
        if len == 0 {
            return Ok(());
        }
        let mut di = self.regular_inode(ino)?;
        let end = offset.checked_add(len).ok_or(XfsError::Overflow)?;
        let exts = self.preallocate(&mut di, offset, end)?;
        if !keep_size {
            di.size = di.size.max(end);
        }
        self.save_data(&mut di, &exts, b"fallocate")
    }

    fn preallocate(
        &mut self,
        di: &mut RawDinode,
        offset: u64,
        end: u64,
    ) -> Result<Vec<Extent>, XfsError> {
        let bs = u64::from(self.sb.blocksize);
        let mut exts = self.load_data_extents(di)?;
        for lblk in offset / bs..end.div_ceil(bs) {
            if find_extent_for_lblk(&exts, lblk).is_none() {
                self.add_block(di, &mut exts, lblk, ExtentState::Unwritten)?;
            }
        }
        Ok(exts)
    }

    /// Deallocates full filesystem blocks covered by `[offset, offset + len)` and zeroes
    /// any partially overlapped blocks, returning freed blocks to their owning AGs.
    ///
    /// # Errors
    /// Returns [`XfsError`] on read-only mount, wrong file type, or overflow.
    pub fn punch_hole(&mut self, ino: u64, offset: u64, len: u64) -> Result<u64, XfsError> {
        self.require_rw()?;
        if len == 0 {
            return Ok(0);
        }
        let mut di = self.regular_inode(ino)?;
        let bs = u64::from(self.sb.blocksize);
        let end = offset.checked_add(len).ok_or(XfsError::Overflow)?;
        let mut exts = self.load_data_extents(&di)?;
        self.zero_edges(&mut exts, offset, end, bs)?;
        let freed = self.remove_blocks(&mut di, &mut exts, offset.div_ceil(bs), end / bs)?;
        self.save_data(&mut di, &exts, b"punch_hole")?;
        Ok(freed)
    }

    fn remove_blocks(
        &mut self,
        di: &mut RawDinode,
        exts: &mut Vec<Extent>,
        start: u64,
        end: u64,
    ) -> Result<u64, XfsError> {
        if start >= end {
            return Ok(0);
        }
        let (kept, removed) = split_remove_logical_range(exts, start, end);
        let mut freed = 0;
        for ext in removed {
            self.free_blocks_fsbno(ext.start_block, u64::from(ext.block_count))?;
            freed += u64::from(ext.block_count);
        }
        *exts = kept;
        di.nblocks = di.nblocks.saturating_sub(freed);
        Ok(freed)
    }

    fn zero_edges(
        &mut self,
        exts: &mut Vec<Extent>,
        offset: u64,
        end: u64,
        bs: u64,
    ) -> Result<(), XfsError> {
        let head = offset % bs;
        if head != 0 {
            self.zero_partial(exts, offset / bs, head, (end - offset).min(bs - head))?;
        }
        if !end.is_multiple_of(bs) && (head == 0 || end / bs != offset / bs) {
            self.zero_partial(exts, end / bs, 0, end % bs)?;
        }
        Ok(())
    }
    fn zero_partial(
        &mut self,
        exts: &mut Vec<Extent>,
        lblk: u64,
        inner: u64,
        len: u64,
    ) -> Result<(), XfsError> {
        if let Some((phys, false)) = find_extent_for_lblk(exts, lblk) {
            self.overwrite(
                exts,
                lblk,
                phys,
                inner as usize,
                &alloc::vec![0;len as usize],
            )?;
        }
        Ok(())
    }

    /// Truncates or sparsely extends regular file `ino` to `new_size`.
    ///
    /// # Errors
    /// Returns [`XfsError`] on read-only mount, wrong file type, or metadata errors.
    pub fn truncate(&mut self, ino: u64, new_size: u64) -> Result<(), XfsError> {
        self.require_rw()?;
        let mut di = self.regular_inode(ino)?;
        if new_size < di.size {
            self.shrink_data(&mut di, new_size)?;
        }
        di.size = new_size;
        self.write_inode(&di)?;
        self.log_txn(ino, b"truncate")
    }
    fn shrink_data(&mut self, di: &mut RawDinode, new_size: u64) -> Result<(), XfsError> {
        let bs = u64::from(self.sb.blocksize);
        let mut exts = self.load_data_extents(di)?;
        self.remove_blocks(di, &mut exts, new_size.div_ceil(bs), u64::MAX)?;
        let rem = new_size % bs;
        if rem != 0 {
            self.zero_partial(&mut exts, new_size / bs, rem, bs - rem)?;
        }
        self.store_data_extents(di, &exts)
    }

    /// Unlinks a file, symlink, or empty directory from `parent_ino`.
    ///
    /// # Errors
    /// Returns [`XfsError`] if read-only, missing, or directory is non-empty.
    pub fn unlink(&mut self, parent_ino: u64, name: &str) -> Result<(), XfsError> {
        self.require_rw()?;
        let mut dir = self.edit_directory(parent_ino)?;
        let index = dir.position(name).ok_or(XfsError::NotFound)?;
        let entry = dir.entries.remove(index);
        let target_ino = entry.ino;
        self.remove_link(&mut dir.inode, target_ino, entry.ftype)?;
        self.save_directory(dir)?;
        self.log_txn(target_ino, b"unlink")
    }

    // rmdir and rename-over-directory drop both the parent's entry and
    // the child's self link. Open descriptions retain an AGI orphan.
    fn remove_link(
        &mut self,
        parent: &mut RawDinode,
        ino: u64,
        kind: FileType,
    ) -> Result<(), XfsError> {
        let di = self.decrement_links(parent, ino, kind)?;
        if di.nlink != 0 || self.pinned(ino) {
            return self.write_inode(&di);
        }
        self.release_unlinked(&di)
    }

    fn decrement_links(
        &self,
        parent: &mut RawDinode,
        ino: u64,
        kind: FileType,
    ) -> Result<RawDinode, XfsError> {
        let mut di = self.read_inode(ino)?;
        if di.ftype() != kind {
            return Err(XfsError::InvalidFileType);
        }
        if kind == FileType::Directory {
            if !self.read_dir_entries(&di)?.1.is_empty() {
                return Err(XfsError::NotEmpty);
            }
            parent.nlink = parent
                .nlink
                .checked_sub(1)
                .ok_or(XfsError::InvalidGeometry)?;
            di.nlink = 0;
        } else {
            di.nlink = di.nlink.checked_sub(1).ok_or(XfsError::InvalidGeometry)?;
        }
        Ok(di)
    }
    fn release_unlinked(&mut self, di: &RawDinode) -> Result<(), XfsError> {
        if di.format != 1 && !di.whiteout() {
            for ext in self.load_data_extents(di)? {
                self.free_blocks_fsbno(ext.start_block, u64::from(ext.block_count))?;
            }
        }
        self.free_inode(di.ino)
    }

    /// Renames `old_name` in `old_parent_ino` to `new_name` in `new_parent_ino`.
    ///
    /// Rejects replacing a directory with a non-directory (or vice versa) and
    /// moving a directory into itself or any of its descendants.
    ///
    /// # Errors
    /// Returns [`XfsError`] on invalid name, missing source, `no_replace` collision,
    /// directory/non-directory mismatch, descendant cycle, or non-empty target dir.
    pub fn rename(
        &mut self,
        old_parent_ino: u64,
        old_name: &str,
        new_parent_ino: u64,
        new_name: &str,
        no_replace: bool,
    ) -> Result<(), XfsError> {
        self.require_rw()?;
        validate_name(old_name).and_then(|_| validate_name(new_name))?;
        let mut from = self.edit_directory(old_parent_ino)?;
        let index = from.position(old_name).ok_or(XfsError::NotFound)?;
        let moved = from.entries.remove(index);
        let renamed = if old_parent_ino == new_parent_ino {
            self.rename_local(&mut from, new_name, &moved, no_replace)
        } else {
            self.move_across(&mut from, new_parent_ino, new_name, &moved, no_replace)
        }?;
        if !renamed {
            return Ok(());
        }
        self.save_directory(from)?;
        self.log_txn(moved.ino, b"rename")
    }

    fn rename_local(
        &mut self,
        from: &mut DirectoryEdit,
        name: &str,
        moved: &DirEntry,
        exclusive: bool,
    ) -> Result<bool, XfsError> {
        if moved.name == name {
            return if exclusive {
                Err(XfsError::AlreadyExists)
            } else {
                Ok(false)
            };
        }
        if !self.clear_destination(from, name, moved, exclusive)? {
            return Ok(false);
        }
        from.entries.push(DirEntry {
            ino: moved.ino,
            ftype: moved.ftype,
            name: name.to_string(),
        });
        Ok(true)
    }
    fn vacant_directory(&self, parent: u64, name: &str) -> Result<DirectoryEdit, XfsError> {
        let dir = self.edit_directory(parent)?;
        if dir.position(name).is_some() {
            return Err(XfsError::AlreadyExists);
        }
        Ok(dir)
    }
    fn edit_directory(&self, ino: u64) -> Result<DirectoryEdit, XfsError> {
        let inode = self.read_inode(ino)?;
        if inode.ftype() != FileType::Directory {
            return Err(XfsError::InvalidFileType);
        }
        let (parent, entries) = self.read_dir_entries(&inode)?;
        Ok(DirectoryEdit {
            inode,
            parent: parent.unwrap_or(ino),
            entries,
        })
    }
    fn save_directory(&mut self, mut dir: DirectoryEdit) -> Result<(), XfsError> {
        self.write_dir_entries(&mut dir.inode, dir.parent, &dir.entries)?;
        self.write_inode(&dir.inode)
    }

    // A rename onto another link to the same inode is a no-op, except
    // that RENAME_NOREPLACE must still report the existing destination.
    fn clear_destination(
        &mut self,
        dir: &mut DirectoryEdit,
        name: &str,
        moved: &DirEntry,
        exclusive: bool,
    ) -> Result<bool, XfsError> {
        let Some(index) = dir.position(name) else {
            return Ok(true);
        };
        if exclusive {
            return Err(XfsError::AlreadyExists);
        }
        let victim = &dir.entries[index];
        if victim.ino == moved.ino {
            return Ok(false);
        }
        if (moved.ftype == FileType::Directory) != (victim.ftype == FileType::Directory) {
            return Err(XfsError::InvalidFileType);
        }
        self.remove_link(&mut dir.inode, victim.ino, victim.ftype)?;
        dir.entries.remove(index);
        Ok(true)
    }

    fn check_ancestry(&self, moved: u64, mut cur: u64) -> Result<(), XfsError> {
        for _ in 0..=1024 {
            if cur == moved {
                return Err(XfsError::InvalidGeometry);
            }
            if cur == self.sb.rootino {
                return Ok(());
            }
            let inode = self.read_inode(cur)?;
            let (parent, _) = self.read_dir_entries(&inode)?;
            cur = parent.ok_or(XfsError::InvalidGeometry)?;
        }
        Err(XfsError::InvalidGeometry)
    }

    fn check_move(&self, dest: &DirectoryEdit, moved: &DirEntry) -> Result<(), XfsError> {
        if dest.inode.inherit_project {
            dest.inode.check_project(&self.read_inode(moved.ino)?)?;
        }
        if moved.ftype == FileType::Directory {
            self.check_ancestry(moved.ino, dest.inode.ino)?;
        }
        Ok(())
    }

    fn move_across(
        &mut self,
        from: &mut DirectoryEdit,
        to: u64,
        name: &str,
        moved: &DirEntry,
        exclusive: bool,
    ) -> Result<bool, XfsError> {
        let mut dest = self.edit_directory(to)?;
        self.check_move(&dest, moved)?;
        if !self.clear_destination(&mut dest, name, moved, exclusive)? {
            return Ok(false);
        }
        dest.insert(moved.ino, moved.ftype, name);
        if moved.ftype == FileType::Directory {
            from.inode.nlink = from.inode.nlink.saturating_sub(1);
            let mut child = self.edit_directory(moved.ino)?;
            child.parent = to;
            self.save_directory(child)?;
        }
        self.save_directory(dest)?;
        Ok(true)
    }

    /// Reads an extended attribute from `ino`.
    ///
    /// # Errors
    /// Returns [`XfsError::NotFound`] if the attribute does not exist.
    pub fn getxattr(&self, ino: u64, name: &str) -> Result<Vec<u8>, XfsError> {
        let _ = split_xattr_name(name)?;
        let di = self.read_inode(ino)?;
        if di.forkoff == 0 || di.afork.is_empty() {
            return Err(XfsError::NotFound);
        }
        let map = self.read_attrs(&di)?;
        map.get(name).cloned().ok_or(XfsError::NotFound)
    }

    /// Sets or updates an extended attribute inside the v3 inode attribute fork.
    ///
    /// # Errors
    /// Returns [`XfsError`] on invalid name, `create`/`replace` mismatch, or insufficient literal space.
    pub fn setxattr(
        &mut self,
        ino: u64,
        name: &str,
        value: &[u8],
        create: bool,
        replace: bool,
    ) -> Result<(), XfsError> {
        self.require_rw()?;
        let _ = split_xattr_name(name)?;
        let mut di = self.read_inode(ino)?;
        if di.format == 0 {
            return Err(XfsError::UnsupportedVersion);
        }
        let mut map = self.read_attrs(&di)?;
        Self::check_xattr_change(map.contains_key(name), create, replace)?;
        map.insert(name.to_string(), value.to_vec());
        self.save_attrs(&mut di, &map, b"setxattr")
    }
    fn check_xattr_change(exists: bool, create: bool, replace: bool) -> Result<(), XfsError> {
        if create && exists {
            return Err(XfsError::AlreadyExists);
        }
        if replace && !exists {
            return Err(XfsError::NotFound);
        }
        Ok(())
    }
    fn save_attrs(
        &mut self,
        di: &mut RawDinode,
        map: &BTreeMap<String, Vec<u8>>,
        operation: &[u8],
    ) -> Result<(), XfsError> {
        if self.ongoing() {
            self.store_attrs(di, map)?;
        } else if map.is_empty() {
            di.forkoff = 0;
            di.aformat = 2;
            di.afork.clear();
        } else {
            self.save_inline_attrs(di, map)?;
        }
        self.write_inode(di)?;
        self.log_txn(di.ino, operation)
    }

    fn save_inline_attrs(
        &self,
        di: &mut RawDinode,
        map: &BTreeMap<String, Vec<u8>>,
    ) -> Result<(), XfsError> {
        let inodesize = usize::from(self.sb.inodesize);
        let lit = inodesize - DINODE_V3_DFORK_OFF;
        let used_d = used_dfork_len(di);
        // Reserve minimum aligned space for data fork and store attr fork after it.
        let new_forkoff_bytes = if di.forkoff == 0 {
            used_d.max(48).next_multiple_of(FORKOFF_UNIT)
        } else {
            di.forkoff as usize * FORKOFF_UNIT
        };
        if new_forkoff_bytes >= lit {
            return Err(XfsError::NoSpace);
        }
        let max_a = lit - new_forkoff_bytes;
        let encoded = encode_attr_sf(map, max_a)?;
        di.forkoff = (new_forkoff_bytes / FORKOFF_UNIT) as u8;
        di.aformat = 1; // local shortform
        di.dfork.truncate(new_forkoff_bytes);
        di.afork = encoded;
        Ok(())
    }

    /// Removes an extended attribute from `ino`.
    ///
    /// # Errors
    /// Returns [`XfsError::NotFound`] if the attribute is absent.
    pub fn removexattr(&mut self, ino: u64, name: &str) -> Result<(), XfsError> {
        self.require_rw()?;
        let _ = split_xattr_name(name)?;
        let mut di = self.read_inode(ino)?;
        let mut map = self.read_attrs(&di)?;
        if map.remove(name).is_none() {
            return Err(XfsError::NotFound);
        }
        self.save_attrs(&mut di, &map, b"removexattr")
    }

    /// Lists all extended attribute names stored on `ino`.
    ///
    /// # Errors
    /// Returns [`XfsError`] if the inode or attr fork is corrupt.
    pub fn listxattr(&self, ino: u64) -> Result<Vec<String>, XfsError> {
        let di = self.read_inode(ino)?;
        if di.forkoff == 0 || di.afork.is_empty() {
            return Ok(Vec::new());
        }
        Ok(self.read_attrs(&di)?.into_keys().collect())
    }

    /// Flushes all dirty AG headers, B+trees, superblocks (primary + backups), and
    /// checkpoints the internal `XLOG` ring cleanly to disk.
    ///
    /// # Errors
    /// Returns [`XfsError`] if flushing or persisting fails.
    pub fn fsync(&mut self) -> Result<u64, XfsError> {
        if self.read_only {
            return Ok(0);
        }
        for agno in 0..self.ags.len() {
            self.persist_ag(agno)?;
        }
        self.persist_superblocks()?;
        let ckpt = if let Some(ref mut xlog) = self.xlog {
            xlog.checkpoint_clean(&mut self.dev)?
        } else {
            self.dev.flush()?;
            0
        };
        self.dirty = false;
        Ok(ckpt)
    }

    /// Check geometry, allocation counters and extent ownership on supported
    /// profiles. This check does not validate all directory links or repair damage.
    ///
    /// # Errors
    /// Returns [`XfsError`] if any invariant is violated.
    pub fn fsck_invariants(&self) -> Result<(), XfsError> {
        if self.ags.is_empty() {
            return Err(XfsError::UnsupportedVersion);
        }
        let mut totals = (0, 0, 0);
        let mut all_phys = Vec::new();
        for ag in &self.ags {
            let free = self.check_secondary(ag)?;
            Self::add_counts(ag, free, &mut totals)?;
            for &chunk in &ag.inobt_recs {
                for inode in self.chunk_inodes(ag, chunk) {
                    self.check_physical_extents(&inode?, &mut all_phys)?;
                }
            }
        }
        self.verify_totals(totals, &all_phys)
    }
    fn check_secondary(&self, ag: &AgState) -> Result<u64, XfsError> {
        let bs = u64::from(self.sb.blocksize);
        let ag_base = u64::from(ag.seqno) * u64::from(self.sb.agblocks) * bs;
        let mut sb_raw = [0u8; XFS_SB_SECTOR_SIZE];
        self.dev.read_bytes(ag_base, &mut sb_raw)?;
        let parsed_sb = decode_sb_strict(&self.dev, ag_base, &sb_raw)?;
        if parsed_sb.dblocks != self.sb.dblocks
            || parsed_sb.agcount != self.sb.agcount
            || parsed_sb.uuid != self.sb.uuid
            || parsed_sb.agblocks != self.sb.agblocks
        {
            return Err(XfsError::InvalidGeometry);
        }
        self.check_block_counts(ag, ag_base, bs)
    }
    fn check_block_counts(&self, ag: &AgState, ag_base: u64, bs: u64) -> Result<u64, XfsError> {
        let bno = load_alloc_btree(
            &self.dev,
            ag_base,
            bs,
            ag.bnoroot,
            XFS_ABTB_CRC_MAGIC,
            ag.seqno,
            &self.meta_uuid,
        )?;
        if !alloc_recs_valid_bnobt(&bno) {
            return Err(XfsError::ExtentOverlap);
        }
        let free_sum: u64 = bno.iter().map(|r| u64::from(r.blockcount)).sum();
        if free_sum != ag.free_tree.free_blocks() {
            return Err(XfsError::ConservationViolation);
        }
        Ok(free_sum)
    }
    fn add_counts(
        ag: &AgState,
        free_sum: u64,
        totals: &mut (u64, u64, u64),
    ) -> Result<(), XfsError> {
        let (mut total_free, mut total_icount, mut total_ifree) = *totals;
        total_free = total_free
            .checked_add(free_sum)
            .and_then(|t| t.checked_add(u64::from(ag.flcount) + u64::from(ag.btreeblks)))
            .ok_or(XfsError::Overflow)?;
        total_icount = total_icount
            .checked_add(u64::from(ag.icount))
            .ok_or(XfsError::Overflow)?;
        total_ifree = total_ifree
            .checked_add(u64::from(ag.ifree))
            .ok_or(XfsError::Overflow)?;

        *totals = (total_free, total_icount, total_ifree);
        Ok(())
    }
    fn check_physical_extents(
        &self,
        di: &RawDinode,
        all_phys: &mut Vec<Extent>,
    ) -> Result<(), XfsError> {
        if di.mode == 0 {
            return Err(XfsError::InvalidGeometry);
        }
        if di.realtime {
            return if self.dev.inner.realtime().is_none() || di.format != 2 {
                Err(XfsError::UnsupportedVersion)
            } else {
                Ok(())
            };
        }
        if matches!(di.format, 2 | 3) {
            self.check_file_maps(di, all_phys)?;
        }
        Ok(())
    }
    fn check_file_maps(&self, di: &RawDinode, all_phys: &mut Vec<Extent>) -> Result<(), XfsError> {
        let exts = self.load_data_extents(di)?;
        for e in &exts {
            self.check_extent_allocation(e)?;
        }
        if has_any_overlap(&exts) {
            return Err(XfsError::ExtentOverlap);
        }
        all_phys.extend(exts.into_iter().map(|e| Extent {
            start_off: e.start_block,
            ..e
        }));
        Ok(())
    }
    fn check_extent_allocation(&self, e: &Extent) -> Result<(), XfsError> {
        let group = self
            .ags
            .get((e.start_block >> self.agblklog) as usize)
            .ok_or(XfsError::InvalidGeometry)?;
        let rel = e.start_block & ((1u64 << self.agblklog) - 1);
        let n = u64::from(e.block_count);
        let runs = group.free_tree.runs();
        let free = runs.partition_point(|&(s, count)| s + count <= rel);
        if rel == 0
            || rel + n > u64::from(group.length)
            || runs.get(free).is_some_and(|&(s, _)| s < rel + n)
        {
            return Err(XfsError::ConservationViolation);
        }
        Ok(())
    }
    fn verify_totals(&self, totals: (u64, u64, u64), all_phys: &[Extent]) -> Result<(), XfsError> {
        let native = self.dev.native
            && (self.sb.blocksize, self.sb.inodesize, self.sb.sectsize) == (4096, 512, 512);
        if native || self.shared_enabled() || self.rmap_enabled() {
            self.check_ownership()?;
            self.check_realtime_bitmap()?;
        } else if has_any_overlap(all_phys) {
            return Err(XfsError::ExtentOverlap);
        }
        if totals != (self.sb.fdblocks, self.sb.icount, self.sb.ifree) {
            return Err(XfsError::ConservationViolation);
        }
        Ok(())
    }

    fn require_rw(&self) -> Result<(), XfsError> {
        if self.read_only {
            return Err(XfsError::UnsupportedVersion);
        }
        Ok(())
    }

    fn log_txn(&mut self, ino: u64, payload: &[u8]) -> Result<(), XfsError> {
        self.dirty = true;
        if let Some(ref mut xlog) = self.xlog {
            let _ = xlog.append_commit(&mut self.dev, ino, payload)?;
        }
        Ok(())
    }

    fn ino_to_ag(&self, ino: u64) -> Result<usize, XfsError> {
        let shift = u32::from(self.agblklog) + u32::from(self.inopblog);
        let agno = (ino >> shift) as usize;
        if agno >= self.sb.agcount as usize {
            return Err(XfsError::InvalidGeometry);
        }
        Ok(agno)
    }

    fn ino_to_byte_offset(&self, ino: u64) -> Result<u64, XfsError> {
        let agno = self.ino_to_ag(ino)?;
        let shift = u32::from(self.agblklog) + u32::from(self.inopblog);
        let agino = ino & ((1u64 << shift) - 1);
        let agblk = agino >> u32::from(self.inopblog);
        let off_in_blk = agino & ((1u64 << u32::from(self.inopblog)) - 1);
        if agblk >= u64::from(self.sb.agblocks)
            || (agno as u64) * u64::from(self.sb.agblocks) + agblk >= self.sb.dblocks
        {
            return Err(XfsError::InvalidGeometry);
        }
        let abs_blk = u64::from(agno as u32)
            .checked_mul(u64::from(self.sb.agblocks))
            .and_then(|b| b.checked_add(agblk))
            .ok_or(XfsError::Overflow)?;
        abs_blk
            .checked_mul(u64::from(self.sb.blocksize))
            .and_then(|b| b.checked_add(off_in_blk * u64::from(self.sb.inodesize)))
            .ok_or(XfsError::Overflow)
    }

    fn read_inode(&self, ino: u64) -> Result<RawDinode, XfsError> {
        let off = self.ino_to_byte_offset(ino)?;
        let mut raw = alloc::vec![0u8; usize::from(self.sb.inodesize)];
        self.dev.read_bytes(off, &mut raw)?;
        RawDinode::decode(&raw, ino, &self.meta_uuid)
    }

    fn write_inode(&mut self, di: &RawDinode) -> Result<(), XfsError> {
        let off = self.ino_to_byte_offset(di.ino)?;
        let mut raw = di.encode(usize::from(self.sb.inodesize), self.meta_uuid)?;
        if self.ongoing() {
            if read_be_u16(&self.sb_raw, 176) != 0 {
                self.dev.batch.as_mut().unwrap().quota_inodes.insert(di.ino);
            }
            if di.nlink == 0 {
                self.touch_ag(self.ino_to_ag(di.ino)?);
            }
            let mut old = [0; 512];
            self.dev.read_bytes(off, &mut old)?;
            if old.starts_with(b"IN") {
                Self::preserve_inode_fields(di, &old, &mut raw);
            }
        }
        self.dev.write_bytes(off, &raw)
    }

    fn preserve_inode_fields(di: &RawDinode, old: &[u8], raw: &mut [u8]) {
        if read_be_u16(old, 2) != 0 && di.mode != 0 {
            for range in [6..8, 24..32, 32..56, 72..76, 84..96, 104..112, 120..152] {
                raw[range.clone()].copy_from_slice(&old[range]);
            }
        } else {
            raw[92..96].copy_from_slice(&read_be_u32(old, 92).wrapping_add(1).to_be_bytes());
        }
        // Keep unrelated Linux inode flags when updating inheritance.
        raw[90] = (raw[90] & !2) | (u8::from(di.inherit_project) << 1);
        if di.realtime {
            raw[91] |= 1;
        }
        if read_be_u64(raw, 120) & 16 != 0 {
            raw[24..32].copy_from_slice(&u64::from(di.nextents).to_be_bytes());
            raw[76..80].copy_from_slice(&u32::from(di.anextents).to_be_bytes());
            raw[80..82].fill(0);
        }
        xfs_write_crc(raw, XFS_DINODE_CRC_OFFSET);
    }
    fn alloc_blocks_any_ag(
        &mut self,
        preferred_ag: usize,
        count: u64,
    ) -> Result<(u64, usize), XfsError> {
        let total = self.ags.len();
        for step in 0..total {
            let idx = (preferred_ag + step) % total;
            if !self.ags[idx]
                .free_tree
                .runs()
                .iter()
                .any(|&(_, n)| n >= count)
            {
                continue;
            }
            self.touch_ag(idx);
            if let Ok(agblk) = self.ags[idx].free_tree.alloc(count) {
                self.sb.fdblocks = self
                    .sb
                    .fdblocks
                    .checked_sub(count)
                    .ok_or(XfsError::NoSpace)?;
                let fsbno = (u64::from(idx as u32) << self.agblklog) | agblk;
                if !self.ongoing() {
                    self.persist_ag(idx)?;
                }
                return Ok((fsbno, idx));
            }
        }
        Err(XfsError::NoSpace)
    }

    fn free_blocks_fsbno(&mut self, fsbno: u64, count: u64) -> Result<(), XfsError> {
        if let Some(batch) = self.dev.batch.as_mut().filter(|b| b.reusable) {
            batch.freed.push((fsbno, count));
            return Ok(());
        }
        self.release_blocks(fsbno, count)
    }
    fn release_blocks(&mut self, fsbno: u64, count: u64) -> Result<(), XfsError> {
        let agno = (fsbno >> self.agblklog) as usize;
        let agblk = fsbno & ((1u64 << self.agblklog) - 1);
        if agno >= self.ags.len() {
            return Err(XfsError::InvalidGeometry);
        }
        if count == 0
            || agblk == 0
            || agblk
                .checked_add(count)
                .is_none_or(|n| n > u64::from(self.ags[agno].length))
        {
            return Err(XfsError::InvalidGeometry);
        }
        self.touch_ag(agno);
        self.ags[agno].free_tree.free(agblk, count)?;
        self.sb.fdblocks = self
            .sb
            .fdblocks
            .checked_add(count)
            .ok_or(XfsError::Overflow)?;
        if self.ongoing() {
            Ok(())
        } else {
            self.persist_ag(agno)
        }
    }

    fn alloc_inode(&mut self, preferred_ag: usize) -> Result<u64, XfsError> {
        let total = self.ags.len();
        for step in 0..total {
            let idx = (preferred_ag + step) % total;
            if self.ags[idx].ifree == 0 {
                continue;
            }
            self.touch_ag(idx);
            for rec in &mut self.ags[idx].inobt_recs {
                if let Some(agino) = rec.alloc_one() {
                    self.ags[idx].ifree = self.ags[idx].ifree.saturating_sub(1);
                    self.sb.ifree = self.sb.ifree.saturating_sub(1);
                    let ino = (u64::from(idx as u32) << (self.agblklog + self.inopblog))
                        | u64::from(agino);
                    if !self.ongoing() {
                        self.persist_ag(idx)?;
                    }
                    return Ok(ino);
                }
            }
        }
        if self.dev.batch.is_some() && !self.ongoing() {
            return Err(XfsError::NoSpace);
        }
        self.allocate_first_inode(preferred_ag)
    }
    fn zero_new_chunk(&mut self, fsbno: u64, chunk_blks: u64) -> Result<(), XfsError> {
        let zeros = alloc::vec![0u8; chunk_blks as usize * self.sb.blocksize as usize];
        let byte_off = fsbno_to_byte(
            fsbno,
            self.agblklog,
            self.sb.agblocks,
            u64::from(self.sb.blocksize),
        )?;
        self.dev.write_bytes(byte_off, &zeros)
    }
    fn allocate_first_inode(&mut self, preferred_ag: usize) -> Result<u64, XfsError> {
        // Allocate a fresh 64-inode chunk from preferred_ag (or any AG with space).
        let inopblock = self.sb.blocksize / u32::from(self.sb.inodesize);
        let chunk_blks = u64::from(INODE_CHUNK_SIZE / inopblock);
        let (fsbno, idx) = if self.ongoing() {
            self.new_chunk(preferred_ag)?
        } else {
            self.alloc_blocks_any_ag(preferred_ag, chunk_blks)?
        };
        let agblk = (fsbno & ((1u64 << self.agblklog) - 1)) as u32;
        let startino = agblk << self.inopblog;
        if !self.ongoing() {
            self.zero_new_chunk(fsbno, chunk_blks)?;
        }
        let mut rec = InobtRec {
            startino,
            holemask: 0,
            count: INODE_CHUNK_SIZE as u8,
            freecount: INODE_CHUNK_SIZE as u8,
            free_bitmap: u64::MAX,
        };
        let agino = rec.alloc_one().ok_or(XfsError::NoSpace)?;
        self.ags[idx].inobt_recs.push(rec);
        self.ags[idx].inobt_recs.sort_by_key(|r| r.startino);
        self.ags[idx].icount = self.ags[idx].icount.saturating_add(INODE_CHUNK_SIZE);
        self.ags[idx].ifree = self.ags[idx].ifree.saturating_add(INODE_CHUNK_SIZE - 1);
        self.ags[idx].newino = startino;
        self.sb.icount = self.sb.icount.saturating_add(u64::from(INODE_CHUNK_SIZE));
        self.sb.ifree = self
            .sb
            .ifree
            .saturating_add(u64::from(INODE_CHUNK_SIZE - 1));
        if !self.ongoing() {
            self.persist_ag(idx)?;
        }
        Ok((u64::from(idx as u32) << (self.agblklog + self.inopblog)) | u64::from(agino))
    }

    fn free_inode(&mut self, ino: u64) -> Result<(), XfsError> {
        let agno = self.ino_to_ag(ino)?;
        let shift = u32::from(self.agblklog) + u32::from(self.inopblog);
        let agino = (ino & ((1u64 << shift) - 1)) as u32;
        self.touch_ag(agno);
        let rec = self.ags[agno]
            .inobt_recs
            .iter_mut()
            .find(|r| agino.wrapping_sub(r.startino) < 64)
            .ok_or(XfsError::NotFound)?;
        rec.free_one(agino)?;
        if self.ongoing() {
            self.clear_inode(ino)?;
        }
        self.ags[agno].ifree = self.ags[agno].ifree.saturating_add(1);
        self.sb.ifree = self.sb.ifree.saturating_add(1);
        if self.ongoing() {
            Ok(())
        } else {
            self.persist_ag(agno)
        }
    }

    fn clear_inode(&mut self, ino: u64) -> Result<(), XfsError> {
        let mut dead = self.read_inode(ino)?;
        self.drop_maps(&dead)?;
        if let Some(ext) = dead.attr_mapping()? {
            self.free_blocks_fsbno(ext.start_block, u64::from(ext.block_count))?;
        }
        dead.anextents = 0;
        dead.mode = 0;
        dead.project = 0;
        dead.inherit_project = false;
        dead.nlink = 0;
        dead.format = 2;
        dead.size = 0;
        dead.nblocks = 0;
        dead.nextents = 0;
        dead.forkoff = 0;
        dead.aformat = 2;
        dead.dfork.clear();
        dead.afork.clear();
        self.write_inode(&dead)
    }
    fn load_data_extents(&self, di: &RawDinode) -> Result<Vec<Extent>, XfsError> {
        match di.format {
            2 => {
                let n = di.nextents as usize;
                let end = n.checked_mul(16).ok_or(XfsError::Overflow)?;
                if end > di.dfork.len() {
                    return Err(XfsError::BufferTooShort);
                }
                let mut out = Vec::with_capacity(n);
                for i in 0..n {
                    let mut raw = [0u8; 16];
                    raw.copy_from_slice(&di.dfork[i * 16..(i + 1) * 16]);
                    out.push(Extent::decode(raw)?);
                }
                Ok(out)
            }
            3 => crate::btree::read_bmbt(
                &self.dev,
                &self.sb,
                self.agblklog,
                &di.dfork,
                di.ino,
                &self.meta_uuid,
                di.nextents,
            ),
            1 => Ok(Vec::new()),
            _ => Err(XfsError::UnsupportedVersion),
        }
    }

    fn store_data_extents(&mut self, di: &mut RawDinode, exts: &[Extent]) -> Result<(), XfsError> {
        if self.ongoing() {
            return self.rebuild_maps(di, exts);
        }
        let max_d = di.max_dfork_len(usize::from(self.sb.inodesize));
        let inline_cap = max_d / 16;
        if exts.len() <= inline_cap {
            di.format = 2; // extents
            di.nextents = exts.len() as u32;
            di.dfork.clear();
            di.dfork.reserve(exts.len() * 16);
            for e in exts {
                di.dfork.extend_from_slice(&e.encode()?);
            }
            return Ok(());
        }
        if self.dev.batch.is_some() {
            return Err(XfsError::NoSpace);
        }
        self.promote_extents(di, exts, max_d)
    }
    fn promote_extents(
        &mut self,
        di: &mut RawDinode,
        exts: &[Extent],
        max_d: usize,
    ) -> Result<(), XfsError> {
        // Promote to level-1 `bmbt` (`BMA3`) leaf block(s).
        let bs = self.sb.blocksize as usize;
        let max_per_leaf = (bs - 72) / 16;
        let max_root_ptrs = (max_d.saturating_sub(4)) / 16;
        let chunks: Vec<&[Extent]> = exts.chunks(max_per_leaf).collect();
        if chunks.len() > max_root_ptrs {
            return Err(XfsError::NoSpace);
        }
        let preferred_ag = self.ino_to_ag(di.ino)?;
        let mut root_buf = alloc::vec![0u8; max_d];
        root_buf[0..2].copy_from_slice(&1u16.to_be_bytes()); // level = 1
        root_buf[2..4].copy_from_slice(&(chunks.len() as u16).to_be_bytes());
        let ptrs_off = 4 + max_root_ptrs * 8;
        for (i, ch) in chunks.iter().enumerate() {
            let (leaf_fsbno, _) = self.alloc_blocks_any_ag(preferred_ag, 1)?;
            let leaf_byte = fsbno_to_byte(leaf_fsbno, self.agblklog, self.sb.agblocks, bs as u64)?;
            let leaf_blkno = leaf_byte / 512;
            let leaf_raw = encode_bmbt_leaf(bs, leaf_blkno, 0, self.meta_uuid, di.ino, ch)?;
            self.dev.write_bytes(leaf_byte, &leaf_raw)?;
            let key_off = 4 + i * 8;
            root_buf[key_off..key_off + 8].copy_from_slice(&ch[0].start_off.to_be_bytes());
            root_buf[ptrs_off + i * 8..ptrs_off + i * 8 + 8]
                .copy_from_slice(&leaf_fsbno.to_be_bytes());
        }
        di.format = 3; // btree
        di.nextents = exts.len() as u32;
        di.dfork = root_buf;
        Ok(())
    }

    fn read_dir_entries(&self, di: &RawDinode) -> Result<(Option<u64>, Vec<DirEntry>), XfsError> {
        if di.format == 1 {
            let (p, entries) = decode_sf_dir(&di.dfork)?;
            return Ok((Some(p), entries));
        }
        let exts = self.load_data_extents(di)?;
        crate::dir2::read_dir_blocks(
            &self.dev,
            &self.sb,
            self.sb_raw[192],
            &exts,
            di.ino,
            &self.meta_uuid,
        )
    }

    fn write_dir_entries(
        &mut self,
        di: &mut RawDinode,
        parent_ino: u64,
        entries: &[DirEntry],
    ) -> Result<(), XfsError> {
        let max_d = di.max_dfork_len(usize::from(self.sb.inodesize));
        if let Ok(sf) = encode_sf_dir(
            parent_ino,
            entries,
            if self.ongoing() {
                max_d
            } else {
                max_d.min(XFS_DIR2_SF_MAX_BYTES)
            },
        ) && di.format == 1
        {
            di.size = sf.len() as u64;
            di.dfork = sf;
            return Ok(());
        }
        if self.dev.batch.is_some() && !self.ongoing() {
            return Err(XfsError::NoSpace);
        }
        if self.ongoing() {
            return self.rebuild_dir(di, parent_ino, entries);
        }
        self.write_classic_dir(di, parent_ino, entries)
    }
    fn write_classic_dir(
        &mut self,
        di: &mut RawDinode,
        parent_ino: u64,
        entries: &[DirEntry],
    ) -> Result<(), XfsError> {
        let bs = u64::from(self.sb.blocksize);
        let fsbno = self.directory_block(di)?;
        let byte_off = fsbno_to_byte(fsbno, self.agblklog, self.sb.agblocks, bs)?;
        let blk = encode_dir3_block(
            bs as usize,
            byte_off / 512,
            0,
            self.meta_uuid,
            di.ino,
            parent_ino,
            entries,
        )?;
        self.dev.write_bytes(byte_off, &blk)?;
        di.size = bs;
        Ok(())
    }

    fn directory_block(&mut self, di: &mut RawDinode) -> Result<u64, XfsError> {
        // Promote or update single-block `XDB3` directory.
        let exts = if di.format == 1 {
            Vec::new()
        } else {
            self.load_data_extents(di)?
        };
        let fsbno = if let Some((phys, _)) = find_extent_for_lblk(&exts, 0) {
            phys
        } else {
            let pref = self.ino_to_ag(di.ino)?;
            let (phys, _) = self.alloc_blocks_any_ag(pref, 1)?;
            di.nblocks = di.nblocks.saturating_add(1);
            self.store_data_extents(
                di,
                &[Extent {
                    state: ExtentState::Normal,
                    start_off: 0,
                    start_block: phys,
                    block_count: 1,
                }],
            )?;
            phys
        };
        Ok(fsbno)
    }

    fn persist_ag(&mut self, agno: usize) -> Result<(), XfsError> {
        let ag = &self.ags[agno];
        let ag_base =
            u64::from(ag.seqno) * u64::from(self.sb.agblocks) * u64::from(self.sb.blocksize);
        let bno = free_tree_to_recs(&ag.free_tree)?;
        let cnt = to_cntbt_order(&bno);
        if !self.ongoing() {
            self.persist_classic_trees(agno, ag_base, &bno, &cnt)?;
        }
        let free = bno.iter().map(|r| r.blockcount).sum();
        let longest = cnt.last().map_or(0, |r| r.blockcount);
        let agf = self.encode_agf(&self.ags[agno], ag_base, free, longest)?;
        let agi = self.encode_agi(agno)?;
        let agfl = self.encode_agfl(&self.ags[agno]);
        self.dev.write_bytes(ag_base + 512, &agf)?;
        self.dev.write_bytes(ag_base + 1024, &agi)?;
        self.dev.write_bytes(ag_base + 1536, &agfl)
    }

    fn persist_classic_trees(
        &mut self,
        agno: usize,
        ag_base: u64,
        bno_recs: &[AllocRec],
        cnt_recs: &[AllocRec],
    ) -> Result<(), XfsError> {
        let ag = &self.ags[agno];
        let bs = u64::from(self.sb.blocksize);
        let bno_blk = encode_alloc_btree_leaf(
            bs as usize,
            XFS_ABTB_CRC_MAGIC,
            (ag_base + u64::from(ag.bnoroot) * bs) / 512,
            0,
            self.meta_uuid,
            ag.seqno,
            bno_recs,
        )?;
        let cnt_blk = encode_alloc_btree_leaf(
            bs as usize,
            XFS_ABTC_CRC_MAGIC,
            (ag_base + u64::from(ag.cntroot) * bs) / 512,
            0,
            self.meta_uuid,
            ag.seqno,
            cnt_recs,
        )?;
        let inodes = self.inode_records(ag);
        let ino_blk = encode_inobt_leaf(
            bs as usize,
            XFS_IBT_CRC_MAGIC,
            (ag_base + u64::from(ag.inobt_root) * bs) / 512,
            0,
            self.meta_uuid,
            ag.seqno,
            &inodes,
        )?;

        self.dev
            .write_bytes(ag_base + u64::from(ag.bnoroot) * bs, &bno_blk)?;
        self.dev
            .write_bytes(ag_base + u64::from(ag.cntroot) * bs, &cnt_blk)?;
        self.dev
            .write_bytes(ag_base + u64::from(ag.inobt_root) * bs, &ino_blk)?;
        self.persist_free_inodes(agno, ag_base, &inodes)
    }
    fn inode_records(&self, ag: &AgState) -> Vec<InobtRec> {
        // Classic inobt stores a 32-bit free count. Sparse records use
        // the high three bytes for the hole mask and allocated count.
        let mut inodes = ag.inobt_recs.clone();
        if self.sb.features_incompat & XFS_SB_FEAT_INCOMPAT_SPINODES == 0 {
            for rec in &mut inodes {
                rec.count = 0;
                rec.holemask = 0;
            }
        }
        inodes
    }
    fn persist_free_inodes(
        &mut self,
        agno: usize,
        ag_base: u64,
        inodes: &[InobtRec],
    ) -> Result<(), XfsError> {
        let ag = &self.ags[agno];
        let bs = u64::from(self.sb.blocksize);
        if self.has_finobt && ag.finobt_root != 0 {
            let free_only: Vec<InobtRec> =
                inodes.iter().copied().filter(|r| r.freecount > 0).collect();
            let fino_blk = encode_inobt_leaf(
                bs as usize,
                XFS_FIBT_CRC_MAGIC,
                (ag_base + u64::from(ag.finobt_root) * bs) / 512,
                0,
                self.meta_uuid,
                ag.seqno,
                &free_only,
            )?;
            self.dev
                .write_bytes(ag_base + u64::from(ag.finobt_root) * bs, &fino_blk)?;
        }
        Ok(())
    }
    fn encode_agf(
        &self,
        ag: &AgState,
        ag_base: u64,
        freeblks: u32,
        longest: u32,
    ) -> Result<[u8; XFS_SB_SECTOR_SIZE], XfsError> {
        // Encode AGF sector with exact measured XFS v5 offsets.
        let mut agf = [0u8; XFS_SB_SECTOR_SIZE];
        if self.ongoing() && (self.shared_enabled() || self.rmap_enabled()) {
            self.dev.read_bytes(ag_base + 512, &mut agf)?;
            agf[208..216].fill(0);
        }
        agf[0..4].copy_from_slice(&XFS_AGF_MAGIC.to_be_bytes());
        agf[4..8].copy_from_slice(&1u32.to_be_bytes());
        agf[8..12].copy_from_slice(&ag.seqno.to_be_bytes());
        agf[12..16].copy_from_slice(&ag.length.to_be_bytes());
        agf[16..20].copy_from_slice(&ag.bnoroot.to_be_bytes());
        agf[20..24].copy_from_slice(&ag.cntroot.to_be_bytes());
        agf[28..32].copy_from_slice(&ag.bnolevel.to_be_bytes());
        agf[32..36].copy_from_slice(&ag.cntlevel.to_be_bytes());
        agf[40..44].copy_from_slice(&ag.flfirst.to_be_bytes());
        agf[44..48].copy_from_slice(&ag.fllast.to_be_bytes());
        agf[48..52].copy_from_slice(&ag.flcount.to_be_bytes());
        agf[52..56].copy_from_slice(&freeblks.to_be_bytes());
        agf[56..60].copy_from_slice(&longest.to_be_bytes());
        agf[60..64].copy_from_slice(&ag.btreeblks.to_be_bytes());
        agf[64..80].copy_from_slice(&self.meta_uuid);
        xfs_write_crc(&mut agf, XFS_AGF_CRC_OFFSET);

        Ok(agf)
    }
    fn encode_agi(&mut self, agno: usize) -> Result<[u8; XFS_SB_SECTOR_SIZE], XfsError> {
        let ag = &self.ags[agno];
        // Encode AGI sector with unlinked[64] = NULLAGINO.
        let mut agi = [0u8; XFS_SB_SECTOR_SIZE];
        agi[0..4].copy_from_slice(&XFS_AGI_MAGIC.to_be_bytes());
        agi[4..8].copy_from_slice(&1u32.to_be_bytes());
        agi[8..12].copy_from_slice(&ag.seqno.to_be_bytes());
        agi[12..16].copy_from_slice(&ag.length.to_be_bytes());
        agi[16..20].copy_from_slice(&ag.icount.to_be_bytes());
        agi[20..24].copy_from_slice(&ag.inobt_root.to_be_bytes());
        agi[24..28].copy_from_slice(&ag.inobt_level.to_be_bytes());
        agi[28..32].copy_from_slice(&ag.ifree.to_be_bytes());
        agi[32..36].copy_from_slice(&ag.newino.to_be_bytes());
        agi[36..40].copy_from_slice(&ag.dirino.to_be_bytes());
        for i in 0..64 {
            agi[40 + i * 4..44 + i * 4].copy_from_slice(&NULLAGINO.to_be_bytes());
        }
        agi[296..312].copy_from_slice(&self.meta_uuid);
        if self.has_finobt {
            agi[328..332].copy_from_slice(&ag.finobt_root.to_be_bytes());
            agi[332..336].copy_from_slice(&ag.finobt_level.to_be_bytes());
        }
        if self.ongoing() {
            self.encode_inode_counts(ag, &mut agi)?;
            self.link_orphans(agno, &mut agi)?;
        }
        xfs_write_crc(&mut agi, XFS_AGI_CRC_OFFSET);
        Ok(agi)
    }
    fn encode_inode_counts(&self, ag: &AgState, agi: &mut [u8]) -> Result<(), XfsError> {
        if self.sb.features_ro_compat & 8 != 0 {
            let inode_nodes =
                1 + usize::from(ag.inobt_level > 1) * ag.inobt_recs.len().div_ceil(252);
            let free_nodes = if self.has_finobt {
                1 + usize::from(ag.finobt_level > 1)
                    * ag.inobt_recs
                        .iter()
                        .filter(|r| r.freecount != 0)
                        .count()
                        .div_ceil(252)
            } else {
                0
            };
            if ag.inobt_level > 2 || ag.finobt_level > 2 {
                return Err(XfsError::NoSpace);
            }
            agi[336..340].copy_from_slice(&(inode_nodes as u32).to_be_bytes());
            agi[340..344].copy_from_slice(&(free_nodes as u32).to_be_bytes());
        }
        Ok(())
    }
    fn encode_agfl(&self, ag: &AgState) -> [u8; XFS_SB_SECTOR_SIZE] {
        // Encode AGFL sector.
        let mut agfl = [0u8; XFS_SB_SECTOR_SIZE];
        agfl[0..4].copy_from_slice(&XFS_AGFL_MAGIC.to_be_bytes());
        agfl[4..8].copy_from_slice(&ag.seqno.to_be_bytes());
        agfl[8..24].copy_from_slice(&self.meta_uuid);
        for off in (36..XFS_SB_SECTOR_SIZE).step_by(4) {
            agfl[off..off + 4].copy_from_slice(&NULLAGBLOCK.to_be_bytes());
        }
        let max_fl = (XFS_SB_SECTOR_SIZE - 36) / 4;
        for (i, &b) in ag.fl_blocks.iter().enumerate() {
            let idx = (ag.flfirst as usize + i) % max_fl;
            agfl[36 + idx * 4..40 + idx * 4].copy_from_slice(&b.to_be_bytes());
        }
        xfs_write_crc(&mut agfl, XFS_AGFL_CRC_OFFSET);

        agfl
    }

    fn persist_superblocks(&mut self) -> Result<(), XfsError> {
        let mut sb_raw = self.sb_raw;
        if read_be_u32(&sb_raw, 0) != XFS_SB_MAGIC {
            let inopblock = (self.sb.blocksize / u32::from(self.sb.inodesize)) as u16;
            sb_raw[0..4].copy_from_slice(&XFS_SB_MAGIC.to_be_bytes());
            sb_raw[4..8].copy_from_slice(&self.sb.blocksize.to_be_bytes());
            sb_raw[8..16].copy_from_slice(&self.sb.dblocks.to_be_bytes());
            sb_raw[32..48].copy_from_slice(&self.sb.uuid);
            sb_raw[48..56].copy_from_slice(&self.logstart.to_be_bytes());
            sb_raw[56..64].copy_from_slice(&self.sb.rootino.to_be_bytes());
            sb_raw[64..72].copy_from_slice(&NULLFSBLOCK.to_be_bytes());
            sb_raw[72..80].copy_from_slice(&NULLFSBLOCK.to_be_bytes());
            sb_raw[80..84].copy_from_slice(&1u32.to_be_bytes()); // rextsize
            sb_raw[84..88].copy_from_slice(&self.sb.agblocks.to_be_bytes());
            sb_raw[88..92].copy_from_slice(&self.sb.agcount.to_be_bytes());
            sb_raw[96..100].copy_from_slice(&self.sb.logblocks.to_be_bytes());
            sb_raw[100..102].copy_from_slice(&self.sb.versionnum.to_be_bytes());
            sb_raw[102..104].copy_from_slice(&self.sb.sectsize.to_be_bytes());
            sb_raw[104..106].copy_from_slice(&self.sb.inodesize.to_be_bytes());
            sb_raw[106..108].copy_from_slice(&inopblock.to_be_bytes());
            sb_raw[120] = self.sb.blocksize.trailing_zeros() as u8;
            sb_raw[121] = self.sb.sectsize.trailing_zeros() as u8;
            sb_raw[122] = self.sb.inodesize.trailing_zeros() as u8;
            sb_raw[123] = self.inopblog;
            sb_raw[124] = self.agblklog;
            sb_raw[127] = 25; // imax_pct
            sb_raw[180..184].copy_from_slice(&self.inoalignmt.to_be_bytes());
            sb_raw[196..200].copy_from_slice(&1u32.to_be_bytes()); // logsunit
            sb_raw[200..204].copy_from_slice(&self.features2.to_be_bytes());
            sb_raw[204..208].copy_from_slice(&self.features2.to_be_bytes());
            sb_raw[208..212].copy_from_slice(&self.sb.features_compat.to_be_bytes());
            sb_raw[212..216].copy_from_slice(&self.sb.features_ro_compat.to_be_bytes());
            sb_raw[216..220].copy_from_slice(&self.sb.features_incompat.to_be_bytes());
            sb_raw[220..224].copy_from_slice(&self.features_log_incompat.to_be_bytes());
            sb_raw[232..240].copy_from_slice(&NULLFSBLOCK.to_be_bytes());
            sb_raw[248..264].copy_from_slice(&self.meta_uuid);
        }
        let growing = self.ongoing() && read_be_u64(&sb_raw, 8) != self.sb.dblocks;
        sb_raw[8..16].copy_from_slice(&self.sb.dblocks.to_be_bytes());
        sb_raw[88..92].copy_from_slice(&self.sb.agcount.to_be_bytes());
        sb_raw[128..136].copy_from_slice(&self.sb.icount.to_be_bytes());
        sb_raw[136..144].copy_from_slice(&self.sb.ifree.to_be_bytes());
        sb_raw[144..152].copy_from_slice(&self.sb.fdblocks.to_be_bytes());
        xfs_write_crc(&mut sb_raw, XFS_SB_CRC_OFFSET);
        self.sb_raw = sb_raw;

        let bs = u64::from(self.sb.blocksize);
        for agno in 0..if self.dev.native && !growing {
            1
        } else {
            self.sb.agcount
        } {
            let off = u64::from(agno) * u64::from(self.sb.agblocks) * bs;
            self.dev.write_bytes(off, &sb_raw)?;
        }
        Ok(())
    }
}

fn decode_sb_strict(
    dev: &impl XfsBlockDevice,
    off: u64,
    buf: &[u8],
) -> Result<Superblock, XfsError> {
    if buf.len() < XFS_SB_SECTOR_SIZE {
        return Err(XfsError::BufferTooShort);
    }
    if read_be_u32(buf, 0) != XFS_SB_MAGIC {
        return Err(XfsError::BadMagic);
    }
    let versionnum = read_be_u16(buf, 100);
    if (versionnum & XFS_SB_VERSION_NUMBITS) != XFS_SB_VERSION_5 {
        return Err(XfsError::UnsupportedVersion);
    }
    let sector = usize::from(read_be_u16(buf, 102));
    if sector > XFS_SB_SECTOR_SIZE {
        if !sector.is_power_of_two() || sector > read_be_u32(buf, 4) as usize {
            return Err(XfsError::InvalidGeometry);
        }
        let mut full = alloc::vec![0;sector];
        full[..512].copy_from_slice(&buf[..512]);
        dev.read_bytes(off + 512, &mut full[512..])?;
        return Superblock::decode_at(&full, off != 0);
    }
    Superblock::decode_at(buf, off != 0)
}

pub(crate) fn fsbno_to_byte(
    fsbno: u64,
    agblklog: u8,
    agblocks: u32,
    blocksize: u64,
) -> Result<u64, XfsError> {
    let agno = fsbno >> agblklog;
    let agblk = fsbno & ((1u64 << agblklog) - 1);
    if agblk >= u64::from(agblocks) {
        return Err(XfsError::InvalidGeometry);
    }
    agno.checked_mul(u64::from(agblocks))
        .and_then(|b| b.checked_add(agblk))
        .and_then(|b| b.checked_mul(blocksize))
        .ok_or(XfsError::Overflow)
}

fn load_alloc_btree<D: XfsBlockDevice>(
    dev: &D,
    ag_base: u64,
    bs: u64,
    root_agblk: u32,
    magic: u32,
    agno: u32,
    uuid: &[u8; 16],
) -> Result<Vec<AllocRec>, XfsError> {
    let mut stack = alloc::vec![root_agblk];
    let mut out = Vec::new();
    let mut buf = alloc::vec![0u8; bs as usize];
    let mut visited = 0usize;
    while let Some(agblk) = stack.pop() {
        visited += 1;
        if visited > 1024 {
            return Err(XfsError::InvalidGeometry);
        }
        dev.read_bytes(ag_base + u64::from(agblk) * bs, &mut buf)?;
        let level = read_be_u16(&buf, 4);
        if level == 0 {
            out.extend(decode_alloc_btree_leaf(&buf, magic, agno, uuid)?);
        } else {
            let (_lvl, ptrs) = decode_alloc_btree_ptrs(&buf, magic, agno, uuid, bs as usize)?;
            for p in ptrs.into_iter().rev() {
                stack.push(p);
            }
        }
    }
    Ok(out)
}

fn load_inobt<D: XfsBlockDevice>(
    dev: &D,
    ag_base: u64,
    bs: u64,
    root_agblk: u32,
    magic: u32,
    agno: u32,
    uuid: &[u8; 16],
) -> Result<Vec<InobtRec>, XfsError> {
    let mut stack = alloc::vec![root_agblk];
    let mut out = Vec::new();
    let mut buf = alloc::vec![0u8; bs as usize];
    let mut visited = 0usize;
    while let Some(agblk) = stack.pop() {
        visited += 1;
        if visited > 1024 {
            return Err(XfsError::InvalidGeometry);
        }
        dev.read_bytes(ag_base + u64::from(agblk) * bs, &mut buf)?;
        let level = read_be_u16(&buf, 4);
        if level == 0 {
            out.extend(decode_inobt_leaf(&buf, magic, agno, uuid)?);
        } else {
            let (_lvl, ptrs) = decode_inobt_ptrs(&buf, magic, agno, uuid, bs as usize)?;
            for p in ptrs.into_iter().rev() {
                stack.push(p);
            }
        }
    }
    Ok(out)
}

fn free_tree_to_recs(tree: &FreeExtentTree) -> Result<Vec<AllocRec>, XfsError> {
    let mut recs = Vec::with_capacity(tree.runs().len());
    for &(start, len) in tree.runs() {
        recs.push(AllocRec {
            startblock: u32::try_from(start).map_err(|_| XfsError::Overflow)?,
            blockcount: u32::try_from(len).map_err(|_| XfsError::Overflow)?,
        });
    }
    Ok(recs)
}

fn find_extent_for_lblk(exts: &[Extent], lblk: u64) -> Option<(u64, bool)> {
    for e in exts {
        let end = e.start_off.checked_add(u64::from(e.block_count))?;
        if lblk >= e.start_off && lblk < end {
            return Some((
                e.start_block + (lblk - e.start_off),
                e.state == ExtentState::Unwritten,
            ));
        }
    }
    None
}

fn mark_lblk_written(exts: &mut Vec<Extent>, lblk: u64) -> Result<(), XfsError> {
    let mut out = Vec::with_capacity(exts.len() + 2);
    for e in exts.drain(..) {
        let end = e.start_off + u64::from(e.block_count);
        if e.state == ExtentState::Unwritten && lblk >= e.start_off && lblk < end {
            if lblk > e.start_off {
                out.push(Extent {
                    state: ExtentState::Unwritten,
                    start_off: e.start_off,
                    start_block: e.start_block,
                    block_count: (lblk - e.start_off) as u32,
                });
            }
            out.push(Extent {
                state: ExtentState::Normal,
                start_off: lblk,
                start_block: e.start_block + (lblk - e.start_off),
                block_count: 1,
            });
            if lblk + 1 < end {
                let off_after = lblk + 1 - e.start_off;
                out.push(Extent {
                    state: ExtentState::Unwritten,
                    start_off: lblk + 1,
                    start_block: e.start_block + off_after,
                    block_count: (end - (lblk + 1)) as u32,
                });
            }
        } else {
            out.push(e);
        }
    }
    *exts = out;
    Ok(())
}

fn insert_or_merge_extent(exts: &mut Vec<Extent>, new_ext: Extent) -> Result<(), XfsError> {
    exts.push(new_ext);
    exts.sort_by_key(|e| e.start_off);
    let mut merged: Vec<Extent> = Vec::with_capacity(exts.len());
    for e in exts.drain(..) {
        if let Some(last) = merged.last_mut()
            && last.state == e.state
            && last.start_off + u64::from(last.block_count) == e.start_off
            && last.start_block + u64::from(last.block_count) == e.start_block
            && let Some(sum) = last.block_count.checked_add(e.block_count)
            && sum <= ((1u32 << 21) - 1)
        {
            last.block_count = sum;
            continue;
        }
        merged.push(e);
    }
    *exts = merged;
    Ok(())
}

fn split_remove_logical_range(
    exts: &[Extent],
    drop_start: u64,
    drop_end: u64,
) -> (Vec<Extent>, Vec<Extent>) {
    let mut kept = Vec::new();
    let mut removed = Vec::new();
    for e in exts {
        let e_end = e.start_off + u64::from(e.block_count);
        if e_end <= drop_start || e.start_off >= drop_end {
            kept.push(*e);
            continue;
        }
        if e.start_off < drop_start {
            kept.push(Extent {
                state: e.state,
                start_off: e.start_off,
                start_block: e.start_block,
                block_count: (drop_start - e.start_off) as u32,
            });
        }
        let rem_lo = e.start_off.max(drop_start);
        let rem_hi = e_end.min(drop_end);
        removed.push(Extent {
            state: e.state,
            start_off: rem_lo,
            start_block: e.start_block + (rem_lo - e.start_off),
            block_count: (rem_hi - rem_lo) as u32,
        });
        if e_end > drop_end {
            let after = drop_end - e.start_off;
            kept.push(Extent {
                state: e.state,
                start_off: drop_end,
                start_block: e.start_block + after,
                block_count: (e_end - drop_end) as u32,
            });
        }
    }
    (kept, removed)
}

fn used_dfork_len(di: &RawDinode) -> usize {
    if di.format == 2 {
        return di.nextents as usize * 16;
    }
    if di.format == 1 {
        return di.size as usize;
    }
    di.dfork.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_dev::MemBlockDevice;

    #[test]
    fn on_disk_rw_lifecycle_remount_fallocate_punch_xattr_rename() {
        let blocksize = 4096u32;
        let agcount = 2u32;
        let agblocks = 256u32;
        let dev =
            MemBlockDevice::new((blocksize as usize) * (agcount as usize) * (agblocks as usize));
        let mut fs = DiskXfs::format(dev, blocksize, 512, agcount, agblocks, 32).unwrap();
        let root = fs.superblock().rootino;
        let free_init = fs.statfs().fdblocks;

        let dir_a = fs.mkdir(root, "dir_a", 0o755).unwrap();
        let dir_b = fs.mkdir(root, "dir_b", 0o755).unwrap();
        let f = fs.create(dir_a, "data.bin", 0o644).unwrap();
        let link = fs.symlink(dir_a, "sym", "data.bin").unwrap();
        assert_eq!(fs.readlink(link).unwrap(), "data.bin");

        // fallocate 4 blocks unwritten, confirm reads zero, then partially write block 1.
        fs.fallocate(f, 0, 4 * 4096, false).unwrap();
        assert_eq!(fs.getattr(f).unwrap().size, 4 * 4096);
        assert_eq!(fs.getattr(f).unwrap().nblocks, 4);
        assert_eq!(fs.read(f, 0, 4 * 4096).unwrap(), alloc::vec![0u8; 4 * 4096]);
        fs.write(f, 4096 + 16, b"hello-xfs-v5").unwrap();
        let r = fs.read(f, 4096, 32).unwrap();
        assert_eq!(&r[..16], &[0u8; 16]);
        assert_eq!(&r[16..28], b"hello-xfs-v5");
        assert_eq!(&r[28..32], &[0u8; 4]);

        // Punch hole on block 2 (4096..8192 untouched -> drop 8192..12288).
        let freed = fs.punch_hole(f, 8192, 4096).unwrap();
        assert_eq!(freed, 1);
        assert_eq!(fs.getattr(f).unwrap().nblocks, 3);

        // Extended attributes in v3 attr fork.
        fs.setxattr(f, "user.author", b"elysia", true, false)
            .unwrap();
        fs.setxattr(f, "security.cap", b"\x01\x02", true, false)
            .unwrap();
        assert_eq!(fs.getxattr(f, "user.author").unwrap(), b"elysia");
        assert_eq!(
            fs.setxattr(f, "user.author", b"dup", true, false),
            Err(XfsError::AlreadyExists)
        );
        fs.setxattr(f, "user.author", b"elysia-v2", false, true)
            .unwrap();
        assert_eq!(fs.listxattr(f).unwrap().len(), 2);

        // Cross-directory rename.
        fs.rename(dir_a, "data.bin", dir_b, "moved.bin", true)
            .unwrap();
        assert_eq!(fs.lookup(dir_a, "data.bin"), Err(XfsError::NotFound));
        assert_eq!(fs.lookup(dir_b, "moved.bin").unwrap(), f);

        fs.fsync().unwrap();
        fs.fsck_invariants().unwrap();

        // Remount from raw block device and verify complete persistence.
        let raw_dev = fs.into_device();
        let mut remount = DiskXfs::mount(raw_dev).unwrap();
        remount.fsck_invariants().unwrap();
        let f2 = remount.lookup(dir_b, "moved.bin").unwrap();
        assert_eq!(f2, f);
        assert_eq!(&remount.read(f2, 4096 + 16, 12).unwrap(), b"hello-xfs-v5");
        assert_eq!(remount.getxattr(f2, "user.author").unwrap(), b"elysia-v2");
        assert_eq!(remount.getxattr(f2, "security.cap").unwrap(), b"\x01\x02");
        assert_eq!(remount.readlink(link).unwrap(), "data.bin");

        // Promote dir_a to XDB3 block format by adding many entries with long names.
        for i in 0..16u32 {
            let name = alloc::format!("long_entry_name_number_{i:03}.txt");
            remount.create(dir_a, &name, 0o644).unwrap();
        }
        assert_eq!(remount.readdir(dir_a).unwrap().len(), 17); // sym + 16 files
        assert_eq!(remount.unlink(root, "dir_a"), Err(XfsError::NotEmpty));

        // Truncate and unlink moved file, confirm space reclaimed.
        remount.removexattr(f2, "security.cap").unwrap();
        assert_eq!(remount.listxattr(f2).unwrap(), alloc::vec!["user.author"]);
        remount.truncate(f2, 4096 + 28).unwrap();
        remount.unlink(dir_b, "moved.bin").unwrap();
        remount.unlink(root, "dir_b").unwrap();
        remount.fsync().unwrap();
        remount.fsck_invariants().unwrap();
        assert!(remount.statfs().fdblocks <= free_init);
    }

    #[test]
    fn rename_rejects_type_mismatch_and_descendant_cycle() {
        let dev = MemBlockDevice::new(4096 * 2 * 128);
        let mut fs = DiskXfs::format(dev, 4096, 512, 2, 128, 32).unwrap();
        let root = fs.superblock().rootino;
        let dir_a = fs.mkdir(root, "a", 0o755).unwrap();
        let dir_b = fs.mkdir(dir_a, "b", 0o755).unwrap();
        let dir_c = fs.mkdir(dir_b, "c", 0o755).unwrap();
        let f = fs.create(root, "file", 0o644).unwrap();

        // Directory <-> non-directory replacement rejected in both directions.
        assert_eq!(
            fs.rename(root, "a", root, "file", false),
            Err(XfsError::InvalidFileType)
        );
        assert_eq!(
            fs.rename(root, "file", root, "a", false),
            Err(XfsError::InvalidFileType)
        );
        // Cross-dir mismatch also rejected without mutating either directory.
        let dir_x = fs.mkdir(root, "x", 0o755).unwrap();
        let f_in_x = fs.create(dir_x, "fx", 0o644).unwrap();
        assert_eq!(
            fs.rename(root, "a", dir_x, "fx", false),
            Err(XfsError::InvalidFileType)
        );
        assert_eq!(fs.lookup(root, "a").unwrap(), dir_a);
        assert_eq!(fs.lookup(root, "file").unwrap(), f);
        assert_eq!(fs.lookup(dir_x, "fx").unwrap(), f_in_x);

        // Moving directory into itself or any descendant rejected.
        assert_eq!(
            fs.rename(root, "a", dir_a, "self", true),
            Err(XfsError::InvalidGeometry)
        );
        assert_eq!(
            fs.rename(root, "a", dir_c, "loop", true),
            Err(XfsError::InvalidGeometry)
        );
        assert_eq!(fs.lookup(root, "a").unwrap(), dir_a);
        assert_eq!(fs.lookup(dir_b, "c").unwrap(), dir_c);
        fs.fsck_invariants().unwrap();
    }

    #[test]
    fn bmbt_promotion_persists_across_remount() {
        let dev = MemBlockDevice::new(4096 * 2 * 256);
        let mut fs = DiskXfs::format(dev, 4096, 512, 2, 256, 32).unwrap();
        let root = fs.superblock().rootino;
        let f = fs.create(root, "frag.bin", 0o644).unwrap();
        // Create 24 disjoint single-block extents separated by sparse holes (> 21 inline cap).
        for i in 0..24u64 {
            let off = i * 2 * 4096;
            let byte = (i + 1) as u8;
            fs.write(f, off, &[byte; 16]).unwrap();
        }
        assert_eq!(fs.getattr(f).unwrap().nblocks, 24);
        fs.fsync().unwrap();
        fs.fsck_invariants().unwrap();

        let remount = DiskXfs::mount(fs.into_device()).unwrap();
        for i in 0..24u64 {
            let got = remount.read(f, i * 2 * 4096, 16).unwrap();
            assert_eq!(got, alloc::vec![(i + 1) as u8; 16]);
            if i < 23 {
                let hole = remount.read(f, (i * 2 + 1) * 4096, 16).unwrap();
                assert_eq!(hole, alloc::vec![0u8; 16]);
            }
        }
    }

    #[cfg(all(feature = "std", not(miri)))]
    #[test]
    fn live_mkfs_xfs_mount_rw_and_xfs_repair_interop() {
        use crate::block_dev::FileBlockDevice;
        use std::process::Command;

        if Command::new("mkfs.xfs")
            .arg("-V")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_err()
        {
            return;
        }
        let path =
            std::env::temp_dir().join(format!("elysia-rw-xfs-interop-{}.img", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(320 * 1024 * 1024).unwrap();
        drop(file);

        // 1. Classic XFS v5 (crc=1, no rmapbt/reflink/finobt) bidirectional RW interop.
        let accepts = |group: &str, option: &str| {
            Command::new("mkfs.xfs")
                .args(["-N", group, option])
                .arg(&path)
                .output()
                .is_ok_and(|r| r.status.success())
        };
        let mut meta = String::from("crc=1,finobt=0,rmapbt=0,reflink=0,inobtcount=0,bigtime=0");
        if accepts("-m", "metadir=0") {
            meta.push_str(",metadir=0");
        }
        let mut inode = String::from("sparse=0");
        for feature in ["nrext64=0", "exchange=0"] {
            if accepts("-i", feature) {
                inode.push(',');
                inode.push_str(feature);
            }
        }
        let mut mkfs = Command::new("mkfs.xfs");
        if accepts("-n", "parent=0") {
            mkfs.args(["-n", "parent=0"]);
        }
        let status = mkfs
            .args([
                "-f",
                "-q",
                "-m",
                &meta,
                "-i",
                &inode,
                "-b",
                "size=4096",
                "-s",
                "size=512",
                "-d",
                "agcount=2",
            ])
            .arg(&path)
            .status()
            .unwrap();
        assert!(status.success());

        {
            let dev = FileBlockDevice::open(&path).unwrap();
            DiskXfs::populate_classic_image(dev, |fs| {
                let root = fs.superblock().rootino;
                let dir = fs.mkdir(root, "elysia_dir", 0o755)?;
                let f = fs.create(dir, "hello.txt", 0o644)?;
                fs.write(f, 0, b"rw-xfs-v5-interop")?;
                fs.setxattr(f, "user.origin", b"elysia", true, false)?;
                Ok(())
            })
            .unwrap();
        }
        // Remount with DiskXfs to verify on-disk persistence.
        {
            let dev = FileBlockDevice::open(&path).unwrap();
            let fs = DiskXfs::mount(dev).unwrap();
            let root = fs.superblock().rootino;
            let dir = fs.lookup(root, "elysia_dir").unwrap();
            let f = fs.lookup(dir, "hello.txt").unwrap();
            assert_eq!(fs.read(f, 0, 17).unwrap(), b"rw-xfs-v5-interop");
            assert_eq!(fs.getxattr(f, "user.origin").unwrap(), b"elysia");
        }
        // Verify xfs_repair -n accepts the mutated image cleanly.
        let rep = Command::new("xfs_repair")
            .args(["-n"])
            .arg(&path)
            .output()
            .unwrap();
        let rep_out = format!(
            "{}{}",
            String::from_utf8_lossy(&rep.stdout),
            String::from_utf8_lossy(&rep.stderr)
        );
        assert!(
            rep.status.success(),
            "xfs_repair -n failed (code {:?}):\n{rep_out}",
            rep.status.code()
        );
        let _ = std::fs::remove_file(&path);
    }
}
