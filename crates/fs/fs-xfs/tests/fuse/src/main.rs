//! Linux-only disposable xfstests adapter. Never accept device nodes.
#![forbid(unsafe_code)]
use fs_xfs::{XfsError, block_dev::FileBlockDevice, dir::FileType as Kind, disk_fs::RootVolume};
use fuser::*;
use std::{
    ffi::OsStr,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
type X<T> = Result<T, XfsError>;
const TTL: Duration = Duration::ZERO;
fn errno(e: XfsError) -> i32 {
    match e {
        XfsError::NotFound => libc::ENOENT,
        XfsError::AlreadyExists => libc::EEXIST,
        XfsError::CrossProject => libc::EXDEV,
        XfsError::NotEmpty => libc::ENOTEMPTY,
        XfsError::NoSpace => libc::ENOSPC,
        XfsError::InvalidName => libc::EINVAL,
        XfsError::InvalidFileType => libc::ENOTDIR,
        XfsError::UnsupportedVersion => libc::EOPNOTSUPP,
        XfsError::Overflow => libc::EFBIG,
        _ => libc::EIO,
    }
}
fn kind(k: Kind) -> FileType {
    match k {
        Kind::Regular => FileType::RegularFile,
        Kind::Directory => FileType::Directory,
        Kind::Symlink => FileType::Symlink,
        Kind::Block => FileType::BlockDevice,
        Kind::Character => FileType::CharDevice,
        Kind::Fifo => FileType::NamedPipe,
        Kind::Socket => FileType::Socket,
    }
}
fn name(s: &OsStr) -> X<&str> {
    s.to_str().ok_or(XfsError::InvalidName)
}
fn seconds(n: i64) -> SystemTime {
    let t = Duration::from_secs(n.unsigned_abs());
    if n < 0 {
        UNIX_EPOCH - t
    } else {
        UNIX_EPOCH + t
    }
}
fn stamp(t: SystemTime) -> (i64, u32) {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
        Err(e) => {
            let d = e.duration();
            let ns = d.subsec_nanos();
            (
                -(d.as_secs() as i64) - i64::from(ns != 0),
                if ns == 0 { 0 } else { 1_000_000_000 - ns },
            )
        }
    }
}
fn when(t: TimeOrNow) -> (i64, u32) {
    stamp(match t {
        TimeOrNow::SpecificTime(t) => t,
        TimeOrNow::Now => SystemTime::now(),
    })
}
fn done(r: ReplyEmpty, x: X<()>) {
    match x {
        Ok(()) => r.ok(),
        Err(e) => r.error(errno(e)),
    }
}
fn xattr_name(n: &OsStr) -> X<&str> {
    let s = name(n)?;
    if !s.starts_with("user.") {
        return Err(XfsError::UnsupportedVersion);
    }
    Ok(s)
}
fn xattr_data(r: ReplyXattr, size: u32, result: X<Vec<u8>>) {
    match result {
        Err(XfsError::NotFound) => r.error(libc::ENODATA),
        Err(e) => r.error(errno(e)),
        Ok(b) if size == 0 => r.size(b.len() as u32),
        Ok(b) if b.len() > size as usize => r.error(libc::ERANGE),
        Ok(b) => r.data(&b),
    }
}
struct Mount {
    v: RootVolume<FileBlockDevice>,
    root: u64,
    noatime: bool,
    strict: bool,
}
impl Mount {
    fn ino(&self, i: u64) -> u64 {
        if i == 1 { self.root } else { i }
    }
    fn node(&self, i: u64) -> u64 {
        if i == self.root { 1 } else { i }
    }
    fn attr(&self, i: u64) -> X<FileAttr> {
        let a = self.v.view()?.getattr(i)?;
        Ok(FileAttr {
            ino: self.node(i),
            size: a.size,
            blocks: a.nblocks * 8,
            atime: seconds(a.atime_sec) + Duration::from_nanos(u64::from(a.atime_nsec)),
            mtime: seconds(a.mtime_sec) + Duration::from_nanos(u64::from(a.mtime_nsec)),
            ctime: seconds(a.ctime_sec) + Duration::from_nanos(u64::from(a.ctime_nsec)),
            crtime: UNIX_EPOCH,
            kind: kind(a.ftype),
            perm: a.mode & 0o7777,
            nlink: a.nlink,
            uid: a.uid,
            gid: a.gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        })
    }
    fn entry(&self, reply: ReplyEntry, result: X<u64>) {
        match result.and_then(|i| self.attr(i)) {
            Ok(a) => reply.entry(&TTL, &a, 0),
            Err(e) => reply.error(errno(e)),
        }
    }
    fn new_inode(&mut self, req: &Request<'_>, p: u64, n: &OsStr, mode: u32, dir: bool) -> X<u64> {
        let p = self.ino(p);
        self.v.transaction(|e| {
            let i = if dir {
                e.mkdir(p, name(n)?, mode as u16)?
            } else {
                e.create(p, name(n)?, mode as u16)?
            };
            e.setattr(i, None, Some(req.uid()), Some(req.gid()))?;
            let now = Some(stamp(SystemTime::now()));
            e.set_times(i, now, now, now)?;
            e.set_times(p, None, now, now)?;
            Ok(i)
        })
    }
}
impl Filesystem for Mount {
    // Keep write-through mode. Linux writeback can serve a cached read
    // without calling read(), so this adapter cannot then maintain atime.
    fn flush(&mut self, _: &Request<'_>, i: u64, _: u64, _: u64, r: ReplyEmpty) {
        done(r, self.v.fsync(self.ino(i)))
    }

    fn lookup(&mut self, _: &Request<'_>, p: u64, n: &OsStr, r: ReplyEntry) {
        self.entry(
            r,
            self.v.view().and_then(|v| v.lookup(self.ino(p), name(n)?)),
        )
    }
    fn getattr(&mut self, _: &Request<'_>, i: u64, _: Option<u64>, r: ReplyAttr) {
        match self.attr(self.ino(i)) {
            Ok(a) => r.attr(&TTL, &a),
            Err(e) => r.error(errno(e)),
        }
    }
    fn setattr(
        &mut self,
        _: &Request<'_>,
        i: u64,
        m: Option<u32>,
        u: Option<u32>,
        g: Option<u32>,
        size: Option<u64>,
        a: Option<TimeOrNow>,
        t: Option<TimeOrNow>,
        c: Option<SystemTime>,
        _: Option<u64>,
        _: Option<SystemTime>,
        _: Option<SystemTime>,
        _: Option<SystemTime>,
        _: Option<u32>,
        r: ReplyAttr,
    ) {
        let i = self.ino(i);
        let x = self.v.transaction(|e| {
            if let Some(size) = size {
                e.truncate(i, size)?;
            }
            e.setattr(i, m.map(|m| m as u16), u, g)?;
            e.set_times(
                i,
                a.map(when),
                t.map(when),
                Some(stamp(c.unwrap_or_else(SystemTime::now))),
            )
        });
        match x.and_then(|_| self.attr(i)) {
            Ok(a) => r.attr(&TTL, &a),
            Err(e) => r.error(errno(e)),
        }
    }
    fn open(&mut self, _: &Request<'_>, i: u64, _: i32, r: ReplyOpen) {
        let i = self.ino(i);
        match self.v.pin(i) {
            Ok(()) => r.opened(i, 0),
            Err(e) => r.error(errno(e)),
        }
    }
    fn opendir(&mut self, req: &Request<'_>, ino: u64, flags: i32, r: ReplyOpen) {
        self.open(req, ino, flags, r)
    }
    fn releasedir(&mut self, _: &Request<'_>, _: u64, fh: u64, _: i32, r: ReplyEmpty) {
        done(r, self.v.close(fh))
    }
    fn release(
        &mut self,
        _: &Request<'_>,
        _: u64,
        fh: u64,
        _: i32,
        _: Option<u64>,
        _: bool,
        r: ReplyEmpty,
    ) {
        done(r, self.v.close(fh))
    }
    fn create(
        &mut self,
        q: &Request<'_>,
        p: u64,
        n: &OsStr,
        m: u32,
        mask: u32,
        _: i32,
        r: ReplyCreate,
    ) {
        let x = self.new_inode(q, p, n, m & !mask, false).and_then(|i| {
            let a = self.attr(i)?;
            self.v.pin(i)?;
            Ok(a)
        });
        match x {
            Ok(a) => r.created(&TTL, &a, 0, a.ino, 0),
            Err(e) => r.error(errno(e)),
        }
    }
    fn mkdir(&mut self, q: &Request<'_>, p: u64, n: &OsStr, m: u32, mask: u32, r: ReplyEntry) {
        let x = self.new_inode(q, p, n, m & !mask, true);
        self.entry(r, x)
    }
    fn read(
        &mut self,
        _: &Request<'_>,
        i: u64,
        _: u64,
        off: i64,
        len: u32,
        _: i32,
        _: Option<u64>,
        r: ReplyData,
    ) {
        if off < 0 {
            return r.error(libc::EINVAL);
        }
        let ino = self.ino(i);
        let x = (|| {
            let v = self.v.view()?;
            let bytes = v.read(ino, off as u64, len as usize)?;
            if !self.noatime && !bytes.is_empty() {
                let a = v.getattr(ino)?;
                let now = stamp(SystemTime::now());
                if self.strict
                    || (a.atime_sec, a.atime_nsec)
                        <= (a.mtime_sec, a.mtime_nsec).max((a.ctime_sec, a.ctime_nsec))
                    || now.0.saturating_sub(a.atime_sec) >= 86400
                {
                    self.v
                        .transaction(|e| e.set_times(ino, Some(now), None, None))?;
                }
            }
            Ok(bytes)
        })();
        match x {
            Ok(b) => r.data(&b),
            Err(e) => r.error(errno(e)),
        }
    }
    fn write(
        &mut self,
        _: &Request<'_>,
        i: u64,
        _: u64,
        off: i64,
        data: &[u8],
        _: u32,
        _: i32,
        _: Option<u64>,
        r: ReplyWrite,
    ) {
        let i = self.ino(i);
        if off < 0 {
            return r.error(libc::EINVAL);
        }
        let x = self.v.transaction(|e| {
            let n = e.write(i, off as u64, data)?;
            let t = Some(stamp(SystemTime::now()));
            e.set_times(i, None, t, t)?;
            Ok(n)
        });
        match x {
            Ok(n) => r.written(n as u32),
            Err(e) => r.error(errno(e)),
        }
    }
    fn unlink(&mut self, _: &Request<'_>, p: u64, n: &OsStr, r: ReplyEmpty) {
        let p = self.ino(p);
        done(r, self.v.transaction(|e| e.unlink(p, name(n)?)))
    }
    fn rmdir(&mut self, q: &Request<'_>, p: u64, n: &OsStr, r: ReplyEmpty) {
        self.unlink(q, p, n, r)
    }
    fn rename(
        &mut self,
        req: &Request<'_>,
        p: u64,
        n: &OsStr,
        to: u64,
        new: &OsStr,
        flags: u32,
        r: ReplyEmpty,
    ) {
        let whiteout = flags & libc::RENAME_WHITEOUT != 0;
        let exchange = flags == libc::RENAME_EXCHANGE;
        if !exchange && flags & !(libc::RENAME_NOREPLACE | libc::RENAME_WHITEOUT) != 0 {
            return r.error(libc::EINVAL);
        }
        if whiteout && req.uid() != 0 {
            return r.error(libc::EPERM);
        }
        let exclusive = flags & libc::RENAME_NOREPLACE != 0;
        let (p, to) = (self.ino(p), self.ino(to));
        done(
            r,
            self.v.transaction(|e| {
                let (from, dest) = (name(n)?, name(new)?);
                let child = e.view().lookup(p, from)?;
                let now = Some(stamp(SystemTime::now()));
                if exchange {
                    let second = e.view().lookup(to, dest)?;
                    e.exchange(p, from, to, dest)?;
                    e.set_times(second, None, None, now)?;
                } else if whiteout {
                    if let Some(marker) = e.rename_whiteout(p, from, to, dest, exclusive)? {
                        e.setattr(marker, None, Some(req.uid()), Some(req.gid()))?;
                        e.set_times(marker, now, now, now)?;
                    }
                } else {
                    e.rename(p, from, to, dest, exclusive)?;
                }
                e.set_times(child, None, None, now)?;
                e.set_times(p, None, now, now)?;
                if p != to {
                    e.set_times(to, None, now, now)?;
                }
                Ok(())
            }),
        )
    }
    fn symlink(&mut self, _: &Request<'_>, p: u64, n: &OsStr, target: &Path, r: ReplyEntry) {
        let p = self.ino(p);
        let x = self
            .v
            .transaction(|e| e.symlink(p, name(n)?, name(target.as_os_str())?));
        self.entry(r, x)
    }
    fn link(&mut self, _: &Request<'_>, i: u64, p: u64, n: &OsStr, r: ReplyEntry) {
        let (i, p) = (self.ino(i), self.ino(p));
        let x = self.v.transaction(|e| e.link(i, p, name(n)?));
        self.entry(r, x.map(|_| i))
    }
    fn readlink(&mut self, _: &Request<'_>, i: u64, r: ReplyData) {
        match self.v.view().and_then(|v| v.readlink(self.ino(i))) {
            Ok(s) => r.data(s.as_bytes()),
            Err(e) => r.error(errno(e)),
        }
    }
    fn readdir(&mut self, _: &Request<'_>, i: u64, _: u64, off: i64, mut r: ReplyDirectory) {
        let (parent, entries) = match self
            .v
            .view()
            .and_then(|v| v.readdir_with_parent(self.ino(i)))
        {
            Ok(x) => x,
            Err(e) => return r.error(errno(e)),
        };
        for (n, (ino, k, s)) in [
            (i, FileType::Directory, "."),
            (
                self.node(parent.unwrap_or(self.root)),
                FileType::Directory,
                "..",
            ),
        ]
        .into_iter()
        .chain(
            entries
                .iter()
                .map(|e| (self.node(e.ino), kind(e.ftype), e.name.as_str())),
        )
        .enumerate()
        .skip(off as usize)
        {
            if r.add(ino, (n + 1) as i64, k, s) {
                break;
            }
        }
        r.ok()
    }
    fn getxattr(&mut self, _: &Request<'_>, i: u64, n: &OsStr, size: u32, r: ReplyXattr) {
        xattr_data(
            r,
            size,
            self.v
                .view()
                .and_then(|v| v.getxattr(self.ino(i), xattr_name(n)?)),
        )
    }
    fn listxattr(&mut self, _: &Request<'_>, i: u64, size: u32, r: ReplyXattr) {
        let result = self
            .v
            .view()
            .and_then(|v| v.listxattr(self.ino(i)))
            .map(|names| {
                let mut out = Vec::new();
                for s in names.into_iter().filter(|n| n.starts_with("user.")) {
                    out.extend_from_slice(s.as_bytes());
                    out.push(0);
                }
                out
            });
        xattr_data(r, size, result)
    }
    fn setxattr(
        &mut self,
        _: &Request<'_>,
        i: u64,
        n: &OsStr,
        data: &[u8],
        flags: i32,
        pos: u32,
        r: ReplyEmpty,
    ) {
        if pos != 0 || !matches!(flags, 0 | libc::XATTR_CREATE | libc::XATTR_REPLACE) {
            return r.error(libc::EINVAL);
        }
        let ino = self.ino(i);
        let x = self.v.transaction(|e| {
            let name = xattr_name(n)?;
            if flags != 0 {
                match (flags, e.view().getxattr(ino, name)) {
                    (libc::XATTR_CREATE, Ok(_)) => return Err(XfsError::AlreadyExists),
                    (libc::XATTR_CREATE, Err(XfsError::NotFound)) => (),
                    (_, Err(err)) => return Err(err),
                    _ => (),
                }
            }
            e.setxattr(ino, name, data)
        });
        if x == Err(XfsError::NotFound) {
            r.error(libc::ENODATA)
        } else {
            done(r, x)
        }
    }
    fn removexattr(&mut self, _: &Request<'_>, i: u64, n: &OsStr, r: ReplyEmpty) {
        let ino = self.ino(i);
        let x = self.v.transaction(|e| e.removexattr(ino, xattr_name(n)?));
        if x == Err(XfsError::NotFound) {
            r.error(libc::ENODATA)
        } else {
            done(r, x)
        }
    }
    fn fallocate(
        &mut self,
        _: &Request<'_>,
        i: u64,
        _: u64,
        off: i64,
        len: i64,
        mode: i32,
        r: ReplyEmpty,
    ) {
        if off < 0 || len <= 0 || off.checked_add(len).is_none() {
            return r.error(libc::EINVAL);
        }
        let ino = self.ino(i);
        let keep = libc::FALLOC_FL_KEEP_SIZE;
        let punch = libc::FALLOC_FL_PUNCH_HOLE | keep;
        let (off, len) = (off as u64, len as u64);
        let x = self.v.transaction(|e| {
            if mode == punch {
                e.punch_hole(ino, off, len).map(|_| ())
            } else if mode == 0 || mode == keep {
                e.fallocate(ino, off, len, mode == keep)
            } else {
                Err(XfsError::UnsupportedVersion)
            }
        });
        done(r, x)
    }
    fn fsync(&mut self, _: &Request<'_>, i: u64, _: u64, _: bool, r: ReplyEmpty) {
        done(r, self.v.fsync(self.ino(i)))
    }
    fn fsyncdir(&mut self, _: &Request<'_>, _: u64, _: u64, _: bool, r: ReplyEmpty) {
        done(r, self.v.sync())
    }
    fn statfs(&mut self, _: &Request<'_>, _: u64, r: ReplyStatfs) {
        match self.v.view() {
            Ok(v) => {
                let s = v.statfs();
                r.statfs(
                    s.dblocks, s.fdblocks, s.fdblocks, s.icount, s.ifree, 4096, 255, 4096,
                )
            }
            Err(e) => r.error(errno(e)),
        }
    }
}
fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    assert_eq!(std::env::var("ELYSIA_XFS_LINUX_TEST").as_deref(), Ok("1"));
    assert_eq!(args.len(), 3);
    let path = Path::new(&args[0]);
    assert!(path.symlink_metadata().unwrap().is_file());
    let v = RootVolume::mount(FileBlockDevice::open(path).unwrap()).unwrap();
    let root = v.view().unwrap().superblock().rootino;
    let opts = std::env::var("ELYSIA_MOUNT_OPTS").unwrap_or_default();
    let has = |value: &str| opts.split([',', ' ']).any(|o| o == value);
    let read_only = has("ro");
    let mut flags = vec![
        MountOption::FSName(args[2].to_string_lossy().into_owned()),
        MountOption::Subtype("elysia".into()),
        MountOption::DefaultPermissions,
        MountOption::AllowOther,
        MountOption::NoSuid,
        MountOption::NoDev,
    ];
    if read_only {
        flags.push(MountOption::RO);
    }
    let mount = Mount {
        v,
        root,
        noatime: read_only || has("noatime"),
        strict: has("strictatime"),
    };
    fuser::mount2(mount, &args[1], &flags).unwrap();
}
