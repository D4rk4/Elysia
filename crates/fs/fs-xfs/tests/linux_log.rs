//! Synthetic little-endian Linux XLOG v2 records on a memory-backed XFS v5 image.
use fs_xfs::{XfsError, block_dev::MemBlockDevice, crc32c::crc32c, disk_fs::DiskXfs};

const LOG: usize = (128 + 4) * 4096;
const LSN: u64 = 1 << 32;

fn image() -> Vec<u8> {
    DiskXfs::format(MemBlockDevice::new(4096 * 256), 4096, 512, 2, 128, 32)
        .unwrap()
        .into_device()
        .into_inner()
}

fn op(body: &mut Vec<u8>, flags: u8, payload: &[u8]) {
    body.extend_from_slice(&7u32.to_be_bytes());
    body.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    body.extend_from_slice(&[if flags == 32 { 0xaa } else { 0x69 }, flags, 0, 0]);
    body.extend_from_slice(payload);
}

// Independent encoder: one 512-byte header followed by cycle-stamped sectors.
// The expected CRC is over the actual 328-byte header plus the packed payload.
fn record(img: &mut [u8], blk: usize, tail: usize, count: u32, mut body: Vec<u8>) {
    body.resize(body.len().next_multiple_of(512), 0);
    let mut h = [0u8; 512];
    h[..4].copy_from_slice(&0xfeed_babeu32.to_be_bytes());
    h[4..8].copy_from_slice(&1u32.to_be_bytes());
    h[8..12].copy_from_slice(&2u32.to_be_bytes());
    h[12..16].copy_from_slice(&(body.len() as u32).to_be_bytes());
    h[16..24].copy_from_slice(&(LSN + blk as u64).to_be_bytes());
    h[24..32].copy_from_slice(&(LSN + tail as u64).to_be_bytes());
    h[40..44].copy_from_slice(&count.to_be_bytes());
    h[300..304].copy_from_slice(&1u32.to_be_bytes());
    h[304..320].copy_from_slice(&img[32..48]);
    h[320..324].copy_from_slice(&32768u32.to_be_bytes());
    for (i, s) in body.as_chunks_mut::<512>().0.iter_mut().enumerate() {
        h[44 + 4 * i..48 + 4 * i].copy_from_slice(&s[..4]);
        s[..4].copy_from_slice(&1u32.to_be_bytes());
    }
    let crc = crc32c(&[&h[..328], &body].concat());
    h[32..36].copy_from_slice(&crc.to_le_bytes());
    let p = LOG + blk * 512;
    img[p..p + 512].copy_from_slice(&h);
    img[p + 512..p + 512 + body.len()].copy_from_slice(&body);
}

fn unmount(img: &mut [u8]) {
    let mut body = Vec::new();
    op(&mut body, 32, &[0x6e, 0x55, 0, 0, 0, 0, 0, 0]);
    record(img, 0, 0, 1, body);
}

fn txn(img: &mut [u8], commit: bool) {
    // Change sb_icount via a 128-byte XFS_LI_BUF chunk, on a fresh fs
    // where the home sector still holds the old committed value.
    let mut body = Vec::new();
    op(&mut body, 1, &[]);
    let mut th = [0u8; 16];
    th[..4].copy_from_slice(&0x5452414eu32.to_le_bytes());
    th[12..16].copy_from_slice(&1u32.to_le_bytes());
    op(&mut body, 0, &th);
    let mut fmt = [0u8; 24];
    fmt[..4].copy_from_slice(&[0x3c, 0x12, 2, 0]);
    fmt[6] = 1;
    fmt[16] = 1;
    fmt[20] = 2;
    op(&mut body, 0, &fmt);
    let mut changed = img[128..256].to_vec();
    changed[..8].copy_from_slice(&128u64.to_be_bytes());
    op(&mut body, 0, &changed);
    if commit {
        op(&mut body, 2, &[]);
    }
    record(img, 2, 2, if commit { 5 } else { 4 }, body);
}

#[test]
fn matching_uuid_alone_is_not_a_clean_unmount() {
    let mut img = image();
    unmount(&mut img);
    img[LOG + 4..LOG + 44].fill(0);
    assert!(DiskXfs::mount(MemBlockDevice::from_vec(img)).is_err());
}

#[test]
fn native_log_cannot_be_overwritten_by_private_frames() {
    let mut img = image();
    unmount(&mut img);
    let mut fs = DiskXfs::mount(MemBlockDevice::from_vec(img.clone())).unwrap();
    assert!(fs.is_read_only());
    assert_eq!(
        fs.create(fs.superblock().rootino, "no", 0o600),
        Err(XfsError::UnsupportedVersion)
    );
    fs.fsync().unwrap();
    assert_eq!(fs.device().as_slice(), img);
    assert_eq!(fs.device().flush_count(), 0);
}

#[test]
fn replay_committed_only_before_decoding_metadata() {
    for committed in [false, true] {
        let mut img = image();
        unmount(&mut img);
        txn(&mut img, committed);
        let fs = DiskXfs::mount(MemBlockDevice::from_vec(img.clone())).unwrap();
        assert_eq!(fs.superblock().icount, if committed { 128 } else { 64 });
        assert!(fs.is_read_only());
        assert_eq!(fs.into_device().into_inner(), img);
    }
}

fn populate<D: fs_xfs::block_dev::XfsBlockDevice>(dev: D) -> Result<D, XfsError> {
    DiskXfs::populate_classic_image(dev, |fs| {
        let root = fs.superblock().rootino;
        let dir = fs.mkdir(root, "home", 0o755)?;
        let f = fs.create(dir, "sample", 0o644)?;
        fs.write(f, 0, b"XFSB is file data")?;
        fs.setxattr(f, "user.name", b"example", true, false)?;
        Ok(())
    })
}
#[test]
fn classic_population_remount_and_replay() {
    let mut img = image();
    unmount(&mut img);
    let dev = populate(MemBlockDevice::from_vec(img)).unwrap();
    let fs = DiskXfs::mount(dev).unwrap();
    assert!(fs.is_read_only());
    assert_eq!(fs.replayed_sectors(), 0);
    let dir = fs.lookup(fs.superblock().rootino, "home").unwrap();
    let f = fs.lookup(dir, "sample").unwrap();
    assert_eq!(fs.read(f, 0, 20).unwrap(), b"XFSB is file data");
    assert_eq!(fs.getxattr(f, "user.name").unwrap(), b"example");
    fs.fsck_invariants().unwrap();
}

use fs_xfs::block_dev::XfsBlockDevice;

struct Trace {
    dev: MemBlockDevice,
    writes: Vec<(u64, Vec<u8>)>,
    barriers: Vec<usize>,
}
impl XfsBlockDevice for &mut Trace {
    fn size_bytes(&self) -> u64 {
        self.dev.size_bytes()
    }
    fn read_bytes(&self, off: u64, buf: &mut [u8]) -> Result<(), XfsError> {
        self.dev.read_bytes(off, buf)
    }
    fn write_bytes(&mut self, off: u64, buf: &[u8]) -> Result<(), XfsError> {
        self.dev.write_bytes(off, buf)?;
        self.writes.push((off, buf.to_vec()));
        Ok(())
    }
    fn flush(&mut self) -> Result<(), XfsError> {
        self.barriers.push(self.writes.len());
        Ok(())
    }
}

fn trace() -> Trace {
    let mut img = image();
    unmount(&mut img);
    Trace {
        dev: MemBlockDevice::from_vec(img),
        writes: Vec::new(),
        barriers: Vec::new(),
    }
}
fn verify_cut(img: Vec<u8>, committed: bool) {
    let fs = DiskXfs::mount(MemBlockDevice::from_vec(img.clone())).unwrap();
    let dir = fs.lookup(fs.superblock().rootino, "home");
    if committed {
        let f = fs.lookup(dir.unwrap(), "sample").unwrap();
        assert_eq!(fs.read(f, 0, 20).unwrap(), b"XFSB is file data");
        assert_eq!(fs.getxattr(f, "user.name").unwrap(), b"example");
    } else {
        assert_eq!(dir, Err(XfsError::NotFound));
    }
    fs.fsck_invariants().unwrap();
    assert_eq!(fs.into_device().into_inner(), img);
}
#[test]
fn crash_at_each_write_boundary_including_commit_and_unmount() {
    let mut t = trace();
    let mut img = t.dev.as_slice().to_vec();
    populate(&mut t).unwrap();
    let [data, log, commit, home, unmount]: [usize; 5] = t.barriers.try_into().unwrap();
    assert!(data > 0 && data < log && log + 1 == commit && commit < home && home + 1 == unmount);
    for (i, (off, bytes)) in t.writes.iter().enumerate() {
        let p = *off as usize;
        if (data..commit).contains(&i) || i == home {
            assert_eq!(bytes[..4], 0xfeed_babeu32.to_be_bytes());
            assert!(p >= LOG + 1024 && p + bytes.len() <= LOG + 32 * 4096);
        } else {
            assert!(p + bytes.len() <= LOG || p >= LOG + 32 * 4096);
        }
        verify_cut(img.clone(), i >= commit);
        img[p..p + bytes.len()].copy_from_slice(bytes);
    }
    verify_cut(img, true);
}
#[test]
fn abort_and_dirty_retry_submit_nothing() {
    let mut t = trace();
    assert!(
        DiskXfs::populate_classic_image(&mut t, |fs| {
            fs.create(fs.superblock().rootino, "discard", 0o600)?;
            Err(XfsError::NoSpace)
        })
        .is_err()
    );
    assert!(t.writes.is_empty() && t.barriers.is_empty());
    let mut img = t.dev.into_inner();
    txn(&mut img, true);
    t.dev = MemBlockDevice::from_vec(img);
    assert!(populate(&mut t).is_err());
    assert!(t.writes.is_empty() && t.barriers.is_empty());
}
#[test]
fn pending_private_frames_must_not_disappear() {
    let fs = DiskXfs::mount(MemBlockDevice::from_vec(image())).unwrap();
    let mut dev = fs.into_device();
    let mut ring = fs_xfs::xlog::XlogRing::new(
        LOG as u64,
        32 * 4096,
        dev.as_slice()[32..48].try_into().unwrap(),
    )
    .unwrap();
    ring.append_commit(&mut dev, 64, b"create").unwrap();
    assert!(matches!(
        DiskXfs::mount(dev),
        Err(XfsError::InvalidLogRecord)
    ));
}

#[test]
fn erased_head_does_not_hide_a_later_commit() {
    let mut img = image();
    txn(&mut img, true);
    assert!(matches!(
        DiskXfs::mount(MemBlockDevice::from_vec(img)),
        Err(XfsError::InvalidLogRecord)
    ));
}

#[test]
fn builder_error_cannot_be_silently_discarded() {
    let mut t = trace();
    let result = DiskXfs::populate_classic_image(&mut t, |fs| {
        let root = fs.superblock().rootino;
        fs.create(root, "entry", 0o644)?;
        let _ = fs.create(root, "entry", 0o644);
        Ok(())
    });
    assert!(result.is_err());
    assert!(t.writes.is_empty() && t.barriers.is_empty());
}

#[test]
fn torn_commit_does_not_publish_staged_metadata() {
    let mut t = trace();
    let mut img = t.dev.as_slice().to_vec();
    populate(&mut t).unwrap();
    let commit = t.barriers[2] - 1;
    for (off, bytes) in &t.writes[..=commit] {
        let p = *off as usize;
        img[p..p + bytes.len()].copy_from_slice(bytes);
    }
    img[t.writes[commit].0 as usize + 512 + 31] ^= 1;
    verify_cut(img, false);
}

use fs_xfs::disk_fs::RootVolume;
#[test]
fn rootfs_wrap_and_reopen() {
    let mut t = trace();
    let mut v = RootVolume::mount(&mut t).unwrap();
    let root = v.view().unwrap().superblock().rootino;
    let ino = v
        .transaction(|e| {
            let i = e.create(root, "state", 0o600)?;
            e.write(i, 0, b"abcdef")?;
            Ok(i)
        })
        .unwrap();
    for n in 0..32u8 {
        v.transaction(|e| {
            e.write(ino, 2, &[n])?;
            Ok(())
        })
        .unwrap();
        assert_eq!(v.view().unwrap().read(ino, 2, 1).unwrap(), [n]);
    }
    v.fsync(ino).unwrap();
    let t = v.unmount().unwrap();
    assert!(
        t.writes
            .iter()
            .filter(|(off, _)| *off == LOG as u64)
            .count()
            > 2
    );
    let fs = DiskXfs::mount(t).unwrap();
    assert_eq!(fs.read(ino, 0, 6).unwrap(), b"ab\x1fdef");
    fs.fsck_invariants().unwrap();
}

#[test]
fn rootfs_aborted_changes_do_not_leak() {
    let mut t = trace();
    let mut v = RootVolume::mount(&mut t).unwrap();
    let root = v.view().unwrap().superblock().rootino;
    let before = v.view().unwrap().statfs();
    assert_eq!(
        v.transaction(|e| {
            e.create(root, "bad", 0o644)?;
            let _ = e.create(root, "bad", 0o600);
            Ok(())
        }),
        Err(XfsError::AlreadyExists)
    );
    assert_eq!(v.view().unwrap().statfs(), before);
    assert_eq!(
        v.view().unwrap().lookup(root, "bad"),
        Err(XfsError::NotFound)
    );
    assert!(v.unmount().unwrap().writes.is_empty());
}

#[test]
fn rootfs_every_write_boundary_overwrite_and_recover_twice() {
    let mut t = trace();
    let mut v = RootVolume::mount(&mut t).unwrap();
    let root = v.view().unwrap().superblock().rootino;
    let ino = v
        .transaction(|e| {
            let i = e.create(root, "a", 0o600)?;
            e.write(i, 0, b"before")?;
            Ok(i)
        })
        .unwrap();
    let t = v.unmount().unwrap();
    let mut image = t.dev.as_slice().to_vec();
    t.writes.clear();
    t.barriers.clear();
    let mut v = RootVolume::mount(&mut *t).unwrap();
    v.transaction(|e| {
        e.write(ino, 0, b"after!")?;
        e.rename(root, "a", root, "b", false)
    })
    .unwrap();
    let t = v.unmount().unwrap();
    let commit = t.barriers[3];
    for i in 0..=t.writes.len() {
        let mut d = MemBlockDevice::from_vec(image.clone());
        for _ in 0..2 {
            let recovered = RootVolume::mount(d).unwrap();
            let fs = recovered.view().unwrap();
            let (name, expected) = if i < commit {
                ("a", b"before")
            } else {
                ("b", b"after!")
            };
            assert_eq!(fs.lookup(root, name), Ok(ino));
            assert_eq!(fs.read(ino, 0, 6).unwrap(), expected);
            d = recovered.unmount().unwrap();
        }
        if let Some((off, data)) = t.writes.get(i) {
            let start = *off as usize;
            image[start..start + data.len()].copy_from_slice(data);
        }
    }
}

#[test]
fn rootfs_inode_growth_and_names() {
    let mut t = trace();
    let mut v = RootVolume::mount(&mut t).unwrap();
    let root = v.view().unwrap().superblock().rootino;
    for i in 0..8 {
        v.transaction(|e| {
            for n in 0..10 {
                e.create(root, &format!("file-{i}-{n}"), 0o644)?;
            }
            Ok(())
        })
        .unwrap();
    }
    v.transaction(|e| {
        e.unlink(root, "file-1-2")?;
        e.rename(root, "file-7-9", root, "file-2-2", false)
    })
    .unwrap();
    let fs = DiskXfs::mount(v.unmount().unwrap()).unwrap();
    assert_eq!(fs.readdir(root).unwrap().len(), 78);
    fs.fsck_invariants().unwrap();
}

#[test]
fn rootfs_node_directory_lookup_remount() {
    let mut t = trace();
    let mut larger = DiskXfs::format(MemBlockDevice::new(4096 * 256), 4096, 512, 2, 128, 64)
        .unwrap()
        .into_device()
        .into_inner();
    unmount(&mut larger);
    t.dev = MemBlockDevice::from_vec(larger);
    let mut v = RootVolume::mount(&mut t).unwrap();
    let root = v.view().unwrap().superblock().rootino;
    for k in 0..52 {
        v.transaction(|e| {
            for i in 0..10 {
                e.create(root, &format!("entry-{}", k * 10 + i), 0o600)?;
            }
            Ok(())
        })
        .unwrap_or_else(|e| panic!("batch {k}: {e:?}"));
    }
    let fs = DiskXfs::mount(v.unmount().unwrap()).unwrap();
    assert_eq!(fs.readdir(root).unwrap().len(), 520);
    assert!(fs.lookup(root, "entry-519").is_ok());
    fs.fsck_invariants().unwrap();
}

#[test]
fn rootfs_bmbt_promotion_shrink_and_reclaim() {
    let mut t = trace();
    let mut v = RootVolume::mount(&mut t).unwrap();
    let root = v.view().unwrap().superblock().rootino;
    let ino = v
        .transaction(|e| e.create(root, "fragmented", 0o644))
        .unwrap();
    let before = v.view().unwrap().statfs().fdblocks;
    v.transaction(|e| {
        for i in 0..30 {
            e.write(ino, i * 8192, &[i as u8])?;
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(v.view().unwrap().getattr(ino).unwrap().nblocks, 31);
    let mut v = RootVolume::mount(v.unmount().unwrap()).unwrap();
    assert_eq!(v.view().unwrap().read(ino, 29 * 8192, 1).unwrap(), [29]);
    v.transaction(|e| e.truncate(ino, 0)).unwrap();
    assert_eq!(v.view().unwrap().statfs().fdblocks, before);
}

#[test]
fn rootfs_alloc_tree_split_reclaim_and_full_device() {
    let mut image = DiskXfs::format(
        MemBlockDevice::new(4096 * 2 * 2048),
        4096,
        512,
        2,
        2048,
        128,
    )
    .unwrap()
    .into_device()
    .into_inner();
    let mut head = trace();
    let base = (2048 + 4) * 4096;
    image[base..base + 1024].copy_from_slice(&head.dev.as_slice()[LOG..LOG + 1024]);
    head.dev = MemBlockDevice::from_vec(image);
    let mut v = RootVolume::mount(&mut head).unwrap();
    let root = v.view().unwrap().superblock().rootino;
    let before = v.view().unwrap().statfs().fdblocks;
    let ino = v
        .transaction(|e| {
            let i = e.create(root, "many", 0o600)?;
            e.fallocate(i, 0, 1100 * 4096, false)?;
            for n in 0..540 {
                e.punch_hole(i, n * 8192, 4096)?;
            }
            Ok(i)
        })
        .unwrap();
    let mut v = RootVolume::mount(v.unmount().unwrap()).unwrap();
    let st = v.view().unwrap().statfs();
    assert_eq!(
        v.transaction(|e| e.fallocate(ino, 0, 8192 * 4096, false)),
        Err(XfsError::NoSpace)
    );
    assert_eq!(st, v.view().unwrap().statfs());
    v.transaction(|e| e.unlink(root, "many")).unwrap();
    assert_eq!(v.view().unwrap().statfs().fdblocks, before);
    DiskXfs::mount(v.unmount().unwrap())
        .unwrap()
        .fsck_invariants()
        .unwrap();
}

#[cfg(feature = "std")]
#[test]
fn rootfs_concurrent_readers_cache_invalidation() {
    use fs_xfs::block_dev::CachedDevice;
    use std::sync::RwLock;
    let mut v = RootVolume::mount(CachedDevice::new(trace().dev, 4).unwrap()).unwrap();
    let root = v.view().unwrap().superblock().rootino;
    let ino = v
        .transaction(|e| {
            let i = e.create(root, "state", 0o600)?;
            e.write(i, 0, &[1; 7000])?;
            Ok(i)
        })
        .unwrap();
    let shared = RwLock::new(v);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                for _ in 0..20 {
                    let lock = shared.read().unwrap();
                    let bytes = lock.view().unwrap().read(ino, 0, 7000).unwrap();
                    assert!(bytes == [1; 7000] || bytes == [2; 7000]);
                }
            });
        }
        shared
            .write()
            .unwrap()
            .transaction(|e| e.write(ino, 0, &[2; 7000]))
            .unwrap();
    });
    let device = shared.into_inner().unwrap().unmount().unwrap().into_inner();
    assert_eq!(
        DiskXfs::mount(device).unwrap().read(ino, 0, 7000).unwrap(),
        [2; 7000]
    );
}

#[test]
fn rootfs_shutdown_after_ambiguous_flush() {
    struct Failed {
        disk: MemBlockDevice,
        barriers: u32,
    }
    impl XfsBlockDevice for &mut Failed {
        fn size_bytes(&self) -> u64 {
            self.disk.size_bytes()
        }
        fn read_bytes(&self, off: u64, out: &mut [u8]) -> Result<(), XfsError> {
            self.disk.read_bytes(off, out)
        }
        fn write_bytes(&mut self, off: u64, b: &[u8]) -> Result<(), XfsError> {
            self.disk.write_bytes(off, b)
        }
        fn flush(&mut self) -> Result<(), XfsError> {
            self.barriers += 1;
            if self.barriers == 4 {
                return Err(XfsError::InvalidLogRecord);
            }
            Ok(())
        }
    }
    let mut dev = Failed {
        disk: trace().dev,
        barriers: 0,
    };
    let mut v = RootVolume::mount(&mut dev).unwrap();
    let root = v.view().unwrap().superblock().rootino;
    assert!(v.transaction(|e| e.create(root, "saved", 0o600)).is_err());
    assert!(v.is_shutdown());
    assert!(v.sync().is_err() && v.view().is_err());
    let v = RootVolume::mount(dev.disk).unwrap();
    assert!(v.view().unwrap().lookup(root, "saved").is_ok());
}

#[test]
fn rootfs_last_close_and_interrupted_unlink() {
    let mut t = trace();
    let mut v = RootVolume::mount(&mut t).unwrap();
    let root = v.view().unwrap().superblock().rootino;
    let before = v.view().unwrap().statfs().fdblocks;
    let ino = v
        .transaction(|e| {
            let i = e.create(root, "gone", 0o600)?;
            e.write(i, 0, b"keep")?;
            Ok(i)
        })
        .unwrap();
    v.pin(ino).unwrap();
    v.pin(ino).unwrap();
    v.transaction(|e| e.unlink(root, "gone")).unwrap();
    v.close(ino).unwrap();
    v.transaction(|e| e.write(ino, 4, b"!")).unwrap();
    assert_eq!(v.view().unwrap().read(ino, 0, 9).unwrap(), b"keep!");
    assert_eq!(
        v.view().unwrap().lookup(root, "gone"),
        Err(XfsError::NotFound)
    );
    let crashed = v.view().unwrap().device().dev.clone();
    v.close(ino).unwrap();
    assert_eq!(v.view().unwrap().statfs().fdblocks, before);
    let fs = RootVolume::mount(crashed).unwrap();
    assert_eq!(fs.view().unwrap().statfs().fdblocks, before);
    fs.view().unwrap().fsck_invariants().unwrap();
}

#[test]
fn rootfs_remote_attrs_reclaim() {
    let mut t = trace();
    let mut v = RootVolume::mount(&mut t).unwrap();
    let root = v.view().unwrap().superblock().rootino;
    let before = v.view().unwrap().statfs().fdblocks;
    let ino = v
        .transaction(|e| {
            let i = e.create(root, "large", 0o600)?;
            e.setxattr(i, "user.medium", &[2; 1024])?;
            e.setxattr(i, "user.large", &[3; 65536])?;
            e.write(i, 0, b"test")?;
            Ok(i)
        })
        .unwrap();
    let mut v = RootVolume::mount(v.unmount().unwrap()).unwrap();
    assert_eq!(
        v.view().unwrap().getxattr(ino, "user.medium").unwrap(),
        [2; 1024]
    );
    assert_eq!(
        v.view().unwrap().getxattr(ino, "user.large").unwrap(),
        [3; 65536]
    );
    v.transaction(|e| e.removexattr(ino, "user.large")).unwrap();
    v.transaction(|e| e.unlink(root, "large")).unwrap();
    assert_eq!(v.view().unwrap().statfs().fdblocks, before);
}

#[test]
fn external_log_is_separate_and_required() {
    use fs_xfs::{block_dev::DeviceSet, crc32c::xfs_write_crc};
    let mut image = trace().dev.into_inner();
    let log = MemBlockDevice::from_vec(image[LOG..LOG + 32 * 4096].to_vec());
    image[LOG..LOG + 32 * 4096].fill(0);
    for o in [0, 128 * 4096] {
        image[o + 48..o + 56].fill(0);
        xfs_write_crc(&mut image[o..o + 512], 224);
    }
    let data = MemBlockDevice::from_vec(image);
    assert!(DiskXfs::mount(data.clone()).is_err());
    let mut v = RootVolume::mount(DeviceSet {
        data,
        log: Some(log),
        realtime: None,
    })
    .unwrap();
    let r = v.view().unwrap().superblock().rootino;
    v.transaction(|e| e.create(r, "external", 0o600)).unwrap();
    let both = v.unmount().unwrap();
    assert!(
        both.log.as_ref().unwrap().as_slice()[1024..]
            .iter()
            .any(|b| *b != 0)
    );
    assert!(
        both.data.as_slice()[LOG..LOG + 32 * 4096]
            .iter()
            .all(|b| *b == 0)
    );
    assert!(DiskXfs::mount(both).unwrap().lookup(r, "external").is_ok());
}

#[test]
fn rootfs_online_growth_and_counter_repair() {
    use fs_xfs::crc32c::xfs_write_crc;
    let mut image = trace().dev.into_inner();
    image.resize(3 * 128 * 4096, 0);
    let mut v = RootVolume::mount(MemBlockDevice::from_vec(image)).unwrap();
    let before = v.view().unwrap().statfs().fdblocks;
    assert_eq!(v.grow(512), Err(XfsError::InvalidGeometry));
    v.grow(384).unwrap();
    let mut image = v.unmount().unwrap().into_inner();
    image[144..152].fill(0);
    xfs_write_crc(&mut image[..512], 224);
    assert!(RootVolume::mount(MemBlockDevice::from_vec(image.clone())).is_err());
    let dev = RootVolume::repair_counters(MemBlockDevice::from_vec(image)).unwrap();
    let v = RootVolume::mount(dev).unwrap();
    assert_eq!(v.view().unwrap().statfs().fdblocks, before + 124);
    assert_eq!(v.view().unwrap().statfs().agcount, 3);
}

#[test]
fn lazy_read_only_mount_skips_unused_allocation_trees() {
    let mut image = populate(trace().dev).unwrap().into_inner();
    image[128 * 4096 + 4096 + 100] ^= 1;
    assert!(DiskXfs::mount(MemBlockDevice::from_vec(image.clone())).is_err());
    let mut lazy = DiskXfs::mount_lazy(MemBlockDevice::from_vec(image)).unwrap();
    let r = lazy.superblock().rootino;
    let d = lazy.lookup(r, "home").unwrap();
    assert_eq!(
        lazy.read(lazy.lookup(d, "sample").unwrap(), 0, 17).unwrap(),
        b"XFSB is file data"
    );
    assert!(lazy.fsck_invariants().is_err() && lazy.create(d, "bad", 0o600).is_err());
}

fn with_free_intent(owned: bool) -> Vec<u8> {
    use fs_xfs::{crc32c::xfs_write_crc, extent::Extent};
    let d = DiskXfs::populate_classic_image(trace().dev, |e| {
        let i = e.create(e.superblock().rootino, "file", 0o600)?;
        e.write(i, 0, b"x")?;
        Ok(())
    })
    .unwrap();
    let fs = DiskXfs::mount(d).unwrap();
    let i = fs.lookup(fs.superblock().rootino, "file").unwrap();
    let mut image = fs.into_device().into_inner();
    let at = i as usize * 512;
    let inode = &mut image[at..at + 512];
    let extent = Extent::decode(inode[176..192].try_into().unwrap()).unwrap();
    if !owned {
        inode[56..72].fill(0);
        inode[76..80].fill(0);
        inode[176..192].fill(0);
        xfs_write_crc(inode, 100);
    }
    image[LOG..LOG + 32 * 4096].fill(0);
    unmount(&mut image);
    let mut body = Vec::new();
    op(&mut body, 1, &[]);
    let mut th = [0; 16];
    th[..4].copy_from_slice(&0x5452414eu32.to_le_bytes());
    th[12] = 1;
    op(&mut body, 0, &th);
    let mut efi = [0; 32];
    efi[..8].copy_from_slice(&[0x36, 0x12, 1, 0, 1, 0, 0, 0]);
    efi[8] = 42;
    efi[16..24].copy_from_slice(&extent.start_block.to_le_bytes());
    efi[24] = 1;
    op(&mut body, 0, &efi);
    op(&mut body, 2, &[]);
    record(&mut image, 2, 2, 4, body);
    image
}

#[test]
fn rootfs_deferred_free_is_durable_and_idempotent() {
    let mut t = trace();
    let mut image = with_free_intent(false);
    t.dev = MemBlockDevice::from_vec(image.clone());
    let before = DiskXfs::mount(t.dev.clone()).unwrap().statfs().fdblocks;
    let v = RootVolume::mount(&mut t).unwrap();
    assert_eq!(v.view().unwrap().statfs().fdblocks, before + 1);
    let t = v.unmount().unwrap();
    for (off, bytes) in &t.writes {
        let at = *off as usize;
        image[at..at + bytes.len()].copy_from_slice(bytes);
        let v = RootVolume::mount(MemBlockDevice::from_vec(image.clone())).unwrap();
        assert_eq!(v.view().unwrap().statfs().fdblocks, before + 1);
    }
    let mut t = trace();
    t.dev = MemBlockDevice::from_vec(with_free_intent(true));
    assert!(RootVolume::mount(&mut t).is_err());
    assert!(t.writes.is_empty());
}

#[test]
fn rootfs_link_rename_delete_and_set_times() {
    let mut v = RootVolume::mount(trace().dev).unwrap();
    let r = v.view().unwrap().superblock().rootino;
    let (a, d) = v
        .transaction(|edit| {
            let d = edit.mkdir(r, "bin", 0o755)?;
            let a = edit.create(r, "tool", 0o755)?;
            edit.link(a, d, "alias")?;
            edit.set_times(a, Some((-2, 1)), Some((1000, 123)), None)?;
            edit.write(a, 0, b"busy")?;
            edit.rename(r, "tool", d, "alias", false)?;
            Ok((a, d))
        })
        .unwrap();
    assert_eq!(v.view().unwrap().getattr(a).unwrap().nlink, 2);
    assert_eq!(
        v.transaction(|e| e.link(d, r, "bad")),
        Err(XfsError::InvalidFileType)
    );
    assert_eq!(
        v.transaction(|e| e.set_times(a, Some((5, 1_000_000_000)), None, None)),
        Err(XfsError::InvalidGeometry)
    );
    assert_eq!(
        v.transaction(|e| e.set_times(a, None, Some((i64::MAX, 0)), None)),
        Err(XfsError::Overflow)
    );
    v.transaction(|e| e.unlink(r, "tool")).unwrap();
    let fs = DiskXfs::mount(v.unmount().unwrap()).unwrap();
    let ino = fs.lookup(d, "alias").unwrap();
    let attr = fs.getattr(ino).unwrap();
    assert_eq!(
        (attr.ino, attr.nlink, attr.atime_sec, attr.mtime_sec),
        (a, 1, -2, 1000)
    );
    assert_eq!(
        (attr.atime_nsec, attr.mtime_nsec, attr.ctime_nsec),
        (1, 123, 0)
    );
    assert_eq!(fs.read(ino, 0, 9).unwrap(), b"busy");
}

#[test]
fn rootfs_short_torn_tail_can_resume_writing() {
    let mut t = trace();
    let original = t.dev.as_slice().to_vec();
    populate(&mut t).unwrap();
    for cut in [t.barriers[2] - 1, t.barriers[4] - 1] {
        let mut raw = original.clone();
        for (off, data) in &t.writes[..=cut] {
            let start = *off as usize;
            raw[start..start + data.len()].copy_from_slice(data);
        }
        raw[t.writes[cut].0 as usize + 512 + 31] ^= 1;
        let mut v = RootVolume::mount(MemBlockDevice::from_vec(raw)).unwrap();
        let r = v.view().unwrap().superblock().rootino;
        assert_eq!(
            v.view().unwrap().lookup(r, "home").is_ok(),
            cut == t.barriers[4] - 1
        );
        v.transaction(|e| e.create(r, "resume", 0o644)).unwrap();
        let fs = DiskXfs::mount(v.unmount().unwrap()).unwrap();
        assert!(fs.lookup(r, "resume").is_ok());
        assert_eq!(fs.lookup(r, "home").is_ok(), cut == t.barriers[4] - 1);
    }
}
#[test]
fn offline_secondary_repair_refuses_mismatched_uuid() {
    let mut image = trace().dev.into_inner();
    let second = 128 * 4096;
    image[second + 224] ^= 1;
    assert!(RootVolume::mount(MemBlockDevice::from_vec(image.clone())).is_err());
    let fixed = RootVolume::repair_counters(MemBlockDevice::from_vec(image.clone())).unwrap();
    RootVolume::mount(fixed).unwrap().unmount().unwrap();
    image[second + 32] ^= 1;
    let mut t = trace();
    t.dev = MemBlockDevice::from_vec(image);
    assert!(RootVolume::repair_counters(&mut t).is_err());
    assert!(t.writes.is_empty());
}

#[test]
fn sparse_clusters_are_reclaimable_and_holes_are_never_allocated() {
    use fs_xfs::crc32c::xfs_write_crc;
    let mut image = trace().dev.into_inner();
    for ag in [0, 128 * 4096] {
        let sb = &mut image[ag..ag + 512];
        sb[219] |= 2;
        sb[228..232].copy_from_slice(&4u32.to_be_bytes());
        xfs_write_crc(sb, 224);
    }
    let inobt = &mut image[3 * 4096..4 * 4096];
    inobt[62] = 64;
    xfs_write_crc(inobt, 52);
    let mut v = RootVolume::mount(MemBlockDevice::from_vec(image)).unwrap();
    let r = v.view().unwrap().superblock().rootino;
    assert_eq!(v.trim_inode_clusters(), Ok(1));
    assert_eq!(v.trim_inode_clusters(), Ok(0));
    assert_eq!(v.view().unwrap().statfs().ifree, 31);
    let mut v = RootVolume::mount(v.unmount().unwrap()).unwrap();
    for group in 0..4 {
        v.transaction(|e| {
            for n in 0..10 {
                let i = e.create(r, &format!("f{group}-{n}"), 0o600)?;
                assert!(!(96..128).contains(&i));
            }
            Ok(())
        })
        .unwrap();
    }
    let fs = RootVolume::mount(v.unmount().unwrap()).unwrap();
    assert_eq!(fs.view().unwrap().readdir(r).unwrap().len(), 40);
    assert_eq!(fs.view().unwrap().statfs().icount, 96);
}

#[test]
fn metadata_only_edit_skips_unrelated_allocation_groups() {
    use std::cell::Cell;
    struct Probe(MemBlockDevice, Cell<u64>);
    impl XfsBlockDevice for Probe {
        fn size_bytes(&self) -> u64 {
            self.0.size_bytes()
        }
        fn read_bytes(&self, off: u64, buf: &mut [u8]) -> Result<(), XfsError> {
            if off >= 128 * 4096 && !(LOG as u64..LOG as u64 + 32 * 4096).contains(&off) {
                self.1.set(self.1.get() + 1);
            }
            self.0.read_bytes(off, buf)
        }
        fn write_bytes(&mut self, off: u64, buf: &[u8]) -> Result<(), XfsError> {
            if off >= 128 * 4096 && !(LOG as u64..LOG as u64 + 32 * 4096).contains(&off) {
                self.1.set(self.1.get() + 1);
            }
            self.0.write_bytes(off, buf)
        }
        fn flush(&mut self) -> Result<(), XfsError> {
            Ok(())
        }
    }
    let mut v = RootVolume::mount(Probe(trace().dev, Cell::new(0))).unwrap();
    let r = v.view().unwrap().superblock().rootino;
    v.view().unwrap().device().1.set(0);
    let ino = v.transaction(|e| e.create(r, "new", 0o600)).unwrap();
    v.transaction(|e| e.setattr(ino, Some(0o644), None, None))
        .unwrap();
    assert_eq!(v.view().unwrap().device().1.get(), 0);
    let fs = DiskXfs::mount(v.unmount().unwrap()).unwrap();
    assert_eq!(fs.getattr(ino).unwrap().mode & 0o777, 0o644);
    fs.fsck_invariants().unwrap();
}

#[test]
fn atomic_large_write_survives_remount() {
    let mut image = DiskXfs::format(
        MemBlockDevice::new(4096 * 2 * 4096),
        4096,
        512,
        2,
        4096,
        128,
    )
    .unwrap()
    .into_device()
    .into_inner();
    let log = (4096 + 4) * 4096;
    image[log..log + 1024].copy_from_slice(&trace().dev.as_slice()[LOG..LOG + 1024]);
    let mut v = RootVolume::mount(MemBlockDevice::from_vec(image)).unwrap();
    let r = v.view().unwrap().superblock().rootino;
    let payload = vec![0xb7; 17 * 1024 * 1024 + 53];
    let ino = v
        .transaction(|e| {
            let i = e.create(r, "large", 0o600)?;
            e.write(i, 0, &payload)?;
            Ok(i)
        })
        .unwrap();
    let fs = DiskXfs::mount(v.unmount().unwrap()).unwrap();
    fs.fsck_invariants().unwrap();
    assert_eq!(fs.read(ino, 0, payload.len()).unwrap(), payload);
}

#[test]
fn mkfs_in_progress_root_placeholder_is_secondary_only() {
    use fs_xfs::crc32c::xfs_write_crc;
    for (at, flag, ok) in [(128 * 4096, 1, true), (128 * 4096, 0, false), (0, 1, false)] {
        let mut img = trace().dev.into_inner();
        let sb = &mut img[at..at + 512];
        sb[126] = flag;
        sb[56..64].fill(0xff);
        xfs_write_crc(sb, 224);
        assert_eq!(RootVolume::mount(MemBlockDevice::from_vec(img)).is_ok(), ok);
    }
}

#[test]
fn transaction_group_rejects_bad_member_without_io() {
    use fs_xfs::disk_fs::WriteBatch;
    let mut t = trace();
    let mut v = RootVolume::mount(&mut t).unwrap();
    let r = v.view().unwrap().superblock().rootino;
    let mut group = WriteBatch::default();
    group.write(r, 0, b"cannot write to directory".to_vec());
    assert!(group.commit(&mut v).is_err());
    assert!(v.unmount().unwrap().writes.is_empty());
}

#[cfg(feature = "std")]
#[test]
fn concurrent_producers_and_shutdown_drain_committed_groups() {
    use fs_xfs::disk_fs::{WriteBatch, WriteQueue};
    let mut v = RootVolume::mount(trace().dev).unwrap();
    let r = v.view().unwrap().superblock().rootino;
    let ino = v.transaction(|e| e.create(r, "shared", 0o644)).unwrap();
    let q = WriteQueue::start(v, 8).unwrap();
    let send = q.sender();
    let mut bad = WriteBatch::default();
    bad.write(ino, 0, vec![42; 128]);
    bad.write(r, 0, vec![0]);
    assert!(send.submit(bad).unwrap().wait().is_err());
    let tickets: Vec<_> = (0..6u8)
        .map(|id| {
            let w = send.clone();
            std::thread::spawn(move || {
                let mut b = WriteBatch::default();
                b.write(ino, u64::from(id) * 8, vec![id; 4]);
                b.write(ino, u64::from(id) * 8 + 4, vec![id + 1; 4]);
                w.submit(b).unwrap()
            })
        })
        .collect();
    let mut tickets: Vec<_> = tickets.into_iter().map(|t| t.join().unwrap()).collect();
    let mut fence = send.submit(WriteBatch::default()).unwrap();
    let first = tickets.pop().unwrap();
    assert_eq!(first.wait().unwrap(), 8);
    let device = q.shutdown().unwrap();
    assert_eq!(fence.try_wait().unwrap(), Some(0));
    assert!(send.submit(WriteBatch::default()).is_err());
    for ticket in tickets {
        assert_eq!(ticket.wait().unwrap(), 8);
    }
    let v = RootVolume::mount(device).unwrap();
    let want: Vec<u8> = (0..6)
        .flat_map(|i| [i, i, i, i, i + 1, i + 1, i + 1, i + 1])
        .collect();
    assert_eq!(v.view().unwrap().read(ino, 0, 256).unwrap(), want);
    v.view().unwrap().fsck_invariants().unwrap();
}

#[test]
fn offline_rebuilds_bad_cntbt_only_with_proven_identity() {
    use fs_xfs::crc32c::xfs_write_crc;
    let at = 2 * 4096;
    let mut broken = trace().dev.into_inner();
    broken[at + 59] ^= 1;
    assert!(RootVolume::mount(MemBlockDevice::from_vec(broken.clone())).is_err());
    let rebuilt = RootVolume::repair_counters(MemBlockDevice::from_vec(broken.clone())).unwrap();
    let mut v = RootVolume::mount(rebuilt).unwrap();
    let r = v.view().unwrap().superblock().rootino;
    v.transaction(|e| e.create(r, "ok", 0o600)).unwrap();
    v.view().unwrap().fsck_invariants().unwrap();
    for field in [0, 4, 8, 16, 32, 48, 59] {
        let mut bad = broken.clone();
        if field == 59 {
            // A valid but conflicting tree needs an offline expert decision.
            xfs_write_crc(&mut bad[at..at + 4096], 52);
        } else {
            bad[at + field] ^= 1;
        }
        let mut t = trace();
        t.dev = MemBlockDevice::from_vec(bad);
        assert!(RootVolume::repair_counters(&mut t).is_err());
        assert!(t.writes.is_empty());
    }
}

#[test]
fn native_chaos_randomized_lost_and_reordered_checkpoints() {
    let mut seed = 0xcafe_beef_9876_5432u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut t = trace();
    let mut v = RootVolume::mount(&mut t).unwrap();
    let root = v.view().unwrap().superblock().rootino;
    let ino = v.transaction(|e| e.create(root, "a", 0o644)).unwrap();
    let t = v.unmount().unwrap();
    let mut name = "a";
    let mut expected = Vec::<u8>::new();
    for step in 0..96u8 {
        t.writes.clear();
        t.barriers.clear();
        let mut crashed = t.dev.clone();
        let mut after = expected.clone();
        let target = if name == "a" { "b" } else { "a" };
        let mut v = RootVolume::mount(&mut *t).unwrap();
        let at = (next() as usize) % 12500;
        let size = (next() as usize) % 4100 + 1;
        v.transaction(|e| {
            match next() % 4 {
                0 => {
                    e.truncate(ino, at as u64)?;
                    after.resize(at, 0);
                }
                1 => {
                    e.punch_hole(ino, at as u64, size as u64)?;
                    let end = (at + size).min(after.len());
                    if at < end {
                        after[at..end].fill(0);
                    }
                }
                _ => {
                    if after.len() < at + size {
                        after.resize(at + size, 0);
                    }
                    after[at..at + size].fill(step);
                    e.write(ino, at as u64, &after[at..at + size])?;
                }
            }
            e.rename(root, name, root, target, true)?;
            let scratch = e.create(root, "scratch", 0o600)?;
            e.write(scratch, 0, b"temporary")?;
            e.unlink(root, "scratch")
        })
        .unwrap();
        v.unmount().unwrap();
        // Keep all writes up to a completed flush. Drop an arbitrary subset
        // of the following home writes, preserving order at the same address.
        let commit = t.barriers[3];
        let committed = next() % 3 != 0;
        let durable = if committed { commit } else { t.barriers[2] };
        for (off, bytes) in &t.writes[..durable] {
            crashed.write_bytes(*off, bytes).unwrap();
        }
        if committed {
            let mut selected: Vec<_> = (commit..t.barriers[4])
                .filter(|_| next() & 1 == 1)
                .collect();
            for i in (1..selected.len()).rev() {
                selected.swap(i, (next() as usize) % (i + 1));
            }
            for i in selected {
                let (off, bytes) = &t.writes[i];
                crashed.write_bytes(*off, bytes).unwrap();
            }
            name = target;
            expected = after;
        }
        let recovered = RootVolume::mount(crashed).unwrap_or_else(|e| panic!("step {step}: {e:?}"));
        let fs = recovered.view().unwrap();
        assert_eq!(fs.lookup(root, name), Ok(ino), "step {step}");
        assert_eq!(
            fs.lookup(root, if name == "a" { "b" } else { "a" }),
            Err(XfsError::NotFound)
        );
        assert_eq!(fs.lookup(root, "scratch"), Err(XfsError::NotFound));
        assert_eq!(fs.read(ino, 0, 18000).unwrap(), expected, "step {step}");
        fs.fsck_invariants().unwrap();
        t.dev = recovered.unmount().unwrap();
    }
}

#[test]
fn nested_parent_follows_move() {
    let mut v = RootVolume::mount(trace().dev).unwrap();
    let r = v.view().unwrap().superblock().rootino;
    let (a, b) = v
        .transaction(|e| {
            let a = e.mkdir(r, "a", 0o755)?;
            let b = e.mkdir(a, "nested", 0o755)?;
            Ok((a, b))
        })
        .unwrap();
    assert_eq!(v.view().unwrap().readdir_with_parent(b).unwrap().0, Some(a));
    v.transaction(|e| e.rename(a, "nested", r, "moved", false))
        .unwrap();
    let fs = DiskXfs::mount(v.unmount().unwrap()).unwrap();
    assert_eq!(fs.readdir_with_parent(b).unwrap().0, Some(r));
}

#[cfg(feature = "std")]
#[test]
fn asynchronous_queue_bounds_and_flush_error() {
    use fs_xfs::disk_fs::{WriteBatch, WriteQueue};
    use std::sync::mpsc::{Receiver, Sender, channel};
    use std::time::Duration;
    for (n, valid) in [(0, false), (1, true), (65536, true), (65537, false)] {
        let v = RootVolume::mount(trace().dev).unwrap();
        let q = WriteQueue::start(v, n);
        assert_eq!(q.is_ok(), valid);
        if let Ok(q) = q {
            q.shutdown().unwrap();
        }
    }
    struct Gate {
        dev: MemBlockDevice,
        entered: Sender<()>,
        resume: Receiver<()>,
        first: bool,
    }
    impl XfsBlockDevice for Gate {
        fn size_bytes(&self) -> u64 {
            self.dev.size_bytes()
        }
        fn read_bytes(&self, off: u64, buf: &mut [u8]) -> Result<(), XfsError> {
            self.dev.read_bytes(off, buf)
        }
        fn write_bytes(&mut self, off: u64, buf: &[u8]) -> Result<(), XfsError> {
            self.dev.write_bytes(off, buf)
        }
        fn flush(&mut self) -> Result<(), XfsError> {
            if self.first {
                self.first = false;
                return Ok(());
            }
            self.entered.send(()).unwrap();
            self.resume.recv_timeout(Duration::from_secs(5)).unwrap();
            Err(XfsError::InvalidLogRecord)
        }
    }
    let (entered, started) = channel();
    let (release, resume) = channel();
    let volume = RootVolume::mount(Gate {
        dev: trace().dev,
        entered,
        resume,
        first: true,
    })
    .unwrap();
    let q = WriteQueue::start(volume, 1).unwrap();
    let tx = q.sender();
    let mut pending = tx.submit(WriteBatch::default()).unwrap();
    started.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(pending.try_wait(), Ok(None));
    let second = tx.submit(WriteBatch::default()).unwrap();
    assert!(matches!(
        tx.submit(WriteBatch::default()),
        Err(XfsError::NoSpace)
    ));
    release.send(()).unwrap();
    assert_eq!(pending.wait(), Err(XfsError::InvalidLogRecord));
    assert_eq!(second.wait(), Err(XfsError::InvalidLogRecord));
    assert!(q.shutdown().is_err());
}

#[test]
fn open_replaced_directory_lives_until_last_close_or_recovery() {
    for cross in [false, true] {
        let mut v = RootVolume::mount(trace().dev).unwrap();
        let r = v.view().unwrap().superblock().rootino;
        let (p, a, b) = v
            .transaction(|e| {
                let p = if cross { e.mkdir(r, "p", 0o755)? } else { r };
                let a = e.mkdir(r, "a", 0o755)?;
                let b = e.mkdir(p, "b", 0o755)?;
                Ok((p, a, b))
            })
            .unwrap();
        let free = v.view().unwrap().statfs().ifree;
        v.pin(b).unwrap();
        v.transaction(|e| e.rename(r, "a", p, "b", false)).unwrap();
        let disk = v.view().unwrap();
        assert_eq!(disk.lookup(p, "b"), Ok(a));
        assert_eq!(disk.getattr(b).unwrap().nlink, 0);
        assert!(disk.readdir(b).unwrap().is_empty());
        let copy = disk.device().clone();
        assert!(
            v.transaction(|e| e.create(b, "orphan-child", 0o600))
                .is_err()
        );
        v.close(b).unwrap();
        for d in [copy, v.unmount().unwrap()] {
            let reopened = RootVolume::mount(d).unwrap();
            let fs = reopened.view().unwrap();
            assert_eq!(fs.statfs().ifree, free + 1);
            assert_eq!(fs.lookup(p, "b"), Ok(a));
            fs.fsck_invariants().unwrap();
        }
    }
}

#[test]
fn exchange_and_whiteout_are_atomic_across_parents() {
    let mut device = trace();
    let mut v = RootVolume::mount(&mut device).unwrap();
    let root = v.view().unwrap().superblock().rootino;
    let (a, b, tree, regular, leaf, collision) = v
        .transaction(|e| {
            let a = e.mkdir(root, "a", 0o755)?;
            let b = e.mkdir(root, "b", 0o755)?;
            let tree = e.mkdir(a, "tree", 0o755)?;
            let leaf = e.create(tree, "child", 0o600)?;
            let regular = e.create(b, "file", 0o600)?;
            let collision = e.create(a, ".exchange-0", 0o600)?;
            Ok((a, b, tree, regular, leaf, collision))
        })
        .unwrap();
    assert!(
        v.transaction(|e| e.exchange(a, "tree", tree, "child"))
            .is_err()
    );
    assert_eq!(v.view().unwrap().lookup(a, "tree"), Ok(tree));
    assert_eq!(v.view().unwrap().lookup(tree, "child"), Ok(leaf));
    assert!(
        v.transaction(|e| {
            e.exchange(a, "tree", b, "file")?;
            e.unlink(root, "missing")
        })
        .is_err()
    );
    assert_eq!(v.view().unwrap().lookup(a, "tree"), Ok(tree));
    v.transaction(|e| e.exchange(a, "tree", b, "file")).unwrap();
    let fs = v.view().unwrap();
    assert_eq!(fs.lookup(a, ".exchange-0"), Ok(collision));
    assert_eq!(fs.lookup(a, "tree"), Ok(regular));
    assert_eq!(fs.lookup(b, "file"), Ok(tree));
    assert_eq!(fs.readdir_with_parent(tree).unwrap().0, Some(b));
    assert_eq!(fs.getattr(a).unwrap().nlink, 2);
    assert_eq!(fs.getattr(b).unwrap().nlink, 3);
    let marker = v
        .transaction(|e| e.rename_whiteout(b, "file", a, "moved", true))
        .unwrap()
        .unwrap();
    let mut v = RootVolume::mount(v.unmount().unwrap()).unwrap();
    let fs = v.view().unwrap();
    assert_eq!(fs.lookup(b, "file"), Ok(marker));
    assert_eq!(
        fs.getattr(marker).unwrap().ftype,
        fs_xfs::dir::FileType::Character
    );
    assert_eq!(fs.lookup(a, "moved"), Ok(tree));
    assert_eq!(fs.readdir_with_parent(tree).unwrap().0, Some(a));
    assert_eq!(fs.lookup(tree, "child"), Ok(leaf));
    assert_eq!(fs.lookup(a, ".exchange-1"), Err(XfsError::NotFound));
    fs.fsck_invariants().unwrap();
    v.transaction(|e| e.unlink(b, "file")).unwrap();
    v.view().unwrap().fsck_invariants().unwrap();
}

// Turn a synthetic inode into a project quota inode with an initialized
// root chunk. No host clock, Linux mount privilege or fixture download.
#[test]
fn quota_reuse_and_expiration_survive_reopen() {
    use fs_xfs::crc32c::xfs_write_crc;
    let mut v = RootVolume::mount(trace().dev).unwrap();
    let root = v.view().unwrap().superblock().rootino;
    let uuid = v.view().unwrap().superblock().uuid;
    let quota = v
        .transaction(|e| {
            let q = e.create(root, "quota", 0o600)?;
            let mut buf = [0; 4096];
            for (i, d) in buf.as_chunks_mut::<136>().0.iter_mut().enumerate() {
                d[..4].copy_from_slice(b"DQ\x01\x02");
                d[4..8].copy_from_slice(&(i as u32).to_be_bytes());
                if i == 0 {
                    d[23] = 1;
                    d[55] = 1;
                    d[63] = 10;
                }
                d[120..136].copy_from_slice(&uuid);
                xfs_write_crc(d, 108);
            }
            e.write(q, 0, &buf)?;
            Ok(q)
        })
        .unwrap();
    let mut raw = v.unmount().unwrap().into_inner();
    for off in [0, 128 * 4096] {
        let sb = &mut raw[off..off + 512];
        sb[176..178].copy_from_slice(&0x608u16.to_be_bytes());
        sb[232..240].copy_from_slice(&quota.to_be_bytes());
        xfs_write_crc(sb, 224);
    }
    let mut v = RootVolume::mount(MemBlockDevice::from_vec(raw)).unwrap();
    let (parent, ino) = v
        .transaction(|e| {
            let p = e.mkdir(root, "project", 0o755)?;
            e.set_project_inheritance(p, 61)?;
            let f = e.create(p, "data", 0o600)?;
            e.write(f, 0, b"start")?;
            Ok((p, f))
        })
        .unwrap();
    assert_eq!(
        v.transaction(|e| e.write(ino, 4096, b"extra")),
        Err(XfsError::UnsupportedVersion)
    );
    v.transaction_at(100, |e| e.write(ino, 4096, b"extra"))
        .unwrap();
    let mut v = RootVolume::mount(v.unmount().unwrap()).unwrap();
    assert_eq!(
        v.transaction_at(111, |e| e.write(ino, 8192, b"denied")),
        Err(XfsError::NoSpace)
    );
    assert_eq!(v.view().unwrap().project_quota(61).unwrap().blocks, 2);
    let next = v
        .transaction(|e| {
            e.unlink(parent, "data")?;
            let i = e.create(root, "other", 0o600)?;
            e.set_project(i, 99)?;
            e.write(i, 0, b"ok")?;
            Ok(i)
        })
        .unwrap();
    assert_eq!(next, ino);
    let v = RootVolume::mount(v.unmount().unwrap()).unwrap();
    let fs = v.view().unwrap();
    for (id, blocks) in [(61, 0), (99, 1)] {
        let q = fs.project_quota(id).unwrap();
        assert_eq!((q.inodes, q.blocks), (1, blocks));
    }
    fs.fsck_invariants().unwrap();
}

#[test]
fn attribute_tree_remote_data_links_and_collapse() {
    use fs_xfs::crc32c::xfs_write_crc;
    let mut v = RootVolume::mount(trace().dev).unwrap();
    let root = v.view().unwrap().superblock().rootino;
    let before = v.view().unwrap().statfs().fdblocks;
    let ino = v.transaction(|e| e.create(root, "attrs", 0o600)).unwrap();
    for i in 0..10u8 {
        v.transaction(|e| e.setxattr(ino, &format!("user.key{i}"), &[i; 1000]))
            .unwrap();
    }
    v.transaction(|e| e.setxattr(ino, "user.remote", &[0xed; 8192]))
        .unwrap();
    let raw = v.unmount().unwrap().into_inner();
    let mut v = RootVolume::mount(MemBlockDevice::from_vec(raw.clone())).unwrap();
    let fs = v.view().unwrap();
    assert_eq!(fs.listxattr(ino).unwrap().len(), 11);
    assert_eq!(fs.getxattr(ino, "user.remote").unwrap(), [0xed; 8192]);
    for i in 0..10u8 {
        assert_eq!(
            fs.getxattr(ino, &format!("user.key{i}")).unwrap(),
            [i; 1000]
        );
    }
    // This image uses power-of-two AGs. Follow the live attribute fork,
    // since old copies may survive in the journal and freed blocks.
    let di = ino as usize * 512;
    let fork = di + 176 + usize::from(raw[di + 82]) * 8;
    let mapping = fs_xfs::extent::Extent::decode(raw[fork..fork + 16].try_into().unwrap()).unwrap();
    let node = mapping.start_block as usize * 4096;
    assert_eq!(raw[node + 8..node + 10], [0x3e, 0xbe]);
    for offset in [64, 71, 4096, 4096 + 4, 4096 + 48] {
        let mut bad = raw.clone();
        bad[node + offset] ^= 1;
        let block = node + offset / 4096 * 4096;
        xfs_write_crc(&mut bad[block..block + 4096], 12);
        let fs = DiskXfs::mount(MemBlockDevice::from_vec(bad)).unwrap();
        assert!(fs.listxattr(ino).is_err());
    }
    for i in 0..10u8 {
        v.transaction(|e| e.removexattr(ino, &format!("user.key{i}")))
            .unwrap();
    }
    v.transaction(|e| e.removexattr(ino, "user.remote"))
        .unwrap();
    let fs = RootVolume::mount(v.unmount().unwrap()).unwrap();
    assert_eq!(fs.view().unwrap().statfs().fdblocks, before);
    assert!(fs.view().unwrap().listxattr(ino).unwrap().is_empty());
}

#[test]
fn rename_checks_source_and_exclusive_alias_before_mutating() {
    let mut v = RootVolume::mount(trace().dev).unwrap();
    let r = v.view().unwrap().superblock().rootino;
    let (a, d) = v
        .transaction(|e| {
            let a = e.create(r, "source", 0o7777)?;
            let d = e.mkdir(r, "dir", 0o755)?;
            e.link(a, d, "alias")?;
            e.link(a, r, "alias")?;
            Ok((a, d))
        })
        .unwrap();
    assert_eq!(
        v.transaction(|e| e.rename(r, "missing", r, "missing", false)),
        Err(XfsError::NotFound)
    );
    for (p, name) in [(d, "alias"), (r, "alias"), (r, "source")] {
        assert_eq!(
            v.transaction(|e| e.rename(r, "source", p, name, true)),
            Err(XfsError::AlreadyExists)
        );
        v.transaction(|e| e.rename(r, "source", p, name, false))
            .unwrap();
        assert_eq!(v.view().unwrap().lookup(p, name).unwrap(), a);
    }
    let v = RootVolume::mount(v.unmount().unwrap()).unwrap();
    let fs = v.view().unwrap();
    assert_eq!(fs.lookup(r, "source").unwrap(), a);
    assert_eq!(fs.getattr(a).unwrap().nlink, 3);
    assert_eq!(fs.getattr(a).unwrap().mode, 0o107777);
    assert_eq!(fs.getattr(d).unwrap().mode, 0o040755);
}

#[test]
fn format_rejects_log_size_that_would_wrap_group_geometry() {
    let mut device = trace();
    let unchanged = device.dev.as_slice().to_vec();
    let result = DiskXfs::format(&mut device, 4096, 512, 1, 128, u32::MAX);
    assert!(matches!(result, Err(XfsError::InvalidGeometry)));
    assert_eq!(device.dev.as_slice(), unchanged);
    assert!(device.writes.is_empty());
}

#[test]
fn punch_across_partial_blocks_preserves_edges_and_holes_after_remount() {
    const BS: usize = 4096;
    let mut v = RootVolume::mount(trace().dev).unwrap();
    let root = v.view().unwrap().superblock().rootino;
    let original = vec![0x5c; BS * 4];
    let ino = v
        .transaction(|e| {
            let id = e.create(root, "intervals", 0o600)?;
            e.write(id, 0, &original)?;
            Ok(id)
        })
        .unwrap();
    let mut expected = original;
    for (start, end, blocks) in [
        (0, 1, 0),
        (7, 12, 0),
        (BS - 1, BS + 1, 0),
        (BS + 1, BS * 3 + 9, 1),
        (BS, BS * 3, 1),
    ] {
        assert_eq!(
            v.transaction(|e| e.punch_hole(ino, start as u64, (end - start) as u64))
                .unwrap(),
            blocks
        );
        expected[start..end].fill(0);
        v = RootVolume::mount(v.unmount().unwrap()).unwrap();
        let fs = v.view().unwrap();
        assert_eq!(fs.read(ino, 0, 4 * BS).unwrap(), expected);
        fs.fsck_invariants().unwrap();
    }
}

#[test]
fn forbidden_builder_access_aborts_even_when_caller_discards_error() {
    let mut t = trace();
    let result = DiskXfs::populate_classic_image(&mut t, |edit| {
        let root = edit.superblock().rootino;
        assert_eq!(edit.write(root, 0, b"x"), Err(XfsError::InvalidGeometry));
        Ok(())
    });
    assert!(matches!(result, Err(XfsError::InvalidGeometry)));
    assert!(t.writes.is_empty() && t.barriers.is_empty());
}

#[test]
fn unmount_releases_all_pins_on_unlinked_inode_before_returning_device() {
    let mut volume = RootVolume::mount(trace().dev).unwrap();
    let root = volume.view().unwrap().superblock().rootino;
    let before = volume.view().unwrap().statfs();
    let ino = volume
        .transaction(|e| {
            let ino = e.create(root, "held", 0o644)?;
            e.write(ino, 0, b"held")?;
            Ok(ino)
        })
        .unwrap();
    volume.pin(ino).unwrap();
    volume.pin(ino).unwrap();
    volume.transaction(|e| e.unlink(root, "held")).unwrap();
    assert_eq!(volume.view().unwrap().read(ino, 0, 4).unwrap(), b"held");
    let fs = DiskXfs::mount(volume.unmount().unwrap()).unwrap();
    assert_eq!(fs.statfs().fdblocks, before.fdblocks);
    assert_eq!(fs.statfs().ifree, before.ifree);
    assert_eq!(fs.lookup(root, "held"), Err(XfsError::NotFound));
    fs.fsck_invariants().unwrap();
}

#[test]
fn bigtime_conversion_survives_metadata_update_and_remount() {
    let mut img = trace().dev.into_inner();
    for off in [0, 128 * 4096] {
        let sb = &mut img[off..off + 512];
        sb[219] |= 8;
        assert!(fs_xfs::crc32c::xfs_write_crc(sb, 224));
    }
    let mut volume = RootVolume::mount(MemBlockDevice::from_vec(img)).unwrap();
    let root = volume.view().unwrap().superblock().rootino;
    let ino = volume
        .transaction(|e| e.create(root, "future", 0o644))
        .unwrap();
    let future = (4_000_000_000, 999_999_999);
    volume
        .transaction(|e| e.set_times(ino, Some((-1, 123)), Some(future), None))
        .unwrap();
    volume
        .transaction(|e| e.setattr(ino, Some(0o600), None, None))
        .unwrap();
    let fs = DiskXfs::mount(volume.unmount().unwrap()).unwrap();
    let attr = fs.getattr(ino).unwrap();
    assert_eq!((attr.mtime_sec, attr.mtime_nsec), future);
    assert_eq!((attr.atime_sec, attr.atime_nsec), (-1, 123));
}
