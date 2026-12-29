# fs-xfs

Experimental Rust implementation of XFS v5 with Linux XLOG v2 replay.
Requires Rust 1.88 or later, `alloc` and a block device. The library forbids
unsafe code and has no runtime dependencies. Disable default features for
`no_std`. Use disposable images and keep an independent copy. Kernel boot,
real power-loss behavior and production workloads remain unverified.

## Mount choices

| API | Access and cost |
| --- | --- |
| `DiskXfs::mount_lazy` | Read-only boot path. Replays a native log into memory, reads files and directories on demand and skips allocation tree scans. |
| `DiskXfs::mount` | Read-only for Linux volumes. Loads allocation groups and exposes the recovered view. The source device stays unchanged. |
| `RootVolume::mount` | Exclusive native read/write mount. Can write during recovery. Validates the supported profile, checkpoints committed work, completes supported deferred frees and reaps supported orphans. |
| `DiskXfs::populate_classic_image` | Legacy one-shot builder for a fresh classic image. |
| `DiskXfs::format` | Private Elysia test format. Use Linux `mkfs.xfs` for interoperable volumes. |

`replayed_sectors()` counts patched sectors in the overlay. Zero can also mean
that home blocks are current. `device()` and `into_device()` expose the backing
bytes. Private Elysia journal frames (`0xFEEDBABA`) and native Linux XLOG
(`0xFEEDBABE`) have separate write paths. Pending private intent strings cannot
reconstruct metadata and cause mount to fail.

## Using the experimental writer

Supply a device bounded to exactly the partition, with exclusive ownership
and a real durable flush. For a separate log or realtime device pass a
`DeviceSet` of disjoint devices. Flush must reach every device. The VFS
controls permissions, open handles, timestamps and serialization.

```rust
use fs_xfs::{XfsError, block_dev::XfsBlockDevice, disk_fs::RootVolume};

fn initialize<D: XfsBlockDevice>(device: D) -> Result<D, XfsError> {
    let mut volume = RootVolume::mount(device)?;
    let root = volume.view()?.superblock().rootino;
    let file = volume.transaction(|tx| {
        let dir = tx.mkdir(root, "etc", 0o755)?;
        let file = tx.create(dir, "boot.tmp", 0o644)?;
        tx.write(file, 0, b"mode=normal")?;
        tx.rename(dir, "boot.tmp", dir, "boot.conf", true)?;
        Ok(file)
    })?;
    volume.fsync(file)?;
    volume.unmount()
}
```

All edits in a transaction share one staged view. A failed operation aborts
the batch even if its error is caught. The writer reserves ring space, writes
new data before metadata, flushes XLOG buffers before commit, flushes the
commit before applying home metadata, then writes a clean unmount record.
A single writer checkpoints each transaction synchronously before log space
is reused. `sync` and `fsync` flush the whole volume. I/O failure during
submission shuts down the handle. Reopen a copy to determine which version
committed. A returned error after submission can still mean a durable commit.

Use `pin` and `close` for regular files and directories that must survive unlink or rename
over an open destination. Last close reclaims storage. The next writable mount
scans AGI unlinked lists after a crash. `Edit::set_times` accepts timestamps
from the caller, including nanoseconds. The library has no clock.

## Supported write profile

Start with the exact `mkfs.xfs` options in [the Linux test](tests/linux_recovery.sh).
The tests use 4 KiB blocks and directory blocks, 512-byte sectors and inodes,
ftype and a little-endian v2 journal without stripe padding. They exercise
classic layouts and combinations of finobt, inobtcount, sparse inode chunks,
bigtime, reflink and rmapbt. The writer
also accepts nrext64 within its extent count limits. Check a target layout
explicitly before deployment. Default mkfs features vary.

| Area | Support and current limits |
| --- | --- |
| Transactions and replay | Committed buffer, inode and inode-create records, cancellations, LSN and CRC handling, log wrap and external devices. Read-only replay can tolerate torn tails. Writable recovery can replace a final torn two-sector record when the recovered boundary matches exactly. |
| Deferred work | Packed EFI32 and EFI64 with checked free ranges, CUI increment/decrement and RUI map/unmap (including shared) for written regular data when inode maps prove the prior tree state. Limited to 128 extents per intent and 4096 pending extents. Pending quota work, overlapping changes to one tree, COW staging, conversion, BUI, XMI and ATTRI can prevent recovery. |
| Allocation | New 64-inode chunks, reclamation of unused 32-inode halves with `trim_inode_clusters`, multilevel free-space and inode trees, BMBT growth and shrink, sparse and unwritten ranges, partial writes, truncate, hole punching and fallocate. Repacking is bounded to 1020 extra AG tree blocks and 4096 BMBT blocks per level. |
| Namespace | UTF-8 string API, regular files, directories, inline symlinks, hard links and atomic rename with optional replacement, exchange and privileged 0:0 whiteout creation. Shortform, block, leaf and one node level of directory indexes with one free-space block. |
| Attributes | Shortform, a single leaf or a DA3 node with up to 504 linked leaves in a contiguous mapping of at most 4096 blocks. Remote values up to 64 KiB. Deeper trees and fragmented forks are unsupported. |
| Sharing | Reflink of written data, copy-on-write updates, multilevel refcount and reverse-map trees. No pending Linux COW staging reservations. |
| Quotas | Checked user, group and project quotas with first allocation, transfers, block and inode hard and soft limits, expiration timers and project inheritance. No realtime quotas. |
| Growth and repair | `grow` extends a pre-expanded device by up to 128 whole AGs. On clean copies, `repair_counters` recomputes totals, replaces damaged secondary checksums with matching geometry and UUID, and reconstructs checksum-damaged single-leaf cntbt and finobt roots from valid bnobt and inobt trees. Ambiguous identities, damaged primary trees and conflicting valid records require offline investigation. |
| Realtime | Read direct extents and create or replace a whole realtime file with `replace_realtime`. Classic layout, up to 1024 bitmap pages, multiple summary pages, 1–4096 blocks per extent. Requires contiguous allocation without quotas, reflink or reverse maps. Ordinary edits reject realtime files. |

Unsupported write layouts include sparse holes smaller than one 16 KiB
inode cluster, separate metadata
UUIDs, parent pointers, metadata directories and exchange-range features.
Some layouts remain readable. Write support can also be denied by individual
inode formats, resource limits or unsupported log records.

## Resource and concurrency limits

The native writer stages up to 64 MiB by default, including metadata.
`RootVolume::set_staging_limit` adjusts the budget per mount. The log still
has to fit the metadata and the copy-on-write data needs free space. The
live log and replay overlay each have a 128 MiB limit. Mount runs full
validation. Classic commits snapshot and repack touched groups only. Quota deltas read
the old and new states of changed inodes, including deletion and reuse in
one transaction. Growth, realtime and shared ownership can still require
full verification.

For a trusted wall clock, use `transaction_at(unix_seconds, |edit| ...)`.
Without a clock, starting a grace period or checking an active deadline
fails with `UnsupportedVersion`. Decreasing usage below the limit resets
the timer. The caller must restrict quota administration to privileged
operations. `set_project_inheritance` requires an empty directory on
a project quota volume. Descendant directories inherit the policy. A
link or move into a directory enforcing another project returns
`CrossProject`.

Any number of producers can assemble owned `WriteBatch` groups independently.
A kernel can submit them to its own commit task using `WriteBatch::commit`.
With `std`, `WriteQueue::start` owns the volume on a worker thread. Call
`sender().submit(batch)` to enqueue without waiting for disk I/O, then check
each receipt with `wait` or `try_wait`. Submission consumes the group even
when the queue is full. An empty group is a flush fence. `shutdown` drains
accepted requests and unmounts. XLOG commits remain serialized. Capacity
counts pending groups, so producers should also bound their input sizes.

`CachedDevice::new(device, pages)` bounds the read cache in 4 KiB pages.
With `std`, an outer reader/writer lock can allow shared readers. The
`no_std` cache uses interior mutability and requires external serialization.

## Verification

Run from the crate directory in a standalone checkout. The fork workflow
copies this crate to a temporary directory to isolate workspace dependencies.

- `cargo test --offline --all-targets -- --skip live_mkfs` covers synthetic
  failures, aborts, log reuse, recovery, full disks, large directories,
  fragmented files, sharing of the read cache, orphans and repairs.
- `cargo build --offline --no-default-features --target x86_64-unknown-uefi`
  builds the library with the target installed.
- `python3 tests/check_fixtures.py /path/to/lamxfs/tests/fixtures` checks
  19 compressed images using zstd and the pinned revision below. It compares
  full trees for all seven dirty images and two default profiles, manifest
  hashes on eight images and counts on two geometry cases.
- On an isolated Linux test machine with xfsprogs, run
  `cargo test --offline --all-targets` including the two live mkfs cases.
  As root with loop mount privileges, run
  `ELYSIA_XFS_LINUX_TEST=1 bash tests/linux_recovery.sh`. The script only
  uses fresh temporary files. Exit 77 means skipped. It checks both replay
  directions, mounts with and without recovery, alternates Rust and Linux
  writes and runs `xfs_repair -n` on clean copies. Run
  `ELYSIA_XFS_LINUX_TEST=1 bash tests/quota_rt.sh` for the extra quota and
  realtime device scenarios.
- `tests/fuse/run.sh` targets a disposable hosted runner only. It mounts
  the Rust implementation through FUSE. Independent jobs check eight regressions and attempt the xfstests auto
  group with a 15-minute budget. This exercises the adapter as well as the
  writer. Kernel XFS ioctls, a full xfstests pass and guest boot are separate
  requirements. Treat skips, failures and timeouts explicitly.

## Attribution

`src/recovery/log.rs` and `src/recovery/replay.rs` adapt the corresponding
[lamxfs sources](https://github.com/lamco-admin/lamxfs/tree/f7b48b88d46bafb9cf07a3c54fe398fd21c6de2b/src)
by Lamco Development LLC under the MIT license. The full notice is in
[src/recovery/LICENSE-MIT](src/recovery/LICENSE-MIT). The port uses this
crate's device, CRC, superblock and error handling and adds consistency
checks. The fixture images and Linux reference trees remain in lamxfs.
The Elysia crate is dual licensed MIT OR Apache-2.0.
