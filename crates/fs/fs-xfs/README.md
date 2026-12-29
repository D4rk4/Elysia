# fs-xfs

Rust XFS v5 with `no_std` + `alloc`, no runtime dependencies and
`#![forbid(unsafe_code)]`. Use a disposable image for experiments.

## Mount and recovery

`DiskXfs::mount` reads a Linux internal v2 log before decoding the allocation
groups. The result is a **read-only view**. In-memory replay applies committed
buffer, inode and inode-create changes in transaction order, observes buffer
cancellations and metadata LSNs, and updates CRC32C. It does not repair the
image, finish all deferred work, or advance the source log. `replayed_sectors()`
counts patched 512-byte sectors. Zero patched sectors can also mean that home
blocks were current. `device()` and `into_device()` expose the original bytes.

On a host, use `FileBlockDevice::open_read_only`. In a kernel, provide a bounded
`XfsBlockDevice` for exactly one partition, a heap, and a stable snapshot.
Allocation trees, log records and the overlay consume memory. Live log and
overlay each have a 128 MiB limit, separate from transaction copies and maps.

The reader handles little-endian v5 transactions, cycle wrap, continued regions
and a torn tail. It rejects external logs, realtime devices, unsupported log
features and unfinished mapping intents. Quota and some deferred operations are
not replayed. File and link names must fit the current string API. Reading
reflink extents does not implement modifying their reverse maps or refcounts.
Only shortform xattrs are supported. Very large extent counts above u32 are
rejected. Recovery can fail when allocation trees are corrupt or too large.

The private Elysia frame format in `log` and `xlog` uses 0xFEEDBABA. It is
separate from native XLOG (0xFEEDBABE). Private images created by
`DiskXfs::format` retain their existing write path. Pending private intent
strings cannot reconstruct metadata, so mounting one now fails instead of
ignoring the intents. The older `fs` model is not a Linux journal implementation.

## Experimental writer

`DiskXfs::populate_classic_image` is a one-shot operation for an empty,
freshly formatted, offline test image. It requires exclusive access and a
device with genuine durable flush barriers. The supported profile uses 4 KiB
blocks, 512-byte sectors and inodes, ftype alone, no ro-compat features, a
pristine unstriped log, up to four AGs and single-level allocation trees.
The builder creates files and shortform directories, writes new data and
sets shortform attributes. It rejects inode chunk growth, BMBT promotion,
directory promotion and batches exceeding 16 MiB of staged buffers.

File data, XFS_LI_BUF records, commit, home metadata and a new unmount record
are separated by flushes. The writer never wraps or recycles the log. On I/O
failure discard the handle and inspect a copy read-only. General Linux RW
mounts, in-place recovery and Linux acceptance of emitted transactions are
outside the verified scope. Do not use this for valuable data.

## Verification

Run the following from the crate directory. In the full workspace use
`cargo test -p elysia-fs-xfs` to select this package.

- `cargo test --all-targets -- --skip live_mkfs` runs synthetic tests, including
  dropped and torn writes, an interrupted commit, crash boundaries, multi-level
  BMBTs, mixed-width inode numbers, directories and unsupported layouts.
- `cargo build --no-default-features --target x86_64-unknown-uefi` builds the library.
- `python3 tests/check_fixtures.py /path/to/lamxfs/tests/fixtures` decompresses
  19 fixtures one at a time with zstd. It checks full trees for all seven
  dirty-log cases and two default profiles, manifest hashes on eight other
  images, and directory/symlink counts on two geometry cases. Use the pinned
  lamxfs revision below. No kernel mount is required.
- The two live unit tests need mkfs.xfs and xfs_repair. On an isolated Linux
  host with loop mount privileges run
  `ELYSIA_XFS_LINUX_TEST=1 bash tests/linux_recovery.sh` for both replay
  directions. Exit 77 means skipped. This opt-in test only targets new temporary
  images. It must pass before claiming Linux accepts the output.

## Attribution

`src/recovery/log.rs` and `src/recovery/replay.rs` adapt the corresponding
[lamxfs sources](https://github.com/lamco-admin/lamxfs/tree/f7b48b88d46bafb9cf07a3c54fe398fd21c6de2b/src)
by Lamco Development LLC under the MIT license. The full notice is in
[src/recovery/LICENSE-MIT](src/recovery/LICENSE-MIT). The port uses this
crate's device, CRC, superblock and error handling and adds consistency
checks. The fixture images and Linux reference trees remain in lamxfs.
The Elysia crate is dual licensed MIT OR Apache-2.0.
