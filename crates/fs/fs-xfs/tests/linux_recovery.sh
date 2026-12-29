#!/usr/bin/env bash
# On an isolated Linux test host with loop mount privileges, run
# ELYSIA_XFS_LINUX_TEST=1 bash tests/linux_recovery.sh
# No device paths are accepted. All mounts use fresh, private regular files.
set -euo pipefail

skip() {
    echo "SKIP linux_recovery: $*" >&2
    exit 77
}

[[ ${ELYSIA_XFS_LINUX_TEST:-0} == 1 ]] || skip "set ELYSIA_XFS_LINUX_TEST=1 to opt in"
[[ $(uname -s) == Linux ]] || skip "requires Linux"
(( EUID == 0 )) || skip "requires root with loop mount permissions"
(( $# == 0 )) || { echo "No arguments accepted" >&2; exit 2; }
for tool in cargo mkfs.xfs xfs_io xfs_quota xfs_repair python3 mount mountpoint umount losetup truncate mktemp cp cmp; do
    command -v "$tool" >/dev/null || skip "missing $tool"
done

cd "$(dirname "$0")/.."
umask 077
work=$(mktemp -d /tmp/elysia-xfs.XXXXXXXX)
mnt=$work/mnt
source_img=$work/live.img
snapshot=$work/dirty.img
oracle=$work/linux.img
aux_device=
loop_device=
unmount_image() {
    umount "$mnt"
    losetup -d "$loop_device"
    loop_device=
}
cleanup() {
    if mountpoint -q "$mnt"; then
        umount "$mnt" || { echo "Unmount failed, retained $work" >&2; exit 1; }
    fi
    if [[ -n $loop_device ]]; then losetup -d "$loop_device"; fi
    if [[ -n $aux_device ]]; then losetup -d "$aux_device"; fi
    rm -f -- "$work/aux.img" "$source_img" "$snapshot" "$oracle" "$work/result"
    rmdir "$mnt" "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
mkdir "$mnt"

check_image() {
    cargo run --offline --quiet --example check_recovery -- "$1" "$2" > "$work/result"
}
mount_image() {
    echo "Mounting ${1##*/} $2"
    # Do not let mount reuse a still-detaching read-only loop for replay.
    loop_device=$(losetup --find --show "$1") || return 1
    if ! mount -t xfs -o "nodev,nosuid,noexec,noatime,$2" "$loop_device" "$mnt"; then
        dmesg | grep 'XFS (loop' | tail -25 >&2 || true
        return 1
    fi
}

truncate -s 512M "$source_img"
geometry=(-b size=4096 -s size=512 -d agcount=2 -l size=64m)
meta=crc=1,finobt=0,rmapbt=0,reflink=0,inobtcount=0,bigtime=0
inode=sparse=0
# Newer mkfs versions enable additional features. Probe the switches before
# using them so older versions can still produce this small v5 fixture.
if mkfs.xfs -N -i nrext64=0 "$source_img" >/dev/null 2>&1; then
    inode+=,nrext64=0
fi
if mkfs.xfs -N -i exchange=0 "$source_img" >/dev/null 2>&1; then
    inode+=,exchange=0
fi
if mkfs.xfs -N -m metadir=0 "$source_img" >/dev/null 2>&1; then
    meta+=,metadir=0
fi
if mkfs.xfs -N -n parent=0 "$source_img" >/dev/null 2>&1; then
    geometry+=(-n parent=0)
fi
mkfs.xfs -q "${geometry[@]}" -m "$meta" -i "$inode" "$source_img"
mount_image "$source_img" rw || skip "cannot loop mount XFS"
printf 'elysia-xfs-recovery\n' > "$mnt/before"
unmount_image
check_image "$source_img" clean
cp --sparse=always "$source_img" "$snapshot"

# Preserve the clean home blocks and copy only the internal log after the
# directory fsync. This models a committed rename before inode writeback,
# even if Linux has already checkpointed the live inode by the time we read.
mount_image "$source_img" rw
python3 - "$mnt" "$source_img" "$snapshot" <<'PY'
import os
import struct
import sys

mount, live, image = sys.argv[1:]
with open(live, "rb") as src, open(image, "r+b") as dst:
    sb = src.read(512)
    block_size, = struct.unpack_from(">I", sb, 4)
    log_start, = struct.unpack_from(">Q", sb, 48)
    ag_blocks, = struct.unpack_from(">I", sb, 84)
    log_blocks, = struct.unpack_from(">I", sb, 96)
    # XFS block numbers encode the AG number above sb_agblklog bits.
    ag, index = divmod(log_start, 1 << sb[124])
    start = (ag * ag_blocks + index) * block_size
    length = log_blocks * block_size
    if not (start > 0 and length == 64 << 20 and start + length <= os.stat(image).st_size):
        raise RuntimeError("unexpected XFS log geometry")
    directory = os.open(mount, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.rename("before", "after", src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
        src.seek(start)
        log = src.read(length)
    finally:
        os.close(directory)
    if len(log) != length:
        raise RuntimeError("short read of XFS log")
    dst.seek(start)
    dst.write(log)
PY
unmount_image

# A stale name without replay and a new name with replay are both required.
# Keep the clone byte-identical until the read-only reader has finished.
cp --sparse=always "$snapshot" "$oracle"
mount_image "$oracle" ro,norecovery
[[ -f $mnt/before && ! -e $mnt/after ]]
cmp "$mnt/before" "$work/result"
unmount_image
check_image "$snapshot" dirty
cmp "$snapshot" "$oracle"
mount_image "$oracle" rw
[[ -f $mnt/after && ! -e $mnt/before ]]
cmp "$mnt/after" "$work/result"
unmount_image
echo "PASS linux_recovery: Elysia and Linux recovered the same rename and file contents"


# Reverse direction: the writer stops just after the commit barrier. Only
# Linux may checkpoint this copy. A stale empty root must become nonempty.
# A new inode isolates each case from a lazily detached loop device.
rm -f -- "$oracle"
truncate -s 512M "$oracle"
mkfs.xfs -f -q "${geometry[@]}" -m "$meta" -i "$inode" "$oracle"
cargo run --offline --quiet --example populate_image -- "$oracle"
mount_image "$oracle" ro,norecovery
[[ ! -e $mnt/after ]]
unmount_image
mount_image "$oracle" rw
cmp "$mnt/after" "$work/result"
unmount_image
xfs_repair -n "$oracle"
echo "PASS linux_recovery: Linux replayed the Elysia buffer transaction"

# Reusable writable mount, directory growth and inode chunk allocation.
# A new inode isolates each case from a lazily detached loop device.
rm -f -- "$oracle"
truncate -s 512M "$oracle"
mkfs.xfs -f -q "${geometry[@]}" -m "$meta" -i "$inode" "$oracle"
cargo run --offline --release --quiet --example rootfs -- "$oracle"
xfs_repair -n "$oracle"
mount_image "$oracle" rw
[[ $(find "$mnt/home" -type f | wc -l) == 518 ]]
[[ $(cat "$mnt/home/file-7-9") == rootfs ]]
python3 - "$mnt/home/file-7-9" <<'PY'
import os,sys
assert os.stat(sys.argv[1]).st_mtime_ns==1700000000123456789
assert os.stat(sys.argv[1]).st_nlink==2
assert os.path.samefile(sys.argv[1], os.path.join(os.path.dirname(sys.argv[1]),"..","alias"))
assert os.getxattr(sys.argv[1],"user.origin")==b"AgeNTOS"
assert os.getxattr(sys.argv[1],"user.large")==bytes([42])*65536
PY
python3 - "$mnt/sparse" <<'PY2'
import sys
with open(sys.argv[1],"rb") as file:
    for i in range(510):
        assert file.read(8192)==bytes([i%256])+bytes(8191 if i<509 else 0)
PY2
printf 'linux data' > "$mnt/linux"

unmount_image

cargo run --offline --release --quiet --example rootfs -- "$oracle" check-linux
mount_image "$oracle" ro
[[ $(cat "$mnt/linux") == "linux edit" ]]
unmount_image
xfs_repair -n "$oracle"
echo "PASS rootfs: Linux and Rust alternated writes, verified names, counts, data and xattrs"


# Checkpoint a Linux-created dirty rename without Linux performing recovery.
cargo run --offline --release --quiet --example rootfs -- "$snapshot" recover
mount_image "$snapshot" ro,norecovery
[[ -f $mnt/after && ! -e $mnt/before ]]
cmp "$mnt/after" "$work/result"
unmount_image
xfs_repair -n "$snapshot"
echo "PASS rootfs: Linux read the in-place checkpoint with norecovery"

rm -f -- "$oracle"
truncate -s 512M "$oracle"
truncate -s 64M "$work/aux.img"
mkfs.xfs -f -q -b size=4096 -s size=512 -d agcount=2 -l "logdev=$work/aux.img,size=64m" -m "$meta" -i "$inode" "$oracle"
cargo run --offline --release --quiet --example rootfs -- "$oracle" external "$work/aux.img"
xfs_repair -n -l "$work/aux.img" "$oracle"
aux_device=$(losetup --find --show "$work/aux.img")
mount_image "$oracle" "rw,logdev=$aux_device"
[[ $(cat "$mnt/external") == 'external log' ]]
unmount_image
losetup -d "$aux_device"
aux_device=
echo "PASS rootfs: Linux opened the external journal and read the file"

rm -f -- "$oracle" "$work/aux.img"
truncate -s 512M "$oracle"
truncate -s 64M "$work/aux.img"
aux_device=$(losetup --find --show "$work/aux.img")
mkfs.xfs -f -q "${geometry[@]}" -r "rtdev=$aux_device,extsize=4096" -m "$meta" -i "$inode" "$oracle"
mount_image "$oracle" "rw,rtdev=$aux_device"
xfs_io -f -R -c 'pwrite -S 0x41 0 4096' "$mnt/rt"
unmount_image
losetup -d "$aux_device"
aux_device=
cargo run --offline --release --quiet --example rootfs -- "$oracle" realtime "$work/aux.img"
aux_device=$(losetup --find --show "$work/aux.img")
xfs_repair -n -r "$aux_device" "$oracle"
mount_image "$oracle" "rw,rtdev=$aux_device"
python3 - "$mnt" <<'PYRT'
from pathlib import Path
import sys
mnt=Path(sys.argv[1])
assert (mnt/"rt").read_bytes()==b"B"*8192
assert (mnt/"second").read_bytes()==b"fresh"
PYRT
unmount_image
losetup -d "$aux_device"
aux_device=
echo "PASS rootfs: Linux and Rust read and wrote files on a realtime device"

rm -f -- "$oracle"
truncate -s 512M "$oracle"
mkfs.xfs -f -q "${geometry[@]}" -m "$meta" -i "$inode" "$oracle"
truncate -s 768M "$oracle"
cargo run --offline --release --quiet --example rootfs -- "$oracle" grow
xfs_repair -n "$oracle"
mount_image "$oracle" rw
[[ $(stat -f -c '%b' "$mnt") -gt 131072 ]]
unmount_image
echo "PASS rootfs: Linux mounted a grown third AG"

# Only corrupt redundant index payloads on our private disposable file.
rm -f -- "$oracle"
truncate -s 512M "$oracle"
mkfs.xfs -f -q "${geometry[@]}" -m crc=1,finobt=1,inobtcount=1,reflink=0,rmapbt=0 "$oracle"
python3 - "$oracle" <<'PYTEST'
import sys
with open(sys.argv[1],"r+b") as f:
    for pointer,magic in [(512+20,b"AB3C"),(1024+328,b"FIB3")]:
        f.seek(pointer)
        block = int.from_bytes(f.read(4),"big")*4096
        f.seek(block)
        assert f.read(6)==magic+b"\0\0"
        f.seek(block+59)
        value=f.read(1)[0]^1
        f.seek(block+59)
        f.write(bytes([value]))
PYTEST
cargo run --offline --release --quiet --example rootfs -- "$oracle" repair
xfs_repair -n "$oracle"
mount_image "$oracle" rw
echo verified > "$mnt/repaired"
unmount_image
xfs_repair -n "$oracle"
echo "PASS rootfs: Linux used rebuilt cntbt and finobt roots"

for rmap in 0 1; do
    rm -f -- "$oracle"
    truncate -s 512M "$oracle"
    mkfs.xfs -f -q "${geometry[@]}" -m "crc=1,finobt=1,inobtcount=1,reflink=1,rmapbt=$rmap,bigtime=1" "$oracle"
    cargo run --offline --release --quiet --example rootfs -- "$oracle" share
    xfs_repair -n "$oracle"
    mount_image "$oracle" rw
    python3 -c 'import sys,os;assert os.stat(sys.argv[1]).st_mtime_ns==2500000000123456789' "$mnt/original"
    python3 - "$mnt" <<'PY'
import os,sys
from pathlib import Path
root=Path(sys.argv[1])
for name in ("segments","segments.copy"):
    assert (root/name).read_bytes()==b"".join(bytes([k%256])+bytes(4095 if k<359 else 0) for k in range(360))
assert (root/"original").read_bytes()==b"c"*12288
assert (root/"clone").read_bytes()==b"c"*4096+b"cow"+b"c"*8189
with (root/"clone").open("r+b") as f:
    f.write(b"test")
    os.fsync(f.fileno())
assert (root/"original").read_bytes()==b"c"*12288
PY
    unmount_image
    xfs_repair -n "$oracle"
    truncate -s 768M "$oracle"
    cargo run --offline --release --quiet --example rootfs -- "$oracle" grow
    cargo run --offline --release --quiet --example rootfs -- "$oracle" unshare
    xfs_repair -n "$oracle"
    mount_image "$oracle" ro
    [[ $(stat -c '%s' "$mnt/segments") == 1 && ! -e $mnt/segments.copy && ! -e $mnt/filler ]]
    unmount_image
    echo "PASS rootfs: reflink, Rust and Linux COW, multilevel tree growth and shrink, rmapbt=$rmap"
done

rm -f -- "$oracle"
truncate -s 512M "$oracle"
mkfs.xfs -f -q "${geometry[@]}" -m "$meta" -i "$inode" "$oracle"
mount_image "$oracle" rw,uquota
xfs_quota -x -c 'limit -u bhard=16k 1234' "$mnt"
unmount_image
cargo run --offline --release --quiet --example rootfs -- "$oracle" quota
xfs_repair -n "$oracle"
mount_image "$oracle" rw,uquota
[[ $(stat -c '%u' "$mnt/limited") == 1234 && $(cat "$mnt/limited") == quota ]]
xfs_quota -x -c 'report -u -n -b' "$mnt" | awk '$1=="#1234" && $2==4 && $4==16{ok=1} END{exit !ok}'
unmount_image
echo "PASS rootfs: Linux user hard limit and accounting survived failed writes"

rm -f -- "$oracle"
truncate -s 512M "$oracle"
mkfs.xfs -f -q "${geometry[@]}" -m "$meta" -i "$inode" "$oracle"
cargo run --offline --release --quiet --example wrap -- "$oracle"
mount_image "$oracle" rw
[[ $(cat "$mnt/final") == wrapped ]]
unmount_image
xfs_repair -n "$oracle"
echo "PASS rootfs: Linux replayed a post-wrap committed transaction"

# A system configuration update with the previous version still open.
# Simulate a failure after durable commit and before the first home write.
rm -f -- "$oracle"
truncate -s 512M "$oracle"
mkfs.xfs -f -q "${geometry[@]}" -m "$meta" -i "$inode" "$oracle"
cargo run --offline --release --quiet --example wrap -- "$oracle" upgrade
mount_image "$oracle" ro,norecovery
[[ $(cat "$mnt/config") == previous && $(cat "$mnt/staging/new") == next ]]
unmount_image
mount_image "$oracle" rw
[[ $(cat "$mnt/config") == next && ! -e $mnt/staging/new ]]
python3 - "$mnt/config" <<'PY'
import os,sys
assert os.getxattr(sys.argv[1],"user.version")==b"2"
assert os.stat(sys.argv[1]).st_nlink==1
PY
unmount_image
xfs_repair -n "$oracle"
echo "PASS rootfs: Linux recovered an atomic cross-directory upgrade with an open victim"

rm -f -- "$oracle"
truncate -s 512M "$oracle"
mkfs.xfs -f -q "${geometry[@]}" -m "crc=1,finobt=1,inobtcount=1,reflink=1,rmapbt=1,bigtime=1" -i sparse=1 "$oracle"
cargo run --offline --release --quiet --example rootfs -- "$oracle" trim
xfs_repair -n "$oracle"
cargo run --offline --release --quiet --example rootfs -- "$oracle" sparse-inodes
xfs_repair -n "$oracle"
mount_image "$oracle" rw
python3 - "$mnt" <<'PY'
from pathlib import Path
import sys
root=Path(sys.argv[1])
for k in range(40):
    assert (root/f"member-{k}").read_bytes()==bytes([k])
(root/"added-by-linux").write_bytes(b"ok")
PY
unmount_image
xfs_repair -n "$oracle"
echo "PASS rootfs: Rust and Linux allocated around a sparse inode chunk"
