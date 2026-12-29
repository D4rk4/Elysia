#!/usr/bin/env bash
# Requires an isolated Linux host with loop mount privileges. No input devices.
set -euo pipefail

[[ ${ELYSIA_XFS_LINUX_TEST:-0} == 1 && $(uname -s) == Linux && $EUID == 0 ]] || exit 77
(( $# == 0 )) || exit 2
for tool in cargo mkfs.xfs xfs_io xfs_quota xfs_repair mount mountpoint umount losetup truncate mktemp python3 awk stat; do
    command -v "$tool" >/dev/null || { echo "missing $tool" >&2; exit 77; }
done
cd "$(dirname "$0")/.."
umask 077
work=$(mktemp -d /tmp/elysia-quota-rt.XXXXXXXX)
mnt=$work/mnt
data=$work/data.img
rt=$work/rt.img
loop=
aux=
detach_images() {
    if mountpoint -q "$mnt"; then
        umount "$mnt" || { echo "Unmount failed, retained $work" >&2; exit 1; }
    fi
    if [[ -n $loop ]]; then losetup -d "$loop"; loop=; fi
    if [[ -n $aux ]]; then losetup -d "$aux"; aux=; fi
}
cleanup() {
    detach_images
    rm -f -- "$data" "$rt"
    rmdir "$mnt" "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
mkdir "$mnt"

mount_data() {
    loop=$(losetup --find --show "$data")
    mount -t xfs -o "nodev,nosuid,noexec,noatime,$1" "$loop" "$mnt"
}

truncate -s 512M "$data"
geometry=(-b size=4096 -s size=512 -d agcount=2 -l size=64m)
meta=crc=1,finobt=0,rmapbt=0,reflink=0,inobtcount=0,bigtime=1
inode=sparse=0
if mkfs.xfs -N -i exchange=0 "$data" >/dev/null 2>&1; then inode+=,exchange=0; fi
if mkfs.xfs -N -m metadir=0 "$data" >/dev/null 2>&1; then meta+=,metadir=0; fi
if mkfs.xfs -N -n parent=0 "$data" >/dev/null 2>&1; then geometry+=(-n parent=0); fi
geometry+=(-m "$meta" -i "$inode")
mkfs.xfs -q "${geometry[@]}" "$data"
mount_data rw,uquota,gquota,pquota
xfs_quota -x -c 'limit -g bhard=4k 3333' -c 'limit -p ihard=1 4444' -c 'limit -p bsoft=4k 80001' "$mnt"
detach_images
cargo run --offline --quiet --release --example quota_rt -- "$data"
xfs_repair -n "$data"
mount_data rw,uquota,gquota,pquota
[[ $(stat -c '%u:%g:%s' "$mnt/charged") == 5001:6001:4101 && ! -e $mnt/denied ]]
check_charge() {
    xfs_quota -x -c "report -$1 -n -b" "$mnt" |
        awk -v id="#$2" '$1==id && $2==8 {ok=1} END{exit !ok}'
}
check_charge u 5001
check_charge g 6001
check_charge p 70001
check_charge p 80001
python3 - "$mnt/attrs" <<'PYATTR'
import os, sys
p=sys.argv[1]
assert len([k for k in os.listxattr(p) if k.startswith("user.")])==17
for i in range(16):
    assert os.getxattr(p,f"user.item{i}")==bytes([i])*1000
assert os.getxattr(p,"user.remote")==b"\xa6"*65536
os.setxattr(p,"user.item1",b"linux")
assert os.getxattr(p,"user.item1")==b"linux"
PYATTR
echo "PASS Rust attribute node, leaf chain and remote value read and updated by Linux"
[[ -c $mnt/upper && $(stat -c '%t:%T' "$mnt/upper") == 0:0 && -f $mnt/moved ]]
rm "$mnt/upper" "$mnt/moved"
echo "PASS Rust whiteout read and removed by Linux"
[[ $(stat -c '%s' "$mnt/tree/sub/new") == 4097 ]]
if ln "$mnt/charged" "$mnt/tree/sub/cross"; then exit 1; fi
touch "$mnt/tree/sub/linux"
xfs_quota -x -c 'report -p -n -i' "$mnt" |
    awk '$1=="#80001" && $2==4 {ok=1} END{exit !ok}'
detach_images
xfs_repair -n "$data"
echo "PASS inherited project, Linux EXDEV, soft-limit grace and reuse of a freed inode"
echo "PASS checked user/group/project quotas, first allocation, transfers and rollback"

# 64 bitmap pages and two summary pages. Sparse backing files, no bulk fill.
rm -f -- "$data"
truncate -s 512M "$data"
truncate -s 16G "$rt"
aux=$(losetup --find --show "$rt")
mkfs.xfs -K -f -q "${geometry[@]}" -r "rtdev=$aux,extsize=8192" "$data"
mount_data "rw,rtdev=$aux"
xfs_io -f -R -c 'falloc 0 256m' "$mnt/linux"
detach_images
cargo run --offline --quiet --release --example quota_rt -- "$data" "$rt"
aux=$(losetup --find --show "$rt")
xfs_repair -n -r "$aux" "$data"
mount_data "rw,rtdev=$aux"
python3 - "$mnt" <<'PY'
from pathlib import Path
import sys
root = Path(sys.argv[1])
assert (root / "linux").read_bytes() == b"short"
assert (root / "rust").read_bytes() == b"Z" * 8193
PY
detach_images
echo "PASS multiple realtime bitmap and summary blocks with 8 KiB extents"
