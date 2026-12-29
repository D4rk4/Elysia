#!/usr/bin/env bash
# Run only inside a disposable hosted runner. Mount two dedicated regular
# images with the Rust adapter, never accept paths to host disks.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
cd "$(dirname "$0")"
cargo build --release
sudo apt-get update -qq
sudo apt-get install -y --no-install-recommends xfsprogs xfslibs-dev fuse3 acl attr automake bc dbench dump e2fsprogs fio gawk indent libacl1-dev libaio-dev libattr1-dev libcap-dev libgdbm-dev libinih-dev libtool libtool-bin liburing-dev libuuid1 lvm2 make quota uuid-dev xfsdump
sudo modprobe fuse
root=$(mktemp -d "$RUNNER_TEMP/elysia-fstests.XXXXXXXX")
helper=/sbin/mount.fuse.elysia
[[ ! -e $helper ]]
cleanup(){
    for which in test scratch; do
        if mountpoint -q "$root/$which"; then sudo umount "$root/$which"; fi
    done
    sudo rm -f -- "$helper"
}
trap cleanup EXIT
install -m 755 target/release/elysia-xfs-test-mount "$root/adapter"
chmod 755 "$root"
cd "$root"
for which in test scratch; do
    mkdir "$which"
    truncate -s 2G "$which.img"
    mkfs.xfs -q -b size=4096 -s size=512 -d agcount=4 -l size=64m -m crc=1,finobt=0,inobtcount=0,bigtime=0,reflink=0,rmapbt=0 -i sparse=0 "$which.img"
    # Have Linux initialise its per-AG reserves before handing over the image.
    sudo mount -t xfs -o loop,nodev,nosuid,noexec "$which.img" "$which"
    sudo umount "$which"
done
cat > helper <<'HELPER'
#!/usr/bin/env bash
set -eu
root=ROOTPATH
case "$1" in
    elysia-test) which=test ;;
    elysia-scratch) which=scratch ;;
    *) exit 2 ;;
esac
[[ "$2" == "$root/$which" ]]
ELYSIA_XFS_LINUX_TEST=1 "$root/adapter" "$root/$which.img" "$2" "$1" </dev/null >>"$root/$which.log" 2>&1 &
pid=$!
for i in {1..100}; do
    if mountpoint -q "$2"; then exit 0; fi
    kill -0 "$pid" || { cat "$root/$which.log"; exit 1; }
    sleep .05
done
exit 1
HELPER
sed -i "s|ROOTPATH|$root|" helper
sudo install -m 755 helper "$helper"
sudo mount -t fuse.elysia elysia-test "$root/test"
findmnt --mountpoint "$root/test"
sudo sh -ec 'cd "$1"; mkdir x; echo ready > x/y; mv x/y marker; rmdir x; sync' _ "$root/test"
sudo umount "$root/test"
xfs_repair -n test.img
sudo mount -t fuse.elysia elysia-test "$root/test"
[[ $(sudo cat "$root/test/marker") == ready ]]
sudo rm "$root/test/marker"
sudo umount "$root/test"
echo 'PASS Rust FUSE mount, write, rename, repair check and remount'
git clone --depth 1 -b v2025.12.09 https://kernel.googlesource.com/pub/scm/fs/xfs/xfstests-dev suite ||
  git clone --depth 1 -b v2025.12.09 https://git.kernel.org/pub/scm/fs/xfs/xfstests-dev.git suite
cd suite
make -j2 > "$root/build.log" 2>&1 || { tail -60 "$root/build.log"; exit 1; }
for u in fsgqa fsgqa2 123456-fsgqa; do
    id "$u" &>/dev/null || sudo useradd -M "$u"
done
cat > local.config <<CFG
export TEST_DEV=elysia-test
export TEST_DIR=$root/test
export SCRATCH_DEV=elysia-scratch
export SCRATCH_MNT=$root/scratch
export FSTYP=fuse
export FUSE_SUBTYP=.elysia
export TEST_FS_MOUNT_OPTS="-oallow_other,default_permissions"
export MOUNT_OPTIONS="-oallow_other,default_permissions"
export RESULT_BASE=$RUNNER_TEMP/fstests-results
CFG
set +e
sudo timeout --kill-after=15s 900 ./check -fuse -g auto
status=$?
set -e
cleanup
trap - EXIT
for which in test scratch; do xfs_repair -n "$root/$which.img"; done
exit "$status"
