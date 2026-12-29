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
# xfstests stops the test's systemd scope after each case. The FUSE
# server must instead live until umount. Serialize reuse of each image.
unit=elysia-$which-$$-${RANDOM}
systemd-run --quiet --collect --unit="$unit" --service-type=exec \
    --property="StandardOutput=append:$root/$which.log" \
    --property="StandardError=append:$root/$which.log" \
    --setenv=ELYSIA_XFS_LINUX_TEST=1 --setenv="ELYSIA_MOUNT_OPTS=${*:3}" \
    /usr/bin/flock -w 8 "$root/$which.lock" "$root/adapter" "$root/$which.img" "$2" "$1"
for i in {1..200}; do
    if mountpoint -q "$2"; then exit 0; fi
    systemctl is-active --quiet "$unit" || { tail -20 "$root/$which.log"; exit 1; }
    sleep .05
done
systemctl stop "$unit"
exit 1
HELPER
sed -i "s|ROOTPATH|$root|" helper
sudo install -m 755 helper "$helper"
sudo mount -t fuse.elysia elysia-test "$root/test"
findmnt --mountpoint "$root/test"
sudo sh -ec 'cd "$1"; mkdir x; echo ready > x/y; mv x/y marker; rmdir x; sync' _ "$root/test"
sudo python3 - "$root/test/marker" <<'PYTEST'
import os,sys
file = sys.argv[1]
os.setxattr(file, "user.check", b"v1", os.XATTR_CREATE)
os.setxattr(file, "user.check", b"v2", os.XATTR_REPLACE)
assert "user.check" in os.listxattr(file)
assert os.getxattr(file, "user.check") == b"v2"
PYTEST
sudo umount "$root/test"
xfs_repair -n test.img
sudo mount -t fuse.elysia elysia-test "$root/test"
[[ $(sudo cat "$root/test/marker") == ready ]]
sudo python3 - "$root/test/marker" <<'PYTEST'
import os,sys
assert os.getxattr(sys.argv[1], "user.check") == b"v2"
os.removexattr(sys.argv[1], "user.check")
PYTEST
sudo rm "$root/test/marker"
sudo umount "$root/test"
echo 'PASS Rust FUSE mount, write, rename, repair check and remount'
timeout 90 git clone --depth 1 -b v2025.12.09 https://kernel.googlesource.com/pub/scm/fs/xfs/xfstests-dev suite ||
  timeout 90 git clone --depth 1 -b v2025.12.09 https://git.kernel.org/pub/scm/fs/xfs/xfstests-dev.git suite
cd suite
[[ $(git rev-parse HEAD) == df16c93a89d3a2f47cacf75c52c3d46a4fb06b93 ]]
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
# The helper supplies allow_other and default_permissions itself.
export FUSE_MOUNT_OPTIONS=""
export RESULT_BASE=$RUNNER_TEMP/fstests-results
CFG
# Keep the short regression job independent of the longer auto run.
sudo mount -t fuse.elysia elysia-test "$root/test"
case "${1:-auto}" in
    regressions) set -- 180 ./check -fuse generic/001 generic/002 generic/003 generic/005 generic/020 generic/025 generic/035 generic/078 ;;
    auto) set -- 900 ./check -fuse -g auto ;;
    *) exit 2 ;;
esac
set +e
sudo timeout --kill-after=15s "$@"
status=$?
echo "xfstests exit $status"
for log in "$root/test.log" "$root/scratch.log"; do
    if [[ -f $log ]]; then tail -20 "$log"; fi
done
if [[ -d $RUNNER_TEMP/fstests-results ]]; then
    sudo find "$RUNNER_TEMP/fstests-results" -type f -name '*.out.bad' -exec head -16 {} \; | head -100
    if [[ -f $RUNNER_TEMP/fstests-results/generic/035.full ]]; then
        sudo tail -30 "$RUNNER_TEMP/fstests-results/generic/035.full"
    fi
fi
set -e
cleanup
trap - EXIT
for which in test scratch; do xfs_repair -n "$root/$which.img"; done
exit "$status"
