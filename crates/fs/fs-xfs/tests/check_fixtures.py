"""Compare XFS recovery with lamxfs Linux oracles, without mounting anything.

Run from the fs-xfs crate root with an existing checkout of
https://github.com/lamco-admin/lamxfs at f7b48b88d46bafb9cf07a3c54fe398fd21c6de2b.
Pass the path to its tests/fixtures directory. Requires zstd and cargo.
"""
import hashlib
import pathlib
import subprocess
import sys
import tempfile


def listed(binary, image):
    """For the pinned fixtures only: paths and symlink targets contain no newlines."""
    with subprocess.Popen([binary, image], stdout=subprocess.PIPE) as proc:
        entries = []
        for line in proc.stdout:
            text = line.decode().rstrip("\n")
            if text.startswith("f "):
                left = int(text.rsplit(" ", 1)[1])
                digest = hashlib.sha256()
                while left:
                    block = proc.stdout.read(min(left, 1 << 20))
                    if not block:
                        raise ValueError(f"short read of {text}")
                    digest.update(block)
                    left -= len(block)
                text += " " + digest.hexdigest()
            entries.append(text)
        if proc.wait():
            raise RuntimeError(f"failed to read {image}")
        return sorted(entries)


def main(root):
    import json
    binary = None
    cmd = ["cargo", "build", "--offline", "--example", "list_image", "--message-format=json"]
    for msg in subprocess.check_output(cmd, text=True).splitlines():
        item = json.loads(msg)
        if item.get("executable") and item["target"]["name"] == "list_image":
            binary = item["executable"]
    if not binary:
        raise RuntimeError("list_image executable missing")
    manifest = (root / "MANIFEST").read_text().splitlines()
    cases = ("dirty_churn dirty_idle dirty_kernel_update dirty_log dirty_parent dirty_torn "
             "dirty_wrapped default_7_1_tiny default_7_3_tiny modern nonrext64 lts618 "
             "metadir bs64k sect8k nrext64_upgraded wrapped_log dirblk8k bs1k_symlinks")
    for case in cases.split():
        name = "v5_" + case
        with tempfile.TemporaryDirectory() as work:
            img = pathlib.Path(work) / "fixture.img"
            subprocess.run(["zstd", "--sparse", "-qd", root / (name + ".img.zst"),
                            "-o", img], check=True)
            entries = listed(binary, img)
        if case.startswith(("dirty_", "default_")):
            expected = sorted((root / (name + ".tree")).read_text().splitlines())
            if entries != expected:
                raise ValueError((name, sorted(set(entries) ^ set(expected))[:3]))
        elif case == "dirblk8k":
            if sum(e.startswith("f /d/") for e in entries) != 400:
                raise ValueError(name)
        elif case == "bs1k_symlinks":
            if sum(e.startswith("l ") for e in entries) < 25:
                raise ValueError(name)
        else:
            hashes = {e.rsplit(" ", 2)[0][2:]: e.split()[-1]
                      for e in entries if e.startswith("f ")}
            checks = [line.split("|") for line in manifest if line.startswith(name + "|")]
            if not checks or any(hashes.get(path) != value for _, path, value in checks):
                raise ValueError(name)
        print(f"PASS {name} ({len(entries)} entries)")


if __name__ == "__main__":
    main(pathlib.Path(sys.argv[1]))
