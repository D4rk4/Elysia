//! Dump a test tree for the fixture checker.
#[cfg(feature = "std")]
fn main() {
    use fs_xfs::{block_dev::FileBlockDevice, dir::FileType, disk_fs::DiskXfs};
    use std::io::Write;
    fn walk(fs: &DiskXfs<FileBlockDevice>, ino: u64, prefix: &str) {
        assert!(prefix.len() < 1024);
        let list = fs
            .readdir(ino)
            .unwrap_or_else(|e| panic!("read dir {prefix} ({ino}) {e:?}"));
        for entry in list {
            let path = format!("{prefix}/{}", entry.name);
            let ino = entry.ino;
            match entry.ftype {
                FileType::Directory => {
                    println!("d {path}");
                    walk(fs, ino, &path);
                }
                FileType::Symlink => {
                    println!(
                        "l {path} {}",
                        fs.readlink(ino)
                            .unwrap_or_else(|e| panic!("link {path} {e:?}"))
                    );
                }
                FileType::Regular => {
                    let size = fs.getattr(ino).unwrap().size;
                    println!("f {path} {size}");
                    let mut off = 0;
                    while off < size {
                        let b = fs
                            .read(ino, off, 1 << 20)
                            .unwrap_or_else(|e| panic!("read {path} {e:?}"));
                        assert!(!b.is_empty());
                        off += b.len() as u64;
                        std::io::stdout().write_all(&b).unwrap();
                    }
                }
                _ => println!("o {path}"),
            }
        }
    }
    let dev = FileBlockDevice::open_read_only(std::env::args().nth(1).unwrap()).unwrap();
    let fs = DiskXfs::mount(dev).expect("mount");
    assert!(fs.is_read_only());
    eprintln!("replayed={}", fs.replayed_sectors());
    walk(&fs, fs.superblock().rootino, "");
}
#[cfg(not(feature = "std"))]
fn main() {}
