use super::sys::{self, Errno, EINTR};

const DT_UNKNOWN: u8 = 0;
const DT_REG: u8 = 8;
const DT_LNK: u8 = 10;
const RECLEN_OFFSET: usize = 16;
const TYPE_OFFSET: usize = 18;
const NAME_OFFSET: usize = 19;
const DIRENT_BUFFER: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirError {
    Open(Errno),
    Read(Errno),
}

fn entries(buf: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    let mut rest = buf;
    core::iter::from_fn(move || {
        let header = rest.get(..NAME_OFFSET)?;
        let reclen = usize::from(u16::from_ne_bytes([
            header[RECLEN_OFFSET],
            header[RECLEN_OFFSET + 1],
        ]));
        let record = rest.get(..reclen).filter(|_| reclen >= NAME_OFFSET)?;
        rest = &rest[reclen..];
        let name = &record[NAME_OFFSET..];
        let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
        Some((record[TYPE_OFFSET], &name[..end]))
    })
}

/// Calls `visit` with the name of every entry that may be a file. Symlinks are kept
/// because Kubernetes mounts secrets and config maps as symlinks.
pub fn for_each_file<E>(
    path: &[u8],
    visit: &mut dyn FnMut(&[u8]) -> Result<(), E>,
) -> Result<Result<(), E>, DirError> {
    let fd = sys::open_read(path).map_err(DirError::Open)?;
    let mut buf = [0u8; DIRENT_BUFFER];
    loop {
        let len = match sys::getdents64(&fd, &mut buf) {
            Ok(0) => return Ok(Ok(())),
            Ok(len) => len,
            Err(Errno(EINTR)) => continue,
            Err(e) => return Err(DirError::Read(e)),
        };
        for (kind, name) in entries(&buf[..len]) {
            if matches!(kind, DT_REG | DT_LNK | DT_UNKNOWN)
                && let Err(e) = visit(name)
            {
                return Ok(Err(e));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[test]
    fn files_and_symlinks_are_listed_but_not_directories() {
        let root = std::env::temp_dir().join(std::format!("sas-dir-{}", std::process::id()));
        std::fs::create_dir_all(root.join("nested")).expect("create test directory");
        std::fs::write(root.join("nl.conf"), b"").expect("write file");
        std::os::unix::fs::symlink("nl.conf", root.join("ch.conf")).expect("create symlink");

        let mut names = Vec::new();
        let path = root.as_os_str().as_encoded_bytes();
        let visited = for_each_file(path, &mut |name: &[u8]| -> Result<(), ()> {
            names.push(name.to_vec());
            Ok(())
        });
        std::fs::remove_dir_all(&root).expect("remove test directory");

        assert_eq!(visited, Ok(Ok(())));
        names.sort();
        assert_eq!(names, [b"ch.conf".to_vec(), b"nl.conf".to_vec()]);
    }

    #[test]
    fn missing_directory_fails_to_open() {
        let visited = for_each_file(b"/nonexistent-sas-dir", &mut |_: &[u8]| -> Result<(), ()> {
            Ok(())
        });
        assert!(matches!(visited, Err(DirError::Open(_))));
    }
}
