//! The warden's files: its share key, and the deals its shares are in.
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use wardens_node::{Result, Vault};

/// A directory that only its owner can read. A file is there whole or not at all, even after a crash.
pub struct Files(PathBuf);

impl Files {
    pub fn open(path: &Path) -> Result<Self> {
        DirBuilder::new().recursive(true).mode(0o700).create(path).map_err(at(path))?;
        Ok(Self(path.into()))
    }
}

/// Writes a file that only its owner can read, where a caller wants it. It must not be there yet.
pub fn write_new(path: &Path, contents: &[u8]) -> Result<()> {
    let write = || {
        let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
        file.write_all(contents)?;
        file.sync_all()
    };
    write().map_err(at(path))
}

/// Reads a file that a caller names, if it is no larger than `most` bytes.
pub fn read(path: &Path, most: u64) -> Result<Vec<u8>> {
    // Something else, a pipe for one, may never come to an end.
    if !fs::metadata(path).map_err(at(path))?.is_file() {
        return Err(format!("{}: it is not a file", path.display()));
    }
    let mut contents = Vec::new();
    let mut read = || File::open(path)?.take(most + 1).read_to_end(&mut contents);
    let length = read().map_err(at(path))?;
    if length as u64 > most {
        return Err(format!("{}: it is too large", path.display()));
    }
    Ok(contents)
}

fn at(path: &Path) -> impl Fn(std::io::Error) -> String + '_ {
    move |error| format!("{}: {error}", path.display())
}

impl Vault for Files {
    fn save(&self, name: &str, contents: &[u8]) -> Result<()> {
        let (path, new) = (self.0.join(name), self.0.join(format!("{name}.new")));
        let write = || {
            let mut file = OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&new)?;
            file.write_all(contents)?;
            file.sync_all()?;
            fs::rename(&new, &path)?;
            File::open(&self.0)?.sync_all()
        };
        write().map_err(at(&path))
    }

    fn load(&self, name: &str) -> Result<Option<Vec<u8>>> {
        let path = self.0.join(name);
        match fs::read(&path) {
            Ok(contents) => Ok(Some(contents)),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(at(&path)(error)),
        }
    }

    fn remove(&self, name: &str) -> Result<()> {
        let path = self.0.join(name);
        match fs::remove_file(&path) {
            Err(error) if error.kind() != ErrorKind::NotFound => Err(at(&path)(error)),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    #[test]
    fn files_are_kept_and_private() {
        let path = std::env::temp_dir().join(format!("wardens-files-{}", std::process::id()));
        let files = Files::open(&path.join("warden")).unwrap();
        assert_eq!(files.load("key"), Ok(None));
        files.save("key", b"one").unwrap();
        files.save("key", b"two").unwrap();
        assert_eq!(Files::open(&path.join("warden")).unwrap().load("key"), Ok(Some(b"two".to_vec())));
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&path.join("warden")), mode(&path.join("warden/key"))), (0o700, 0o600));
        files.remove("key").unwrap();
        files.remove("key").unwrap();
        assert_eq!(files.load("key"), Ok(None));
        fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn only_files_of_a_fair_size_are_read() {
        let path = std::env::temp_dir().join(format!("wardens-read-{}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        let (file, pipe) = (path.join("file"), path.join("pipe"));
        write_new(&file, b"12345").unwrap();
        assert_eq!(read(&file, 5), Ok(b"12345".to_vec()));
        assert!(read(&file, 4).is_err());
        assert!(std::process::Command::new("mkfifo").arg(&pipe).status().unwrap().success());
        // Nobody writes to it, so opening it would wait for ever.
        for other in [&pipe, &path, &path.join("none")] {
            assert!(read(other, 5).is_err());
        }
        fs::remove_dir_all(&path).unwrap();
    }
}
