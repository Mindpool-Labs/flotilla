//! The coordinator's secp256k1 key file.
//!
//! The file holds the 32-byte private scalar as 64 lowercase hex digits and nothing else. A new
//! key is written to a temporary file created with mode `0600`, flushed to disk, and then linked
//! into place. The link fails if a key file appeared in the meantime, so two processes that
//! start at once never end up holding different keys for one path.
//!
//! A key path that is a symbolic link, or anything other than a regular file, is refused. On
//! Unix, a key file that other users can read or write is refused, and the file opened must be
//! the one that was checked. An error while flushing the key directory is reported, not
//! ignored.

use std::fs;
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};

use flotilla_protocol::crypto::KeyError;
use flotilla_protocol::SigningKey;
use rand::Rng as _;
use zeroize::Zeroizing;

/// The number of hex digits in a key file.
const KEY_HEX_DIGITS: usize = 64;

/// A key file that cannot be read, written or used.
#[derive(Debug, thiserror::Error)]
pub enum KeyFileError {
    /// The file system refused an operation.
    #[error("key file {path}: {source}")]
    Io {
        /// The path of the file.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: io::Error,
    },
    /// The file does not hold 64 hex digits.
    #[error("key file {0} must hold exactly 64 hex digits")]
    Format(PathBuf),
    /// The digits are not a valid secp256k1 private key.
    #[error("key file {0} does not hold a valid secp256k1 private key: {1}")]
    Scalar(PathBuf, KeyError),
    /// Other users can read or write the file.
    #[error("key file {0} is accessible to other users; set its mode to 0600")]
    Permissions(PathBuf),
    /// The path is a symbolic link or not a regular file.
    #[error("key file {0} must be a regular file, not a symbolic link or other file type")]
    NotRegularFile(PathBuf),
}

/// Loads the key at `path`, or generates and stores a new key if no file exists there.
pub fn load_or_generate(path: &Path) -> Result<SigningKey, KeyFileError> {
    match load(path) {
        Ok(key) => Ok(key),
        Err(KeyFileError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            generate(path)
        }
        Err(other) => Err(other),
    }
}

/// Loads the key at `path`. The file must exist.
pub fn load(path: &Path) -> Result<SigningKey, KeyFileError> {
    let io_err = |source| KeyFileError::Io {
        path: path.to_path_buf(),
        source,
    };
    let checked = fs::symlink_metadata(path).map_err(io_err)?;
    if !checked.file_type().is_file() {
        return Err(KeyFileError::NotRegularFile(path.to_path_buf()));
    }
    let file = fs::File::open(path).map_err(io_err)?;
    let opened = file.metadata().map_err(io_err)?;
    if !opened.is_file() || !same_file(&checked, &opened) {
        // The path changed between the check and the open.
        return Err(KeyFileError::NotRegularFile(path.to_path_buf()));
    }
    check_permissions(path, &opened)?;
    let mut text = Zeroizing::new(String::new());
    file.take(1024)
        .read_to_string(&mut text)
        .map_err(|_| KeyFileError::Format(path.to_path_buf()))?;
    parse_key(path, text.trim())
}

fn parse_key(path: &Path, digits: &str) -> Result<SigningKey, KeyFileError> {
    let digits = digits.strip_prefix("0x").unwrap_or(digits);
    if digits.len() != KEY_HEX_DIGITS || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(KeyFileError::Format(path.to_path_buf()));
    }
    let mut scalar = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(digits, scalar.as_mut_slice())
        .map_err(|_| KeyFileError::Format(path.to_path_buf()))?;
    SigningKey::from_bytes(&scalar).map_err(|e| KeyFileError::Scalar(path.to_path_buf(), e))
}

#[cfg(unix)]
fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
fn same_file(_a: &fs::Metadata, _b: &fs::Metadata) -> bool {
    true
}

#[cfg(unix)]
fn check_permissions(path: &Path, meta: &fs::Metadata) -> Result<(), KeyFileError> {
    use std::os::unix::fs::PermissionsExt as _;
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(KeyFileError::Permissions(path.to_path_buf()));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_permissions(_path: &Path, _meta: &fs::Metadata) -> Result<(), KeyFileError> {
    Ok(())
}

fn generate(path: &Path) -> Result<SigningKey, KeyFileError> {
    let key = random_key();
    let digits = Zeroizing::new(hex::encode(key.to_bytes().as_slice()));

    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let io_at = |p: &Path| {
        let p = p.to_path_buf();
        move |source| KeyFileError::Io { path: p, source }
    };
    fs::create_dir_all(&dir).map_err(io_at(&dir))?;

    let suffix: u64 = rand::rng().next_u64();
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "key".to_owned());
    let tmp = dir.join(format!(".{file_name}.{suffix:016x}.tmp"));

    let written = write_new_private(&tmp, digits.as_bytes());
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(io_at(&tmp)(e));
    }
    // A hard link refuses an existing target, unlike a rename.
    let linked = fs::hard_link(&tmp, path);
    let _ = fs::remove_file(&tmp);
    match linked {
        Ok(()) => {
            sync_dir(&dir).map_err(io_at(&dir))?;
            Ok(key)
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => load(path),
        Err(e) => Err(io_at(path)(e)),
    }
}

fn random_key() -> SigningKey {
    let mut rng = rand::rng();
    loop {
        let mut scalar = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(scalar.as_mut_slice());
        if let Ok(key) = SigningKey::from_bytes(&scalar) {
            return key;
        }
    }
}

fn write_new_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.write_all(b"\n")?;
    file.sync_all()
}

/// Flushes a directory entry to disk, so a new link in it survives a crash.
fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        fs::File::open(dir)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_then_reloads_the_same_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("coordinator.key");
        let first = load_or_generate(&path).unwrap();
        let second = load_or_generate(&path).unwrap();
        assert_eq!(first.address(), second.address());

        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(text.trim().len(), KEY_HEX_DIGITS);
        let leftovers: Vec<_> = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(leftovers.len(), 1, "temporary files remain: {leftovers:?}");
    }

    #[cfg(unix)]
    #[test]
    fn new_key_files_are_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k");
        load_or_generate(&path).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_a_key_file_other_users_can_read() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k");
        load_or_generate(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            load_or_generate(&path),
            Err(KeyFileError::Permissions(_))
        ));
    }

    #[test]
    fn refuses_malformed_key_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k");
        write_new_private(&path, b"not a key").unwrap();
        assert!(matches!(load(&path), Err(KeyFileError::Format(_))));

        let zero = dir.path().join("zero");
        write_new_private(&zero, "0".repeat(64).as_bytes()).unwrap();
        assert!(matches!(load(&zero), Err(KeyFileError::Scalar(_, _))));
    }

    #[test]
    fn loads_a_known_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k");
        let digits = format!("{}01", "0".repeat(62));
        write_new_private(&path, digits.as_bytes()).unwrap();
        let key = load(&path).unwrap();
        // The address of the private key 1.
        assert_eq!(
            hex::encode(key.address()),
            "7e5f4552091a69125d5dfcb7b8c2659029395bdf"
        );
    }

    #[cfg(unix)]
    #[test]
    fn refuses_a_symbolic_link() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        load_or_generate(&real).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(matches!(load(&link), Err(KeyFileError::NotRegularFile(_))));
        assert!(matches!(
            load_or_generate(&link),
            Err(KeyFileError::NotRegularFile(_))
        ));

        // A dangling link is refused too, and no key is written through it.
        let dangling = dir.path().join("dangling");
        std::os::unix::fs::symlink(dir.path().join("absent"), &dangling).unwrap();
        assert!(matches!(
            load_or_generate(&dangling),
            Err(KeyFileError::NotRegularFile(_))
        ));
        assert!(!dir.path().join("absent").exists());
    }

    #[test]
    fn refuses_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            load(dir.path()),
            Err(KeyFileError::NotRegularFile(_))
        ));
    }

    #[test]
    fn a_missing_file_is_reported_as_not_found() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            load(&dir.path().join("none")),
            Err(KeyFileError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound
        ));
    }

    #[cfg(unix)]
    #[test]
    fn directory_sync_errors_are_reported() {
        let dir = tempfile::tempdir().unwrap();
        assert!(sync_dir(dir.path()).is_ok());
        assert!(sync_dir(&dir.path().join("absent")).is_err());
    }

    #[test]
    fn concurrent_generation_settles_on_one_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k");
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let path = path.clone();
                std::thread::spawn(move || load_or_generate(&path).map(|k| k.address()))
            })
            .collect();
        let addresses: Vec<_> = handles
            .into_iter()
            .map(|h| h.join().unwrap().unwrap())
            .collect();
        assert!(addresses.windows(2).all(|w| w[0] == w[1]));
    }
}
