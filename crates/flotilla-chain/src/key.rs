//! The private key file of a signing account.
//!
//! The file holds the 32-byte secp256k1 scalar as 64 hex digits, with an optional `0x` prefix
//! and surrounding whitespace, and nothing else. The loader refuses:
//!
//! - a path that is a symbolic link, a directory or any other non-regular file;
//! - on Unix, a file that the group or other users can read, write or execute (the mode must
//!   grant nothing outside `0o700`, so `0600` and `0400` pass);
//! - a file longer than [`MAX_KEY_FILE_BYTES`], text that is not 64 hex digits, and a scalar
//!   that is zero or not below the curve order.
//!
//! The file is opened once, and every check is made on the open handle, so the file cannot be
//! swapped between a check and the read. On Unix the open does not follow a symbolic link
//! (`O_NOFOLLOW`) and does not block on a FIFO or a device (`O_NONBLOCK`).
//!
//! Every buffer that holds key text or key bytes is zeroized when it is dropped. No error and
//! no `Debug` output holds key material.

use std::fs;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};

use alloy::primitives::B256;
use alloy::signers::local::PrivateKeySigner;
use flotilla_protocol::{Address, SigningKey};
use zeroize::{Zeroize as _, Zeroizing};

/// The longest key file the loader reads, in bytes.
pub const MAX_KEY_FILE_BYTES: u64 = 1024;

/// The number of hex digits in a key.
const KEY_HEX_DIGITS: usize = 64;

/// A key file that cannot be loaded.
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
    /// The path is a symbolic link or not a regular file, or it changed while it was opened.
    #[error("key file {0} must be a regular file, not a symbolic link or other file type")]
    NotRegularFile(PathBuf),
    /// The group or other users have access to the file.
    #[error(
        "key file {path} has mode {mode:o}; group and other users must have no access (use 0600)"
    )]
    Permissions {
        /// The path of the file.
        path: PathBuf,
        /// The permission bits of the file.
        mode: u32,
    },
    /// The file does not hold exactly 64 hex digits.
    #[error("key file {0} must hold exactly 64 hex digits")]
    Format(PathBuf),
    /// The digits are not a valid secp256k1 private key.
    #[error("key file {0} does not hold a valid secp256k1 private key")]
    Scalar(PathBuf),
}

/// A secp256k1 private scalar that is zeroized when dropped.
///
/// It has no `Clone`, and its `Debug` output names only the account address.
pub struct SecretKey {
    bytes: Zeroizing<[u8; 32]>,
    address: Address,
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretKey(0x{})", hex::encode(self.address))
    }
}

impl SecretKey {
    /// Checks `bytes` as a secp256k1 scalar.
    pub fn from_bytes(bytes: Zeroizing<[u8; 32]>) -> Option<Self> {
        let address = SigningKey::from_bytes(&bytes).ok()?.address();
        Some(Self { bytes, address })
    }

    /// The account this key signs for.
    pub fn address(&self) -> Address {
        self.address
    }

    /// The scalar bytes. For handing to a signer only.
    pub fn expose(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// An alloy signer for this key.
    pub fn signer(&self) -> PrivateKeySigner {
        let mut word = B256::from(*self.bytes);
        let signer = PrivateKeySigner::from_bytes(&word)
            .expect("the scalar was checked when the key was built");
        word.0.zeroize();
        signer
    }
}

/// Loads the private key at `path`.
pub fn load_secret_key(path: &Path) -> Result<SecretKey, KeyFileError> {
    let io_err = |source| KeyFileError::Io {
        path: path.to_path_buf(),
        source,
    };
    let file = open_key_file(path)?;
    let opened = file.metadata().map_err(io_err)?;
    if !opened.is_file() {
        return Err(KeyFileError::NotRegularFile(path.to_path_buf()));
    }
    check_permissions(path, &opened)?;

    let mut text = Zeroizing::new(Vec::with_capacity(KEY_HEX_DIGITS + 4));
    file.take(MAX_KEY_FILE_BYTES + 1)
        .read_to_end(&mut text)
        .map_err(io_err)?;
    if text.len() as u64 > MAX_KEY_FILE_BYTES {
        return Err(KeyFileError::Format(path.to_path_buf()));
    }
    let digits = text.trim_ascii();
    let digits = digits.strip_prefix(b"0x").unwrap_or(digits);
    if digits.len() != KEY_HEX_DIGITS || !digits.iter().all(u8::is_ascii_hexdigit) {
        return Err(KeyFileError::Format(path.to_path_buf()));
    }
    let mut scalar = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(digits, scalar.as_mut_slice())
        .map_err(|_| KeyFileError::Format(path.to_path_buf()))?;
    SecretKey::from_bytes(scalar).ok_or_else(|| KeyFileError::Scalar(path.to_path_buf()))
}

/// Loads the private key at `path` as an alloy signer.
pub fn load_signer(path: &Path) -> Result<PrivateKeySigner, KeyFileError> {
    Ok(load_secret_key(path)?.signer())
}

/// Opens `path` for reading without following a final symbolic link and without blocking.
#[cfg(unix)]
fn open_key_file(path: &Path) -> Result<fs::File, KeyFileError> {
    use std::os::unix::fs::OpenOptionsExt as _;
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|source| {
            // The open has already failed, so this second look only names the reason.
            let is_link = fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink());
            if is_link || source.raw_os_error() == Some(libc::ELOOP) {
                KeyFileError::NotRegularFile(path.to_path_buf())
            } else {
                KeyFileError::Io {
                    path: path.to_path_buf(),
                    source,
                }
            }
        })
}

/// Opens `path` for reading.
#[cfg(not(unix))]
fn open_key_file(path: &Path) -> Result<fs::File, KeyFileError> {
    fs::File::open(path).map_err(|source| KeyFileError::Io {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(unix)]
fn check_permissions(path: &Path, meta: &fs::Metadata) -> Result<(), KeyFileError> {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = meta.permissions().mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(KeyFileError::Permissions {
            path: path.to_path_buf(),
            mode,
        });
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_permissions(_path: &Path, _meta: &fs::Metadata) -> Result<(), KeyFileError> {
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use flotilla_protocol::keccak256;
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt as _;

    const ORDER_HEX: &str = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";

    fn write_key(dir: &Path, name: &str, contents: &str, mode: u32) -> PathBuf {
        let path = dir.join(name);
        let mut file = fs::File::create(&path).unwrap();
        file.write_all(contents.as_bytes()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    fn scalar_hex() -> String {
        hex::encode(keccak256(b"provider"))
    }

    #[test]
    fn a_private_regular_file_loads_and_matches_the_protocol_key() {
        let dir = tempfile::tempdir().unwrap();
        let expected = SigningKey::from_bytes(&keccak256(b"provider")).unwrap();
        for (name, text, mode) in [
            ("plain", scalar_hex(), 0o600),
            ("prefixed", format!("0x{}\n", scalar_hex()), 0o600),
            (
                "upper",
                format!("  {}\r\n", scalar_hex().to_uppercase()),
                0o400,
            ),
        ] {
            let path = write_key(dir.path(), name, &text, mode);
            let key = load_secret_key(&path).unwrap();
            assert_eq!(key.address(), expected.address(), "{name}");
            assert_eq!(key.expose(), &*expected.to_bytes());
            let signer = load_signer(&path).unwrap();
            assert_eq!(signer.address().into_array(), expected.address());
            assert_eq!(signer.chain_id(), None);
        }
    }

    #[test]
    fn group_or_other_access_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        for mode in [0o644, 0o640, 0o604, 0o660, 0o606, 0o610, 0o601, 0o777] {
            let path = write_key(dir.path(), &format!("k{mode:o}"), &scalar_hex(), mode);
            match load_secret_key(&path) {
                Err(KeyFileError::Permissions { mode: m, .. }) => assert_eq!(m, mode),
                other => panic!("mode {mode:o}: {other:?}"),
            }
        }
    }

    #[test]
    fn symbolic_links_and_other_file_types_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let target = write_key(dir.path(), "target", &scalar_hex(), 0o600);
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(matches!(
            load_secret_key(&link),
            Err(KeyFileError::NotRegularFile(_))
        ));
        let sub = dir.path().join("dir");
        fs::create_dir(&sub).unwrap();
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(matches!(
            load_secret_key(&sub),
            Err(KeyFileError::NotRegularFile(_))
        ));
        match load_secret_key(&dir.path().join("absent")) {
            Err(KeyFileError::Io { source, .. }) => {
                assert_eq!(source.kind(), io::ErrorKind::NotFound)
            }
            other => panic!("{other:?}"),
        }
        // A link to a directory is refused as a link, before the directory is opened.
        let dir_link = dir.path().join("dir-link");
        std::os::unix::fs::symlink(&sub, &dir_link).unwrap();
        assert!(matches!(
            load_secret_key(&dir_link),
            Err(KeyFileError::NotRegularFile(_))
        ));
    }

    #[test]
    fn a_fifo_is_refused_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("fifo");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());
        fs::set_permissions(&fifo, fs::Permissions::from_mode(0o600)).unwrap();
        // With no writer, a blocking open of a FIFO would never return.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(load_secret_key(&fifo).map(|_| ())));
        let result = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("opening a FIFO must not block");
        assert!(matches!(result, Err(KeyFileError::NotRegularFile(_))));
    }

    #[test]
    fn malformed_text_and_invalid_scalars_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let cases = [
            ("short", scalar_hex()[..62].to_owned()),
            ("long", format!("{}00", scalar_hex())),
            ("nonhex", format!("{}zz", &scalar_hex()[..62])),
            ("two", format!("{} {}", scalar_hex(), scalar_hex())),
            ("empty", String::new()),
            ("huge", "0".repeat(2048)),
        ];
        for (name, text) in cases {
            let path = write_key(dir.path(), name, &text, 0o600);
            assert!(
                matches!(load_secret_key(&path), Err(KeyFileError::Format(_))),
                "{name}"
            );
        }
        for (name, text) in [("zero", "0".repeat(64)), ("order", ORDER_HEX.to_owned())] {
            let path = write_key(dir.path(), name, &text, 0o600);
            assert!(
                matches!(load_secret_key(&path), Err(KeyFileError::Scalar(_))),
                "{name}"
            );
        }
    }

    #[test]
    fn no_error_or_debug_output_holds_the_secret() {
        let dir = tempfile::tempdir().unwrap();
        let secret = scalar_hex();
        let path = write_key(dir.path(), "k", &secret, 0o600);
        let key = load_secret_key(&path).unwrap();
        let shown = format!("{key:?}");
        assert!(!shown.contains(&secret));
        assert_eq!(
            shown,
            format!("SecretKey(0x{})", hex::encode(key.address()))
        );

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let err = load_secret_key(&path).unwrap_err();
        assert!(!err.to_string().contains(&secret));
        assert!(!format!("{err:?}").contains(&secret));
        let bad = write_key(dir.path(), "bad", &format!("{}x", &secret[..63]), 0o600);
        let err = load_secret_key(&bad).unwrap_err();
        assert!(!err.to_string().contains(&secret[..63]));
        assert!(!format!("{err:?}").contains(&secret[..63]));
    }
}
