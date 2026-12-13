//! The provider's signing key on disk.
//!
//! The key file holds one secp256k1 private key as 64 hex characters. On Unix the file is
//! created with mode `0600`, and a key file that other users can read is refused. The key path
//! must name a regular file: a symbolic link, a directory, a pipe or a device is refused
//! before it is opened. A new key is written to a temporary file in the same directory,
//! synced, and then linked to its final name, so a reader never sees a partial key and a key
//! that is already there is never replaced.
//!
//! No function in this module writes the private key to a log, an error or a `Debug` output.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use flotilla_protocol::SigningKey;
use zeroize::Zeroizing;

/// The number of hex characters in a key file.
const KEY_HEX_CHARS: usize = 64;

/// The largest key file this module reads, in bytes. A key file is 64 characters and an
/// optional line ending.
const MAX_KEY_FILE_BYTES: u64 = 256;

/// A key file that cannot be read, checked or written.
#[derive(Debug, thiserror::Error)]
pub enum KeyFileError {
    /// The file system refused an operation on the key file.
    #[error("the key file {path} could not be {action}: {source}")]
    Io {
        /// The key file path.
        path: PathBuf,
        /// What the module tried to do: `read`, `written` or `created`.
        action: &'static str,
        /// The file system error.
        source: io::Error,
    },
    /// Other users can read or write the key file.
    #[error("the key file {path} has mode {mode:04o}, but it must not be open to other users (use 0600)")]
    Permissions {
        /// The key file path.
        path: PathBuf,
        /// The permission bits found.
        mode: u32,
    },
    /// The file does not hold exactly 64 hex characters.
    #[error("the key file {path} must hold exactly 64 hex characters")]
    Format {
        /// The key file path.
        path: PathBuf,
    },
    /// The 32 bytes are not a valid secp256k1 private key.
    #[error("the key file {path} does not hold a valid secp256k1 private key")]
    Scalar {
        /// The key file path.
        path: PathBuf,
    },
    /// The key path names a symbolic link, a directory, a pipe or a device.
    #[error("the key path {path} must name a regular file, not a symbolic link or a special file")]
    NotRegular {
        /// The key path.
        path: PathBuf,
    },
    /// The path has no file name, so no key file can be created there.
    #[error("the key path {path} does not name a file")]
    NotAFile {
        /// The key path.
        path: PathBuf,
    },
}

fn io_error(path: &Path, action: &'static str, source: io::Error) -> KeyFileError {
    KeyFileError::Io {
        path: path.to_path_buf(),
        action,
        source,
    }
}

/// Loads the signing key at `path`, or generates one there when the file does not exist.
///
/// A generated key comes from the operating system's random source. The parent directory is
/// created when it is missing.
pub fn load_or_generate_key(path: &Path) -> Result<SigningKey, KeyFileError> {
    match load_key(path) {
        Ok(key) => Ok(key),
        Err(KeyFileError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            generate_key(path)
        }
        Err(other) => Err(other),
    }
}

/// Loads the signing key at `path`.
///
/// The path is checked before it is opened, and it is not followed when it is a symbolic
/// link. So a link cannot point the agent at another file, and a pipe cannot make it wait.
pub fn load_key(path: &Path) -> Result<SigningKey, KeyFileError> {
    let not_regular = || KeyFileError::NotRegular {
        path: path.to_path_buf(),
    };
    let named = fs::symlink_metadata(path).map_err(|e| io_error(path, "read", e))?;
    if !named.file_type().is_file() {
        return Err(not_regular());
    }
    let file = File::open(path).map_err(|e| io_error(path, "read", e))?;
    let metadata = file.metadata().map_err(|e| io_error(path, "read", e))?;
    // The open file must be the file that was checked, so a name that changes between the
    // check and the open is refused.
    if !metadata.file_type().is_file() || !same_file(&named, &metadata) {
        return Err(not_regular());
    }
    check_permissions(path, &metadata)?;
    if metadata.len() > MAX_KEY_FILE_BYTES {
        return Err(KeyFileError::Format {
            path: path.to_path_buf(),
        });
    }

    let mut text = Zeroizing::new(Vec::with_capacity(MAX_KEY_FILE_BYTES as usize));
    io::Read::read_to_end(&mut io::Read::take(file, MAX_KEY_FILE_BYTES + 1), &mut text)
        .map_err(|e| io_error(path, "read", e))?;

    let trimmed = trim_line_ending(&text);
    if trimmed.len() != KEY_HEX_CHARS {
        return Err(KeyFileError::Format {
            path: path.to_path_buf(),
        });
    }
    let mut scalar = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(trimmed, &mut *scalar).map_err(|_| KeyFileError::Format {
        path: path.to_path_buf(),
    })?;
    SigningKey::from_bytes(&scalar).map_err(|_| KeyFileError::Scalar {
        path: path.to_path_buf(),
    })
}

fn trim_line_ending(text: &[u8]) -> &[u8] {
    let mut end = text.len();
    while end > 0 && matches!(text[end - 1], b'\n' | b'\r') {
        end -= 1;
    }
    &text[..end]
}

#[cfg(unix)]
fn same_file(named: &fs::Metadata, opened: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    named.dev() == opened.dev() && named.ino() == opened.ino()
}

#[cfg(not(unix))]
fn same_file(_named: &fs::Metadata, _opened: &fs::Metadata) -> bool {
    true
}

#[cfg(unix)]
fn check_permissions(path: &Path, metadata: &fs::Metadata) -> Result<(), KeyFileError> {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(KeyFileError::Permissions {
            path: path.to_path_buf(),
            mode,
        });
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_permissions(_path: &Path, _metadata: &fs::Metadata) -> Result<(), KeyFileError> {
    Ok(())
}

/// Generates a key and stores it at `path`. When another process stores a key there first,
/// that key is loaded and the generated key is discarded.
fn generate_key(path: &Path) -> Result<SigningKey, KeyFileError> {
    let file_name = path.file_name().ok_or_else(|| KeyFileError::NotAFile {
        path: path.to_path_buf(),
    })?;
    let directory = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    fs::create_dir_all(&directory).map_err(|e| io_error(path, "created", e))?;

    let (key, scalar) = random_key();
    let hex_text = Zeroizing::new(hex::encode(&scalar[..]));

    let mut suffix = [0u8; 8];
    rand::fill(&mut suffix);
    let mut temp_name = std::ffi::OsString::from(".");
    temp_name.push(file_name);
    temp_name.push(format!(".{}.tmp", hex::encode(suffix)));
    let temp_path = directory.join(temp_name);

    let written = write_private_file(&temp_path, hex_text.as_bytes())
        .map_err(|e| io_error(path, "written", e));
    if let Err(error) = written {
        let _ = fs::remove_file(&temp_path);
        return Err(error);
    }

    let placed = place_without_replacing(&temp_path, path, hex_text.as_bytes());
    let _ = fs::remove_file(&temp_path);
    match placed {
        Ok(Placed::Ours) => {
            // The key is in use only after its name is on the disk.
            sync_directory(&directory).map_err(|e| io_error(path, "created", e))?;
            Ok(key)
        }
        Ok(Placed::AlreadyThere) => load_key(path),
        Err(error) => Err(io_error(path, "created", error)),
    }
}

fn random_key() -> (SigningKey, Zeroizing<[u8; 32]>) {
    loop {
        let mut scalar = Zeroizing::new([0u8; 32]);
        rand::fill(&mut scalar[..]);
        // Only zero and values at or above the curve order are refused, so this loop repeats
        // with a probability below 2^-127.
        if let Ok(key) = SigningKey::from_bytes(&scalar) {
            return (key, scalar);
        }
    }
}

/// Creates a private file at `path`. The create fails when the name exists, also when the
/// name is a symbolic link.
fn create_private_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options.open(path)
}

fn write_private_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    let mut file = create_private_file(path)?;
    file.write_all(contents)?;
    file.sync_all()
}

enum Placed {
    Ours,
    AlreadyThere,
}

/// Gives the temporary file its final name without replacing a file that is already there.
///
/// A hard link fails when the final name exists, so two processes that start together cannot
/// overwrite each other's key. On a file system with no hard links, the key is written to the
/// final name with an exclusive create, which also fails when the name exists. No step of
/// either way can replace an existing file. The caller removes the temporary file.
fn place_without_replacing(temp_path: &Path, path: &Path, contents: &[u8]) -> io::Result<Placed> {
    match fs::hard_link(temp_path, path) {
        Ok(()) => Ok(Placed::Ours),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(Placed::AlreadyThere),
        Err(_) => create_without_replacing(path, contents),
    }
}

/// Writes `contents` to a new private file at `path`. When the name exists, nothing is
/// written.
fn create_without_replacing(path: &Path, contents: &[u8]) -> io::Result<Placed> {
    let mut file = match create_private_file(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            return Ok(Placed::AlreadyThere)
        }
        Err(error) => return Err(error),
    };
    // Only this call made the file, so a partial file is removed when the write fails.
    if let Err(error) = file.write_all(contents).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(error);
    }
    Ok(Placed::Ours)
}

/// Syncs the directory entry, so the new name survives a power loss.
#[cfg(unix)]
fn sync_directory(directory: &Path) -> io::Result<()> {
    File::open(directory)?.sync_all()
}

/// A platform that cannot open a directory has no such step.
#[cfg(not(unix))]
fn sync_directory(_directory: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_missing_key_is_generated_and_then_loaded_again() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("provider.key");

        let first = load_or_generate_key(&path).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(text.len(), 64);
        assert!(text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));

        let second = load_or_generate_key(&path).unwrap();
        assert_eq!(first.address(), second.address());
        assert_eq!(entries(dir.path()), vec!["provider.key".to_string()]);
    }

    #[cfg(unix)]
    #[test]
    fn a_generated_key_file_has_mode_0600() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("provider.key");
        load_or_generate_key(&path).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn a_key_file_open_to_other_users_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("provider.key");
        load_or_generate_key(&path).unwrap();
        for mode in [0o644, 0o640, 0o604, 0o660] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            match load_or_generate_key(&path) {
                Err(KeyFileError::Permissions { mode: found, .. }) => assert_eq!(found, mode),
                other => panic!("mode {mode:o} gave {other:?}"),
            }
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        assert!(load_or_generate_key(&path).is_ok());
    }

    #[test]
    fn missing_parent_directories_are_created() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a").join("b").join("provider.key");
        let key = load_or_generate_key(&path).unwrap();
        assert_eq!(load_key(&path).unwrap().address(), key.address());
    }

    #[test]
    fn two_generated_keys_differ() {
        let dir = tempfile::tempdir().unwrap();
        let a = load_or_generate_key(&dir.path().join("a.key")).unwrap();
        let b = load_or_generate_key(&dir.path().join("b.key")).unwrap();
        assert_ne!(a.address(), b.address());
    }

    fn write_key_text(path: &Path, text: &str) {
        write_private_file(path, text.as_bytes()).unwrap();
    }

    #[test]
    fn a_known_key_loads_to_its_known_address() {
        // The private key 1 has a published address.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("one.key");
        write_key_text(&path, &format!("{}1\n", "0".repeat(63)));
        let key = load_or_generate_key(&path).unwrap();
        assert_eq!(
            hex::encode(key.address()),
            "7e5f4552091a69125d5dfcb7b8c2659029395bdf"
        );
    }

    #[test]
    fn a_malformed_key_file_is_refused_and_left_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let cases = [
            ("empty.key", String::new()),
            ("short.key", "ab".repeat(31)),
            ("long.key", "ab".repeat(33)),
            ("nothex.key", "zz".repeat(32)),
            ("prefixed.key", format!("0x{}", "ab".repeat(31))),
            ("huge.key", "ab".repeat(4096)),
        ];
        for (name, text) in cases {
            let path = dir.path().join(name);
            write_key_text(&path, &text);
            assert!(
                matches!(
                    load_or_generate_key(&path),
                    Err(KeyFileError::Format { .. })
                ),
                "{name}"
            );
            assert_eq!(fs::read_to_string(&path).unwrap(), text, "{name}");
        }

        let zero = dir.path().join("zero.key");
        write_key_text(&zero, &"0".repeat(64));
        assert!(matches!(
            load_or_generate_key(&zero),
            Err(KeyFileError::Scalar { .. })
        ));
    }

    #[test]
    fn errors_and_debug_output_do_not_hold_the_private_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("provider.key");
        let key = load_or_generate_key(&path).unwrap();
        let secret = fs::read_to_string(&path).unwrap();
        assert!(!format!("{key:?}").contains(&secret));

        let bad = dir.path().join("bad.key");
        let bad_text = format!("{}zz", "ab".repeat(31));
        write_key_text(&bad, &bad_text);
        let error = load_or_generate_key(&bad).unwrap_err();
        assert!(!error.to_string().contains(&bad_text));
        assert!(!format!("{error:?}").contains(&bad_text));
    }

    #[test]
    fn an_existing_key_is_never_replaced_by_a_generated_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("provider.key");
        let existing = load_or_generate_key(&path).unwrap();

        // A second writer that lost the race keeps the first key.
        let other = format!("{}2", "0".repeat(63));
        let temp = dir.path().join(".provider.key.other.tmp");
        write_key_text(&temp, &other);
        assert!(matches!(
            place_without_replacing(&temp, &path, other.as_bytes()).unwrap(),
            Placed::AlreadyThere
        ));
        assert_eq!(load_key(&path).unwrap().address(), existing.address());

        // The way for a file system with no hard links does not replace the key either.
        assert!(matches!(
            create_without_replacing(&path, other.as_bytes()).unwrap(),
            Placed::AlreadyThere
        ));
        assert_eq!(load_key(&path).unwrap().address(), existing.address());

        // With no file at the final name, that way stores the key as a private file.
        let fresh = dir.path().join("fresh.key");
        assert!(matches!(
            create_without_replacing(&fresh, other.as_bytes()).unwrap(),
            Placed::Ours
        ));
        assert_eq!(fs::read_to_string(&fresh).unwrap(), other);
        assert!(load_key(&fresh).is_ok());
    }

    #[test]
    fn a_key_whose_temporary_file_is_gone_is_stored_without_replacing() {
        // The hard link fails for a cause other than an existing name. The key is then
        // created at its final name, and an existing key still stays in place.
        let dir = tempfile::tempdir().unwrap();
        let text = format!("{}3", "0".repeat(63));
        let missing_temp = dir.path().join(".gone.tmp");

        let path = dir.path().join("provider.key");
        assert!(matches!(
            place_without_replacing(&missing_temp, &path, text.as_bytes()).unwrap(),
            Placed::Ours
        ));
        let first = load_key(&path).unwrap();

        let other = format!("{}4", "0".repeat(63));
        assert!(matches!(
            place_without_replacing(&missing_temp, &path, other.as_bytes()).unwrap(),
            Placed::AlreadyThere
        ));
        assert_eq!(fs::read_to_string(&path).unwrap(), text);
        assert_eq!(load_key(&path).unwrap().address(), first.address());
    }

    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_at_the_key_path_is_refused() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.key");
        let key = load_or_generate_key(&real).unwrap();
        let real_text = fs::read_to_string(&real).unwrap();

        // A link to a valid key file is not followed.
        let link = dir.path().join("link.key");
        symlink(&real, &link).unwrap();
        for result in [load_key(&link), load_or_generate_key(&link)] {
            assert!(
                matches!(result, Err(KeyFileError::NotRegular { .. })),
                "{result:?}"
            );
        }
        assert_eq!(load_key(&real).unwrap().address(), key.address());

        // A link to a file that does not exist is not used to create a key there.
        let target = dir.path().join("target.key");
        let dangling = dir.path().join("dangling.key");
        symlink(&target, &dangling).unwrap();
        let result = load_or_generate_key(&dangling);
        assert!(
            matches!(result, Err(KeyFileError::NotRegular { .. })),
            "{result:?}"
        );
        assert!(!target.exists());
        assert_eq!(fs::read_to_string(&real).unwrap(), real_text);
        assert_eq!(
            entries(dir.path()),
            vec![
                "dangling.key".to_string(),
                "link.key".to_string(),
                "real.key".to_string()
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_special_file_at_the_key_path_is_refused_before_it_is_opened() {
        let dir = tempfile::tempdir().unwrap();
        for path in [dir.path(), Path::new("/dev/null"), Path::new("/dev/zero")] {
            let result = load_or_generate_key(path);
            assert!(
                matches!(result, Err(KeyFileError::NotRegular { .. })),
                "{path:?} gave {result:?}"
            );
        }
    }

    #[test]
    fn a_directory_that_cannot_be_synced_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        assert!(sync_directory(dir.path()).is_ok());
        #[cfg(unix)]
        assert!(sync_directory(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn a_directory_path_is_not_a_key_file() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load_or_generate_key(dir.path()).is_err());
        assert!(load_or_generate_key(Path::new("/")).is_err());
    }
}
