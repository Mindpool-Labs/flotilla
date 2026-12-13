//! The hardware evidence a P1 provider sends when it registers.
//!
//! A P1 session binds the provider's HPKE job key to an AMD SEV-SNP confidential VM and an
//! NVIDIA GPU in confidential-computing mode. An [`AttestationSource`] answers one challenge,
//! a [`P1Binding`], with an [`AttestationBundle`]:
//!
//! ```text
//! challenge  (provider, hpke_pubkey, session_id, session_nonce)
//!     |
//!     |  1. GPU evidence: an SPDM 1.1 GET_MEASUREMENTS exchange with nonce = session_nonce
//!     |  2. report_data  = P1Binding::report_data(sha256 of the GPU evidence)
//!     |  3. SEV-SNP report requested with that report_data
//!     v
//! bundle     report + AMD chain (ARK, ASK, VCEK) + GPU evidence + NVIDIA chain
//! ```
//!
//! The agent checks every bundle with [`check_bundle_binding`] before it sends it, so evidence
//! for another session is refused on the provider's own machine. The coordinator and the
//! consumer verify the signatures and the certificate chains.
//!
//! [`DirectoryAttestationSource`] reads the evidence from one directory that the owner
//! controls. Every file has a fixed name:
//!
//! | file | contents | read |
//! |---|---|---|
//! | `amd-0.crl` through `amd-15.crl`, `nvidia-0.crl` through `nvidia-15.crl` | optional DER staples | registration |
//! | `ark.der` | AMD root key certificate, DER | every attestation |
//! | `ask.der` | AMD signing key certificate, DER | every attestation |
//! | `vcek.der` | the chip's VCEK certificate, DER | every attestation |
//! | `nvidia-root.der` | NVIDIA root certificate, DER | every attestation |
//! | `nvidia-intermediate-1.der` | NVIDIA intermediate certificate, DER (optional) | every attestation |
//! | `nvidia-intermediate-2.der` | second NVIDIA intermediate, DER (optional, needs the first) | every attestation |
//! | `nvidia-device.der` | the GPU device certificate, DER | every attestation |
//! | `collect-evidence` | the evidence helper (required for live P1 monitoring) | see below |
//! | `sev-snp-report.bin` | the 1,184-byte SEV-SNP report | without a helper |
//! | `spdm-vca.bin` | the SPDM `VCA` transcript | without a helper |
//! | `spdm-get-measurements.bin` | the 37-byte SPDM `GET_MEASUREMENTS` request | without a helper |
//! | `spdm-measurements.bin` | the SPDM `MEASUREMENTS` response, without its signature | without a helper |
//! | `spdm-signature.bin` | the 96-byte ECDSA P-384 signature `r \|\| s` | without a helper |
//!
//! Every evidence file must be a regular file. A symbolic link, a FIFO or a device is refused.
//! Each file is opened once, and its type and length are checked on the opened file.
//!
//! ## The evidence helper
//!
//! When the directory holds an executable `collect-evidence`, the agent runs it twice for each
//! session, with no shell, an empty environment and `PATH=/usr/sbin:/usr/bin:/sbin:/bin`:
//!
//! ```text
//! collect-evidence gpu --nonce <64 hex digits> --out <dir>
//!     writes spdm-vca.bin, spdm-get-measurements.bin, spdm-measurements.bin,
//!     spdm-signature.bin into <dir>
//! collect-evidence sev --report-data <128 hex digits> --out <dir>
//!     writes sev-snp-report.bin into <dir>, from the guest device (for example
//!     /dev/sev-guest) at VMPL 0 with exactly this report data
//! ```
//!
//! `<dir>` is a new directory that only the agent's user can open. The agent removes it
//! afterwards. A helper that exits with a failure, or that does not finish within the time
//! limit, fails the attestation.
//!
//! The helper must be a regular file, not a symbolic link, and no group or other user may
//! write it. Its owner must be `root` or the agent's user. The attestation directory must
//! have the same owner rule, and no group or other user may write it, so no other user can
//! replace the helper. The agent checks all of this when it opens the directory, and again
//! immediately before each run of the helper.
//!
//! Without a helper, the per-session files are read from the directory itself. Such evidence
//! binds one session only, so this form suits tests and evidence that another process writes
//! for the session.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::ffi::OsString;
use std::fmt;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use flotilla_protocol::attestation::{
    MAX_CERT_DER_BYTES, MAX_SPDM_MEASUREMENTS_BYTES, MAX_SPDM_VCA_BYTES,
    P384_FIXED_SIGNATURE_BYTES, SPDM_GET_MEASUREMENTS_BYTES,
};
use flotilla_protocol::{
    AttestationBundle, AttestationError, NvidiaCcEvidence, P1Binding, SevSnpReport,
    SEV_SNP_REPORT_BYTES,
};

/// The AMD root key (ARK) certificate.
pub const ARK_FILE: &str = "ark.der";
/// The AMD signing key (ASK) certificate.
pub const ASK_FILE: &str = "ask.der";
/// The chip's versioned endorsement key (VCEK) certificate.
pub const VCEK_FILE: &str = "vcek.der";
/// The NVIDIA root certificate.
pub const NVIDIA_ROOT_FILE: &str = "nvidia-root.der";
/// The NVIDIA intermediate certificates, in chain order. Each is optional, and the second
/// needs the first.
pub const NVIDIA_INTERMEDIATE_FILES: [&str; 2] =
    ["nvidia-intermediate-1.der", "nvidia-intermediate-2.der"];
/// The GPU device certificate.
pub const NVIDIA_DEVICE_FILE: &str = "nvidia-device.der";
/// The SEV-SNP attestation report.
pub const SEV_REPORT_FILE: &str = "sev-snp-report.bin";
/// The SPDM `VCA` transcript: `GET_VERSION` to `ALGORITHMS`.
pub const SPDM_VCA_FILE: &str = "spdm-vca.bin";
/// The SPDM `GET_MEASUREMENTS` request.
pub const SPDM_REQUEST_FILE: &str = "spdm-get-measurements.bin";
/// The SPDM `MEASUREMENTS` response, without its trailing signature.
pub const SPDM_RESPONSE_FILE: &str = "spdm-measurements.bin";
/// The SPDM transcript signature, fixed `r || s`.
pub const SPDM_SIGNATURE_FILE: &str = "spdm-signature.bin";
/// The evidence helper.
pub const HELPER_FILE: &str = "collect-evidence";
/// The `PATH` the evidence helper runs with. Nothing else is in its environment.
pub const HELPER_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
/// How long one helper run may take by default.
pub const DEFAULT_HELPER_TIMEOUT: Duration = Duration::from_secs(30);

/// Evidence that cannot be read, or that does not bind the session.
#[derive(Debug, thiserror::Error)]
pub enum AttestationSourceError {
    /// The attestation directory is not a directory.
    #[error("the attestation path {} is not a directory", .0.display())]
    NotADirectory(PathBuf),
    /// A required file does not exist.
    #[error("the evidence file {} does not exist", .0.display())]
    Missing(PathBuf),
    /// A file is not a regular file.
    #[error("the evidence file {} is not a regular file", .0.display())]
    NotAFile(PathBuf),
    /// A file cannot be read.
    #[error("the evidence file {} cannot be read: {source}", .path.display())]
    Read {
        /// The file.
        path: PathBuf,
        /// The cause.
        #[source]
        source: std::io::Error,
    },
    /// A file is larger than its limit.
    #[error("the evidence file {} is {len} bytes, above the {max}-byte limit", .path.display())]
    TooLarge {
        /// The file.
        path: PathBuf,
        /// Its length.
        len: u64,
        /// The limit.
        max: usize,
    },
    /// A file does not hold what its name says.
    #[error("the evidence file {} is malformed: {reason}", .path.display())]
    Malformed {
        /// The file.
        path: PathBuf,
        /// What is wrong.
        reason: &'static str,
    },
    /// The second NVIDIA intermediate is present without the first.
    #[error("{} is present, but {} is not", NVIDIA_INTERMEDIATE_FILES[1], NVIDIA_INTERMEDIATE_FILES[0])]
    IntermediateOrder,
    /// The evidence helper is not usable, or a run of it failed.
    #[error("the evidence helper {} failed: {reason}", .path.display())]
    Helper {
        /// The helper.
        path: PathBuf,
        /// What happened.
        reason: String,
    },
    /// The bundle is outside the protocol's size bounds.
    #[error("the evidence is not well formed: {0}")]
    Evidence(#[from] AttestationError),
    /// The bundle is well formed but binds another session.
    #[error("the evidence does not bind this session: {0}")]
    Binding(&'static str),
    /// Another kind of source failed.
    #[error("the attestation source failed: {0}")]
    Source(String),
}

/// Produces the hardware evidence for one P1 session.
#[async_trait]
pub trait AttestationSource: Send + Sync + fmt::Debug {
    /// Request a new SPDM measurement for an active session.
    async fn gpu_status(
        &self,
        binding: &P1Binding,
    ) -> Result<NvidiaCcEvidence, AttestationSourceError> {
        Ok(self.attest(binding).await?.gpu_evidence)
    }

    /// Collects a bundle whose SEV-SNP report binds `binding` and whose GPU evidence carries
    /// `binding.session_nonce`.
    async fn attest(
        &self,
        binding: &P1Binding,
    ) -> Result<AttestationBundle, AttestationSourceError>;
}

/// Checks that a bundle is within the protocol bounds and binds `binding`: the SPDM request
/// nonce is the session nonce, and the report data is
/// [`P1Binding::report_data`] of the GPU evidence hash.
///
/// No signature is checked here; the verifier does that with its pinned roots.
pub fn check_bundle_binding(
    bundle: &AttestationBundle,
    binding: &P1Binding,
) -> Result<(), AttestationSourceError> {
    bundle.check_bounds()?;
    let report = SevSnpReport::parse(&bundle.sev_snp_report)?;
    let request = &bundle.gpu_evidence.get_measurements_request;
    if request.get(4..36) != Some(&binding.session_nonce[..]) {
        return Err(AttestationSourceError::Binding(
            "the GPU evidence nonce is not the session nonce",
        ));
    }
    if report.report_data != binding.report_data(&bundle.gpu_evidence.evidence_hash()) {
        return Err(AttestationSourceError::Binding(
            "the SEV-SNP report data does not bind this session and this GPU evidence",
        ));
    }
    Ok(())
}

/// Reads SEV-SNP and NVIDIA confidential-computing evidence from one directory, and from the
/// evidence helper in it when there is one. See the [module documentation](self) for the
/// file names and the helper.
#[derive(Debug, Clone)]
pub struct DirectoryAttestationSource {
    dir: PathBuf,
    helper: Option<PathBuf>,
    helper_timeout: Duration,
}

/// The evidence reader for a Linux SEV-SNP guest with an NVIDIA confidential-computing GPU.
pub type LinuxSevSnpNvidiaCc = DirectoryAttestationSource;

impl DirectoryAttestationSource {
    /// Opens the directory and checks that every file the source needs is present and well
    /// formed. The certificates are read again for each attestation, so a renewed VCEK is
    /// picked up without a restart.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, AttestationSourceError> {
        let given = dir.as_ref();
        let dir = std::fs::canonicalize(given).map_err(|source| io_error(given, source))?;
        if !dir.is_dir() {
            return Err(AttestationSourceError::NotADirectory(dir));
        }
        let helper_path = dir.join(HELPER_FILE);
        let helper = match std::fs::symlink_metadata(&helper_path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(source) => return Err(io_error(&helper_path, source)),
            Ok(_) => {
                check_helper(&dir, &helper_path)?;
                Some(helper_path)
            }
        };
        let source = Self {
            dir,
            helper,
            helper_timeout: DEFAULT_HELPER_TIMEOUT,
        };
        source.read_sev_chain()?;
        source.read_gpu_chain()?;
        if source.helper.is_none() {
            read_gpu_evidence(&source.dir)?;
            read_report(&source.dir.join(SEV_REPORT_FILE))?;
        }
        Ok(source)
    }

    /// Sets how long one helper run may take.
    pub fn with_helper_timeout(mut self, timeout: Duration) -> Self {
        self.helper_timeout = timeout;
        self
    }

    /// The directory, as an absolute path.
    pub fn directory(&self) -> &Path {
        &self.dir
    }

    /// Whether the per-session evidence comes from the evidence helper.
    pub fn uses_helper(&self) -> bool {
        self.helper.is_some()
    }

    /// Collects and checks a bundle. This blocks on file reads and on the helper.
    pub fn collect(
        &self,
        binding: &P1Binding,
    ) -> Result<AttestationBundle, AttestationSourceError> {
        let sev_cert_chain = self.read_sev_chain()?;
        let gpu_cert_chain = self.read_gpu_chain()?;
        let (gpu_evidence, sev_snp_report) = match &self.helper {
            None => (
                read_gpu_evidence(&self.dir)?,
                read_report(&self.dir.join(SEV_REPORT_FILE))?,
            ),
            Some(helper) => {
                let out = ScratchDir::create()?;
                let gpu_evidence = self.collect_gpu(helper, &binding.session_nonce)?;
                let report_data = binding.report_data(&gpu_evidence.evidence_hash());
                self.run_helper(
                    helper,
                    &[
                        "sev".into(),
                        "--report-data".into(),
                        hex::encode(report_data).into(),
                        "--out".into(),
                        out.path().into(),
                    ],
                )?;
                let report = read_report(&out.path().join(SEV_REPORT_FILE))?;
                (gpu_evidence, report)
            }
        };
        let bundle = AttestationBundle {
            amd_crls: self.read_crls("amd")?,
            nvidia_crls: self.read_crls("nvidia")?,
            sev_snp_report,
            sev_cert_chain,
            gpu_evidence,
            gpu_cert_chain,
        };
        check_bundle_binding(&bundle, binding)?;
        Ok(bundle)
    }

    fn collect_gpu(
        &self,
        helper: &Path,
        nonce: &[u8; 32],
    ) -> Result<NvidiaCcEvidence, AttestationSourceError> {
        let out = ScratchDir::create()?;
        self.run_helper(
            helper,
            &[
                "gpu".into(),
                "--nonce".into(),
                hex::encode(nonce).into(),
                "--out".into(),
                out.path().into(),
            ],
        )?;
        read_gpu_evidence(out.path())
    }

    // Optional DER staples: amd-0.crl through amd-15.crl, likewise for nvidia.
    fn read_crls(&self, vendor: &str) -> Result<Vec<Vec<u8>>, AttestationSourceError> {
        let mut lists = Vec::new();
        for i in 0..16 {
            match read_bounded(&self.dir.join(format!("{vendor}-{i}.crl")), 1024 * 1024) {
                Ok(bytes) => lists.push(bytes),
                Err(AttestationSourceError::Missing(_)) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(lists)
    }
    fn read_sev_chain(&self) -> Result<Vec<Vec<u8>>, AttestationSourceError> {
        [ARK_FILE, ASK_FILE, VCEK_FILE]
            .iter()
            .map(|name| read_certificate(&self.dir.join(name)))
            .collect()
    }

    fn read_gpu_chain(&self) -> Result<Vec<Vec<u8>>, AttestationSourceError> {
        let mut chain = vec![read_certificate(&self.dir.join(NVIDIA_ROOT_FILE))?];
        let mut previous_present = true;
        for name in NVIDIA_INTERMEDIATE_FILES {
            let path = self.dir.join(name);
            match read_certificate(&path) {
                Ok(cert) if previous_present => chain.push(cert),
                Ok(_) => return Err(AttestationSourceError::IntermediateOrder),
                Err(AttestationSourceError::Missing(_)) => previous_present = false,
                Err(error) => return Err(error),
            }
        }
        chain.push(read_certificate(&self.dir.join(NVIDIA_DEVICE_FILE))?);
        Ok(chain)
    }

    fn run_helper(&self, helper: &Path, args: &[OsString]) -> Result<(), AttestationSourceError> {
        let failed = |reason: String| AttestationSourceError::Helper {
            path: helper.to_path_buf(),
            reason,
        };
        // The helper and its directory may have changed since the directory was opened.
        check_helper(&self.dir, helper)?;
        let mut child = Command::new(helper)
            .args(args)
            .env_clear()
            .env("PATH", HELPER_PATH)
            .current_dir(&self.dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| failed(format!("it could not be started: {e}")))?;
        let deadline = Instant::now() + self.helper_timeout;
        loop {
            match child.try_wait() {
                Ok(Some(status)) if status.success() => return Ok(()),
                Ok(Some(status)) => return Err(failed(format!("it exited with {status}"))),
                Ok(None) if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(failed(format!(
                        "it did not finish within {} ms",
                        self.helper_timeout.as_millis()
                    )));
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(failed(format!("its state could not be read: {e}")));
                }
            }
        }
    }
}

#[async_trait]
impl AttestationSource for DirectoryAttestationSource {
    async fn gpu_status(
        &self,
        binding: &P1Binding,
    ) -> Result<NvidiaCcEvidence, AttestationSourceError> {
        let this = self.clone();
        let nonce = binding.session_nonce;
        tokio::task::spawn_blocking(move || {
            let helper = this.helper.as_ref().ok_or(AttestationSourceError::Binding(
                "live GPU monitoring requires collect-evidence",
            ))?;
            this.collect_gpu(helper, &nonce)
        })
        .await
        .map_err(|_| AttestationSourceError::Source("GPU monitor stopped".into()))?
    }

    async fn attest(
        &self,
        binding: &P1Binding,
    ) -> Result<AttestationBundle, AttestationSourceError> {
        let this = self.clone();
        let binding = *binding;
        tokio::task::spawn_blocking(move || this.collect(&binding))
            .await
            .map_err(|_| AttestationSourceError::Source("the evidence reader stopped".into()))?
    }
}

/// A helper must be a regular, executable file, not a symbolic link, that no group or other
/// user can write. On Unix, its owner and the owner of `dir` must be `root` or this user, and
/// no group or other user may write `dir`.
fn check_helper(dir: &Path, path: &Path) -> Result<(), AttestationSourceError> {
    let refuse = |reason: &str| AttestationSourceError::Helper {
        path: path.to_path_buf(),
        reason: reason.to_string(),
    };
    let meta = std::fs::symlink_metadata(path).map_err(|e| io_error(path, e))?;
    if meta.file_type().is_symlink() {
        return Err(refuse("it is a symbolic link"));
    }
    if !meta.is_file() {
        return Err(refuse("it is not a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let mode = meta.permissions().mode();
        if mode & 0o111 == 0 {
            return Err(refuse("it is not executable"));
        }
        if mode & 0o022 != 0 {
            return Err(refuse("a group or another user can write it"));
        }
        let dir_meta = std::fs::symlink_metadata(dir).map_err(|e| io_error(dir, e))?;
        if !dir_meta.is_dir() {
            return Err(refuse("its directory is not a directory"));
        }
        if dir_meta.permissions().mode() & 0o022 != 0 {
            return Err(refuse("a group or another user can write its directory"));
        }
        let own = effective_uid()?;
        if !is_trusted_owner(meta.uid(), own) {
            return Err(refuse("its owner is not root or the agent's user"));
        }
        if !is_trusted_owner(dir_meta.uid(), own) {
            return Err(refuse(
                "the owner of its directory is not root or the agent's user",
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Whether a file owned by `owner` may control what the agent runs: `root` or the agent's
/// own user.
#[cfg(unix)]
fn is_trusted_owner(owner: u32, own: u32) -> bool {
    owner == 0 || owner == own
}

/// The effective user of this process: the owner of a new directory it makes. This needs no
/// system call outside the standard library.
#[cfg(unix)]
fn effective_uid() -> Result<u32, AttestationSourceError> {
    use std::os::unix::fs::MetadataExt as _;
    let probe = ScratchDir::create()?;
    let meta = std::fs::metadata(probe.path()).map_err(|e| io_error(probe.path(), e))?;
    Ok(meta.uid())
}

fn io_error(path: &Path, source: std::io::Error) -> AttestationSourceError {
    if source.kind() == std::io::ErrorKind::NotFound {
        AttestationSourceError::Missing(path.to_path_buf())
    } else {
        AttestationSourceError::Read {
            path: path.to_path_buf(),
            source,
        }
    }
}

/// The `open` flags `O_NONBLOCK | O_NOFOLLOW` of this target, from its C headers. With them,
/// `open` refuses a symbolic link and does not wait on a FIFO. A target that is not listed
/// opens with no flags, after a check of the path.
#[cfg(target_os = "macos")]
const OPEN_NONBLOCK_NOFOLLOW: Option<i32> = Some(0x0004 | 0x0100);
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const OPEN_NONBLOCK_NOFOLLOW: Option<i32> = Some(0x0800 | 0x2_0000);
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const OPEN_NONBLOCK_NOFOLLOW: Option<i32> = Some(0x0800 | 0x8000);
#[cfg(not(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
)))]
const OPEN_NONBLOCK_NOFOLLOW: Option<i32> = None;

/// Opens an evidence file for reading, with no symbolic link in its last component.
fn open_evidence(path: &Path) -> Result<std::fs::File, AttestationSourceError> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    match OPEN_NONBLOCK_NOFOLLOW {
        #[cfg(unix)]
        Some(flags) => {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.custom_flags(flags);
        }
        _ => {
            // Without the flags, the path is checked first. The opened file is checked again.
            let meta = std::fs::symlink_metadata(path).map_err(|e| io_error(path, e))?;
            if !meta.is_file() {
                return Err(AttestationSourceError::NotAFile(path.to_path_buf()));
            }
        }
    }
    options.open(path).map_err(|source| {
        if source.kind() == std::io::ErrorKind::NotFound {
            return AttestationSourceError::Missing(path.to_path_buf());
        }
        // A symbolic link fails to open. Name it as a file of the wrong kind.
        match std::fs::symlink_metadata(path) {
            Ok(meta) if !meta.is_file() => AttestationSourceError::NotAFile(path.to_path_buf()),
            _ => io_error(path, source),
        }
    })
}

/// Reads a regular file of at most `max` bytes. The type and the length are checked on the
/// opened file, so the file that is read is the file that was checked.
fn read_bounded(path: &Path, max: usize) -> Result<Vec<u8>, AttestationSourceError> {
    let file = open_evidence(path)?;
    let meta = file.metadata().map_err(|e| io_error(path, e))?;
    if !meta.is_file() {
        return Err(AttestationSourceError::NotAFile(path.to_path_buf()));
    }
    let too_large = |len: u64| AttestationSourceError::TooLarge {
        path: path.to_path_buf(),
        len,
        max,
    };
    if meta.len() > max as u64 {
        return Err(too_large(meta.len()));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(max as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| io_error(path, e))?;
    if bytes.len() > max {
        return Err(too_large(bytes.len() as u64));
    }
    Ok(bytes)
}

fn malformed(path: &Path, reason: &'static str) -> AttestationSourceError {
    AttestationSourceError::Malformed {
        path: path.to_path_buf(),
        reason,
    }
}

/// Reads one DER certificate: a single DER `SEQUENCE` that fills the file exactly. A PEM file
/// is refused.
fn read_certificate(path: &Path) -> Result<Vec<u8>, AttestationSourceError> {
    let bytes = read_bounded(path, MAX_CERT_DER_BYTES)?;
    check_der_sequence(&bytes).map_err(|reason| malformed(path, reason))?;
    Ok(bytes)
}

fn check_der_sequence(bytes: &[u8]) -> Result<(), &'static str> {
    let (&tag, rest) = bytes.split_first().ok_or("the file is empty")?;
    if tag != 0x30 {
        return Err("the file is not a DER certificate (PEM is not accepted)");
    }
    let (&first, rest) = rest.split_first().ok_or("the DER length is missing")?;
    let (len, rest) = match first {
        0x00..=0x7f => (usize::from(first), rest),
        0x81..=0x84 => {
            let count = usize::from(first & 0x7f);
            if rest.len() < count {
                return Err("the DER length is cut short");
            }
            let (digits, rest) = rest.split_at(count);
            if digits[0] == 0 || (count == 1 && digits[0] < 0x80) {
                return Err("the DER length is not minimal");
            }
            let len = digits
                .iter()
                .fold(0usize, |acc, digit| (acc << 8) | usize::from(*digit));
            (len, rest)
        }
        _ => return Err("the DER length form is not accepted"),
    };
    if len != rest.len() {
        return Err("the DER length does not match the file length");
    }
    Ok(())
}

fn read_report(path: &Path) -> Result<Vec<u8>, AttestationSourceError> {
    let report = read_bounded(path, SEV_SNP_REPORT_BYTES)?;
    if report.len() != SEV_SNP_REPORT_BYTES {
        return Err(malformed(path, "a SEV-SNP report is exactly 1184 bytes"));
    }
    SevSnpReport::parse(&report)
        .map_err(|_| malformed(path, "the SEV-SNP report does not parse"))?;
    Ok(report)
}

fn read_gpu_evidence(dir: &Path) -> Result<NvidiaCcEvidence, AttestationSourceError> {
    let vca_transcript = read_bounded(&dir.join(SPDM_VCA_FILE), MAX_SPDM_VCA_BYTES)?;
    let request_path = dir.join(SPDM_REQUEST_FILE);
    let get_measurements_request = read_bounded(&request_path, SPDM_GET_MEASUREMENTS_BYTES)?;
    if get_measurements_request.len() != SPDM_GET_MEASUREMENTS_BYTES {
        return Err(malformed(
            &request_path,
            "an SPDM GET_MEASUREMENTS request is exactly 37 bytes",
        ));
    }
    let response_path = dir.join(SPDM_RESPONSE_FILE);
    let measurements_response_body = read_bounded(&response_path, MAX_SPDM_MEASUREMENTS_BYTES)?;
    let signature_path = dir.join(SPDM_SIGNATURE_FILE);
    let signature_raw = read_bounded(&signature_path, P384_FIXED_SIGNATURE_BYTES)?;
    if signature_raw.len() != P384_FIXED_SIGNATURE_BYTES {
        return Err(malformed(
            &signature_path,
            "an SPDM signature is exactly 96 bytes",
        ));
    }
    let evidence = NvidiaCcEvidence {
        vca_transcript,
        get_measurements_request,
        measurements_response_body,
        signature_raw,
    };
    evidence.check_bounds().map_err(|_| {
        malformed(
            &response_path,
            "the SPDM MEASUREMENTS response is out of bounds",
        )
    })?;
    Ok(evidence)
}

/// A new directory that only this user can open, removed on drop.
struct ScratchDir(PathBuf);

impl ScratchDir {
    fn create() -> Result<Self, AttestationSourceError> {
        let mut suffix = [0u8; 16];
        rand::fill(&mut suffix);
        let path = std::env::temp_dir().join(format!("flotilla-evidence-{}", hex::encode(suffix)));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        builder.create(&path).map_err(|e| io_error(&path, e))?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// An attestation source built on real, ephemeral test certificates.
///
/// Every bundle is fully signed: the AMD and NVIDIA chains are real P-384 chains, the report
/// is signed by the test VCEK and the SPDM transcript by the test device key. The chains are
/// made once, so every bundle verifies under [`Self::policy`]. Only test builds and the
/// `test-pki` feature compile this type.
#[cfg(any(test, feature = "test-pki"))]
pub struct TestPkiAttestationSource {
    now_unix: u64,
    policy: flotilla_protocol::AttestationPolicy,
    chains: std::sync::Mutex<
        Option<(
            flotilla_protocol::attestation::test_pki::TestChain,
            flotilla_protocol::attestation::test_pki::TestChain,
        )>,
    >,
}

#[cfg(any(test, feature = "test-pki"))]
impl fmt::Debug for TestPkiAttestationSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestPkiAttestationSource")
            .field("now_unix", &self.now_unix)
            .finish_non_exhaustive()
    }
}

#[cfg(any(test, feature = "test-pki"))]
impl TestPkiAttestationSource {
    /// Makes fresh test chains that are valid around `now_unix`.
    pub fn new(now_unix: u64) -> Self {
        use flotilla_protocol::attestation::test_pki::TestAttestation;
        let seed = TestAttestation::new(
            P1Binding {
                xwing_pubkey_hash: None,
                provider: [0; 20],
                hpke_pubkey: [0; 32],
                session_id: [0; 32],
                session_nonce: [0; 32],
            },
            now_unix,
        );
        Self {
            now_unix,
            policy: seed.policy,
            chains: std::sync::Mutex::new(Some((seed.sev_chain, seed.gpu_chain))),
        }
    }

    /// A policy that pins both test roots and allows the test measurements.
    pub fn policy(&self) -> &flotilla_protocol::AttestationPolicy {
        &self.policy
    }

    /// Issue an AMD root CRL for the test session.
    pub fn amd_crl(&self, revoked: Option<u64>) -> Vec<u8> {
        self.chains.lock().unwrap().as_ref().unwrap().0.crl(
            0,
            self.now_unix - 10,
            Some(self.now_unix + 3600),
            revoked,
            false,
        )
    }
    /// The time the chains are valid at.
    pub fn now_unix(&self) -> u64 {
        self.now_unix
    }

    /// Builds a signed bundle for `binding`.
    pub fn bundle(&self, binding: &P1Binding) -> Result<AttestationBundle, AttestationSourceError> {
        use flotilla_protocol::attestation::test_pki::TestAttestation;
        let mut chains = self
            .chains
            .lock()
            .map_err(|_| AttestationSourceError::Source("the test chains are lost".into()))?;
        let (sev, gpu) = chains
            .take()
            .ok_or_else(|| AttestationSourceError::Source("the test chains are lost".into()))?;
        let made = TestAttestation::with_chains(*binding, self.now_unix, sev, gpu);
        *chains = Some((made.sev_chain, made.gpu_chain));
        Ok(made.bundle)
    }
}

#[cfg(any(test, feature = "test-pki"))]
#[async_trait]
impl AttestationSource for TestPkiAttestationSource {
    async fn attest(
        &self,
        binding: &P1Binding,
    ) -> Result<AttestationBundle, AttestationSourceError> {
        self.bundle(binding)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flotilla_protocol::verify_p1_attestation;

    fn binding() -> P1Binding {
        P1Binding {
            xwing_pubkey_hash: None,
            provider: [0x11; 20],
            hpke_pubkey: [0x22; 32],
            session_id: [0x33; 32],
            session_nonce: [0x44; 32],
        }
    }

    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    /// Writes the certificates, and the per-session files unless `with_session_files` is
    /// false.
    fn write_dir(bundle: &AttestationBundle, with_session_files: bool) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let put = |name: &str, bytes: &[u8]| std::fs::write(dir.path().join(name), bytes).unwrap();
        put(ARK_FILE, &bundle.sev_cert_chain[0]);
        put(ASK_FILE, &bundle.sev_cert_chain[1]);
        put(VCEK_FILE, &bundle.sev_cert_chain[2]);
        let gpu = &bundle.gpu_cert_chain;
        put(NVIDIA_ROOT_FILE, &gpu[0]);
        for (name, cert) in NVIDIA_INTERMEDIATE_FILES.iter().zip(&gpu[1..gpu.len() - 1]) {
            put(name, cert);
        }
        put(NVIDIA_DEVICE_FILE, &gpu[gpu.len() - 1]);
        if with_session_files {
            write_session_files(dir.path(), bundle);
        }
        dir
    }

    fn write_session_files(dir: &Path, bundle: &AttestationBundle) {
        let put = |name: &str, bytes: &[u8]| std::fs::write(dir.join(name), bytes).unwrap();
        put(SEV_REPORT_FILE, &bundle.sev_snp_report);
        put(SPDM_VCA_FILE, &bundle.gpu_evidence.vca_transcript);
        put(
            SPDM_REQUEST_FILE,
            &bundle.gpu_evidence.get_measurements_request,
        );
        put(
            SPDM_RESPONSE_FILE,
            &bundle.gpu_evidence.measurements_response_body,
        );
        put(SPDM_SIGNATURE_FILE, &bundle.gpu_evidence.signature_raw);
    }

    #[tokio::test]
    async fn the_test_source_signs_bundles_that_verify_under_one_policy() {
        let source = TestPkiAttestationSource::new(now());
        for nonce in [0x44u8, 0x45] {
            let binding = P1Binding {
                session_nonce: [nonce; 32],
                ..binding()
            };
            let bundle = source.attest(&binding).await.unwrap();
            check_bundle_binding(&bundle, &binding).unwrap();
            verify_p1_attestation(&bundle, source.policy(), &binding, source.now_unix())
                .expect("the bundle verifies");
            // Another session does not verify.
            let other = P1Binding {
                session_id: [0x99; 32],
                ..binding
            };
            assert!(verify_p1_attestation(&bundle, source.policy(), &other, now()).is_err());
            assert!(matches!(
                check_bundle_binding(&bundle, &other),
                Err(AttestationSourceError::Binding(_))
            ));
        }
    }

    #[tokio::test]
    async fn the_directory_loads_bounded_der_staples() {
        let source = TestPkiAttestationSource::new(now());
        let bundle = source.bundle(&binding()).unwrap();
        let dir = write_dir(&bundle, true);
        let crl = source.amd_crl(None);
        std::fs::write(dir.path().join("amd-0.crl"), &crl).unwrap();
        let reader = DirectoryAttestationSource::open(dir.path()).unwrap();
        assert_eq!(reader.attest(&binding()).await.unwrap().amd_crls, vec![crl]);
        std::fs::write(dir.path().join("nvidia-15.crl"), vec![0; 1024 * 1024 + 1]).unwrap();
        assert!(reader.attest(&binding()).await.is_err());
    }

    #[tokio::test]
    async fn a_directory_with_every_file_gives_the_bundle_it_holds() {
        let source = TestPkiAttestationSource::new(now());
        let bundle = source.bundle(&binding()).unwrap();
        let dir = write_dir(&bundle, true);
        let reader = DirectoryAttestationSource::open(dir.path()).unwrap();
        assert!(!reader.uses_helper());
        let read = reader.attest(&binding()).await.unwrap();
        assert_eq!(read, bundle);
        verify_p1_attestation(&read, source.policy(), &binding(), now()).unwrap();

        // Evidence for another session is refused before it is sent.
        let other = P1Binding {
            session_nonce: [0x55; 32],
            ..binding()
        };
        assert!(matches!(
            reader.attest(&other).await,
            Err(AttestationSourceError::Binding(_))
        ));
        let other = P1Binding {
            hpke_pubkey: [0x66; 32],
            ..binding()
        };
        assert!(matches!(
            reader.attest(&other).await,
            Err(AttestationSourceError::Binding(_))
        ));
    }

    #[test]
    fn a_missing_file_is_refused_when_the_directory_is_opened() {
        let source = TestPkiAttestationSource::new(now());
        let bundle = source.bundle(&binding()).unwrap();
        for name in [
            ARK_FILE,
            ASK_FILE,
            VCEK_FILE,
            NVIDIA_ROOT_FILE,
            NVIDIA_DEVICE_FILE,
            SEV_REPORT_FILE,
            SPDM_VCA_FILE,
            SPDM_REQUEST_FILE,
            SPDM_RESPONSE_FILE,
            SPDM_SIGNATURE_FILE,
        ] {
            let dir = write_dir(&bundle, true);
            std::fs::remove_file(dir.path().join(name)).unwrap();
            match DirectoryAttestationSource::open(dir.path()) {
                Err(AttestationSourceError::Missing(path)) => {
                    assert!(path.ends_with(name), "{name}: {path:?}")
                }
                other => panic!("{name}: {other:?}"),
            }
        }
        assert!(matches!(
            DirectoryAttestationSource::open("/no/such/attestation/dir"),
            Err(AttestationSourceError::Missing(_))
        ));
        let dir = write_dir(&bundle, true);
        assert!(matches!(
            DirectoryAttestationSource::open(dir.path().join(ARK_FILE)),
            Err(AttestationSourceError::NotADirectory(_))
        ));
    }

    #[test]
    fn a_malformed_file_is_refused() {
        let source = TestPkiAttestationSource::new(now());
        let bundle = source.bundle(&binding()).unwrap();
        let pem = b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".to_vec();
        let mut cut = bundle.sev_cert_chain[2].clone();
        cut.pop();
        let mut extra = bundle.sev_cert_chain[0].clone();
        extra.push(0);
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (ARK_FILE, pem),
            (ASK_FILE, Vec::new()),
            (VCEK_FILE, cut),
            (NVIDIA_ROOT_FILE, extra),
            (NVIDIA_DEVICE_FILE, vec![0x30, 0x80, 0x00, 0x00]),
            (SEV_REPORT_FILE, vec![0; SEV_SNP_REPORT_BYTES - 1]),
            (
                SPDM_REQUEST_FILE,
                vec![0x11; SPDM_GET_MEASUREMENTS_BYTES - 1],
            ),
            (SPDM_SIGNATURE_FILE, vec![0; P384_FIXED_SIGNATURE_BYTES - 1]),
            (SPDM_RESPONSE_FILE, vec![0; 3]),
        ];
        for (name, bytes) in cases {
            let dir = write_dir(&bundle, true);
            std::fs::write(dir.path().join(name), bytes).unwrap();
            match DirectoryAttestationSource::open(dir.path()) {
                Err(AttestationSourceError::Malformed { path, .. }) => {
                    assert!(path.ends_with(name), "{name}: {path:?}")
                }
                other => panic!("{name}: {other:?}"),
            }
        }

        // Files above their limit are refused before they are read in full.
        for (name, len) in [
            (VCEK_FILE, MAX_CERT_DER_BYTES + 1),
            (SEV_REPORT_FILE, SEV_SNP_REPORT_BYTES + 1),
            (SPDM_VCA_FILE, MAX_SPDM_VCA_BYTES + 1),
            (SPDM_RESPONSE_FILE, MAX_SPDM_MEASUREMENTS_BYTES + 1),
        ] {
            let dir = write_dir(&bundle, true);
            std::fs::write(dir.path().join(name), vec![0x30; len]).unwrap();
            assert!(
                matches!(
                    DirectoryAttestationSource::open(dir.path()),
                    Err(AttestationSourceError::TooLarge { .. })
                ),
                "{name}"
            );
        }

        // A directory in place of a file is refused.
        let dir = write_dir(&bundle, true);
        std::fs::remove_file(dir.path().join(VCEK_FILE)).unwrap();
        std::fs::create_dir(dir.path().join(VCEK_FILE)).unwrap();
        assert!(matches!(
            DirectoryAttestationSource::open(dir.path()),
            Err(AttestationSourceError::NotAFile(_))
        ));
    }

    #[test]
    fn nvidia_intermediates_are_read_in_order() {
        let source = TestPkiAttestationSource::new(now());
        let bundle = source.bundle(&binding()).unwrap();
        // The standard test chain has one intermediate.
        assert_eq!(bundle.gpu_cert_chain.len(), 3);
        let dir = write_dir(&bundle, true);
        let reader = DirectoryAttestationSource::open(dir.path()).unwrap();
        assert_eq!(reader.read_gpu_chain().unwrap(), bundle.gpu_cert_chain);

        // With no intermediate, the chain is root and device.
        std::fs::remove_file(dir.path().join(NVIDIA_INTERMEDIATE_FILES[0])).unwrap();
        let chain = reader.read_gpu_chain().unwrap();
        assert_eq!(
            chain,
            vec![
                bundle.gpu_cert_chain[0].clone(),
                bundle.gpu_cert_chain[2].clone()
            ]
        );

        // A second intermediate without the first is refused.
        std::fs::write(
            dir.path().join(NVIDIA_INTERMEDIATE_FILES[1]),
            &bundle.gpu_cert_chain[1],
        )
        .unwrap();
        assert!(matches!(
            reader.read_gpu_chain(),
            Err(AttestationSourceError::IntermediateOrder)
        ));
    }

    #[test]
    fn der_lengths_are_checked_exactly() {
        assert!(check_der_sequence(&[0x30, 0x00]).is_ok());
        assert!(check_der_sequence(&[0x30, 0x01, 0xff]).is_ok());
        let mut long = vec![0x30, 0x81, 0x80];
        long.extend(vec![0; 0x80]);
        assert!(check_der_sequence(&long).is_ok());
        let mut two = vec![0x30, 0x82, 0x01, 0x00];
        two.extend(vec![0; 0x100]);
        assert!(check_der_sequence(&two).is_ok());

        for bad in [
            &[][..],
            &[0x31, 0x00],
            &[0x30],
            &[0x30, 0x01],
            &[0x30, 0x00, 0x00],
            &[0x30, 0x80, 0x00, 0x00],
            &[0x30, 0x81, 0x01, 0x00],
            &[0x30, 0x82, 0x00, 0x01, 0x00],
            &[0x30, 0x85, 0, 0, 0, 0, 1, 0],
            &[0x30, 0x82, 0x01],
        ] {
            assert!(check_der_sequence(bad).is_err(), "{bad:?}");
        }
    }

    #[cfg(unix)]
    fn write_helper(dir: &Path, script: &str, mode: u32) {
        use std::os::unix::fs::PermissionsExt as _;
        let path = dir.join(HELPER_FILE);
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// A helper that copies prepared evidence, but only for the exact nonce and report data
    /// the agent must ask for.
    #[cfg(unix)]
    fn copying_helper(fixtures: &Path, binding: &P1Binding, bundle: &AttestationBundle) -> String {
        let report_data = binding.report_data(&bundle.gpu_evidence.evidence_hash());
        format!(
            "#!/bin/sh\n\
             set -eu\n\
             [ \"$PATH\" = \"{HELPER_PATH}\" ] || exit 9\n\
             [ -z \"${{HOME:-}}\" ] || exit 9\n\
             case \"$1\" in\n\
             gpu)\n\
               [ \"$2\" = --nonce ] && [ \"$3\" = {nonce} ] && [ \"$4\" = --out ] || exit 3\n\
               cp {fx}/{SPDM_VCA_FILE} {fx}/{SPDM_REQUEST_FILE} {fx}/{SPDM_RESPONSE_FILE} {fx}/{SPDM_SIGNATURE_FILE} \"$5\"/ ;;\n\
             sev)\n\
               [ \"$2\" = --report-data ] && [ \"$3\" = {report_data} ] && [ \"$4\" = --out ] || exit 4\n\
               cp {fx}/{SEV_REPORT_FILE} \"$5\"/ ;;\n\
             *) exit 5 ;;\n\
             esac\n",
            nonce = hex::encode(binding.session_nonce),
            report_data = hex::encode(report_data),
            fx = fixtures.display(),
        )
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_helper_is_asked_for_the_session_nonce_then_the_report_data() {
        let source = TestPkiAttestationSource::new(now());
        let bundle = source.bundle(&binding()).unwrap();
        let fixtures = tempfile::tempdir().unwrap();
        write_session_files(fixtures.path(), &bundle);

        let dir = write_dir(&bundle, false);
        // Without a helper, the per-session files are required.
        assert!(matches!(
            DirectoryAttestationSource::open(dir.path()),
            Err(AttestationSourceError::Missing(_))
        ));
        write_helper(
            dir.path(),
            &copying_helper(fixtures.path(), &binding(), &bundle),
            0o700,
        );
        let reader = DirectoryAttestationSource::open(dir.path()).unwrap();
        assert!(reader.uses_helper());
        let read = reader.attest(&binding()).await.unwrap();
        assert_eq!(read, bundle);
        verify_p1_attestation(&read, source.policy(), &binding(), now()).unwrap();

        // For another nonce, the helper refuses, and the error names the helper.
        let other = P1Binding {
            session_nonce: [0x77; 32],
            ..binding()
        };
        match reader.attest(&other).await {
            Err(AttestationSourceError::Helper { path, reason }) => {
                assert!(path.ends_with(HELPER_FILE));
                assert!(reason.contains("exited"), "{reason}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_helper_that_hangs_writes_nothing_or_is_unsafe_is_refused() {
        let source = TestPkiAttestationSource::new(now());
        let bundle = source.bundle(&binding()).unwrap();
        let dir = write_dir(&bundle, false);

        write_helper(dir.path(), "#!/bin/sh\nsleep 5\n", 0o700);
        let reader = DirectoryAttestationSource::open(dir.path())
            .unwrap()
            .with_helper_timeout(Duration::from_millis(100));
        let started = Instant::now();
        match reader.attest(&binding()).await {
            Err(AttestationSourceError::Helper { reason, .. }) => {
                assert!(reason.contains("did not finish"), "{reason}")
            }
            other => panic!("{other:?}"),
        }
        assert!(started.elapsed() < Duration::from_secs(4));

        write_helper(dir.path(), "#!/bin/sh\nexit 0\n", 0o700);
        let reader = DirectoryAttestationSource::open(dir.path()).unwrap();
        assert!(matches!(
            reader.attest(&binding()).await,
            Err(AttestationSourceError::Missing(_))
        ));

        // A helper that is not executable, or that a group or another user can write, is
        // refused.
        for mode in [0o600, 0o777, 0o775, 0o770, 0o720, 0o702, 0o757] {
            write_helper(dir.path(), "#!/bin/sh\nexit 0\n", mode);
            assert!(
                matches!(
                    DirectoryAttestationSource::open(dir.path()),
                    Err(AttestationSourceError::Helper { .. })
                ),
                "{mode:o}"
            );
        }
        // Only the owner may write it.
        for mode in [0o700, 0o755, 0o500, 0o555] {
            write_helper(dir.path(), "#!/bin/sh\nexit 0\n", mode);
            assert!(
                DirectoryAttestationSource::open(dir.path()).is_ok(),
                "{mode:o}"
            );
            std::fs::set_permissions(
                dir.path().join(HELPER_FILE),
                std::os::unix::fs::PermissionsExt::from_mode(0o700),
            )
            .unwrap();
        }
    }

    #[cfg(unix)]
    fn helper_reason(dir: &Path) -> String {
        match DirectoryAttestationSource::open(dir) {
            Err(AttestationSourceError::Helper { reason, .. }) => reason,
            other => panic!("{other:?}"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_helper_behind_a_symbolic_link_or_in_a_shared_directory_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let source = TestPkiAttestationSource::new(now());
        let bundle = source.bundle(&binding()).unwrap();

        // A symbolic link to a good helper is refused.
        let dir = write_dir(&bundle, false);
        let elsewhere = tempfile::tempdir().unwrap();
        write_helper(elsewhere.path(), "#!/bin/sh\nexit 0\n", 0o700);
        std::os::unix::fs::symlink(
            elsewhere.path().join(HELPER_FILE),
            dir.path().join(HELPER_FILE),
        )
        .unwrap();
        assert!(helper_reason(dir.path()).contains("symbolic link"));

        // A directory that a group or another user can write is refused with a helper.
        let dir = write_dir(&bundle, false);
        write_helper(dir.path(), "#!/bin/sh\nexit 0\n", 0o700);
        for mode in [0o770, 0o730, 0o707, 0o777] {
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(
                helper_reason(dir.path()).contains("its directory"),
                "{mode:o}"
            );
        }
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(DirectoryAttestationSource::open(dir.path()).is_ok());

        // Without a helper, nothing is run, so the directory mode is not checked.
        let dir = write_dir(&bundle, true);
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(DirectoryAttestationSource::open(dir.path()).is_ok());
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_helper_is_checked_again_immediately_before_each_run() {
        use std::os::unix::fs::PermissionsExt as _;
        let source = TestPkiAttestationSource::new(now());
        let bundle = source.bundle(&binding()).unwrap();
        let dir = write_dir(&bundle, false);
        let marker = dir.path().join("ran");
        write_helper(
            dir.path(),
            &format!("#!/bin/sh\n: > {}\nexit 1\n", marker.display()),
            0o700,
        );
        let reader = DirectoryAttestationSource::open(dir.path()).unwrap();

        // A helper that became group-writable after the open does not run.
        let helper = dir.path().join(HELPER_FILE);
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o770)).unwrap();
        match reader.attest(&binding()).await {
            Err(AttestationSourceError::Helper { reason, .. }) => {
                assert!(reason.contains("can write it"), "{reason}")
            }
            other => panic!("{other:?}"),
        }
        assert!(!marker.exists(), "the helper did not run");

        // A helper replaced by a symbolic link after the open does not run.
        std::fs::remove_file(&helper).unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        write_helper(
            elsewhere.path(),
            &format!("#!/bin/sh\n: > {}\nexit 1\n", marker.display()),
            0o700,
        );
        std::os::unix::fs::symlink(elsewhere.path().join(HELPER_FILE), &helper).unwrap();
        match reader.attest(&binding()).await {
            Err(AttestationSourceError::Helper { reason, .. }) => {
                assert!(reason.contains("symbolic link"), "{reason}")
            }
            other => panic!("{other:?}"),
        }
        assert!(!marker.exists(), "the helper did not run");

        // A directory that became group-writable after the open stops the run too.
        std::fs::remove_file(&helper).unwrap();
        write_helper(
            dir.path(),
            &format!("#!/bin/sh\n: > {}\nexit 1\n", marker.display()),
            0o700,
        );
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o770)).unwrap();
        assert!(matches!(
            reader.attest(&binding()).await,
            Err(AttestationSourceError::Helper { .. })
        ));
        assert!(!marker.exists(), "the helper did not run");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

        // The unchanged helper runs.
        assert!(matches!(
            reader.attest(&binding()).await,
            Err(AttestationSourceError::Helper { .. })
        ));
        assert!(marker.exists(), "the helper ran");
    }

    #[cfg(unix)]
    #[test]
    fn only_root_or_the_agent_user_may_own_the_helper() {
        use std::os::unix::fs::MetadataExt as _;
        let own = effective_uid().unwrap();
        let file = tempfile::NamedTempFile::new().unwrap();
        assert_eq!(file.as_file().metadata().unwrap().uid(), own);
        assert!(is_trusted_owner(0, own));
        assert!(is_trusted_owner(own, own));
        let other = if own == 1 { 2 } else { 1 };
        assert!(!is_trusted_owner(other, own));
        assert!(!is_trusted_owner(65_534, 501));
    }

    #[cfg(unix)]
    #[test]
    fn an_evidence_file_behind_a_symbolic_link_or_a_fifo_is_refused_at_once() {
        let source = TestPkiAttestationSource::new(now());
        let bundle = source.bundle(&binding()).unwrap();

        // A symbolic link to a good certificate is refused.
        let dir = write_dir(&bundle, true);
        let elsewhere = tempfile::tempdir().unwrap();
        let target = elsewhere.path().join(VCEK_FILE);
        std::fs::write(&target, &bundle.sev_cert_chain[2]).unwrap();
        std::fs::remove_file(dir.path().join(VCEK_FILE)).unwrap();
        std::os::unix::fs::symlink(&target, dir.path().join(VCEK_FILE)).unwrap();
        match DirectoryAttestationSource::open(dir.path()) {
            Err(AttestationSourceError::NotAFile(path)) => assert!(path.ends_with(VCEK_FILE)),
            other => panic!("{other:?}"),
        }
        // A dangling link is refused the same way.
        std::fs::remove_file(&target).unwrap();
        assert!(matches!(
            DirectoryAttestationSource::open(dir.path()),
            Err(AttestationSourceError::NotAFile(_))
        ));

        // A FIFO with no writer is refused, and the read does not wait for a writer.
        let dir = write_dir(&bundle, true);
        let fifo = dir.path().join(SEV_REPORT_FILE);
        std::fs::remove_file(&fifo).unwrap();
        let made = Command::new("mkfifo").arg(&fifo).status();
        if !made.is_ok_and(|status| status.success()) {
            return;
        }
        let started = Instant::now();
        assert!(matches!(
            read_bounded(&fifo, SEV_SNP_REPORT_BYTES),
            Err(AttestationSourceError::NotAFile(_))
        ));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn the_open_flags_match_the_target_headers() {
        #[cfg(target_os = "macos")]
        assert_eq!(OPEN_NONBLOCK_NOFOLLOW, Some(0x104));
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        assert_eq!(OPEN_NONBLOCK_NOFOLLOW, Some(0o4000 | 0o400000));
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        assert_eq!(OPEN_NONBLOCK_NOFOLLOW, Some(0o4000 | 0o100000));
        let _ = OPEN_NONBLOCK_NOFOLLOW;
    }

    #[test]
    fn every_scratch_directory_is_private_and_removed() {
        let scratch = ScratchDir::create().unwrap();
        let path = scratch.path().to_path_buf();
        assert!(path.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
        std::fs::write(path.join("x"), b"x").unwrap();
        drop(scratch);
        assert!(!path.exists());
    }
}
