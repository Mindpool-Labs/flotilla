//! Host-measured verifier execution.
//!
//! The host harness, not the verifier, decides what was verified:
//!
//! ```text
//!   artifact bytes ──► sha256 ──► equal to the submitted artifact hash? ──► no: refuse
//!   verifier file  ──► sha256 ──► equal to the task's pinned verifier hash? ──► no: refuse
//!                         │ the measured bytes are copied and the copy is executed
//!                         ▼
//!   child process: empty environment, private working directory, read-only artifact copy,
//!                  no signing key, no database handle, wall-clock timeout
//!                         │ stdout, stderr and the exit status are captured by the host
//!                         ▼
//!   evidence_hash = flotilla_protocol::bounty::evidence_hash(stdout, stderr, exit_code)
//! ```
//!
//! The child cannot report its own verifier identity or verdict: the host measures the
//! executable, captures the output streams and the exit status, and computes the evidence
//! hash outside the child. Network and credential isolation need an operating-system sandbox,
//! so [`IsolatedProcessVerifier::new`] refuses to build a runner without a launcher, for
//! example `unshare -rn` on Linux.
//!
//! One deadline bounds the whole job: execution, output capture and cleanup. When the child
//! exits or the deadline passes, the host kills the child's whole process group, so a
//! descendant cannot keep the output pipes open. A capture that still does not end by the
//! deadline and a short grace period is a timeout, never a pass.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use flotilla_protocol::bounty::{evidence_hash, VerificationAttestation};
use flotilla_settlement_core::{format_hex, sha256, Bytes32};

/// The largest verifier executable the host measures, in bytes.
pub const MAX_VERIFIER_BYTES: u64 = 64 << 20;

/// The exit code recorded when the child ends by a signal and no code is available.
pub const SIGNAL_EXIT_CODE: i32 = -1;

/// How long the host waits for output capture to end after the deadline kill.
pub const CAPTURE_GRACE: Duration = Duration::from_secs(2);

/// One verification job.
#[derive(Debug, Clone, Copy)]
pub struct VerificationRequest<'a> {
    /// The task.
    pub task_hash: Bytes32,
    /// The verifier digest the sponsor pinned for the task.
    pub verifier_hash: Bytes32,
    /// The artifact digest the contributor submitted.
    pub artifact_hash: Bytes32,
    /// The artifact bytes.
    pub artifact: &'a [u8],
}

/// What the host observed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationOutcome {
    /// The host-measured verifier digest.
    pub verifier_hash: Bytes32,
    /// The host-measured artifact digest.
    pub artifact_hash: Bytes32,
    /// The exit code the host captured.
    pub exit_code: i32,
    /// Whether the host stopped the child at the timeout.
    pub timed_out: bool,
    /// Whether an output stream exceeded the capture limit and was cut.
    pub truncated: bool,
    /// The captured standard output.
    pub stdout: Vec<u8>,
    /// The captured standard error.
    pub stderr: Vec<u8>,
    /// The host-computed evidence hash.
    pub evidence_hash: Bytes32,
    /// Whether the verifier passed: exit code zero, no timeout, no cut output.
    pub passed: bool,
}

impl VerificationOutcome {
    /// Builds an outcome and its evidence hash from host observations.
    pub fn observed(
        verifier_hash: Bytes32,
        artifact_hash: Bytes32,
        exit_code: i32,
        timed_out: bool,
        truncated: bool,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
    ) -> Self {
        let evidence_hash = evidence_hash(&stdout, &stderr, exit_code);
        Self {
            verifier_hash,
            artifact_hash,
            exit_code,
            timed_out,
            truncated,
            passed: exit_code == 0 && !timed_out && !truncated,
            stdout,
            stderr,
            evidence_hash,
        }
    }

    /// The attestation of this outcome for `task_hash`.
    pub fn attestation(&self, task_hash: Bytes32) -> VerificationAttestation {
        VerificationAttestation {
            task_hash,
            verifier_hash: self.verifier_hash,
            artifact_hash: self.artifact_hash,
            evidence_hash: self.evidence_hash,
            passed: self.passed,
        }
    }
}

/// A verification that could not run.
#[derive(Debug, thiserror::Error)]
pub enum VerifierError {
    /// The artifact bytes do not hash to the submitted digest.
    #[error("the artifact hashes to {}, not the submitted {}", format_hex(.measured), format_hex(.claimed))]
    ArtifactHashMismatch {
        /// The submitted digest.
        claimed: Bytes32,
        /// The host-measured digest.
        measured: Bytes32,
    },
    /// No verifier is installed for the pinned digest.
    #[error("no verifier is installed for {}", format_hex(.0))]
    UnknownVerifier(Bytes32),
    /// The installed verifier no longer hashes to the pinned digest.
    #[error("the verifier file hashes to {}, not the pinned {}", format_hex(.measured), format_hex(.pinned))]
    VerifierHashMismatch {
        /// The pinned digest.
        pinned: Bytes32,
        /// The host-measured digest.
        measured: Bytes32,
    },
    /// A file operation or the process launch failed.
    #[error("verifier I/O: {0}")]
    Io(#[from] io::Error),
    /// The runner has no operating-system sandbox launcher.
    #[error("a verifier runner needs a sandbox launcher; refusing to run verifiers directly")]
    SandboxRequired,
    /// An output stream could not be captured completely.
    #[error("verifier output capture failed: {0}")]
    Capture(String),
}

/// Runs a pinned verifier over an artifact.
pub trait VerifierRunner: Send + Sync {
    /// Whether a verifier with this digest is installed.
    fn has_verifier(&self, verifier_hash: &Bytes32) -> bool;

    /// Measures the artifact and the verifier, runs it, and reports what the host observed.
    fn run(&self, request: &VerificationRequest<'_>) -> Result<VerificationOutcome, VerifierError>;
}

/// The host check every runner performs before execution.
pub fn measure_artifact(request: &VerificationRequest<'_>) -> Result<Bytes32, VerifierError> {
    let measured = sha256(request.artifact);
    if measured != request.artifact_hash {
        return Err(VerifierError::ArtifactHashMismatch {
            claimed: request.artifact_hash,
            measured,
        });
    }
    Ok(measured)
}

/// Runs each verifier as a separate, measured child process.
#[derive(Debug, Clone)]
pub struct IsolatedProcessVerifier {
    verifiers: BTreeMap<Bytes32, PathBuf>,
    timeout: Duration,
    max_output_bytes: usize,
    launcher: Vec<OsString>,
}

impl IsolatedProcessVerifier {
    /// A runner with no verifier installed that runs every verifier through `launcher`, an
    /// operating-system sandbox command and its arguments. The verifier path and the artifact
    /// path follow the launcher arguments. An empty launcher is refused.
    pub fn new(
        timeout: Duration,
        max_output_bytes: usize,
        launcher: Vec<OsString>,
    ) -> Result<Self, VerifierError> {
        if launcher.first().is_none_or(|program| program.is_empty()) {
            return Err(VerifierError::SandboxRequired);
        }
        Ok(Self {
            verifiers: BTreeMap::new(),
            timeout,
            max_output_bytes,
            launcher,
        })
    }

    /// A runner that executes verifiers directly, with the host's network and user. Unit tests
    /// only.
    #[cfg(test)]
    pub(crate) fn new_unsandboxed_for_tests(timeout: Duration, max_output_bytes: usize) -> Self {
        Self {
            verifiers: BTreeMap::new(),
            timeout,
            max_output_bytes,
            launcher: Vec::new(),
        }
    }

    /// Measures the file at `path` and installs it under its SHA-256 digest.
    pub fn install(&mut self, path: &Path) -> Result<Bytes32, VerifierError> {
        let digest = sha256(&read_capped(path)?);
        self.verifiers.insert(digest, path.to_path_buf());
        Ok(digest)
    }

    /// Installs every regular file in `dir`.
    pub fn install_dir(&mut self, dir: &Path) -> Result<Vec<Bytes32>, VerifierError> {
        let mut out = Vec::new();
        let mut entries: Vec<PathBuf> = fs::read_dir(dir)?
            .map(|e| e.map(|e| e.path()))
            .collect::<Result<_, _>>()?;
        entries.sort();
        for path in entries {
            if fs::symlink_metadata(&path)?.file_type().is_file() {
                out.push(self.install(&path)?);
            }
        }
        Ok(out)
    }
}

fn read_capped(path: &Path) -> Result<Vec<u8>, VerifierError> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(MAX_VERIFIER_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_VERIFIER_BYTES {
        return Err(
            io::Error::new(io::ErrorKind::InvalidData, "the verifier file is too large").into(),
        );
    }
    Ok(bytes)
}

fn write_with_mode(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    fs::write(path, bytes)?;
    set_mode(path, mode)
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    let mut perms = fs::metadata(path)?.permissions();
    perms.set_readonly(mode & 0o200 == 0);
    fs::set_permissions(path, perms)
}

/// One captured stream: the kept bytes and whether the stream went past the limit.
type Captured = io::Result<(Vec<u8>, bool)>;

/// Reads at most `limit` bytes on a thread and sends them on `done`. One byte more marks the
/// stream as cut and ends the read at once, so a stream that never ends cannot hold the
/// thread. A read error is sent as an error, never as an empty stream.
fn capture<R: io::Read + Send + 'static>(
    reader: Option<R>,
    limit: usize,
    done: mpsc::Sender<Captured>,
) -> io::Result<()> {
    let Some(reader) = reader else {
        return Err(io::Error::other("the output stream was not piped"));
    };
    std::thread::Builder::new()
        .name("verifier-capture".into())
        .spawn(move || {
            let mut kept = Vec::new();
            let read = reader
                .take(limit as u64 + 1)
                .read_to_end(&mut kept)
                .map(|_| {
                    let truncated = kept.len() > limit;
                    kept.truncate(limit);
                    (kept, truncated)
                });
            let _ = done.send(read);
        })?;
    Ok(())
}

/// The child's process group. The child leads it, so the group id is the child's pid.
#[cfg(unix)]
mod group {
    use std::io;
    use std::process::Child;

    use rustix::process::{kill_process_group, waitid, Pid, Signal, WaitId, WaitIdOptions};

    /// Whether the child has exited, without reaping it: while it is unreaped, its pid and so
    /// its group id cannot be reused.
    pub(super) fn exited(child: &Child) -> io::Result<bool> {
        let options = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
        Ok(waitid(WaitId::Pid(Pid::from_child(child)), options)?.is_some())
    }

    /// Sends `SIGKILL` to every process in the child's group. An empty group is not an error.
    pub(super) fn kill(child: &Child) {
        let _ = kill_process_group(Pid::from_child(child), Signal::KILL);
    }
}

#[cfg(not(unix))]
mod group {
    use std::io;
    use std::process::Child;

    pub(super) fn exited(_child: &Child) -> io::Result<bool> {
        Ok(false)
    }

    pub(super) fn kill(_child: &Child) {}
}

/// Polls the child until it exits or `deadline` passes, then kills its whole group and reaps
/// it. Returns the exit status and whether the deadline passed.
fn run_to_deadline(
    child: &mut Child,
    deadline: Instant,
) -> io::Result<(std::process::ExitStatus, bool)> {
    let timed_out = loop {
        if group::exited(child)? {
            break false;
        }
        #[cfg(not(unix))]
        if child.try_wait()?.is_some() {
            break false;
        }
        if Instant::now() >= deadline {
            break true;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    group::kill(child);
    if timed_out {
        let _ = child.kill();
    }
    Ok((child.wait()?, timed_out))
}

/// Waits for one stream until `deadline`. `Ok(None)` means the capture did not end in time. A
/// read error or a capture thread that ends without a result is an error.
fn collect_one(
    done: &mpsc::Receiver<Captured>,
    deadline: Instant,
) -> Result<Option<(Vec<u8>, bool)>, VerifierError> {
    let left = deadline.saturating_duration_since(Instant::now());
    match done.recv_timeout(left) {
        Ok(Ok(stream)) => Ok(Some(stream)),
        Ok(Err(e)) => Err(VerifierError::Capture(e.to_string())),
        Err(mpsc::RecvTimeoutError::Timeout) => Ok(None),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(VerifierError::Capture(
            "a capture thread ended without a result".into(),
        )),
    }
}

#[cfg(unix)]
fn exit_code_of(status: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt as _;
    match (status.code(), status.signal()) {
        (Some(code), _) => code,
        (None, Some(signal)) => 128 + signal,
        (None, None) => SIGNAL_EXIT_CODE,
    }
}

#[cfg(not(unix))]
fn exit_code_of(status: std::process::ExitStatus) -> i32 {
    status.code().unwrap_or(SIGNAL_EXIT_CODE)
}

impl VerifierRunner for IsolatedProcessVerifier {
    fn has_verifier(&self, verifier_hash: &Bytes32) -> bool {
        self.verifiers.contains_key(verifier_hash)
    }

    fn run(&self, request: &VerificationRequest<'_>) -> Result<VerificationOutcome, VerifierError> {
        let artifact_hash = measure_artifact(request)?;
        let path = self
            .verifiers
            .get(&request.verifier_hash)
            .ok_or(VerifierError::UnknownVerifier(request.verifier_hash))?;
        let program = read_capped(path)?;
        let measured = sha256(&program);
        if measured != request.verifier_hash {
            return Err(VerifierError::VerifierHashMismatch {
                pinned: request.verifier_hash,
                measured,
            });
        }

        // The measured bytes are the executed bytes: the child runs a private copy.
        let scratch = tempfile::tempdir()?;
        let bin = scratch.path().join("bin");
        let input = scratch.path().join("input");
        let work = scratch.path().join("work");
        for dir in [&bin, &input, &work] {
            fs::create_dir(dir)?;
        }
        let exe = bin.join("verifier");
        write_with_mode(&exe, &program, 0o500)?;
        let artifact = input.join("artifact");
        write_with_mode(&artifact, request.artifact, 0o400)?;
        set_mode(&input, 0o500)?;
        set_mode(&bin, 0o500)?;
        set_mode(&work, 0o700)?;

        let mut command = match self.launcher.split_first() {
            Some((launcher, args)) => {
                let mut c = Command::new(launcher);
                c.args(args).arg(&exe);
                c
            }
            None => Command::new(&exe),
        };
        command
            .arg(&artifact)
            .current_dir(&work)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("TMPDIR", &work)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt as _;
            command.process_group(0);
        }
        let deadline = Instant::now() + self.timeout;
        let mut child = command.spawn()?;
        let (stdout_done, stdout_result) = mpsc::channel();
        let (stderr_done, stderr_result) = mpsc::channel();
        let started = capture(child.stdout.take(), self.max_output_bytes, stdout_done)
            .and_then(|()| capture(child.stderr.take(), self.max_output_bytes, stderr_done));
        if let Err(e) = started {
            group::kill(&child);
            let _ = child.kill();
            let _ = child.wait();
            return Err(VerifierError::Capture(e.to_string()));
        }

        let (status, mut timed_out) = run_to_deadline(&mut child, deadline)?;
        // Every process left in the group is killed, so the pipes close unless a process
        // left the group. Such a process cannot extend the job past the deadline and the grace.
        let capture_deadline = deadline.max(Instant::now()) + CAPTURE_GRACE;
        let stdout = collect_one(&stdout_result, capture_deadline)?;
        let stderr = collect_one(&stderr_result, capture_deadline)?;

        // Restore write access so the scratch directory can be removed.
        let _ = set_mode(&input, 0o700);
        let _ = set_mode(&bin, 0o700);
        let ((stdout, cut_out), (stderr, cut_err)) = match (stdout, stderr) {
            (Some(out), Some(err)) => (out, err),
            _ => {
                timed_out = true;
                ((Vec::new(), false), (Vec::new(), false))
            }
        };
        Ok(VerificationOutcome::observed(
            measured,
            artifact_hash,
            exit_code_of(status),
            timed_out,
            cut_out || cut_err,
            stdout,
            stderr,
        ))
    }
}

/// A deterministic in-memory verifier for tests: it passes every artifact that does not
/// contain the rejection marker.
#[derive(Debug, Clone)]
pub struct MockVerifier {
    verifier_hash: Bytes32,
    reject_marker: Vec<u8>,
}

impl MockVerifier {
    /// A verifier installed under `verifier_hash` that rejects artifacts containing `FAIL`.
    pub fn new(verifier_hash: Bytes32) -> Self {
        Self {
            verifier_hash,
            reject_marker: b"FAIL".to_vec(),
        }
    }
}

impl VerifierRunner for MockVerifier {
    fn has_verifier(&self, verifier_hash: &Bytes32) -> bool {
        *verifier_hash == self.verifier_hash
    }

    fn run(&self, request: &VerificationRequest<'_>) -> Result<VerificationOutcome, VerifierError> {
        let artifact_hash = measure_artifact(request)?;
        if request.verifier_hash != self.verifier_hash {
            return Err(VerifierError::UnknownVerifier(request.verifier_hash));
        }
        let rejected = request
            .artifact
            .windows(self.reject_marker.len())
            .any(|w| w == self.reject_marker.as_slice());
        let (code, stdout) = if rejected {
            (1, b"rejected\n".to_vec())
        } else {
            (0, b"ok\n".to_vec())
        };
        Ok(VerificationOutcome::observed(
            self.verifier_hash,
            artifact_hash,
            code,
            false,
            false,
            stdout,
            Vec::new(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, body).unwrap();
        set_mode(&path, 0o700).unwrap();
        path
    }

    fn request<'a>(verifier_hash: Bytes32, artifact: &'a [u8]) -> VerificationRequest<'a> {
        VerificationRequest {
            task_hash: [1; 32],
            verifier_hash,
            artifact_hash: sha256(artifact),
            artifact,
        }
    }

    #[test]
    fn the_mock_verifier_checks_the_artifact_digest_first() {
        let v = MockVerifier::new([3; 32]);
        let good = v.run(&request([3; 32], b"solution")).unwrap();
        assert!(good.passed);
        assert_eq!(good.evidence_hash, evidence_hash(b"ok\n", b"", 0));
        assert_eq!(good.attestation([1; 32]).artifact_hash, sha256(b"solution"));
        assert!(!v.run(&request([3; 32], b"FAIL")).unwrap().passed);
        let mut forged = request([3; 32], b"solution");
        forged.artifact_hash = [9; 32];
        assert!(matches!(
            v.run(&forged),
            Err(VerifierError::ArtifactHashMismatch { .. })
        ));
        assert!(matches!(
            v.run(&request([4; 32], b"x")),
            Err(VerifierError::UnknownVerifier(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn the_process_verifier_measures_isolates_and_captures() {
        let dir = tempfile::tempdir().unwrap();
        let path = script(
            dir.path(),
            "check.sh",
            "#!/bin/sh\n\
             if [ -n \"$SECRET\" ]; then echo leaked; exit 9; fi\n\
             if [ -w \"$1\" ]; then echo writable; exit 8; fi\n\
             grep -q ANSWER=42 \"$1\" || { echo wrong >&2; exit 3; }\n\
             echo pass\n",
        );
        let mut v =
            IsolatedProcessVerifier::new_unsandboxed_for_tests(Duration::from_secs(20), 1 << 16);
        let digest = v.install(&path).unwrap();
        assert_eq!(digest, sha256(&fs::read(&path).unwrap()));
        assert!(v.has_verifier(&digest));

        std::env::set_var("SECRET", "do-not-pass");
        let ok = v.run(&request(digest, b"ANSWER=42\n")).unwrap();
        assert!(ok.passed, "{ok:?}");
        assert_eq!(ok.stdout, b"pass\n");
        assert_eq!(ok.evidence_hash, evidence_hash(b"pass\n", b"", 0));
        assert_eq!(ok.verifier_hash, digest);

        let bad = v.run(&request(digest, b"ANSWER=41\n")).unwrap();
        assert!(!bad.passed);
        assert_eq!((bad.exit_code, bad.stderr.as_slice()), (3, &b"wrong\n"[..]));

        // A verifier file that changes after installation is refused before execution.
        fs::write(&path, "#!/bin/sh\nexit 0\n").unwrap();
        assert!(matches!(
            v.run(&request(digest, b"ANSWER=42\n")),
            Err(VerifierError::VerifierHashMismatch { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn the_process_verifier_stops_at_the_timeout_and_cuts_long_output() {
        let dir = tempfile::tempdir().unwrap();
        let mut v =
            IsolatedProcessVerifier::new_unsandboxed_for_tests(Duration::from_millis(300), 8);
        let slow = v
            .install(&script(dir.path(), "slow.sh", "#!/bin/sh\nexec sleep 30\n"))
            .unwrap();
        let loud = v
            .install(&script(
                dir.path(),
                "loud.sh",
                "#!/bin/sh\necho 0123456789abcdef\n",
            ))
            .unwrap();
        let started = Instant::now();
        let out = v.run(&request(slow, b"x")).unwrap();
        assert!(out.timed_out && !out.passed);
        assert!(started.elapsed() < Duration::from_secs(10));
        let out = v.run(&request(loud, b"x")).unwrap();
        assert!(out.truncated && !out.passed);
        assert_eq!(out.stdout, b"01234567");
    }

    #[test]
    fn a_runner_without_a_sandbox_launcher_is_refused() {
        let timeout = Duration::from_secs(1);
        assert!(matches!(
            IsolatedProcessVerifier::new(timeout, 8, Vec::new()),
            Err(VerifierError::SandboxRequired)
        ));
        assert!(matches!(
            IsolatedProcessVerifier::new(timeout, 8, vec![OsString::new()]),
            Err(VerifierError::SandboxRequired)
        ));
        let v = IsolatedProcessVerifier::new(timeout, 8, vec!["/usr/bin/env".into()]).unwrap();
        assert_eq!(v.launcher, [OsString::from("/usr/bin/env")]);
    }

    #[cfg(unix)]
    #[test]
    fn a_lingering_descendant_cannot_hold_the_job_past_its_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = IsolatedProcessVerifier::new_unsandboxed_for_tests(Duration::from_secs(5), 64);
        // The verifier passes at once but leaves a child in its group that holds stdout open.
        let lingering = v
            .install(&script(
                dir.path(),
                "linger.sh",
                "#!/bin/sh\nsleep 60 &\necho pass\nexit 0\n",
            ))
            .unwrap();
        let started = Instant::now();
        let out = v.run(&request(lingering, b"x")).unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "{:?}",
            started.elapsed()
        );
        assert!(out.passed && !out.timed_out, "{out:?}");
        assert_eq!(out.stdout, b"pass\n");

        // A descendant that leaves the group keeps the pipe open; the job still ends at the
        // deadline and the grace, as a timeout and not a pass.
        let has_perl = Command::new("perl")
            .arg("-e")
            .arg("exit 0")
            .status()
            .is_ok_and(|s| s.success());
        if has_perl {
            let mut v =
                IsolatedProcessVerifier::new_unsandboxed_for_tests(Duration::from_secs(2), 64);
            let escaped = v
                .install(&script(
                    dir.path(),
                    "escape.sh",
                    "#!/bin/sh\nperl -MPOSIX -e 'POSIX::setsid(); sleep 20' &\nsleep 1\necho pass\nexit 0\n",
                ))
                .unwrap();
            let started = Instant::now();
            let out = v.run(&request(escaped, b"x")).unwrap();
            let bound = Duration::from_secs(2) + CAPTURE_GRACE + Duration::from_secs(2);
            assert!(started.elapsed() < bound, "{:?}", started.elapsed());
            assert!(out.timed_out && !out.passed, "{out:?}");
        }
    }
}
