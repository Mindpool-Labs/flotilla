//! The provider side of a sealed (P1) job: the session's HPKE job key, and the plaintext form
//! of one sealed response chunk.
//!
//! ```text
//! register      hpke_pubkey = JobKey::public_key(), bound into the attestation
//! job_dispatch  sealed_request --open(JobKey, sealed_request_aad)--> chat request JSON
//! job_chunk     SealedChunkPlaintext JSON --seal(ResponseKey, sealed_chunk_aad)--> sealed_chunk
//! ```
//!
//! The job key lives in memory only. It is made fresh for each session, it is never written
//! to disk, and its keying material is zeroized as soon as the key pair is derived.

use flotilla_protocol::seal::{open_request, JobSecret, OpenError, ResponseContext, SealedRequest};
use flotilla_protocol::{Bytes32, TokenLogprob};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Session-only hybrid key.
pub struct XWingJobKey(flotilla_protocol::seal::XWingJobSecret);
impl XWingJobKey {
    /// Generate a new independent seed for each P1 session.
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0; 32]);
        rand::fill(&mut seed[..]);
        Self(flotilla_protocol::seal::XWingJobSecret::from_keying_material(&seed))
    }
    /// The 1216-byte X-Wing public key.
    pub fn public_key(&self) -> Vec<u8> {
        self.0.public_key()
    }
}
/// Session keys for both supported KEMs.
pub struct JobKey {
    hybrid: XWingJobKey,
    secret: Box<JobSecret>,
}

impl std::fmt::Debug for JobKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "JobKey(public 0x{})",
            hex::encode(self.secret.public_key())
        )
    }
}

impl JobKey {
    /// Makes a key pair from 32 bytes of the system's secure random source. The random bytes
    /// are zeroized once the key pair is derived.
    pub fn generate() -> Self {
        let mut keying_material = Zeroizing::new([0u8; 32]);
        rand::fill(&mut keying_material[..]);
        Self {
            hybrid: XWingJobKey::generate(),
            secret: Box::new(JobSecret::from_keying_material(&keying_material)),
        }
    }

    /// The v3 encapsulation key.
    pub fn xwing_public_key(&self) -> Vec<u8> {
        self.hybrid.public_key()
    }
    pub(crate) fn open_v3(
        &self,
        suite: flotilla_protocol::SealedSuite,
        padding: flotilla_protocol::PaddingProfile,
        sealed: &flotilla_protocol::seal::SealedRequestV3,
        aad: &[u8],
    ) -> Result<(Zeroizing<Vec<u8>>, ResponseContext), OpenError> {
        let (plain, ctx) = flotilla_protocol::seal::open_request_v3(
            suite,
            padding,
            &self.secret,
            &self.hybrid.0,
            sealed,
            aad,
        )?;
        Ok((Zeroizing::new(plain), ctx))
    }
    /// The public key consumers seal requests to.
    pub fn public_key(&self) -> Bytes32 {
        self.secret.public_key()
    }

    /// Opens a request sealed to this key under `aad`. The plaintext is zeroized on drop.
    pub fn open(
        &self,
        sealed: &SealedRequest,
        aad: &[u8],
    ) -> Result<(Zeroizing<Vec<u8>>, ResponseContext), OpenError> {
        let (plaintext, context) = open_request(&self.secret, sealed, aad)?;
        Ok((Zeroizing::new(plaintext), context))
    }
}

/// What one sealed response chunk holds once it is opened.
///
/// The JSON form is `{"delta":"...","finish_reason":null}`, with `logprobs` added when the
/// chunk carries log-probabilities. The final chunk of a stream has an empty `delta`, and its
/// `finish_reason` is the reason generation stopped, or `null` for a cancelled job.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedChunkPlaintext {
    /// The generated text in this chunk.
    pub delta: String,
    /// Why generation stopped, on the final chunk.
    pub finish_reason: Option<String>,
    /// The log-probabilities of the chunk's tokens, when the job asked for them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logprobs: Option<Vec<TokenLogprob>>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use flotilla_protocol::seal::{seal_request, Ephemeral};

    #[test]
    fn each_key_is_fresh_and_opens_only_its_own_requests() {
        let first = JobKey::generate();
        let second = JobKey::generate();
        assert_ne!(first.public_key(), second.public_key());
        assert_ne!(first.public_key(), [0; 32]);
        let debug = format!("{first:?}");
        assert!(debug.contains(&hex::encode(first.public_key())));

        let (sealed, _) = seal_request(
            Ephemeral::from_keying_material(&[0x42; 32]),
            &first.public_key(),
            b"aad",
            b"hello",
        )
        .unwrap();
        let (plaintext, _) = first.open(&sealed, b"aad").unwrap();
        assert_eq!(&plaintext[..], b"hello");
        assert_eq!(first.open(&sealed, b"other").unwrap_err(), OpenError::Tag);
        assert_eq!(second.open(&sealed, b"aad").unwrap_err(), OpenError::Tag);
    }

    #[test]
    fn the_chunk_plaintext_has_one_json_form() {
        let chunk = SealedChunkPlaintext {
            delta: "Hel".into(),
            finish_reason: None,
            logprobs: None,
        };
        let text = serde_json::to_string(&chunk).unwrap();
        assert_eq!(text, r#"{"delta":"Hel","finish_reason":null}"#);
        assert_eq!(
            serde_json::from_str::<SealedChunkPlaintext>(&text).unwrap(),
            chunk
        );
        assert!(serde_json::from_str::<SealedChunkPlaintext>(
            r#"{"delta":"","finish_reason":"stop","model":"x"}"#
        )
        .is_err());
    }
}
