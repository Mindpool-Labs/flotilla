//! Pure protocol logic for Flotilla.
//!
//! This crate opens no socket and no file, reads no clock and draws no randomness. Every value
//! that would come from the outside world (time, keys, keying material, a random draw) is an
//! argument, so every function here is deterministic and testable on its own. The one exception
//! is `attestation::test_pki`, which only test builds and the `test-pki` feature compile: it
//! draws fresh test keys from the operating system's random source.
//!
//! | module | contents |
//! |---|---|
//! | [`types`] | addresses, 32-byte words, privacy classes, model identifiers, hex text, hashes |
//! | [`eip712`] | the EIP-712 domain and the struct hashes of receipts and session records |
//! | [`crypto`] | canonical secp256k1 signatures, signing keys, receipt and session checks |
//! | [`wire`] | the provider WebSocket messages and their size bounds |
//! | [`scheduler`] | provider eligibility and ETA scoring |
//! | [`ledger`] | integer micro-USD accounting and a SHA-256 Merkle tree |
//! | [`seal`] | HPKE request sealing and the response stream cipher |
//! | [`canary`] | deterministic canary and token log-probability spot-check verification |
//! | [`attestation`] | AMD SEV-SNP and NVIDIA confidential-computing attestation verification |
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod attestation;
pub mod bounty;
pub mod canary;
pub mod crypto;
pub mod eip712;
pub mod ledger;
pub mod scheduler;
pub mod seal;
pub mod types;
pub mod wire;

pub use attestation::{
    verify_p1_attestation, AttestationBundle, AttestationError, AttestationPolicy, CertChain,
    CertFault, ChainError, CrlCoverage, NvidiaCcEvidence, P1Binding, SevSnpReport, SevTcbVersion,
    VerifiedAttestation, SEV_SNP_REPORT_BYTES,
};
pub use canary::{
    evaluate_canary, CanaryError, CanaryMessage, CanarySpec, CanaryVerdict, TokenLogprob,
    TopLogprob, MAX_CHUNK_LOGPROBS, MAX_TOP_LOGPROBS,
};

pub use crypto::{
    verify_dual_signed_receipt, verify_provider_signature, verify_session_ack, verify_session_auth,
    KeyError, SignError, Signature, SignatureError, SigningKey, VerifyError, SIGNATURE_BYTES,
};
pub use eip712::{Eip712Domain, Receipt, ReceiptError, SessionAck, SessionAuth};
pub use seal::{
    sealed_chunk_aad, sealed_chunk_aad_v3, sealed_request_aad, sealed_request_aad_v3,
    PaddingProfile, SealedSuite,
};
pub use types::{
    caip10, format_hex, keccak256, parse_hex_fixed, sha256, Address, Bytes32, FormatError, ModelId,
    PrivacyClass,
};
pub use wire::{
    decode_frame, decode_frame_with_limit, decode_register_frame, encode_frame, CapabilityProfile,
    Heartbeat, JobFailedReason, ModelSpec, SealedChunkWire, SealedRequestWire, WireError,
    WireMessage, MAX_REGISTER_FRAME_BYTES, MAX_SEALED_WIRE_FRAME_BYTES, MAX_WIRE_FRAME_BYTES,
};

/// Shared settlement primitives, including the parameterized domain and raw signing key.
pub use flotilla_settlement_core as settlement_core;
pub use flotilla_settlement_core::ledger::*;
pub use flotilla_settlement_core::{
    recover_signer, serde_hex, sign_digest, type_hash, CryptoError,
    Eip712Domain as SettlementDomain, Encoder, HexError, SigningKey as SettlementSigningKey,
};
pub use types::{format_hex_slice, parse_hex_vec};

/// Shared state machine for native and browser consumers. The caller supplies trusted
/// time, independent random draws and transport. Response secrets never enter JSON.
pub mod private {
    use super::*;
    use crate::seal::{
        seal_request_v3, Ephemeral, ResponseContext, ResponseKey, SenderMaterial, XWingEphemeral,
    };
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use serde::Deserialize;
    use serde_json::{json, Value};
    use std::collections::HashMap;

    /// Apply production defaults only to omitted settings in a local policy.
    pub fn client_policy(mut policy: Value) -> Result<AttestationPolicy, String> {
        let fields = policy.as_object_mut().ok_or("invalid policy")?;
        fields
            .entry("amd_crl_coverage")
            .or_insert(json!("intermediates_only"));
        if fields
            .get("nvidia_crls")
            .and_then(Value::as_array)
            .is_some_and(|v| !v.is_empty())
        {
            fields
                .entry("nvidia_crl_coverage")
                .or_insert(json!("all_non_root"));
        }
        serde_json::from_value(policy).map_err(|e| e.to_string())
    }

    #[derive(Deserialize)]
    struct Listing {
        #[serde(with = "serde_hex::fixed")]
        provider: Address,
        #[serde(with = "serde_hex::fixed")]
        hpke_pubkey: Bytes32,
        #[serde(with = "serde_hex::fixed")]
        session_id: Bytes32,
        #[serde(with = "serde_hex::fixed")]
        session_nonce: Bytes32,
        #[serde(with = "serde_hex::vec")]
        xwing_pubkey: Vec<u8>,
        attestation: AttestationBundle,
    }

    /// A session whose two keys have been checked against the local policy.
    pub struct VerifiedProvider(Listing);
    /// Require v3 evidence even for classical streaming. Suite advertisements are ignored.
    pub fn verify_attestation_bundle(
        entry: Value,
        policy: &AttestationPolicy,
        now: u64,
    ) -> Result<VerifiedProvider, String> {
        let p: Listing = serde_json::from_value(entry).map_err(|_| "invalid or legacy provider")?;
        if p.xwing_pubkey.len() != 1216 {
            return Err("invalid X-Wing key".into());
        }
        let binding = P1Binding {
            provider: p.provider,
            hpke_pubkey: p.hpke_pubkey,
            session_id: p.session_id,
            session_nonce: p.session_nonce,
            xwing_pubkey_hash: Some(sha256(&p.xwing_pubkey)),
        };
        verify_p1_attestation(&p.attestation, policy, &binding, now).map_err(|e| e.to_string())?;
        Ok(VerifiedProvider(p))
    }
    /// One consumer's stream. The salt arrives on sequence zero only.
    pub struct Decoder {
        context: Option<ResponseContext>,
        key: Option<ResponseKey>,
        aad: [Vec<u8>; 2],
    }
    #[derive(Deserialize)]
    struct Chunk {
        seq: u64,
        last: bool,
        sealed_chunk: SealedChunkWire,
    }
    impl Decoder {
        /// Authenticate the sequence, terminal flag and chunk before exposing any text.
        pub fn open(&mut self, value: Value) -> Result<Value, String> {
            let Chunk {
                seq,
                last,
                sealed_chunk,
            } = serde_json::from_value(value).map_err(|_| "invalid chunk")?;
            let sealed = sealed_chunk
                .to_sealed(seq, last)
                .map_err(|e| e.to_string())?;
            match (seq, sealed_chunk.salt) {
                (0, Some(salt)) => {
                    self.key = Some(
                        self.context
                            .take()
                            .ok_or("repeated salt")?
                            .response_key(salt),
                    )
                }
                (1.., None) => {}
                _ => return Err("invalid stream salt".into()),
            }
            let plain = self
                .key
                .as_mut()
                .ok_or("missing initial chunk")?
                .open_chunk_bound(&sealed, &self.aad[usize::from(last)])
                .map_err(|e| e.to_string())?;
            let body: Value = serde_json::from_slice(&plain).map_err(|_| "invalid plaintext")?;
            if !body["delta"].is_string() {
                return Err("missing delta".into());
            }
            Ok(json!({"delta":body["delta"],"finish_reason":body["finish_reason"],"last":last}))
        }
        /// Only a successfully opened terminal chunk completes a stream.
        pub fn ended(&self) -> bool {
            self.key.as_ref().is_some_and(ResponseKey::is_ended)
        }
    }
    impl VerifiedProvider {
        /// Prepare a request with a random 128-bit job identifier and independent HPKE coins.
        pub fn seal(
            self,
            mut chat: Value,
            pq: bool,
            padding: PaddingProfile,
            random: &[u8; 80],
        ) -> Result<(Value, Decoder), String> {
            let p = self.0;
            let object = chat.as_object_mut().ok_or("invalid request")?;
            let model = ModelId::new(
                object
                    .remove("model")
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .ok_or("missing model")?,
            )
            .map_err(|e| e.to_string())?;
            let stream = object
                .remove("stream")
                .unwrap_or(json!(false))
                .as_bool()
                .ok_or("invalid stream")?;
            let max = object
                .entry("max_tokens")
                .or_insert(json!(512))
                .as_u64()
                .filter(|v| *v > 0 && *v <= u32::MAX as u64)
                .ok_or("invalid max_tokens")?;
            let job = hex::encode(&random[..16]);
            let (suite, material, key) = if pq {
                (
                    SealedSuite::XWingHybrid,
                    SenderMaterial::Hybrid(XWingEphemeral::from_keying_material(
                        random[16..].try_into().unwrap(),
                    )),
                    p.xwing_pubkey,
                )
            } else {
                (
                    SealedSuite::X25519Hpke,
                    SenderMaterial::Classical(Ephemeral::from_keying_material(
                        random[16..48].try_into().unwrap(),
                    )),
                    p.hpke_pubkey.to_vec(),
                )
            };
            let aad =
                sealed_request_aad_v3(suite, padding, &p.provider, &p.session_id, &job, &model);
            let plain =
                zeroize::Zeroizing::new(serde_json::to_vec(&chat).map_err(|e| e.to_string())?);
            let (sealed, ctx) = seal_request_v3(material, padding, &key, &aad, &plain)
                .map_err(|e| e.to_string())?;
            let decoder = Decoder {
                context: Some(ctx),
                key: None,
                aad: [false, true].map(|last| {
                    sealed_chunk_aad_v3(
                        suite,
                        padding,
                        &p.provider,
                        &p.session_id,
                        &job,
                        &model,
                        last,
                    )
                }),
            };
            Ok((
                json!({
                    "model": model, "max_tokens": max, "stream": stream,
                    "provider": format_hex(&p.provider), "session_id": format_hex(&p.session_id),
                    "job_id": job, "suite": suite, "padding_profile": padding,
                    "sealed_request": {
                        "encapped_key": format_hex_slice(&sealed.enc),
                        "ciphertext_b64": STANDARD.encode(sealed.ciphertext)
                    }
                }),
                decoder,
            ))
        }
    }

    /// Opaque, bounded stream handles for JSON-based language bindings.
    #[derive(Default)]
    pub struct Sessions(HashMap<String, Decoder>);
    impl Sessions {
        /// Verify a listing with the caller's pinned policy.
        pub fn verify(input: &Value, now: u64) -> Result<VerifiedProvider, String> {
            verify_attestation_bundle(
                input["provider"].clone(),
                &client_policy(input["policy"].clone())?,
                now,
            )
        }
        /// Reverify at sealing time so a substituted listing cannot inherit trust.
        pub fn seal(&mut self, input: Value, now: u64, random: &[u8; 80]) -> Result<Value, String> {
            if self.0.len() >= 1024 {
                return Err("too many open streams".into());
            }
            let provider = Self::verify(&input, now)?;
            let pq = input
                .get("require_post_quantum")
                .map_or(Some(true), Value::as_bool)
                .ok_or("invalid suite selection")?;
            let padding = serde_json::from_value(
                input
                    .get("padding_profile")
                    .cloned()
                    .unwrap_or(json!("standard")),
            )
            .map_err(|_| "invalid padding")?;
            let (request, decoder) = provider.seal(input["chat"].clone(), pq, padding, random)?;
            self.0
                .insert(request["job_id"].as_str().unwrap().into(), decoder);
            Ok(request)
        }
        /// Pass a chunk or close an incomplete stream with a null chunk.
        pub fn open(&mut self, mut input: Value) -> Result<Value, String> {
            let chunk = input.get_mut("chunk").ok_or("missing chunk")?.take();
            let id = input["job_id"].as_str().ok_or("missing job_id")?;
            let mut decoder = self.0.remove(id).ok_or("unknown stream")?;
            if chunk.is_null() {
                return Err("TruncatedStream".into());
            }
            let plain = decoder.open(chunk)?;
            if !decoder.ended() {
                self.0.insert(id.into(), decoder);
            }
            Ok(plain)
        }
    }
}
