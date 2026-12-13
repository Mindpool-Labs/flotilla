//! Sealing a request to a provider, and the stream cipher the response comes back under.
//!
//! The request is sealed with HPKE (RFC 9180) in base mode, with the suite
//! `DHKEM(X25519, HKDF-SHA256)`, `HKDF-SHA256` and `ChaCha20-Poly1305`. The response is not a
//! second HPKE exchange: both sides export one key per response stream from the request's
//! context, under a salt the provider picks, and seal each chunk with ChaCha20-Poly1305.
//!
//! ```text
//! request   consumer  --- HPKE seal to the provider's job key ------>  provider
//! response  provider  --- ChaCha20-Poly1305 under export(salt) ---->  consumer
//! ```
//!
//! ## Framing
//!
//! Every plaintext is framed the same way before it is sealed, so its length shows only to
//! the block size:
//!
//! ```text
//! | length (4 bytes, big-endian) | plaintext | 0x00 ... to a block multiple |
//! ```
//!
//! | stream | block | largest framed size | largest plaintext |
//! |---|---|---|---|
//! | request | 4096 bytes | 4 MiB | 4 MiB - 4 bytes |
//! | response chunk | 256 bytes | 64 KiB | 64 KiB - 4 bytes |
//!
//! The length is explicit, so a plaintext may hold any bytes, including trailing `0x00`.
//! Opening refuses a frame whose padding is not all zero, and a frame longer than the fewest
//! whole blocks that hold its plaintext, so each plaintext has exactly one valid frame.
//!
//! ## Job binding
//!
//! [`sealed_request_aad`] and [`sealed_chunk_aad`] build the associated data that binds a sealed
//! request and its response chunks to one provider session, one job and one model:
//!
//! ```text
//! label || provider (20) || session_id (32) || len (4) || job_id || len (4) || model
//! ```
//!
//! Each `len` is the byte length of the string that follows, as a 4-byte big-endian value. The
//! request label is `flotilla/v2 sealed-req-aad`; the chunk label is
//! `flotilla/v2 sealed-chunk-aad`. A chunk binding goes to [`ResponseKey::seal_chunk_bound`] and
//! [`ResponseKey::open_chunk_bound`].
//!
//! ## Keying material
//!
//! The crate draws no randomness. An [`Ephemeral`] is built from 32 bytes the caller draws from
//! a secure source, and one seal consumes it. Reusing keying material for two seals repeats the
//! encapsulated key, and the two response streams then share keys.

use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hpke::aead::{AeadCtxR, AeadCtxS, ChaCha20Poly1305 as HpkeChaCha20Poly1305};
use hpke::kdf::HkdfSha256;
use hpke::kem::{X25519HkdfSha256, XWing};
use hpke::rand_core::{Infallible, TryCryptoRng, TryRng};
use hpke::{Deserializable as _, Kem as _, OpModeR, OpModeS, Serializable as _};
use serde::{Deserialize, Serialize};

use crate::attestation::len_be_u32;
use crate::types::{Address, Bytes32, ModelId};

type Kem = X25519HkdfSha256;
type Kdf = HkdfSha256;
type SuiteAead = HpkeChaCha20Poly1305;

/// The HPKE `info` string every request seal binds.
pub const SEAL_INFO: &[u8] = b"flotilla/v2 sealed request";

/// The exporter context label for a response stream key. The salt follows it.
pub const RESPONSE_EXPORT_LABEL: &[u8] = b"flotilla/v2 response key";

/// The label that starts every response chunk's associated data.
pub const CHUNK_AAD_LABEL: &[u8] = b"flotilla/v2 response chunk";

/// The label that starts a sealed request's job binding.
pub const SEALED_REQUEST_AAD_LABEL: &[u8] = b"flotilla/v2 sealed-req-aad";

/// The label that starts a sealed response chunk's job binding.
pub const SEALED_CHUNK_AAD_LABEL: &[u8] = b"flotilla/v2 sealed-chunk-aad";

/// The size of keying material, a key, a public key, an encapsulation and a salt.
pub const KEY_BYTES: usize = 32;

/// The size of a ChaCha20-Poly1305 tag.
pub const TAG_BYTES: usize = 16;

/// The size of the length field at the front of every frame.
pub const LENGTH_PREFIX_BYTES: usize = 4;

/// The block a framed request is padded to a multiple of.
pub const REQUEST_BLOCK_BYTES: usize = 4096;

/// The largest framed request.
pub const MAX_REQUEST_FRAMED_BYTES: usize = 4 * 1024 * 1024;

/// The block a framed response chunk is padded to a multiple of.
pub const CHUNK_BLOCK_BYTES: usize = 256;

/// The largest framed response chunk.
pub const MAX_CHUNK_FRAMED_BYTES: usize = 64 * 1024;

/// The largest request plaintext: 4 MiB less the length field.
pub const MAX_REQUEST_PLAINTEXT_BYTES: usize = MAX_REQUEST_FRAMED_BYTES - LENGTH_PREFIX_BYTES;

/// The largest response chunk plaintext: 64 KiB less the length field.
pub const MAX_CHUNK_PLAINTEXT_BYTES: usize = MAX_CHUNK_FRAMED_BYTES - LENGTH_PREFIX_BYTES;

/// A plaintext that cannot be framed, or a frame that is not this construction's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PadError {
    /// The plaintext is longer than the stream allows.
    #[error("the plaintext is {len} bytes, above the {max}-byte limit")]
    TooLong {
        /// The plaintext length.
        len: usize,
        /// The limit.
        max: usize,
    },
    /// The frame is empty, too long or not a block multiple.
    #[error("the frame is not a whole number of blocks within the limit")]
    FrameSize,
    /// The length field names more bytes than the frame holds.
    #[error("the length field is longer than the frame")]
    Length,
    /// The frame holds more blocks than its plaintext needs.
    #[error("the frame holds more blocks than its plaintext needs")]
    NotMinimal,
    /// A padding byte is not zero.
    #[error("the padding is not all zero")]
    Padding,
}

/// A request that cannot be sealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SealError {
    /// The plaintext cannot be framed.
    #[error("the request cannot be framed: {0}")]
    Pad(#[from] PadError),
    /// The recipient key is not an X25519 public key of this suite.
    #[error("the recipient key is not a public key of this suite")]
    RecipientKey,
    /// The key exchange or the seal failed.
    #[error("the key exchange failed")]
    Exchange,
}

/// A sealed request that cannot be opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OpenError {
    /// The ciphertext is not the size of a sealed frame.
    #[error("the ciphertext is not the size of a sealed request")]
    Size,
    /// The encapsulated key is not valid for this suite.
    #[error("the encapsulated key is not valid for this suite")]
    Encapsulation,
    /// The key exchange produced no shared secret.
    #[error("the key exchange failed")]
    Exchange,
    /// The ciphertext does not authenticate under this key and associated data.
    #[error("the sealed request does not authenticate")]
    Tag,
    /// The opened frame is not well formed.
    #[error("the opened request is not framed correctly: {0}")]
    Pad(#[from] PadError),
}

/// A response chunk that cannot be sealed or opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ChunkError {
    /// The plaintext cannot be framed, or the opened frame is not well formed.
    #[error("the chunk is not framed correctly: {0}")]
    Pad(#[from] PadError),
    /// The stream already ended at a chunk marked last.
    #[error("the stream ended at the chunk marked last")]
    AfterLast,
    /// The chunk is not the next one in sequence.
    #[error("expected chunk {expected}, got chunk {got}")]
    OutOfOrder {
        /// The next sequence number.
        expected: u64,
        /// The chunk's sequence number.
        got: u64,
    },
    /// The stream has used every sequence number.
    #[error("the stream has no sequence numbers left")]
    TooManyChunks,
    /// The ciphertext is not the size of a sealed chunk.
    #[error("the ciphertext is not the size of a sealed chunk")]
    Size,
    /// The chunk does not authenticate under this key.
    #[error("the chunk does not authenticate")]
    Tag,
}

/// Single-use keying material for one request seal. Zeroized on drop.
pub struct Ephemeral {
    keying_material: [u8; KEY_BYTES],
}

impl std::fmt::Debug for Ephemeral {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Ephemeral(..)")
    }
}

impl Drop for Ephemeral {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.keying_material);
    }
}

impl Ephemeral {
    /// Wraps 32 bytes the caller drew from a secure random source.
    pub fn from_keying_material(keying_material: &[u8; KEY_BYTES]) -> Self {
        Self {
            keying_material: *keying_material,
        }
    }
}

/// A provider's job key pair: the X25519 secret that opens requests, and its public key.
pub struct JobSecret {
    secret: <Kem as hpke::Kem>::PrivateKey,
    public: [u8; KEY_BYTES],
}

impl std::fmt::Debug for JobSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "JobSecret(public 0x{})", hex::encode(self.public))
    }
}

impl JobSecret {
    /// Derives the key pair from 32 bytes of keying material (RFC 9180 `DeriveKeyPair`).
    pub fn from_keying_material(keying_material: &[u8; KEY_BYTES]) -> Self {
        let (secret, public) = Kem::derive_keypair(keying_material);
        let mut bytes = [0u8; KEY_BYTES];
        bytes.copy_from_slice(&public.to_bytes());
        Self {
            secret,
            public: bytes,
        }
    }

    /// The public key consumers seal requests to.
    pub fn public_key(&self) -> [u8; KEY_BYTES] {
        self.public
    }
}

/// A sealed request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedRequest {
    /// The HPKE encapsulated key.
    pub enc: [u8; KEY_BYTES],
    /// The sealed frame and its tag.
    pub ciphertext: Vec<u8>,
}

/// The exporter of one request's HPKE context, from which response stream keys come.
pub struct ResponseContext(Exporter, PaddingProfile);

enum Exporter {
    WingSender(Box<AeadCtxS<SuiteAead, Kdf, XWing>>),
    WingReceiver(Box<AeadCtxR<SuiteAead, Kdf, XWing>>),
    Sealing(Box<AeadCtxS<SuiteAead, Kdf, Kem>>),
    Opening(Box<AeadCtxR<SuiteAead, Kdf, Kem>>),
}

impl std::fmt::Debug for ResponseContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.0 {
            Exporter::WingSender(_) | Exporter::Sealing(_) => "ResponseContext(sealing)",
            Exporter::WingReceiver(_) | Exporter::Opening(_) => "ResponseContext(opening)",
        })
    }
}

impl ResponseContext {
    /// The key of the response stream with this salt. This consumes the context.
    ///
    /// The provider picks a fresh random salt for the stream. The consumer derives the same key
    /// from its side of the context and the salt the provider sends. A request has exactly one
    /// response stream: the context cannot derive a second key, so two streams can never share
    /// a key and repeat a chunk nonce under it.
    ///
    /// ```compile_fail
    /// use flotilla_protocol::seal::{seal_request, Ephemeral, JobSecret};
    /// let secret = JobSecret::from_keying_material(&[7; 32]);
    /// let (_, context) = seal_request(
    ///     Ephemeral::from_keying_material(&[9; 32]),
    ///     &secret.public_key(),
    ///     b"",
    ///     b"request",
    /// )
    /// .unwrap();
    /// let first = context.response_key([1; 32]);
    /// let second = context.response_key([2; 32]); // the context is already consumed
    /// ```
    pub fn response_key(self, salt: [u8; KEY_BYTES]) -> ResponseKey {
        let mut context = Vec::with_capacity(RESPONSE_EXPORT_LABEL.len() + KEY_BYTES);
        context.extend_from_slice(RESPONSE_EXPORT_LABEL);
        context.extend_from_slice(&salt);
        let mut key = [0u8; KEY_BYTES];
        match &self.0 {
            Exporter::WingSender(ctx) => ctx.export(&context, &mut key),
            Exporter::WingReceiver(ctx) => ctx.export(&context, &mut key),
            Exporter::Sealing(ctx) => ctx.export(&context, &mut key),
            Exporter::Opening(ctx) => ctx.export(&context, &mut key),
        }
        .expect("a 32-byte export is inside the exporter's length bound");
        ResponseKey {
            block: self.1.chunk_block(),
            key,
            salt,
            next: 0,
            ended: false,
        }
    }
}

/// One sealed response chunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedChunk {
    /// The chunk's position in its stream, from 0.
    pub seq: u64,
    /// Whether this is the stream's last chunk.
    pub last: bool,
    /// The sealed frame and its tag.
    pub ciphertext: Vec<u8>,
}

/// The key of one response stream, and its position in the stream.
///
/// Both sealing and opening take `&mut self` and move strictly forward: chunk `n` is sealed or
/// opened only after chunk `n - 1`, never twice, and nothing follows the chunk marked last. A
/// chunk that fails to open does not move the position. The key is zeroized on drop.
pub struct ResponseKey {
    block: usize,
    key: [u8; KEY_BYTES],
    salt: [u8; KEY_BYTES],
    next: u64,
    ended: bool,
}

impl std::fmt::Debug for ResponseKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ResponseKey(salt 0x{}, next {}, ended {})",
            hex::encode(self.salt),
            self.next,
            self.ended
        )
    }
}

impl Drop for ResponseKey {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.key);
    }
}

impl ResponseKey {
    /// The salt this stream's key was exported under.
    pub fn salt(&self) -> &[u8; KEY_BYTES] {
        &self.salt
    }

    /// The sequence number of the next chunk.
    pub fn next_sequence(&self) -> u64 {
        self.next
    }

    /// Whether the stream has ended at a chunk marked last.
    pub fn is_ended(&self) -> bool {
        self.ended
    }

    /// Seals the next chunk.
    pub fn seal_chunk(&mut self, plaintext: &[u8], last: bool) -> Result<SealedChunk, ChunkError> {
        self.seal_chunk_bound(plaintext, last, &[])
    }

    /// Seals the next chunk with `binding` appended to its associated data.
    ///
    /// `binding` is usually [`sealed_chunk_aad`]. The chunk opens only through
    /// [`Self::open_chunk_bound`] with the same binding.
    pub fn seal_chunk_bound(
        &mut self,
        plaintext: &[u8],
        last: bool,
        binding: &[u8],
    ) -> Result<SealedChunk, ChunkError> {
        if self.ended {
            return Err(ChunkError::AfterLast);
        }
        if self.next == u64::MAX {
            return Err(ChunkError::TooManyChunks);
        }
        let seq = self.next;
        let framed = frame(
            plaintext,
            self.block,
            MAX_CHUNK_PLAINTEXT_BYTES,
            MAX_CHUNK_FRAMED_BYTES,
        )?;
        let aad = self.chunk_aad(seq, last, binding);
        let ciphertext = self
            .cipher()
            .encrypt(
                &chunk_nonce(seq),
                Payload {
                    msg: &framed,
                    aad: &aad,
                },
            )
            .map_err(|_| ChunkError::Tag)?;
        self.next += 1;
        self.ended = last;
        Ok(SealedChunk {
            seq,
            last,
            ciphertext,
        })
    }

    /// Opens the next chunk.
    pub fn open_chunk(&mut self, chunk: &SealedChunk) -> Result<Vec<u8>, ChunkError> {
        self.open_chunk_bound(chunk, &[])
    }

    /// Opens the next chunk, sealed by [`Self::seal_chunk_bound`] with the same `binding`.
    pub fn open_chunk_bound(
        &mut self,
        chunk: &SealedChunk,
        binding: &[u8],
    ) -> Result<Vec<u8>, ChunkError> {
        if self.ended {
            return Err(ChunkError::AfterLast);
        }
        if chunk.seq != self.next {
            return Err(ChunkError::OutOfOrder {
                expected: self.next,
                got: chunk.seq,
            });
        }
        if self.next == u64::MAX {
            return Err(ChunkError::TooManyChunks);
        }
        if !sealed_size_ok(chunk.ciphertext.len(), self.block, MAX_CHUNK_FRAMED_BYTES) {
            return Err(ChunkError::Size);
        }
        let aad = self.chunk_aad(chunk.seq, chunk.last, binding);
        let framed = self
            .cipher()
            .decrypt(
                &chunk_nonce(chunk.seq),
                Payload {
                    msg: &chunk.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| ChunkError::Tag)?;
        let plaintext = unframe(&framed, self.block, MAX_CHUNK_FRAMED_BYTES)?.to_vec();
        self.next += 1;
        self.ended = chunk.last;
        Ok(plaintext)
    }

    /// `label || salt || seq || last || binding`. Every field before `binding` has a fixed
    /// width, so an empty binding gives the same bytes as a chunk with no binding.
    fn chunk_aad(&self, seq: u64, last: bool, binding: &[u8]) -> Vec<u8> {
        let mut aad = Vec::with_capacity(CHUNK_AAD_LABEL.len() + KEY_BYTES + 9 + binding.len());
        aad.extend_from_slice(CHUNK_AAD_LABEL);
        aad.extend_from_slice(&self.salt);
        aad.extend_from_slice(&seq.to_be_bytes());
        aad.push(u8::from(last));
        aad.extend_from_slice(binding);
        aad
    }

    fn cipher(&self) -> ChaCha20Poly1305 {
        ChaCha20Poly1305::new(&Key::from(self.key))
    }
}

/// The nonce of chunk `seq`: four zero bytes, then `seq` big-endian. Each stream has its own
/// key, so a sequence number never repeats under one key.
fn chunk_nonce(seq: u64) -> Nonce {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&seq.to_be_bytes());
    Nonce::from(nonce)
}

/// The associated data that binds a sealed request to one session, job and model.
pub fn sealed_request_aad(
    provider: &Address,
    session_id: &Bytes32,
    job_id: &str,
    model: &ModelId,
) -> Vec<u8> {
    job_binding(
        SEALED_REQUEST_AAD_LABEL,
        provider,
        session_id,
        job_id,
        model,
    )
}

/// The binding that ties sealed response chunks to one session, job and model.
pub fn sealed_chunk_aad(
    provider: &Address,
    session_id: &Bytes32,
    job_id: &str,
    model: &ModelId,
) -> Vec<u8> {
    job_binding(SEALED_CHUNK_AAD_LABEL, provider, session_id, job_id, model)
}

fn job_binding(
    label: &[u8],
    provider: &Address,
    session_id: &Bytes32,
    job_id: &str,
    model: &ModelId,
) -> Vec<u8> {
    let model = model.as_str();
    let mut aad = Vec::with_capacity(label.len() + 20 + 32 + 8 + job_id.len() + model.len());
    aad.extend_from_slice(label);
    aad.extend_from_slice(provider);
    aad.extend_from_slice(session_id);
    aad.extend_from_slice(&len_be_u32(job_id.len()));
    aad.extend_from_slice(job_id.as_bytes());
    aad.extend_from_slice(&len_be_u32(model.len()));
    aad.extend_from_slice(model.as_bytes());
    aad
}

/// Seals a request to the provider whose job key is `recipient`.
///
/// `aad` is bound to the ciphertext and must be passed unchanged to [`open_request`]. The
/// returned context derives the keys the response comes back under.
pub fn seal_request(
    ephemeral: Ephemeral,
    recipient: &[u8; KEY_BYTES],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(SealedRequest, ResponseContext), SealError> {
    let framed = frame_request(plaintext)?;
    let recipient = <Kem as hpke::Kem>::PublicKey::from_bytes(recipient)
        .map_err(|_| SealError::RecipientKey)?;
    let mut once = OnceKeyingMaterial::holding(&ephemeral.keying_material);
    drop(ephemeral);
    let (encapsulated, mut context): (_, AeadCtxS<SuiteAead, Kdf, Kem>) =
        hpke::setup_sender_with_rng(&OpModeS::Base, &recipient, SEAL_INFO, &mut once)
            .map_err(|_| SealError::Exchange)?;
    if !once.drawn_once() {
        return Err(SealError::Exchange);
    }
    let ciphertext = context
        .seal(&framed, aad)
        .map_err(|_| SealError::Exchange)?;
    let mut enc = [0u8; KEY_BYTES];
    enc.copy_from_slice(&encapsulated.to_bytes());
    Ok((
        SealedRequest { enc, ciphertext },
        ResponseContext(
            Exporter::Sealing(Box::new(context)),
            PaddingProfile::Standard,
        ),
    ))
}

/// Opens a request sealed to `secret`, with the same `aad` it was sealed with.
pub fn open_request(
    secret: &JobSecret,
    sealed: &SealedRequest,
    aad: &[u8],
) -> Result<(Vec<u8>, ResponseContext), OpenError> {
    if !sealed_size_ok(
        sealed.ciphertext.len(),
        REQUEST_BLOCK_BYTES,
        MAX_REQUEST_FRAMED_BYTES,
    ) {
        return Err(OpenError::Size);
    }
    let encapsulated = <Kem as hpke::Kem>::EncappedKey::from_bytes(&sealed.enc)
        .map_err(|_| OpenError::Encapsulation)?;
    let mut context: AeadCtxR<SuiteAead, Kdf, Kem> =
        hpke::setup_receiver(&OpModeR::Base, &secret.secret, &encapsulated, SEAL_INFO)
            .map_err(|_| OpenError::Exchange)?;
    let framed = context
        .open(&sealed.ciphertext, aad)
        .map_err(|_| OpenError::Tag)?;
    let plaintext = unframe(&framed, REQUEST_BLOCK_BYTES, MAX_REQUEST_FRAMED_BYTES)?.to_vec();
    Ok((
        plaintext,
        ResponseContext(
            Exporter::Opening(Box::new(context)),
            PaddingProfile::Standard,
        ),
    ))
}

/// Frames a request plaintext: length, plaintext, zeros to a 4096-byte multiple.
pub fn frame_request(plaintext: &[u8]) -> Result<Vec<u8>, PadError> {
    frame(
        plaintext,
        REQUEST_BLOCK_BYTES,
        MAX_REQUEST_PLAINTEXT_BYTES,
        MAX_REQUEST_FRAMED_BYTES,
    )
}

/// Frames a response chunk plaintext: length, plaintext, zeros to a 256-byte multiple.
pub fn frame_chunk(plaintext: &[u8]) -> Result<Vec<u8>, PadError> {
    frame(
        plaintext,
        CHUNK_BLOCK_BYTES,
        MAX_CHUNK_PLAINTEXT_BYTES,
        MAX_CHUNK_FRAMED_BYTES,
    )
}

fn frame(
    plaintext: &[u8],
    block: usize,
    max_plaintext: usize,
    max_framed: usize,
) -> Result<Vec<u8>, PadError> {
    let len = plaintext.len();
    let length = u32::try_from(len)
        .ok()
        .filter(|_| len <= max_plaintext)
        .ok_or(PadError::TooLong {
            len,
            max: max_plaintext,
        })?;
    let framed_len = (LENGTH_PREFIX_BYTES + len).div_ceil(block) * block;
    if framed_len > max_framed {
        return Err(PadError::TooLong {
            len,
            max: max_plaintext,
        });
    }
    let mut framed = vec![0u8; framed_len];
    framed[..LENGTH_PREFIX_BYTES].copy_from_slice(&length.to_be_bytes());
    framed[LENGTH_PREFIX_BYTES..LENGTH_PREFIX_BYTES + len].copy_from_slice(plaintext);
    Ok(framed)
}

fn unframe(framed: &[u8], block: usize, max_framed: usize) -> Result<&[u8], PadError> {
    if framed.is_empty() || !framed.len().is_multiple_of(block) || framed.len() > max_framed {
        return Err(PadError::FrameSize);
    }
    let len = usize::try_from(u32::from_be_bytes([
        framed[0], framed[1], framed[2], framed[3],
    ]))
    .map_err(|_| PadError::Length)?;
    let end = LENGTH_PREFIX_BYTES
        .checked_add(len)
        .ok_or(PadError::Length)?;
    if end > framed.len() {
        return Err(PadError::Length);
    }
    // One plaintext has one framing: the fewest whole blocks that hold it.
    if end.div_ceil(block) * block != framed.len() {
        return Err(PadError::NotMinimal);
    }
    if framed[end..].iter().any(|b| *b != 0) {
        return Err(PadError::Padding);
    }
    Ok(&framed[LENGTH_PREFIX_BYTES..end])
}

pub(crate) fn sealed_size_ok(len: usize, block: usize, max_framed: usize) -> bool {
    len > TAG_BYTES && (len - TAG_BYTES).is_multiple_of(block) && len - TAG_BYTES <= max_framed
}

/// Hands the caller's keying material to the HPKE encapsulation, once.
///
/// The X25519 encapsulation asks for exactly 32 bytes exactly once. Any other request marks the
/// draw as misused; the seal then fails instead of using what was handed out.
struct OnceKeyingMaterial<const N: usize> {
    keying_material: [u8; N],
    draws: usize,
    misused: bool,
}

impl<const N: usize> OnceKeyingMaterial<N> {
    fn holding(keying_material: &[u8; N]) -> Self {
        Self {
            keying_material: *keying_material,
            draws: 0,
            misused: false,
        }
    }

    fn drawn_once(&self) -> bool {
        self.draws == 1 && !self.misused
    }
}

impl<const N: usize> Drop for OnceKeyingMaterial<N> {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.keying_material);
    }
}

impl<const N: usize> TryRng for OnceKeyingMaterial<N> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        self.misused = true;
        Ok(0)
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        self.misused = true;
        Ok(0)
    }

    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Infallible> {
        self.draws += 1;
        if self.draws == 1 && out.len() == N {
            out.copy_from_slice(&self.keying_material);
        } else {
            self.misused = true;
            out.fill(0);
        }
        Ok(())
    }
}

impl<const N: usize> TryCryptoRng for OnceKeyingMaterial<N> {}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 9180 Appendix A.2.1: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305,
    /// base mode.
    mod rfc9180 {
        pub const INFO: &str = "4f6465206f6e2061204772656369616e2055726e";
        pub const IKM_E: &str = "909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b";
        pub const PK_EM: &str = "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a";
        pub const SK_EM: &str = "f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600";
        pub const IKM_R: &str = "1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df";
        pub const PK_RM: &str = "4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a";
        pub const SK_RM: &str = "8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb";
        pub const ENC: &str = "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a";
        pub const PLAINTEXT: &str = "4265617574792069732074727574682c20747275746820626561757479";
        pub const ENCRYPTIONS: [(&str, &str); 2] = [
            (
                "436f756e742d30",
                "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28",
            ),
            (
                "436f756e742d31",
                "6b53c051e4199c518de79594e1c4ab18b96f081549d45ce015be002090bb119e85285337cc95ba5f59992dc98c",
            ),
        ];
        pub const EXPORTS: [(&str, &str); 3] = [
            (
                "",
                "4bbd6243b8bb54cec311fac9df81841b6fd61f56538a775e7c80a9f40160606e",
            ),
            (
                "00",
                "8c1df14732580e5501b00f82b10a1647b40713191b7c1240ac80e2b68808ba69",
            ),
            (
                "54657374436f6e74657874",
                "5acb09211139c43b3090489a9da433e8a30ee7188ba8b0a9a1ccf0c229283e53",
            ),
        ];
    }

    fn unhex(text: &str) -> Vec<u8> {
        hex::decode(text).unwrap()
    }

    fn key32(text: &str) -> [u8; 32] {
        unhex(text).try_into().unwrap()
    }

    #[test]
    fn the_suite_reproduces_the_published_vector() {
        use rfc9180::*;
        let (sk_e, pk_e) = Kem::derive_keypair(&unhex(IKM_E));
        assert_eq!(hex::encode(sk_e.to_bytes()), SK_EM);
        assert_eq!(hex::encode(pk_e.to_bytes()), PK_EM);
        let (sk_r, pk_r) = Kem::derive_keypair(&unhex(IKM_R));
        assert_eq!(hex::encode(sk_r.to_bytes()), SK_RM);
        assert_eq!(hex::encode(pk_r.to_bytes()), PK_RM);

        let mut once = OnceKeyingMaterial::holding(&key32(IKM_E));
        let (enc, mut sending): (_, AeadCtxS<SuiteAead, Kdf, Kem>) =
            hpke::setup_sender_with_rng(&OpModeS::Base, &pk_r, &unhex(INFO), &mut once).unwrap();
        assert!(
            once.drawn_once(),
            "the encapsulation draws 32 bytes exactly once"
        );
        assert_eq!(hex::encode(enc.to_bytes()), ENC);

        let mut opening: AeadCtxR<SuiteAead, Kdf, Kem> =
            hpke::setup_receiver(&OpModeR::Base, &sk_r, &enc, &unhex(INFO)).unwrap();
        for (aad, want) in ENCRYPTIONS {
            let sealed = sending.seal(&unhex(PLAINTEXT), &unhex(aad)).unwrap();
            assert_eq!(hex::encode(&sealed), want);
            assert_eq!(
                opening.open(&sealed, &unhex(aad)).unwrap(),
                unhex(PLAINTEXT)
            );
        }
        for (context, want) in EXPORTS {
            let mut out = [0u8; 32];
            sending.export(&unhex(context), &mut out).unwrap();
            assert_eq!(hex::encode(out), want);
            opening.export(&unhex(context), &mut out).unwrap();
            assert_eq!(hex::encode(out), want);
        }
    }

    #[test]
    fn the_public_seal_encapsulates_as_the_standard_does() {
        use rfc9180::*;
        let secret = JobSecret::from_keying_material(&key32(IKM_R));
        assert_eq!(hex::encode(secret.public_key()), PK_RM);
        let (sealed, _) = seal_request(
            Ephemeral::from_keying_material(&key32(IKM_E)),
            &secret.public_key(),
            b"aad",
            b"body",
        )
        .unwrap();
        assert_eq!(hex::encode(sealed.enc), ENC);
    }

    fn secret() -> JobSecret {
        JobSecret::from_keying_material(&[7; 32])
    }

    fn seal(plaintext: &[u8]) -> (SealedRequest, ResponseContext) {
        seal_request(
            Ephemeral::from_keying_material(&[9; 32]),
            &secret().public_key(),
            b"job-binding",
            plaintext,
        )
        .unwrap()
    }

    #[test]
    fn a_request_round_trips_with_any_bytes() {
        let cases: Vec<Vec<u8>> = vec![
            vec![],
            b"{\"messages\":[]}".to_vec(),
            vec![0x00],
            b"ends in zeros\x00\x00\x00".to_vec(),
            vec![0u8; 4094],
            vec![0xff; 4095],
            vec![0x00; MAX_REQUEST_PLAINTEXT_BYTES],
        ];
        for plaintext in cases {
            let (sealed, _) = seal(&plaintext);
            assert_eq!(
                (sealed.ciphertext.len() - TAG_BYTES) % REQUEST_BLOCK_BYTES,
                0
            );
            let (opened, _) = open_request(&secret(), &sealed, b"job-binding").unwrap();
            assert_eq!(opened, plaintext, "len {}", plaintext.len());
        }
    }

    #[test]
    fn a_request_is_padded_to_whole_blocks() {
        assert_eq!(seal(b"").0.ciphertext.len(), 4096 + TAG_BYTES);
        assert_eq!(seal(&[1; 4092]).0.ciphertext.len(), 4096 + TAG_BYTES);
        assert_eq!(seal(&[1; 4093]).0.ciphertext.len(), 8192 + TAG_BYTES);
        assert_eq!(
            seal(&vec![1; MAX_REQUEST_PLAINTEXT_BYTES])
                .0
                .ciphertext
                .len(),
            MAX_REQUEST_FRAMED_BYTES + TAG_BYTES
        );
    }

    #[test]
    fn an_oversized_request_is_refused() {
        let err = seal_request(
            Ephemeral::from_keying_material(&[9; 32]),
            &secret().public_key(),
            b"",
            &vec![0u8; MAX_REQUEST_PLAINTEXT_BYTES + 1],
        )
        .unwrap_err();
        assert_eq!(
            err,
            SealError::Pad(PadError::TooLong {
                len: MAX_REQUEST_PLAINTEXT_BYTES + 1,
                max: MAX_REQUEST_PLAINTEXT_BYTES
            })
        );
    }

    #[test]
    fn a_request_opens_only_with_its_key_and_binding() {
        let (sealed, _) = seal(b"hello");
        assert_eq!(
            open_request(&secret(), &sealed, b"other-binding").unwrap_err(),
            OpenError::Tag
        );
        let stranger = JobSecret::from_keying_material(&[8; 32]);
        assert_eq!(
            open_request(&stranger, &sealed, b"job-binding").unwrap_err(),
            OpenError::Tag
        );
        let mut flipped = sealed.clone();
        flipped.ciphertext[10] ^= 1;
        assert_eq!(
            open_request(&secret(), &flipped, b"job-binding").unwrap_err(),
            OpenError::Tag
        );
        let mut other_enc = sealed.clone();
        other_enc.enc[0] ^= 1;
        assert!(open_request(&secret(), &other_enc, b"job-binding").is_err());
        let mut short = sealed.clone();
        short.ciphertext.truncate(100);
        assert_eq!(
            open_request(&secret(), &short, b"job-binding").unwrap_err(),
            OpenError::Size
        );
        let empty = SealedRequest {
            enc: sealed.enc,
            ciphertext: vec![],
        };
        assert_eq!(
            open_request(&secret(), &empty, b"job-binding").unwrap_err(),
            OpenError::Size
        );
    }

    #[test]
    fn a_frame_with_bad_padding_or_length_is_refused() {
        let mut framed = frame_chunk(b"abc").unwrap();
        assert_eq!(framed.len(), 256);
        assert_eq!(&framed[..7], &[0, 0, 0, 3, b'a', b'b', b'c']);
        assert_eq!(
            unframe(&framed, 256, MAX_CHUNK_FRAMED_BYTES).unwrap(),
            b"abc"
        );

        framed[200] = 1;
        assert_eq!(
            unframe(&framed, 256, MAX_CHUNK_FRAMED_BYTES),
            Err(PadError::Padding)
        );
        framed[200] = 0;
        framed[..4].copy_from_slice(&252u32.to_be_bytes());
        assert_eq!(
            unframe(&framed, 256, MAX_CHUNK_FRAMED_BYTES).unwrap().len(),
            252
        );
        framed[..4].copy_from_slice(&253u32.to_be_bytes());
        assert_eq!(
            unframe(&framed, 256, MAX_CHUNK_FRAMED_BYTES),
            Err(PadError::Length)
        );
        assert_eq!(
            unframe(&framed[..255], 256, MAX_CHUNK_FRAMED_BYTES),
            Err(PadError::FrameSize)
        );
        assert_eq!(
            unframe(&[], 256, MAX_CHUNK_FRAMED_BYTES),
            Err(PadError::FrameSize)
        );
        assert_eq!(
            unframe(
                &vec![0; MAX_CHUNK_FRAMED_BYTES + 256],
                256,
                MAX_CHUNK_FRAMED_BYTES
            ),
            Err(PadError::FrameSize)
        );
        assert_eq!(frame_chunk(&[0; 252]).unwrap().len(), 256);
        assert_eq!(frame_chunk(&[0; 253]).unwrap().len(), 512);
        assert_eq!(
            frame_chunk(&[0; MAX_CHUNK_PLAINTEXT_BYTES]).unwrap().len(),
            MAX_CHUNK_FRAMED_BYTES
        );
        assert!(matches!(
            frame_chunk(&[0; MAX_CHUNK_PLAINTEXT_BYTES + 1]),
            Err(PadError::TooLong { .. })
        ));
        assert_eq!(frame_request(b"").unwrap().len(), 4096);
        assert_eq!(frame_request(&vec![0x42; 70_000]).unwrap().len(), 73_728);
    }

    #[test]
    fn a_frame_with_extra_zero_blocks_is_refused() {
        // "abc" needs one 256-byte block; the same bytes followed by a whole zero block are a
        // second, longer encoding of the same plaintext and must not open.
        let framed = frame_chunk(b"abc").unwrap();
        let mut padded = framed.clone();
        padded.extend_from_slice(&[0; CHUNK_BLOCK_BYTES]);
        assert_eq!(
            unframe(&padded, CHUNK_BLOCK_BYTES, MAX_CHUNK_FRAMED_BYTES),
            Err(PadError::NotMinimal)
        );
        // An empty plaintext has a single-block frame only.
        let empty = vec![0u8; 2 * CHUNK_BLOCK_BYTES];
        assert_eq!(
            unframe(&empty, CHUNK_BLOCK_BYTES, MAX_CHUNK_FRAMED_BYTES),
            Err(PadError::NotMinimal)
        );
        assert_eq!(
            unframe(
                &empty[..CHUNK_BLOCK_BYTES],
                CHUNK_BLOCK_BYTES,
                MAX_CHUNK_FRAMED_BYTES
            )
            .unwrap(),
            b""
        );
        // A plaintext that ends on a block edge has no spare block.
        let edge = frame_chunk(&[7; 252]).unwrap();
        assert_eq!(edge.len(), 256);
        assert_eq!(
            unframe(&edge, CHUNK_BLOCK_BYTES, MAX_CHUNK_FRAMED_BYTES).unwrap(),
            &[7; 252][..]
        );
        let mut edge_padded = edge;
        edge_padded.extend_from_slice(&[0; CHUNK_BLOCK_BYTES]);
        assert_eq!(
            unframe(&edge_padded, CHUNK_BLOCK_BYTES, MAX_CHUNK_FRAMED_BYTES),
            Err(PadError::NotMinimal)
        );

        // A request sealed over an over-padded frame authenticates but does not open.
        let mut over = frame_request(b"body").unwrap();
        over.extend_from_slice(&[0; REQUEST_BLOCK_BYTES]);
        let recipient = <Kem as hpke::Kem>::PublicKey::from_bytes(&secret().public_key()).unwrap();
        let mut once = OnceKeyingMaterial::holding(&[9; 32]);
        let (encapsulated, mut context): (_, AeadCtxS<SuiteAead, Kdf, Kem>) =
            hpke::setup_sender_with_rng(&OpModeS::Base, &recipient, SEAL_INFO, &mut once).unwrap();
        let ciphertext = context.seal(&over, b"job-binding").unwrap();
        let mut enc = [0u8; KEY_BYTES];
        enc.copy_from_slice(&encapsulated.to_bytes());
        assert_eq!(
            open_request(
                &secret(),
                &SealedRequest { enc, ciphertext },
                b"job-binding"
            )
            .unwrap_err(),
            OpenError::Pad(PadError::NotMinimal)
        );
    }

    fn stream_pair() -> (ResponseKey, ResponseKey) {
        let (sealed, consumer_side) = seal(b"request");
        let (_, provider_side) = open_request(&secret(), &sealed, b"job-binding").unwrap();
        let salt = [0x5a; 32];
        (
            provider_side.response_key(salt),
            consumer_side.response_key(salt),
        )
    }

    #[test]
    fn both_sides_derive_one_stream_key() {
        let (mut writer, mut reader) = stream_pair();
        assert_eq!(writer.salt(), reader.salt());
        let pieces: [&[u8]; 4] = [b"Hel", b"lo", b"\x00\x00", b""];
        for (i, piece) in pieces.iter().enumerate() {
            let last = i == pieces.len() - 1;
            let chunk = writer.seal_chunk(piece, last).unwrap();
            assert_eq!(chunk.seq, i as u64);
            assert_eq!((chunk.ciphertext.len() - TAG_BYTES) % CHUNK_BLOCK_BYTES, 0);
            assert_eq!(reader.open_chunk(&chunk).unwrap(), *piece);
        }
        assert!(writer.is_ended() && reader.is_ended());
        assert_eq!(reader.next_sequence(), 4);
    }

    #[test]
    fn trailing_zero_bytes_survive_a_chunk() {
        let (mut writer, mut reader) = stream_pair();
        for plaintext in [vec![0u8], vec![0u8; 254], vec![0u8; 255], b"x\x00".to_vec()] {
            let chunk = writer.seal_chunk(&plaintext, false).unwrap();
            assert_eq!(reader.open_chunk(&chunk).unwrap(), plaintext);
        }
    }

    #[test]
    fn the_stream_moves_strictly_forward() {
        let (mut writer, mut reader) = stream_pair();
        let c0 = writer.seal_chunk(b"zero", false).unwrap();
        let c1 = writer.seal_chunk(b"one", false).unwrap();
        let c2 = writer.seal_chunk(b"two", true).unwrap();

        assert_eq!(
            reader.open_chunk(&c1).unwrap_err(),
            ChunkError::OutOfOrder {
                expected: 0,
                got: 1
            }
        );
        assert_eq!(reader.open_chunk(&c0).unwrap(), b"zero");
        assert_eq!(
            reader.open_chunk(&c0).unwrap_err(),
            ChunkError::OutOfOrder {
                expected: 1,
                got: 0
            },
            "a replayed chunk is refused"
        );

        // A chunk that fails to authenticate does not move the stream.
        let mut bad = c1.clone();
        bad.ciphertext[0] ^= 1;
        assert_eq!(reader.open_chunk(&bad).unwrap_err(), ChunkError::Tag);
        assert_eq!(reader.next_sequence(), 1);
        let mut relabelled = c1.clone();
        relabelled.last = true;
        assert_eq!(reader.open_chunk(&relabelled).unwrap_err(), ChunkError::Tag);
        assert_eq!(reader.open_chunk(&c1).unwrap(), b"one");

        // A sealed chunk moved to another position does not authenticate there.
        let mut moved = c0.clone();
        moved.seq = 2;
        assert_eq!(reader.open_chunk(&moved).unwrap_err(), ChunkError::Tag);
        assert_eq!(reader.open_chunk(&c2).unwrap(), b"two");

        assert_eq!(reader.open_chunk(&c2).unwrap_err(), ChunkError::AfterLast);
        assert_eq!(
            writer.seal_chunk(b"more", false).unwrap_err(),
            ChunkError::AfterLast
        );
    }

    #[test]
    fn another_salt_or_request_cannot_open_the_stream() {
        let (mut writer, _) = stream_pair();
        let chunk = writer.seal_chunk(b"secret", false).unwrap();

        let (sealed, consumer_side) = seal(b"request");
        let mut other_salt = consumer_side.response_key([0x5b; 32]);
        assert_eq!(other_salt.open_chunk(&chunk).unwrap_err(), ChunkError::Tag);

        let (_, other_request) = seal_request(
            Ephemeral::from_keying_material(&[10; 32]),
            &secret().public_key(),
            b"job-binding",
            b"request",
        )
        .unwrap();
        let mut other = other_request.response_key([0x5a; 32]);
        assert_eq!(other.open_chunk(&chunk).unwrap_err(), ChunkError::Tag);
        drop(sealed);

        let mut sized = SealedChunk {
            ciphertext: vec![0; 100],
            ..chunk
        };
        let (_, mut reader) = stream_pair();
        assert_eq!(reader.open_chunk(&sized).unwrap_err(), ChunkError::Size);
        sized.ciphertext = vec![0; TAG_BYTES];
        assert_eq!(reader.open_chunk(&sized).unwrap_err(), ChunkError::Size);
    }

    #[test]
    fn an_oversized_chunk_is_refused_without_moving_the_stream() {
        let (mut writer, _) = stream_pair();
        assert!(matches!(
            writer.seal_chunk(&vec![1; MAX_CHUNK_PLAINTEXT_BYTES + 1], false),
            Err(ChunkError::Pad(PadError::TooLong { .. }))
        ));
        assert_eq!(writer.next_sequence(), 0);
        assert!(writer
            .seal_chunk(&vec![1; MAX_CHUNK_PLAINTEXT_BYTES], false)
            .is_ok());
    }

    #[test]
    fn key_material_is_not_shown() {
        let e = Ephemeral::from_keying_material(&[0xab; 32]);
        assert_eq!(format!("{e:?}"), "Ephemeral(..)");
        let s = JobSecret::from_keying_material(&[0xab; 32]);
        assert!(!format!("{s:?}").contains(&"ab".repeat(32)));
        let (writer, _) = stream_pair();
        let shown = format!("{writer:?}");
        assert!(shown.starts_with("ResponseKey(salt 0x5a5a"));
    }

    #[test]
    fn job_bindings_follow_the_published_layout() {
        let model = ModelId::new("m-1").unwrap();
        let mut want = b"flotilla/v2 sealed-req-aad".to_vec();
        want.extend_from_slice(&[0xaa; 20]);
        want.extend_from_slice(&[0xbb; 32]);
        want.extend_from_slice(&[0, 0, 0, 5]);
        want.extend_from_slice(b"job-7");
        want.extend_from_slice(&[0, 0, 0, 3]);
        want.extend_from_slice(b"m-1");
        assert_eq!(
            sealed_request_aad(&[0xaa; 20], &[0xbb; 32], "job-7", &model),
            want
        );

        let mut want = b"flotilla/v2 sealed-chunk-aad".to_vec();
        want.extend_from_slice(&[0xaa; 20]);
        want.extend_from_slice(&[0xbb; 32]);
        want.extend_from_slice(&[0, 0, 0, 5]);
        want.extend_from_slice(b"job-7");
        want.extend_from_slice(&[0, 0, 0, 3]);
        want.extend_from_slice(b"m-1");
        assert_eq!(
            sealed_chunk_aad(&[0xaa; 20], &[0xbb; 32], "job-7", &model),
            want
        );
    }

    #[test]
    fn job_bindings_are_unambiguous_and_distinct() {
        let a = ModelId::new("ab").unwrap();
        let b = ModelId::new("b").unwrap();
        // Moving a byte between the job identifier and the model changes the binding.
        assert_ne!(
            sealed_request_aad(&[1; 20], &[2; 32], "j", &a),
            sealed_request_aad(&[1; 20], &[2; 32], "ja", &b)
        );
        assert_ne!(
            sealed_request_aad(&[1; 20], &[2; 32], "j", &a),
            sealed_chunk_aad(&[1; 20], &[2; 32], "j", &a)
        );
        assert_ne!(
            sealed_request_aad(&[1; 20], &[2; 32], "j", &a),
            sealed_request_aad(&[1; 20], &[3; 32], "j", &a)
        );
        assert_ne!(
            sealed_request_aad(&[1; 20], &[2; 32], "j", &a),
            sealed_request_aad(&[4; 20], &[2; 32], "j", &a)
        );
    }

    #[test]
    fn a_request_sealed_to_one_job_does_not_open_for_another() {
        let model = ModelId::new("m").unwrap();
        let aad = sealed_request_aad(&[1; 20], &[2; 32], "job-1", &model);
        let (sealed, _) = seal_request(
            Ephemeral::from_keying_material(&[9; 32]),
            &secret().public_key(),
            &aad,
            b"{}",
        )
        .unwrap();
        assert!(open_request(&secret(), &sealed, &aad).is_ok());
        let other = sealed_request_aad(&[1; 20], &[2; 32], "job-2", &model);
        assert_eq!(
            open_request(&secret(), &sealed, &other).unwrap_err(),
            OpenError::Tag
        );
    }

    #[test]
    fn a_bound_chunk_opens_only_with_its_binding() {
        let model = ModelId::new("m").unwrap();
        let binding = sealed_chunk_aad(&[1; 20], &[2; 32], "job-1", &model);
        let other = sealed_chunk_aad(&[1; 20], &[2; 32], "job-2", &model);

        let (mut writer, mut reader) = stream_pair();
        let c0 = writer.seal_chunk_bound(b"hello", false, &binding).unwrap();
        assert_eq!(reader.open_chunk(&c0).unwrap_err(), ChunkError::Tag);
        assert_eq!(
            reader.open_chunk_bound(&c0, &other).unwrap_err(),
            ChunkError::Tag
        );
        assert_eq!(reader.next_sequence(), 0);
        assert_eq!(reader.open_chunk_bound(&c0, &binding).unwrap(), b"hello");

        // An empty binding is the unbound chunk.
        let c1 = writer.seal_chunk_bound(b"x", true, &[]).unwrap();
        assert_eq!(reader.open_chunk(&c1).unwrap(), b"x");
    }

    #[test]
    fn a_misused_draw_fails_the_seal() {
        let mut once = OnceKeyingMaterial::holding(&[1; 32]);
        let mut out = [0u8; 32];
        once.try_fill_bytes(&mut out).unwrap();
        assert!(once.drawn_once());
        assert_eq!(out, [1; 32]);
        once.try_fill_bytes(&mut out).unwrap();
        assert!(!once.drawn_once());
        assert_eq!(out, [0; 32]);

        let mut wrong_width = OnceKeyingMaterial::holding(&[1; 32]);
        let mut short = [0u8; 16];
        wrong_width.try_fill_bytes(&mut short).unwrap();
        assert!(!wrong_width.drawn_once());

        let mut word = OnceKeyingMaterial::holding(&[1; 32]);
        word.try_next_u64().unwrap();
        assert!(!word.drawn_once());
    }
}

/// HPKE Base mode KEM selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SealedSuite {
    /// DHKEM(X25519, HKDF-SHA256).
    X25519Hpke,
    /// X-Wing (0x647a).
    #[serde(rename = "xwing_hybrid")]
    XWingHybrid,
}
/// Request and response padding granularity.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaddingProfile {
    /// 4096-byte requests and 256-byte chunks.
    #[default]
    Standard,
    /// 16384-byte requests and 1024-byte chunks.
    Strict,
}
impl PaddingProfile {
    pub(crate) fn request_block(self) -> usize {
        match self {
            Self::Standard => 4096,
            Self::Strict => 16384,
        }
    }
    fn chunk_block(self) -> usize {
        self.request_block() / 16
    }
}
/// Single-use X-Wing encapsulation coins.
pub struct XWingEphemeral(zeroize::Zeroizing<[u8; 64]>);
impl XWingEphemeral {
    /// Wrap a fresh draw from the caller's CSPRNG.
    pub fn from_keying_material(bytes: &[u8; 64]) -> Self {
        Self(zeroize::Zeroizing::new(*bytes))
    }
}
impl zeroize::ZeroizeOnDrop for XWingEphemeral {}
/// Cached X-Wing decapsulation key. The x-wing zeroize feature clears its secret on drop.
pub struct XWingJobSecret(<XWing as hpke::Kem>::PrivateKey);
impl zeroize::ZeroizeOnDrop for XWingJobSecret {}
impl XWingJobSecret {
    /// Import a uniformly random X-Wing seed.
    pub fn from_keying_material(seed: &Bytes32) -> Self {
        Self(<XWing as hpke::Kem>::PrivateKey::from_bytes(seed).expect("fixed-width X-Wing seed"))
    }
    /// Serialized 1216-byte encapsulation key.
    pub fn public_key(&self) -> Vec<u8> {
        XWing::sk_to_pk(&self.0).to_bytes().to_vec()
    }
}
/// Single-use sender material selects the KEM.
pub enum SenderMaterial {
    /// Classical encapsulation.
    Classical(Ephemeral),
    /// Hybrid encapsulation.
    Hybrid(XWingEphemeral),
}
/// A v3 HPKE ciphertext and its serialized encapsulation.
#[derive(Debug, Clone)]
pub struct SealedRequestV3 {
    /// KEM output.
    pub enc: Vec<u8>,
    /// Authenticated padded request.
    pub ciphertext: Vec<u8>,
}
fn v3_label(label: &[u8], suite: SealedSuite, padding: PaddingProfile) -> Vec<u8> {
    let mut bytes = label.to_vec();
    bytes.extend_from_slice(
        &match suite {
            SealedSuite::X25519Hpke => Kem::KEM_ID,
            SealedSuite::XWingHybrid => XWing::KEM_ID,
        }
        .to_be_bytes(),
    );
    bytes.push(u8::from(padding == PaddingProfile::Strict));
    bytes
}
/// Authenticated v3 request parameters.
pub fn sealed_request_aad_v3(
    suite: SealedSuite,
    padding: PaddingProfile,
    provider: &Address,
    session_id: &Bytes32,
    job_id: &str,
    model: &ModelId,
) -> Vec<u8> {
    job_binding(
        &v3_label(b"flotilla/v3 sealed-req-aad", suite, padding),
        provider,
        session_id,
        job_id,
        model,
    )
}
/// Authenticated v3 response parameters including end-of-stream.
pub fn sealed_chunk_aad_v3(
    suite: SealedSuite,
    padding: PaddingProfile,
    provider: &Address,
    session_id: &Bytes32,
    job_id: &str,
    model: &ModelId,
    last: bool,
) -> Vec<u8> {
    let mut aad = job_binding(
        &v3_label(b"flotilla/v3 sealed-chunk-aad", suite, padding),
        provider,
        session_id,
        job_id,
        model,
    );
    aad.push(last.into());
    aad
}
type SenderContext<K> = Box<AeadCtxS<SuiteAead, Kdf, K>>;
type ReceiverContext<K> = Box<AeadCtxR<SuiteAead, Kdf, K>>;

/// Seal with caller-supplied single-use randomness and v3 request AAD.
pub fn seal_request_v3(
    material: SenderMaterial,
    padding: PaddingProfile,
    recipient: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(SealedRequestV3, ResponseContext), SealError> {
    let framed = zeroize::Zeroizing::new(frame(
        plaintext,
        padding.request_block(),
        MAX_REQUEST_PLAINTEXT_BYTES,
        MAX_REQUEST_FRAMED_BYTES,
    )?);
    fn send<K: hpke::Kem, const N: usize>(
        key: &[u8],
        coins: &[u8; N],
        framed: &[u8],
        aad: &[u8],
    ) -> Result<(SealedRequestV3, SenderContext<K>), SealError> {
        let pk = K::PublicKey::from_bytes(key).map_err(|_| SealError::RecipientKey)?;
        let mut rng = OnceKeyingMaterial::holding(coins);
        let (enc, mut ctx) = hpke::setup_sender_with_rng::<SuiteAead, Kdf, K>(
            &OpModeS::Base,
            &pk,
            SEAL_INFO,
            &mut rng,
        )
        .map_err(|_| SealError::Exchange)?;
        if !rng.drawn_once() {
            return Err(SealError::Exchange);
        }
        let ciphertext = ctx.seal(framed, aad).map_err(|_| SealError::Exchange)?;
        Ok((
            SealedRequestV3 {
                enc: enc.to_bytes().to_vec(),
                ciphertext,
            },
            Box::new(ctx),
        ))
    }
    let (sealed, exporter) = match material {
        SenderMaterial::Classical(e) => {
            let (s, c) = send::<Kem, 32>(recipient, &e.keying_material, &framed, aad)?;
            (s, Exporter::Sealing(c))
        }
        SenderMaterial::Hybrid(e) => {
            let (s, c) = send::<XWing, 64>(recipient, &e.0, &framed, aad)?;
            (s, Exporter::WingSender(c))
        }
    };
    Ok((sealed, ResponseContext(exporter, padding)))
}
/// Open using the designated KEM and verify canonical padding.
pub fn open_request_v3(
    suite: SealedSuite,
    padding: PaddingProfile,
    classical: &JobSecret,
    hybrid: &XWingJobSecret,
    sealed: &SealedRequestV3,
    aad: &[u8],
) -> Result<(Vec<u8>, ResponseContext), OpenError> {
    let block = padding.request_block();
    if !sealed_size_ok(sealed.ciphertext.len(), block, MAX_REQUEST_FRAMED_BYTES) {
        return Err(OpenError::Size);
    }
    fn receive<K: hpke::Kem>(
        secret: &K::PrivateKey,
        sealed: &SealedRequestV3,
        aad: &[u8],
    ) -> Result<(Vec<u8>, ReceiverContext<K>), OpenError> {
        let enc = K::EncappedKey::from_bytes(&sealed.enc).map_err(|_| OpenError::Encapsulation)?;
        let mut ctx =
            hpke::setup_receiver::<SuiteAead, Kdf, K>(&OpModeR::Base, secret, &enc, SEAL_INFO)
                .map_err(|_| OpenError::Exchange)?;
        let frame = ctx
            .open(&sealed.ciphertext, aad)
            .map_err(|_| OpenError::Tag)?;
        Ok((frame, Box::new(ctx)))
    }
    let (frame, exporter) = match suite {
        SealedSuite::X25519Hpke => {
            let (f, c) = receive::<Kem>(&classical.secret, sealed, aad)?;
            (f, Exporter::Opening(c))
        }
        SealedSuite::XWingHybrid => {
            let (f, c) = receive::<XWing>(&hybrid.0, sealed, aad)?;
            (f, Exporter::WingReceiver(c))
        }
    };
    let frame = zeroize::Zeroizing::new(frame);
    Ok((
        unframe(&frame, block, MAX_REQUEST_FRAMED_BYTES)?.to_vec(),
        ResponseContext(exporter, padding),
    ))
}

#[cfg(test)]
mod v3_tests {
    use super::*;
    #[test]
    fn xwing_draft_vector_and_v3_framing() {
        // draft-connolly-cfrg-xwing-kem, test vector 0. Compare digests of the long fields.
        let seed = hex::decode("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26")
            .unwrap();
        let coins=hex::decode("3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e235b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2").unwrap();
        let hybrid = XWingJobSecret::from_keying_material(&seed.try_into().unwrap());
        let classical = JobSecret::from_keying_material(&[7; 32]);
        let pk = hybrid.public_key();
        assert_eq!(XWing::KEM_ID, 0x647a);
        assert_eq!(
            hex::encode(crate::sha256(&pk)),
            "2e816deebcd76c5c80d0cd2d174478871658e8e2ff42bc9d4a6e486372e856bb"
        );
        let model = ModelId::new("test").unwrap();
        for suite in [SealedSuite::XWingHybrid, SealedSuite::X25519Hpke] {
            for padding in [PaddingProfile::Standard, PaddingProfile::Strict] {
                let aad = |s, p| sealed_request_aad_v3(s, p, &[1; 20], &[2; 32], "id", &model);
                let chunk = |last| {
                    sealed_chunk_aad_v3(suite, padding, &[1; 20], &[2; 32], "id", &model, last)
                };
                let (material, key) = match suite {
                    SealedSuite::XWingHybrid => (
                        SenderMaterial::Hybrid(XWingEphemeral::from_keying_material(
                            coins.as_slice().try_into().unwrap(),
                        )),
                        pk.clone(),
                    ),
                    SealedSuite::X25519Hpke => (
                        SenderMaterial::Classical(Ephemeral::from_keying_material(&[8; 32])),
                        classical.public_key().to_vec(),
                    ),
                };
                let (req, tx) =
                    seal_request_v3(material, padding, &key, &aad(suite, padding), b"test")
                        .unwrap();
                if suite == SealedSuite::XWingHybrid {
                    assert_eq!(
                        hex::encode(crate::sha256(&req.enc)),
                        "17cd532d657e44c897ca6583e548a5424fc70bf54f99515a4d2bcf99e3469f33"
                    );
                    assert!(open_request_v3(
                        suite,
                        padding,
                        &classical,
                        &hybrid,
                        &req,
                        &aad(SealedSuite::X25519Hpke, padding)
                    )
                    .is_err());
                }
                assert_eq!(req.ciphertext.len(), padding.request_block() + 16);
                let (msg, rx) = open_request_v3(
                    suite,
                    padding,
                    &classical,
                    &hybrid,
                    &req,
                    &aad(suite, padding),
                )
                .unwrap();
                assert_eq!(msg, b"test");
                let mut sealed = rx
                    .response_key([4; 32])
                    .seal_chunk_bound(b"ok", true, &chunk(true))
                    .unwrap();
                assert_eq!(sealed.ciphertext.len(), padding.chunk_block() + 16);
                let mut key = tx.response_key([4; 32]);
                sealed.last = false;
                assert!(key.open_chunk_bound(&sealed, &chunk(false)).is_err());
                sealed.last = true;
                assert_eq!(key.open_chunk_bound(&sealed, &chunk(true)).unwrap(), b"ok");
            }
        }
    }
}
