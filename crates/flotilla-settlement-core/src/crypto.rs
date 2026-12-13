use k256::ecdsa::{
    RecoveryId, Signature as CurveSignature, SigningKey as CurveSigningKey, VerifyingKey,
};

use crate::types::{keccak256, Address, Bytes32};

/// The length of a signature: `r` (32) || `s` (32) || `v` (1).
pub const SIGNATURE_BYTES: usize = 65;

/// A signature that is not in canonical form, or from which no account recovers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SignatureError {
    /// The signature is not exactly 65 bytes.
    #[error("a signature must be exactly 65 bytes of r, s and v")]
    Length,
    /// The recovery byte `v` is not 27 or 28.
    #[error("the recovery byte must be 27 or 28")]
    RecoveryByte,
    /// `r` or `s` is zero.
    #[error("r and s must not be zero")]
    ZeroScalar,
    /// `r` or `s` is not below the curve order.
    #[error("r and s must be below the curve order")]
    ScalarRange,
    /// `s` is above half the curve order.
    #[error("s must not be above half the curve order")]
    HighS,
    /// No public key recovers from the signature and digest.
    #[error("no account recovers from this signature")]
    Recovery,
}

/// A key that cannot be built from the bytes given.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    /// The bytes are zero or not below the curve order.
    #[error("the private key must be a nonzero scalar below the curve order")]
    Scalar,
}

/// A secp256k1 signature in canonical form: low `s`, nonzero `r` and `s`, `v` of 27 or 28.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signature {
    curve: CurveSignature,
    recovery: RecoveryId,
}

impl Signature {
    /// Parses the 65-byte `r || s || v` form, refusing every non-canonical spelling.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, SignatureError> {
        let bytes: &[u8; SIGNATURE_BYTES] = bytes.try_into().map_err(|_| SignatureError::Length)?;
        let recovery = match bytes[64] {
            27 => RecoveryId::new(false, false),
            28 => RecoveryId::new(true, false),
            _ => return Err(SignatureError::RecoveryByte),
        };
        if bytes[..32].iter().all(|b| *b == 0) || bytes[32..64].iter().all(|b| *b == 0) {
            return Err(SignatureError::ZeroScalar);
        }
        let curve =
            CurveSignature::from_slice(&bytes[..64]).map_err(|_| SignatureError::ScalarRange)?;
        if curve.normalize_s() != curve {
            return Err(SignatureError::HighS);
        }
        Ok(Self { curve, recovery })
    }

    /// The 65-byte `r || s || v` form.
    pub fn to_bytes(&self) -> [u8; SIGNATURE_BYTES] {
        let mut out = [0u8; SIGNATURE_BYTES];
        out[..64].copy_from_slice(&self.curve.to_bytes());
        out[64] = 27 + self.recovery.to_byte();
        out
    }

    /// The account whose key made this signature over `digest`.
    pub fn recover(&self, digest: &Bytes32) -> Result<Address, SignatureError> {
        let key = VerifyingKey::recover_from_prehash(digest, &self.curve, self.recovery)
            .map_err(|_| SignatureError::Recovery)?;
        let address = address_of_key(&key);
        if address == [0; 20] {
            return Err(SignatureError::Recovery);
        }
        Ok(address)
    }
}

/// The EVM address of a public key: the low 20 bytes of `keccak256` of the 64 coordinate bytes.
fn address_of_key(key: &VerifyingKey) -> Address {
    let point = key.to_sec1_point(false);
    let hashed = keccak256(&point.as_bytes()[1..]);
    let mut address = [0u8; 20];
    address.copy_from_slice(&hashed[12..]);
    address
}

/// A secp256k1 private key.
///
/// It has no `Clone` and no `PartialEq`, its `Debug` output names only the address, and the
/// scalar is zeroized when the key is dropped.
pub struct SigningKey {
    inner: CurveSigningKey,
    address: Address,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SigningKey(0x{})", hex::encode(self.address))
    }
}

impl Drop for SigningKey {
    fn drop(&mut self) {
        // The curve key zeroizes its scalar in its own `Drop`. This impl keeps that guarantee
        // stated at this type, and keeps the type from being destructured or copied out.
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
        assert_zeroize_on_drop(&self.inner);
    }
}

impl SigningKey {
    /// Builds a key from its 32-byte big-endian scalar.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, KeyError> {
        let inner = CurveSigningKey::from_bytes(bytes.into()).map_err(|_| KeyError::Scalar)?;
        let address = address_of_key(inner.verifying_key());
        Ok(Self { inner, address })
    }

    /// The account this key signs for.
    pub fn address(&self) -> Address {
        self.address
    }

    /// The 32-byte scalar, in a buffer that zeroizes when dropped. For writing the key to
    /// storage only.
    pub fn to_bytes(&self) -> zeroize::Zeroizing<[u8; 32]> {
        let mut out = zeroize::Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&self.inner.to_bytes());
        out
    }

    /// Signs an EIP-712 digest.
    pub fn sign_digest(&self, digest: &Bytes32) -> Result<Signature, CryptoError> {
        let (curve, recovery) = self.inner.sign_prehash_recoverable(digest);
        let signature = Signature { curve, recovery };
        // The curve signs with low `s`. Reparsing proves the result is the canonical form.
        Signature::from_canonical_bytes(&signature.to_bytes()).map_err(|_| CryptoError::Curve)
    }
}

/// Failure to sign or recover a canonical signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    /// The signature is invalid.
    #[error(transparent)]
    Signature(#[from] SignatureError),
    /// Signing did not produce a canonical signature.
    #[error("the digest could not be signed")]
    Curve,
}

/// Sign an already hashed message.
pub fn sign_digest(key: &SigningKey, digest: &Bytes32) -> Result<Signature, CryptoError> {
    key.sign_digest(digest)
}

/// Recover a nonzero signer from a canonical signature.
pub fn recover_signer(digest: &Bytes32, signature: &[u8]) -> Result<Address, CryptoError> {
    Ok(Signature::from_canonical_bytes(signature)?.recover(digest)?)
}
