//! secp256k1 signatures over EIP-712 digests: the canonical 65-byte form, key handling, the
//! four signing operations and their checks.
//!
//! A signature has exactly one accepted byte form. A high-`s` signature is the second spelling
//! of one signature, so it is refused, never normalized: a verifier that rewrote it would
//! accept two byte strings for one signed record.

use crate::eip712::{Eip712Domain, Receipt, ReceiptError, SessionAck, SessionAuth};
use crate::types::{Address, Bytes32};
pub use flotilla_settlement_core::{
    recover_signer, sign_digest, CryptoError, KeyError, Signature, SignatureError,
    SigningKey as SettlementSigningKey, SIGNATURE_BYTES,
};
/// A signing operation this key must not perform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SignError {
    /// The record names another account in the role this key would sign for.
    #[error("the record names 0x{} in this role, but this key is 0x{}", hex::encode(.named), hex::encode(.signer))]
    WrongSigner {
        /// The account the record names.
        named: Address,
        /// This key's account.
        signer: Address,
    },
    /// The receipt breaks a receipt rule.
    #[error("the receipt is not valid: {0}")]
    Receipt(#[from] ReceiptError),
    /// The provider and the coordinator are one account.
    #[error("the provider and the coordinator must be different accounts")]
    SameParty,
    /// The curve implementation could not sign the digest.
    #[error("the digest could not be signed")]
    Curve,
}

/// A signature that does not prove what a record claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    /// The receipt breaks a receipt rule.
    #[error("the receipt is not valid: {0}")]
    Receipt(#[from] ReceiptError),
    /// The provider and the coordinator are one account.
    #[error("the provider and the coordinator must be different accounts")]
    SameParty,
    /// The provider's signature is not canonical or recovers no account.
    #[error("the provider signature is not valid: {0}")]
    ProviderSignature(SignatureError),
    /// The provider's signature recovers another account.
    #[error("the provider signature recovers 0x{}, not the provider", hex::encode(.recovered))]
    ProviderMismatch {
        /// The account the signature recovers.
        recovered: Address,
    },
    /// The coordinator's signature is not canonical or recovers no account.
    #[error("the coordinator signature is not valid: {0}")]
    CoordinatorSignature(SignatureError),
    /// The coordinator's signature recovers another account.
    #[error("the coordinator signature recovers 0x{}, not the coordinator", hex::encode(.recovered))]
    CoordinatorMismatch {
        /// The account the signature recovers.
        recovered: Address,
    },
}

/// An inference signing key with role checks for receipts and sessions.
pub struct SigningKey(SettlementSigningKey);
impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}
impl AsRef<SettlementSigningKey> for SigningKey {
    fn as_ref(&self) -> &SettlementSigningKey {
        &self.0
    }
}
impl SigningKey {
    /// Load a big-endian scalar.
    pub fn from_bytes(bytes: &Bytes32) -> Result<Self, KeyError> {
        SettlementSigningKey::from_bytes(bytes).map(Self)
    }
    /// The account this key signs for.
    pub fn address(&self) -> Address {
        self.0.address()
    }
    /// Export the scalar in a zeroizing buffer.
    pub fn to_bytes(&self) -> zeroize::Zeroizing<Bytes32> {
        self.0.to_bytes()
    }
    /// Sign an EIP-712 digest.
    pub fn sign_digest(&self, digest: &Bytes32) -> Result<Signature, SignError> {
        self.0.sign_digest(digest).map_err(|_| SignError::Curve)
    }
    /// Signs a receipt as its provider.
    pub fn sign_receipt(
        &self,
        domain: &Eip712Domain,
        receipt: &Receipt,
    ) -> Result<Signature, SignError> {
        self.check_role(receipt.provider)?;
        receipt.validate()?;
        self.sign_digest(&receipt.signing_digest(domain))
    }

    /// Countersigns a receipt as its coordinator.
    pub fn sign_countersignature(
        &self,
        domain: &Eip712Domain,
        receipt: &Receipt,
    ) -> Result<Signature, SignError> {
        self.check_role(receipt.coordinator)?;
        receipt.validate()?;
        self.sign_digest(&receipt.countersignature_digest(domain))
    }

    /// Signs a session registration as its provider.
    pub fn sign_session_auth(
        &self,
        domain: &Eip712Domain,
        auth: &SessionAuth,
    ) -> Result<Signature, SignError> {
        self.check_role(auth.provider)?;
        if auth.provider == auth.coordinator {
            return Err(SignError::SameParty);
        }
        self.sign_digest(&auth.signing_digest(domain))
    }

    /// Signs a session acceptance as its coordinator.
    pub fn sign_session_ack(
        &self,
        domain: &Eip712Domain,
        ack: &SessionAck,
    ) -> Result<Signature, SignError> {
        self.check_role(ack.coordinator)?;
        if ack.provider == ack.coordinator {
            return Err(SignError::SameParty);
        }
        self.sign_digest(&ack.signing_digest(domain))
    }

    fn check_role(&self, named: Address) -> Result<(), SignError> {
        if named != self.address() {
            return Err(SignError::WrongSigner {
                named,
                signer: self.address(),
            });
        }
        Ok(())
    }
}

/// Checks a receipt and both of its signatures.
///
/// The order is fixed: the receipt's fields first, then the provider's signature against
/// `receipt.provider`, and only then the coordinator's countersignature against
/// `receipt.coordinator`. A receipt the provider never signed is refused before the
/// countersignature is examined.
pub fn verify_dual_signed_receipt(
    domain: &Eip712Domain,
    receipt: &Receipt,
    provider_signature: &[u8],
    coordinator_signature: &[u8],
) -> Result<(), VerifyError> {
    receipt.validate()?;
    verify_provider_signature(domain, receipt, provider_signature)?;

    let signature = Signature::from_canonical_bytes(coordinator_signature)
        .map_err(VerifyError::CoordinatorSignature)?;
    let recovered = signature
        .recover(&receipt.countersignature_digest(domain))
        .map_err(VerifyError::CoordinatorSignature)?;
    if recovered != receipt.coordinator {
        return Err(VerifyError::CoordinatorMismatch { recovered });
    }
    Ok(())
}

/// Checks a receipt and the provider's signature over it, before any countersignature exists.
pub fn verify_provider_signature(
    domain: &Eip712Domain,
    receipt: &Receipt,
    provider_signature: &[u8],
) -> Result<(), VerifyError> {
    receipt.validate()?;
    let signature = Signature::from_canonical_bytes(provider_signature)
        .map_err(VerifyError::ProviderSignature)?;
    let recovered = signature
        .recover(&receipt.signing_digest(domain))
        .map_err(VerifyError::ProviderSignature)?;
    if recovered != receipt.provider {
        return Err(VerifyError::ProviderMismatch { recovered });
    }
    Ok(())
}

/// Checks a provider's session registration signature against `auth.provider`.
pub fn verify_session_auth(
    domain: &Eip712Domain,
    auth: &SessionAuth,
    signature: &[u8],
) -> Result<(), VerifyError> {
    if auth.provider == auth.coordinator {
        return Err(VerifyError::SameParty);
    }
    let signature =
        Signature::from_canonical_bytes(signature).map_err(VerifyError::ProviderSignature)?;
    let recovered = signature
        .recover(&auth.signing_digest(domain))
        .map_err(VerifyError::ProviderSignature)?;
    if recovered != auth.provider {
        return Err(VerifyError::ProviderMismatch { recovered });
    }
    Ok(())
}

/// Checks a coordinator's session acceptance signature against `ack.coordinator`.
pub fn verify_session_ack(
    domain: &Eip712Domain,
    ack: &SessionAck,
    signature: &[u8],
) -> Result<(), VerifyError> {
    if ack.provider == ack.coordinator {
        return Err(VerifyError::SameParty);
    }
    let signature =
        Signature::from_canonical_bytes(signature).map_err(VerifyError::CoordinatorSignature)?;
    let recovered = signature
        .recover(&ack.signing_digest(domain))
        .map_err(VerifyError::CoordinatorSignature)?;
    if recovered != ack.coordinator {
        return Err(VerifyError::CoordinatorMismatch { recovered });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eip712::tests::sample_receipt;
    use crate::types::keccak256;
    use crate::types::{parse_hex_fixed, PrivacyClass};
    use k256::ecdsa::{RecoveryId, Signature as CurveSignature, VerifyingKey};

    /// The secp256k1 group order `n`.
    const ORDER: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36,
        0x41, 0x41,
    ];

    fn key(label: &str) -> SigningKey {
        SigningKey::from_bytes(&keccak256(label.as_bytes())).unwrap()
    }

    fn domain() -> Eip712Domain {
        Eip712Domain {
            chain_id: 137,
            verifying_contract: [0x42; 20],
        }
    }

    /// `n - s`, the other spelling of a signature's `s`.
    fn negate(s: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let mut d = i16::from(ORDER[i]) - i16::from(s[i]) - borrow;
            borrow = 0;
            if d < 0 {
                d += 256;
                borrow = 1;
            }
            out[i] = d as u8;
        }
        out
    }

    /// The signer, digest and signature from the example in the EIP-712 specification.
    #[test]
    fn the_published_mail_signature_reproduces() {
        let cow = key("cow");
        assert_eq!(
            cow.address(),
            parse_hex_fixed::<20>("0xcd2a3d9f938e13cd947ec05abc7fe734df8dd826").unwrap()
        );
        let digest: Bytes32 =
            parse_hex_fixed("0xbe609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2")
                .unwrap();
        let signature = cow.sign_digest(&digest).unwrap().to_bytes();
        assert_eq!(
            hex::encode(&signature[..32]),
            "4355c47d63924e8a72e509b65029052eb6c299d53a04e167c5775fd466751c9d"
        );
        assert_eq!(
            hex::encode(&signature[32..64]),
            "07299936d304c153f6443dfa05f40ff007d72911b6f72307f996231605b91562"
        );
        assert_eq!(signature[64], 28);
        let parsed = Signature::from_canonical_bytes(&signature).unwrap();
        assert_eq!(parsed.recover(&digest).unwrap(), cow.address());
    }

    /// Signatures made by an independent EIP-712 implementation (Foundry `cast wallet sign
    /// --data`) over the same typed data. RFC 6979 signing is deterministic, so each signature
    /// made here must match byte for byte.
    #[test]
    fn signatures_match_an_independent_eip712_signer() {
        let (provider, coordinator, receipt) = parties();
        let d = domain();
        assert_eq!(
            hex::encode(provider.address()),
            "9b78803558f9ea56f4f0a966322c8dd9b2fbebc0"
        );
        assert_eq!(
            hex::encode(coordinator.address()),
            "ce2f055def495f86a71694d8efa55db231ce7310"
        );
        assert_eq!(
            hex::encode(receipt.struct_hash()),
            "6e679cc94542cf968535fcacda61db2d0af632063849f542ab2c2c5254402e15"
        );
        assert_eq!(
            hex::encode(provider.sign_receipt(&d, &receipt).unwrap().to_bytes()),
            "303c15384ceb9dc5f5d8e65d9bce70fb3f00fac3641a8d5d31c8268bb90beb32\
             3219e1338bf23d5e5038ac7bc5c00ffe88435e639f0bf9288e8493871bb70cb7\
             1b"
        );
        assert_eq!(
            hex::encode(
                coordinator
                    .sign_countersignature(&d, &receipt)
                    .unwrap()
                    .to_bytes()
            ),
            "520fb7fd98b3f661e238f20e8faeaebdcf2fb0525d19e72100e025e8d320026d\
             70e18c36da9e4ff951c5440a938ef5ab8112e00fc188463ee3d5ade3fcb57174\
             1b"
        );
        let auth = SessionAuth {
            session_id: [1; 32],
            nonce: [2; 32],
            provider: provider.address(),
            coordinator: coordinator.address(),
            class_claim: PrivacyClass::P1,
        };
        assert_eq!(
            hex::encode(provider.sign_session_auth(&d, &auth).unwrap().to_bytes()),
            "278820cfab07cb3b81c536191e2a2769519ed26d05674c9d2155162e710e7814\
             63ac5af1426cfb2bd44b74acdce12583bca252bc32674f057febe08f8922e290\
             1c"
        );
        let ack = SessionAck {
            session_id: [1; 32],
            nonce: [2; 32],
            provider: provider.address(),
            coordinator: coordinator.address(),
            accepted_class: PrivacyClass::P0,
        };
        assert_eq!(
            hex::encode(coordinator.sign_session_ack(&d, &ack).unwrap().to_bytes()),
            "10749d16116a3cba2a47d6cccbc15463eb82448ca2d7c042571e85477a6f1b6d\
             30ba512e2a4a5991d04df94a1ec44f298bfbd29453c429397d0baa5b4d54e7a2\
             1b"
        );
    }

    #[test]
    fn canonical_parsing_refuses_every_other_spelling() {
        let signer = key("signer");
        let digest = keccak256(b"digest");
        let good = signer.sign_digest(&digest).unwrap().to_bytes();
        assert!(Signature::from_canonical_bytes(&good).is_ok());

        assert_eq!(
            Signature::from_canonical_bytes(&good[..64]),
            Err(SignatureError::Length)
        );
        let mut long = good.to_vec();
        long.push(0);
        assert_eq!(
            Signature::from_canonical_bytes(&long),
            Err(SignatureError::Length)
        );

        for v in [0u8, 1, 26, 29, 35, 36, 255] {
            let mut bad = good;
            bad[64] = v;
            assert_eq!(
                Signature::from_canonical_bytes(&bad),
                Err(SignatureError::RecoveryByte),
                "v={v}"
            );
        }

        let mut zero_r = good;
        zero_r[..32].fill(0);
        assert_eq!(
            Signature::from_canonical_bytes(&zero_r),
            Err(SignatureError::ZeroScalar)
        );
        let mut zero_s = good;
        zero_s[32..64].fill(0);
        assert_eq!(
            Signature::from_canonical_bytes(&zero_s),
            Err(SignatureError::ZeroScalar)
        );

        let mut big_r = good;
        big_r[..32].copy_from_slice(&ORDER);
        assert_eq!(
            Signature::from_canonical_bytes(&big_r),
            Err(SignatureError::ScalarRange)
        );
        let mut max_s = good;
        max_s[32..64].fill(0xff);
        assert!(Signature::from_canonical_bytes(&max_s).is_err());
    }

    #[test]
    fn a_high_s_signature_is_refused_and_never_normalized() {
        let signer = key("signer");
        let digest = keccak256(b"digest");
        let good = signer.sign_digest(&digest).unwrap().to_bytes();

        let mut high = good;
        high[32..64].copy_from_slice(&negate(&good[32..64]));
        high[64] = if good[64] == 27 { 28 } else { 27 };
        assert_eq!(
            Signature::from_canonical_bytes(&high),
            Err(SignatureError::HighS)
        );

        // The same malleated signature recovers the signer when checked by the raw curve, so
        // the refusal above is the only thing that stops a second spelling.
        let curve = CurveSignature::from_slice(&high[..64]).unwrap();
        let recovery = RecoveryId::from_byte(high[64] - 27).unwrap();
        let raw = VerifyingKey::recover_from_prehash(&digest, &curve, recovery).unwrap();
        assert_eq!(
            keccak256(&raw.to_sec1_point(false).as_bytes()[1..])[12..],
            signer.address()
        );

        // `s` exactly n/2 is low and accepted; n/2 + 1 is high.
        let mut half = [0u8; 32];
        let mut carry = 0u16;
        for (i, byte) in ORDER.iter().enumerate() {
            let value = (carry << 8) | u16::from(*byte);
            half[i] = (value / 2) as u8;
            carry = value % 2;
        }
        let mut at_half = good;
        at_half[32..64].copy_from_slice(&half);
        assert!(Signature::from_canonical_bytes(&at_half).is_ok());
        let mut above_half = at_half;
        above_half[63] += 1;
        assert_eq!(
            Signature::from_canonical_bytes(&above_half),
            Err(SignatureError::HighS)
        );
    }

    #[test]
    fn signatures_are_always_low_s_and_round_trip() {
        let signer = key("signer");
        for i in 0..64u32 {
            let digest = keccak256(&i.to_be_bytes());
            let bytes = signer.sign_digest(&digest).unwrap().to_bytes();
            let parsed = Signature::from_canonical_bytes(&bytes).unwrap();
            assert_eq!(parsed.to_bytes(), bytes);
            assert_eq!(parsed.recover(&digest).unwrap(), signer.address());
        }
    }

    #[test]
    fn keys_refuse_out_of_range_scalars_and_redact_debug() {
        assert_eq!(
            SigningKey::from_bytes(&[0; 32]).unwrap_err(),
            KeyError::Scalar
        );
        assert_eq!(
            SigningKey::from_bytes(&ORDER).unwrap_err(),
            KeyError::Scalar
        );
        let scalar = keccak256(b"secret");
        let k = SigningKey::from_bytes(&scalar).unwrap();
        let shown = format!("{k:?}");
        assert!(!shown.contains(&hex::encode(scalar)));
        assert_eq!(shown, format!("SigningKey(0x{})", hex::encode(k.address())));
        assert_eq!(*k.to_bytes(), scalar);
    }

    fn parties() -> (SigningKey, SigningKey, Receipt) {
        let provider = key("provider");
        let coordinator = key("coordinator");
        let receipt = Receipt {
            provider: provider.address(),
            coordinator: coordinator.address(),
            ..sample_receipt()
        };
        (provider, coordinator, receipt)
    }

    #[test]
    fn each_party_signs_only_its_own_role() {
        let (provider, coordinator, receipt) = parties();
        let d = domain();
        assert!(provider.sign_receipt(&d, &receipt).is_ok());
        assert_eq!(
            coordinator.sign_receipt(&d, &receipt),
            Err(SignError::WrongSigner {
                named: provider.address(),
                signer: coordinator.address()
            })
        );
        assert!(coordinator.sign_countersignature(&d, &receipt).is_ok());
        assert!(matches!(
            provider.sign_countersignature(&d, &receipt),
            Err(SignError::WrongSigner { .. })
        ));

        let broken = Receipt {
            completed_at: receipt.started_at - 1,
            ..receipt.clone()
        };
        assert_eq!(
            provider.sign_receipt(&d, &broken),
            Err(SignError::Receipt(ReceiptError::CompletedBeforeStarted))
        );
        assert_eq!(
            coordinator.sign_countersignature(&d, &broken),
            Err(SignError::Receipt(ReceiptError::CompletedBeforeStarted))
        );
    }

    #[test]
    fn session_signing_checks_role_and_distinct_parties() {
        let (provider, coordinator, _) = parties();
        let d = domain();
        let auth = SessionAuth {
            session_id: [1; 32],
            nonce: [2; 32],
            provider: provider.address(),
            coordinator: coordinator.address(),
            class_claim: PrivacyClass::P0,
        };
        let sig = provider.sign_session_auth(&d, &auth).unwrap();
        assert_eq!(verify_session_auth(&d, &auth, &sig.to_bytes()), Ok(()));
        assert!(matches!(
            coordinator.sign_session_auth(&d, &auth),
            Err(SignError::WrongSigner { .. })
        ));
        let replayed = SessionAuth {
            nonce: [3; 32],
            ..auth
        };
        assert!(matches!(
            verify_session_auth(&d, &replayed, &sig.to_bytes()),
            Err(VerifyError::ProviderMismatch { .. })
        ));
        let self_auth = SessionAuth {
            coordinator: provider.address(),
            ..auth
        };
        assert_eq!(
            provider.sign_session_auth(&d, &self_auth),
            Err(SignError::SameParty)
        );
        assert_eq!(
            verify_session_auth(&d, &self_auth, &sig.to_bytes()),
            Err(VerifyError::SameParty)
        );

        let ack = SessionAck {
            session_id: auth.session_id,
            nonce: auth.nonce,
            provider: auth.provider,
            coordinator: auth.coordinator,
            accepted_class: PrivacyClass::P0,
        };
        let ack_sig = coordinator.sign_session_ack(&d, &ack).unwrap();
        assert_eq!(verify_session_ack(&d, &ack, &ack_sig.to_bytes()), Ok(()));
        assert!(matches!(
            provider.sign_session_ack(&d, &ack),
            Err(SignError::WrongSigner { .. })
        ));
        let self_ack = SessionAck {
            provider: coordinator.address(),
            ..ack
        };
        assert_eq!(
            coordinator.sign_session_ack(&d, &self_ack),
            Err(SignError::SameParty)
        );
        // An auth signature does not verify as an ack, even over the same words.
        assert!(verify_session_ack(&d, &ack, &sig.to_bytes()).is_err());
        let other_domain = Eip712Domain { chain_id: 1, ..d };
        assert!(verify_session_ack(&other_domain, &ack, &ack_sig.to_bytes()).is_err());
    }

    #[test]
    fn a_dual_signed_receipt_verifies() {
        let (provider, coordinator, receipt) = parties();
        let d = domain();
        let p = provider.sign_receipt(&d, &receipt).unwrap().to_bytes();
        let c = coordinator
            .sign_countersignature(&d, &receipt)
            .unwrap()
            .to_bytes();
        assert_eq!(verify_dual_signed_receipt(&d, &receipt, &p, &c), Ok(()));
        assert_eq!(verify_provider_signature(&d, &receipt, &p), Ok(()));

        let changed = Receipt {
            output_tokens: receipt.output_tokens + 1,
            ..receipt.clone()
        };
        assert!(matches!(
            verify_dual_signed_receipt(&d, &changed, &p, &c),
            Err(VerifyError::ProviderMismatch { .. })
        ));
        let other_domain = Eip712Domain {
            verifying_contract: [0x43; 20],
            ..d
        };
        assert!(verify_dual_signed_receipt(&other_domain, &receipt, &p, &c).is_err());
    }

    #[test]
    fn dual_verification_checks_fields_then_provider_then_coordinator() {
        let (provider, coordinator, receipt) = parties();
        let d = domain();
        let p = provider.sign_receipt(&d, &receipt).unwrap().to_bytes();
        let c = coordinator
            .sign_countersignature(&d, &receipt)
            .unwrap()
            .to_bytes();
        let garbage = [0u8; 10];

        // Fields come first, even with both signatures broken.
        let broken = Receipt {
            consumer_id: String::new(),
            ..receipt.clone()
        };
        assert_eq!(
            verify_dual_signed_receipt(&d, &broken, &garbage, &garbage),
            Err(VerifyError::Receipt(ReceiptError::EmptyConsumer))
        );

        // A broken provider signature is reported even when the countersignature is also broken.
        assert_eq!(
            verify_dual_signed_receipt(&d, &receipt, &garbage, &garbage),
            Err(VerifyError::ProviderSignature(SignatureError::Length))
        );
        assert_eq!(
            verify_dual_signed_receipt(&d, &receipt, &garbage, &c),
            Err(VerifyError::ProviderSignature(SignatureError::Length))
        );

        // A countersignature in the provider slot recovers the coordinator, which is a mismatch.
        assert_eq!(
            verify_dual_signed_receipt(&d, &receipt, &c, &p),
            Err(VerifyError::ProviderMismatch {
                recovered: stranger_recovery(&c, &receipt.signing_digest(&d))
            })
        );

        // Only with a good provider signature is the countersignature examined.
        assert_eq!(
            verify_dual_signed_receipt(&d, &receipt, &p, &garbage),
            Err(VerifyError::CoordinatorSignature(SignatureError::Length))
        );
        // The provider's own receipt signature does not stand in for the countersignature.
        assert!(matches!(
            verify_dual_signed_receipt(&d, &receipt, &p, &p),
            Err(VerifyError::CoordinatorMismatch { .. })
        ));
        let stranger = key("stranger");
        let forged = stranger
            .sign_digest(&receipt.countersignature_digest(&d))
            .unwrap()
            .to_bytes();
        assert_eq!(
            verify_dual_signed_receipt(&d, &receipt, &p, &forged),
            Err(VerifyError::CoordinatorMismatch {
                recovered: stranger.address()
            })
        );
    }

    fn stranger_recovery(signature: &[u8], digest: &Bytes32) -> Address {
        Signature::from_canonical_bytes(signature)
            .unwrap()
            .recover(digest)
            .unwrap()
    }
}
