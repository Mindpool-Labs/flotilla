//! Signed account requests.
//!
//! A sponsor or a contributor proves control of an account with a canonical EIP-712 signature
//! over `BountyRequest(address signer,bytes32 action,bytes32 subject,uint64 issuedAt)` in the
//! bounty domain. `action` is the Keccak-256 hash of the action name, and `subject` binds the
//! request to its exact parameters. The service accepts a request only inside a freshness
//! window and only once.

use flotilla_protocol::bounty::Eip712Domain;
use flotilla_settlement_core::{
    keccak256, recover_signer, Address, Bytes32, CryptoError, Encoder, SigningKey,
};

/// The EIP-712 type of a signed request.
pub const BOUNTY_REQUEST_TYPE: &str =
    "BountyRequest(address signer,bytes32 action,bytes32 subject,uint64 issuedAt)";

/// The action that registers campaign metadata.
pub const ACTION_REGISTER_CAMPAIGN: &str = "register-campaign";
/// The action that registers a contributor account.
pub const ACTION_REGISTER_CONTRIBUTOR: &str = "register-contributor";
/// The action that claims or renews a task lease.
pub const ACTION_CLAIM: &str = "claim";
/// The action that submits an artifact under a lease.
pub const ACTION_SUBMIT: &str = "submit";

/// One signed request, before its signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BountyRequest {
    /// The account that signs.
    pub signer: Address,
    /// The action name.
    pub action: &'static str,
    /// The digest of the request parameters.
    pub subject: Bytes32,
    /// When the signer issued the request, in seconds.
    pub issued_at: u64,
}

impl BountyRequest {
    /// The EIP-712 struct hash.
    pub fn struct_hash(&self) -> Bytes32 {
        let mut enc = Encoder::new(BOUNTY_REQUEST_TYPE);
        enc.address(&self.signer);
        enc.word(keccak256(self.action.as_bytes()));
        enc.word(self.subject);
        enc.uint(self.issued_at);
        enc.finish()
    }

    /// The typed-data digest in `domain`.
    pub fn digest(&self, domain: &Eip712Domain) -> Bytes32 {
        domain.signing_digest(&self.struct_hash())
    }

    /// Signs with `key`, which must be the signer.
    pub fn sign(&self, domain: &Eip712Domain, key: &SigningKey) -> Result<[u8; 65], CryptoError> {
        Ok(key.sign_digest(&self.digest(domain))?.to_bytes())
    }

    /// Whether `signature` is the signer's canonical signature.
    pub fn verify(&self, domain: &Eip712Domain, signature: &[u8]) -> bool {
        self.signer != [0; 20]
            && recover_signer(&self.digest(domain), signature).is_ok_and(|a| a == self.signer)
    }
}

fn abi_words(words: &[Bytes32]) -> Bytes32 {
    let mut bytes = Vec::with_capacity(32 * words.len());
    for w in words {
        bytes.extend_from_slice(w);
    }
    keccak256(&bytes)
}

fn u64_word(value: u64) -> Bytes32 {
    let mut w = [0; 32];
    w[24..].copy_from_slice(&value.to_be_bytes());
    w
}

/// The subject of a campaign registration: `keccak256(abi.encode(...))` of its parameters.
pub fn campaign_subject(
    campaign_hash: &Bytes32,
    fee_bps: u64,
    holdback_bps: u64,
    holdback_window_secs: u64,
    required_skill_gate_hash: Option<Bytes32>,
    max_concurrent_leases: u64,
) -> Bytes32 {
    abi_words(&[
        *campaign_hash,
        u64_word(fee_bps),
        u64_word(holdback_bps),
        u64_word(holdback_window_secs),
        required_skill_gate_hash.unwrap_or([0; 32]),
        u64_word(max_concurrent_leases),
    ])
}

/// The subject of a submission: `keccak256(abi.encode(taskHash, artifactHash, leaseGeneration))`.
pub fn submit_subject(
    task_hash: &Bytes32,
    artifact_hash: &Bytes32,
    lease_generation: u64,
) -> Bytes32 {
    abi_words(&[*task_hash, *artifact_hash, u64_word(lease_generation)])
}

#[cfg(test)]
mod tests {
    use super::*;
    use flotilla_settlement_core::type_hash;

    #[test]
    fn requests_bind_signer_action_subject_time_and_domain() {
        let d = Eip712Domain::flotilla_bounty(31_337, [0x42; 20]);
        let other = Eip712Domain::flotilla_bounty(1, [0x42; 20]);
        let key = SigningKey::from_bytes(&[7; 32]).unwrap();
        let r = BountyRequest {
            signer: key.address(),
            action: ACTION_CLAIM,
            subject: [9; 32],
            issued_at: 100,
        };
        let sig = r.sign(&d, &key).unwrap();
        assert!(r.verify(&d, &sig));
        assert!(!r.verify(&other, &sig));
        for changed in [
            BountyRequest {
                action: ACTION_SUBMIT,
                ..r
            },
            BountyRequest {
                subject: [8; 32],
                ..r
            },
            BountyRequest {
                issued_at: 101,
                ..r
            },
            BountyRequest {
                signer: [1; 20],
                ..r
            },
            BountyRequest {
                signer: [0; 20],
                ..r
            },
        ] {
            assert!(!changed.verify(&d, &sig));
        }
        assert_eq!(
            type_hash(BOUNTY_REQUEST_TYPE),
            keccak256(BOUNTY_REQUEST_TYPE.as_bytes())
        );
        assert_ne!(
            submit_subject(&[1; 32], &[2; 32], 1),
            submit_subject(&[1; 32], &[2; 32], 2)
        );
        assert_ne!(
            campaign_subject(&[1; 32], 1, 2, 3, None, 4),
            campaign_subject(&[1; 32], 1, 2, 3, Some([0; 32]), 5)
        );
    }
}
