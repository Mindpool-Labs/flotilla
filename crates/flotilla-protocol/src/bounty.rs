//! Signed bounty records and epoch commitments.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use crate::eip712::COUNTERSIGNATURE_TYPE;
use flotilla_settlement_core::{
    domain_leaf_hash, keccak256, recover_signer, Address, Bytes32, CryptoError, Encoder, Signature,
    FORFEIT_LEAF_DOMAIN, LEAF_DOMAIN, REFUND_LEAF_DOMAIN,
};
pub use flotilla_settlement_core::{Eip712Domain, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Hash the ABI-encoded sponsor and campaign identifier digest.
pub fn campaign_hash(sponsor: &Address, campaign_id: &str) -> Bytes32 {
    let mut word = [0; 32];
    word[12..].copy_from_slice(sponsor);
    task_hash(&word, campaign_id)
}

/// Hash the ABI-encoded campaign and task identifier digest.
pub fn task_hash(campaign_hash: &Bytes32, task_id: &str) -> Bytes32 {
    let mut bytes = [0; 64];
    bytes[..32].copy_from_slice(campaign_hash);
    bytes[32..].copy_from_slice(&keccak256(task_id.as_bytes()));
    keccak256(&bytes)
}

/// Commit to both output streams with independent big-endian lengths.
///
/// # Panics
/// Each stream must fit the unsigned 32-bit length field.
pub fn evidence_hash(stdout: &[u8], stderr: &[u8], exit_code: i32) -> Bytes32 {
    let mut h = Sha256::new();
    h.update(b"flotilla/v1 evidence");
    for stream in [stdout, stderr] {
        h.update(
            u32::try_from(stream.len())
                .expect("stream exceeds u32 length")
                .to_be_bytes(),
        );
        h.update(stream);
    }
    h.update(exit_code.to_be_bytes());
    h.finalize().into()
}

/// Stable codes encoded as uint8 in a forfeiture.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ForfeitReason {
    /// The submission copies prior work.
    Plagiarism = 1,
    /// The submission bypasses verification.
    VerifierBypass = 2,
    /// Repeated verification is inconsistent.
    ReproFlake = 3,
    /// The submission violates a license.
    LicenseViolation = 4,
}

/// A failure to authenticate a bounty record.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BountyError {
    /// The message is invalid for its signing role or domain.
    #[error("invalid bounty record or signer")]
    InvalidRecord,
    /// Signature creation or recovery failed.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

fn check_domain(domain: &Eip712Domain) -> Result<(), BountyError> {
    if domain.name != "FlotillaBounty" || domain.version != "1" {
        return Err(BountyError::InvalidRecord);
    }
    Ok(())
}

// Records that omit a signer require a trusted account from the caller.
macro_rules! signatures {
    () => {
        /// Compute the typed-data digest in the supplied domain.
        pub fn signing_digest(&self, domain: &Eip712Domain) -> Bytes32 {
            domain.signing_digest(&self.struct_hash())
        }
        /// Sign with the named role or the configured external authority.
        pub fn sign(
            &self,
            domain: &Eip712Domain,
            key: &SigningKey,
        ) -> Result<Signature, BountyError> {
            check_domain(domain)?;
            self.validate_signer(&key.address())?;
            Ok(key.sign_digest(&self.signing_digest(domain))?)
        }
        /// Check a canonical signature against an independently trusted account.
        pub fn verify(
            &self,
            domain: &Eip712Domain,
            expected: &Address,
            sig: &[u8],
        ) -> Result<(), BountyError> {
            check_domain(domain)?;
            self.validate_signer(expected)?;
            if recover_signer(&self.signing_digest(domain), sig)? != *expected {
                return Err(BountyError::InvalidRecord);
            }
            Ok(())
        }
    };
}

/// Canonical EIP-712 encoding for [`BountyReceipt`].
pub const BOUNTY_RECEIPT_TYPE:&str="BountyReceipt(uint64 epoch,bytes32 taskHash,bytes32 campaignHash,bytes32 verifierHash,bytes32 artifactHash,bytes32 evidenceHash,uint64 grossMicroUsd,address contributor,address sponsor,address coordinator,uint64 submittedAt,uint64 verifiedAt)";

/// A verified award signed by its contributor and countersigned by its coordinator.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BountyReceipt {
    /// Epoch that commits this record.
    pub epoch: u64,
    /// Campaign-scoped task identifier.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub task_hash: Bytes32,
    /// Sponsor-scoped campaign identifier.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub campaign_hash: Bytes32,
    /// Digest of the pinned verifier.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub verifier_hash: Bytes32,
    /// Digest of the submitted archive.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub artifact_hash: Bytes32,
    /// Digest of the verifier output and exit status.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub evidence_hash: Bytes32,
    /// Gross award in micro-USD.
    pub gross_micro_usd: u64,
    /// Contributor account.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub contributor: Address,
    /// Account that funded the campaign.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub sponsor: Address,
    /// Account that countersigns the award.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub coordinator: Address,
    /// Submission time in seconds.
    pub submitted_at: u64,
    /// Verification time in seconds.
    pub verified_at: u64,
}

impl BountyReceipt {
    signatures!();
    fn validate_signer(&self, signer: &Address) -> Result<(), BountyError> {
        if *signer != [0; 20]
            && *signer == self.contributor
            && self.coordinator != [0; 20]
            && self.sponsor != [0; 20]
            && self.coordinator != self.contributor
            && self.gross_micro_usd > 0
            && self.verified_at >= self.submitted_at
        {
            Ok(())
        } else {
            Err(BountyError::InvalidRecord)
        }
    }
    /// Compute the EIP-712 struct hash.
    pub fn struct_hash(&self) -> Bytes32 {
        let mut enc = Encoder::new(BOUNTY_RECEIPT_TYPE);
        enc.uint(self.epoch);
        enc.word(self.task_hash);
        enc.word(self.campaign_hash);
        enc.word(self.verifier_hash);
        enc.word(self.artifact_hash);
        enc.word(self.evidence_hash);
        enc.uint(self.gross_micro_usd);
        enc.address(&self.contributor);
        enc.address(&self.sponsor);
        enc.address(&self.coordinator);
        enc.uint(self.submitted_at);
        enc.uint(self.verified_at);
        enc.finish()
    }
    /// Hash this record for inclusion in a mixed epoch tree.
    pub fn leaf_hash(&self) -> Bytes32 {
        domain_leaf_hash(LEAF_DOMAIN, &self.struct_hash())
    }
}

/// Canonical EIP-712 encoding for [`TaskAuthorization`].
pub const TASK_AUTHORIZATION_TYPE:&str="TaskAuthorization(bytes32 campaignHash,bytes32 taskHash,bytes32 verifierHash,address verifierSigner,uint64 maxGrossMicroUsd,uint64 expiresAt,address sponsor)";

/// Sponsor authorization for a single task.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TaskAuthorization {
    /// Sponsor-scoped campaign identifier.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub campaign_hash: Bytes32,
    /// Campaign-scoped task identifier.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub task_hash: Bytes32,
    /// Digest of the pinned verifier.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub verifier_hash: Bytes32,
    /// Trusted attestor, or zero for deterministic replay.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub verifier_signer: Address,
    /// Maximum authorized gross award in micro-USD.
    pub max_gross_micro_usd: u64,
    /// Expiration time in seconds.
    pub expires_at: u64,
    /// Account that funded the campaign.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub sponsor: Address,
}

impl TaskAuthorization {
    signatures!();
    fn validate_signer(&self, signer: &Address) -> Result<(), BountyError> {
        if *signer != [0; 20] && *signer == self.sponsor && self.max_gross_micro_usd > 0 {
            Ok(())
        } else {
            Err(BountyError::InvalidRecord)
        }
    }
    /// Compute the EIP-712 struct hash.
    pub fn struct_hash(&self) -> Bytes32 {
        let mut enc = Encoder::new(TASK_AUTHORIZATION_TYPE);
        enc.word(self.campaign_hash);
        enc.word(self.task_hash);
        enc.word(self.verifier_hash);
        enc.address(&self.verifier_signer);
        enc.uint(self.max_gross_micro_usd);
        enc.uint(self.expires_at);
        enc.address(&self.sponsor);
        enc.finish()
    }
}

/// Canonical EIP-712 encoding for [`VerificationAttestation`].
pub const VERIFICATION_ATTESTATION_TYPE:&str="VerificationAttestation(bytes32 taskHash,bytes32 verifierHash,bytes32 artifactHash,bytes32 evidenceHash,bool passed)";

/// A verifier's signed result.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VerificationAttestation {
    /// Campaign-scoped task identifier.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub task_hash: Bytes32,
    /// Digest of the pinned verifier.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub verifier_hash: Bytes32,
    /// Digest of the submitted archive.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub artifact_hash: Bytes32,
    /// Digest of the verifier output and exit status.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub evidence_hash: Bytes32,
    /// Whether verification succeeded.
    pub passed: bool,
}

impl VerificationAttestation {
    signatures!();
    fn validate_signer(&self, signer: &Address) -> Result<(), BountyError> {
        if *signer != [0; 20] {
            Ok(())
        } else {
            Err(BountyError::InvalidRecord)
        }
    }
    /// Compute the EIP-712 struct hash.
    pub fn struct_hash(&self) -> Bytes32 {
        let mut enc = Encoder::new(VERIFICATION_ATTESTATION_TYPE);
        enc.word(self.task_hash);
        enc.word(self.verifier_hash);
        enc.word(self.artifact_hash);
        enc.word(self.evidence_hash);
        enc.uint(self.passed as u64);
        enc.finish()
    }
}

/// Canonical EIP-712 encoding for [`ForfeitRecord`].
pub const FORFEIT_RECORD_TYPE: &str =
    "ForfeitRecord(uint64 epoch,bytes32 taskHash,uint8 reasonCode,bytes32 reasonHash)";

/// A coordinator's decision to forfeit an unvested holdback.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ForfeitRecord {
    /// Epoch that commits this record.
    pub epoch: u64,
    /// Campaign-scoped task identifier.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub task_hash: Bytes32,
    /// Stable reason for forfeiture.
    pub reason_code: ForfeitReason,
    /// Digest of evidence supporting forfeiture.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub reason_hash: Bytes32,
}

impl ForfeitRecord {
    signatures!();
    fn validate_signer(&self, signer: &Address) -> Result<(), BountyError> {
        if *signer != [0; 20] {
            Ok(())
        } else {
            Err(BountyError::InvalidRecord)
        }
    }
    /// Compute the EIP-712 struct hash.
    pub fn struct_hash(&self) -> Bytes32 {
        let mut enc = Encoder::new(FORFEIT_RECORD_TYPE);
        enc.uint(self.epoch);
        enc.word(self.task_hash);
        enc.uint(self.reason_code as u64);
        enc.word(self.reason_hash);
        enc.finish()
    }
    /// Hash this record for inclusion in a mixed epoch tree.
    pub fn leaf_hash(&self) -> Bytes32 {
        domain_leaf_hash(FORFEIT_LEAF_DOMAIN, &self.struct_hash())
    }
}

/// Canonical EIP-712 encoding for [`CampaignRefund`].
pub const CAMPAIGN_REFUND_TYPE: &str =
    "CampaignRefund(uint64 epoch,bytes32 campaignHash,address sponsor,uint64 amountMicroUsd)";

/// A coordinator-authorized return of unused campaign funds.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CampaignRefund {
    /// Epoch that commits this record.
    pub epoch: u64,
    /// Sponsor-scoped campaign identifier.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub campaign_hash: Bytes32,
    /// Account that funded the campaign.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub sponsor: Address,
    /// Amount returned to the sponsor in micro-USD.
    pub amount_micro_usd: u64,
}

impl CampaignRefund {
    signatures!();
    fn validate_signer(&self, signer: &Address) -> Result<(), BountyError> {
        if *signer != [0; 20] && self.sponsor != [0; 20] && self.amount_micro_usd > 0 {
            Ok(())
        } else {
            Err(BountyError::InvalidRecord)
        }
    }
    /// Compute the EIP-712 struct hash.
    pub fn struct_hash(&self) -> Bytes32 {
        let mut enc = Encoder::new(CAMPAIGN_REFUND_TYPE);
        enc.uint(self.epoch);
        enc.word(self.campaign_hash);
        enc.address(&self.sponsor);
        enc.uint(self.amount_micro_usd);
        enc.finish()
    }
    /// Hash this record for inclusion in a mixed epoch tree.
    pub fn leaf_hash(&self) -> Bytes32 {
        domain_leaf_hash(REFUND_LEAF_DOMAIN, &self.struct_hash())
    }
}

/// Canonical EIP-712 encoding for [`SkillCredential`].
pub const SKILL_CREDENTIAL_TYPE:&str="SkillCredential(address contributor,bytes32 campaignHash,bytes32 skillGateHash,uint64 expiresAt)";

/// An issuer's certification of a contributor's eligibility.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SkillCredential {
    /// Contributor account.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub contributor: Address,
    /// Sponsor-scoped campaign identifier.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub campaign_hash: Bytes32,
    /// Digest of the required skill gate.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub skill_gate_hash: Bytes32,
    /// Expiration time in seconds.
    pub expires_at: u64,
}

impl SkillCredential {
    signatures!();
    fn validate_signer(&self, signer: &Address) -> Result<(), BountyError> {
        if *signer != [0; 20] && self.contributor != [0; 20] {
            Ok(())
        } else {
            Err(BountyError::InvalidRecord)
        }
    }
    /// Compute the EIP-712 struct hash.
    pub fn struct_hash(&self) -> Bytes32 {
        let mut enc = Encoder::new(SKILL_CREDENTIAL_TYPE);
        enc.address(&self.contributor);
        enc.word(self.campaign_hash);
        enc.word(self.skill_gate_hash);
        enc.uint(self.expires_at);
        enc.finish()
    }
}

impl BountyReceipt {
    /// The coordinator signs a wrapper around the receipt struct hash.
    pub fn countersignature_struct_hash(&self) -> Bytes32 {
        let mut enc = Encoder::new(COUNTERSIGNATURE_TYPE);
        enc.word(self.struct_hash());
        enc.finish()
    }
    /// The typed coordinator digest.
    pub fn countersignature_digest(&self, domain: &Eip712Domain) -> Bytes32 {
        domain.signing_digest(&self.countersignature_struct_hash())
    }
    /// Countersign only as the named coordinator.
    pub fn countersign(
        &self,
        domain: &Eip712Domain,
        key: &SigningKey,
    ) -> Result<Signature, BountyError> {
        check_domain(domain)?;
        self.validate_signer(&self.contributor)?;
        if key.address() != self.coordinator {
            return Err(BountyError::InvalidRecord);
        }
        Ok(key.sign_digest(&self.countersignature_digest(domain))?)
    }
    /// Verify both roles and the independently pinned campaign sponsor.
    pub fn verify_dual(
        &self,
        domain: &Eip712Domain,
        sponsor: &Address,
        contributor_sig: &[u8],
        coordinator_sig: &[u8],
    ) -> Result<(), BountyError> {
        if sponsor != &self.sponsor {
            return Err(BountyError::InvalidRecord);
        }
        self.verify(domain, &self.contributor, contributor_sig)?;
        if recover_signer(&self.countersignature_digest(domain), coordinator_sig)?
            != self.coordinator
        {
            return Err(BountyError::InvalidRecord);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::type_hash;
    #[test]
    fn golden_hashes() {
        let d = Eip712Domain::flotilla_bounty(137, [0x42; 20]);
        assert_eq!(
            hex::encode(d.domain_separator()),
            "5b8871119f7d88516cb834c4bc4d4c64f64b7d221d8bc251a5b9eea62859a207"
        );
        let record = BountyReceipt {
            epoch: 7,
            task_hash: [1; 32],
            campaign_hash: [2; 32],
            verifier_hash: [3; 32],
            artifact_hash: [4; 32],
            evidence_hash: [5; 32],
            gross_micro_usd: 100,
            contributor: [0x11; 20],
            sponsor: [0x22; 20],
            coordinator: [0x33; 20],
            submitted_at: 10,
            verified_at: 11,
        };
        assert_eq!(
            hex::encode(type_hash(BOUNTY_RECEIPT_TYPE)),
            "a7ca1873f10d84e1611aa691e8e7565b9e542506240cc573413837eb6bcd62cb"
        );
        assert_eq!(
            hex::encode(record.struct_hash()),
            "c231fec17b9618a61f1621d148817f5b58bbccc7e604eb458fcd93c66e790937"
        );
        assert_eq!(
            hex::encode(record.signing_digest(&d)),
            "ed0cae5d3e1af6bfd2412319e479242aab7113e37b25dd916852d24845feda63"
        );
        assert_eq!(
            hex::encode(record.leaf_hash()),
            "4f158401cf82c2ce5ab662697513a3343ea86055df203de5bbbebfd187ba4ca1"
        );
        assert_eq!(
            hex::encode(record.countersignature_digest(&d)),
            "c22268f62e0808ca98b0da813fe47b6a7ba26ff2161cc13d7d013d2ba01db2de"
        );
        let record = TaskAuthorization {
            campaign_hash: [2; 32],
            task_hash: [1; 32],
            verifier_hash: [3; 32],
            verifier_signer: [0x44; 20],
            max_gross_micro_usd: 100,
            expires_at: 22,
            sponsor: [0x22; 20],
        };
        assert_eq!(
            hex::encode(type_hash(TASK_AUTHORIZATION_TYPE)),
            "27c96deef7aed7bfdbad541649d14c99261c23f151a2bdd109d70fd7537a864b"
        );
        assert_eq!(
            hex::encode(record.struct_hash()),
            "5a12acfadcb517aca035577f839c1d3cdbfbf712a95561939b397cf36055ce7a"
        );
        assert_eq!(
            hex::encode(record.signing_digest(&d)),
            "ffb3f4b12d5253e38210af1baeb792a76226351969fd84037037fb797658a856"
        );

        let record = VerificationAttestation {
            task_hash: [1; 32],
            verifier_hash: [3; 32],
            artifact_hash: [4; 32],
            evidence_hash: [5; 32],
            passed: true,
        };
        assert_eq!(
            hex::encode(type_hash(VERIFICATION_ATTESTATION_TYPE)),
            "3e98b5e4664d40e1c58d80705e9e983976231806244dc08cf63580025ac313d3"
        );
        assert_eq!(
            hex::encode(record.struct_hash()),
            "00434ef317ef214cf40b5c6db4935f714aa4ce7e0bb21e86af6e991a085a4a92"
        );
        assert_eq!(
            hex::encode(record.signing_digest(&d)),
            "35b94a3207f8d40efa8f241248f4eb3fa1da443cb980993fbe324c67726058b7"
        );

        let record = ForfeitRecord {
            epoch: 7,
            task_hash: [1; 32],
            reason_code: ForfeitReason::Plagiarism,
            reason_hash: [5; 32],
        };
        assert_eq!(
            hex::encode(type_hash(FORFEIT_RECORD_TYPE)),
            "74b26f11a5580aac63e7b5854f8ad64916ec2e41a531d5a648f3c618570ef145"
        );
        assert_eq!(
            hex::encode(record.struct_hash()),
            "419cb07b4426f6536bd34d2be0b80bea40586ce10e917ffb7a3ad954aeedd28d"
        );
        assert_eq!(
            hex::encode(record.signing_digest(&d)),
            "b4f00d9149beedfd22e01e24f652a0365b0022c34755dab78562694dd0a9b75d"
        );
        assert_eq!(
            hex::encode(record.leaf_hash()),
            "2da199bb2e5a254cc8264e6d75ba1fb8e24bca9f9605a4144b68b8c6aaeddac8"
        );

        let record = CampaignRefund {
            epoch: 7,
            campaign_hash: [2; 32],
            sponsor: [0x22; 20],
            amount_micro_usd: 100,
        };
        assert_eq!(
            hex::encode(type_hash(CAMPAIGN_REFUND_TYPE)),
            "27c9fed8b15cab293b4c8a43cb9e3baac95b1790b3ce9f9e7b38947e480c7fff"
        );
        assert_eq!(
            hex::encode(record.struct_hash()),
            "e63c5b906c27d767d9601f74de92dd48c3eb9184a2feef1b773a6d491b082a08"
        );
        assert_eq!(
            hex::encode(record.signing_digest(&d)),
            "76bf9d72fae593b85e7c57ab2c1377ee126e655fd057bd5684ba95570e5f71ef"
        );
        assert_eq!(
            hex::encode(record.leaf_hash()),
            "7184248fe0ff7d9d0a4632ba5c08a091561461c9ced39aeee6c8bd4b3cbb4308"
        );

        let record = SkillCredential {
            contributor: [0x11; 20],
            campaign_hash: [2; 32],
            skill_gate_hash: [3; 32],
            expires_at: 22,
        };
        assert_eq!(
            hex::encode(type_hash(SKILL_CREDENTIAL_TYPE)),
            "2fdf371e5d2cab28fdbf1b9290c9ff4a2668ebb640b9dce791be3a6198668f7b"
        );
        assert_eq!(
            hex::encode(record.struct_hash()),
            "b4190ef6e3429f6339ea246d0d212ad1a59b186fa9206d2615d2134b01701f4a"
        );
        assert_eq!(
            hex::encode(record.signing_digest(&d)),
            "b5971aba71badb7bb6a2535ed864a51941ffbdfd76fbf0f16461474181216b9f"
        );
    }
    #[test]
    fn framed_identifiers_and_evidence() {
        let campaign = campaign_hash(&[0x22; 20], "demo");
        assert_eq!(
            hex::encode(campaign),
            "799d8cf9f66ed6f6e219bda60282abf72846f0c972bb140951a03255e5363080"
        );
        assert_eq!(
            hex::encode(task_hash(&campaign, "task")),
            "521561c035ff4cb2e867c523b272381a337dddec8f5ecaac27ba825e55c5c4a7"
        );
        assert_eq!(
            hex::encode(evidence_hash(b"ok", b"!", -2)),
            "ff53886841faae07ae5e716cd2d8fb6d1e84cd71aea2d8b50c4dabb81c9f98e5"
        );
        assert_ne!(evidence_hash(b"a", b"bc", 0), evidence_hash(b"ab", b"c", 0));
    }
    #[test]
    fn roles_canonical_encoding_and_replay() {
        let d = Eip712Domain::flotilla_bounty(137, [0x42; 20]);
        let wrong = Eip712Domain::flotilla_inference(137, [0x42; 20]);
        let key = SigningKey::from_bytes(&[1; 32]).unwrap();
        let coord = SigningKey::from_bytes(&[2; 32]).unwrap();
        let mut r = BountyReceipt {
            epoch: 7,
            task_hash: [1; 32],
            campaign_hash: [2; 32],
            verifier_hash: [3; 32],
            artifact_hash: [4; 32],
            evidence_hash: [5; 32],
            gross_micro_usd: 100,
            contributor: [0x11; 20],
            sponsor: [0x22; 20],
            coordinator: [0x33; 20],
            submitted_at: 10,
            verified_at: 11,
        };
        r.contributor = key.address();
        r.coordinator = coord.address();
        let sig = r.sign(&d, &key).unwrap().to_bytes();
        let counter = r.countersign(&d, &coord).unwrap().to_bytes();
        assert!(r.sign(&d, &coord).is_err());
        assert!(r.countersign(&d, &key).is_err());
        r.verify_dual(&d, &r.sponsor, &sig, &counter).unwrap();
        assert!(r.verify_dual(&wrong, &r.sponsor, &sig, &counter).is_err());
        assert!(r.verify_dual(&d, &key.address(), &sig, &counter).is_err());
        assert!(r.verify_dual(&d, &r.sponsor, &sig, &sig).is_err());
        r.epoch += 1;
        assert!(r.verify_dual(&d, &r.sponsor, &sig, &counter).is_err());
        let mut auth = TaskAuthorization {
            campaign_hash: [2; 32],
            task_hash: [1; 32],
            verifier_hash: [3; 32],
            verifier_signer: [0x44; 20],
            max_gross_micro_usd: 100,
            expires_at: 22,
            sponsor: [0x22; 20],
        };
        auth.sponsor = key.address();
        assert!(auth.sign(&d, &coord).is_err());
        macro_rules! check {
            ($record:expr) => {{
                let record = $record;
                let mut sig = record.sign(&d, &key).unwrap().to_bytes();
                record.verify(&d, &key.address(), &sig).unwrap();
                assert!(record.verify(&d, &coord.address(), &sig).is_err());
                sig[64] = 0;
                assert!(record.verify(&d, &key.address(), &sig).is_err());
            }};
        }
        check!(auth);
        check!(VerificationAttestation {
            task_hash: [1; 32],
            verifier_hash: [3; 32],
            artifact_hash: [4; 32],
            evidence_hash: [5; 32],
            passed: true
        });
        check!(ForfeitRecord {
            epoch: 7,
            task_hash: [1; 32],
            reason_code: ForfeitReason::Plagiarism,
            reason_hash: [5; 32]
        });
        check!(CampaignRefund {
            epoch: 7,
            campaign_hash: [2; 32],
            sponsor: [0x22; 20],
            amount_micro_usd: 100
        });
        check!(SkillCredential {
            contributor: [0x11; 20],
            campaign_hash: [2; 32],
            skill_gate_hash: [3; 32],
            expires_at: 22
        });
    }
}
