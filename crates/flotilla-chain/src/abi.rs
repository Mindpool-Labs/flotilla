//! Compile-time ABI bindings for the settlement contract and the ERC-20 token it pays in.
//!
//! The function, event, error and struct declarations below are the exact external interface of
//! `FlotillaSettlement`. The tests pin every signature string, and they check that the
//! EIP-712 hashes alloy derives from the [`FlotillaSettlement::Receipt`] declaration equal the
//! hashes in [`flotilla_protocol::eip712`] for the same receipt.

#![allow(missing_docs)]

use alloy::primitives::{Address as EvmAddress, B256};
use flotilla_protocol::eip712;
use flotilla_protocol::{Address, Bytes32};

alloy::sol! {
    /// The settlement contract: epoch anchors, receipt verification and the cumulative USDC
    /// distributor with its guardian controls.
    #[sol(rpc)]
    #[derive(Debug, PartialEq, Eq)]
    contract FlotillaSettlement {
        /// The record of one completed job, as the contract hashes it.
        struct Receipt {
            uint64 epoch;
            bytes32 jobHash;
            bytes32 modelHash;
            uint8 privacyClass;
            uint64 inputTokens;
            uint64 outputTokens;
            address provider;
            bytes32 consumerHash;
            address coordinator;
            uint64 startedAt;
            uint64 completedAt;
        }

        /// A coordinator wrote the receipt root of one epoch.
        event EpochAnchored(address indexed coordinator, uint64 indexed epoch, bytes32 receiptRoot, uint64 receiptCount, string bundleUri);
        /// The coordinator posted a cumulative payout root. It is claimable at `claimableAt`.
        event PayoutRootPosted(address indexed coordinator, uint64 indexed epoch, bytes32 root, uint64 leafCount, uint256 total, uint256 delta, uint64 claimableAt);
        /// A pending payout root became the active root.
        event PayoutRootActivated(uint64 indexed epoch, bytes32 root, uint64 leafCount, uint256 total);
        /// The guardian vetoed a pending payout root.
        event PayoutRootVetoed(uint64 indexed epoch, bytes32 root, uint256 delta);
        /// An account claimed USDC against the active root.
        event Claimed(address indexed account, uint256 amount, uint256 cumulativeClaimed);

        error ZeroAddress();
        error NotGuardian();
        error NotPendingGuardian();
        error NotCoordinator();
        error IsPaused();
        error NotPaused();
        error Reentrancy();
        error UriTooLong();
        error InvalidReceiptRoot();
        error AlreadyAnchored();
        error NotAnchored();
        error SameParty();
        error CompletedBeforeStarted();
        error InvalidReceiptProof();
        error InvalidSignature();
        error WrongProviderSigner();
        error WrongCoordinatorSigner();
        error PendingRootExists();
        error NoPendingRoot();
        error PendingRootMismatch();
        error NotYetClaimable();
        error VetoWindowClosed();
        error EpochNotAnchored();
        error EpochNotMonotonic();
        error EpochOutOfRange();
        error TotalDecreased();
        error InvalidPayoutRoot();
        error CapExceeded();
        error Underfunded();
        error NoActiveRoot();
        error InvalidProof();
        error NothingToClaim();
        error ExceedsActiveTotal();
        error TransferFailed();
        error ExceedsSurplus();

        function USDC() external view returns (address);
        function guardian() external view returns (address);
        function pendingGuardian() external view returns (address);
        function coordinator() external view returns (address);
        function paused() external view returns (bool);
        function dailyCap() external view returns (uint256);
        function totalClaimed() external view returns (uint256);
        function activeRoot() external view returns (bytes32);
        function activeLeafCount() external view returns (uint64);
        function activeEpoch() external view returns (uint64);
        function activeTotal() external view returns (uint256);
        function hasActiveRoot() external view returns (bool);
        function pendingRoot() external view returns (bool exists, uint64 epoch, bytes32 root, uint64 leafCount, uint256 total, uint256 delta, uint64 postedAt, uint64 claimableAt, uint64 pausedAtPost);
        function claimed(address account) external view returns (uint256);
        function anchorOf(address coordinator, uint64 epoch) external view returns (bytes32 receiptRoot, uint64 receiptCount, uint64 anchoredAt);
        function effectiveClaimableAt() external view returns (uint64);
        function pausedNow() external view returns (uint64);
        function surplus() external view returns (uint256);
        function DOMAIN_SEPARATOR() external view returns (bytes32);
        function receiptStructHash(Receipt calldata r) external view returns (bytes32);
        function verifyAnchoredReceipt(Receipt calldata r, uint256 index, bytes32[] calldata proof, bytes calldata providerSig, bytes calldata coordinatorSig) external view returns (bool);

        function anchorEpoch(uint64 epoch, bytes32 receiptRoot, uint64 receiptCount, string calldata bundleUri) external;
        function postPayoutRoot(uint64 epoch, bytes32 root, uint64 leafCount, uint256 newCumulativeTotal) external;
        function activatePendingRoot() external;
        function claim(uint256 index, address account, uint256 cumulativeAmount, bytes32[] calldata proof) external;
        function vetoPendingRoot() external;
        function vetoPendingRootFor(uint64 expectedEpoch, bytes32 expectedRoot) external;
        function pause() external;
        function unpause() external;
        function setCoordinator(address newCoordinator) external;
        function setDailyCap(uint256 newCap) external;
        function sweepSurplus(address to, uint256 amount) external;
        function transferGuardian(address newGuardian) external;
        function acceptGuardian() external;
    }

    /// The ERC-20 subset the settlement flow uses.
    #[sol(rpc)]
    #[derive(Debug, PartialEq, Eq)]
    interface IERC20 {
        event Transfer(address indexed from, address indexed to, uint256 value);
        event Approval(address indexed owner, address indexed spender, uint256 value);

        function totalSupply() external view returns (uint256);
        function decimals() external view returns (uint8);
        function balanceOf(address account) external view returns (uint256);
        function allowance(address owner, address spender) external view returns (uint256);
        function transfer(address to, uint256 amount) external returns (bool);
        function approve(address spender, uint256 amount) external returns (bool);
        function transferFrom(address from, address to, uint256 amount) external returns (bool);
    }

    /// A coordinator's countersignature over a receipt struct hash.
    #[derive(Debug, PartialEq, Eq)]
    struct Countersignature {
        bytes32 receiptStructHash;
    }
}

alloy::sol! {
    /// The bounty vault: the shared distributor plus on-chain campaign funding.
    #[sol(rpc)]
    #[derive(Debug, PartialEq, Eq)]
    contract FlotillaBountySettlement {
        /// One award, as the contract hashes it.
        struct BountyReceipt {
            uint64 epoch;
            bytes32 taskHash;
            bytes32 campaignHash;
            bytes32 verifierHash;
            bytes32 artifactHash;
            bytes32 evidenceHash;
            uint64 grossMicroUsd;
            address contributor;
            address sponsor;
            address coordinator;
            uint64 submittedAt;
            uint64 verifiedAt;
        }

        /// A sponsor funded a campaign.
        event CampaignFunded(bytes32 indexed campaignHash, address indexed sponsor, uint256 amount, uint256 cumulativeFunded);

        error InvalidCampaign();
        error InvalidAmount();
        error WrongSponsor();
        error WrongContributorSigner();
        error VerifiedBeforeSubmission();

        function campaignSponsor(bytes32 campaignHash) external view returns (address);
        function campaignFunded(bytes32 campaignHash) external view returns (uint256);
        function totalCampaignFunded() external view returns (uint256);
        function BOUNTY_RECEIPT_TYPEHASH() external view returns (bytes32);
        function TASK_AUTHORIZATION_TYPEHASH() external view returns (bytes32);
        function VERIFICATION_ATTESTATION_TYPEHASH() external view returns (bytes32);
        function fundCampaign(bytes32 campaignIdHash, uint256 amount) external returns (bytes32 campaignHash);
        function bountyReceiptStructHash(BountyReceipt calldata r) external pure returns (bytes32);
        function verifyAnchoredBountyReceipt(BountyReceipt calldata r, uint256 index, bytes32[] calldata proof, bytes calldata contributorSig, bytes calldata coordinatorSig) external view returns (bool);
    }
}

/// Solidity declarations of the bounty records that are signed but not passed to the vault.
/// They pin the protocol's hand-built EIP-712 encoder against alloy's.
pub mod bounty_types {
    alloy::sol! {
        /// A sponsor's authorization of one task.
        #[derive(Debug, PartialEq, Eq)]
        struct TaskAuthorization {
            bytes32 campaignHash;
            bytes32 taskHash;
            bytes32 verifierHash;
            address verifierSigner;
            uint64 maxGrossMicroUsd;
            uint64 expiresAt;
            address sponsor;
        }

        /// A verifier attestor's result.
        #[derive(Debug, PartialEq, Eq)]
        struct VerificationAttestation {
            bytes32 taskHash;
            bytes32 verifierHash;
            bytes32 artifactHash;
            bytes32 evidenceHash;
            bool passed;
        }

        /// A coordinator's holdback forfeiture.
        #[derive(Debug, PartialEq, Eq)]
        struct ForfeitRecord {
            uint64 epoch;
            bytes32 taskHash;
            uint8 reasonCode;
            bytes32 reasonHash;
        }

        /// A coordinator's campaign refund.
        #[derive(Debug, PartialEq, Eq)]
        struct CampaignRefund {
            uint64 epoch;
            bytes32 campaignHash;
            address sponsor;
            uint64 amountMicroUsd;
        }
    }
}

impl From<&flotilla_protocol::bounty::BountyReceipt> for FlotillaBountySettlement::BountyReceipt {
    fn from(r: &flotilla_protocol::bounty::BountyReceipt) -> Self {
        Self {
            epoch: r.epoch,
            taskHash: B256::from(r.task_hash),
            campaignHash: B256::from(r.campaign_hash),
            verifierHash: B256::from(r.verifier_hash),
            artifactHash: B256::from(r.artifact_hash),
            evidenceHash: B256::from(r.evidence_hash),
            grossMicroUsd: r.gross_micro_usd,
            contributor: EvmAddress::from(r.contributor),
            sponsor: EvmAddress::from(r.sponsor),
            coordinator: EvmAddress::from(r.coordinator),
            submittedAt: r.submitted_at,
            verifiedAt: r.verified_at,
        }
    }
}

/// The alloy EIP-712 domain of the bounty vault for `chain_id` and `contract`.
pub fn sol_bounty_domain(chain_id: u64, contract: Address) -> alloy::sol_types::Eip712Domain {
    alloy::sol_types::eip712_domain! {
        name: "FlotillaBounty",
        version: "1",
        chain_id: chain_id,
        verifying_contract: EvmAddress::from(contract),
    }
}

impl From<&eip712::Receipt> for FlotillaSettlement::Receipt {
    fn from(r: &eip712::Receipt) -> Self {
        Self {
            epoch: r.epoch,
            jobHash: B256::from(r.job_hash),
            modelHash: B256::from(r.model_hash()),
            privacyClass: r.privacy_class.as_u8(),
            inputTokens: r.input_tokens,
            outputTokens: r.output_tokens,
            provider: EvmAddress::from(r.provider),
            consumerHash: B256::from(r.consumer_hash()),
            coordinator: EvmAddress::from(r.coordinator),
            startedAt: r.started_at,
            completedAt: r.completed_at,
        }
    }
}

impl From<eip712::Receipt> for FlotillaSettlement::Receipt {
    fn from(r: eip712::Receipt) -> Self {
        Self::from(&r)
    }
}

/// The alloy address of a protocol address.
pub fn evm_address(address: Address) -> EvmAddress {
    EvmAddress::from(address)
}

/// The protocol address of an alloy address.
pub fn protocol_address(address: EvmAddress) -> Address {
    address.into_array()
}

/// The alloy word of a protocol word.
pub fn word(bytes: Bytes32) -> B256 {
    B256::from(bytes)
}

/// The alloy EIP-712 domain equal to the protocol domain for `chain_id` and `contract`.
pub fn sol_domain(chain_id: u64, contract: Address) -> alloy::sol_types::Eip712Domain {
    alloy::sol_types::eip712_domain! {
        name: eip712::DOMAIN_NAME,
        version: eip712::DOMAIN_VERSION,
        chain_id: chain_id,
        verifying_contract: EvmAddress::from(contract),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::sol_types::{SolCall, SolEvent, SolStruct};
    use flotilla_protocol::{keccak256, Eip712Domain, ModelId, PrivacyClass, SigningKey};

    fn key(label: &str) -> SigningKey {
        SigningKey::from_bytes(&keccak256(label.as_bytes())).unwrap()
    }

    fn receipt(provider: Address, coordinator: Address) -> eip712::Receipt {
        eip712::Receipt {
            epoch: 7,
            job_hash: [0x11; 32],
            model_id: ModelId::new("llama-3.1-8b-instruct").unwrap(),
            privacy_class: PrivacyClass::P0,
            input_tokens: 120,
            output_tokens: 345,
            provider,
            consumer_id: "consumer-1".to_owned(),
            coordinator,
            started_at: 1_700_000_000,
            completed_at: 1_700_000_009,
        }
    }

    #[test]
    fn the_conversion_maps_every_field() {
        let r = eip712::Receipt {
            privacy_class: PrivacyClass::P1,
            ..receipt([0xaa; 20], [0xcc; 20])
        };
        let s = FlotillaSettlement::Receipt::from(&r);
        assert_eq!(s.epoch, 7);
        assert_eq!(s.jobHash, B256::from([0x11; 32]));
        assert_eq!(s.modelHash, B256::from(keccak256(b"llama-3.1-8b-instruct")));
        assert_eq!(s.privacyClass, 1);
        assert_eq!(s.inputTokens, 120);
        assert_eq!(s.outputTokens, 345);
        assert_eq!(s.provider, EvmAddress::from([0xaa; 20]));
        assert_eq!(s.consumerHash, B256::from(keccak256(b"consumer-1")));
        assert_eq!(s.coordinator, EvmAddress::from([0xcc; 20]));
        assert_eq!(s.startedAt, 1_700_000_000);
        assert_eq!(s.completedAt, 1_700_000_009);
        assert_eq!(FlotillaSettlement::Receipt::from(r.clone()), s);
        assert_eq!(protocol_address(evm_address([7; 20])), [7; 20]);
    }

    /// Two independent EIP-712 implementations must agree: the protocol's hand-built encoder
    /// and alloy's encoder derived from the Solidity declaration.
    #[test]
    fn alloy_eip712_hashes_equal_the_protocol_hashes() {
        assert_eq!(
            FlotillaSettlement::Receipt::eip712_encode_type(),
            eip712::RECEIPT_TYPE
        );
        assert_eq!(
            Countersignature::eip712_encode_type(),
            eip712::COUNTERSIGNATURE_TYPE
        );
        for (chain_id, contract) in [(137u64, [0x42u8; 20]), (31_337, [0x5f; 20]), (1, [0; 20])] {
            let ours = Eip712Domain {
                chain_id,
                verifying_contract: contract,
            };
            let theirs = sol_domain(chain_id, contract);
            assert_eq!(theirs.separator().0, ours.domain_separator());

            for class in PrivacyClass::ALL {
                let r = eip712::Receipt {
                    privacy_class: class,
                    ..receipt(key("provider").address(), key("coordinator").address())
                };
                let s = FlotillaSettlement::Receipt::from(&r);
                assert_eq!(s.eip712_hash_struct().0, r.struct_hash());
                assert_eq!(s.eip712_signing_hash(&theirs).0, r.signing_digest(&ours));
                let c = Countersignature {
                    receiptStructHash: B256::from(r.struct_hash()),
                };
                assert_eq!(c.eip712_hash_struct().0, r.countersignature_struct_hash());
                assert_eq!(
                    c.eip712_signing_hash(&theirs).0,
                    r.countersignature_digest(&ours)
                );
            }
        }
    }

    /// The struct hash an independent signer (Foundry) produced for the protocol test receipt.
    #[test]
    fn the_receipt_golden_vector_reproduces_through_alloy() {
        let r = receipt(key("provider").address(), key("coordinator").address());
        let s = FlotillaSettlement::Receipt::from(&r);
        assert_eq!(
            hex::encode(s.eip712_hash_struct()),
            "6e679cc94542cf968535fcacda61db2d0af632063849f542ab2c2c5254402e15"
        );
    }

    #[test]
    fn function_signatures_match_the_contract() {
        use FlotillaSettlement as F;
        let receipt =
            "(uint64,bytes32,bytes32,uint8,uint64,uint64,address,bytes32,address,uint64,uint64)";
        let pinned: Vec<(&str, String)> = vec![
            (F::USDCCall::SIGNATURE, "USDC()".into()),
            (F::guardianCall::SIGNATURE, "guardian()".into()),
            (
                F::pendingGuardianCall::SIGNATURE,
                "pendingGuardian()".into(),
            ),
            (F::coordinatorCall::SIGNATURE, "coordinator()".into()),
            (F::pausedCall::SIGNATURE, "paused()".into()),
            (F::dailyCapCall::SIGNATURE, "dailyCap()".into()),
            (F::totalClaimedCall::SIGNATURE, "totalClaimed()".into()),
            (F::activeRootCall::SIGNATURE, "activeRoot()".into()),
            (
                F::activeLeafCountCall::SIGNATURE,
                "activeLeafCount()".into(),
            ),
            (F::activeEpochCall::SIGNATURE, "activeEpoch()".into()),
            (F::activeTotalCall::SIGNATURE, "activeTotal()".into()),
            (F::hasActiveRootCall::SIGNATURE, "hasActiveRoot()".into()),
            (F::pendingRootCall::SIGNATURE, "pendingRoot()".into()),
            (F::claimedCall::SIGNATURE, "claimed(address)".into()),
            (
                F::anchorOfCall::SIGNATURE,
                "anchorOf(address,uint64)".into(),
            ),
            (
                F::effectiveClaimableAtCall::SIGNATURE,
                "effectiveClaimableAt()".into(),
            ),
            (F::pausedNowCall::SIGNATURE, "pausedNow()".into()),
            (F::surplusCall::SIGNATURE, "surplus()".into()),
            (
                F::DOMAIN_SEPARATORCall::SIGNATURE,
                "DOMAIN_SEPARATOR()".into(),
            ),
            (
                F::receiptStructHashCall::SIGNATURE,
                format!("receiptStructHash({receipt})"),
            ),
            (
                F::verifyAnchoredReceiptCall::SIGNATURE,
                format!("verifyAnchoredReceipt({receipt},uint256,bytes32[],bytes,bytes)"),
            ),
            (
                F::anchorEpochCall::SIGNATURE,
                "anchorEpoch(uint64,bytes32,uint64,string)".into(),
            ),
            (
                F::postPayoutRootCall::SIGNATURE,
                "postPayoutRoot(uint64,bytes32,uint64,uint256)".into(),
            ),
            (
                F::activatePendingRootCall::SIGNATURE,
                "activatePendingRoot()".into(),
            ),
            (
                F::claimCall::SIGNATURE,
                "claim(uint256,address,uint256,bytes32[])".into(),
            ),
            (
                F::vetoPendingRootCall::SIGNATURE,
                "vetoPendingRoot()".into(),
            ),
            (
                F::vetoPendingRootForCall::SIGNATURE,
                "vetoPendingRootFor(uint64,bytes32)".into(),
            ),
            (F::pauseCall::SIGNATURE, "pause()".into()),
            (F::unpauseCall::SIGNATURE, "unpause()".into()),
            (
                F::setCoordinatorCall::SIGNATURE,
                "setCoordinator(address)".into(),
            ),
            (F::setDailyCapCall::SIGNATURE, "setDailyCap(uint256)".into()),
            (
                F::sweepSurplusCall::SIGNATURE,
                "sweepSurplus(address,uint256)".into(),
            ),
            (
                F::transferGuardianCall::SIGNATURE,
                "transferGuardian(address)".into(),
            ),
            (F::acceptGuardianCall::SIGNATURE, "acceptGuardian()".into()),
            (
                IERC20::balanceOfCall::SIGNATURE,
                "balanceOf(address)".into(),
            ),
            (
                IERC20::transferCall::SIGNATURE,
                "transfer(address,uint256)".into(),
            ),
            (
                IERC20::approveCall::SIGNATURE,
                "approve(address,uint256)".into(),
            ),
        ];
        for (actual, expected) in pinned {
            assert_eq!(actual, expected);
        }
        // A selector is the first four bytes of the signature hash.
        assert_eq!(
            F::claimCall::SELECTOR,
            keccak256(b"claim(uint256,address,uint256,bytes32[])")[..4]
        );
        assert_eq!(IERC20::transferCall::SELECTOR, [0xa9, 0x05, 0x9c, 0xbb]);
    }

    #[test]
    fn error_selectors_match_the_contract() {
        use alloy::sol_types::SolError;
        use FlotillaSettlement as F;
        let pinned = [
            (F::NotAnchored::SIGNATURE, F::NotAnchored::SELECTOR),
            (
                F::PendingRootMismatch::SIGNATURE,
                F::PendingRootMismatch::SELECTOR,
            ),
            (F::NothingToClaim::SIGNATURE, F::NothingToClaim::SELECTOR),
            (F::NoActiveRoot::SIGNATURE, F::NoActiveRoot::SELECTOR),
            (
                F::VetoWindowClosed::SIGNATURE,
                F::VetoWindowClosed::SELECTOR,
            ),
        ];
        for (signature, selector) in pinned {
            assert!(signature.ends_with("()"), "{signature}");
            assert_eq!(selector, keccak256(signature.as_bytes())[..4]);
        }
        assert_eq!(F::PendingRootMismatch::SIGNATURE, "PendingRootMismatch()");
        let data = F::NotAnchored {}.abi_encode();
        assert!(matches!(
            <F::FlotillaSettlementErrors as alloy::sol_types::SolInterface>::abi_decode(&data),
            Ok(F::FlotillaSettlementErrors::NotAnchored(_))
        ));
    }

    #[test]
    fn event_signatures_match_the_contract() {
        use FlotillaSettlement as F;
        let pinned = [
            (
                F::EpochAnchored::SIGNATURE,
                "EpochAnchored(address,uint64,bytes32,uint64,string)",
            ),
            (
                F::PayoutRootPosted::SIGNATURE,
                "PayoutRootPosted(address,uint64,bytes32,uint64,uint256,uint256,uint64)",
            ),
            (
                F::PayoutRootActivated::SIGNATURE,
                "PayoutRootActivated(uint64,bytes32,uint64,uint256)",
            ),
            (
                F::PayoutRootVetoed::SIGNATURE,
                "PayoutRootVetoed(uint64,bytes32,uint256)",
            ),
            (F::Claimed::SIGNATURE, "Claimed(address,uint256,uint256)"),
        ];
        for (actual, expected) in pinned {
            assert_eq!(actual, expected);
        }
        assert_eq!(
            F::PayoutRootPosted::SIGNATURE_HASH.0,
            keccak256(b"PayoutRootPosted(address,uint64,bytes32,uint64,uint256,uint256,uint64)")
        );
    }

    /// The bounty records hash identically through alloy and through the protocol encoder.
    #[test]
    fn bounty_eip712_hashes_equal_the_protocol_hashes() {
        use flotilla_protocol::bounty as b;
        use flotilla_protocol::settlement_core::Eip712Domain as Domain;
        let ours = Domain::flotilla_bounty(31_337, [0x5b; 20]);
        let theirs = sol_bounty_domain(31_337, [0x5b; 20]);
        assert_eq!(theirs.separator().0, ours.domain_separator());
        assert_ne!(
            ours.domain_separator(),
            Domain::flotilla_inference(31_337, [0x5b; 20]).domain_separator()
        );
        let r = b::BountyReceipt {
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
        let s = FlotillaBountySettlement::BountyReceipt::from(&r);
        assert_eq!(
            FlotillaBountySettlement::BountyReceipt::eip712_encode_type(),
            b::BOUNTY_RECEIPT_TYPE
        );
        assert_eq!(s.eip712_hash_struct().0, r.struct_hash());
        assert_eq!(s.eip712_signing_hash(&theirs).0, r.signing_digest(&ours));
        let c = Countersignature {
            receiptStructHash: B256::from(r.struct_hash()),
        };
        assert_eq!(
            c.eip712_signing_hash(&theirs).0,
            r.countersignature_digest(&ours)
        );

        let a = b::TaskAuthorization {
            campaign_hash: [2; 32],
            task_hash: [1; 32],
            verifier_hash: [3; 32],
            verifier_signer: [0x44; 20],
            max_gross_micro_usd: 100,
            expires_at: 22,
            sponsor: [0x22; 20],
        };
        let sa = bounty_types::TaskAuthorization {
            campaignHash: B256::from(a.campaign_hash),
            taskHash: B256::from(a.task_hash),
            verifierHash: B256::from(a.verifier_hash),
            verifierSigner: EvmAddress::from(a.verifier_signer),
            maxGrossMicroUsd: a.max_gross_micro_usd,
            expiresAt: a.expires_at,
            sponsor: EvmAddress::from(a.sponsor),
        };
        assert_eq!(
            bounty_types::TaskAuthorization::eip712_encode_type(),
            b::TASK_AUTHORIZATION_TYPE
        );
        assert_eq!(sa.eip712_signing_hash(&theirs).0, a.signing_digest(&ours));

        let v = b::VerificationAttestation {
            task_hash: [1; 32],
            verifier_hash: [3; 32],
            artifact_hash: [4; 32],
            evidence_hash: [5; 32],
            passed: true,
        };
        let sv = bounty_types::VerificationAttestation {
            taskHash: B256::from(v.task_hash),
            verifierHash: B256::from(v.verifier_hash),
            artifactHash: B256::from(v.artifact_hash),
            evidenceHash: B256::from(v.evidence_hash),
            passed: true,
        };
        assert_eq!(sv.eip712_signing_hash(&theirs).0, v.signing_digest(&ours));

        let f = b::ForfeitRecord {
            epoch: 7,
            task_hash: [1; 32],
            reason_code: b::ForfeitReason::ReproFlake,
            reason_hash: [5; 32],
        };
        let sf = bounty_types::ForfeitRecord {
            epoch: 7,
            taskHash: B256::from(f.task_hash),
            reasonCode: 3,
            reasonHash: B256::from(f.reason_hash),
        };
        assert_eq!(sf.eip712_signing_hash(&theirs).0, f.signing_digest(&ours));

        let refund = b::CampaignRefund {
            epoch: 7,
            campaign_hash: [2; 32],
            sponsor: [0x22; 20],
            amount_micro_usd: 100,
        };
        let sr = bounty_types::CampaignRefund {
            epoch: 7,
            campaignHash: B256::from(refund.campaign_hash),
            sponsor: EvmAddress::from(refund.sponsor),
            amountMicroUsd: 100,
        };
        assert_eq!(
            sr.eip712_signing_hash(&theirs).0,
            refund.signing_digest(&ours)
        );
    }

    #[test]
    fn bounty_signatures_match_the_contract() {
        use FlotillaBountySettlement as F;
        let receipt = "(uint64,bytes32,bytes32,bytes32,bytes32,bytes32,uint64,address,address,address,uint64,uint64)";
        let pinned: Vec<(&str, String)> = vec![
            (
                F::fundCampaignCall::SIGNATURE,
                "fundCampaign(bytes32,uint256)".into(),
            ),
            (
                F::campaignSponsorCall::SIGNATURE,
                "campaignSponsor(bytes32)".into(),
            ),
            (
                F::campaignFundedCall::SIGNATURE,
                "campaignFunded(bytes32)".into(),
            ),
            (
                F::totalCampaignFundedCall::SIGNATURE,
                "totalCampaignFunded()".into(),
            ),
            (
                F::verifyAnchoredBountyReceiptCall::SIGNATURE,
                format!("verifyAnchoredBountyReceipt({receipt},uint256,bytes32[],bytes,bytes)"),
            ),
            (
                F::bountyReceiptStructHashCall::SIGNATURE,
                format!("bountyReceiptStructHash({receipt})"),
            ),
            (
                F::CampaignFunded::SIGNATURE,
                "CampaignFunded(bytes32,address,uint256,uint256)".into(),
            ),
        ];
        for (actual, expected) in pinned {
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn verify_anchored_receipt_calldata_round_trips() {
        let r = receipt([0xaa; 20], [0xcc; 20]);
        let call = FlotillaSettlement::verifyAnchoredReceiptCall {
            r: FlotillaSettlement::Receipt::from(&r),
            index: alloy::primitives::U256::from(3u64),
            proof: vec![B256::from([1; 32]), B256::from([2; 32])],
            providerSig: vec![0x1b; 65].into(),
            coordinatorSig: vec![0x1c; 65].into(),
        };
        let data = call.abi_encode();
        assert_eq!(
            data[..4],
            FlotillaSettlement::verifyAnchoredReceiptCall::SELECTOR
        );
        let back = FlotillaSettlement::verifyAnchoredReceiptCall::abi_decode(&data).unwrap();
        assert_eq!(back.r, call.r);
        assert_eq!(back.proof, call.proof);
        assert_eq!(back.providerSig, call.providerSig);
    }
}
