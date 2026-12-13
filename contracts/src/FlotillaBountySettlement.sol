// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.20;

import {FlotillaSettlement} from "./FlotillaSettlement.sol";
import {FlotillaVaultBase} from "./FlotillaVaultBase.sol";

/// @notice Bounty escrow. Watchers check each campaign's awards and refunds before activation.
contract FlotillaBountySettlement is FlotillaVaultBase {
    bytes32 public constant BOUNTY_RECEIPT_TYPEHASH = keccak256(
        "BountyReceipt(uint64 epoch,bytes32 taskHash,bytes32 campaignHash,bytes32 verifierHash,bytes32 artifactHash,bytes32 evidenceHash,uint64 grossMicroUsd,address contributor,address sponsor,address coordinator,uint64 submittedAt,uint64 verifiedAt)"
    );
    bytes32 public constant TASK_AUTHORIZATION_TYPEHASH = keccak256(
        "TaskAuthorization(bytes32 campaignHash,bytes32 taskHash,bytes32 verifierHash,address verifierSigner,uint64 maxGrossMicroUsd,uint64 expiresAt,address sponsor)"
    );
    bytes32 public constant VERIFICATION_ATTESTATION_TYPEHASH = keccak256(
        "VerificationAttestation(bytes32 taskHash,bytes32 verifierHash,bytes32 artifactHash,bytes32 evidenceHash,bool passed)"
    );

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

    mapping(bytes32 => address) public campaignSponsor;
    mapping(bytes32 => uint256) public campaignFunded;
    uint256 public totalCampaignFunded;

    event CampaignFunded(
        bytes32 indexed campaignHash, address indexed sponsor, uint256 amount, uint256 cumulativeFunded
    );
    error InvalidCampaign();
    error InvalidAmount();
    error WrongSponsor();
    error WrongContributorSigner();
    error VerifiedBeforeSubmission();
    error CoordinatorLockedAfterHistory();

    constructor(address usdc_, address coordinator_, address guardian_, uint256 dailyCap_)
        FlotillaVaultBase(usdc_, coordinator_, guardian_, dailyCap_, keccak256("FlotillaBounty"), keccak256("1"))
    {}

    /// @notice Derives `campaignHash = keccak256(abi.encode(msg.sender, campaignIdHash))` on-chain
    /// so another caller cannot front-run or pin a sponsor's campaign identifier.
    function fundCampaign(bytes32 campaignIdHash, uint256 amount)
        external
        nonReentrant
        whenNotPaused
        returns (bytes32 campaignHash)
    {
        if (campaignIdHash == 0) revert InvalidCampaign();
        if (amount == 0) revert InvalidAmount();
        campaignHash = keccak256(abi.encode(msg.sender, campaignIdHash));
        if (campaignSponsor[campaignHash] == address(0)) campaignSponsor[campaignHash] = msg.sender;

        _safeTransferFrom(msg.sender, address(this), amount);
        campaignFunded[campaignHash] += amount;
        totalCampaignFunded += amount;
        emit CampaignFunded(campaignHash, msg.sender, amount, campaignFunded[campaignHash]);
    }

    /// @notice Refuses in-place coordinator rotation once payout history exists so cumulative
    /// anchor continuity cannot be split across coordinator keys.
    function setCoordinator(address newCoordinator) external override onlyGuardian {
        if (hasActiveRoot || pendingRoot.exists) revert CoordinatorLockedAfterHistory();
        if (newCoordinator == address(0)) revert FlotillaSettlement.ZeroAddress();
        coordinator = newCoordinator;
    }

    function _reservedLiability() internal view override returns (uint256) {
        uint256 committed = pendingRoot.exists ? pendingRoot.total : activeTotal;
        uint256 committedUnpaid = committed > totalClaimed ? committed - totalClaimed : 0;
        uint256 fundedUnpaid = totalCampaignFunded > totalClaimed ? totalCampaignFunded - totalClaimed : 0;
        return committedUnpaid > fundedUnpaid ? committedUnpaid : fundedUnpaid;
    }

    function bountyReceiptStructHash(BountyReceipt calldata r) public pure returns (bytes32) {
        return keccak256(abi.encode(BOUNTY_RECEIPT_TYPEHASH, r));
    }

    /// @notice Verify inclusion and both signatures. Task authorization is checked off chain.
    function verifyAnchoredBountyReceipt(
        BountyReceipt calldata r,
        uint256 index,
        bytes32[] calldata proof,
        bytes calldata contributorSig,
        bytes calldata coordinatorSig
    ) external view returns (bool) {
        if (r.contributor == address(0) || r.coordinator == address(0) || r.sponsor == address(0)) revert FlotillaSettlement.ZeroAddress();
        if (r.sponsor != campaignSponsor[r.campaignHash]) revert WrongSponsor();
        if (r.contributor == r.coordinator) revert FlotillaSettlement.SameParty();
        if (r.grossMicroUsd == 0) revert InvalidAmount();
        if (r.verifiedAt < r.submittedAt) revert VerifiedBeforeSubmission();
        FlotillaSettlement.EpochAnchor storage a = _anchors[r.coordinator][r.epoch];
        if (a.anchoredAt == 0) revert FlotillaSettlement.NotAnchored();
        bytes32 h = bountyReceiptStructHash(r);
        bytes32 leaf = sha256(abi.encodePacked(RECEIPT_LEAF_PREFIX, h));
        if (!_verifyLeaf(a.receiptRoot, a.receiptCount, index, leaf, proof)) {
            revert FlotillaSettlement.InvalidReceiptProof();
        }
        bytes32 domain = DOMAIN_SEPARATOR();
        if (_recover(keccak256(abi.encodePacked(hex"1901", domain, h)), contributorSig) != r.contributor) {
            revert WrongContributorSigner();
        }
        bytes32 counter = keccak256(abi.encode(COUNTERSIGNATURE_TYPEHASH, h));
        if (_recover(keccak256(abi.encodePacked(hex"1901", domain, counter)), coordinatorSig) != r.coordinator) {
            revert FlotillaSettlement.WrongCoordinatorSigner();
        }
        return true;
    }
}
