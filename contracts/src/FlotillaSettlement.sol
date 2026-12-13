// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.20;

import {FlotillaVaultBase} from "./FlotillaVaultBase.sol";

/// @notice Cumulative inference payouts and signed job receipts.
contract FlotillaSettlement is FlotillaVaultBase {
    /// @notice The signed record of one completed job.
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

    /// @notice A payout root that waits out the veto window before it becomes claimable.
    struct PendingRoot {
        bool exists;
        uint64 epoch;
        bytes32 root;
        uint64 leafCount;
        uint256 total;
        uint256 delta;
        uint64 postedAt;
        uint64 claimableAt;
        uint64 pausedAtPost;
    }

    /// @notice The receipt root a coordinator anchored for one epoch.
    struct EpochAnchor {
        bytes32 receiptRoot;
        uint64 receiptCount;
        uint64 anchoredAt;
    }

    bytes32 public constant RECEIPT_TYPEHASH = keccak256(
        "Receipt(uint64 epoch,bytes32 jobHash,bytes32 modelHash,uint8 privacyClass,uint64 inputTokens,uint64 outputTokens,address provider,bytes32 consumerHash,address coordinator,uint64 startedAt,uint64 completedAt)"
    );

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

    constructor(address usdc_, address coordinator_, address guardian_, uint256 dailyCap_)
        FlotillaVaultBase(usdc_, coordinator_, guardian_, dailyCap_, keccak256("Flotilla"), keccak256("2"))
    {}

    /// @notice The EIP-712 struct hash of `r`.
    function receiptStructHash(Receipt calldata r) public pure returns (bytes32) {
        return keccak256(abi.encode(RECEIPT_TYPEHASH, r));
    }

    /// @notice Checks that `r` is in the receipt root its coordinator anchored for `r.epoch`,
    /// that the provider signed it, and that the coordinator countersigned it.
    /// @dev Returns true or reverts with the first rule that fails, in this order: distinct
    /// parties, time order, anchor, inclusion proof, provider signature, coordinator signature.
    function verifyAnchoredReceipt(
        Receipt calldata r,
        uint256 index,
        bytes32[] calldata proof,
        bytes calldata providerSig,
        bytes calldata coordinatorSig
    ) external view returns (bool) {
        if (r.provider == r.coordinator) revert SameParty();
        if (r.completedAt < r.startedAt) revert CompletedBeforeStarted();

        EpochAnchor storage a = _anchors[r.coordinator][r.epoch];
        if (a.anchoredAt == 0) revert NotAnchored();

        bytes32 structHash = receiptStructHash(r);
        bytes32 leaf = sha256(abi.encodePacked(RECEIPT_LEAF_PREFIX, structHash));
        if (!_verifyLeaf(a.receiptRoot, a.receiptCount, index, leaf, proof)) revert InvalidReceiptProof();

        bytes32 domain = DOMAIN_SEPARATOR();
        bytes32 receiptDigest = keccak256(abi.encodePacked(hex"1901", domain, structHash));
        if (_recover(receiptDigest, providerSig) != r.provider) revert WrongProviderSigner();

        bytes32 counterHash = keccak256(abi.encode(COUNTERSIGNATURE_TYPEHASH, structHash));
        bytes32 counterDigest = keccak256(abi.encodePacked(hex"1901", domain, counterHash));
        if (_recover(counterDigest, coordinatorSig) != r.coordinator) revert WrongCoordinatorSigner();

        return true;
    }
}
