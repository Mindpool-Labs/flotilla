// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.20;

// Keep the original qualified storage types and error selectors for inference callers.
import {FlotillaSettlement} from "./FlotillaSettlement.sol";

/// @dev The ERC-20 read the settlement contract makes. It calls `transfer` without this
/// interface so that a token with no return value also works.
interface IERC20Balance {
    function balanceOf(address account) external view returns (uint256);
}

/// @title FlotillaVaultBase
/// @notice Anchors epoch receipt roots, verifies signed receipts against them, and pays
/// cumulative USDC balances from a Merkle root that a guardian can veto for 24 hours.
/// @dev Receipt hashing matches the `flotilla-protocol` EIP-712 encoding. Both Merkle trees
/// use domain-separated SHA-256 with odd-node promotion, and the verifier supplies the leaf
/// count:
///
///     receipt leaf = sha256(0x00 || receiptStructHash)
///     payout leaf  = sha256(0x05 || account (20 bytes) || cumulativeAmount (32 bytes))
///     node         = sha256(0x01 || left || right)
///     empty root   = sha256(0x02) for receipts, sha256(0x06) for payouts
abstract contract FlotillaVaultBase {
    // ------------------------------------------------------------ constants

    uint64 public constant CLAIM_DELAY = 24 hours;
    uint256 public constant MAX_LEAVES = 1 << 32;
    uint256 public constant MAX_URI_BYTES = 512;

    bytes1 public constant RECEIPT_LEAF_PREFIX = 0x00;
    bytes1 public constant NODE_PREFIX = 0x01;
    bytes1 public constant PAYOUT_LEAF_PREFIX = 0x05;

    /// @notice sha256(0x02)
    bytes32 public constant EMPTY_RECEIPT_ROOT = 0xdbc1b4c900ffe48d575b5da5c638040125f65db0fe3e24494b76ea986457d986;
    /// @notice sha256(0x06)
    bytes32 public constant EMPTY_PAYOUT_ROOT = 0x67586e98fad27da0b9968bc039a1ef34c939b9b8e523a8bef89d478608c5ecf6;

    bytes32 public constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 public constant COUNTERSIGNATURE_TYPEHASH = keccak256("Countersignature(bytes32 receiptStructHash)");
    bytes32 private immutable _NAME_HASH;
    bytes32 private immutable _VERSION_HASH;

    /// @dev Half the secp256k1 group order. A signature with a larger `s` is refused.
    uint256 private constant HALF_ORDER = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    // ---------------------------------------------------------------- state

    address public immutable USDC;

    address public guardian;
    address public pendingGuardian;
    address public coordinator;

    bool public paused;
    uint64 public pausedAt;
    uint64 public pausedAccum;

    uint256 public dailyCap;
    uint256 public totalClaimed;

    bytes32 public activeRoot;
    uint64 public activeLeafCount;
    uint64 public activeEpoch;
    uint256 public activeTotal;
    bool public hasActiveRoot;

    FlotillaSettlement.PendingRoot public pendingRoot;

    mapping(address => mapping(uint64 => FlotillaSettlement.EpochAnchor)) internal _anchors;
    mapping(address => uint256) public claimed;
    mapping(uint256 => uint256) public postedInDay;

    uint256 private _lock = 1;

    // --------------------------------------------------------------- events

    event EpochAnchored(
        address indexed coordinator, uint64 indexed epoch, bytes32 receiptRoot, uint64 receiptCount, string bundleUri
    );
    event PayoutRootPosted(
        address indexed coordinator,
        uint64 indexed epoch,
        bytes32 root,
        uint64 leafCount,
        uint256 total,
        uint256 delta,
        uint64 claimableAt
    );
    event PayoutRootActivated(uint64 indexed epoch, bytes32 root, uint64 leafCount, uint256 total);
    event PayoutRootVetoed(uint64 indexed epoch, bytes32 root, uint256 delta);
    event Claimed(address indexed account, uint256 amount, uint256 cumulativeClaimed);

    // ------------------------------------------------------------ modifiers

    modifier onlyGuardian() {
        if (msg.sender != guardian) revert FlotillaSettlement.NotGuardian();
        _;
    }

    modifier onlyCoordinator() {
        if (msg.sender != coordinator) revert FlotillaSettlement.NotCoordinator();
        _;
    }

    modifier whenNotPaused() {
        if (paused) revert FlotillaSettlement.IsPaused();
        _;
    }

    modifier nonReentrant() {
        if (_lock != 1) revert FlotillaSettlement.Reentrancy();
        _lock = 2;
        _;
        _lock = 1;
    }

    // ---------------------------------------------------------- constructor

    constructor(
        address usdc_,
        address coordinator_,
        address guardian_,
        uint256 dailyCap_,
        bytes32 nameHash,
        bytes32 versionHash
    ) {
        _NAME_HASH = nameHash;
        _VERSION_HASH = versionHash;
        if (usdc_ == address(0) || coordinator_ == address(0) || guardian_ == address(0)) {
            revert FlotillaSettlement.ZeroAddress();
        }
        USDC = usdc_;
        coordinator = coordinator_;
        guardian = guardian_;
        dailyCap = dailyCap_;
    }

    // ------------------------------------------------------------ anchoring

    /// @notice Anchors the receipt root of `epoch` under the caller. An anchor is written once.
    /// Repeating the same root and count is a no-op; any other root or count reverts.
    function anchorEpoch(uint64 epoch, bytes32 receiptRoot, uint64 receiptCount, string calldata bundleUri) external {
        if (bytes(bundleUri).length > MAX_URI_BYTES) revert FlotillaSettlement.UriTooLong();
        if (receiptCount > MAX_LEAVES) revert FlotillaSettlement.InvalidReceiptRoot();
        if ((receiptCount == 0) != (receiptRoot == EMPTY_RECEIPT_ROOT) || receiptRoot == bytes32(0)) {
            revert FlotillaSettlement.InvalidReceiptRoot();
        }
        FlotillaSettlement.EpochAnchor storage a = _anchors[msg.sender][epoch];
        if (a.anchoredAt != 0) {
            if (a.receiptRoot == receiptRoot && a.receiptCount == receiptCount) return;
            revert FlotillaSettlement.AlreadyAnchored();
        }
        a.receiptRoot = receiptRoot;
        a.receiptCount = receiptCount;
        a.anchoredAt = uint64(block.timestamp);
        emit EpochAnchored(msg.sender, epoch, receiptRoot, receiptCount, bundleUri);
    }

    /// @notice The anchor `anchorer` wrote for `epoch`. Reverts `NotAnchored` if there is none.
    function anchorOf(address anchorer, uint64 epoch)
        external
        view
        returns (bytes32 receiptRoot, uint64 receiptCount, uint64 anchoredAt)
    {
        FlotillaSettlement.EpochAnchor storage a = _anchors[anchorer][epoch];
        if (a.anchoredAt == 0) revert FlotillaSettlement.NotAnchored();
        return (a.receiptRoot, a.receiptCount, a.anchoredAt);
    }

    // ------------------------------------------------- receipt verification

    /// @notice The EIP-712 domain separator for this chain and this contract.
    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, _NAME_HASH, _VERSION_HASH, block.chainid, address(this)));
    }

    // ---------------------------------------------------------- payout roots

    /// @notice Total seconds the contract has spent paused, up to now.
    function pausedNow() public view returns (uint64) {
        return paused ? pausedAccum + (uint64(block.timestamp) - pausedAt) : pausedAccum;
    }

    /// @notice When the pending root becomes claimable. Time spent paused does not count
    /// toward the veto window.
    function effectiveClaimableAt() public view returns (uint64) {
        if (!pendingRoot.exists) revert FlotillaSettlement.NoPendingRoot();
        return pendingRoot.claimableAt + (pausedNow() - pendingRoot.pausedAtPost);
    }

    function _reservedLiability() internal view virtual returns (uint256) {
        uint256 committed = pendingRoot.exists ? pendingRoot.total : activeTotal;
        return committed > totalClaimed ? committed - totalClaimed : 0;
    }

    /// @notice USDC in excess of all reserved liabilities.
    function surplus() public view returns (uint256) {
        uint256 unpaid = _reservedLiability();
        uint256 bal = IERC20Balance(USDC).balanceOf(address(this));
        return bal > unpaid ? bal - unpaid : 0;
    }

    /// @notice Posts the cumulative payout root through `epoch`. It becomes claimable after
    /// `CLAIM_DELAY` of unpaused time unless the guardian vetoes it first.
    function postPayoutRoot(uint64 epoch, bytes32 root, uint64 leafCount, uint256 newCumulativeTotal)
        external
        onlyCoordinator
        whenNotPaused
    {
        _activateIfMatured();
        if (pendingRoot.exists) revert FlotillaSettlement.PendingRootExists();
        if (epoch == type(uint64).max) revert FlotillaSettlement.EpochOutOfRange();
        if (_anchors[msg.sender][epoch].anchoredAt == 0) revert FlotillaSettlement.EpochNotAnchored();
        if (hasActiveRoot && epoch <= activeEpoch) revert FlotillaSettlement.EpochNotMonotonic();
        if (newCumulativeTotal < activeTotal) revert FlotillaSettlement.TotalDecreased();
        if (
            leafCount > MAX_LEAVES || (leafCount == 0) != (root == EMPTY_PAYOUT_ROOT)
                || (leafCount == 0 && newCumulativeTotal != 0) || newCumulativeTotal < leafCount || root == bytes32(0)
        ) revert FlotillaSettlement.InvalidPayoutRoot();

        uint256 delta = newCumulativeTotal - activeTotal;
        uint256 today = block.timestamp / 1 days;
        if (postedInDay[today] + delta > dailyCap) revert FlotillaSettlement.CapExceeded();
        if (IERC20Balance(USDC).balanceOf(address(this)) < newCumulativeTotal - totalClaimed) {
            revert FlotillaSettlement.Underfunded();
        }

        uint64 claimableAt = uint64(block.timestamp) + CLAIM_DELAY;
        pendingRoot = FlotillaSettlement.PendingRoot({
            exists: true,
            epoch: epoch,
            root: root,
            leafCount: leafCount,
            total: newCumulativeTotal,
            delta: delta,
            postedAt: uint64(block.timestamp),
            claimableAt: claimableAt,
            pausedAtPost: pausedNow()
        });
        postedInDay[today] += delta;
        emit PayoutRootPosted(msg.sender, epoch, root, leafCount, newCumulativeTotal, delta, claimableAt);
    }

    /// @notice Promotes the pending root to the active root once its veto window has passed.
    function activatePendingRoot() external whenNotPaused {
        if (!pendingRoot.exists) revert FlotillaSettlement.NoPendingRoot();
        if (block.timestamp < effectiveClaimableAt()) revert FlotillaSettlement.NotYetClaimable();
        _activate();
    }

    // ----------------------------------------------------------------- claim

    /// @notice Pays `account` the part of its cumulative amount it has not yet claimed.
    function claim(uint256 index, address account, uint256 cumulativeAmount, bytes32[] calldata proof)
        external
        nonReentrant
        whenNotPaused
    {
        _activateIfMatured();
        if (!hasActiveRoot || activeLeafCount == 0) revert FlotillaSettlement.NoActiveRoot();

        bytes32 leaf = sha256(abi.encodePacked(PAYOUT_LEAF_PREFIX, account, cumulativeAmount));
        if (!_verifyLeaf(activeRoot, activeLeafCount, index, leaf, proof)) revert FlotillaSettlement.InvalidProof();

        uint256 already = claimed[account];
        if (cumulativeAmount <= already) revert FlotillaSettlement.NothingToClaim();
        uint256 payout = cumulativeAmount - already;
        if (totalClaimed + payout > activeTotal) revert FlotillaSettlement.ExceedsActiveTotal();

        claimed[account] = cumulativeAmount;
        totalClaimed += payout;
        _safeTransfer(account, payout);
        emit Claimed(account, payout, cumulativeAmount);
    }

    // ------------------------------------------------------ guardian controls

    /// @notice Discards the pending root while its veto window is open, also while paused.
    function vetoPendingRoot() external onlyGuardian {
        if (!pendingRoot.exists) revert FlotillaSettlement.NoPendingRoot();
        _vetoPending();
    }

    /// @notice Discards the pending root only if it matches `expectedEpoch` and `expectedRoot`.
    function vetoPendingRootFor(uint64 expectedEpoch, bytes32 expectedRoot) external onlyGuardian {
        if (!pendingRoot.exists) revert FlotillaSettlement.NoPendingRoot();
        if (pendingRoot.epoch != expectedEpoch || pendingRoot.root != expectedRoot) {
            revert FlotillaSettlement.PendingRootMismatch();
        }
        _vetoPending();
    }

    function _vetoPending() private {
        if (block.timestamp >= effectiveClaimableAt()) revert FlotillaSettlement.VetoWindowClosed();
        FlotillaSettlement.PendingRoot memory p = pendingRoot;
        postedInDay[p.postedAt / 1 days] -= p.delta;
        delete pendingRoot;
        emit PayoutRootVetoed(p.epoch, p.root, p.delta);
    }

    /// @notice Stops posting, activation, and claims, and stops the veto clock.
    function pause() external onlyGuardian whenNotPaused {
        paused = true;
        pausedAt = uint64(block.timestamp);
    }

    /// @notice Resumes posting, activation, and claims, and restarts the veto clock.
    function unpause() external onlyGuardian {
        if (!paused) revert FlotillaSettlement.NotPaused();
        pausedAccum += uint64(block.timestamp) - pausedAt;
        paused = false;
        pausedAt = 0;
    }

    function setCoordinator(address newCoordinator) external virtual onlyGuardian {
        if (newCoordinator == address(0)) revert FlotillaSettlement.ZeroAddress();
        coordinator = newCoordinator;
    }

    function setDailyCap(uint256 newDailyCap) external onlyGuardian {
        dailyCap = newDailyCap;
    }

    /// @notice Sends USDC that no committed root owes to `to`.
    function sweepSurplus(address to, uint256 amount) external onlyGuardian nonReentrant {
        if (to == address(0)) revert FlotillaSettlement.ZeroAddress();
        if (amount > surplus()) revert FlotillaSettlement.ExceedsSurplus();
        _safeTransfer(to, amount);
    }

    /// @notice Names the next guardian. The zero address cancels a pending handover.
    function transferGuardian(address newGuardian) external onlyGuardian {
        pendingGuardian = newGuardian;
    }

    function acceptGuardian() external {
        if (msg.sender != pendingGuardian || msg.sender == address(0)) revert FlotillaSettlement.NotPendingGuardian();
        guardian = msg.sender;
        pendingGuardian = address(0);
    }

    // -------------------------------------------------------------- internal

    function _activateIfMatured() private {
        if (pendingRoot.exists && block.timestamp >= effectiveClaimableAt()) _activate();
    }

    function _activate() private {
        FlotillaSettlement.PendingRoot memory p = pendingRoot;
        activeRoot = p.root;
        activeLeafCount = p.leafCount;
        activeEpoch = p.epoch;
        activeTotal = p.total;
        hasActiveRoot = true;
        delete pendingRoot;
        emit PayoutRootActivated(p.epoch, p.root, p.leafCount, p.total);
    }

    /// @dev Walks `proof` from `leaf` to `root` in a tree of `leafCount` leaves. A node with no
    /// sibling is promoted unchanged, and every sibling in `proof` must be used.
    function _verifyLeaf(bytes32 root, uint256 leafCount, uint256 index, bytes32 leaf, bytes32[] calldata proof)
        internal
        pure
        returns (bool)
    {
        if (index >= leafCount) return false;
        uint256 position = index;
        uint256 width = leafCount;
        uint256 used;
        bytes32 hash = leaf;
        while (width > 1) {
            // `position ^ 1` is the index of the sibling: the XOR is intended.
            // slither-disable-next-line incorrect-exp
            if ((position ^ 1) < width) {
                if (used == proof.length) return false;
                bytes32 other = proof[used++];
                hash = position & 1 == 0
                    ? sha256(abi.encodePacked(NODE_PREFIX, hash, other))
                    : sha256(abi.encodePacked(NODE_PREFIX, other, hash));
            }
            position >>= 1;
            width = (width + 1) >> 1;
        }
        return used == proof.length && hash == root;
    }

    /// @dev Recovers the signer of a canonical 65-byte `r || s || v` signature.
    function _recover(bytes32 digest, bytes calldata sig) internal pure returns (address signer) {
        if (sig.length != 65) revert FlotillaSettlement.InvalidSignature();
        bytes32 r = bytes32(sig[0:32]);
        bytes32 s = bytes32(sig[32:64]);
        uint8 v = uint8(sig[64]);
        if (v != 27 && v != 28) revert FlotillaSettlement.InvalidSignature();
        if (r == bytes32(0) || s == bytes32(0) || uint256(s) > HALF_ORDER) {
            revert FlotillaSettlement.InvalidSignature();
        }
        signer = ecrecover(digest, v, r, s);
        if (signer == address(0)) revert FlotillaSettlement.InvalidSignature();
    }

    /// @dev Calls `transfer` and accepts a `true` return or an empty return from a contract.
    function _safeTransfer(address to, uint256 amount) internal {
        _callToken(abi.encodeWithSelector(0xa9059cbb, to, amount));
    }

    function _safeTransferFrom(address from, address to, uint256 amount) internal {
        _callToken(abi.encodeWithSelector(0x23b872dd, from, to, amount));
    }

    function _callToken(bytes memory data) private {
        (bool ok, bytes memory ret) = USDC.call(data);
        if (!ok) revert FlotillaSettlement.TransferFailed();
        if (ret.length == 0) {
            if (USDC.code.length == 0) revert FlotillaSettlement.TransferFailed();
        } else if (ret.length < 32 || abi.decode(ret, (uint256)) != 1) {
            revert FlotillaSettlement.TransferFailed();
        }
    }
}
