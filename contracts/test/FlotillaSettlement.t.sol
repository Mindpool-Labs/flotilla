// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.20;

import {FlotillaSettlement} from "../src/FlotillaSettlement.sol";
import {MockUSDC} from "./mocks/MockUSDC.sol";
import {ReentrantUSDC} from "./mocks/ReentrantUSDC.sol";

/// @dev The Foundry cheatcodes these tests use.
interface Vm {
    function addr(uint256 privateKey) external pure returns (address);
    function sign(uint256 privateKey, bytes32 digest) external pure returns (uint8 v, bytes32 r, bytes32 s);
    function warp(uint256 timestamp) external;
    function chainId(uint256 newChainId) external;
    function prank(address sender) external;
    function startPrank(address sender) external;
    function stopPrank() external;
    function expectRevert(bytes4 selector) external;
    function expectRevert(bytes calldata data) external;
    function expectEmit(bool topic1, bool topic2, bool topic3, bool data, address emitter) external;
    function etch(address target, bytes calldata code) external;
}

contract FlotillaSettlementTest {
    Vm internal constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    // Golden values computed outside Solidity: keccak256 with `cast`, SHA-256 with Python.
    bytes32 internal constant GOLDEN_RECEIPT_TYPEHASH =
        0x32285d3cbdb1f19c7479c9443262db5d964da9b09e7278346719a2b0d1ffba21;
    bytes32 internal constant GOLDEN_COUNTERSIGNATURE_TYPEHASH =
        0x35f82a1a821835802fd55eb9cb5ec6d080207c23f201af3214bfd209efab5303;
    bytes32 internal constant GOLDEN_SAMPLE_STRUCT_HASH =
        0x5299058bfec01cc26fea4decc45cd913e7a6256ea5edd302133aa1079d493027;
    bytes32 internal constant GOLDEN_DOMAIN_137_0X42 =
        0x8b3b8c96c8ce4b14fb1bd6fdb6d4aa57fcff13126212472bf7fdc5f2e010d7d3;
    bytes32 internal constant GOLDEN_EMPTY_RECEIPT_ROOT =
        0xdbc1b4c900ffe48d575b5da5c638040125f65db0fe3e24494b76ea986457d986;
    bytes32 internal constant GOLDEN_EMPTY_PAYOUT_ROOT =
        0x67586e98fad27da0b9968bc039a1ef34c939b9b8e523a8bef89d478608c5ecf6;
    bytes32 internal constant GOLDEN_PAYOUT_LEAF_11_100 =
        0x641194d16aaa3858a8c1108e91676e83059cfe781892d291c07337e5b3f65ce4;
    bytes32 internal constant GOLDEN_PAYOUT_ROOT_3 = 0x67403693adf9ac536af1eb2085c4f349f311558c270a33baecc9094dc23b91f8;

    uint256 internal constant SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    uint64 internal constant T0 = 1_700_000_000;
    uint256 internal constant CAP = 1_000_000e6;

    uint256 internal constant PK_PROVIDER = 0xA11CE;
    uint256 internal constant PK_PROVIDER2 = 0xB0B;
    uint256 internal constant PK_COORD = 0xC0FFEE;
    uint256 internal constant PK_OTHER = 0xBAD;

    address internal constant GUARDIAN = address(0x6A6A);
    address internal constant A = 0x1111111111111111111111111111111111111111;
    address internal constant B = 0x2222222222222222222222222222222222222222;
    address internal constant C = 0x3333333333333333333333333333333333333333;

    MockUSDC internal usdc;
    FlotillaSettlement internal s;
    address internal provider;
    address internal provider2;
    address internal coord;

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

    function setUp() public {
        vm.warp(T0);
        provider = vm.addr(PK_PROVIDER);
        provider2 = vm.addr(PK_PROVIDER2);
        coord = vm.addr(PK_COORD);
        usdc = new MockUSDC();
        s = new FlotillaSettlement(address(usdc), coord, GUARDIAN, CAP);
    }

    // ============================================================ assertions

    function _eq(uint256 a, uint256 b, string memory what) internal pure {
        if (a != b) revert(string.concat(what, ": uint mismatch"));
    }

    function _eq(bytes32 a, bytes32 b, string memory what) internal pure {
        if (a != b) revert(string.concat(what, ": bytes32 mismatch"));
    }

    function _eq(address a, address b, string memory what) internal pure {
        if (a != b) revert(string.concat(what, ": address mismatch"));
    }

    function _true(bool ok, string memory what) internal pure {
        if (!ok) revert(what);
    }

    // ============================================================ merkle model

    function _node(bytes32 l, bytes32 r) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(bytes1(0x01), l, r));
    }

    function _receiptLeaf(bytes32 structHash) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(bytes1(0x00), structHash));
    }

    function _payoutLeaf(address account, uint256 amount) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(bytes1(0x05), account, amount));
    }

    function _nextLevel(bytes32[] memory level) internal pure returns (bytes32[] memory up) {
        up = new bytes32[]((level.length + 1) / 2);
        for (uint256 i = 0; i < up.length; i++) {
            up[i] = 2 * i + 1 < level.length ? _node(level[2 * i], level[2 * i + 1]) : level[2 * i];
        }
    }

    function _root(bytes32[] memory leaves) internal pure returns (bytes32) {
        bytes32[] memory level = leaves;
        while (level.length > 1) {
            level = _nextLevel(level);
        }
        return level[0];
    }

    function _proof(bytes32[] memory leaves, uint256 index) internal pure returns (bytes32[] memory out) {
        out = new bytes32[](64);
        uint256 k;
        uint256 pos = index;
        bytes32[] memory level = leaves;
        while (level.length > 1) {
            if ((pos ^ 1) < level.length) out[k++] = level[pos ^ 1];
            level = _nextLevel(level);
            pos >>= 1;
        }
        assembly {
            mstore(out, k)
        }
    }

    // ============================================================ receipts

    function _sampleReceipt() internal pure returns (FlotillaSettlement.Receipt memory r) {
        r.epoch = 7;
        r.jobHash = bytes32(0x1111111111111111111111111111111111111111111111111111111111111111);
        r.modelHash = keccak256("llama-3.1-8b-instruct");
        r.privacyClass = 0;
        r.inputTokens = 120;
        r.outputTokens = 345;
        r.provider = 0xaAaAaAaaAaAaAaaAaAAAAAAAAaaaAaAaAaaAaaAa;
        r.consumerHash = keccak256("consumer-1");
        r.coordinator = 0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC;
        r.startedAt = 1_700_000_000;
        r.completedAt = 1_700_000_009;
    }

    function _receipt(uint64 epoch, uint8 job, address prov)
        internal
        view
        returns (FlotillaSettlement.Receipt memory r)
    {
        r.epoch = epoch;
        r.jobHash = keccak256(abi.encodePacked("job", job));
        r.modelHash = keccak256("llama-3.1-8b-instruct");
        r.privacyClass = 0;
        r.inputTokens = 100 + job;
        r.outputTokens = 200 + job;
        r.provider = prov;
        r.consumerHash = keccak256("consumer-1");
        r.coordinator = coord;
        r.startedAt = T0;
        r.completedAt = T0 + 5;
    }

    /// @dev Field-by-field encoding, independent of the contract's struct encoding.
    function _structHash(FlotillaSettlement.Receipt memory r) internal pure returns (bytes32) {
        bytes memory head =
            abi.encode(GOLDEN_RECEIPT_TYPEHASH, r.epoch, r.jobHash, r.modelHash, r.privacyClass, r.inputTokens);
        bytes memory tail =
            abi.encode(r.outputTokens, r.provider, r.consumerHash, r.coordinator, r.startedAt, r.completedAt);
        return keccak256(bytes.concat(head, tail));
    }

    function _domain() internal view returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("Flotilla"),
                keccak256("2"),
                block.chainid,
                address(s)
            )
        );
    }

    function _receiptDigest(FlotillaSettlement.Receipt memory r) internal view returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1901", _domain(), _structHash(r)));
    }

    function _counterDigest(FlotillaSettlement.Receipt memory r) internal view returns (bytes32) {
        bytes32 inner = keccak256(abi.encode(GOLDEN_COUNTERSIGNATURE_TYPEHASH, _structHash(r)));
        return keccak256(abi.encodePacked(hex"1901", _domain(), inner));
    }

    function _sign(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 sv) = vm.sign(pk, digest);
        return abi.encodePacked(r, sv, v);
    }

    struct Epoch {
        FlotillaSettlement.Receipt[] receipts;
        bytes32[] leaves;
        bytes32 root;
    }

    /// @dev Builds a receipt tree sorted by struct hash and anchors it under `coord`.
    function _anchorReceipts(FlotillaSettlement.Receipt[] memory rs) internal returns (Epoch memory e) {
        uint256 n = rs.length;
        for (uint256 i = 1; i < n; i++) {
            for (uint256 j = i; j > 0 && _structHash(rs[j - 1]) > _structHash(rs[j]); j--) {
                (rs[j - 1], rs[j]) = (rs[j], rs[j - 1]);
            }
        }
        e.receipts = rs;
        e.leaves = new bytes32[](n);
        for (uint256 i = 0; i < n; i++) {
            e.leaves[i] = _receiptLeaf(_structHash(rs[i]));
        }
        e.root = _root(e.leaves);
        vm.prank(coord);
        s.anchorEpoch(rs[0].epoch, e.root, uint64(n), "ipfs://bundle");
    }

    function _threeReceipts() internal returns (Epoch memory) {
        FlotillaSettlement.Receipt[] memory rs = new FlotillaSettlement.Receipt[](3);
        rs[0] = _receipt(3, 1, provider);
        rs[1] = _receipt(3, 2, provider2);
        rs[2] = _receipt(3, 3, provider);
        return _anchorReceipts(rs);
    }

    function _pkOf(address prov) internal view returns (uint256) {
        return prov == provider ? PK_PROVIDER : PK_PROVIDER2;
    }

    function _verify(Epoch memory e, uint256 i) internal view returns (bool) {
        FlotillaSettlement.Receipt memory r = e.receipts[i];
        return s.verifyAnchoredReceipt(
            r, i, _proof(e.leaves, i), _sign(_pkOf(r.provider), _receiptDigest(r)), _sign(PK_COORD, _counterDigest(r))
        );
    }

    // ============================================================ golden vectors

    function test_typeHashesMatchGolden() public view {
        _eq(s.RECEIPT_TYPEHASH(), GOLDEN_RECEIPT_TYPEHASH, "receipt typehash");
        _eq(s.COUNTERSIGNATURE_TYPEHASH(), GOLDEN_COUNTERSIGNATURE_TYPEHASH, "countersignature typehash");
    }

    function test_receiptStructHashMatchesGolden() public view {
        FlotillaSettlement.Receipt memory r = _sampleReceipt();
        _eq(s.receiptStructHash(r), GOLDEN_SAMPLE_STRUCT_HASH, "contract struct hash");
        _eq(_structHash(r), GOLDEN_SAMPLE_STRUCT_HASH, "test struct hash");
    }

    function test_everyReceiptFieldChangesTheStructHash() public view {
        FlotillaSettlement.Receipt memory base = _sampleReceipt();
        bytes32 h = s.receiptStructHash(base);
        for (uint256 f = 0; f < 11; f++) {
            FlotillaSettlement.Receipt memory r = _sampleReceipt();
            if (f == 0) r.epoch++;
            if (f == 1) r.jobHash = bytes32(uint256(r.jobHash) ^ 1);
            if (f == 2) r.modelHash = bytes32(uint256(r.modelHash) ^ 1);
            if (f == 3) r.privacyClass = 1;
            if (f == 4) r.inputTokens++;
            if (f == 5) r.outputTokens++;
            if (f == 6) r.provider = address(0xaB);
            if (f == 7) r.consumerHash = bytes32(uint256(r.consumerHash) ^ 1);
            if (f == 8) r.coordinator = address(0xcD);
            if (f == 9) r.startedAt--;
            if (f == 10) r.completedAt++;
            _true(s.receiptStructHash(r) != h, "a field did not change the struct hash");
        }
    }

    function test_domainSeparatorMatchesGolden() public {
        vm.chainId(137);
        address at = 0x4242424242424242424242424242424242424242;
        vm.etch(at, address(s).code);
        _eq(FlotillaSettlement(at).DOMAIN_SEPARATOR(), GOLDEN_DOMAIN_137_0X42, "domain separator");
    }

    function test_domainSeparatorFollowsTheChain() public {
        bytes32 before = s.DOMAIN_SEPARATOR();
        _eq(before, _domain(), "domain");
        vm.chainId(1);
        _true(s.DOMAIN_SEPARATOR() != before, "the domain must change with the chain");
    }

    function test_emptyRootsMatchGolden() public view {
        _eq(s.EMPTY_RECEIPT_ROOT(), GOLDEN_EMPTY_RECEIPT_ROOT, "empty receipt root");
        _eq(s.EMPTY_RECEIPT_ROOT(), sha256(hex"02"), "empty receipt root formula");
        _eq(s.EMPTY_PAYOUT_ROOT(), GOLDEN_EMPTY_PAYOUT_ROOT, "empty payout root");
        _eq(s.EMPTY_PAYOUT_ROOT(), sha256(hex"06"), "empty payout root formula");
        _eq(uint256(uint8(s.RECEIPT_LEAF_PREFIX())), 0x00, "receipt leaf prefix");
        _eq(uint256(uint8(s.NODE_PREFIX())), 0x01, "node prefix");
        _eq(uint256(uint8(s.PAYOUT_LEAF_PREFIX())), 0x05, "payout leaf prefix");
        _eq(s.MAX_LEAVES(), 1 << 32, "max leaves");
        _eq(s.MAX_URI_BYTES(), 512, "max uri bytes");
        _eq(s.CLAIM_DELAY(), 24 hours, "claim delay");
    }

    function test_payoutTreeMatchesGolden() public pure {
        _eq(_payoutLeaf(A, 100), GOLDEN_PAYOUT_LEAF_11_100, "payout leaf");
        bytes32[] memory leaves = new bytes32[](3);
        leaves[0] = _payoutLeaf(A, 100);
        leaves[1] = _payoutLeaf(B, 250);
        leaves[2] = _payoutLeaf(C, 500);
        _eq(_root(leaves), GOLDEN_PAYOUT_ROOT_3, "payout root");
    }

    // ============================================================ receipt verification

    function test_verifyAnchoredReceiptAcceptsEveryLeaf() public {
        Epoch memory e = _threeReceipts();
        for (uint256 i = 0; i < 3; i++) {
            _true(_verify(e, i), "an anchored receipt must verify");
        }
    }

    function test_verifyAcceptsASingleLeafAndOddTrees() public {
        for (uint256 n = 1; n <= 5; n++) {
            FlotillaSettlement.Receipt[] memory rs = new FlotillaSettlement.Receipt[](n);
            for (uint256 i = 0; i < n; i++) {
                rs[i] = _receipt(uint64(100 + n), uint8(i), provider);
            }
            Epoch memory e = _anchorReceipts(rs);
            for (uint256 i = 0; i < n; i++) {
                _true(_verify(e, i), "every size must verify");
            }
        }
    }

    function test_verifyRefusesHighS() public {
        Epoch memory e = _threeReceipts();
        FlotillaSettlement.Receipt memory r = e.receipts[0];
        bytes32 digest = _receiptDigest(r);
        (uint8 v, bytes32 rr, bytes32 ss) = vm.sign(_pkOf(r.provider), digest);
        bytes32 highS = bytes32(SECP256K1_N - uint256(ss));
        uint8 flipped = v == 27 ? 28 : 27;
        // The malleated signature still recovers the signer under raw ecrecover.
        _eq(ecrecover(digest, flipped, rr, highS), r.provider, "malleated signature recovers");
        bytes memory malleated = abi.encodePacked(rr, highS, flipped);
        bytes32[] memory proof = _proof(e.leaves, 0);
        bytes memory csig = _sign(PK_COORD, _counterDigest(r));
        vm.expectRevert(FlotillaSettlement.InvalidSignature.selector);
        s.verifyAnchoredReceipt(r, 0, proof, malleated, csig);

        bytes memory psig = _sign(_pkOf(r.provider), digest);
        (v, rr, ss) = vm.sign(PK_COORD, _counterDigest(r));
        bytes memory cMalleated = abi.encodePacked(rr, bytes32(SECP256K1_N - uint256(ss)), v == 27 ? 28 : 27);
        vm.expectRevert(FlotillaSettlement.InvalidSignature.selector);
        s.verifyAnchoredReceipt(r, 0, proof, psig, cMalleated);
    }

    function test_verifyRefusesMalformedSignatures() public {
        Epoch memory e = _threeReceipts();
        FlotillaSettlement.Receipt memory r = e.receipts[0];
        bytes32[] memory proof = _proof(e.leaves, 0);
        bytes memory good = _sign(_pkOf(r.provider), _receiptDigest(r));
        bytes memory csig = _sign(PK_COORD, _counterDigest(r));
        (bytes32 rr, bytes32 ss) = (bytes32(0), bytes32(0));
        assembly {
            rr := mload(add(good, 32))
            ss := mload(add(good, 64))
        }
        uint8 v = uint8(good[64]);

        bytes[6] memory bad = [
            abi.encodePacked(rr, ss),
            abi.encodePacked(rr, ss, v, uint8(0)),
            abi.encodePacked(rr, ss, uint8(v - 27)),
            abi.encodePacked(rr, ss, uint8(29)),
            abi.encodePacked(bytes32(0), ss, v),
            abi.encodePacked(rr, bytes32(0), v)
        ];
        for (uint256 i = 0; i < bad.length; i++) {
            vm.expectRevert(FlotillaSettlement.InvalidSignature.selector);
            s.verifyAnchoredReceipt(r, 0, proof, bad[i], csig);
        }
        // An r at or above the group order recovers no account.
        bytes memory noKey = abi.encodePacked(bytes32(SECP256K1_N), ss, v);
        vm.expectRevert(FlotillaSettlement.InvalidSignature.selector);
        s.verifyAnchoredReceipt(r, 0, proof, noKey, csig);
    }

    function test_verifyRefusesWrongSigners() public {
        Epoch memory e = _threeReceipts();
        FlotillaSettlement.Receipt memory r = e.receipts[0];
        bytes32[] memory proof = _proof(e.leaves, 0);
        bytes memory psig = _sign(_pkOf(r.provider), _receiptDigest(r));
        bytes memory csig = _sign(PK_COORD, _counterDigest(r));

        bytes memory otherP = _sign(PK_OTHER, _receiptDigest(r));
        vm.expectRevert(FlotillaSettlement.WrongProviderSigner.selector);
        s.verifyAnchoredReceipt(r, 0, proof, otherP, csig);

        bytes memory otherC = _sign(PK_OTHER, _counterDigest(r));
        vm.expectRevert(FlotillaSettlement.WrongCoordinatorSigner.selector);
        s.verifyAnchoredReceipt(r, 0, proof, psig, otherC);

        // A provider signature over the countersignature digest, and the reverse, are refused.
        bytes memory provOverCounter = _sign(_pkOf(r.provider), _counterDigest(r));
        vm.expectRevert(FlotillaSettlement.WrongProviderSigner.selector);
        s.verifyAnchoredReceipt(r, 0, proof, provOverCounter, csig);
        bytes memory coordOverReceipt = _sign(PK_COORD, _receiptDigest(r));
        vm.expectRevert(FlotillaSettlement.WrongCoordinatorSigner.selector);
        s.verifyAnchoredReceipt(r, 0, proof, psig, coordOverReceipt);

        // Swapped signatures are refused.
        vm.expectRevert(FlotillaSettlement.WrongProviderSigner.selector);
        s.verifyAnchoredReceipt(r, 0, proof, csig, psig);
    }

    function test_verifyRefusesASignatureFromAnotherChain() public {
        Epoch memory e = _threeReceipts();
        FlotillaSettlement.Receipt memory r = e.receipts[0];
        bytes32[] memory proof = _proof(e.leaves, 0);
        bytes memory psig = _sign(_pkOf(r.provider), _receiptDigest(r));
        bytes memory csig = _sign(PK_COORD, _counterDigest(r));
        vm.chainId(1);
        vm.expectRevert(FlotillaSettlement.WrongProviderSigner.selector);
        s.verifyAnchoredReceipt(r, 0, proof, psig, csig);
    }

    function test_verifyRefusesProviderEqualToCoordinator() public {
        FlotillaSettlement.Receipt[] memory rs = new FlotillaSettlement.Receipt[](1);
        rs[0] = _receipt(4, 1, coord);
        Epoch memory e = _anchorReceipts(rs);
        bytes32[] memory proof = _proof(e.leaves, 0);
        bytes memory psig = _sign(PK_COORD, _receiptDigest(rs[0]));
        bytes memory csig = _sign(PK_COORD, _counterDigest(rs[0]));
        vm.expectRevert(FlotillaSettlement.SameParty.selector);
        s.verifyAnchoredReceipt(rs[0], 0, proof, psig, csig);
    }

    function test_verifyRefusesCompletedBeforeStarted() public {
        FlotillaSettlement.Receipt[] memory rs = new FlotillaSettlement.Receipt[](2);
        rs[0] = _receipt(5, 1, provider);
        rs[0].completedAt = rs[0].startedAt - 1;
        rs[1] = _receipt(5, 2, provider);
        rs[1].completedAt = rs[1].startedAt;
        Epoch memory e = _anchorReceipts(rs);
        for (uint256 i = 0; i < 2; i++) {
            FlotillaSettlement.Receipt memory r = e.receipts[i];
            bytes32[] memory proof = _proof(e.leaves, i);
            bytes memory psig = _sign(PK_PROVIDER, _receiptDigest(r));
            bytes memory csig = _sign(PK_COORD, _counterDigest(r));
            if (r.completedAt < r.startedAt) {
                vm.expectRevert(FlotillaSettlement.CompletedBeforeStarted.selector);
                s.verifyAnchoredReceipt(r, i, proof, psig, csig);
            } else {
                _true(s.verifyAnchoredReceipt(r, i, proof, psig, csig), "an instant job is valid");
            }
        }
    }

    function test_verifyRefusesAnUnanchoredEpoch() public {
        Epoch memory e = _threeReceipts();
        FlotillaSettlement.Receipt memory r = e.receipts[0];
        r.epoch = 99;
        bytes32[] memory proof = _proof(e.leaves, 0);
        bytes memory psig = _sign(PK_PROVIDER, _receiptDigest(r));
        bytes memory csig = _sign(PK_COORD, _counterDigest(r));
        vm.expectRevert(FlotillaSettlement.NotAnchored.selector);
        s.verifyAnchoredReceipt(r, 0, proof, psig, csig);
    }

    function test_verifyUsesTheReceiptCoordinatorsAnchor() public {
        // Another account anchors the same root for the same epoch; the receipt names `coord`.
        FlotillaSettlement.Receipt[] memory rs = new FlotillaSettlement.Receipt[](1);
        rs[0] = _receipt(6, 1, provider);
        bytes32[] memory leaves = new bytes32[](1);
        leaves[0] = _receiptLeaf(_structHash(rs[0]));
        bytes32 otherRoot = _root(leaves);
        vm.prank(vm.addr(PK_OTHER));
        s.anchorEpoch(6, otherRoot, 1, "");
        bytes32[] memory proof = new bytes32[](0);
        bytes memory psig = _sign(PK_PROVIDER, _receiptDigest(rs[0]));
        bytes memory csig = _sign(PK_COORD, _counterDigest(rs[0]));
        vm.expectRevert(FlotillaSettlement.NotAnchored.selector);
        s.verifyAnchoredReceipt(rs[0], 0, proof, psig, csig);
    }

    function test_verifyRefusesBadProofs() public {
        Epoch memory e = _threeReceipts();
        FlotillaSettlement.Receipt memory r = e.receipts[0];
        bytes memory psig = _sign(_pkOf(r.provider), _receiptDigest(r));
        bytes memory csig = _sign(PK_COORD, _counterDigest(r));
        bytes32[] memory good = _proof(e.leaves, 0);

        vm.expectRevert(FlotillaSettlement.InvalidReceiptProof.selector);
        s.verifyAnchoredReceipt(r, 1, good, psig, csig);

        vm.expectRevert(FlotillaSettlement.InvalidReceiptProof.selector);
        s.verifyAnchoredReceipt(r, 3, good, psig, csig);

        bytes32[] memory long = new bytes32[](good.length + 1);
        for (uint256 i = 0; i < good.length; i++) {
            long[i] = good[i];
        }
        vm.expectRevert(FlotillaSettlement.InvalidReceiptProof.selector);
        s.verifyAnchoredReceipt(r, 0, long, psig, csig);

        bytes32[] memory short = new bytes32[](good.length - 1);
        for (uint256 i = 0; i < short.length; i++) {
            short[i] = good[i];
        }
        vm.expectRevert(FlotillaSettlement.InvalidReceiptProof.selector);
        s.verifyAnchoredReceipt(r, 0, short, psig, csig);

        bytes32[] memory changed = _proof(e.leaves, 0);
        changed[0] = bytes32(uint256(changed[0]) ^ 1);
        vm.expectRevert(FlotillaSettlement.InvalidReceiptProof.selector);
        s.verifyAnchoredReceipt(r, 0, changed, psig, csig);

        // A changed field moves the struct hash out of the tree.
        FlotillaSettlement.Receipt memory tampered = e.receipts[0];
        tampered.inputTokens += 1;
        bytes memory tpsig = _sign(_pkOf(r.provider), _receiptDigest(tampered));
        bytes memory tcsig = _sign(PK_COORD, _counterDigest(tampered));
        vm.expectRevert(FlotillaSettlement.InvalidReceiptProof.selector);
        s.verifyAnchoredReceipt(tampered, 0, good, tpsig, tcsig);
    }

    function test_verifyRefusesEveryReceiptOfAnEmptyEpoch() public {
        vm.prank(coord);
        s.anchorEpoch(8, GOLDEN_EMPTY_RECEIPT_ROOT, 0, "");
        FlotillaSettlement.Receipt memory r = _receipt(8, 1, provider);
        bytes32[] memory proof = new bytes32[](0);
        bytes memory psig = _sign(PK_PROVIDER, _receiptDigest(r));
        bytes memory csig = _sign(PK_COORD, _counterDigest(r));
        vm.expectRevert(FlotillaSettlement.InvalidReceiptProof.selector);
        s.verifyAnchoredReceipt(r, 0, proof, psig, csig);
    }

    // ============================================================ anchoring

    function test_anchorEpochStoresAndEmits() public {
        bytes32 root = keccak256("root");
        vm.expectEmit(true, true, false, true, address(s));
        emit EpochAnchored(coord, 1, root, 4, "ipfs://x");
        vm.prank(coord);
        s.anchorEpoch(1, root, 4, "ipfs://x");
        (bytes32 got, uint64 count, uint64 at) = s.anchorOf(coord, 1);
        _eq(got, root, "root");
        _eq(count, 4, "count");
        _eq(at, T0, "anchoredAt");
    }

    function test_anchorEpochIsIdempotentAndWriteOnce() public {
        bytes32 root = keccak256("root");
        vm.prank(coord);
        s.anchorEpoch(1, root, 4, "ipfs://x");
        vm.warp(T0 + 100);
        vm.prank(coord);
        s.anchorEpoch(1, root, 4, "ipfs://other-uri");
        (,, uint64 at) = s.anchorOf(coord, 1);
        _eq(at, T0, "a repeat leaves the anchor unchanged");

        vm.prank(coord);
        vm.expectRevert(FlotillaSettlement.AlreadyAnchored.selector);
        s.anchorEpoch(1, keccak256("other"), 4, "");
        vm.prank(coord);
        vm.expectRevert(FlotillaSettlement.AlreadyAnchored.selector);
        s.anchorEpoch(1, root, 5, "");
    }

    function test_anchorsArePerAnchorer() public {
        vm.prank(coord);
        s.anchorEpoch(1, keccak256("a"), 1, "");
        address other = vm.addr(PK_OTHER);
        vm.prank(other);
        s.anchorEpoch(1, keccak256("b"), 2, "");
        (bytes32 ra,,) = s.anchorOf(coord, 1);
        (bytes32 rb,,) = s.anchorOf(other, 1);
        _eq(ra, keccak256("a"), "coord anchor");
        _eq(rb, keccak256("b"), "other anchor");
    }

    function test_anchorOfRevertsWhenUnanchored() public {
        vm.expectRevert(FlotillaSettlement.NotAnchored.selector);
        s.anchorOf(coord, 1);
    }

    function test_anchorEpochRefusesBadShapes() public {
        vm.startPrank(coord);
        vm.expectRevert(FlotillaSettlement.InvalidReceiptRoot.selector);
        s.anchorEpoch(1, keccak256("x"), 0, "");
        vm.expectRevert(FlotillaSettlement.InvalidReceiptRoot.selector);
        s.anchorEpoch(1, GOLDEN_EMPTY_RECEIPT_ROOT, 1, "");
        vm.expectRevert(FlotillaSettlement.InvalidReceiptRoot.selector);
        s.anchorEpoch(1, bytes32(0), 1, "");
        vm.expectRevert(FlotillaSettlement.InvalidReceiptRoot.selector);
        s.anchorEpoch(1, keccak256("x"), uint64((1 << 32) + 1), "");
        s.anchorEpoch(2, keccak256("x"), uint64(1 << 32), "");
        s.anchorEpoch(3, GOLDEN_EMPTY_RECEIPT_ROOT, 0, "");

        bytes memory longUri = new bytes(513);
        vm.expectRevert(FlotillaSettlement.UriTooLong.selector);
        s.anchorEpoch(4, keccak256("x"), 1, string(longUri));
        s.anchorEpoch(4, keccak256("x"), 1, string(new bytes(512)));
        vm.stopPrank();
    }

    // ============================================================ payout posting

    struct Payout {
        bytes32[] leaves;
        address[] accounts;
        uint256[] amounts;
        bytes32 root;
        uint256 total;
    }

    /// @dev Accounts must be given in ascending order.
    function _payout(address[] memory accounts, uint256[] memory amounts) internal pure returns (Payout memory p) {
        p.accounts = accounts;
        p.amounts = amounts;
        p.leaves = new bytes32[](accounts.length);
        for (uint256 i = 0; i < accounts.length; i++) {
            if (i > 0 && accounts[i - 1] >= accounts[i]) revert("accounts must ascend");
            p.leaves[i] = _payoutLeaf(accounts[i], amounts[i]);
            p.total += amounts[i];
        }
        p.root = accounts.length == 0 ? GOLDEN_EMPTY_PAYOUT_ROOT : _root(p.leaves);
    }

    function _two(address a, uint256 x, address b, uint256 y) internal pure returns (Payout memory) {
        address[] memory accs = new address[](2);
        uint256[] memory amts = new uint256[](2);
        (accs[0], accs[1], amts[0], amts[1]) = (a, b, x, y);
        return _payout(accs, amts);
    }

    function _three(uint256 x, uint256 y, uint256 z) internal pure returns (Payout memory) {
        address[] memory accs = new address[](3);
        uint256[] memory amts = new uint256[](3);
        (accs[0], accs[1], accs[2], amts[0], amts[1], amts[2]) = (A, B, C, x, y, z);
        return _payout(accs, amts);
    }

    function _anchor(uint64 epoch) internal {
        vm.prank(coord);
        s.anchorEpoch(epoch, keccak256(abi.encodePacked("epoch", epoch)), 1, "");
    }

    function _post(uint64 epoch, Payout memory p) internal {
        vm.prank(coord);
        s.postPayoutRoot(epoch, p.root, uint64(p.leaves.length), p.total);
    }

    function _claim(Payout memory p, uint256 i) internal {
        bytes32[] memory proof = _proof(p.leaves, i);
        s.claim(i, p.accounts[i], p.amounts[i], proof);
    }

    function test_postPayoutRootStoresPendingAndEmits() public {
        _anchor(0);
        Payout memory p = _three(100, 250, 500);
        _eq(p.root, GOLDEN_PAYOUT_ROOT_3, "fixture root");
        usdc.mint(address(s), 850);
        vm.expectEmit(true, true, false, true, address(s));
        emit PayoutRootPosted(coord, 0, p.root, 3, 850, 850, T0 + 24 hours);
        _post(0, p);
        (
            bool exists,
            uint64 epoch,
            bytes32 root,
            uint64 leafCount,
            uint256 total,
            uint256 delta,
            uint64 postedAt,
            uint64 claimableAt,
            uint64 pausedAtPost
        ) = s.pendingRoot();
        _true(exists, "exists");
        _eq(epoch, 0, "epoch");
        _eq(root, p.root, "root");
        _eq(leafCount, 3, "leafCount");
        _eq(total, 850, "total");
        _eq(delta, 850, "delta");
        _eq(postedAt, T0, "postedAt");
        _eq(claimableAt, T0 + 24 hours, "claimableAt");
        _eq(pausedAtPost, 0, "pausedAtPost");
        _eq(s.effectiveClaimableAt(), T0 + 24 hours, "effectiveClaimableAt");
        _eq(s.postedInDay(T0 / 1 days), 850, "postedInDay");
    }

    function test_postPayoutRootGuards() public {
        Payout memory p = _three(100, 250, 500);
        vm.expectRevert(FlotillaSettlement.NotCoordinator.selector);
        s.postPayoutRoot(0, p.root, 3, 850);

        vm.prank(coord);
        vm.expectRevert(FlotillaSettlement.EpochNotAnchored.selector);
        s.postPayoutRoot(0, p.root, 3, 850);

        // An anchor written by another account does not count.
        vm.prank(vm.addr(PK_OTHER));
        s.anchorEpoch(0, keccak256("x"), 1, "");
        vm.prank(coord);
        vm.expectRevert(FlotillaSettlement.EpochNotAnchored.selector);
        s.postPayoutRoot(0, p.root, 3, 850);

        _anchor(0);
        usdc.mint(address(s), 849);
        vm.prank(coord);
        vm.expectRevert(FlotillaSettlement.Underfunded.selector);
        s.postPayoutRoot(0, p.root, 3, 850);

        usdc.mint(address(s), 1);
        _post(0, p);
        vm.prank(coord);
        vm.expectRevert(FlotillaSettlement.PendingRootExists.selector);
        s.postPayoutRoot(0, p.root, 3, 850);
    }

    function test_postPayoutRootRefusesBadShapes() public {
        _anchor(0);
        usdc.mint(address(s), 1000);
        bytes32 root = keccak256("r");
        vm.startPrank(coord);
        vm.expectRevert(FlotillaSettlement.InvalidPayoutRoot.selector);
        s.postPayoutRoot(0, root, 0, 0);
        vm.expectRevert(FlotillaSettlement.InvalidPayoutRoot.selector);
        s.postPayoutRoot(0, GOLDEN_EMPTY_PAYOUT_ROOT, 1, 10);
        vm.expectRevert(FlotillaSettlement.InvalidPayoutRoot.selector);
        s.postPayoutRoot(0, GOLDEN_EMPTY_PAYOUT_ROOT, 0, 10);
        vm.expectRevert(FlotillaSettlement.InvalidPayoutRoot.selector);
        s.postPayoutRoot(0, bytes32(0), 1, 10);
        vm.expectRevert(FlotillaSettlement.InvalidPayoutRoot.selector);
        s.postPayoutRoot(0, root, uint64((1 << 32) + 1), 10);
        s.postPayoutRoot(0, GOLDEN_EMPTY_PAYOUT_ROOT, 0, 0);
        vm.stopPrank();
    }

    function test_postPayoutRootIsCumulativeAndMonotonic() public {
        usdc.mint(address(s), 10_000);
        _anchor(0);
        _anchor(1);
        _anchor(2);
        _post(1, _three(100, 250, 500));
        vm.warp(T0 + 24 hours);
        s.activatePendingRoot();
        _eq(s.activeEpoch(), 1, "active epoch");
        _eq(s.activeTotal(), 850, "active total");

        Payout memory older = _three(200, 250, 500);
        vm.prank(coord);
        vm.expectRevert(FlotillaSettlement.EpochNotMonotonic.selector);
        s.postPayoutRoot(0, older.root, 3, older.total);
        vm.prank(coord);
        vm.expectRevert(FlotillaSettlement.EpochNotMonotonic.selector);
        s.postPayoutRoot(1, older.root, 3, older.total);

        Payout memory lower = _three(100, 250, 499);
        vm.prank(coord);
        vm.expectRevert(FlotillaSettlement.TotalDecreased.selector);
        s.postPayoutRoot(2, lower.root, 3, lower.total);

        Payout memory next = _three(300, 250, 500);
        _post(2, next);
        (,,,,, uint256 delta,,,) = s.pendingRoot();
        _eq(delta, 200, "delta is the cumulative increase");
    }

    function test_postPayoutRootAutoActivatesAMaturedRoot() public {
        usdc.mint(address(s), 10_000);
        _anchor(0);
        _anchor(1);
        Payout memory p0 = _three(100, 250, 500);
        _post(0, p0);
        vm.warp(T0 + 24 hours);
        Payout memory p1 = _three(300, 250, 500);
        vm.expectEmit(true, false, false, true, address(s));
        emit PayoutRootActivated(0, p0.root, 3, 850);
        _post(1, p1);
        _true(s.hasActiveRoot(), "active");
        _eq(s.activeRoot(), p0.root, "active root");
        (, uint64 epoch,,,,,,,) = s.pendingRoot();
        _eq(epoch, 1, "the new root is pending");
    }

    function test_dailyCapLimitsDeltasPerDay() public {
        vm.prank(GUARDIAN);
        s.setDailyCap(1000);
        usdc.mint(address(s), 10_000);
        _anchor(0);
        _anchor(1);
        _anchor(2);

        Payout memory over = _two(A, 600, B, 401);
        vm.prank(coord);
        vm.expectRevert(FlotillaSettlement.CapExceeded.selector);
        s.postPayoutRoot(0, over.root, 2, over.total);

        Payout memory p0 = _two(A, 600, B, 400);
        _post(0, p0);
        _eq(s.postedInDay(T0 / 1 days), 1000, "the cap is used");

        // The next day starts a fresh budget.
        vm.warp(T0 + 24 hours);
        Payout memory p1 = _two(A, 1100, B, 900);
        _post(1, p1);
        uint256 day1 = (T0 + 24 hours) / 1 days;
        _eq(s.postedInDay(day1), 1000, "day one budget");

        // The delta is measured from the root this post activates.
        vm.warp(T0 + 48 hours);
        Payout memory p2 = _two(A, 2200, B, 900);
        vm.prank(coord);
        vm.expectRevert(FlotillaSettlement.CapExceeded.selector);
        s.postPayoutRoot(2, p2.root, 2, p2.total);
        _eq(s.activeEpoch(), 0, "the reverted post also undid its activation");
        Payout memory fits = _two(A, 2100, B, 900);
        _post(2, fits);
        _eq(s.activeEpoch(), 1, "the matured root is active");
    }

    function test_activatePendingRootGuards() public {
        vm.expectRevert(FlotillaSettlement.NoPendingRoot.selector);
        s.activatePendingRoot();
        vm.expectRevert(FlotillaSettlement.NoPendingRoot.selector);
        s.effectiveClaimableAt();

        usdc.mint(address(s), 850);
        _anchor(0);
        _post(0, _three(100, 250, 500));
        vm.warp(T0 + 24 hours - 1);
        vm.expectRevert(FlotillaSettlement.NotYetClaimable.selector);
        s.activatePendingRoot();
        vm.warp(T0 + 24 hours);
        s.activatePendingRoot();
        _true(s.hasActiveRoot(), "active");
        _eq(s.activeLeafCount(), 3, "leaf count");
        (bool exists,,,,,,,,) = s.pendingRoot();
        _true(!exists, "the pending root is cleared");
    }

    // ============================================================ pause and veto

    function test_pauseFreezesTheVetoClock() public {
        usdc.mint(address(s), 850);
        _anchor(0);
        _post(0, _three(100, 250, 500));

        vm.warp(T0 + 10 hours);
        vm.prank(GUARDIAN);
        s.pause();
        vm.warp(T0 + 40 hours);
        _eq(s.pausedNow(), 30 hours, "paused seconds");
        _eq(s.effectiveClaimableAt(), T0 + 54 hours, "the clock is frozen while paused");

        vm.expectRevert(FlotillaSettlement.IsPaused.selector);
        s.activatePendingRoot();

        vm.warp(T0 + 50 hours);
        vm.prank(GUARDIAN);
        s.unpause();
        _eq(s.pausedNow(), 40 hours, "accumulated pause");
        _eq(s.effectiveClaimableAt(), T0 + 64 hours, "fourteen unpaused hours remain");

        vm.warp(T0 + 64 hours - 1);
        vm.expectRevert(FlotillaSettlement.NotYetClaimable.selector);
        s.activatePendingRoot();
        vm.warp(T0 + 64 hours);
        s.activatePendingRoot();
    }

    function test_pausedAtPostCountsEarlierPauses() public {
        vm.prank(GUARDIAN);
        s.pause();
        vm.warp(T0 + 5 hours);
        vm.prank(GUARDIAN);
        s.unpause();
        usdc.mint(address(s), 850);
        _anchor(0);
        _post(0, _three(100, 250, 500));
        (,,,,,,,, uint64 pausedAtPost) = s.pendingRoot();
        _eq(pausedAtPost, 5 hours, "pausedAtPost");
        _eq(s.effectiveClaimableAt(), T0 + 29 hours, "an earlier pause does not delay a later root");
    }

    function test_vetoWorksWhilePaused() public {
        usdc.mint(address(s), 850);
        _anchor(0);
        Payout memory p = _three(100, 250, 500);
        _post(0, p);

        vm.warp(T0 + 23 hours);
        vm.prank(GUARDIAN);
        s.pause();
        // Past the nominal 24 hours, but the paused clock keeps the window open.
        vm.warp(T0 + 30 hours);
        vm.expectEmit(true, false, false, true, address(s));
        emit PayoutRootVetoed(0, p.root, 850);
        vm.prank(GUARDIAN);
        s.vetoPendingRoot();
        (bool exists,,,,,,,,) = s.pendingRoot();
        _true(!exists, "vetoed");
        _eq(s.postedInDay(T0 / 1 days), 0, "the cap is refunded to the posting day");
        _true(!s.hasActiveRoot(), "nothing activated");
    }

    function test_vetoRefundsTheDailyCap() public {
        vm.prank(GUARDIAN);
        s.setDailyCap(850);
        usdc.mint(address(s), 850);
        _anchor(0);
        Payout memory p = _three(100, 250, 500);
        _post(0, p);
        _eq(s.postedInDay(T0 / 1 days), 850, "the cap is used");

        vm.warp(T0 + 10 minutes);
        vm.prank(GUARDIAN);
        s.vetoPendingRoot();
        _eq(s.postedInDay(T0 / 1 days), 0, "the cap is refunded");

        // The same day, the coordinator may post the same epoch again at the full cap.
        _post(0, p);
        _eq(s.postedInDay(T0 / 1 days), 850, "the cap is used again");
    }

    function test_vetoRefusedOnceTheWindowCloses() public {
        vm.prank(GUARDIAN);
        vm.expectRevert(FlotillaSettlement.NoPendingRoot.selector);
        s.vetoPendingRoot();

        usdc.mint(address(s), 850);
        _anchor(0);
        _post(0, _three(100, 250, 500));
        vm.expectRevert(FlotillaSettlement.NotGuardian.selector);
        s.vetoPendingRoot();

        vm.warp(T0 + 24 hours);
        vm.prank(GUARDIAN);
        vm.expectRevert(FlotillaSettlement.VetoWindowClosed.selector);
        s.vetoPendingRoot();

        // Pausing after the window closes does not reopen it.
        vm.prank(GUARDIAN);
        s.pause();
        vm.warp(T0 + 30 hours);
        vm.prank(GUARDIAN);
        vm.expectRevert(FlotillaSettlement.VetoWindowClosed.selector);
        s.vetoPendingRoot();
    }

    function test_pauseControls() public {
        vm.expectRevert(FlotillaSettlement.NotGuardian.selector);
        s.pause();
        vm.prank(GUARDIAN);
        vm.expectRevert(FlotillaSettlement.NotPaused.selector);
        s.unpause();
        vm.prank(GUARDIAN);
        s.pause();
        _true(s.paused(), "paused");
        _eq(s.pausedAt(), T0, "pausedAt");
        vm.prank(GUARDIAN);
        vm.expectRevert(FlotillaSettlement.IsPaused.selector);
        s.pause();
        vm.expectRevert(FlotillaSettlement.NotGuardian.selector);
        s.unpause();

        _anchor(0);
        Payout memory p = _three(100, 250, 500);
        vm.prank(coord);
        vm.expectRevert(FlotillaSettlement.IsPaused.selector);
        s.postPayoutRoot(0, p.root, 3, 850);
        vm.expectRevert(FlotillaSettlement.IsPaused.selector);
        s.claim(0, A, 100, new bytes32[](0));
    }

    // ============================================================ claims

    function _activeThree() internal returns (Payout memory p) {
        usdc.mint(address(s), 850);
        _anchor(0);
        p = _three(100, 250, 500);
        _post(0, p);
        vm.warp(T0 + 24 hours);
    }

    function test_claimPaysAndAutoActivates() public {
        Payout memory p = _activeThree();
        _true(!s.hasActiveRoot(), "not yet active");
        vm.expectEmit(true, false, false, true, address(s));
        emit Claimed(B, 250, 250);
        _claim(p, 1);
        _true(s.hasActiveRoot(), "the claim activated the matured root");
        _eq(usdc.balanceOf(B), 250, "B paid");
        _eq(s.claimed(B), 250, "claimed");
        _eq(s.totalClaimed(), 250, "totalClaimed");
        _eq(usdc.balanceOf(address(s)), 600, "contract balance");
    }

    function test_cumulativeClaimsAcrossEpochsPayTheDelta() public {
        usdc.mint(address(s), 2_000);
        _anchor(0);
        _anchor(1);
        Payout memory p0 = _two(A, 100, B, 250);
        _post(0, p0);
        vm.warp(T0 + 24 hours);
        _claim(p0, 0);
        _eq(usdc.balanceOf(A), 100, "A epoch 0");

        bytes32[] memory a0 = _proof(p0.leaves, 0);
        vm.expectRevert(FlotillaSettlement.NothingToClaim.selector);
        s.claim(0, A, 100, a0);

        Payout memory p1 = _three(300, 250, 500);
        _post(1, p1);
        // Until the new root activates, the old root still serves claims.
        _claim(p0, 1);
        _eq(usdc.balanceOf(B), 250, "B epoch 0");

        vm.warp(T0 + 48 hours);
        _claim(p1, 0);
        _eq(usdc.balanceOf(A), 300, "A is paid only the 200 delta");
        _eq(s.claimed(A), 300, "A cumulative");
        bytes32[] memory b1 = _proof(p1.leaves, 1);
        vm.expectRevert(FlotillaSettlement.NothingToClaim.selector);
        s.claim(1, B, 250, b1);
        _claim(p1, 2);
        _eq(usdc.balanceOf(C), 500, "C");
        _eq(s.totalClaimed(), 1050, "totalClaimed equals the active total");
        _eq(s.activeTotal(), 1050, "active total");

        bytes32[] memory a1 = _proof(p1.leaves, 0);
        vm.expectRevert(FlotillaSettlement.NothingToClaim.selector);
        s.claim(0, A, 300, a1);
        // An old leaf does not verify against the new root.
        vm.expectRevert(FlotillaSettlement.InvalidProof.selector);
        s.claim(0, A, 100, a0);
    }

    function test_claimByAThirdPartyPaysTheAccount() public {
        Payout memory p = _activeThree();
        bytes32[] memory proof = _proof(p.leaves, 2);
        vm.prank(address(0xBEEF));
        s.claim(2, C, 500, proof);
        _eq(usdc.balanceOf(C), 500, "C paid");
        _eq(usdc.balanceOf(address(0xBEEF)), 0, "the caller is not paid");
    }

    function test_claimRefusesBadProofs() public {
        Payout memory p = _activeThree();
        bytes32[] memory proof = _proof(p.leaves, 1);
        vm.expectRevert(FlotillaSettlement.InvalidProof.selector);
        s.claim(1, B, 251, proof);
        vm.expectRevert(FlotillaSettlement.InvalidProof.selector);
        s.claim(1, A, 250, proof);
        vm.expectRevert(FlotillaSettlement.InvalidProof.selector);
        s.claim(0, B, 250, proof);
        vm.expectRevert(FlotillaSettlement.InvalidProof.selector);
        s.claim(3, B, 250, proof);
        bytes32[] memory long = new bytes32[](proof.length + 1);
        for (uint256 i = 0; i < proof.length; i++) {
            long[i] = proof[i];
        }
        vm.expectRevert(FlotillaSettlement.InvalidProof.selector);
        s.claim(1, B, 250, long);
        // A zero amount is never a leaf.
        bytes32[] memory a = _proof(p.leaves, 0);
        vm.expectRevert(FlotillaSettlement.InvalidProof.selector);
        s.claim(0, A, 0, a);
    }

    function test_claimNeedsAnActiveNonEmptyRoot() public {
        vm.expectRevert(FlotillaSettlement.NoActiveRoot.selector);
        s.claim(0, A, 100, new bytes32[](0));

        _anchor(0);
        vm.prank(coord);
        s.postPayoutRoot(0, GOLDEN_EMPTY_PAYOUT_ROOT, 0, 0);
        vm.warp(T0 + 24 hours);
        s.activatePendingRoot();
        _true(s.hasActiveRoot(), "the empty root is active");
        _eq(s.activeLeafCount(), 0, "no leaves");
        vm.expectRevert(FlotillaSettlement.NoActiveRoot.selector);
        s.claim(0, A, 100, new bytes32[](0));
    }

    function test_claimRefusesMoreThanTheActiveTotal() public {
        // A root whose leaves sum above its posted total.
        usdc.mint(address(s), 10_000);
        _anchor(0);
        Payout memory p = _two(A, 100, B, 100);
        vm.prank(coord);
        s.postPayoutRoot(0, p.root, 2, 150);
        vm.warp(T0 + 24 hours);
        _claim(p, 0);
        bytes32[] memory b = _proof(p.leaves, 1);
        vm.expectRevert(FlotillaSettlement.ExceedsActiveTotal.selector);
        s.claim(1, B, 100, b);
        _eq(s.totalClaimed(), 100, "totalClaimed");
    }

    function test_claimRefusesReentry() public {
        ReentrantUSDC token = new ReentrantUSDC();
        FlotillaSettlement rs = new FlotillaSettlement(address(token), coord, GUARDIAN, CAP);
        token.mint(address(rs), 850);
        vm.prank(coord);
        rs.anchorEpoch(0, keccak256("e"), 1, "");
        Payout memory p = _three(100, 250, 500);
        vm.prank(coord);
        rs.postPayoutRoot(0, p.root, 3, 850);
        vm.warp(T0 + 24 hours);

        token.arm(address(rs), 1, B, 250, _proof(p.leaves, 1));
        rs.claim(0, A, 100, _proof(p.leaves, 0));

        _true(token.attempted(), "the token reentered");
        _true(!token.innerSucceeded(), "the reentrant claim must fail");
        _eq(
            keccak256(token.innerRevertData()),
            keccak256(abi.encodeWithSelector(FlotillaSettlement.Reentrancy.selector)),
            "the reentrant claim fails on the guard"
        );
        _eq(token.balanceOf(A), 100, "A paid once");
        _eq(token.balanceOf(B), 0, "B not paid");
        _eq(rs.claimed(B), 0, "B not marked claimed");
        _eq(rs.totalClaimed(), 100, "totalClaimed");
    }

    function test_claimRefusesAFailedTransfer() public {
        Payout memory p = _activeThree();
        bytes32[] memory proof = _proof(p.leaves, 0);

        usdc.setReturnFalse(true);
        vm.expectRevert(FlotillaSettlement.TransferFailed.selector);
        s.claim(0, A, 100, proof);
        usdc.setReturnFalse(false);

        usdc.setRevert(true);
        vm.expectRevert(FlotillaSettlement.TransferFailed.selector);
        s.claim(0, A, 100, proof);
        usdc.setRevert(false);

        _eq(s.claimed(A), 0, "a failed transfer changes nothing");
        _eq(s.totalClaimed(), 0, "totalClaimed unchanged");

        usdc.setEmptyReturn(true);
        s.claim(0, A, 100, proof);
        _eq(usdc.balanceOf(A), 100, "an empty return is accepted");
        _eq(s.claimed(A), 100, "claimed");
    }

    // ============================================================ surplus

    function test_sweepSurplusProtectsCommittedFunds() public {
        usdc.mint(address(s), 1_000);
        _eq(s.surplus(), 1_000, "no commitment");
        _anchor(0);
        Payout memory p = _three(100, 250, 500);
        _post(0, p);
        _eq(s.surplus(), 150, "the pending root is committed");

        vm.prank(GUARDIAN);
        vm.expectRevert(FlotillaSettlement.ExceedsSurplus.selector);
        s.sweepSurplus(address(0xD00D), 151);
        vm.prank(GUARDIAN);
        vm.expectRevert(FlotillaSettlement.ZeroAddress.selector);
        s.sweepSurplus(address(0), 1);
        vm.expectRevert(FlotillaSettlement.NotGuardian.selector);
        s.sweepSurplus(address(0xD00D), 1);

        vm.prank(GUARDIAN);
        s.sweepSurplus(address(0xD00D), 150);
        _eq(usdc.balanceOf(address(0xD00D)), 150, "swept");
        _eq(s.surplus(), 0, "no surplus left");

        vm.warp(T0 + 24 hours);
        _claim(p, 2);
        _eq(s.surplus(), 0, "claims do not create surplus");
        _claim(p, 0);
        _claim(p, 1);
        _eq(usdc.balanceOf(address(s)), 0, "every committed unit was paid");
    }

    function test_sweepSurplusHandlesAVetoedRoot() public {
        usdc.mint(address(s), 1_000);
        _anchor(0);
        _post(0, _three(100, 250, 500));
        vm.prank(GUARDIAN);
        s.vetoPendingRoot();
        _eq(s.surplus(), 1_000, "a vetoed root commits nothing");
    }

    function test_sweepSurplusRefusesAFailedTransfer() public {
        usdc.mint(address(s), 10);
        usdc.setReturnFalse(true);
        vm.prank(GUARDIAN);
        vm.expectRevert(FlotillaSettlement.TransferFailed.selector);
        s.sweepSurplus(address(0xD00D), 10);
    }

    // ============================================================ roles

    function test_constructorRefusesZeroAddresses() public {
        vm.expectRevert(FlotillaSettlement.ZeroAddress.selector);
        new FlotillaSettlement(address(0), coord, GUARDIAN, CAP);
        vm.expectRevert(FlotillaSettlement.ZeroAddress.selector);
        new FlotillaSettlement(address(usdc), address(0), GUARDIAN, CAP);
        vm.expectRevert(FlotillaSettlement.ZeroAddress.selector);
        new FlotillaSettlement(address(usdc), coord, address(0), CAP);
        _eq(s.USDC(), address(usdc), "usdc");
        _eq(s.coordinator(), coord, "coordinator");
        _eq(s.guardian(), GUARDIAN, "guardian");
        _eq(s.dailyCap(), CAP, "cap");
    }

    function test_guardianHandoverIsTwoStep() public {
        address next = address(0x7E57);
        vm.expectRevert(FlotillaSettlement.NotGuardian.selector);
        s.transferGuardian(next);

        vm.prank(GUARDIAN);
        s.transferGuardian(next);
        _eq(s.pendingGuardian(), next, "pending");
        _eq(s.guardian(), GUARDIAN, "the old guardian keeps control until acceptance");

        vm.expectRevert(FlotillaSettlement.NotPendingGuardian.selector);
        s.acceptGuardian();

        vm.prank(next);
        s.acceptGuardian();
        _eq(s.guardian(), next, "new guardian");
        _eq(s.pendingGuardian(), address(0), "pending cleared");

        vm.prank(GUARDIAN);
        vm.expectRevert(FlotillaSettlement.NotGuardian.selector);
        s.pause();
        vm.prank(next);
        s.pause();
        _true(s.paused(), "the new guardian controls pause");
    }

    function test_guardianHandoverCanBeCancelled() public {
        address next = address(0x7E57);
        vm.prank(GUARDIAN);
        s.transferGuardian(next);
        vm.prank(GUARDIAN);
        s.transferGuardian(address(0));
        vm.prank(next);
        vm.expectRevert(FlotillaSettlement.NotPendingGuardian.selector);
        s.acceptGuardian();
        vm.prank(address(0));
        vm.expectRevert(FlotillaSettlement.NotPendingGuardian.selector);
        s.acceptGuardian();
    }

    function test_setCoordinatorAndDailyCap() public {
        vm.expectRevert(FlotillaSettlement.NotGuardian.selector);
        s.setCoordinator(address(1));
        vm.prank(GUARDIAN);
        vm.expectRevert(FlotillaSettlement.ZeroAddress.selector);
        s.setCoordinator(address(0));
        vm.expectRevert(FlotillaSettlement.NotGuardian.selector);
        s.setDailyCap(1);

        address next = vm.addr(PK_OTHER);
        vm.prank(GUARDIAN);
        s.setCoordinator(next);
        _eq(s.coordinator(), next, "coordinator");
        vm.prank(GUARDIAN);
        s.setDailyCap(7);
        _eq(s.dailyCap(), 7, "cap");

        // The new coordinator posts against its own anchors only.
        _anchor(0);
        usdc.mint(address(s), 7);
        Payout memory p = _two(A, 3, B, 4);
        vm.prank(next);
        vm.expectRevert(FlotillaSettlement.EpochNotAnchored.selector);
        s.postPayoutRoot(0, p.root, 2, 7);
        vm.prank(next);
        s.anchorEpoch(0, keccak256("n"), 1, "");
        vm.prank(next);
        s.postPayoutRoot(0, p.root, 2, 7);
        vm.prank(coord);
        vm.expectRevert(FlotillaSettlement.NotCoordinator.selector);
        s.postPayoutRoot(1, p.root, 2, 7);
    }
}
