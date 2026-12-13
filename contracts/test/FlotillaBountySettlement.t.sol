// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.20;

import {FlotillaSettlement as Inference} from "../src/FlotillaSettlement.sol";
import {FlotillaBountySettlement as Vault} from "../src/FlotillaBountySettlement.sol";
import {MockUSDC} from "./mocks/MockUSDC.sol";
import {Vm} from "./FlotillaSettlement.t.sol";

contract FundingToken is MockUSDC {
    bool public reenter;

    function enableCallback() external {
        reenter = true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        if (reenter) Vault(to).fundCampaign(bytes32(uint256(9)), 1);
        if (returnFalse) return false;
        _move(from, to, amount);
        if (emptyReturn) assembly { return(0, 0) }
        return true;
    }
}

contract FlotillaBountySettlementTest {
    Vm constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    bytes32 constant A_ID = 0x0202020202020202020202020202020202020202020202020202020202020202;
    bytes32 constant B_ID = 0x0303030303030303030303030303030303030303030303030303030303030303;
    bytes32 constant A = A_ID;
    bytes32 constant B = B_ID;
    address constant SPONSOR = 0x2222222222222222222222222222222222222222;
    address constant OTHER = 0x4444444444444444444444444444444444444444;
    bytes32 campaignA;
    bytes32 campaignB;
    FundingToken token;
    Vault vault;
    address coord;
    address contributor;
    event CampaignFunded(
        bytes32 indexed campaignHash, address indexed sponsor, uint256 amount, uint256 cumulativeFunded
    );

    function setUp() public {
        vm.warp(1000);
        coord = vm.addr(2);
        contributor = vm.addr(1);
        token = new FundingToken();
        vault = new Vault(address(token), coord, address(this), 1000);
        token.mint(SPONSOR, 500);
        token.mint(OTHER, 500);
        vm.prank(SPONSOR);
        campaignA = vault.fundCampaign(A_ID, 100);
        require(campaignA == keccak256(abi.encode(SPONSOR, A_ID)));
        campaignB = keccak256(abi.encode(OTHER, B_ID));
    }

    function testSponsorPinnedAndTopUps() public {
        vm.expectEmit(true, true, false, true, address(vault));
        emit CampaignFunded(campaignA, SPONSOR, 15, 115);
        vm.prank(SPONSOR);
        bytes32 returnedHash = vault.fundCampaign(A_ID, 15);
        require(returnedHash == campaignA);
        require(vault.campaignSponsor(campaignA) == SPONSOR && vault.campaignFunded(campaignA) == 115);
        require(vault.totalCampaignFunded() == 115 && token.balanceOf(address(vault)) == 115);
    }

    function testDifferentCallerCannotFrontRunSponsorCampaignHash() public {
        bytes32 idHash = keccak256("demo");
        vm.prank(OTHER);
        bytes32 attackerCampaign = vault.fundCampaign(idHash, 1);
        vm.prank(SPONSOR);
        bytes32 sponsorCampaign = vault.fundCampaign(idHash, 100);
        require(attackerCampaign != sponsorCampaign);
        require(vault.campaignSponsor(attackerCampaign) == OTHER && vault.campaignFunded(attackerCampaign) == 1);
        require(vault.campaignSponsor(sponsorCampaign) == SPONSOR && vault.campaignFunded(sponsorCampaign) == 100);
    }

    function testFundingGuards() public {
        vm.expectRevert(Vault.InvalidCampaign.selector);
        vault.fundCampaign(0, 1);
        vm.expectRevert(Vault.InvalidAmount.selector);
        vault.fundCampaign(B, 0);
        vault.pause();
        vm.expectRevert(Inference.IsPaused.selector);
        vault.fundCampaign(B, 1);
    }

    function testRejectedDepositRollsBackPinAndCounters() public {
        token.setReturnFalse(true);
        vm.prank(OTHER);
        vm.expectRevert(Inference.TransferFailed.selector);
        vault.fundCampaign(B_ID, 1);
        require(vault.campaignSponsor(campaignB) == address(0) && vault.totalCampaignFunded() == 100);
        token.setReturnFalse(false);
        token.setEmptyReturn(true);
        vm.prank(OTHER);
        bytes32 h = vault.fundCampaign(B_ID, 1);
        require(h == campaignB && vault.campaignSponsor(campaignB) == OTHER && vault.campaignFunded(campaignB) == 1);
    }

    function testReentrantDepositReverts() public {
        token.enableCallback();
        vm.prank(OTHER);
        vm.expectRevert(Inference.TransferFailed.selector);
        vault.fundCampaign(B_ID, 10);
        require(vault.campaignSponsor(campaignB) == address(0));
    }

    function post(uint256 amount) internal {
        bytes32 root = sha256(abi.encodePacked(bytes1(0x05), contributor, amount));
        vm.startPrank(coord);
        vault.anchorEpoch(7, vault.EMPTY_RECEIPT_ROOT(), 0, "");
        vault.postPayoutRoot(7, root, 1, amount);
        vm.stopPrank();
    }

    function noSweep() internal {
        require(vault.surplus() == 0);
        vm.expectRevert(Inference.ExceedsSurplus.selector);
        vault.sweepSurplus(OTHER, 1);
    }

    function testCampaignsStayReservedThroughSponsoredClaim() public {
        vm.prank(OTHER);
        vault.fundCampaign(B, 200);
        noSweep();
        post(80);
        noSweep();
        token.mint(address(vault), 7);
        require(vault.surplus() == 7);
        vault.sweepSurplus(OTHER, 7);
        vm.warp(block.timestamp + 24 hours);
        vm.prank(address(123));
        vault.claim(0, contributor, 80, new bytes32[](0));
        require(token.balanceOf(contributor) == 80 && token.balanceOf(address(123)) == 0);
        require(token.balanceOf(address(vault)) == 220);
        noSweep();
    }

    function testLargerCommitmentAndSaturation() public {
        token.mint(address(vault), 20);
        post(120);
        noSweep();
        vm.warp(block.timestamp + 24 hours);
        vault.claim(0, contributor, 120, new bytes32[](0));
        noSweep();
    }

    function testVetoKeepsDepositsReserved() public {
        post(90);
        vault.vetoPendingRoot();
        noSweep();
    }

    function testCoordinatorRotationLockedAfterHistory() public {
        // Allowed before any payout root is posted.
        vault.setCoordinator(OTHER);
        require(vault.coordinator() == OTHER);
        vault.setCoordinator(coord);
        require(vault.coordinator() == coord);

        // Locked while a pending root exists.
        post(50);
        vm.expectRevert(Vault.CoordinatorLockedAfterHistory.selector);
        vault.setCoordinator(OTHER);

        // Locked permanently once a root activates.
        vm.warp(block.timestamp + 24 hours);
        vault.activatePendingRoot();
        vm.expectRevert(Vault.CoordinatorLockedAfterHistory.selector);
        vault.setCoordinator(OTHER);
    }

    function sample() internal view returns (Vault.BountyReceipt memory) {
        return Vault.BountyReceipt(
            7,
            0x0101010101010101010101010101010101010101010101010101010101010101,
            campaignA,
            B,
            0x0404040404040404040404040404040404040404040404040404040404040404,
            0x0505050505050505050505050505050505050505050505050505050505050505,
            100,
            contributor,
            SPONSOR,
            coord,
            10,
            11
        );
    }

    function digest(bytes32 h) internal view returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1901", vault.DOMAIN_SEPARATOR(), h));
    }

    function sign(uint256 key, bytes32 h) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, h);
        return abi.encodePacked(r, s, v);
    }

    function testGoldenHashes() public {
        vm.chainId(137);
        address fixedVault = 0x4242424242424242424242424242424242424242;
        vm.etch(fixedVault, address(vault).code);
        vault = Vault(fixedVault);
        require(vault.DOMAIN_SEPARATOR() == 0x5b8871119f7d88516cb834c4bc4d4c64f64b7d221d8bc251a5b9eea62859a207);
        Vault.BountyReceipt memory r = sample();
        r.campaignHash = A;
        r.contributor = 0x1111111111111111111111111111111111111111;
        r.coordinator = 0x3333333333333333333333333333333333333333;
        bytes32 h = vault.bountyReceiptStructHash(r);
        require(h == 0xc231fec17b9618a61f1621d148817f5b58bbccc7e604eb458fcd93c66e790937);
        require(digest(h) == 0xed0cae5d3e1af6bfd2412319e479242aab7113e37b25dd916852d24845feda63);
        require(
            digest(keccak256(abi.encode(vault.COUNTERSIGNATURE_TYPEHASH(), h)))
                == 0xc22268f62e0808ca98b0da813fe47b6a7ba26ff2161cc13d7d013d2ba01db2de
        );
        require(
            sha256(abi.encodePacked(bytes1(0), h)) == 0x4f158401cf82c2ce5ab662697513a3343ea86055df203de5bbbebfd187ba4ca1
        );
        require(vault.BOUNTY_RECEIPT_TYPEHASH() == 0xa7ca1873f10d84e1611aa691e8e7565b9e542506240cc573413837eb6bcd62cb);
        require(
            vault.TASK_AUTHORIZATION_TYPEHASH() == 0x27c96deef7aed7bfdbad541649d14c99261c23f151a2bdd109d70fd7537a864b
        );
        require(
            vault.VERIFICATION_ATTESTATION_TYPEHASH()
                == 0x3e98b5e4664d40e1c58d80705e9e983976231806244dc08cf63580025ac313d3
        );
        require(
            keccak256(
                abi.encode(
                    vault.TASK_AUTHORIZATION_TYPEHASH(), A, r.taskHash, B, OTHER, uint64(100), uint64(22), SPONSOR
                )
            ) == 0x5a12acfadcb517aca035577f839c1d3cdbfbf712a95561939b397cf36055ce7a
        );
        require(
            keccak256(
                abi.encode(
                    vault.VERIFICATION_ATTESTATION_TYPEHASH(), r.taskHash, B, r.artifactHash, r.evidenceHash, true
                )
            ) == 0x00434ef317ef214cf40b5c6db4935f714aa4ce7e0bb21e86af6e991a085a4a92
        );
    }

    function testOtherRecordEncodings() public view {
        Vault.BountyReceipt memory r = sample();
        bytes32 f = keccak256(
            abi.encode(
                keccak256("ForfeitRecord(uint64 epoch,bytes32 taskHash,uint8 reasonCode,bytes32 reasonHash)"),
                r.epoch,
                r.taskHash,
                uint8(1),
                r.evidenceHash
            )
        );
        bytes32 refund = keccak256(
            abi.encode(
                keccak256("CampaignRefund(uint64 epoch,bytes32 campaignHash,address sponsor,uint64 amountMicroUsd)"),
                r.epoch,
                A,
                SPONSOR,
                r.grossMicroUsd
            )
        );
        require(
            sha256(abi.encodePacked(hex"03", f)) == 0x2da199bb2e5a254cc8264e6d75ba1fb8e24bca9f9605a4144b68b8c6aaeddac8
        );
        require(
            sha256(abi.encodePacked(hex"04", refund))
                == 0x7184248fe0ff7d9d0a4632ba5c08a091561461c9ced39aeee6c8bd4b3cbb4308
        );
        require(
            keccak256(
                abi.encode(
                    keccak256(
                        "SkillCredential(address contributor,bytes32 campaignHash,bytes32 skillGateHash,uint64 expiresAt)"
                    ),
                    0x1111111111111111111111111111111111111111,
                    A,
                    B,
                    uint64(22)
                )
            ) == 0xb4190ef6e3429f6339ea246d0d212ad1a59b186fa9206d2615d2134b01701f4a
        );
    }

    function invalid(Vault.BountyReceipt memory r, bytes4 reason) internal {
        vm.expectRevert(reason);
        vault.verifyAnchoredBountyReceipt(r, 0, new bytes32[](0), "", "");
    }

    function testInvalidReceiptFields() public {
        Vault.BountyReceipt memory r = sample();
        invalid(r, Inference.NotAnchored.selector);
        r.sponsor = OTHER;
        invalid(r, Vault.WrongSponsor.selector);
        r.sponsor = address(0);
        invalid(r, Inference.ZeroAddress.selector);
        r = sample();
        r.contributor = address(0);
        invalid(r, Inference.ZeroAddress.selector);
        r = sample();
        r.coordinator = address(0);
        invalid(r, Inference.ZeroAddress.selector);
        r = sample();
        r.contributor = coord;
        invalid(r, Inference.SameParty.selector);
        r = sample();
        r.grossMicroUsd = 0;
        invalid(r, Vault.InvalidAmount.selector);
        r = sample();
        r.verifiedAt = 9;
        invalid(r, Vault.VerifiedBeforeSubmission.selector);
    }

    function testInclusionAndCanonicalDualSignatures() public {
        Vault.BountyReceipt memory r = sample();
        bytes32 h = vault.bountyReceiptStructHash(r);
        bytes32 leaf = sha256(abi.encodePacked(hex"00", h));
        bytes32[] memory proof = new bytes32[](1);
        proof[0] = sha256(abi.encodePacked(hex"04", A));
        vm.startPrank(coord);
        vault.anchorEpoch(7, sha256(abi.encodePacked(hex"01", leaf, proof[0])), 2, "");
        vm.stopPrank();
        bytes memory sig = sign(1, digest(h));
        bytes memory counter = sign(2, digest(keccak256(abi.encode(vault.COUNTERSIGNATURE_TYPEHASH(), h))));
        require(vault.verifyAnchoredBountyReceipt(r, 0, proof, sig, counter));
        vm.expectRevert(Inference.InvalidReceiptProof.selector);
        vault.verifyAnchoredBountyReceipt(r, 1, proof, sig, counter);
        vm.expectRevert(Vault.WrongContributorSigner.selector);
        vault.verifyAnchoredBountyReceipt(r, 0, proof, counter, counter);
        vm.expectRevert(Inference.WrongCoordinatorSigner.selector);
        vault.verifyAnchoredBountyReceipt(r, 0, proof, sig, sig);
        vm.expectRevert(Inference.InvalidSignature.selector);
        vault.verifyAnchoredBountyReceipt(r, 0, proof, sig, "");
        sig[64] = 0;
        vm.expectRevert(Inference.InvalidSignature.selector);
        vault.verifyAnchoredBountyReceipt(r, 0, proof, sig, counter);
    }
}
