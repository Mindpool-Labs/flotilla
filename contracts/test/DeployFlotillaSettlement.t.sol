// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.20;

import {FlotillaSettlement} from "../src/FlotillaSettlement.sol";
import {DeployFlotillaSettlement} from "../script/DeployFlotillaSettlement.s.sol";
import {MockUSDC} from "./mocks/MockUSDC.sol";

/// @dev The Foundry cheatcodes these tests use.
interface Vm {
    function expectRevert(bytes4 selector) external;
    function setEnv(string calldata name, string calldata value) external;
    function toString(address value) external pure returns (string memory);
    function toString(uint256 value) external pure returns (string memory);
}

/// @notice Tests the input checks and the end-to-end run of the deployment script.
contract DeployFlotillaSettlementTest {
    Vm internal constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    address internal constant COORDINATOR = address(0xC00D);
    address internal constant GUARDIAN = address(0x6A6A);
    uint256 internal constant CAP = 1_000_000e6;

    DeployFlotillaSettlement internal script;
    MockUSDC internal usdc;

    /// @notice Deploys the script and a token that has code.
    function setUp() public {
        script = new DeployFlotillaSettlement();
        usdc = new MockUSDC();
    }

    /// @notice A valid set of inputs passes the checks.
    function test_validate_acceptsValidInputs() public view {
        script.validate(address(usdc), COORDINATOR, GUARDIAN, CAP);
    }

    /// @notice A zero USDC address is refused.
    function test_validate_revertsOnZeroUsdc() public {
        vm.expectRevert(DeployFlotillaSettlement.ZeroAddress.selector);
        script.validate(address(0), COORDINATOR, GUARDIAN, CAP);
    }

    /// @notice A zero coordinator address is refused.
    function test_validate_revertsOnZeroCoordinator() public {
        vm.expectRevert(DeployFlotillaSettlement.ZeroAddress.selector);
        script.validate(address(usdc), address(0), GUARDIAN, CAP);
    }

    /// @notice A zero guardian address is refused.
    function test_validate_revertsOnZeroGuardian() public {
        vm.expectRevert(DeployFlotillaSettlement.ZeroAddress.selector);
        script.validate(address(usdc), COORDINATOR, address(0), CAP);
    }

    /// @notice A USDC address with no code is refused.
    function test_validate_revertsWhenUsdcHasNoCode() public {
        vm.expectRevert(DeployFlotillaSettlement.UsdcHasNoCode.selector);
        script.validate(address(0xDEAD), COORDINATOR, GUARDIAN, CAP);
    }

    /// @notice A zero daily cap is refused.
    function test_validate_revertsOnZeroDailyCap() public {
        vm.expectRevert(DeployFlotillaSettlement.ZeroDailyCap.selector);
        script.validate(address(usdc), COORDINATOR, GUARDIAN, 0);
    }

    /// @notice One address in both roles is refused.
    function test_validate_revertsWhenCoordinatorIsGuardian() public {
        vm.expectRevert(DeployFlotillaSettlement.CoordinatorIsGuardian.selector);
        script.validate(address(usdc), GUARDIAN, GUARDIAN, CAP);
    }

    /// @notice The script deploys a contract whose state matches the inputs and starts clean.
    /// @dev This is the only test that sets environment variables, which are shared by all tests.
    function test_run_deploysConfiguredContract() public {
        vm.setEnv("USDC_ADDRESS", vm.toString(address(usdc)));
        vm.setEnv("COORDINATOR_ADDRESS", vm.toString(COORDINATOR));
        vm.setEnv("GUARDIAN_ADDRESS", vm.toString(GUARDIAN));
        vm.setEnv("DAILY_CAP", vm.toString(CAP));

        FlotillaSettlement s = script.run();

        require(address(s) != address(0), "not deployed");
        require(s.USDC() == address(usdc), "usdc");
        require(s.coordinator() == COORDINATOR, "coordinator");
        require(s.guardian() == GUARDIAN, "guardian");
        require(s.dailyCap() == CAP, "daily cap");
        require(!s.paused(), "paused");
        require(!s.hasActiveRoot(), "active root");
        (bool pendingExists,,,,,,,,) = s.pendingRoot();
        require(!pendingExists, "pending root");
        require(s.surplus() == 0, "surplus");
        require(s.totalClaimed() == 0, "total claimed");
    }
}
