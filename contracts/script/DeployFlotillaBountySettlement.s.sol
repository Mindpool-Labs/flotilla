// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.20;

import {FlotillaBountySettlement} from "../src/FlotillaBountySettlement.sol";

/// @dev The Foundry cheatcodes this script uses.
interface Vm {
    function envAddress(string calldata name) external view returns (address value);
    function envUint(string calldata name) external view returns (uint256 value);
    function startBroadcast() external;
    function stopBroadcast() external;
}

/// @title DeployFlotillaBountySettlement
/// @notice Deploys `FlotillaBountySettlement` from environment variables and checks the result.
/// @dev Environment variables:
/// - `USDC_ADDRESS`: the USDC token the contract pays out in.
/// - `COORDINATOR_ADDRESS`: the account that anchors epochs and posts payout roots.
/// - `GUARDIAN_ADDRESS`: the account that can veto, pause and change settings.
/// - `DAILY_CAP`: the daily limit on posted payouts, in USDC base units (6 decimals).
///
/// Run with `forge script script/DeployFlotillaBountySettlement.s.sol --rpc-url <url> --account <keystore> --broadcast`.
contract DeployFlotillaBountySettlement {
    Vm internal constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    /// @notice An address input is the zero address.
    error ZeroAddress();
    /// @notice The USDC address holds no contract code.
    error UsdcHasNoCode();
    /// @notice The daily cap is zero.
    error ZeroDailyCap();
    /// @notice The coordinator and the guardian are the same account.
    error CoordinatorIsGuardian();
    /// @notice The deployed contract does not hold the configured values.
    error PostDeployMismatch();

    /// @notice Reads the configuration, deploys the contract and checks its stored values.
    /// @return settlement The deployed `FlotillaBountySettlement`.
    function run() external returns (FlotillaBountySettlement settlement) {
        address usdc = vm.envAddress("USDC_ADDRESS");
        address coordinator = vm.envAddress("COORDINATOR_ADDRESS");
        address guardian = vm.envAddress("GUARDIAN_ADDRESS");
        uint256 dailyCap = vm.envUint("DAILY_CAP");

        validate(usdc, coordinator, guardian, dailyCap);

        vm.startBroadcast();
        settlement = new FlotillaBountySettlement(usdc, coordinator, guardian, dailyCap);
        vm.stopBroadcast();

        if (
            settlement.USDC() != usdc || settlement.coordinator() != coordinator || settlement.guardian() != guardian
                || settlement.dailyCap() != dailyCap
        ) revert PostDeployMismatch();
    }

    /// @notice Checks the deployment inputs and reverts on the first one that is unsafe.
    /// @param usdc The USDC token address.
    /// @param coordinator The coordinator address.
    /// @param guardian The guardian address.
    /// @param dailyCap The daily cap in USDC base units.
    function validate(address usdc, address coordinator, address guardian, uint256 dailyCap) public view {
        if (usdc == address(0) || coordinator == address(0) || guardian == address(0)) revert ZeroAddress();
        if (usdc.code.length == 0) revert UsdcHasNoCode();
        if (dailyCap == 0) revert ZeroDailyCap();
        if (coordinator == guardian) revert CoordinatorIsGuardian();
    }
}
