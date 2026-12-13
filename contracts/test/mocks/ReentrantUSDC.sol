// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.20;

interface IClaim {
    function claim(uint256 index, address account, uint256 cumulativeAmount, bytes32[] calldata proof) external;
}

/// @notice A test ERC-20 that calls back into `claim` from inside `transfer` and records how
/// the inner call ended.
contract ReentrantUSDC {
    mapping(address => uint256) public balanceOf;

    address public target;
    uint256 public index;
    address public account;
    uint256 public amount;
    bytes32[] internal _proof;

    bool public attempted;
    bool public innerSucceeded;
    bytes public innerRevertData;

    function mint(address to, uint256 value) external {
        balanceOf[to] += value;
    }

    function arm(address target_, uint256 index_, address account_, uint256 amount_, bytes32[] calldata proof_)
        external
    {
        target = target_;
        index = index_;
        account = account_;
        amount = amount_;
        _proof = proof_;
    }

    function transfer(address to, uint256 value) external returns (bool) {
        require(balanceOf[msg.sender] >= value, "ReentrantUSDC: balance");
        balanceOf[msg.sender] -= value;
        balanceOf[to] += value;
        if (target != address(0) && !attempted) {
            attempted = true;
            try IClaim(target).claim(index, account, amount, _proof) {
                innerSucceeded = true;
            } catch (bytes memory data) {
                innerRevertData = data;
            }
        }
        return true;
    }
}
