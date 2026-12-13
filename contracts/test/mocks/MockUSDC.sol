// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.20;

/// @notice A test ERC-20 whose `transfer` can return false, revert, or return nothing.
contract MockUSDC {
    string public constant name = "Mock USD Coin";
    string public constant symbol = "USDC";
    uint8 public constant decimals = 6;

    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    bool public returnFalse;
    bool public revertTransfers;
    bool public emptyReturn;

    event Transfer(address indexed from, address indexed to, uint256 value);

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
        totalSupply += amount;
        emit Transfer(address(0), to, amount);
    }

    function setReturnFalse(bool on) external {
        returnFalse = on;
    }

    function setRevert(bool on) external {
        revertTransfers = on;
    }

    function setEmptyReturn(bool on) external {
        emptyReturn = on;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        if (revertTransfers) revert("MockUSDC: transfer reverted");
        if (returnFalse) return false;
        _move(msg.sender, to, amount);
        if (emptyReturn) {
            assembly {
                return(0, 0)
            }
        }
        return true;
    }

    function _move(address from, address to, uint256 amount) internal {
        require(balanceOf[from] >= amount, "MockUSDC: balance");
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
    }
}
