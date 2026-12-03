// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ERC20Permit} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Permit.sol";

/// @notice Fictitious stablecoin mock for local EVM pre-signature simulation only.
contract MockGlinaUSD is ERC20, ERC20Permit {
    constructor(address initialHolder) ERC20("Glina USD (Ficticio)", "gUSD") ERC20Permit("Glina USD") {
        _mint(initialHolder, 10_000 * 10 ** decimals());
    }

    function decimals() public pure override returns (uint8) {
        return 6;
    }
}
