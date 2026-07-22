// SPDX-FileCopyrightText: 2026 Lido <info@lido.fi>
// SPDX-License-Identifier: GPL-3.0
pragma solidity 0.8.23;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";

/**
 * @title MockERC20
 * @notice Minimal 18-decimal ERC20 test double used by the automated-buybacks fuzz suite as the
 *         `LDO` / stray-token stand-in. Adds an unrestricted `mint`/`burn` so tests can seed
 *         balances directly; the underlying OpenZeppelin `_balances` layout also keeps it
 *         compatible with the `mint_erc20` storage cheatcode.
 */
contract MockERC20 is ERC20 {
    constructor(string memory name_, string memory symbol_) ERC20(name_, symbol_) {}

    function mint(address to_, uint256 amount_) external {
        _mint(to_, amount_);
    }

    function burn(address from_, uint256 amount_) external {
        _burn(from_, amount_);
    }
}
