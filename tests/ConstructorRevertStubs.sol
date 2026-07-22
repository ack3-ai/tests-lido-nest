// SPDX-FileCopyrightText: 2026 Lido <info@lido.fi>
// SPDX-License-Identifier: GPL-3.0
pragma solidity 0.8.23;

/**
 * @title ConstructorRevert stubs
 * @notice Minimal doubles that reach two `BuybackExecutor` constructor guards the real mainnet
 *         wstETH / Curve pool can never trigger.
 */

/// @notice Scriptable Curve TwoCrypto pool stand-in exposing exactly the two views the
///         `BuybackExecutor` constructor reads: `coins(index)` and `price_oracle()`.
/// @dev With `price_ == 0` the constructor's `price_oracle() == 0` check trips
///      `InvalidCurvePoolPriceOracle`; with `revertOnPrice_ == true` the view reverts, which the
///      constructor's try/catch maps to the same error (mimicking a non-TwoCryptoNG pool signature).
contract CurvePoolStub {
    address public coin0;
    address public coin1;
    uint256 private _price;
    bool private _revertOnPrice;

    constructor(address coin0_, address coin1_, uint256 price_, bool revertOnPrice_) {
        coin0 = coin0_;
        coin1 = coin1_;
        _price = price_;
        _revertOnPrice = revertOnPrice_;
    }

    function coins(uint256 index_) external view returns (address) {
        return index_ == 0 ? coin0 : coin1;
    }

    function price_oracle() external view returns (uint256) {
        require(!_revertOnPrice, "no price_oracle");
        return _price;
    }
}

/// @notice wstETH stand-in whose `stETH()` is the zero address, so a `BuybackExecutor` constructor
///         given this as `wstEth` reaches `InvalidStEthAddress`.
contract WstEthZeroStEthStub {
    function stETH() external pure returns (address) {
        return address(0);
    }
}
