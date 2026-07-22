// SPDX-FileCopyrightText: 2026 Lido <info@lido.fi>
// SPDX-License-Identifier: GPL-3.0
pragma solidity 0.8.23;

/**
 * @title ICurveTwocryptoExtra
 * @notice Test-only view of the extra Curve Twocrypto-NG surface the fuzz suite drives directly on
 *         the real Vyper pool but which the production `ICurvePool` intentionally omits: the swap
 *         entry point (`exchange`), the time-decayed EMA (`price_oracle`) and the last spot price
 *         (`last_prices`). Used to type-cast the raw-deployed pool address.
 */
interface ICurveTwocryptoExtra {
    function exchange(uint256 i, uint256 j, uint256 dx, uint256 min_dy) external returns (uint256);

    function price_oracle() external view returns (uint256);

    function last_prices() external view returns (uint256);
}
