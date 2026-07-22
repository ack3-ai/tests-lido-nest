// SPDX-License-Identifier: MIT
// These describe REAL mainnet contracts (Curve Twocrypto-NG factory/pool and Lido stETH)
// so the fork test can call them with typed methods. No behavior is mocked.
pragma solidity 0.8.23;

interface ICurveTwocryptoFactory {
    function deploy_pool(
        string calldata name,
        string calldata symbol,
        address[2] calldata coins,
        uint256 implementation_id,
        uint256 A,
        uint256 gamma,
        uint256 mid_fee,
        uint256 out_fee,
        uint256 fee_gamma,
        uint256 allowed_extra_profit,
        uint256 adjustment_step,
        uint256 ma_exp_time,
        uint256 initial_price
    ) external returns (address);
}

interface ICurveTwocrypto {
    function add_liquidity(uint256[2] calldata amounts, uint256 min_mint_amount)
        external
        returns (uint256);

    function remove_liquidity(uint256 amount, uint256[2] calldata min_amounts)
        external
        returns (uint256[2] memory);

    function exchange(uint256 i, uint256 j, uint256 dx, uint256 min_dy)
        external
        returns (uint256);

    function get_dy(uint256 i, uint256 j, uint256 dx) external view returns (uint256);

    function calc_token_amount(uint256[2] calldata amounts, bool deposit)
        external
        view
        returns (uint256);

    function price_oracle() external view returns (uint256);

    function price_scale() external view returns (uint256);

    function last_prices() external view returns (uint256);

    function xcp_profit() external view returns (uint256);

    function virtual_price() external view returns (uint256);

    function remove_liquidity_one_coin(uint256 token_amount, uint256 i, uint256 min_amount)
        external
        returns (uint256);

    function get_virtual_price() external view returns (uint256);

    function lp_price() external view returns (uint256);

    function balances(uint256 i) external view returns (uint256);

    function coins(uint256 i) external view returns (address);

    function totalSupply() external view returns (uint256);

    function balanceOf(address account) external view returns (uint256);

    function approve(address spender, uint256 amount) external returns (bool);

    function transfer(address to, uint256 amount) external returns (bool);
}

interface ILidoSubmit {
    function submit(address referral) external payable returns (uint256);
}
