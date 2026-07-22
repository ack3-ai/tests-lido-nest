// SPDX-FileCopyrightText: 2026 Lido <info@lido.fi>
// SPDX-License-Identifier: GPL-3.0
pragma solidity 0.8.23;

/**
 * @title RawDeployer
 * @notice CREATE helper for the fuzz suite. wake/solc cannot compile Vyper, so the real Curve
 *         Twocrypto-NG math + pool are pre-compiled to creation bytecode (the committed
 *         Twocrypto*.bin artifacts) and deployed in-process through `deployCode`, which runs the
 *         raw init code via a plain `CREATE` and returns the resulting address. Constructor args are
 *         appended to the init bytecode by the caller before it is passed in.
 */
contract RawDeployer {
    event Deployed(address addr);

    /// @notice Deploys `code_` (creation bytecode, optionally with appended constructor args) via CREATE.
    /// @param code_ Full init bytecode to run.
    /// @return addr Address of the freshly deployed contract.
    function deployCode(bytes memory code_) external returns (address addr) {
        assembly {
            addr := create(0, add(code_, 0x20), mload(code_))
        }
        require(addr != address(0), "RawDeployer: CREATE failed");
        emit Deployed(addr);
    }
}
