// SPDX-FileCopyrightText: 2026 Lido <info@lido.fi>
// SPDX-License-Identifier: GPL-3.0
pragma solidity 0.8.23;

/**
 * @title TokenRateObserver stubs
 * @notice Minimal `NoArgs` observer test doubles for `TokenRateNotifier`. Each returns `true` from
 *         `supportsInterface` for the ERC-165 id and for the no-arg `ITokenRatePusher` id
 *         (== `pushTokenRate()` selector == 0xa16ba44d, which is `REQUIRED_INTERFACE_NO_ARGS`), so
 *         `addObserver(_, NoArgs)` accepts them, and explicitly does NOT claim the WithArgs id.
 */

/// @dev Single-function no-arg pusher interface. Its ERC-165 id equals
///      bytes4(keccak256("pushTokenRate()")) == 0xa16ba44d, i.e. exactly the interface id that
///      `TokenRateNotifier.addObserver` validates for the NoArgs kind. Declared locally so the
///      stubs do not depend on the 0.8.9 notifier interface files.
interface ILegacyTokenRatePusher {
    function pushTokenRate() external;
}

/// @notice Well-behaved NoArgs observer that counts each push. `pushCount` is bumped inside the
///         enclosing rebase tx, so it is rolled back if that tx reverts (used to prove co-observer
///         collateral damage on an empty-revert abort).
contract NoArgsObserverStub {
    uint256 public pushCount;

    function pushTokenRate() external {
        pushCount++;
    }

    /// @dev Claims ERC-165 + the no-arg pusher id only; the WithArgs id (a different selector) and
    ///      0xffffffff both return false.
    function supportsInterface(bytes4 interfaceId_) external pure returns (bool) {
        return interfaceId_ == 0x01ffc9a7 // type(IERC165).interfaceId
            || interfaceId_ == type(ILegacyTokenRatePusher).interfaceId;
    }
}

/// @notice NoArgs observer whose `pushTokenRate` always reverts. The `emptyRevert` toggle selects
///         between the two failure modes the notifier distinguishes:
///           - `true`  -> EMPTY revert data: `TokenRateNotifier._handlePushFailure` re-reverts
///             `ErrorTokenRateNotifierRevertedWithNoData`, aborting the whole rebase call;
///           - `false` -> non-empty custom-error data: the notifier emits `PushTokenRateFailed`
///             (with `lowLevelRevertData == ObserverPushFailed.selector`) and continues the loop.
contract RevertingObserverStub {
    error ObserverPushFailed();

    bool public emptyRevert;

    function setEmptyRevert(bool emptyRevert_) external {
        emptyRevert = emptyRevert_;
    }

    function pushTokenRate() external view {
        if (emptyRevert) {
            revert(); // empty return data
        }
        revert ObserverPushFailed(); // 4-byte custom-error selector as revert data
    }

    function supportsInterface(bytes4 interfaceId_) external pure returns (bool) {
        return interfaceId_ == 0x01ffc9a7 // type(IERC165).interfaceId
            || interfaceId_ == type(ILegacyTokenRatePusher).interfaceId;
    }
}
