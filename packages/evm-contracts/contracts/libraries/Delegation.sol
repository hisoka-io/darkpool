// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

/// @notice Recognises an EOA that runs delegated code: the 23-byte indicator `prefix || delegate` that EIP-7702
///         (0xef0100, ECDSA enabled) and EIP-7851 (0xef0101, ECDSA disabled) store as the account's code.
/// @dev EXTCODESIZE and EXTCODECOPY read the indicator itself, not the delegate's code. An EIP-8476 opt-out marker
///      (0xef0200) reads as empty code under that EIP, so it never reaches this check.
library Delegation {
    uint256 internal constant INDICATOR_LENGTH = 23;
    bytes3 internal constant EIP7702_PREFIX = 0xef0100;
    bytes3 internal constant EIP7851_PREFIX = 0xef0101;

    function isDelegatedEoa(address account) internal view returns (bool) {
        if (account.code.length != INDICATOR_LENGTH) return false;
        return isEoaDelegation(account.code);
    }

    /// @dev True while ECDSA still authorises the account: no code (a plain EOA, or an EIP-8476 opt-out) or an
    ///      EIP-7702 indicator. False for an EIP-7851 indicator, whose key is disabled, and for contract code.
    function holdsEcdsaKey(address account) internal view returns (bool) {
        uint256 size = account.code.length;
        if (size == 0) return true;
        if (size != INDICATOR_LENGTH) return false;
        return isEip7702Delegation(account.code);
    }

    function isEip7702Delegation(
        bytes memory code
    ) internal pure returns (bool) {
        return
            code.length == INDICATOR_LENGTH && bytes3(code) == EIP7702_PREFIX;
    }

    function isEoaDelegation(bytes memory code) internal pure returns (bool) {
        if (code.length != INDICATOR_LENGTH) return false;
        bytes3 prefix = bytes3(code);
        return prefix == EIP7702_PREFIX || prefix == EIP7851_PREFIX;
    }
}
