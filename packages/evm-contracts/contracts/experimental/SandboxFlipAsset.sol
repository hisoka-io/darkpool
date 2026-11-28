// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

/**
 * @title SandboxFlipAsset
 * @notice Experimental grief probe for paid execution: a tracked asset whose balance read succeeds until armed and
 *         reverts after. A client that names it as a tracked asset passes the exit's simulation, arms it, and the
 *         same execution then reverts inside the sandbox, unwinding the exit's fee with it.
 * @dev Answers both `balanceOf` and an unmatched selector, so the probe behaves the same whichever selector the
 *      sandbox's balance read sends.
 */
contract SandboxFlipAsset {
    bool public armed;

    error Armed();

    function arm() external {
        armed = true;
    }

    function balanceOf(address) external view returns (uint256) {
        return _balance();
    }

    // solhint-disable-next-line no-complex-fallback
    fallback() external {
        uint256 held = _balance();
        assembly {
            mstore(0, held)
            return(0, 32)
        }
    }

    function _balance() private view returns (uint256) {
        if (armed) revert Armed();
        return 0;
    }
}
