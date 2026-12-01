// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

/// @notice Test-only pool stand-in that reports whatever closure end it is told, for the registry's own bound on a
///         suspension.
contract MisreportingExitPool {
    mapping(uint256 => address) public verifier;
    uint256 public reportedEnd;

    function seed(uint256 circuitId, address v) external {
        verifier[circuitId] = v;
    }

    function setReportedEnd(uint256 end) external {
        reportedEnd = end;
    }

    mapping(address => bool) public hardPauser;

    function setHardPauser(address account, bool holds) external {
        hardPauser[account] = holds;
    }

    function hasRole(
        bytes32 role,
        address account
    ) external view returns (bool) {
        return role != keccak256("HARD_PAUSER_ROLE") || hardPauser[account];
    }

    function setVerifier(uint256 circuitId, address v) external {
        if (v != address(0)) verifier[circuitId] = v;
    }

    function exitState()
        external
        view
        returns (uint256, uint256, uint256, uint256, bool, uint256, uint256)
    {
        return (0, 0, 0, 0, false, reportedEnd, 0);
    }
}
