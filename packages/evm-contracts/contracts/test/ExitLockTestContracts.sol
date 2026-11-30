// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

interface IStandInPool {
    function setVerifier(uint256 circuitId, address newVerifier) external;
}

/// @notice Test-only verifier registry stand-in: it reports whatever live verifier and security council it is told,
///         so tests that drive slot writes or hard-pause grants directly answer the pool's registry reads.
contract RegistryStandIn {
    mapping(uint256 => address) public liveVerifier;
    address public securityCouncil;

    function setSecurityCouncil(address council) external {
        securityCouncil = council;
    }

    function setLive(uint256 circuitId, address v) external {
        liveVerifier[circuitId] = v;
    }

    /// @dev Records `v` live (a zero write leaves the record) and writes it.
    function writeSlot(
        IStandInPool pool,
        uint256 circuitId,
        address v
    ) external {
        if (v != address(0)) liveVerifier[circuitId] = v;
        pool.setVerifier(circuitId, v);
    }

    /// @dev Writes `v` and leaves the live record as it is.
    function writeUnrecorded(
        IStandInPool pool,
        uint256 circuitId,
        address v
    ) external {
        pool.setVerifier(circuitId, v);
    }
}

/// @notice Test-only registry that answers every read with 31 bytes, so the pool must fail closed.
contract MalformedRegistry {
    function writeSlot(
        IStandInPool pool,
        uint256 circuitId,
        address v
    ) external {
        pool.setVerifier(circuitId, v);
    }

    fallback() external {
        assembly {
            mstore(0, 1)
            return(0, 31)
        }
    }
}

/// @notice Test-only registry that answers every read with a 32-byte word above the address range, so the pool must
///         fail closed instead of truncating it to an address.
contract DirtyWordRegistry {
    fallback() external {
        assembly {
            mstore(0, not(0))
            return(0, 32)
        }
    }
}
