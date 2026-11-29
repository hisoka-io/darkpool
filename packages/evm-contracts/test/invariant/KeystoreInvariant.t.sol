// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {Keystore} from "../../contracts/keystore/Keystore.sol";
import {IProofVerifier} from "../../contracts/interfaces/IProofVerifier.sol";
import {ToggleVerifier} from "../../contracts/test/KeystoreTestContracts.sol";

interface Hevm {
    function warp(uint256 timestamp) external;
}

/**
 * @dev Drives the Keystore through registrations, rotations, time jumps and spend checks behind an accepting
 *      verifier. Fresh roots model the circuits' guarantee that a root never returns (leaf versions only grow).
 *      The ghost state records when each root was superseded, and probeSpend counts every disagreement between
 *      requireSpendable and the window rule written out independently below: recent root, proof time inside the
 *      window, and for a superseded root a proof time at most TOL past its supersession.
 */
contract KeystoreHandler {
    Hevm internal constant HEVM =
        Hevm(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256 internal constant FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint256 internal constant WINDOW = 6 hours;
    uint256 internal constant TOL = 15 minutes;

    Keystore public immutable ks;
    bytes32[] public superseded;
    mapping(bytes32 => uint256) public ghostAt;
    uint256 public spendMismatches;
    uint256 internal nonce;

    constructor() {
        ToggleVerifier v = new ToggleVerifier();
        ks = new Keystore(
            IProofVerifier(address(v)),
            IProofVerifier(address(v)),
            WINDOW
        );
    }

    function _freshRoot() internal returns (bytes32) {
        nonce++;
        return bytes32(uint256(keccak256(abi.encode("root", nonce))) % FIELD);
    }

    function _superseded(bytes32 old) internal {
        superseded.push(old);
        ghostAt[old] = block.timestamp;
    }

    function register(uint256 slot) external {
        bytes32 old = ks.currentRoot();
        bytes32[] memory pi = new bytes32[](6);
        pi[0] = bytes32(slot % (1 << 20));
        pi[1] = old;
        pi[2] = _freshRoot();
        ks.register("", pi);
        _superseded(old);
    }

    function rotate(uint256 slot, uint256 skew, uint8 op) external {
        bytes32 old = ks.currentRoot();
        bytes32[] memory pi = new bytes32[](12);
        pi[0] = bytes32(block.chainid);
        pi[1] = bytes32(slot % (1 << 20));
        pi[2] = bytes32(block.timestamp - TOL + (skew % (2 * TOL + 1)));
        pi[3] = bytes32(uint256(op % 4));
        pi[4] = old;
        pi[5] = _freshRoot();
        ks.rotate("", pi);
        _superseded(old);
    }

    function warp(uint256 dt) external {
        HEVM.warp(block.timestamp + (dt % (3 days)));
    }

    // Random warps almost never land on an expiry, so this one lands one second before, on, or after it.
    function warpToExpiry(uint256 pick, uint8 delta) external {
        uint256 n = superseded.length;
        if (n == 0) return;
        uint256 target = ghostAt[superseded[pick % n]] +
            WINDOW -
            1 +
            (delta % 3);
        if (target > block.timestamp) HEVM.warp(target);
    }

    function probeSpend(uint256 pick, uint256 proofNow) external {
        uint256 n = superseded.length;
        bytes32 root = (n == 0 || pick % 3 == 0)
            ? ks.currentRoot()
            : superseded[pick % n];
        uint256 ts = block.timestamp;
        bool current = root == ks.currentRoot();
        // Mostly within two seconds of a time bound or of the root's supersession bound; otherwise anywhere.
        if (pick % 4 == 0) proofNow = proofNow % FIELD;
        else if (pick % 4 == 1 && !current)
            proofNow = ghostAt[root] + TOL - 2 + (proofNow % 5);
        else proofNow = ts - WINDOW - 2 + (proofNow % (WINDOW + TOL + 5));
        bool recent = current ||
            (ghostAt[root] != 0 && ts - ghostAt[root] < WINDOW);
        bool timely = proofNow <= ts + TOL && proofNow + WINDOW >= ts;
        bool vouched = current || proofNow <= ghostAt[root] + TOL;
        bool accepted;
        try ks.requireSpendable(root, proofNow) {
            accepted = true;
        } catch {
            accepted = false;
        }
        if (accepted != (recent && timely && vouched)) spendMismatches++;
    }

    function supersededCount() external view returns (uint256) {
        return superseded.length;
    }
}

contract KeystoreInvariant {
    Hevm internal constant HEVM =
        Hevm(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256 internal constant WINDOW = 6 hours;

    KeystoreHandler internal handler;

    function setUp() public {
        HEVM.warp(1_900_000_000);
        handler = new KeystoreHandler();
    }

    function targetContracts() public view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(handler);
    }

    /// The current root never expires, so a spend against it is always possible: the keystore cannot freeze funds.
    function invariant_currentRootAlwaysSpendable() public view {
        Keystore ks = handler.ks();
        ks.requireSpendable(ks.currentRoot(), block.timestamp);
        ks.requireSpendable(ks.currentRoot(), block.timestamp - WINDOW);
    }

    function invariant_supersededRootsExpireAtTheWindow() public view {
        Keystore ks = handler.ks();
        uint256 n = handler.supersededCount();
        for (uint256 i = 0; i < n; i++) {
            bytes32 r = handler.superseded(i);
            uint256 at = handler.ghostAt(r);
            require(ks.supersededAt(r) == at, "supersession time drifted");
            require(
                ks.isRecentRoot(r) == (block.timestamp - at < WINDOW),
                "superseded root outlived or undercut the window"
            );
        }
    }

    function invariant_spendBoundsMatchTheWindowRule() public view {
        require(
            handler.spendMismatches() == 0,
            "requireSpendable disagrees with the window rule"
        );
    }
}
