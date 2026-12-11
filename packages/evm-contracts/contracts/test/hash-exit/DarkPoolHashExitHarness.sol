// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {DarkPool} from "../../DarkPool.sol";
import {MerkleTreeLib} from "../../libraries/MerkleTreeLib.sol";
import {NoteLib} from "../../libraries/NoteLib.sol";
import {HashExitLib} from "./HashExitLib.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

interface ICryptographicEmergency {
    function cryptographicEmergencySince() external view returns (uint64);
}

/**
 * @title DarkPoolHashExitHarness
 * @notice Test-only, never deployed: the pool with a hash-only exit beside its main door. The exit spends a note's
 *         own nullifier in the pool's one nullifier set, reads the pool's own note tree, and pays from the pool's
 *         balance, so a note that leaves by either door can never leave by the other. Its checks run in HashExitLib,
 *         which calls no precompile and no other contract.
 * @dev The door opens once and stays open: when the verifier registry has declared a cryptographic emergency, when
 *      the hard pauser (the security council) opens it, or when the BN254 pairing precompile answers a fixed valid
 *      pairing with anything but 1. The first opening saves a root over every pending leaf and fixes the cutoff at the
 *      leaf count; an exit needs a leaf below the cutoff and a root saved no later than the emergency. The emergency
 *      is the registry's declaration for that kind and the opening itself for the others. A registry opening in a
 *      later block than the declaration accepts only roots saved in a block before the declaration's, so no note made
 *      after the declaration leaves; one in the declaring block (a guardian batching both calls) also accepts the root
 *      it saves. `exitRoom` stands in for the outflow window the exit pays through: an exit pays what fits and the
 *      rest stays owed to the address, payable by anyone as room frees up. Storage sits in its own namespace.
 */
contract DarkPoolHashExitHarness is DarkPool {
    using MerkleTreeLib for MerkleTreeLib.Tree;
    using SafeERC20 for IERC20;

    uint8 public constant OPENED_BY_REGISTRY = 1;
    uint8 public constant OPENED_BY_COUNCIL = 2;
    uint8 public constant OPENED_BY_MISSING_PAIRING = 3;

    uint256 private constant BPS = 10_000;
    uint256 private constant CANARY_MIN_GAS = 500_000;
    uint256 private constant CANARY_RESERVE = 60_000;
    /// @dev Grumpkin's base field is BN254's scalar field; the pairing canary's G2 point negation is over BN254's
    ///      base field.
    uint256 private constant BN254_FQ =
        21888242871839275222246405745257275088696311157297823662689037894645226208583;

    /// @dev DarkPool's private TREE_LOCATION and CHECKPOINTS_LOCATION, recomputed by the same ERC-7201 rule.
    bytes32 private constant POOL_TREE_LOCATION =
        0xbdd00c81e71bd165e3ff2099ca204334ffd58a8d7225a33b4761542b7a86e200;
    bytes32 private constant POOL_CHECKPOINTS_LOCATION =
        0x567c86e44c5f6ec2ea48aa9ce1a1104ff6b89037fe32404c4305b9cb240e7900;
    // keccak256(abi.encode(uint256(keccak256("hisoka.darkpool.hashexit")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant HASH_EXIT_LOCATION =
        0xc64644f8f18c576ca172a790ac8b857400bcdd8dfdf09a2316c296fd9c323900;

    ICryptographicEmergency public immutable emergencyRegistry;
    address public immutable pairingPrecompile;

    /// @custom:storage-location erc7201:hisoka.darkpool.hashexit
    struct HashExitStorage {
        HashExitLib.Layout layout;
        /// nf => keccak256(rk, bound payout or zero, asset id, owed): what a hash exit still owes
        mapping(uint256 => bytes32) claimOf;
        uint64 cutoffLeafCount;
        uint64 openedAt;
        /// the declaration's time for a registry opening, else openedAt
        uint64 emergencyAt;
        uint8 openedBy;
        bool roomMetered;
        uint256 room;
    }

    error NoEmergencyDeclared();
    error UnknownRoot(uint256 root);
    error RootAfterEmergency(uint256 root, uint64 savedAt, uint64 emergencyAt);
    error ClaimMismatch(uint256 nullifier);
    error CanaryNeedsGas(uint256 left);
    error CanaryInconclusive();
    error PairingAnswers();

    event HashDoorOpened(
        uint8 indexed openedBy,
        uint64 cutoffLeafCount,
        uint64 openedAt
    );
    event HashExit(
        uint256 indexed nullifier,
        address indexed payout,
        uint256 paid,
        uint256 owed
    );
    event ClaimPaid(
        uint256 indexed nullifier,
        address indexed payout,
        uint256 paid,
        uint256 owed
    );
    event PayoutBound(uint256 indexed rk, address payout);

    /// @custom:oz-upgrades-unsafe-allow constructor state-variable-immutable
    constructor(address emergencyRegistry_, address pairingPrecompile_) {
        emergencyRegistry = ICryptographicEmergency(emergencyRegistry_);
        pairingPrecompile = pairingPrecompile_;
    }

    function _hashExit() private pure returns (HashExitStorage storage $) {
        assembly {
            $.slot := HASH_EXIT_LOCATION
        }
    }

    function _poolTree() private pure returns (MerkleTreeLib.Tree storage t) {
        assembly {
            t.slot := POOL_TREE_LOCATION
        }
    }

    function _poolCheckpoint()
        private
        pure
        returns (MerkleTreeLib.Checkpoint storage cp)
    {
        assembly {
            cp.slot := POOL_CHECKPOINTS_LOCATION
        }
    }

    /// @notice Opens the door once the verifier registry has declared a cryptographic emergency. Anyone may call it.
    function openFromRegistry() external {
        uint64 since = emergencyRegistry.cryptographicEmergencySince();
        if (since == 0) revert NoEmergencyDeclared();
        _open(OPENED_BY_REGISTRY, since);
    }

    /// @notice The security council opens the door directly.
    function openByCouncil() external onlyRole(HARD_PAUSER_ROLE) {
        _open(OPENED_BY_COUNCIL, uint64(block.timestamp));
    }

    /// @notice Opens the door when the pairing precompile answers a fixed valid pairing with anything but 1 while the
    ///         call itself succeeds (a removed precompile is an empty account: success, no data). A failed call is
    ///         never evidence: running out of gas and a repricing above the forwarded gas look the same.
    function openOnMissingPairing() external {
        if (gasleft() < CANARY_MIN_GAS) revert CanaryNeedsGas(gasleft());
        (bool ok, bytes memory ret) = pairingPrecompile.staticcall{
            gas: gasleft() - CANARY_RESERVE
        }(_validPairing());
        if (!ok) revert CanaryInconclusive();
        if (ret.length == 32 && abi.decode(ret, (uint256)) == 1)
            revert PairingAnswers();
        _open(OPENED_BY_MISSING_PAIRING, uint64(block.timestamp));
    }

    /// @dev The first opening saves a root over every pending leaf and fixes the cutoff; a later one changes nothing.
    function _open(uint8 openedBy, uint64 emergencyAt) private {
        HashExitStorage storage $ = _hashExit();
        if ($.openedAt != 0) return;
        MerkleTreeLib.Tree storage tree = _poolTree();
        uint256 count = tree.nextLeafIndex;
        tree.checkpoint(_poolCheckpoint(), ROOT_EPOCH);
        ($.cutoffLeafCount, $.openedAt, $.emergencyAt, $.openedBy) = (
            uint64(count),
            uint64(block.timestamp),
            emergencyAt,
            openedBy
        );
        emit HashDoorOpened(openedBy, uint64(count), uint64(block.timestamp));
    }

    /// @dev e(G1, G2) * e(-G1, G2) = 1, BN254's generators.
    function _validPairing() private pure returns (bytes memory) {
        uint256 xi = 11559732032986387107991004021392285783925812861821192530917403151452391805634;
        uint256 xr = 10857046999023057135944570762232829481370756359578518086990519993285655852781;
        uint256 yi = 4082367875863433681332203403145435568316851327593401208105741076214120093531;
        uint256 yr = 8495653923123431417604973247489272438418190587263600148770280649306958101930;
        return
            abi.encode(
                uint256(1),
                uint256(2),
                xi,
                xr,
                yi,
                yr,
                uint256(1),
                BN254_FQ - 2,
                xi,
                xr,
                yi,
                yr
            );
    }

    /// @notice Takes a note out by the hash-only door: its opening, a lean path to a root saved no later than the
    ///         emergency, its owner preimage, its nullifier scalar (or the address's cached shared x) and, on an
    ///         address's first exit, a WOTS+ binding of `payout`. Spends the note's nullifier and pays what the room
    ///         allows; the rest stays owed. Returns the nullifier.
    function hashExit(
        HashExitLib.NoteOpening calldata o,
        uint256[] calldata siblings,
        HashExitLib.OwnerOpening calldata k,
        HashExitLib.NullifierWitness calldata n,
        HashExitLib.PayoutSignature calldata a,
        address payout
    ) external nonReentrant returns (uint256 nf) {
        HashExitStorage storage $ = _hashExit();
        HashExitLib.Checked memory c = HashExitLib.check(
            $.layout,
            $.openedAt != 0,
            $.cutoffLeafCount,
            o,
            siblings,
            k,
            n,
            a,
            payout
        );
        (uint64 savedAt, ) = _poolTree().rootStamp(bytes32(c.root));
        if (savedAt == 0) revert UnknownRoot(c.root);
        if (
            savedAt > $.openedAt ||
            ($.emergencyAt != $.openedAt && savedAt >= $.emergencyAt)
        ) revert RootAfterEmergency(c.root, savedAt, $.emergencyAt);
        nf = c.nf;
        _spendNullifier(bytes32(nf));
        uint256 owed = _payOut(
            NoteLib.localToken(o.assetId),
            c.to,
            c.feeBps,
            o.value
        );
        if (owed != 0)
            $.claimOf[nf] = keccak256(
                abi.encode(
                    c.rk,
                    k.payoutWord == 0 ? address(0) : c.to,
                    o.assetId,
                    owed
                )
            );
        emit HashExit(nf, c.to, o.value - owed, owed);
    }

    /// @notice Anyone may pay what a hash exit still owes, as the room allows, to the address's current binding (or
    ///         its bound payout). It pays no submitter fee: a fee is signed for one exit only.
    function releaseClaim(
        uint256 nf,
        uint256 rk,
        address bound,
        uint256 assetId,
        uint256 owed
    ) external nonReentrant {
        HashExitStorage storage $ = _hashExit();
        if (
            owed == 0 ||
            $.claimOf[nf] != keccak256(abi.encode(rk, bound, assetId, owed))
        ) revert ClaimMismatch(nf);
        address to = bound == address(0)
            ? $.layout.bindingOf[rk].payout
            : bound;
        uint256 left = _payOut(NoteLib.localToken(assetId), to, 0, owed);
        $.claimOf[nf] = left == 0
            ? bytes32(0)
            : keccak256(abi.encode(rk, bound, assetId, left));
        emit ClaimPaid(nf, to, owed - left, left);
    }

    /// @notice Binds (or rebinds, with a later one-time key) where an address's hash exits and owed claims pay.
    function bindPayout(
        HashExitLib.PayoutSignature calldata a,
        address payout
    ) external returns (uint256 rk) {
        rk = HashExitLib.bind(_hashExit().layout, a, payout);
        emit PayoutBound(rk, payout);
    }

    /// @notice Sets the room the next exits and releases pay into; `metered` false lifts the bound.
    function setExitRoom(
        bool metered,
        uint256 room
    ) external onlyRole(DEFAULT_ADMIN_ROLE) {
        HashExitStorage storage $ = _hashExit();
        ($.roomMetered, $.room) = (metered, room);
    }

    /// @dev Pays up to the room, the signed fee share to the submitter. A refused or failed transfer to the payout pays
    ///      nothing and leaves the whole amount owed, so the nullifier stays spent and the claim stays rebindable.
    ///      Returns what is still owed.
    function _payOut(
        address token,
        address to,
        uint256 feeBps,
        uint256 amount
    ) private returns (uint256 owed) {
        HashExitStorage storage $ = _hashExit();
        uint256 part = $.roomMetered && $.room < amount ? $.room : amount;
        if (part == 0) return amount;
        uint256 fee = (part * feeBps) / BPS;
        (bool ok, bytes memory ret) = token.call(
            abi.encodeCall(IERC20.transfer, (to, part - fee))
        );
        if (
            !ok ||
            (ret.length != 0 && !abi.decode(ret, (bool))) ||
            (ret.length == 0 && token.code.length == 0)
        ) return amount;
        if (fee != 0) IERC20(token).safeTransfer(msg.sender, fee);
        if ($.roomMetered) $.room -= part;
        return amount - part;
    }

    /// @notice The emergency instant exits are bound to: the registry's declaration time, or the opening time.
    function hashExitEmergencyAt() external view returns (uint64) {
        return _hashExit().emergencyAt;
    }

    /// @notice When the door opened (0 while shut), by which kind, and the leaf count below which notes may leave.
    function hashExitOpening()
        external
        view
        returns (uint64 openedAt, uint8 openedBy, uint64 cutoffLeafCount)
    {
        HashExitStorage storage $ = _hashExit();
        return ($.openedAt, $.openedBy, $.cutoffLeafCount);
    }

    function claimOf(uint256 nf) external view returns (bytes32) {
        return _hashExit().claimOf[nf];
    }

    function payoutBinding(
        uint256 rk
    ) external view returns (HashExitLib.Binding memory) {
        return _hashExit().layout.bindingOf[rk];
    }

    /// @notice The digest one-time key `key` signs to bind `payout` at `feeBps` on this pool and chain.
    function payoutDigest(
        address payout,
        uint256 key,
        uint256 feeBps
    ) external view returns (bytes32) {
        return HashExitLib.payoutDigest(address(this), payout, key, feeBps);
    }
}
