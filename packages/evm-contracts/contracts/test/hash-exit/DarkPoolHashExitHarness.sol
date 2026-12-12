// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {DarkPool} from "../../DarkPool.sol";
import {MerkleTreeLib} from "../../libraries/MerkleTreeLib.sol";
import {NoteLib} from "../../libraries/NoteLib.sol";
import {OutflowLedger} from "../../libraries/OutflowLedger.sol";
import {GrumpkinNoPrecompile as Grumpkin} from "./GrumpkinNoPrecompile.sol";
import {HashExitLib} from "./HashExitLib.sol";

interface ICryptographicEmergency {
    function cryptographicEmergencySince() external view returns (uint64);
}

/**
 * @title DarkPoolHashExitHarness
 * @notice Test-only, never deployed: the pool with a hash-only exit beside its main door. The exit spends a note's
 *         own nullifier in the pool's one nullifier set, reads the pool's own note tree, and pays from the pool's
 *         balance, so a note that leaves by either door can never leave by the other. Its checks run in HashExitLib,
 *         which calls no precompile and no other contract.
 * @dev The door opens when the verifier registry has declared a cryptographic emergency, when the hard pauser (the
 *      security council) opens it, when someone shows a discrete log of the Grumpkin canary point, or when the BN254
 *      pairing precompile answers a fixed valid pairing with anything but 1. Every kind but the pairing canary holds the
 *      pool's main door (OutflowLedger: the soft pause stands, proof-verified exits wait out the shared episode); the
 *      registry's opening keys that hold on its declaration. The first opening saves a root over every pending leaf
 *      and fixes the cutoff at the leaf count; an exit needs a leaf below the cutoff and a root saved no later than the
 *      emergency. The emergency is the registry's declaration for that kind and the opening itself for the others. A
 *      registry opening in a later block than the declaration accepts only roots saved in a block before the
 *      declaration's, so no note made after the declaration leaves; one in the declaring block (a guardian batching
 *      both calls) also accepts the root it saves. An opening stands until it closes: the governor closes a declared
 *      or council opening (which releases the hold), anyone closes a pairing-canary opening once the pairing answers
 *      again, and a Grumpkin-canary opening never closes. The next opening after a close starts a new record with its
 *      own cutoff. Exits pay through the pool's outflow guards (OutflowLedger.payHashExit): what fits the window pays,
 *      the rest stays owed to the address, payable by anyone as room frees up. Storage sits in its own namespace.
 */
contract DarkPoolHashExitHarness is DarkPool {
    using MerkleTreeLib for MerkleTreeLib.Tree;
    uint8 public constant OPENED_BY_REGISTRY = 1;
    uint8 public constant OPENED_BY_COUNCIL = 2;
    uint8 public constant OPENED_BY_MISSING_PAIRING = 3;
    uint8 public constant OPENED_BY_GRUMPKIN_CANARY = 4;

    /// @dev The canary point H a deployment uses: x = keccak256("hisoka.howl.canary") mod p, plus the least i (here
    ///      4) for which x^3 - 17 is a square, and the even square root as y. Whoever shows k with k * G = +-H shows a
    ///      Grumpkin discrete log nobody was given. A test harness may take another point whose log it knows.
    uint256 public constant CANARY_X =
        13903906268057218735437516819473073097403025106818911175966298069762925047388;
    uint256 public constant CANARY_Y =
        3443558202865421321508759487088398039420622876972449810127795010152347510614;
    uint256 private constant CANARY_MIN_GAS = 500_000;
    uint256 private constant CANARY_RESERVE = 60_000;
    /// @dev Grumpkin's base field is BN254's scalar field; the pairing canary's G2 point negation is over BN254's
    ///      base field.
    uint256 private constant BN254_FQ =
        21888242871839275222246405745257275088696311157297823662689037894645226208583;

    /// @dev DarkPool's private TREE_LOCATION, CHECKPOINTS_LOCATION and OUTFLOW_LOCATION, recomputed by the same
    ///      ERC-7201 rule.
    bytes32 private constant POOL_TREE_LOCATION =
        0xbdd00c81e71bd165e3ff2099ca204334ffd58a8d7225a33b4761542b7a86e200;
    bytes32 private constant POOL_CHECKPOINTS_LOCATION =
        0x567c86e44c5f6ec2ea48aa9ce1a1104ff6b89037fe32404c4305b9cb240e7900;
    bytes32 private constant POOL_OUTFLOW_LOCATION =
        0xf1873f010b3f36d1b9166501a06a32c3ea42fdfeb791e092060305378d8c3d00;
    // keccak256(abi.encode(uint256(keccak256("hisoka.darkpool.hashexit")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant HASH_EXIT_LOCATION =
        0xc64644f8f18c576ca172a790ac8b857400bcdd8dfdf09a2316c296fd9c323900;

    ICryptographicEmergency public immutable emergencyRegistry;
    address public immutable pairingPrecompile;
    uint256 public immutable canaryX;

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
    }

    error UnknownRoot(uint256 root);
    error RootAfterEmergency(uint256 root, uint64 savedAt, uint64 emergencyAt);
    error ClaimMismatch(uint256 nullifier);
    error CanaryNeedsGas(uint256 left);
    error CanaryInconclusive();
    error PairingAnswers();
    error DoorShut();
    error DoorStaysOpen();
    error PairingStillMissing();
    error NotACanarySolution();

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
    event HashDoorClosed(uint8 indexed openedBy, address by);

    /// @custom:oz-upgrades-unsafe-allow constructor state-variable-immutable
    constructor(
        address emergencyRegistry_,
        address pairingPrecompile_,
        uint256 canaryX_
    ) {
        emergencyRegistry = ICryptographicEmergency(emergencyRegistry_);
        pairingPrecompile = pairingPrecompile_;
        canaryX = canaryX_;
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

    function _poolOutflow()
        private
        pure
        returns (DarkPool.OutflowStorage storage o)
    {
        assembly {
            o.slot := POOL_OUTFLOW_LOCATION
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
        _holdMainDoor(since);
    }

    /// @notice The security council opens the door directly.
    function openByCouncil() external onlyRole(HARD_PAUSER_ROLE) {
        _open(OPENED_BY_COUNCIL, uint64(block.timestamp));
        _holdMainDoor(0);
    }

    /// @notice Opens the door for anyone who shows `k` with k * G = +-H, the canary point: a Grumpkin discrete log
    ///         nobody was given, so evidence the curve broke. The same precompile-free arithmetic as the exit.
    function openOnGrumpkinCanary(uint256 k) external {
        if (!Grumpkin.mulHasX(Grumpkin.GX, Grumpkin.GY, k, canaryX))
            revert NotACanarySolution();
        _open(OPENED_BY_GRUMPKIN_CANARY, uint64(block.timestamp));
        _holdMainDoor(0);
    }

    /// @notice Closes the standing opening: the governor (UPGRADER_ROLE, the timelock) for a declared or council
    ///         opening, which also ends the main-door hold; anyone for a pairing-canary opening once the pairing
    ///         answers the fixed valid pairing again. A Grumpkin-canary opening never closes. The next opening starts a
    ///         new record with its own cutoff; owed claims stay payable.
    function closeHashDoor() external {
        HashExitStorage storage $ = _hashExit();
        uint8 kind = $.openedBy;
        if ($.openedAt == 0) revert DoorShut();
        if (kind == OPENED_BY_GRUMPKIN_CANARY) revert DoorStaysOpen();
        if (kind == OPENED_BY_MISSING_PAIRING) {
            if (!_pairingAnswers()) revert PairingStillMissing();
        } else {
            _checkRole(UPGRADER_ROLE);
            OutflowLedger.releaseMainDoorFor(
                _poolOutflow(),
                _exitStorage(),
                _pausableStorage()
            );
        }
        ($.cutoffLeafCount, $.openedAt, $.emergencyAt, $.openedBy) = (
            0,
            0,
            0,
            0
        );
        emit HashDoorClosed(kind, msg.sender);
    }

    function _holdMainDoor(uint64 declaredAt) private {
        OutflowLedger.holdMainDoorFor(
            _poolOutflow(),
            _exitStorage(),
            _pausableStorage(),
            declaredAt
        );
    }

    function _pairingAnswers() private view returns (bool) {
        (bool ok, bytes memory ret) = pairingPrecompile.staticcall(
            _validPairing()
        );
        return ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1;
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
        return
            _settle(
                HashExitLib.check(
                    $.layout,
                    $.openedAt != 0,
                    $.cutoffLeafCount,
                    o,
                    siblings,
                    k,
                    n,
                    a,
                    payout
                ),
                o,
                k.payoutWord != 0
            );
    }

    /// @notice Takes a note of a group address out by the hash-only door: as `hashExit`, with the group's door in
    ///         place of one owner's signature. On the group's first exit (or a rebind) at least its threshold of
    ///         members sign one binding of `payout` for every address of the group; later notes pay that binding.
    function hashExitGroup(
        HashExitLib.NoteOpening calldata o,
        uint256[] calldata siblings,
        HashExitLib.OwnerOpening calldata k,
        HashExitLib.NullifierWitness calldata n,
        HashExitLib.GroupDoor calldata g,
        address payout
    ) external nonReentrant returns (uint256 nf) {
        HashExitStorage storage $ = _hashExit();
        return
            _settle(
                HashExitLib.checkGroup(
                    $.layout,
                    $.openedAt != 0,
                    $.cutoffLeafCount,
                    o,
                    siblings,
                    k,
                    n,
                    g,
                    payout
                ),
                o,
                false
            );
    }

    /// @dev Checks the root against the emergency, spends the nullifier, pays what the room allows and books the rest
    ///      as a claim keyed by the binding's rk (or the payout bound in R).
    function _settle(
        HashExitLib.Checked memory c,
        HashExitLib.NoteOpening calldata o,
        bool boundInWord
    ) private returns (uint256 nf) {
        HashExitStorage storage $ = _hashExit();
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
                    boundInWord ? c.to : address(0),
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

    /// @notice A group's quorum binds (or rebinds, with a later key) where every address of the group pays.
    function bindGroupPayout(
        HashExitLib.GroupDoor calldata g,
        address payout
    ) external returns (uint256 rkG) {
        rkG = HashExitLib.bindGroup(_hashExit().layout, g, payout);
        emit PayoutBound(rkG, payout);
    }

    /// @dev Pays through the pool's outflow guards (OutflowLedger.payHashExit): what fits the window, the signed fee
    ///      share of the part paid at once to the submitter. A refused transfer to the payout pays nothing and leaves
    ///      the whole amount owed, so the nullifier stays spent and the claim stays rebindable. Returns what is still
    ///      owed.
    function _payOut(
        address token,
        address to,
        uint256 feeBps,
        uint256 amount
    ) private returns (uint256 owed) {
        return
            amount -
            OutflowLedger.payHashExit(
                _poolOutflow(),
                _exitStorage(),
                token,
                to,
                amount,
                msg.sender,
                feeBps
            );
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

    /// @notice The digest each signing member of group `rkG` signs with key `key` to bind `payout` at `feeBps` here.
    function groupPayoutDigest(
        uint256 rkG,
        address payout,
        uint256 key,
        uint256 feeBps
    ) external view returns (bytes32) {
        return
            HashExitLib.groupPayoutDigest(
                address(this),
                rkG,
                payout,
                key,
                feeBps
            );
    }
}
