// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {DarkPool} from "../DarkPool.sol";
// solhint-disable-next-line max-line-length
import {CIRCUIT_COUNT, CIRCUIT_COMPLIANCE_KEY, moduleContextIndex, moduleStatementLength, MODULE_OUTPUT_WORDS, PAIR_SIDE_WORDS, PAIR_NULLIFIER, PAIR_ROOT, PAIR_GIVE, PAIR_WANT, PAIR_PARTNER, PAIR_NOTES, PAIR_NULLIFIERS, PAIR_OUTPUTS, PAIR_MODULE} from "./CircuitIds.sol";
import {DarkPoolAdmin} from "./DarkPoolAdmin.sol";
import {MerkleTreeLib} from "./MerkleTreeLib.sol";
import {IDarkPoolPairSettlement} from "../interfaces/IDarkPoolPairSettlement.sol";
import {IPoolGuards} from "../interfaces/IPoolGuards.sol";
import {NO_BOUND} from "../interfaces/IDarkPoolSettlement.sol";

/**
 * @title DarkPoolModules
 * @notice DarkPool's settlement modules: their registration and switches, the one-proof settlement of a module
 *         statement, and the pair settlement of two side statements with the checks that make the pair conserve
 *         value. Kept out of the pool's runtime code for EIP-170 room.
 * @dev A linked public library like DarkPoolAdmin: DarkPool delegatecalls it from entrypoints that have already
 *      checked the caller's role, so it writes the pool's own namespaced storage, keeps the caller's msg.sender, and
 *      its events and errors come from the pool's address with the pool's declarations. It holds no state and no
 *      owner; a change ships only as a new DarkPool implementation through the upgrade path.
 */
library DarkPoolModules {
    using MerkleTreeLib for MerkleTreeLib.Tree;

    uint256 private constant MAX_MODULE_NULLIFIERS = 16;
    uint256 private constant MAX_MODULE_OUTPUTS = 16;
    uint256 private constant MAX_MODULE_EXTRAS = 8;

    /// @dev DarkPool's four module administration calls, whose roles the pool has checked: `data` is the whole call.
    function administer(
        DarkPool.SettlementStorage storage s,
        DarkPool.PairStorage storage ps,
        bytes calldata data
    ) external {
        bytes4 selector = bytes4(data);
        bytes calldata args = data[4:];
        if (selector == DarkPool.registerSettlementModule.selector) {
            _register(s, ps, args);
            return;
        }
        if (selector == DarkPool.setModuleVerifier.selector) {
            (address controller, address newVerifier) = abi.decode(
                args,
                (address, address)
            );
            DarkPool.SettlementModule storage m = _registered(s, controller);
            DarkPoolAdmin.requireVerifierCode(newVerifier);
            _admitVerifier(ps, newVerifier, m.extraCount == PAIR_MODULE);
            m.verifier = newVerifier;
            emit DarkPool.ModuleVerifierUpdated(controller, newVerifier);
            return;
        }
        bool disable = selector == DarkPool.disableModule.selector;
        if (!disable && selector != DarkPool.enableModule.selector)
            revert DarkPool.UnknownSelector(selector);
        address module = abi.decode(args, (address));
        DarkPool.SettlementModule storage r = _registered(s, module);
        if (disable) {
            if (!r.active) revert DarkPool.ModuleAlreadyDisabled(module);
            r.active = false;
            emit DarkPool.ModuleDisabled(module, msg.sender);
            return;
        }
        if (r.active) revert DarkPool.ModuleAlreadyEnabled(module);
        r.active = true;
        emit DarkPool.ModuleEnabled(module);
    }

    function _register(
        DarkPool.SettlementStorage storage s,
        DarkPool.PairStorage storage ps,
        bytes calldata args
    ) private {
        (
            address controller,
            address moduleVerifier,
            uint8 nullifierCount,
            uint8 outputCount,
            uint8 extraCount,
            uint32 maxPast,
            uint32 maxFuture
        ) = abi.decode(
                args,
                (address, address, uint8, uint8, uint8, uint32, uint32)
            );
        if (controller == address(0)) revert DarkPool.ZeroAddress();
        // An EOA controller would reduce the module gate to whoever holds that key.
        if (controller.code.length == 0) revert DarkPool.ControllerHasNoCode();
        if (s.modules[controller].verifier != address(0))
            revert DarkPool.ModuleAlreadyRegistered(controller);
        DarkPoolAdmin.requireVerifierCode(moduleVerifier);
        bool pair = extraCount == PAIR_MODULE;
        // A module that consumes no note would be a pure mint. No one-proof statement may have the side statement's
        // length, so a pair verifier accepts nothing `settle` could hand it.
        if (
            pair
                ? nullifierCount != PAIR_NULLIFIERS ||
                    outputCount != PAIR_OUTPUTS
                : nullifierCount == 0 ||
                    nullifierCount > MAX_MODULE_NULLIFIERS ||
                    outputCount == 0 ||
                    outputCount > MAX_MODULE_OUTPUTS ||
                    extraCount > MAX_MODULE_EXTRAS ||
                    moduleStatementLength(
                        nullifierCount,
                        outputCount,
                        extraCount
                    ) ==
                    PAIR_SIDE_WORDS
        ) revert DarkPool.InvalidModuleLayout();
        _admitVerifier(ps, moduleVerifier, pair);

        s.modules[controller] = DarkPool.SettlementModule({
            verifier: moduleVerifier,
            nullifierCount: nullifierCount,
            outputCount: outputCount,
            extraCount: extraCount,
            maxPast: maxPast,
            maxFuture: maxFuture,
            active: true
        });
        emit DarkPool.ModuleRegistered(
            controller,
            moduleVerifier,
            nullifierCount,
            outputCount,
            extraCount,
            maxPast,
            maxFuture
        );
    }

    /// @dev A pair module's verifier joins the set `settle` and the circuit slots refuse, by address and by code hash,
    ///      for good, unless a circuit slot already holds it or its code; any other module's verifier must not be in
    ///      the set. The slots are read through the pool's own getter, which this library runs as. A verifier in no slot
    ///      now (a standby, a retired one) is the registry's to refuse; two proxies or clones of one code count as one.
    function _admitVerifier(
        DarkPool.PairStorage storage ps,
        address verifier,
        bool pair
    ) private {
        if (!pair) {
            DarkPoolAdmin.requireNotPairVerifier(ps, verifier);
            return;
        }
        bytes32 code = verifier.codehash;
        for (uint256 id; id < CIRCUIT_COUNT; ++id) {
            address held = DarkPool(payable(address(this))).verifier(id);
            if (
                held != address(0) &&
                (held == verifier || held.codehash == code)
            ) revert DarkPool.PairVerifierAlone(verifier);
        }
        ps.verifiers[verifier] = true;
        ps.codeHashes[code] = true;
    }

    function _registered(
        DarkPool.SettlementStorage storage s,
        address controller
    ) private view returns (DarkPool.SettlementModule storage m) {
        m = s.modules[controller];
        if (m.verifier == address(0)) revert DarkPool.UnknownModule(controller);
    }

    /// @dev DarkPool.settle and DarkPool.settlePair for the module `msg.sender` controls; `args` is the entry's
    ///      arguments. One proof: the module's statement context (_requireModuleStatement), canonical words and proof,
    ///      then the nullifiers from the first, then each output note (leaf, eph_pub.x, 5-word ciphertext) after the
    ///      root, then ModuleSettled. Refused for a verifier any pair module was given, by address or by code hash: a
    ///      side statement alone conserves nothing. Returns the bound hash and pairing key the pool keeps as its last
    ///      action. Refused once only the exits' leaves of the tree are left.
    function settle(
        bytes calldata args,
        bool pair,
        DarkPool.SettlementStorage storage s,
        DarkPool.PairStorage storage ps,
        MerkleTreeLib.Tree storage tree,
        DarkPool.NullifierStorage storage nf,
        DarkPool.ContextStorage storage c,
        DarkPool.ComplianceStorage storage cs,
        address keystore
    ) external returns (uint256, uint256) {
        tree.requireEntryRoom();
        DarkPool.SettlementModule memory m = s.modules[msg.sender];
        if (m.verifier == address(0)) revert DarkPool.UnknownModule(msg.sender);
        if (!m.active) revert DarkPool.ModuleNotActive(msg.sender);
        if (pair) return _settlePair(args, m, tree, nf, c, cs, keystore);
        DarkPoolAdmin.requireNotPairVerifier(ps, m.verifier);
        (bytes memory proof, bytes32[] memory pi) = abi.decode(
            args,
            (bytes, bytes32[])
        );
        uint256 first = _requireModuleStatement(pi, m, tree, c, cs, keystore);
        DarkPoolAdmin.verifyCanonical(m.verifier, proof, pi);

        uint256 rootIndex = first + m.nullifierCount;
        for (uint256 i = first; i < rootIndex; ++i) _spend(nf, pi[i]);
        uint256 firstLeafIndex = tree.nextLeafIndex;
        _insertNotes(pi, rootIndex + 1, tree);
        emit DarkPool.ModuleSettled(msg.sender, firstLeafIndex, m.outputCount);
        return (uint256(pi[0]), uint256(pi[first]));
    }

    /// @dev A module statement against this pool's state (layout: CircuitIds.moduleStatementLength): its length, then
    ///      for every party the spend words a spend statement carries (root time, keystore root and hook root over
    ///      the one note root) and the module's rule on that party's proof time, and the compliance key at [4,5].
    ///      The bound hashes are the module's to check: it alone knows the actions they commit to. Returns where the
    ///      nullifiers start.
    function _requireModuleStatement(
        bytes32[] memory pi,
        DarkPool.SettlementModule memory m,
        MerkleTreeLib.Tree storage tree,
        DarkPool.ContextStorage storage c,
        DarkPool.ComplianceStorage storage cs,
        address keystore
    ) private view returns (uint256 nullifiers) {
        uint256 k = m.nullifierCount;
        if (pi.length != moduleStatementLength(k, m.outputCount, m.extraCount))
            revert DarkPool.InvalidInputsLength();
        nullifiers = moduleContextIndex(k) + m.extraCount;
        bytes32 root = pi[nullifiers + k];
        for (uint256 p; p < k; ++p) {
            _requireParty(
                pi,
                moduleContextIndex(p),
                root,
                m,
                tree,
                c,
                keystore
            );
        }
        DarkPoolAdmin.requireComplianceKey(cs, pi[4], pi[5]);
    }

    /// @dev One party: its spend words at `at + 1..3` over `root`, and the module's rule on its proof time. The proof
    ///      time comes from the prover and may be near 2^64, so the bounds use subtraction only.
    function _requireParty(
        bytes32[] memory pi,
        uint256 at,
        bytes32 root,
        DarkPool.SettlementModule memory m,
        MerkleTreeLib.Tree storage tree,
        DarkPool.ContextStorage storage c,
        address keystore
    ) private view {
        DarkPoolAdmin.requirePartyWords(
            uint256(pi[at + 1]),
            pi[at + 2],
            uint256(pi[at + 3]),
            root,
            tree,
            c,
            keystore
        );
        uint256 ts = uint64(uint256(pi[at + 1]));
        if (
            m.maxPast != NO_BOUND &&
            ts < block.timestamp &&
            block.timestamp - ts > m.maxPast
        ) revert DarkPool.TimestampInvalid();
        if (
            m.maxFuture != NO_BOUND &&
            ts > block.timestamp &&
            ts - block.timestamp > m.maxFuture
        ) revert DarkPool.TimestampInvalid();
    }

    /// @dev Two side statements as one swap, A first (layout: CircuitIds.PAIR_SIDE_WORDS). In order: the words both
    ///      statements must agree on (_requirePairWords), both nullifiers unspent, the one compliance key accepted,
    ///      each side's spend words under its own root and the module's rule on its proof time, canonical words and
    ///      both proofs under the module's verifier. Then A's nullifier and B's, A's three notes and B's, and
    ///      ModuleSettled. The bound hashes are the module's to check. Returns A's bound hash and nullifier.
    function _settlePair(
        bytes calldata args,
        DarkPool.SettlementModule memory m,
        MerkleTreeLib.Tree storage tree,
        DarkPool.NullifierStorage storage nf,
        DarkPool.ContextStorage storage c,
        DarkPool.ComplianceStorage storage cs,
        address keystore
    ) private returns (uint256, uint256) {
        if (m.extraCount != PAIR_MODULE)
            revert DarkPool.NotPairModule(msg.sender);
        (
            IDarkPoolPairSettlement.Side memory sideA,
            IDarkPoolPairSettlement.Side memory sideB
        ) = abi.decode(
                args,
                (IDarkPoolPairSettlement.Side, IDarkPoolPairSettlement.Side)
            );
        bytes32[] memory a = sideA.publicInputs;
        bytes32[] memory b = sideB.publicInputs;
        _requirePairWords(a, b);
        if (
            nf.isNullifierSpent[a[PAIR_NULLIFIER]] ||
            nf.isNullifierSpent[b[PAIR_NULLIFIER]]
        ) revert DarkPool.NullifierAlreadySpent();
        DarkPoolAdmin.requireComplianceKey(cs, a[4], a[5]);
        _requireParty(a, 0, a[PAIR_ROOT], m, tree, c, keystore);
        _requireParty(b, 0, b[PAIR_ROOT], m, tree, c, keystore);
        DarkPoolAdmin.verifyCanonical(m.verifier, sideA.proof, a);
        DarkPoolAdmin.verifyCanonical(m.verifier, sideB.proof, b);

        _spend(nf, a[PAIR_NULLIFIER]);
        _spend(nf, b[PAIR_NULLIFIER]);
        uint256 firstLeafIndex = tree.nextLeafIndex;
        _insertNotes(a, PAIR_NOTES, tree);
        _insertNotes(b, PAIR_NOTES, tree);
        emit DarkPool.ModuleSettled(msg.sender, firstLeafIndex, PAIR_OUTPUTS);
        return (uint256(a[0]), uint256(a[PAIR_NULLIFIER]));
    }

    /// @dev What two side statements must agree on before either proof is worth checking. Each side's proof shows
    ///      it burned its change, its fee and what it gives, and minted what it wants; the crossed leg equalities make
    ///      what one side mints exactly what the other gives, so the pair creates nothing. Distinct nullifiers keep one
    ///      note from standing behind both sides, one compliance key opens all six notes, and a partner word ties a
    ///      proof to the one counterparty it was made for, or to anyone when zero.
    function _requirePairWords(
        bytes32[] memory a,
        bytes32[] memory b
    ) private pure {
        if (a.length != PAIR_SIDE_WORDS || b.length != PAIR_SIDE_WORDS)
            revert DarkPool.InvalidInputsLength();
        if (a[PAIR_NULLIFIER] == b[PAIR_NULLIFIER])
            revert DarkPool.PairNullifierRepeated(a[PAIR_NULLIFIER]);
        _requireLeg(a[PAIR_GIVE], b[PAIR_WANT]);
        _requireLeg(b[PAIR_GIVE], a[PAIR_WANT]);
        if (a[4] != b[4] || a[5] != b[5])
            revert DarkPool.PairComplianceKeyMismatch();
        _requirePartner(a[PAIR_PARTNER], b[PAIR_NULLIFIER]);
        _requirePartner(b[PAIR_PARTNER], a[PAIR_NULLIFIER]);
    }

    function _requireLeg(bytes32 give, bytes32 want) private pure {
        if (give != want) revert DarkPool.PairLegMismatch(give, want);
    }

    function _requirePartner(bytes32 partner, bytes32 nullifier) private pure {
        if (partner != 0 && partner != nullifier)
            revert DarkPool.PairPartnerMismatch(partner, nullifier);
    }

    /// @dev The views the pool's fallback serves from here: IPoolGuards.complianceKeyVerifier, and
    ///      IDarkPoolPairSettlement.checkPair for any other selector. `input` is the whole call.
    function read(
        bytes calldata input,
        DarkPool.VerifierStorage storage v
    ) external view returns (bytes memory) {
        if (bytes4(input) == IPoolGuards.complianceKeyVerifier.selector)
            return abi.encode(v.verifiers[CIRCUIT_COMPLIANCE_KEY]);
        (
            address verifier,
            IDarkPoolPairSettlement.Side memory a,
            IDarkPoolPairSettlement.Side memory b
        ) = abi.decode(
                input[4:],
                (
                    address,
                    IDarkPoolPairSettlement.Side,
                    IDarkPoolPairSettlement.Side
                )
            );
        _requirePairWords(a.publicInputs, b.publicInputs);
        DarkPoolAdmin.verifyCanonical(verifier, a.proof, a.publicInputs);
        DarkPoolAdmin.verifyCanonical(verifier, b.proof, b.publicInputs);
        return "";
    }

    function _spend(
        DarkPool.NullifierStorage storage nf,
        bytes32 nullifier
    ) private {
        if (nf.isNullifierSpent[nullifier])
            revert DarkPool.NullifierAlreadySpent();
        nf.isNullifierSpent[nullifier] = true;
        emit DarkPool.NullifierSpent(nullifier);
    }

    /// @dev Inserts every note from `from` to the end of `pi`: leaf, eph_pub.x and a 5-word ciphertext each.
    function _insertNotes(
        bytes32[] memory pi,
        uint256 from,
        MerkleTreeLib.Tree storage tree
    ) private {
        for (uint256 at = from; at < pi.length; at += MODULE_OUTPUT_WORDS) {
            bytes32 leaf = pi[at];
            bytes32[5] memory ct = [
                pi[at + 2],
                pi[at + 3],
                pi[at + 4],
                pi[at + 5],
                pi[at + 6]
            ];
            emit DarkPool.NewNote(
                tree.insert(leaf),
                leaf,
                uint256(pi[at + 1]),
                ct
            );
        }
    }
}
