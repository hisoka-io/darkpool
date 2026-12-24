// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {LibPoseidon2Yul} from "../Poseidon/LibPoseidon2Yul.sol";
import {CIRCUIT_DEPOSIT, CIRCUIT_TRANSFER, CIRCUIT_JOIN, CIRCUIT_SPLIT} from "./CircuitIds.sol";

/**
 * @title NoteLib
 * @notice Contract side of the note format (docs/design/note-format.md): Jubjub key checks, the packed
 * asset id, the capacity-tagged Poseidon2 sponge, the note core and leaf, the rule slot hash, the sender record's
 * data hash, the bound-parameters hash with each action's parameters, and the time word. Every value here MUST
 * match circuits-circom/circuits/lib and wallets/src/note.
 */
library NoteLib {
    /// @dev BLS12-381 scalar field: Jubjub's base field.
    uint256 internal constant FR =
        0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    /// @dev Jubjub's Edwards d = -10240/10241 mod FR; its a is -1.
    uint256 internal constant JUBJUB_D =
        0x2a9318e74bfa2b48f5fd9207e6bd7fd4292d7f6d37579d2601065fd6d6343eb1;

    uint256 internal constant TAG_CORE = 0xa9d4f7b128b7a98a;
    uint256 internal constant TAG_LEAF = 0x450c025ae6a1c343;
    uint256 internal constant TAG_OWNER = 0x665812e0bacdba9a;
    uint256 internal constant TAG_HANDLE = 0x4577f17b553a6373;
    uint256 internal constant TAG_OWNER_ACCOUNT = 0x1872ffb67dc742d1;
    uint256 internal constant TAG_RECOVERY = 0x5e73e7b8605f2c29;
    uint256 internal constant TAG_OWNER_AUTHORITY = 0x321263f55cacb2d1;
    uint256 internal constant TAG_RULE = 0x615ec4df74acccdd;

    /// @dev keccak256("hisoka.howl.bound")
    bytes32 internal constant BOUND_DOMAIN =
        0x80e1c7f7a3f67e8a0022726373a2a914ef0ea9df25b518cba2132d455506c55c;
    /// @dev First word of every actionParams preimage, keccak256("hisoka.howl.action.<kind>"), so two actions that
    /// share a circuit id can never present one another's parameters.
    bytes32 internal constant ACTION_WITHDRAW =
        0x888d58be6802d494c1a05b5adf2df53714535b44a7f63bdba52f99d4fd0dc6f3;
    bytes32 internal constant ACTION_FEE =
        0x3e9390930275558e8d3185ce9d5d0ebd8f3cda6e4885f5feb8248f696afcd0ac;
    bytes32 internal constant ACTION_COMPLETION =
        0xb9d91c9418884068291dbffb489589218ee7a6161fdf03b8aeb47b71b7b4eaae;
    bytes32 internal constant ACTION_POSTING =
        0xdf0526a3463e486fed5ee580b24136c725955fc1829b614ab00470aa51744689;
    bytes32 internal constant ACTION_SWAP =
        0x73a3a2a51ae18cc9bd9bb9172cc543f6f448c162ec036a522dd1eaf3db6a82bb;
    bytes32 internal constant ACTION_DEPOSIT =
        0x663cbe182ce9940a855f3e8986d64a037f2f8f4e1e24bcc9bd8dedb63fb3e983;
    bytes32 internal constant ACTION_TRANSFER =
        0x68c90df67c3f873724c5a6564b35e079faae23226fb434b365115097d1cd684a;
    bytes32 internal constant ACTION_JOIN =
        0x19fd6612ccef4683c03ea3cbe92eba5af339198d5f1e69f84c964f41732d7292;
    bytes32 internal constant ACTION_SPLIT =
        0x7068f5a4c142fa7fdfe4a5cded7ed01999692bd6c6f3aec6ec483dd085054bbc;
    /// @dev keccak256("hisoka.howl.fee"): first word of a fee withdraw's intent hash.
    bytes32 internal constant FEE_DOMAIN =
        0xa6cc05215bda9de192169497400a03cde0ba0454220672171fc58d1b4968edc3;
    /// @dev keccak256("hisoka.howl.intent.no_call"): the intent of a withdraw that pays its recipient without asking
    /// it, for an address that may hold code by the time the withdraw lands.
    bytes32 internal constant INTENT_NO_CALL =
        0x97329ddaa49d760aaa8a37e8241301fa55b3fbf8e6d71b8561527fa2224c7b56;

    uint256 internal constant ASSET_KIND_ERC20 = 0;

    error TokenZero();
    error ChainIdOutOfRange(uint256 chainId);
    error AssetKindUnsupported(uint256 kind);
    error AssetChainMismatch(uint256 assetChainId, uint256 localChainId);
    error AssetIdOutOfRange(uint256 assetId);
    error InvalidJubjubPoint(uint256 x, uint256 y);
    error OwnerTagOutOfRange(uint256 tag);
    error RecoveryKeyOutOfRange(uint256 rk);
    error RecoveryPayoutOutOfRange(uint256 payout);
    error SubmitterMismatch(address expected, address actual);
    error BoundParamsExpired(uint64 expiry, uint256 nowTimestamp);
    error NonCanonicalField(uint256 value);
    error NoteValueOutOfRange(uint256 value);
    error TimeWordOutOfRange(uint256 word);
    error CompletionWithoutCores();
    error ActionParamsRequired(uint256 circuitId);

    /// @dev A partial note's core with the asset and least value it may be completed with.
    struct CoreBound {
        uint256 core;
        uint256 assetId;
        uint256 minValue;
    }

    /// @notice True when (x, y) is a canonical point of Jubjub over Fr in the note format's coordinate order: x is the
    /// Edwards y, which negation keeps, and y the Edwards x, so x^2 - y^2 = 1 + d * x^2 * y^2.
    /// @dev Curve membership only. Jubjub has cofactor 8: the identity (1, 0), the seven other points of order 2, 4
    /// and 8, and every point outside the prime-order subgroup pass.
    function isOnJubjub(uint256 x, uint256 y) internal pure returns (bool) {
        if (x >= FR || y >= FR) return false;
        uint256 xx = mulmod(x, x, FR);
        uint256 yy = mulmod(y, y, FR);
        return
            addmod(xx, FR - yy, FR) ==
            addmod(1, mulmod(JUBJUB_D, mulmod(xx, yy, FR), FR), FR);
    }

    function requireJubjubPoint(uint256 x, uint256 y) internal pure {
        if (!isOnJubjub(x, y)) revert InvalidJubjubPoint(x, y);
    }

    /// @notice asset_id = token + chain_id * 2^160 + kind * 2^224, with kind 0 (ERC-20).
    function assetId(
        address token,
        uint256 chainId
    ) internal pure returns (uint256) {
        if (token == address(0)) revert TokenZero();
        if (chainId == 0 || chainId >> 64 != 0)
            revert ChainIdOutOfRange(chainId);
        return uint256(uint160(token)) | (chainId << 160);
    }

    /// @notice Decodes an asset id a proof committed to and requires an ERC-20 of this chain.
    function localToken(uint256 id) internal view returns (address) {
        if (id >> 232 != 0) revert AssetIdOutOfRange(id);
        uint256 kind = id >> 224;
        if (kind != ASSET_KIND_ERC20) revert AssetKindUnsupported(kind);
        uint256 chainId = (id >> 160) & type(uint64).max;
        if (chainId != block.chainid)
            revert AssetChainMismatch(chainId, block.chainid);
        address token = address(uint160(id));
        if (token == address(0)) revert TokenZero();
        return token;
    }

    /// @notice Poseidon2 (t = 4, rate 3) with IV = len * 2^64 + tag in the capacity word. tag 0 is plain Poseidon2.
    /// @dev tag MUST be below 2^64; every caller passes a constant of this library. Inputs must be canonical, as
    /// the circuits' Field inputs are, so two calldata values never share a digest.
    function taggedHash(
        uint256 tag,
        uint256[] memory input
    ) internal pure returns (uint256) {
        uint256 n = input.length;
        for (uint256 k; k < n; ++k) {
            if (input[k] >= FR) revert NonCanonicalField(input[k]);
        }
        uint256 s0;
        uint256 s1;
        uint256 s2;
        uint256 s3 = (n << 64) + tag;
        uint256 i;
        // A permutation output and an input are both below FR, and 2 * FR < 2^256, so the sums cannot overflow.
        for (; i + 3 <= n; i += 3) {
            (s0, s1, s2, s3) = LibPoseidon2Yul.permutation(
                s0 + input[i],
                s1 + input[i + 1],
                s2 + input[i + 2],
                s3
            );
        }
        uint256 rem = n - i;
        if (n == 0 || rem != 0) {
            if (rem > 0) s0 += input[i];
            if (rem > 1) s1 += input[i + 1];
            (s0, , , ) = LibPoseidon2Yul.permutation(s0, s1, s2, s3);
        }
        return s0;
    }

    /// @notice core = H_CORE([version, note_type, conditions_hash, owner, psi, parents, c_mint_x]), in that order.
    function noteCore(
        uint256[7] memory preimage
    ) internal pure returns (uint256) {
        uint256[] memory input = new uint256[](7);
        for (uint256 k; k < 7; ++k) input[k] = preimage[k];
        return taggedHash(TAG_CORE, input);
    }

    /// @notice leaf = H_LEAF([core, asset_id, value]): what the pool inserts when it supplies asset and value.
    /// @dev Refuses what no circuit can spend: a value of 2^128 or more, or an asset id above the packed head's
    /// 232 bits.
    function noteLeaf(
        uint256 core,
        uint256 id,
        uint256 value
    ) internal pure returns (uint256) {
        if (value >> 128 != 0) revert NoteValueOutOfRange(value);
        if (id >> 232 != 0) revert AssetIdOutOfRange(id);
        uint256[] memory input = new uint256[](3);
        input[0] = core;
        input[1] = id;
        input[2] = value;
        return taggedHash(TAG_LEAF, input);
    }

    /// @notice conditions_hash = H_RULE([kind, w0, ..., w7]), unused words 0. Kind numbers are provisional until the
    /// first rule circuit ships; no circuit accepts a non-zero conditions_hash yet.
    function ruleHash(
        uint256 kind,
        uint256[8] memory words
    ) internal pure returns (uint256) {
        uint256[] memory input = new uint256[](9);
        input[0] = kind;
        for (uint256 k; k < 8; ++k) input[k + 1] = words[k];
        return taggedHash(TAG_RULE, input);
    }

    /// @notice Completes words 0 and 1 of a partial note's ciphertext, which the proof encrypted with asset and value
    /// at zero. The cipher only adds, and a partial note's stream is keyed by its content key and core, which excludes
    /// asset and value, so the result is the ciphertext of the completed note under that same stream.
    /// @dev Same ranges as noteLeaf; both words must be canonical, as the proof outputs them.
    function completeCiphertextHead(
        uint256 ct0,
        uint256 ct1,
        uint256 id,
        uint256 value
    ) internal pure returns (uint256, uint256) {
        if (ct0 >= FR) revert NonCanonicalField(ct0);
        if (ct1 >= FR) revert NonCanonicalField(ct1);
        if (value >> 128 != 0) revert NoteValueOutOfRange(value);
        if (id >> 232 != 0) revert AssetIdOutOfRange(id);
        return (addmod(ct0, id, FR), addmod(ct1, value, FR));
    }

    /// @notice data_hash of the event data an action emits: keccak256 of its 64-byte sender record followed by its
    /// rule blob, 32 bytes per word. The record is always exactly 64 bytes, so the split is unambiguous, and with no
    /// blob this is keccak256(abi.encode(r0, r1)).
    /// @dev Every word must be canonical, as every record, filler and encrypted rule word the wallet writes is, so a
    /// non-canonical word (which would mark hand-made event data) never binds.
    function dataHash(
        uint256 r0,
        uint256 r1,
        uint256[] memory ruleBlob
    ) internal pure returns (bytes32) {
        if (r0 >= FR) revert NonCanonicalField(r0);
        if (r1 >= FR) revert NonCanonicalField(r1);
        uint256 n = ruleBlob.length;
        for (uint256 k; k < n; ++k) {
            if (ruleBlob[k] >= FR) revert NonCanonicalField(ruleBlob[k]);
        }
        return keccak256(abi.encodePacked(r0, r1, ruleBlob));
    }

    /// @notice A key owner, owner = H_OWNER([AK.x, NK.x, R]); both keys must be Jubjub points and the recovery
    /// word R non-zero and canonical. The owner commits to AK.x only: AK and -AK name one owner.
    function owner(
        uint256 akX,
        uint256 akY,
        uint256 nkX,
        uint256 nkY,
        uint256 recovery
    ) internal pure returns (uint256) {
        requireJubjubPoint(akX, akY);
        requireJubjubPoint(nkX, nkY);
        requireOwnerTag(recovery);
        uint256[] memory input = new uint256[](3);
        input[0] = akX;
        input[1] = nkX;
        input[2] = recovery;
        return taggedHash(TAG_OWNER, input);
    }

    /// @notice R = H_RECOVERY([rk, payout]): the recovery word an address carries. rk is the address's hash-only
    /// recovery key, non-zero and canonical; payout is zero or a 160-bit address bound in advance.
    function recoveryWord(
        uint256 rk,
        uint256 payout
    ) internal pure returns (uint256) {
        if (rk == 0 || rk >= FR) revert RecoveryKeyOutOfRange(rk);
        if (payout >> 160 != 0) revert RecoveryPayoutOutOfRange(payout);
        uint256[] memory input = new uint256[](2);
        input[0] = rk;
        input[1] = payout;
        return taggedHash(TAG_RECOVERY, input);
    }

    /// @notice W = H_OWNER_AUTHORITY([AK_d.x, AK_d.y, R]): an account owner's tag, committing to the address's
    /// request key and its recovery word. Refuses R = 0, which the circuit cannot see through W.
    function authorityWord(
        uint256 akX,
        uint256 akY,
        uint256 recovery
    ) internal pure returns (uint256) {
        requireJubjubPoint(akX, akY);
        requireOwnerTag(recovery);
        uint256[] memory input = new uint256[](3);
        input[0] = akX;
        input[1] = akY;
        input[2] = recovery;
        return taggedHash(TAG_OWNER_AUTHORITY, input);
    }

    /// @notice handle = H_HANDLE([account_id, blind]): what an account address carries in place of AK.
    function handle(
        uint256 accountId,
        uint256 blind
    ) internal pure returns (uint256) {
        uint256[] memory input = new uint256[](2);
        input[0] = accountId;
        input[1] = blind;
        return taggedHash(TAG_HANDLE, input);
    }

    /// @notice An account owner, H_OWNER_ACCOUNT([handle, NK.x, W]); NK must be a Jubjub point and the owner tag
    /// W (authorityWord) non-zero and canonical.
    function accountOwner(
        uint256 handle_,
        uint256 nkX,
        uint256 nkY,
        uint256 ownerTag
    ) internal pure returns (uint256) {
        requireJubjubPoint(nkX, nkY);
        requireOwnerTag(ownerTag);
        uint256[] memory input = new uint256[](3);
        input[0] = handle_;
        input[1] = nkX;
        input[2] = ownerTag;
        return taggedHash(TAG_OWNER_ACCOUNT, input);
    }

    function requireOwnerTag(uint256 tag) private pure {
        if (tag == 0 || tag >= FR) revert OwnerTagOutOfRange(tag);
    }

    /// @notice The bound_params_hash public input every circuit signs, as this pool recomputes it.
    /// @param circuitId the verifier slot the proof is checked against
    /// @param submitter the only allowed msg.sender, or zero for anyone
    /// @param expiry the last valid block timestamp, or zero for none
    /// @param actionParams the action's own parameters (the *ActionParams functions below), or zero
    /// @param recordHash dataHash of the 64-byte sender record the action emits
    function boundParamsHash(
        uint256 circuitId,
        address submitter,
        uint64 expiry,
        bytes32 actionParams,
        bytes32 recordHash
    ) internal view returns (uint256) {
        return
            boundParamsHashFor(
                block.chainid,
                address(this),
                circuitId,
                submitter,
                expiry,
                actionParams,
                recordHash
            );
    }

    function boundParamsHashFor(
        uint256 chainId,
        address pool,
        uint256 circuitId,
        address submitter,
        uint64 expiry,
        bytes32 actionParams,
        bytes32 recordHash
    ) internal pure returns (uint256) {
        return
            uint256(
                keccak256(
                    abi.encode(
                        BOUND_DOMAIN,
                        chainId,
                        pool,
                        circuitId,
                        submitter,
                        expiry,
                        actionParams,
                        recordHash
                    )
                )
            ) % FR;
    }

    /// @notice actionParams of the actions with no parameters of their own (deposit, transfer, join, split):
    /// keccak256(abi.encode(ACTION_<kind>)), so each still carries its own domain word and no bound hash of one
    /// kind can stand for another even if circuit ids were ever shared.
    function plainActionParams(
        uint256 circuitId
    ) internal pure returns (bytes32 params) {
        bytes32 domain;
        if (circuitId == CIRCUIT_DEPOSIT) domain = ACTION_DEPOSIT;
        else if (circuitId == CIRCUIT_TRANSFER) domain = ACTION_TRANSFER;
        else if (circuitId == CIRCUIT_JOIN) domain = ACTION_JOIN;
        else if (circuitId == CIRCUIT_SPLIT) domain = ACTION_SPLIT;
        else revert ActionParamsRequired(circuitId);
        return keccak256(abi.encode(domain));
    }

    /// @notice actionParams of a withdraw. The recipient is also the statement's field input
    /// uint256(uint160(recipient)); the pool hashes that same value here.
    function withdrawActionParams(
        address recipient,
        bytes32 intentHash
    ) internal pure returns (bytes32) {
        return keccak256(abi.encode(ACTION_WITHDRAW, recipient, intentHash));
    }

    /// @notice actionParams of a relayer fee: a withdraw to the payment adapter whose intent is feeIntentHash. Its
    /// own domain word means a fee proof never verifies where a plain withdraw is expected.
    function feeActionParams(
        address adapter,
        bytes32 intentHash
    ) internal pure returns (bytes32) {
        return keccak256(abi.encode(ACTION_FEE, adapter, intentHash));
    }

    /// @dev Refuses what no posting proof or wallet commits to: a non-canonical core, an asset id above the packed
    /// head's 232 bits, a minimum of 2^128 or more.
    function _checkCoreBound(
        uint256 core,
        uint256 id,
        uint256 minValue
    ) private pure {
        if (core >= FR) revert NonCanonicalField(core);
        if (id >> 232 != 0) revert AssetIdOutOfRange(id);
        if (minValue >> 128 != 0) revert NoteValueOutOfRange(minValue);
    }

    /// @notice actionParams of an adaptor spend that completes partial notes in the same transaction.
    function completionActionParams(
        address target,
        bytes32 callHash,
        CoreBound[] memory cores,
        address refund,
        uint64 expiry
    ) internal pure returns (bytes32) {
        uint256 n = cores.length;
        if (n == 0) revert CompletionWithoutCores();
        for (uint256 k; k < n; ++k) {
            _checkCoreBound(cores[k].core, cores[k].assetId, cores[k].minValue);
        }
        return
            keccak256(
                abi.encode(
                    ACTION_COMPLETION,
                    target,
                    callHash,
                    cores,
                    refund,
                    expiry
                )
            );
    }

    /// @notice actionParams of a public payer's posting of a partial note.
    function postingActionParams(
        uint256 core,
        uint256 id,
        uint256 minValue,
        address refundTo,
        uint64 expiry
    ) internal pure returns (bytes32) {
        _checkCoreBound(core, id, minValue);
        return
            keccak256(
                abi.encode(ACTION_POSTING, core, id, minValue, refundTo, expiry)
            );
    }

    /// @notice actionParams of one party's side of a private swap: its salted terms commitment, which the settle
    ///         circuit recomputes from the values it enforces, so the terms never reach the chain.
    function swapActionParams(
        uint256 termsCommitment
    ) internal pure returns (bytes32) {
        if (termsCommitment >= FR) revert NonCanonicalField(termsCommitment);
        return keccak256(abi.encode(ACTION_SWAP, termsCommitment));
    }

    /// @notice intent_hash of a fee withdraw. pairedKey is the paired action's first input nullifier; for a deposit,
    /// its output leaf; for a completed posting, the leaf it inserts, since one core may take many payments.
    function feeIntentHash(
        uint256 pairedBoundHash,
        uint256 pairedKey,
        bytes32 noxPaymentId
    ) internal pure returns (bytes32) {
        if (pairedBoundHash >= FR) revert NonCanonicalField(pairedBoundHash);
        if (pairedKey >= FR) revert NonCanonicalField(pairedKey);
        return
            keccak256(
                abi.encode(FEE_DOMAIN, pairedBoundHash, pairedKey, noxPaymentId)
            );
    }

    /// @notice The time word of every spend statement: proofNow + rootTime * 2^64.
    function timeWord(
        uint64 proofNow,
        uint64 rootTime
    ) internal pure returns (uint256) {
        return uint256(proofNow) | (uint256(rootTime) << 64);
    }

    function splitTimeWord(
        uint256 word
    ) internal pure returns (uint64 proofNow, uint64 rootTime) {
        if (word >> 128 != 0) revert TimeWordOutOfRange(word);
        return (uint64(word), uint64(word >> 64));
    }

    /// @notice Enforces the submitter and expiry a bound_params_hash committed to.
    function requireBoundContext(
        address submitter,
        uint64 expiry
    ) internal view {
        if (submitter != address(0) && submitter != msg.sender)
            revert SubmitterMismatch(submitter, msg.sender);
        if (expiry != 0 && block.timestamp > expiry)
            revert BoundParamsExpired(expiry, block.timestamp);
    }
}
