// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {MerkleTreeLib} from "./libraries/MerkleTreeLib.sol";
import {DarkPoolAdmin} from "./libraries/DarkPoolAdmin.sol";
import {DarkPoolModules} from "./libraries/DarkPoolModules.sol";
import {OutflowLedger} from "./libraries/OutflowLedger.sol";
import {NoteLib} from "./libraries/NoteLib.sol";
// solhint-disable-next-line max-line-length
import {CIRCUIT_DEPOSIT, CIRCUIT_WITHDRAW, CIRCUIT_TRANSFER, CIRCUIT_JOIN, CIRCUIT_SPLIT, CIRCUIT_POSTING, isCircuit, statementLength} from "./libraries/CircuitIds.sol";
import {IDarkPool} from "./interfaces/IDarkPool.sol";
import {IProofVerifier} from "./interfaces/IProofVerifier.sol";
import {IDarkPoolSettlement} from "./interfaces/IDarkPoolSettlement.sol";
import {IDarkPoolPairSettlement} from "./interfaces/IDarkPoolPairSettlement.sol";
import {IPoolGuards} from "./interfaces/IPoolGuards.sol";
import {ExitControls} from "./exit/ExitControls.sol";

import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";

/**
 * @title Hisoka DarkPool
 * @notice Verifies ZK spend proofs and manages the note tree, nullifiers, and compliance key.
 * @dev One helper per op-family, parameterized by circuitId. Registered settlement modules spend and mint through
 *      `settle`, or two side proofs at a time through `settlePair`, verified by a verifier DarkPool holds per module.
 *      Every token that leaves the pool passes the OutflowLedger; the guard calls of IPoolGuards reach it through the
 *      fallback.
 */
contract DarkPool is
    IDarkPoolSettlement,
    Initializable,
    UUPSUpgradeable,
    ExitControls
{
    using MerkleTreeLib for MerkleTreeLib.Tree;

    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");
    bytes32 private constant VERIFIER_REGISTRY_ROLE =
        keccak256("VERIFIER_REGISTRY_ROLE");

    /// @notice How long the pool keeps accepting the previous compliance key after a rotation, counted in wall-clock
    ///         time including any pause. It leaves an unpaused exit window only while every pause is shorter than it.
    uint64 public constant COMPLIANCE_KEY_OVERLAP = 7 days;

    /// @notice How long spends still accept the previous hook root after a change, so proofs in flight still land.
    uint64 public constant HOOK_ROOT_OVERLAP = 6 hours;

    /// @dev An action that leaves this many leaves pending, or any pending leaf this long after the last
    ///      checkpoint, saves a root before it returns.
    uint256 public constant CHECKPOINT_EVERY = 16;
    uint256 public constant CHECKPOINT_MAX_AGE = 10 minutes;
    /// @dev The first root saved in each epoch of this length is flagged as an epoch anchor.
    uint256 public constant ROOT_EPOCH = 1 hours;

    /// @dev The bound hash and pairing key (first input nullifier, or a mint's leaf) of the last action this pool
    ///      ran in the current transaction: what a relayer fee submitted next pays for.
    uint256 private transient _lastBoundHash;
    uint256 private transient _lastPairingKey;

    uint256 private constant NOT_ENTERED = 1;
    uint256 private constant ENTERED = 2;

    /// @dev BLS12-381 scalar field order, the field of every statement word; matches Poseidon/Field.sol PRIME.
    uint256 private constant FR =
        0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;

    error ZeroAddress();
    error ZeroUpgrader();
    error ZeroVerifierRegistry();
    error InvalidInputsLength();
    error InvalidProof();
    error InvalidRoot();
    error TimestampInvalid();
    error NullifierAlreadySpent();
    error ValueZero();
    error FeeOnTransferUnsupported();
    error RecipientRejectedWithdraw(address recipient);
    error RecipientCannotAcceptWithdraw(address recipient);
    error UnknownCircuitId();
    error VerifierHasNoCode();
    error VerifierUnset(uint256 circuitId);
    error InvalidComplianceKeyPoint();
    error InvalidComplianceKeyProof();
    error ComplianceKeyVerifierUnset();
    error ReentrancyGuardReentrantCall();
    error ComplianceKeyStale(
        uint256 currentVersion,
        uint256 currentX,
        uint256 currentY
    );
    error ComplianceKeyOverlapActive(uint64 previousKeyExpiresAt);
    error NoComplianceKeyOverlap();
    error NonCanonicalField();
    error NonCanonicalRecipient();
    error UnusedIntentHash();
    error UnknownModule(address controller);
    error ModuleNotActive(address controller);
    error ModuleAlreadyRegistered(address controller);
    error ModuleAlreadyEnabled(address controller);
    error ModuleAlreadyDisabled(address controller);
    error ControllerHasNoCode();
    error InvalidModuleLayout();
    /// @dev `settlePair` called by a module registered for `settle`.
    error NotPairModule(address controller);
    /// @dev `settle`, a one-proof module or a circuit slot reached a verifier a pair module was given, by address or by
    ///      code hash.
    error PairVerifierAlone(address verifier);
    error PairNullifierRepeated(bytes32 nullifier);
    error PairLegMismatch(bytes32 give, bytes32 want);
    error PairComplianceKeyMismatch();
    error PairPartnerMismatch(bytes32 partner, bytes32 nullifier);
    error AssetPolicyHasNoCode();
    /// @dev MerkleTreeLib.init's errors, raised from this address by DarkPoolAdmin.initializePool.
    error AlreadyInitialized();
    error InvalidDepth();
    /// @dev MerkleTreeLib.requireEntryRoom's, raised from this address by DarkPoolAdmin and DarkPoolModules.
    error TreeReservedForExits();
    error BoundParamsMismatch(uint256 expected, uint256 proven);
    error RootTimeMismatch(bytes32 root, uint256 timeWord);
    error ProofTimeOutsideWindow(uint256 circuitId, uint64 proofNow);
    error HookRootStale(uint256 currentHookRoot);
    error HookRootUnchanged();
    error HookRootOverlapActive(uint64 previousHookRootExpiresAt);
    error KeystoreHasNoCode();
    error FeeNotPaired();
    error AdaptorHasNoCode(address target);
    error AdaptorRejectedSpend(address target);
    error CompletionRefundSet(address refund);
    error CompletionCoreCount(uint256 count);
    error CompletionAssetRepeated(uint256 assetId);
    error CompletionNeedsAssetPolicy(uint256 cores);
    error PostingCountMismatch(uint256 cores, uint256 postings);
    error PostingCoreMismatch(uint256 index, bytes32 core, bytes32 posted);
    error CompletionBelowMinimum(bytes32 core, uint256 value, uint256 minValue);
    error CompletionBalanceFell(address asset, uint256 mark, uint256 balance);
    error PostingRefundUnset();
    error PostingExpiryPassed(uint64 expiry);
    error PostingEscrowUsed(bytes32 escrow);
    error PostingNotOpen(bytes32 escrow);
    error PostingRefundNotOpen(bytes32 escrow, uint256 opensAt);
    error DailyOutflowLimitReached(
        address asset,
        uint256 remaining,
        uint256 nextWindowAt
    );
    error InstantOutflowSpent(
        address asset,
        uint256 remaining,
        uint256 nextWindowAt
    );
    error ExitQueueUnset();
    error ExitQueueNotBound(address queue);
    error OutflowLimitsInverted(uint256 instantBudget, uint256 dailyLimit);
    error UnknownSelector(bytes4 selector);
    error SecondProofRequired(bytes32 word);
    error SecondProofSuspended(uint256 until);
    error SecondProofOff();
    error NoEmergencyDeclared();
    error EmergencyHoldReleased(uint256 declaredAt);
    error MainDoorNotHeld();
    error MainDoorStillHeld(uint256 since);

    event NewNote(
        uint256 indexed leafIndex,
        bytes32 indexed commitment,
        uint256 ephemeralPK_x,
        bytes32[5] packedCiphertext
    );

    /// @dev Emitted right after the NewNote of a leaf an adaptor spend completed: the core that leaf completes, which a
    ///      decryptor needs as the note's keystream seed and which only the completing transaction names.
    event NoteCompleted(uint256 indexed leafIndex, bytes32 indexed core);

    /// @dev A public payer escrowed `value` for `leaf` = H_LEAF([core, asset_id, value]) under the posting terms. The
    ///      escrow is keccak256(abi.encode(leaf, posting action parameters)).
    event PostingPaid(
        bytes32 indexed escrow,
        bytes32 indexed leaf,
        bytes32 indexed core,
        uint256 assetId,
        uint256 value,
        uint256 minValue,
        address refundTo,
        uint64 expiry
    );
    event PostingRefunded(
        bytes32 indexed escrow,
        bytes32 indexed leaf,
        address refundTo,
        uint256 value
    );

    /// @dev Every action's 64-byte sender record, bound into its proof through data_hash.
    event SenderRecord(uint256 record0, uint256 record1);
    event HookRootChanged(
        uint256 previousHookRoot,
        uint256 hookRoot,
        uint64 previousExpiresAt
    );

    /// @dev `tag` is the recipient discovery key (view key .x).
    event NewPrivateMemo(
        uint256 indexed leafIndex,
        bytes32 indexed commitment,
        uint256 indexed tag,
        uint256 ephemeralPK_x,
        uint256 cekWrap,
        bytes32[7] packedCiphertext
    );

    event Deposited(
        address indexed depositor,
        address indexed asset,
        uint256 value
    );

    event Withdrawal(
        bytes32 indexed nullifierHash,
        address indexed recipient,
        address relayer
    );
    event NullifierSpent(bytes32 indexed nullifierHash);
    event VerifierUpdated(
        uint256 indexed circuitId,
        address previousVerifier,
        address verifier
    );
    event AssetPolicyUpdated(address previousPolicy, address policy);
    event OutflowLimitsSet(
        address indexed asset,
        uint128 instantBudget,
        uint128 dailyLimit
    );
    event ExitQueueSet(address previousQueue, address queue);
    event SecondProofRecorded(bytes32 indexed word, address verifier);
    event MainDoorHeld(
        address indexed by,
        uint256 declaredAt,
        uint256 exitsHeldUntil
    );
    event MainDoorReleased(address indexed by);
    event ComplianceKeyRotated(
        uint256 oldVersion,
        uint256 newVersion,
        uint256 newX,
        uint256 newY
    );
    event PreviousComplianceKeyRevoked(uint256 version);
    event GenesisSeeded(uint256 indexed chainId, bytes32 genesisLeaf);
    event ModuleRegistered(
        address indexed controller,
        address verifier,
        uint8 nullifierCount,
        uint8 outputCount,
        uint8 extraCount,
        uint32 maxPast,
        uint32 maxFuture
    );
    event ModuleVerifierUpdated(address indexed controller, address verifier);
    event ModuleEnabled(address indexed controller);
    event ModuleDisabled(address indexed controller, address by);
    /// @dev Emitted after the last insert, so it never splits an insert's log group.
    event ModuleSettled(
        address indexed controller,
        uint256 firstLeafIndex,
        uint256 outputCount
    );

    /// @notice A settlement module, keyed by its controller contract. Fits one storage slot.
    /// @dev Public-input layout fixed at registration (CircuitIds.moduleStatementLength): a spend context per spent
    ///      note, `extraCount` module words that DarkPool verifies but never reads, the nullifiers, the root, then
    ///      `outputCount` x (leaf, eph_pub.x, ciphertext[5]). `maxPast` and `maxFuture` bound every party's proof
    ///      time against the block time, inside the keystore's own window; NO_BOUND leaves that side to the keystore.
    ///      An `extraCount` of CircuitIds.PAIR_MODULE registers a pair module instead: it settles only through
    ///      `settlePair`, two side statements at a time.
    struct SettlementModule {
        address verifier;
        uint8 nullifierCount;
        uint8 outputCount;
        uint8 extraCount;
        uint32 maxPast;
        uint32 maxFuture;
        bool active;
    }

    /// @custom:storage-location erc7201:hisoka.darkpool.tree
    struct TreeStorage {
        MerkleTreeLib.Tree tree;
    }

    /// @custom:storage-location erc7201:hisoka.darkpool.checkpoints
    struct CheckpointStorage {
        MerkleTreeLib.Checkpoint checkpoint;
    }

    /// @custom:storage-location erc7201:hisoka.darkpool.nullifiers
    struct NullifierStorage {
        mapping(bytes32 => bool) isNullifierSpent;
    }

    /// @dev `registry` is the verifier registry initialize bound, whose security council alone may receive the
    ///      hard pause.
    /// @custom:storage-location erc7201:hisoka.darkpool.verifiers
    struct VerifierStorage {
        mapping(uint256 => address) verifiers;
        address registry;
    }

    /// @custom:storage-location erc7201:hisoka.darkpool.compliance
    struct ComplianceStorage {
        uint256 pkX;
        uint256 pkY;
        uint256 version;
        uint256 previousX;
        uint256 previousY;
        uint64 previousExpiresAt;
    }

    /// @custom:storage-location erc7201:hisoka.darkpool.settlement
    struct SettlementStorage {
        mapping(address => SettlementModule) modules;
    }

    /// @custom:storage-location erc7201:hisoka.darkpool.assetpolicy
    struct AssetPolicyStorage {
        address policy;
    }

    /// @dev Every verifier a pair module was ever given, by address and by code hash. `settle` and the circuit slots
    ///      refuse them: one side proof alone spends one asset and mints another.
    /// @custom:storage-location erc7201:hisoka.darkpool.pairs
    struct PairStorage {
        mapping(address => bool) verifiers;
        mapping(bytes32 => bool) codeHashes;
    }

    /// @dev What every spend reads beside its proof: the keystore that vouches for `ks_root`, set at initialize and
    ///      changed by an upgrade before the kernel freeze or by standby adoption after it, and the governance-set
    ///      hook root with the previous one and when it lapses.
    /// @custom:storage-location erc7201:hisoka.darkpool.context
    struct ContextStorage {
        address keystore;
        uint64 previousHookRootExpiresAt;
        uint256 hookRoot;
        uint256 previousHookRoot;
    }

    /// @dev Public-payer escrows by keccak256(abi.encode(leaf, posting action parameters)): zero never used, then
    ///      ESCROW_OPEN, then ESCROW_CLOSED for good once completed or refunded. Keyed by leaf and terms, so a payment
    ///      on other terms into the same leaf never blocks one on the payee's terms.
    /// @custom:storage-location erc7201:hisoka.darkpool.postings
    struct PostingStorage {
        mapping(bytes32 => bytes32) escrows;
    }

    /// @dev An asset's configured instant budget and daily limit, raw token units of net outflow per window; zero
    ///      leaves the ledger's floor alone in force.
    struct OutflowLimits {
        uint128 instant;
        uint128 daily;
    }

    /// @dev One asset's current window: its UTC day, the pool balance at its first touch, the outflow paid at once and
    ///      in total (at once plus booked), and the entries it took in.
    struct OutflowWindow {
        uint64 day;
        uint128 base;
        uint128 instantOut;
        uint128 totalOut;
        uint128 inflow;
    }

    /// @dev The freeze (OutflowLedger): a soft pause that lapses at `until`; the next may start from `nextAt`; the
    ///      power ends at `sunsetAt` (zero until governance sets it, then only ever earlier). `keyRoot` is the Merkle
    ///      root of the two-share one-time secrets; `secretUsed` is keyed by leaf, `commitBlock` by commitment.
    struct FreezeState {
        uint64 until;
        uint64 nextAt;
        uint64 sunsetAt;
        bytes32 keyRoot;
        mapping(bytes32 => bool) secretUsed;
        mapping(bytes32 => uint256) commitBlock;
    }

    /// @dev The main-door hold a cryptographic emergency raises (OutflowLedger): held since `since` (zero while not
    ///      held), the registry declaration it was last raised for (one hold per declaration), whether the hold set the
    ///      soft pause, and whether the pause it found was a lapsing one.
    struct MainDoorHold {
        uint64 since;
        uint64 declaredAt;
        bool pausedByHold;
        bool foundLapsing;
    }

    /// @dev The pool's guards (OutflowLedger): the exit queue later bookings go to, per asset its limits and current
    ///      window, the freeze, the recorded second proofs (statement word to the second verifier that checked it), and
    ///      the main-door hold.
    /// @custom:storage-location erc7201:hisoka.darkpool.outflow
    struct OutflowStorage {
        address queue;
        mapping(address => OutflowLimits) limits;
        mapping(address => OutflowWindow) windows;
        FreezeState freeze;
        mapping(bytes32 => address) secondProofs;
        MainDoorHold hold;
    }

    /// @dev Inlined OZ ReentrancyGuard on OZ's canonical namespace, for storage-compat if the base returns.
    /// @custom:storage-location erc7201:openzeppelin.storage.ReentrancyGuard
    struct ReentrancyStorage {
        uint256 status;
    }

    // keccak256(abi.encode(uint256(keccak256("hisoka.darkpool.tree")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant TREE_LOCATION =
        0xbdd00c81e71bd165e3ff2099ca204334ffd58a8d7225a33b4761542b7a86e200;
    // keccak256(abi.encode(uint256(keccak256("hisoka.darkpool.checkpoints")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant CHECKPOINTS_LOCATION =
        0x567c86e44c5f6ec2ea48aa9ce1a1104ff6b89037fe32404c4305b9cb240e7900;
    // keccak256(abi.encode(uint256(keccak256("hisoka.darkpool.nullifiers")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant NULLIFIERS_LOCATION =
        0xcb1d3464d85c75a880c4f95a3cfd4a5cd80b39c53862d4987d9ec14bb8af6700;
    // keccak256(abi.encode(uint256(keccak256("hisoka.darkpool.verifiers")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant VERIFIERS_LOCATION =
        0x204927e2223572a19571462c2dfb374afbbdb39e695632d6477721409dfb0b00;
    // keccak256(abi.encode(uint256(keccak256("hisoka.darkpool.compliance")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant COMPLIANCE_LOCATION =
        0x4c6336ddd730b3b6886dcf6c397e5676dac845842540c4592f4e52cea8e9ae00;
    // keccak256(abi.encode(uint256(keccak256("hisoka.darkpool.settlement")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant SETTLEMENT_LOCATION =
        0x75aee5824eaef0474f0a9f0cefdca7b78967e2ca8426d4fe1fe0dd6f6af34700;
    // keccak256(abi.encode(uint256(keccak256("hisoka.darkpool.assetpolicy")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant ASSET_POLICY_LOCATION =
        0x112ce719f14af2acf17b790a553d64c2e8465aca62c01585b61caa52cd51e700;
    // keccak256(abi.encode(uint256(keccak256("hisoka.darkpool.context")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant CONTEXT_LOCATION =
        0xd777158ad33e2ceaf6661c7edba2dcca45fac87c84c9317860176be52cd12600;
    // keccak256(abi.encode(uint256(keccak256("hisoka.darkpool.postings")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant POSTINGS_LOCATION =
        0x268d6170488ef83b46817702b5c224ecb3ecc7801729146ccfe2adc7e28aa600;
    // keccak256(abi.encode(uint256(keccak256("hisoka.darkpool.outflow")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant OUTFLOW_LOCATION =
        0xf1873f010b3f36d1b9166501a06a32c3ea42fdfeb791e092060305378d8c3d00;
    // keccak256(abi.encode(uint256(keccak256("hisoka.darkpool.pairs")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant PAIRS_LOCATION =
        0xd0b09362f1539aea40dfb023ec43c096dd91d45527d54b75682d2fd56a339d00;
    // keccak256(abi.encode(uint256(keccak256("openzeppelin.storage.ReentrancyGuard")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant REENTRANCY_LOCATION =
        0x9b779b17422d0df92223018b32b4d1fa46e071723d6817e2486d003becc55f00;

    function _treeStorage() private pure returns (TreeStorage storage $) {
        assembly {
            $.slot := TREE_LOCATION
        }
    }

    function _checkpointStorage()
        private
        view
        returns (MerkleTreeLib.Checkpoint storage)
    {
        CheckpointStorage storage $;
        assembly {
            $.slot := CHECKPOINTS_LOCATION
        }
        return $.checkpoint;
    }

    function _nullifierStorage()
        private
        pure
        returns (NullifierStorage storage $)
    {
        assembly {
            $.slot := NULLIFIERS_LOCATION
        }
    }

    function _verifierStorage()
        private
        pure
        returns (VerifierStorage storage $)
    {
        assembly {
            $.slot := VERIFIERS_LOCATION
        }
    }

    function _complianceStorage()
        private
        pure
        returns (ComplianceStorage storage $)
    {
        assembly {
            $.slot := COMPLIANCE_LOCATION
        }
    }

    function _settlementStorage()
        private
        pure
        returns (SettlementStorage storage $)
    {
        assembly {
            $.slot := SETTLEMENT_LOCATION
        }
    }

    function _assetPolicyStorage()
        private
        pure
        returns (AssetPolicyStorage storage $)
    {
        assembly {
            $.slot := ASSET_POLICY_LOCATION
        }
    }

    function _pairStorage() private pure returns (PairStorage storage $) {
        assembly {
            $.slot := PAIRS_LOCATION
        }
    }

    function _contextStorage()
        internal
        pure
        returns (ContextStorage storage $)
    {
        assembly {
            $.slot := CONTEXT_LOCATION
        }
    }

    function _postingStorage() private pure returns (PostingStorage storage $) {
        assembly {
            $.slot := POSTINGS_LOCATION
        }
    }

    function _frozenUntil() internal view override returns (uint256) {
        return _outflowStorage().freeze.until;
    }

    function _outflowStorage() private pure returns (OutflowStorage storage $) {
        assembly {
            $.slot := OUTFLOW_LOCATION
        }
    }

    function _reentrancyStorage()
        private
        pure
        returns (ReentrancyStorage storage $)
    {
        assembly {
            $.slot := REENTRANCY_LOCATION
        }
    }

    modifier nonReentrant() {
        _nonReentrantBefore();
        _;
        _nonReentrantAfter();
    }

    /// @dev Out of the modifier body so every guarded entrypoint shares one copy of the check and the reset.
    function _nonReentrantBefore() private {
        ReentrancyStorage storage $ = _reentrancyStorage();
        if ($.status == ENTERED) revert ReentrancyGuardReentrantCall();
        $.status = ENTERED;
    }

    function _nonReentrantAfter() private {
        _reentrancyStorage().status = NOT_ENTERED;
    }

    /// @dev Runs after the action body, inside nonReentrant, so the action's own outputs are under the root.
    modifier checkpointAfter() {
        _;
        _checkpointIfDue();
    }

    function _checkpointIfDue() private {
        MerkleTreeLib.Tree storage tree = _treeStorage().tree;
        MerkleTreeLib.Checkpoint storage cp = _checkpointStorage();
        if (tree.isDue(cp, CHECKPOINT_EVERY, CHECKPOINT_MAX_AGE))
            tree.checkpoint(cp, ROOT_EPOCH);
    }

    struct InitParams {
        address depositVerifier;
        address withdrawVerifier;
        address transferVerifier;
        address joinVerifier;
        address splitVerifier;
        address postingVerifier;
        address keystore;
        uint256 compliancePkX;
        uint256 compliancePkY;
        uint48 initialAdminDelay;
        address initialAdmin;
        address pauser;
        address upgrader;
        address verifierRegistry;
        address hardPauser;
        address complianceKeyVerifier;
        bytes complianceKeyProof;
    }

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    /// @notice One-time proxy init. Seeds the genesis leaf at index 0, so real notes start at index 1, and
    ///         announces compliance key version 1 with the same event every later rotation uses. The key comes with
    ///         a proof of the compliance_key statement, checked by `complianceKeyVerifier`, which fills the pool's
    ///         slot for that statement; a later rotation asks whichever verifier the registry has made live there.
    function initialize(InitParams calldata p) external initializer {
        __AccessControlDefaultAdminRules_init(
            p.initialAdminDelay,
            p.initialAdmin
        );
        __ExitControls_init(p.pauser, p.hardPauser);
        _reentrancyStorage().status = NOT_ENTERED;
        _grantRole(UPGRADER_ROLE, p.upgrader);
        _grantRole(VERIFIER_REGISTRY_ROLE, p.verifierRegistry);
        // Self-administered, so the admin cannot hand slot writes to anyone that skips the registry's add rules.
        _setRoleAdmin(VERIFIER_REGISTRY_ROLE, VERIFIER_REGISTRY_ROLE);

        // `p` is the call's only argument, so msg.data[4:] is its ABI encoding; forwarding it whole avoids
        // re-encoding its fields here.
        DarkPoolAdmin.initializePool(
            msg.data[4:],
            _verifierStorage(),
            _complianceStorage(),
            _contextStorage(),
            _treeStorage().tree,
            _checkpointStorage(),
            COMPLIANCE_KEY_OVERLAP,
            ROOT_EPOCH
        );
    }

    /// @notice Serves the guard calls of IPoolGuards and IDarkPoolPairSettlement.checkPair; any other unknown call
    ///         reverts UnknownSelector.
    // solhint-disable-next-line no-complex-fallback
    fallback(bytes calldata input) external returns (bytes memory) {
        if (
            msg.sig == IDarkPoolPairSettlement.checkPair.selector ||
            msg.sig == IPoolGuards.complianceKeyVerifier.selector
        ) return DarkPoolModules.read(input, _verifierStorage());
        return
            OutflowLedger.dispatch(
                _outflowStorage(),
                _exitStorage(),
                _pausableStorage(),
                _verifierStorage(),
                input
            );
    }

    /// @notice Saves a root over every pending leaf. Anyone may call it, it pays nothing, it is a no-op when
    ///         nothing is pending, and no pause stops it: the exit path needs roots over the newest notes.
    function checkpoint() external nonReentrant {
        _treeStorage().tree.checkpoint(_checkpointStorage(), ROOT_EPOCH);
    }

    /// @dev The soft pause lifts through the linked OutflowLedger, which also keeps a standing main-door hold in force.
    function _unpause() internal override {
        OutflowLedger.unpause(
            _outflowStorage(),
            _exitStorage(),
            _pausableStorage()
        );
    }

    function _requireSecurityCouncil(address account) internal view override {
        DarkPoolAdmin.requireSecurityCouncil(_verifierStorage(), account);
    }

    function _authorizeUpgrade(
        address
    ) internal view override onlyRole(UPGRADER_ROLE) {
        _requireKernelNotFrozen();
    }

    /// @notice Point a circuit's verifier at a new address; a replacement MUST accept all pre-existing notes. Only
    ///         the verifier registry calls this: it adds after the governance delay and a preflight, and removes by
    ///         installing a verifier that rejects every proof. The zero address suspends an exit circuit instead:
    ///         its live verifier stays in the slot and the circuit stays shut until the end of the closure episode
    ///         it shares with the hard pause, when it reopens by itself. Any later write reopens it at once.
    ///         KEYSTORE_SLOT sets the base spend keystore instead, after the kernel freeze only (standby adoption).
    function setVerifier(
        uint256,
        address
    ) external onlyRole(VERIFIER_REGISTRY_ROLE) {
        _administer();
    }

    /// @notice Keystore failover: spends read `successor` instead of the keystore set at initialize until the end of
    ///         the closure episode this starts or joins, so a keystore that holds spends (a reverting or forged
    ///         instance) is answered inside the shared exit budget. Only the verifier registry calls this, when the
    ///         security council switches to the standby keystore the governor announced there under the addition
    ///         delay floors; the council cannot pick the successor. Not stopped by any pause or the freeze.
    function failoverKeystore(
        address
    ) external onlyRole(VERIFIER_REGISTRY_ROLE) {
        _administer();
    }

    /// @dev The administration calls outside the settlement modules run in DarkPoolAdmin.administer, which reads the
    ///      call's own data.
    function _administer() private {
        DarkPoolAdmin.administer(
            msg.data,
            _verifierStorage(),
            _exitStorage(),
            _contextStorage(),
            _complianceStorage(),
            _assetPolicyStorage(),
            _pairStorage(),
            COMPLIANCE_KEY_OVERLAP,
            HOOK_ROOT_OVERLAP
        );
    }

    /// @notice Register `controller` as a settlement module verified by `moduleVerifier`, with a public-input
    ///         layout of `nullifierCount` spends, `outputCount` notes and `extraCount` module words, and a
    ///         timestamp rule (`maxPast`, `maxFuture`; NO_BOUND disables a side). A controller registers once.
    function registerSettlementModule(
        address,
        address,
        uint8,
        uint8,
        uint8,
        uint32,
        uint32
    ) external onlyRole(VERIFIER_REGISTRY_ROLE) {
        _administerModules();
    }

    /// @notice Point a module at a new verifier; it must accept the module's registered public-input layout. Only the
    ///         verifier registry calls this and registerSettlementModule, after the governor's delay floors and a
    ///         preflight, so a module never arrives or changes instantly.
    function setModuleVerifier(
        address,
        address
    ) external onlyRole(VERIFIER_REGISTRY_ROLE) {
        _administerModules();
    }

    /// @notice Halt one module's settlements.
    function disableModule(address) external onlyRole(PAUSER_ROLE) {
        _administerModules();
    }

    /// @notice Resume a disabled module. Only the verifier registry calls this, after the governor's delay floors, so
    ///         a re-enable waits like a new module.
    function enableModule(address) external onlyRole(VERIFIER_REGISTRY_ROLE) {
        _administerModules();
    }

    /// @dev The four calls above run in DarkPoolModules.administer, which reads the call's own data.
    function _administerModules() private {
        DarkPoolModules.administer(
            _settlementStorage(),
            _pairStorage(),
            msg.data
        );
    }

    /// @notice Registration of `controller`; an unregistered address returns a zero verifier.
    function settlementModule(
        address controller
    ) external view returns (SettlementModule memory) {
        return _settlementStorage().modules[controller];
    }

    /// @notice Install, replace or (with zero) remove the entry-only asset policy. Plain spends and exits never consult
    ///         it. An adaptor spend's completions are entries: with zero, one that names more than one core is refused.
    function setAssetPolicy(address) external onlyRole(UPGRADER_ROLE) {
        _administer();
    }

    /// @notice The entry-only asset policy; zero means every ERC-20 may enter by a deposit, an escrowed payment or an
    ///         adaptor spend of one core, and an adaptor spend of more than one core is refused.
    function assetPolicy() external view returns (address) {
        return _assetPolicyStorage().policy;
    }

    /// @notice Rotate the compliance public key (versioned; old notes stay spendable). New notes may mint
    ///         against the previous key for COMPLIANCE_KEY_OVERLAP more, so proofs in flight still land and a
    ///         wallet that has not adopted the new key can still exit. Refused while an overlap is running; end it
    ///         first with revokePreviousComplianceKey. Callable while paused so a key can be replaced during a halt.
    ///         `proof` is a proof of the compliance_key statement [newX, newY]: the point has prime order, so every
    ///         circuit accepts it as a key.
    function rotateComplianceKey(
        uint256,
        uint256,
        bytes calldata
    ) external onlyRole(UPGRADER_ROLE) {
        _administer();
    }

    /// @notice End the running overlap now: the previous key stops being accepted for new notes and a rotation is
    ///         allowed again. For a compromised previous key, or to replace a bad current key. Exits stay open
    ///         through the current key; notes already minted against the previous key stay spendable.
    function revokePreviousComplianceKey() external onlyRole(PAUSER_ROLE) {
        _administer();
    }

    /// @notice Current compliance public key and its version; notes must mint against this pair.
    function complianceKey()
        external
        view
        returns (uint256 x, uint256 y, uint256 version)
    {
        ComplianceStorage storage c = _complianceStorage();
        return (c.pkX, c.pkY, c.version);
    }

    /// @notice The key the pool still accepts until `expiresAt` (unix seconds); all zero before the first rotation.
    function previousComplianceKey()
        external
        view
        returns (uint256 x, uint256 y, uint256 version, uint64 expiresAt)
    {
        ComplianceStorage storage c = _complianceStorage();
        if (c.previousExpiresAt == 0) return (0, 0, 0, 0);
        return (c.previousX, c.previousY, c.version - 1, c.previousExpiresAt);
    }

    /// @notice Set the hook root every spend statement must carry. Spends keep accepting the previous root for
    ///         HOOK_ROOT_OVERLAP, so proofs in flight still land and no change can hold an exit. Refused while an
    ///         overlap runs. Only the timelocked governance path holds this role; no pause or kernel freeze stops it.
    function setHookRoot(uint256) external onlyRole(UPGRADER_ROLE) {
        _administer();
    }

    /// @notice What a spend statement is checked against beside its proof: the keystore whose roots its `ks_root`
    ///         must pass now (the failover keystore while its closure episode runs), the hook root it must
    ///         carry, and the previous hook root with the time spends stop accepting it (unix seconds; zero before the
    ///         first change).
    function spendContext()
        external
        view
        returns (
            address keystore,
            uint256 hookRoot,
            uint256 previousHookRoot,
            uint64 previousHookRootExpiresAt
        )
    {
        ContextStorage storage c = _contextStorage();
        return (
            _spendKeystore(),
            c.hookRoot,
            c.previousHookRoot,
            c.previousHookRootExpiresAt
        );
    }

    /// @dev The failover keystore while the closure episode it opened or joined runs, otherwise the keystore
    ///      set at initialize (changed by an upgrade before the freeze or by standby adoption after it).
    function _spendKeystore() private view returns (address keystore) {
        ExitStorage storage $ = _exitStorage();
        keystore = $.failoverKeystore;
        if (keystore == address(0) || block.timestamp >= $.closureEndsAt)
            keystore = _contextStorage().keystore;
    }

    /// @notice Deposit public assets into the shielded pool.
    /// @dev Layout: [0] bound_params_hash; [1,2] compliance; [3] leaf; [4] eph_pub.x; [5] value; [6] asset_id;
    ///      [7..11] ciphertext.
    function deposit(
        bytes calldata _proof,
        bytes32[] calldata _publicInputs,
        IDarkPool.BoundContext calldata _ctx
    ) external nonReentrant whenNotPaused checkpointAfter {
        _requireStatement(_proof, _publicInputs, CIRCUIT_DEPOSIT, _ctx, 0, 0);

        uint256 value = uint256(_publicInputs[5]);
        if (value == 0) revert ValueZero();
        address asset = NoteLib.localToken(uint256(_publicInputs[6]));

        DarkPoolAdmin.pullEntry(
            _assetPolicyStorage(),
            _outflowStorage(),
            asset,
            value
        );
        emit Deposited(msg.sender, asset, value);

        _insertNote(_publicInputs, 3, 7);
    }

    /// @notice Withdraw private assets to a public address. The exit hatch: open under a soft pause (outflow-capped),
    ///         shut only by a hard pause. Pays through the outflow ledger: at once, booked into the exit queue, or
    ///         refused until the next window.
    /// @dev Layout: spend prefix [0..5]; [6] recipient; [7] value; [8] nullifier; [9] root; [10] asset_id;
    ///      [11] change leaf; [12] change eph_pub.x; [13..17] change ciphertext. Bits of [6] above 160 revert, and a
    ///      recipient without code takes only a zero intent, which it never reads, or NoteLib.INTENT_NO_CALL, which
    ///      pays it even when it has code by then. A delegated EOA (EIP-7702 or EIP-7851) takes both like an EOA; its
    ///      delegate affirms any other intent.
    function withdraw(
        bytes calldata _proof,
        bytes32[] calldata _publicInputs,
        IDarkPool.BoundContext calldata _ctx,
        bytes32 _intentHash
    ) external nonReentrant whenHatchOpen(CIRCUIT_WITHDRAW) checkpointAfter {
        _withdraw(_proof, _publicInputs, _ctx, _intentHash, false);
    }

    /// @notice Pay a relayer fee: a withdraw proven under the fee action domain, whose intent commits to the action it
    ///         pays for by that action's bound hash and its first input nullifier (a deposit: its leaf; a module
    ///         settlement: its first party's bound hash and first nullifier). It pays only when that action is the last
    ///         deposit, withdraw, transfer, join, split, module settlement or fee this pool ran in the same
    ///         transaction, so a relayer cannot take the fee and drop the action, and the fee's own action replaces it,
    ///         so one action pays at most one fee. Same circuit, layout and hatch rules as withdraw.
    function withdrawFee(
        bytes calldata _proof,
        bytes32[] calldata _publicInputs,
        IDarkPool.BoundContext calldata _ctx,
        bytes32 _paymentId
    ) external nonReentrant whenHatchOpen(CIRCUIT_WITHDRAW) checkpointAfter {
        _withdraw(
            _proof,
            _publicInputs,
            _ctx,
            DarkPoolAdmin.feeIntent(
                _lastBoundHash,
                _lastPairingKey,
                _paymentId
            ),
            true
        );
    }

    function _withdraw(
        bytes calldata _proof,
        bytes32[] calldata _publicInputs,
        IDarkPool.BoundContext calldata _ctx,
        bytes32 _intentHash,
        bool _fee
    ) private {
        _requireLength(_publicInputs, CIRCUIT_WITHDRAW);
        if (uint256(_publicInputs[6]) >> 160 != 0)
            revert NonCanonicalRecipient();
        address recipient = address(uint160(uint256(_publicInputs[6])));
        uint256 circuitId = _requireStatement(
            _proof,
            _publicInputs,
            CIRCUIT_WITHDRAW,
            _ctx,
            _fee
                ? NoteLib.feeActionParams(recipient, _intentHash)
                : NoteLib.withdrawActionParams(recipient, _intentHash),
            9
        );
        if (circuitId != CIRCUIT_WITHDRAW) _requireExitOpen(circuitId);

        _payWithdraw(_publicInputs, recipient, _intentHash, circuitId, true);
    }

    /// @dev A verified withdraw statement's effects: spend [8], insert the change at [11], pay [7] of asset [10] to
    ///      `recipient`. `affirm` asks a recipient to accept `_intentHash` after the nullifier is spent, so a recipient
    ///      that reenters cannot double spend, and before any token moves, so a rejection costs nothing. A booked
    ///      payout needs the second proof of (`circuitId`, statement) while the second-proof gate is live.
    function _payWithdraw(
        bytes32[] calldata _publicInputs,
        address recipient,
        bytes32 _intentHash,
        uint256 circuitId,
        bool affirm
    ) private returns (address asset, uint256 value) {
        bytes32 nullifierHash = _publicInputs[8];
        _spendNullifier(nullifierHash);
        bool mayQueue = affirm &&
            DarkPoolAdmin.requireRecipientAccepts(
                recipient,
                nullifierHash,
                _intentHash
            );
        _insertNote(_publicInputs, 11, 13);

        value = uint256(_publicInputs[7]);
        asset = NoteLib.localToken(uint256(_publicInputs[10]));
        if (value > 0) _payOut(_publicInputs, asset, circuitId, mayQueue);
        emit Withdrawal(nullifierHash, recipient, msg.sender);
    }

    function _payOut(
        bytes32[] calldata _publicInputs,
        address asset,
        uint256 circuitId,
        bool mayQueue
    ) private {
        OutflowLedger.payProven(
            _outflowStorage(),
            _exitStorage(),
            _verifierStorage(),
            asset,
            circuitId,
            _publicInputs,
            mayQueue,
            paused()
        );
    }

    /// @notice Withdraw to an adaptor and complete partial notes from what it sends back, in one transaction. The
    ///         pool pays the statement's value to its recipient, the adaptor, calls IAdaptor.onAdaptorSpend with the
    ///         bound call data, then completes each core with what its asset's balance gained since the payout. The
    ///         proof binds the adaptor, the call data's hash and every core's asset and least value; each core comes
    ///         with its posting proof, so its compliance ciphertext is proven. Same circuit, layout and hatch rules as
    ///         withdraw. Every core's asset must differ from the others', so no gain is counted twice; more than one
    ///         core completes only under an asset policy that lists each returned asset.
    /// @dev The whole window runs under the reentrancy lock, so no deposit, exit or settlement moves the pool's
    ///      balance between the payout and the measurement; tokens anyone else sends in meanwhile only credit the
    ///      spender. A core whose least value is zero and whose asset gained nothing completes no leaf.
    function withdrawToAdaptor(
        bytes calldata _proof,
        bytes32[] calldata _publicInputs,
        IDarkPool.BoundContext calldata _ctx,
        IDarkPool.Completion calldata,
        IDarkPool.Posting[] calldata
    ) external nonReentrant whenHatchOpen(CIRCUIT_WITHDRAW) checkpointAfter {
        _requireLength(_publicInputs, CIRCUIT_WITHDRAW);
        (address target, bytes32 actionParams) = DarkPoolAdmin
            .requireCompletion(
                msg.data[4:],
                _publicInputs[6],
                _verifierStorage(),
                _complianceStorage()
            );
        uint256 circuitId = _requireStatement(
            _proof,
            _publicInputs,
            CIRCUIT_WITHDRAW,
            _ctx,
            actionParams,
            9
        );
        if (circuitId != CIRCUIT_WITHDRAW) _requireExitOpen(circuitId);
        (address asset, uint256 value) = _payWithdraw(
            _publicInputs,
            target,
            0,
            circuitId,
            false
        );
        DarkPoolAdmin.runAdaptor(
            msg.data[4:],
            _treeStorage().tree,
            _assetPolicyStorage(),
            target,
            asset,
            value
        );
    }

    /// @notice A public payer escrows `_value` for a payee's partial note: the leaf H_LEAF([core, asset_id, value]),
    ///         through the asset policy and an exact pull, like a deposit. The payee completes it with its posting
    ///         proof (completePosting); otherwise the payer takes it back from REFUND_DELAY after the expiry
    ///         (refundPosting). An escrow is keyed by leaf and terms, and each key escrows once.
    function payPosting(
        IDarkPool.PostingTerms calldata,
        uint256
    ) external nonReentrant whenNotPaused {
        DarkPoolAdmin.payPosting(
            msg.data[4:],
            _postingStorage(),
            _treeStorage().tree,
            _assetPolicyStorage(),
            _outflowStorage()
        );
    }

    /// @notice Inserts an open escrow's leaf as a note, given the payee's posting proof over the escrow's terms: its
    ///         compliance ciphertext completes with the asset and value, as an adaptor completion does. Anyone may
    ///         submit it, until the payer is refunded. Hatch class: open under a soft pause, shut by a hard pause,
    ///         which the refund delay outlasts. A relayer fee pairs with it by the posting's bound hash and the leaf it
    ///         inserts.
    function completePosting(
        IDarkPool.PostingTerms calldata,
        uint256,
        IDarkPool.Posting calldata
    ) external nonReentrant whenHatchOpen(CIRCUIT_POSTING) checkpointAfter {
        (_lastBoundHash, _lastPairingKey) = DarkPoolAdmin.completePosting(
            msg.data[4:],
            _postingStorage(),
            _treeStorage().tree,
            _verifierStorage(),
            _complianceStorage()
        );
    }

    /// @notice Pays an open escrow back to its refund address, exactly the escrowed value, once. Opens REFUND_DELAY
    ///         after the terms' expiry and runs under any pause. The delay is one closure episode plus the cooldown
    ///         before the next, so whatever pause closures fall after the expiry, completion stays open for at least
    ///         HARD_PAUSE_DURATION of it before the refund opens. Two instant powers that restrict can leave an open
    ///         escrow to the refund alone, which pays the payer back: a removal of the posting verifier, and a
    ///         revocation of the compliance key its core was minted under. Pays through the outflow ledger like every
    ///         payout.
    function refundPosting(
        IDarkPool.PostingTerms calldata,
        uint256
    ) external nonReentrant {
        DarkPoolAdmin.refundPosting(
            msg.data[4:],
            _postingStorage(),
            _outflowStorage()
        );
    }

    /// @notice Spend one note into a private memo to a recipient plus self change.
    /// @dev Layout: spend prefix [0..5]; [6] nullifier; [7] root; [8] memo leaf; [9] memo eph_pub.x; [10] tag;
    ///      [11] cek_wrap; [12..18] memo ciphertext; [19] change leaf; [20] change eph_pub.x;
    ///      [21..25] change ciphertext.
    function privateTransfer(
        bytes calldata _proof,
        bytes32[] calldata _publicInputs,
        IDarkPool.BoundContext calldata _ctx
    ) external nonReentrant whenNotPaused checkpointAfter {
        _requireStatement(_proof, _publicInputs, CIRCUIT_TRANSFER, _ctx, 0, 7);
        _spendNullifier(_publicInputs[6]);
        DarkPoolAdmin.insertMemo(_publicInputs, _treeStorage().tree);
        _insertNote(_publicInputs, 19, 21);
    }

    /// @notice Join two notes into one.
    /// @dev Layout: spend prefix [0..5]; [6] nullifier_a; [7] nullifier_b; [8] root; [9] out leaf;
    ///      [10] out eph_pub.x; [11..15] out ciphertext.
    function join(
        bytes calldata _proof,
        bytes32[] calldata _publicInputs,
        IDarkPool.BoundContext calldata _ctx
    ) external nonReentrant whenNotPaused checkpointAfter {
        _requireStatement(_proof, _publicInputs, CIRCUIT_JOIN, _ctx, 0, 8);
        _spendNullifier(_publicInputs[6]);
        _spendNullifier(_publicInputs[7]);
        _insertNote(_publicInputs, 9, 11);
    }

    /// @notice Split one note into two.
    /// @dev Layout: spend prefix [0..5]; [6] nullifier; [7] root; [8] out1 leaf; [9] out1 eph_pub.x;
    ///      [10..14] out1 ciphertext; [15] out2 leaf; [16] out2 eph_pub.x; [17..21] out2 ciphertext.
    function split(
        bytes calldata _proof,
        bytes32[] calldata _publicInputs,
        IDarkPool.BoundContext calldata _ctx
    ) external nonReentrant whenNotPaused checkpointAfter {
        _requireStatement(_proof, _publicInputs, CIRCUIT_SPLIT, _ctx, 0, 7);
        _spendNullifier(_publicInputs[6]);
        _insertNote(_publicInputs, 8, 10);
        _insertNote(_publicInputs, 15, 17);
    }

    /// @inheritdoc IDarkPoolSettlement
    /// @dev Runs in DarkPoolModules.settle. Effects follow the proof check: nullifiers in vector order, then outputs in
    ///      vector order. No token moves, so a module can only re-shape value its verifier proved conserved. Like every
    ///      other action, a settlement becomes the record a relayer fee pairs with: the first party's bound hash and
    ///      the first nullifier.
    function settle(bytes calldata, bytes32[] calldata) external {
        _settle(false);
    }

    /// @notice IDarkPoolPairSettlement.settlePair: two proofs of the side statement as one swap, for a registered
    ///         pair module.
    /// @dev Runs in DarkPoolModules.settle. The two leg equalities complete each side's own conservation proof, so
    ///      they stay in the pool, never in a module. A relayer fee pairs with the first side's bound hash and
    ///      nullifier.
    function settlePair(
        IDarkPoolPairSettlement.Side calldata,
        IDarkPoolPairSettlement.Side calldata
    ) external {
        _settle(true);
    }

    function _settle(
        bool pair
    ) private nonReentrant whenNotPaused checkpointAfter {
        (_lastBoundHash, _lastPairingKey) = DarkPoolModules.settle(
            msg.data[4:],
            pair,
            _settlementStorage(),
            _pairStorage(),
            _treeStorage().tree,
            _nullifierStorage(),
            _contextStorage(),
            _complianceStorage(),
            _spendKeystore()
        );
    }

    function _requireLength(
        bytes32[] calldata _publicInputs,
        uint256 circuitId
    ) private pure {
        if (_publicInputs.length != statementLength(circuitId))
            revert InvalidInputsLength();
    }

    /// @dev Checks a statement's length, context words and compliance key (DarkPoolAdmin.requireContext), then its
    ///      proof under the circuit its bound hash names (the plain id or its family's rule id), which it returns. A
    ///      mint statement (`rootIndex` 0) opens [0] bound_params_hash, [1,2] the compliance key. Every spend statement
    ///      opens [0] bound_params_hash, [1] time word, [2] ks_root, [3] hook_root, [4,5] the compliance key, and its
    ///      note root sits at `rootIndex`.
    function _requireStatement(
        bytes calldata _proof,
        bytes32[] calldata _publicInputs,
        uint256 circuitId,
        IDarkPool.BoundContext calldata _ctx,
        bytes32 actionParams,
        uint256 rootIndex
    ) private returns (uint256) {
        _requireLength(_publicInputs, circuitId);
        (_lastBoundHash, _lastPairingKey, circuitId) = DarkPoolAdmin
            .requireContext(
                _publicInputs,
                circuitId,
                _ctx,
                actionParams,
                rootIndex,
                _treeStorage().tree,
                _contextStorage(),
                _complianceStorage(),
                rootIndex == 0 ? address(0) : _spendKeystore()
            );
        _verifyProof(_verifier(circuitId), _proof, _publicInputs);
        return circuitId;
    }

    function _verifier(uint256 circuitId) internal view returns (address) {
        address v = _verifierStorage().verifiers[circuitId];
        if (v == address(0)) revert VerifierUnset(circuitId);
        return v;
    }

    /// @dev Every word DarkPool stores, keys on or forwards is a field element below FR. The checks run here, not
    ///      in the verifier, so a replacement verifier that reduces its inputs cannot make one nullifier into
    ///      two storage keys, one recipient into several addresses, or an unhashable leaf into the tree.
    function _verifyProof(
        address proofVerifier,
        bytes calldata _proof,
        bytes32[] calldata _publicInputs
    ) private view {
        uint256 nonCanonical;
        // The ABI decoder already bounded offset + 32 * length by calldatasize, so the reads stay in range.
        assembly ("memory-safe") {
            let end := add(_publicInputs.offset, shl(5, _publicInputs.length))
            for {
                let word := _publicInputs.offset
            } lt(word, end) {
                word := add(word, 0x20)
            } {
                nonCanonical := or(
                    nonCanonical,
                    iszero(lt(calldataload(word), FR))
                )
            }
        }
        if (nonCanonical != 0) revert NonCanonicalField();
        if (!IProofVerifier(proofVerifier).verify(_proof, _publicInputs))
            revert InvalidProof();
    }

    /// @dev A note's leaf at `leafIndex`, its eph_x next, and its 5-word ciphertext from `ctIndex` (a deposit puts
    ///      value and asset between them; every other statement has `ctIndex == leafIndex + 2`). The caller's length
    ///      check keeps the unchecked copy in range.
    function _insertNote(
        bytes32[] calldata _publicInputs,
        uint256 leafIndex,
        uint256 ctIndex
    ) internal {
        bytes32 commitment = _publicInputs[leafIndex];
        uint256 insertedAt = _treeStorage().tree.insert(commitment);

        bytes32[5] memory ct;
        assembly {
            calldatacopy(
                ct,
                add(_publicInputs.offset, mul(ctIndex, 0x20)),
                0xa0
            )
        }

        emit NewNote(
            insertedAt,
            commitment,
            uint256(_publicInputs[leafIndex + 1]),
            ct
        );
    }

    function _spendNullifier(bytes32 _nullifierHash) internal {
        NullifierStorage storage n = _nullifierStorage();
        if (n.isNullifierSpent[_nullifierHash]) revert NullifierAlreadySpent();
        n.isNullifierSpent[_nullifierHash] = true;
        emit NullifierSpent(_nullifierHash);
    }

    /// @notice Verifier bound to a circuit id; zero means spends of that circuit revert VerifierUnset, or that
    ///         the id is not a circuit (reserved or out of range).
    function verifier(uint256 circuitId) external view returns (address) {
        if (!isCircuit(circuitId)) return address(0);
        return _verifierStorage().verifiers[circuitId];
    }

    /// @notice Whether a nullifier has been spent; the double-spend guard.
    function isNullifierSpent(
        bytes32 nullifierHash
    ) external view returns (bool) {
        return _nullifierStorage().isNullifierSpent[nullifierHash];
    }

    /// @notice Whether a root was ever current; any historical root is spendable.
    function isKnownRoot(bytes32 _root) external view returns (bool) {
        return _treeStorage().tree.isKnown(_root);
    }

    /// @notice When a root was saved and whether it was the first root of its epoch. `savedAt` is 0 only for an
    ///         unknown root: every root the pool saves carries its time, the genesis root included.
    function rootStamp(
        bytes32 _root
    ) external view returns (uint64 savedAt, bool epochAnchor) {
        return _treeStorage().tree.rootStamp(_root);
    }

    /// @notice The latest checkpoint: wallets prove at `leafCount` against `root`.
    function latestCheckpoint()
        external
        view
        returns (bytes32 root, uint256 leafCount, uint256 savedAt)
    {
        MerkleTreeLib.Checkpoint storage cp = _checkpointStorage();
        return (_treeStorage().tree.latestRoot, cp.leafCount, cp.savedAt);
    }

    /// @notice True when the pending leaves already meet the trigger, so the next inserting action saves a
    ///         checkpoint before it returns.
    function checkpointDue() external view returns (bool) {
        return
            _treeStorage().tree.isDue(
                _checkpointStorage(),
                CHECKPOINT_EVERY,
                CHECKPOINT_MAX_AGE
            );
    }

    /// @notice Latest note-tree root.
    function getCurrentRoot() external view returns (bytes32) {
        return _treeStorage().tree.getCurrentRoot();
    }

    /// @notice Index the next inserted note will occupy.
    function getNextLeafIndex() external view returns (uint256) {
        return _treeStorage().tree.nextLeafIndex;
    }
}
