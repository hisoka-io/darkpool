// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {Poseidon2} from "./Poseidon/Poseidon2.sol";
import {Field} from "./Poseidon/Field.sol";
import {MerkleTreeLib} from "./libraries/MerkleTreeLib.sol";
import {DarkPoolAdmin} from "./libraries/DarkPoolAdmin.sol";
import {PublicMemoLib} from "./libraries/PublicMemoLib.sol";
import {IWithdrawRecipient} from "./interfaces/IWithdrawRecipient.sol";
import {IProofVerifier} from "./interfaces/IProofVerifier.sol";
import {IAssetPolicy} from "./interfaces/IAssetPolicy.sol";
import {IDarkPoolSettlement, NO_BOUND} from "./interfaces/IDarkPoolSettlement.sol";
import {ExitControls} from "./exit/ExitControls.sol";

import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

/**
 * @title Hisoka DarkPool
 * @notice Verifies ZK spend proofs and manages the note tree, nullifiers, and compliance key.
 * @dev A standard spend and its FROST-multisig twin share one public-input layout, hence one helper per
 *      op-family, parameterized by circuitId. Registered settlement modules spend and mint through `settle`,
 *      verified by a verifier DarkPool holds per module.
 */
contract DarkPool is
    IDarkPoolSettlement,
    Initializable,
    UUPSUpgradeable,
    ExitControls
{
    using SafeERC20 for IERC20;
    using MerkleTreeLib for MerkleTreeLib.Tree;

    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");
    bytes32 private constant VERIFIER_REGISTRY_ROLE =
        keccak256("VERIFIER_REGISTRY_ROLE");

    uint256 private constant PROOF_TIMESTAMP_TOLERANCE = 5 minutes;
    /// @notice How long the pool keeps accepting the previous compliance key after a rotation, counted in wall-clock
    ///         time including any pause. It leaves an unpaused exit window only while every pause is shorter than it.
    uint64 public constant COMPLIANCE_KEY_OVERLAP = 7 days;

    uint256 private constant CIRCUIT_DEPOSIT = 0;
    uint256 private constant CIRCUIT_WITHDRAW = 1;
    uint256 private constant CIRCUIT_TRANSFER = 2;
    uint256 private constant CIRCUIT_JOIN = 3;
    uint256 private constant CIRCUIT_SPLIT = 4;
    uint256 private constant CIRCUIT_PUBLIC_CLAIM = 5;
    uint256 private constant CIRCUIT_WITHDRAW_MULTISIG = 6;
    uint256 private constant CIRCUIT_TRANSFER_MULTISIG = 7;
    uint256 private constant CIRCUIT_SPLIT_MULTISIG = 8;
    uint256 private constant CIRCUIT_JOIN_MULTISIG = 9;
    uint256 private constant CIRCUIT_COUNT = 10;

    /// @dev Words per module output: leaf, eph_pub.x, 7-word ciphertext.
    uint256 private constant MODULE_OUTPUT_WORDS = 9;

    uint32 private constant MERKLE_TREE_DEPTH = 32;

    /// @dev An action that leaves this many leaves pending, or any pending leaf this long after the last
    ///      checkpoint, saves a root before it returns.
    uint256 public constant CHECKPOINT_EVERY = 16;
    uint256 public constant CHECKPOINT_MAX_AGE = 10 minutes;
    /// @dev The first root saved in each epoch of this length is flagged as an epoch anchor.
    uint256 public constant ROOT_EPOCH = 1 hours;

    uint256 private constant NOT_ENTERED = 1;
    uint256 private constant ENTERED = 2;

    /// @dev BN254 scalar field order; matches Poseidon/Field.sol PRIME and verifiers/*.sol MODULUS.
    uint256 private constant BN254_FR =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    error ZeroAddress();
    error ZeroUpgrader();
    error ZeroVerifierRegistry();
    error InvalidInputsLength();
    error InvalidProof();
    error InvalidRoot();
    error TimestampInvalid();
    error NullifierAlreadySpent();
    error ValueZero();
    error ValueTooLarge();
    error TimelockTooLarge();
    error MemoCollision();
    error MemoSpent();
    error MemoInvalid();
    error FeeOnTransferUnsupported();
    error RecipientRejectedWithdraw(address recipient);
    error RecipientCannotAcceptWithdraw(address recipient);
    error UnknownCircuitId();
    error VerifierHasNoCode();
    error VerifierUnset(uint256 circuitId);
    error InvalidComplianceKeyPoint();
    error InvalidMemoOwnerPoint();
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
    error NonCanonicalAddress();
    error UnknownModule(address controller);
    error ModuleNotActive(address controller);
    error ModuleAlreadyRegistered(address controller);
    error ModuleAlreadyEnabled(address controller);
    error ModuleAlreadyDisabled(address controller);
    error ControllerHasNoCode();
    error InvalidModuleLayout();
    error AssetPolicyHasNoCode();
    error FrontierMismatch(bytes32 folded, bytes32 latestRoot);
    error CheckpointsAlreadyActive();

    event NewNote(
        uint256 indexed leafIndex,
        bytes32 indexed commitment,
        uint256 ephemeralPK_x,
        bytes32[7] packedCiphertext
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

    event NewPublicMemo(
        bytes32 indexed memoId,
        address asset,
        uint256 value,
        uint256 timelock,
        uint256 salt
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
    event PublicMemoSpent(bytes32 indexed memoId);
    event VerifierUpdated(
        uint256 indexed circuitId,
        address previousVerifier,
        address verifier
    );
    event AssetPolicyUpdated(address previousPolicy, address policy);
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
    /// @dev Public-input layout fixed at registration: [0,1] compliance; [2] timestamp; [3..3+k-1]
    ///      nullifiers; [3+k] root; then `outputCount` x (leaf, eph_pub.x, ciphertext[7]); then `extraCount`
    ///      module words that DarkPool verifies but never reads.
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

    /// @custom:storage-location erc7201:hisoka.darkpool.memos
    struct MemoStorage {
        mapping(bytes32 => bool) isValidPublicMemo;
        mapping(bytes32 => bool) isPublicMemoSpent;
    }

    /// @custom:storage-location erc7201:hisoka.darkpool.verifiers
    struct VerifierStorage {
        mapping(uint256 => address) verifiers;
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
    // keccak256(abi.encode(uint256(keccak256("hisoka.darkpool.memos")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant MEMOS_LOCATION =
        0x79ab9646d487c514cf680928de0290895c9ad6720afd1f87136f293781b7ea00;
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
    // keccak256(abi.encode(uint256(keccak256("openzeppelin.storage.ReentrancyGuard")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant REENTRANCY_LOCATION =
        0x9b779b17422d0df92223018b32b4d1fa46e071723d6817e2486d003becc55f00;

    bytes32 private constant GENESIS_DOMAIN_TAG =
        keccak256("hisoka.darkpool.genesis");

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

    function _memoStorage() private pure returns (MemoStorage storage $) {
        assembly {
            $.slot := MEMOS_LOCATION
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
        ReentrancyStorage storage $ = _reentrancyStorage();
        if ($.status == ENTERED) revert ReentrancyGuardReentrantCall();
        $.status = ENTERED;
        _;
        $.status = NOT_ENTERED;
    }

    /// @dev Runs after the action body, inside nonReentrant, so the action's own outputs are under the root.
    modifier checkpointAfter() {
        _;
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
        address publicClaimVerifier;
        address withdrawMultisigVerifier;
        address transferMultisigVerifier;
        address splitMultisigVerifier;
        address joinMultisigVerifier;
        uint256 compliancePkX;
        uint256 compliancePkY;
        uint48 initialAdminDelay;
        address initialAdmin;
        address pauser;
        address upgrader;
        address verifierRegistry;
        address hardPauser;
    }

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    /// @notice One-time proxy init. Seeds the genesis leaf at index 0, so real notes start at index 1, and
    ///         announces compliance key version 1 with the same event every later rotation uses.
    function initialize(InitParams calldata p) external initializer {
        if (p.upgrader == address(0)) revert ZeroUpgrader();
        if (p.verifierRegistry == address(0)) revert ZeroVerifierRegistry();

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

        _setVerifier(CIRCUIT_DEPOSIT, p.depositVerifier);
        _setVerifier(CIRCUIT_WITHDRAW, p.withdrawVerifier);
        _setVerifier(CIRCUIT_TRANSFER, p.transferVerifier);
        _setVerifier(CIRCUIT_JOIN, p.joinVerifier);
        _setVerifier(CIRCUIT_SPLIT, p.splitVerifier);
        _setVerifier(CIRCUIT_PUBLIC_CLAIM, p.publicClaimVerifier);
        _setVerifier(CIRCUIT_WITHDRAW_MULTISIG, p.withdrawMultisigVerifier);
        _setVerifier(CIRCUIT_TRANSFER_MULTISIG, p.transferMultisigVerifier);
        _setVerifier(CIRCUIT_SPLIT_MULTISIG, p.splitMultisigVerifier);
        _setVerifier(CIRCUIT_JOIN_MULTISIG, p.joinMultisigVerifier);

        DarkPoolAdmin.rotateComplianceKey(
            _complianceStorage(),
            p.compliancePkX,
            p.compliancePkY,
            COMPLIANCE_KEY_OVERLAP
        );

        _treeStorage().tree.init(MERKLE_TREE_DEPTH);
        bytes32 genesis = _genesisLeaf();
        _treeStorage().tree.insert(genesis);
        _treeStorage().tree.checkpoint(_checkpointStorage(), ROOT_EPOCH);
        emit GenesisSeeded(block.chainid, genesis);
    }

    /// @notice Turns on checkpoint roots for a pool upgraded in place from per-insert roots. Run atomically
    ///         with the upgrade. Every existing root stays known; the latest one is dated now, an upper bound
    ///         on its true time, and the older ones stay undated, which an age rule must refuse.
    function initializeLazy()
        external
        reinitializer(2)
        onlyRole(UPGRADER_ROLE)
    {
        MerkleTreeLib.Tree storage tree = _treeStorage().tree;
        MerkleTreeLib.Checkpoint storage cp = _checkpointStorage();
        if (cp.savedAt != 0) revert CheckpointsAlreadyActive();
        bytes32 folded = tree.computeRoot();
        bytes32 latest = tree.latestRoot;
        if (folded != latest) revert FrontierMismatch(folded, latest);
        uint256 n = tree.nextLeafIndex;
        cp.leafCount = uint64(n);
        cp.savedAt = uint64(block.timestamp);
        if (tree.rootStamps[latest] == MerkleTreeLib.STAMP_KNOWN) {
            tree.rootStamps[latest] = MerkleTreeLib.stampOf(
                block.timestamp,
                true
            );
        }
        emit MerkleTreeLib.CheckpointSaved(latest, n);
    }

    /// @notice Saves a root over every pending leaf. Anyone may call it, it pays nothing, it is a no-op when
    ///         nothing is pending, and no pause stops it: the exit path needs roots over the newest notes.
    function checkpoint() external nonReentrant {
        _treeStorage().tree.checkpoint(_checkpointStorage(), ROOT_EPOCH);
    }

    /// @dev Poseidon2(domain, chainid) chain-binds every root against cross-chain replay, and is a
    /// non-spendable sentinel so a spend with packed parents 0 is unambiguously a deposit.
    function _genesisLeaf() private view returns (bytes32) {
        uint256 domain = uint256(GENESIS_DOMAIN_TAG) % BN254_FR;
        Field.Type[] memory inputs = new Field.Type[](2);
        inputs[0] = Field.toField(domain);
        inputs[1] = Field.toField(block.chainid);
        return Field.toBytes32(Poseidon2.hash(inputs));
    }

    function _authorizeUpgrade(
        address
    ) internal view override onlyRole(UPGRADER_ROLE) {
        _requireKernelNotFrozen();
    }

    /// @notice Point a circuit's verifier at a new address; a replacement MUST accept all pre-existing notes. Only
    ///         the verifier registry calls this: it adds after the governance delay and a preflight, and removes by
    ///         installing a verifier that rejects every proof.
    function setVerifier(
        uint256 circuitId,
        address newVerifier
    ) external onlyRole(VERIFIER_REGISTRY_ROLE) {
        _setVerifier(circuitId, newVerifier);
    }

    /// @notice Register `controller` as a settlement module verified by `moduleVerifier`, with a public-input
    ///         layout of `nullifierCount` spends, `outputCount` notes and `extraCount` module words, and a
    ///         timestamp rule (`maxPast`, `maxFuture`; NO_BOUND disables a side). A controller registers once.
    function registerSettlementModule(
        address controller,
        address moduleVerifier,
        uint8 nullifierCount,
        uint8 outputCount,
        uint8 extraCount,
        uint32 maxPast,
        uint32 maxFuture
    ) external onlyRole(UPGRADER_ROLE) {
        DarkPoolAdmin.registerSettlementModule(
            _settlementStorage(),
            controller,
            moduleVerifier,
            nullifierCount,
            outputCount,
            extraCount,
            maxPast,
            maxFuture
        );
    }

    /// @notice Point a module at a new verifier; it must accept the module's registered public-input layout.
    function setModuleVerifier(
        address controller,
        address newVerifier
    ) external onlyRole(UPGRADER_ROLE) {
        DarkPoolAdmin.setModuleVerifier(
            _settlementStorage(),
            controller,
            newVerifier
        );
    }

    /// @notice Halt one module's settlements.
    function disableModule(address controller) external onlyRole(PAUSER_ROLE) {
        DarkPoolAdmin.disableModule(_settlementStorage(), controller);
    }

    /// @notice Resume a disabled module.
    function enableModule(
        address controller
    ) external onlyRole(DEFAULT_ADMIN_ROLE) {
        DarkPoolAdmin.enableModule(_settlementStorage(), controller);
    }

    /// @notice Registration of `controller`; an unregistered address returns a zero verifier.
    function settlementModule(
        address controller
    ) external view returns (SettlementModule memory) {
        return _settlementStorage().modules[controller];
    }

    /// @notice Install, replace or (with zero) remove the entry-only asset policy. Spends and exits never consult it.
    function setAssetPolicy(
        address newPolicy
    ) external onlyRole(UPGRADER_ROLE) {
        if (newPolicy != address(0) && newPolicy.code.length == 0)
            revert AssetPolicyHasNoCode();
        AssetPolicyStorage storage a = _assetPolicyStorage();
        emit AssetPolicyUpdated(a.policy, newPolicy);
        a.policy = newPolicy;
    }

    /// @notice The entry-only asset policy; zero means every ERC-20 may enter.
    function assetPolicy() external view returns (address) {
        return _assetPolicyStorage().policy;
    }

    /// @notice Rotate the compliance public key (versioned; old notes stay spendable). New notes may mint
    ///         against the previous key for COMPLIANCE_KEY_OVERLAP more, so proofs in flight still land and a
    ///         wallet that has not adopted the new key can still exit. Refused while an overlap is running; end it
    ///         first with revokePreviousComplianceKey. Callable while paused so a key can be replaced during a halt.
    function rotateComplianceKey(
        uint256 newX,
        uint256 newY
    ) external onlyRole(UPGRADER_ROLE) {
        DarkPoolAdmin.rotateComplianceKey(
            _complianceStorage(),
            newX,
            newY,
            COMPLIANCE_KEY_OVERLAP
        );
    }

    /// @notice End the running overlap now: the previous key stops being accepted for new notes and a rotation is
    ///         allowed again. For a compromised previous key, or to replace a bad current key. Exits stay open
    ///         through the current key; notes already minted against the previous key stay spendable.
    function revokePreviousComplianceKey() external onlyRole(PAUSER_ROLE) {
        ComplianceStorage storage c = _complianceStorage();
        if (block.timestamp >= c.previousExpiresAt)
            revert NoComplianceKeyOverlap();
        c.previousExpiresAt = uint64(block.timestamp);
        emit PreviousComplianceKeyRevoked(c.version - 1);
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

    /// @notice Deposit public assets into the shielded pool (funds a STANDARD or MULTISIG account).
    /// @dev Layout: [0,1] compliance; [2] leaf; [3] eph_pub.x; [4] value; [5] asset; [6..12] ciphertext.
    function deposit(
        bytes calldata _proof,
        bytes32[] calldata _publicInputs
    ) external nonReentrant whenNotPaused checkpointAfter {
        if (_publicInputs.length != 13) revert InvalidInputsLength();
        _verifyComplianceKey(_publicInputs[0], _publicInputs[1]);

        _verifyProof(_verifier(CIRCUIT_DEPOSIT), _proof, _publicInputs);

        uint256 value = uint256(_publicInputs[4]);
        address asset = _toAddress(_publicInputs[5]);
        if (value == 0) revert ValueZero();

        _pullEntry(asset, value);
        emit Deposited(msg.sender, asset, value);

        _insertNote(_publicInputs, 2, 3, 6);
    }

    /// @notice Withdraw private assets to a public address. The exit hatch: open under a soft pause (outflow-capped),
    ///         shut only by a hard pause.
    function withdraw(
        bytes calldata _proof,
        bytes32[] calldata _publicInputs
    ) external nonReentrant whenHatchOpen checkpointAfter {
        _withdraw(_proof, _publicInputs, CIRCUIT_WITHDRAW);
    }

    /// @notice FROST-multisig withdraw, authorized by a group signature; the same hatch rules as withdraw.
    function withdrawMultisig(
        bytes calldata _proof,
        bytes32[] calldata _publicInputs
    ) external nonReentrant whenHatchOpen checkpointAfter {
        _withdraw(_proof, _publicInputs, CIRCUIT_WITHDRAW_MULTISIG);
    }

    /// @notice Spend one note into a private memo to a recipient plus self change.
    function privateTransfer(
        bytes calldata _proof,
        bytes32[] calldata _publicInputs
    ) external nonReentrant whenNotPaused checkpointAfter {
        _transfer(_proof, _publicInputs, CIRCUIT_TRANSFER);
    }

    /// @notice FROST-multisig private transfer, authorized by a group signature.
    function transferMultisig(
        bytes calldata _proof,
        bytes32[] calldata _publicInputs
    ) external nonReentrant whenNotPaused checkpointAfter {
        _transfer(_proof, _publicInputs, CIRCUIT_TRANSFER_MULTISIG);
    }

    /// @notice Join two notes into one.
    function join(
        bytes calldata _proof,
        bytes32[] calldata _publicInputs
    ) external nonReentrant whenNotPaused checkpointAfter {
        _join(_proof, _publicInputs, CIRCUIT_JOIN);
    }

    /// @notice FROST-multisig join, authorized by a group signature per input.
    function joinMultisig(
        bytes calldata _proof,
        bytes32[] calldata _publicInputs
    ) external nonReentrant whenNotPaused checkpointAfter {
        _join(_proof, _publicInputs, CIRCUIT_JOIN_MULTISIG);
    }

    /// @notice Split one note into two.
    function split(
        bytes calldata _proof,
        bytes32[] calldata _publicInputs
    ) external nonReentrant whenNotPaused checkpointAfter {
        _split(_proof, _publicInputs, CIRCUIT_SPLIT);
    }

    /// @notice FROST-multisig split, authorized by a group signature.
    function splitMultisig(
        bytes calldata _proof,
        bytes32[] calldata _publicInputs
    ) external nonReentrant whenNotPaused checkpointAfter {
        _split(_proof, _publicInputs, CIRCUIT_SPLIT_MULTISIG);
    }

    /// @inheritdoc IDarkPoolSettlement
    /// @dev Effects follow the proof check: nullifiers in vector order, then outputs in vector order. No
    ///      token moves, so a module can only re-shape value its verifier proved conserved.
    function settle(
        bytes calldata _proof,
        bytes32[] calldata _publicInputs
    ) external nonReentrant whenNotPaused checkpointAfter {
        SettlementModule memory m = _settlementStorage().modules[msg.sender];
        if (m.verifier == address(0)) revert UnknownModule(msg.sender);
        if (!m.active) revert ModuleNotActive(msg.sender);

        uint256 rootIndex = 3 + m.nullifierCount;
        if (
            _publicInputs.length !=
            rootIndex + 1 + MODULE_OUTPUT_WORDS * m.outputCount + m.extraCount
        ) revert InvalidInputsLength();
        if (!_treeStorage().tree.isKnown(_publicInputs[rootIndex]))
            revert InvalidRoot();
        _verifyComplianceKey(_publicInputs[0], _publicInputs[1]);
        _checkModuleTimestamp(
            uint256(_publicInputs[2]),
            m.maxPast,
            m.maxFuture
        );

        _verifyProof(m.verifier, _proof, _publicInputs);

        for (uint256 i = 3; i < rootIndex; ++i) {
            _spendNullifier(_publicInputs[i]);
        }
        uint256 firstLeafIndex = _treeStorage().tree.nextLeafIndex;
        uint256 end = rootIndex + 1 + MODULE_OUTPUT_WORDS * m.outputCount;
        for (uint256 b = rootIndex + 1; b < end; b += MODULE_OUTPUT_WORDS) {
            _insertNote(_publicInputs, b, b + 1, b + 2);
        }
        emit ModuleSettled(msg.sender, firstLeafIndex, m.outputCount);
    }

    /// @dev A contract recipient must affirm THIS pull. Proving it is merely the caller is not enough: an
    ///      adaptor induced to call the pool with attacker calldata satisfies that weaker test while pulling
    ///      a withdraw it never asked for. Failing to implement the interface is a rejection, by design.
    function _requireRecipientAccepts(
        address recipient,
        bytes32 nullifierHash,
        uint256 intentHash
    ) private {
        try
            IWithdrawRecipient(recipient).acceptWithdraw(
                nullifierHash,
                intentHash
            )
        returns (bytes4 magic) {
            if (magic != IWithdrawRecipient.acceptWithdraw.selector)
                revert RecipientRejectedWithdraw(recipient);
        } catch {
            revert RecipientCannotAcceptWithdraw(recipient);
        }
    }

    /// @dev Layout: [0] value; [1] recipient; [2] intent_hash; [3,4] compliance; [5] nullifier; [6] root;
    ///      [7] asset; [8] change leaf; [9] change eph_pub.x; [10..16] change ciphertext.
    ///      The circuits leave [1] and [2] free fields, so bits of [1] above 160 revert here and [2] must be
    ///      zero for a recipient without code, which never reads it: no payload rides in either word.
    ///      The code-gate covers EIP-7702-delegated EOAs, not just contracts. No root-freshness bound by
    ///      design: any historical known root is spendable, and the nullifier set is the double-spend guard.
    function _withdraw(
        bytes calldata _proof,
        bytes32[] calldata _publicInputs,
        uint256 circuitId
    ) internal {
        if (_publicInputs.length != 17) revert InvalidInputsLength();

        if (!_treeStorage().tree.isKnown(_publicInputs[6]))
            revert InvalidRoot();

        _verifyComplianceKey(_publicInputs[3], _publicInputs[4]);
        if (uint256(_publicInputs[1]) >> 160 != 0)
            revert NonCanonicalRecipient();

        _verifyProof(_verifier(circuitId), _proof, _publicInputs);

        address recipient = _toAddress(_publicInputs[1]);

        bytes32 nullifierHash = _publicInputs[5];
        _spendNullifier(nullifierHash);

        // After the proof verifies and the nullifier is spent, so a recipient that reenters cannot double
        // spend, and before any token moves, so a rejection costs nothing. The code check also covers
        // EIP-7702-delegated EOAs, which is why it is a code-length test rather than a registry lookup.
        if (recipient.code.length > 0) {
            _requireRecipientAccepts(
                recipient,
                nullifierHash,
                uint256(_publicInputs[2])
            );
        } else if (_publicInputs[2] != bytes32(0)) {
            revert UnusedIntentHash();
        }

        _insertNote(_publicInputs, 8, 9, 10);

        uint256 withdrawValue = uint256(_publicInputs[0]);
        address asset = _toAddress(_publicInputs[7]);

        if (withdrawValue > 0) {
            _meterHatchOutflow(asset, withdrawValue);
            IERC20(asset).safeTransfer(recipient, withdrawValue);
        }

        emit Withdrawal(nullifierHash, recipient, msg.sender);
    }

    /// @dev Layout: [0,1] compliance; [2] nullifier; [3] root; [4] memo leaf; [5] memo eph_pub.x; [6] tag;
    ///      [7] cek_wrap; [8..14] memo ciphertext; [15] change leaf; [16] change eph_pub.x;
    ///      [17..23] change ciphertext.
    function _transfer(
        bytes calldata _proof,
        bytes32[] calldata _publicInputs,
        uint256 circuitId
    ) internal {
        if (_publicInputs.length != 24) revert InvalidInputsLength();
        if (!_treeStorage().tree.isKnown(_publicInputs[3]))
            revert InvalidRoot();
        _verifyComplianceKey(_publicInputs[0], _publicInputs[1]);

        _verifyProof(_verifier(circuitId), _proof, _publicInputs);

        _spendNullifier(_publicInputs[2]);
        _insertMemoAt(_publicInputs, 4);
        _insertNote(_publicInputs, 15, 16, 17);
    }

    /// @dev Layout: [0,1] compliance; [2] nullifier_a; [3] nullifier_b; [4] root; [5] out leaf;
    ///      [6] out eph_pub.x; [7..13] out ciphertext.
    function _join(
        bytes calldata _proof,
        bytes32[] calldata _publicInputs,
        uint256 circuitId
    ) internal {
        if (_publicInputs.length != 14) revert InvalidInputsLength();
        if (!_treeStorage().tree.isKnown(_publicInputs[4]))
            revert InvalidRoot();
        _verifyComplianceKey(_publicInputs[0], _publicInputs[1]);

        _verifyProof(_verifier(circuitId), _proof, _publicInputs);

        _spendNullifier(_publicInputs[2]);
        _spendNullifier(_publicInputs[3]);
        _insertNote(_publicInputs, 5, 6, 7);
    }

    /// @dev Layout: [0,1] compliance; [2] nullifier; [3] root; [4] out1 leaf; [5] out1 eph_pub.x;
    ///      [6..12] out1 ciphertext; [13] out2 leaf; [14] out2 eph_pub.x; [15..21] out2 ciphertext.
    function _split(
        bytes calldata _proof,
        bytes32[] calldata _publicInputs,
        uint256 circuitId
    ) internal {
        if (_publicInputs.length != 22) revert InvalidInputsLength();
        if (!_treeStorage().tree.isKnown(_publicInputs[3]))
            revert InvalidRoot();
        _verifyComplianceKey(_publicInputs[0], _publicInputs[1]);

        _verifyProof(_verifier(circuitId), _proof, _publicInputs);

        _spendNullifier(_publicInputs[2]);
        _insertNote(_publicInputs, 4, 5, 6);
        _insertNote(_publicInputs, 13, 14, 15);
    }

    /// @notice Post a public memo redeemable by a designated key into the shielded pool.
    /// @dev memoId = Poseidon2(value, asset, timelock, ownerX, ownerY, salt) matches the public_claim circuit.
    function publicTransfer(
        uint256 _ownerX,
        uint256 _ownerY,
        address _asset,
        uint256 _value,
        uint256 _timelock,
        uint256 _salt
    ) external nonReentrant whenNotPaused {
        MemoStorage storage m = _memoStorage();
        bytes32 memoId = PublicMemoLib.checkedMemoId(
            m,
            _ownerX,
            _ownerY,
            _asset,
            _value,
            _timelock,
            _salt
        );
        _pullEntry(_asset, _value);
        m.isValidPublicMemo[memoId] = true;

        emit NewPublicMemo(memoId, _asset, _value, _timelock, _salt);
    }

    /// @notice Claim a public memo into a shielded self note. Open under a soft pause, so escrow is never held longer
    ///         than a hard pause.
    /// @dev Layout: [0] memoId; [1,2] compliance; [3] current_timestamp; [4] leaf; [5] eph_pub.x;
    ///      [6..12] ciphertext.
    function publicClaim(
        bytes calldata _proof,
        bytes32[] calldata _publicInputs
    ) external nonReentrant whenHatchOpen checkpointAfter {
        if (_publicInputs.length != 13) revert InvalidInputsLength();

        bytes32 memoId = _publicInputs[0];
        MemoStorage storage m = _memoStorage();
        if (!m.isValidPublicMemo[memoId]) revert MemoInvalid();
        if (m.isPublicMemoSpent[memoId]) revert MemoSpent();

        _verifyComplianceKey(_publicInputs[1], _publicInputs[2]);
        _verifyProofTimestamp(uint256(_publicInputs[3]));

        _verifyProof(_verifier(CIRCUIT_PUBLIC_CLAIM), _proof, _publicInputs);

        m.isPublicMemoSpent[memoId] = true;
        emit PublicMemoSpent(memoId);

        _insertNote(_publicInputs, 4, 5, 6);
    }

    /// @dev The one token-entry path: the asset policy, then an exact pull. A policy revert, out-of-gas included,
    ///      refuses this entry and nothing else; no spend or exit reaches this function.
    function _pullEntry(address asset, uint256 value) private {
        address policy = _assetPolicyStorage().policy;
        if (policy != address(0)) IAssetPolicy(policy).checkEntry(asset, value);
        uint256 bal0 = IERC20(asset).balanceOf(address(this));
        IERC20(asset).safeTransferFrom(msg.sender, address(this), value);
        if (IERC20(asset).balanceOf(address(this)) - bal0 != value)
            revert FeeOnTransferUnsupported();
    }

    function _setVerifier(uint256 circuitId, address newVerifier) internal {
        if (circuitId >= CIRCUIT_COUNT) revert UnknownCircuitId();
        DarkPoolAdmin.requireVerifierCode(newVerifier);
        VerifierStorage storage v = _verifierStorage();
        address previousVerifier = v.verifiers[circuitId];
        v.verifiers[circuitId] = newVerifier;
        emit VerifierUpdated(circuitId, previousVerifier, newVerifier);
    }

    function _verifier(uint256 circuitId) internal view returns (address) {
        address v = _verifierStorage().verifiers[circuitId];
        if (v == address(0)) revert VerifierUnset(circuitId);
        return v;
    }

    /// @dev Every word DarkPool stores, keys on or forwards is a BN254 field element. The checks run here, not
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
                    iszero(lt(calldataload(word), BN254_FR))
                )
            }
        }
        if (nonCanonical != 0) revert NonCanonicalField();
        if (!IProofVerifier(proofVerifier).verify(_proof, _publicInputs))
            revert InvalidProof();
    }

    function _insertNote(
        bytes32[] calldata _publicInputs,
        uint256 leafIndex,
        uint256 epkXIndex,
        uint256 ctStartIndex
    ) internal {
        bytes32 commitment = _publicInputs[leafIndex];
        uint256 insertedAt = _treeStorage().tree.insert(commitment);

        // The caller's length check keeps this unchecked copy in range.
        bytes32[7] memory ct;
        assembly {
            calldatacopy(
                ct,
                add(_publicInputs.offset, mul(ctStartIndex, 0x20)),
                0xe0
            )
        }

        emit NewNote(
            insertedAt,
            commitment,
            uint256(_publicInputs[epkXIndex]),
            ct
        );
    }

    /// @dev Memo inputs are contiguous from `leafIndex`: leaf, eph_x, tag, cek_wrap, 7-word ciphertext. The
    /// caller's length check keeps the unchecked copy in range.
    function _insertMemoAt(
        bytes32[] calldata _publicInputs,
        uint256 leafIndex
    ) internal {
        bytes32 commitment = _publicInputs[leafIndex];
        uint256 insertedAt = _treeStorage().tree.insert(commitment);

        bytes32[7] memory ct;
        assembly {
            calldatacopy(
                ct,
                add(_publicInputs.offset, mul(add(leafIndex, 4), 0x20)),
                0xe0
            )
        }

        emit NewPrivateMemo(
            insertedAt,
            commitment,
            uint256(_publicInputs[leafIndex + 2]),
            uint256(_publicInputs[leafIndex + 1]),
            uint256(_publicInputs[leafIndex + 3]),
            ct
        );
    }

    /// @dev A word above 160 bits would otherwise truncate to an address the proof never named.
    function _toAddress(bytes32 word) private pure returns (address) {
        if (uint256(word) >> 160 != 0) revert NonCanonicalAddress();
        return address(uint160(uint256(word)));
    }

    function _verifyComplianceKey(bytes32 px, bytes32 py) internal view {
        ComplianceStorage storage c = _complianceStorage();
        if (uint256(px) == c.pkX && uint256(py) == c.pkY) return;
        if (
            block.timestamp < c.previousExpiresAt &&
            uint256(px) == c.previousX &&
            uint256(py) == c.previousY
        ) return;
        revert ComplianceKeyStale(c.version, c.pkX, c.pkY);
    }

    /// @dev Ceilings a prover timestamp near now so a claimer cannot forge a future one to clear the timelock.
    function _verifyProofTimestamp(uint256 timestamp) internal view {
        if (timestamp > block.timestamp + PROOF_TIMESTAMP_TOLERANCE)
            revert TimestampInvalid();
    }

    /// @dev `ts` is unverified at this point and may be near 2^256, so the bounds use subtraction only.
    function _checkModuleTimestamp(
        uint256 ts,
        uint32 maxPast,
        uint32 maxFuture
    ) private view {
        if (
            maxPast != NO_BOUND &&
            ts < block.timestamp &&
            block.timestamp - ts > maxPast
        ) revert TimestampInvalid();
        if (
            maxFuture != NO_BOUND &&
            ts > block.timestamp &&
            ts - block.timestamp > maxFuture
        ) revert TimestampInvalid();
    }

    function _spendNullifier(bytes32 _nullifierHash) internal {
        NullifierStorage storage n = _nullifierStorage();
        if (n.isNullifierSpent[_nullifierHash]) revert NullifierAlreadySpent();
        n.isNullifierSpent[_nullifierHash] = true;
        emit NullifierSpent(_nullifierHash);
    }

    /// @notice Verifier bound to a circuit id; zero means spends of that circuit revert VerifierUnset, or that
    ///         the id is not a circuit.
    function verifier(uint256 circuitId) external view returns (address) {
        if (circuitId >= CIRCUIT_COUNT) return address(0);
        return _verifierStorage().verifiers[circuitId];
    }

    /// @notice Whether a nullifier has been spent; the double-spend guard.
    function isNullifierSpent(
        bytes32 nullifierHash
    ) external view returns (bool) {
        return _nullifierStorage().isNullifierSpent[nullifierHash];
    }

    /// @notice Whether a public memo was ever posted; stays true after a claim, so claimability is this
    /// AND NOT isPublicMemoSpent.
    function isValidPublicMemo(bytes32 memoId) external view returns (bool) {
        return _memoStorage().isValidPublicMemo[memoId];
    }

    /// @notice Whether a public memo has already been claimed.
    function isPublicMemoSpent(bytes32 memoId) external view returns (bool) {
        return _memoStorage().isPublicMemoSpent[memoId];
    }

    /// @notice Whether a root was ever current; any historical root is spendable.
    function isKnownRoot(bytes32 _root) external view returns (bool) {
        return _treeStorage().tree.isKnown(_root);
    }

    /// @notice When a root was saved and whether it was the first root of its epoch. `savedAt` is 0 for an
    ///         unknown root and for a root saved before stamps existed.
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
