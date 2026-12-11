// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {MerkleTreeLib} from "./libraries/MerkleTreeLib.sol";
import {IDarkPoolSettlement} from "./interfaces/IDarkPoolSettlement.sol";
import {ExitControls} from "./exit/ExitControls.sol";

import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";

/**
 * @title DarkPoolStorageBaseline (frozen)
 * @notice The launch storage layout of DarkPool, pinned for the upgrade-safety gate: validateUpgrade(
 *         DarkPoolStorageBaseline, DarkPool) fails on any storage-incompatible change to DarkPool. Only STORAGE is
 *         load-bearing (same inheritance, ERC-7201 namespaces, ordered members and slot constants); it has no
 *         entrypoints beyond what a proxy needs to be initialized and upgraded. Checked by regen-storage-baseline.ts.
 */
contract DarkPoolStorageBaseline is
    IDarkPoolSettlement,
    Initializable,
    UUPSUpgradeable,
    ExitControls
{
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    error SettlementUnsupported();
    error SecurityCouncilUnset(address account);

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

    /// @dev What every spend reads beside its proof: the keystore that vouches for `ks_root`, fixed at initialize and
    ///      changed only by an upgrade, and the governance-set hook root with the previous one and when it lapses.
    /// @custom:storage-location erc7201:hisoka.darkpool.context
    struct ContextStorage {
        address keystore;
        uint64 previousHookRootExpiresAt;
        uint256 hookRoot;
        uint256 previousHookRoot;
    }

    /// @dev Public-payer escrows by leaf and terms.
    /// @custom:storage-location erc7201:hisoka.darkpool.postings
    struct PostingStorage {
        mapping(bytes32 => bytes32) escrows;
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
    // keccak256(abi.encode(uint256(keccak256("openzeppelin.storage.ReentrancyGuard")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant REENTRANCY_LOCATION =
        0x9b779b17422d0df92223018b32b4d1fa46e071723d6817e2486d003becc55f00;

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    /// @notice Roles only: enough for a proxy that a test then upgrades to DarkPool.
    function initialize(
        address admin,
        address pauser,
        address upgrader,
        address hardPauser
    ) external initializer {
        __AccessControlDefaultAdminRules_init(0, admin);
        __ExitControls_init(pauser, hardPauser);
        _grantRole(UPGRADER_ROLE, upgrader);
    }

    function settle(bytes calldata, bytes32[] calldata) external pure {
        revert SettlementUnsupported();
    }

    // solhint-disable-next-line no-empty-blocks
    function _authorizeUpgrade(
        address
    ) internal view override onlyRole(UPGRADER_ROLE) {}

    /// @dev The baseline binds no verifier registry, so it names no security council.
    function _requireSecurityCouncil(address account) internal pure override {
        revert SecurityCouncilUnset(account);
    }

    /// @dev The baseline has no freeze.
    function _frozenUntil() internal pure override returns (uint256) {
        return 0;
    }
}
