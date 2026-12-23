import { Interface } from "ethers";

const BOUND_CONTEXT = "(address submitter, uint64 expiry, uint256[2] record)";

/**
 * The DarkPool surface the runtime calls and reads, as human-readable fragments. Inlined rather than imported from
 * evm-contracts (CommonJS, Hardhat). Every spend and deposit entrypoint takes the proof, its statement and the bound
 * context its bound_params_hash commits to. The errors are the ones a deposit or spend can revert with: the pool's,
 * its admin library's, the asset entry policy's and the keystore's. `EVENT_TOPICS` pins the event layouts.
 */
export const DARK_POOL_FRAGMENTS = [
  "function getNextLeafIndex() view returns (uint256)",
  "function getCurrentRoot() view returns (bytes32)",
  "function isKnownRoot(bytes32 _root) view returns (bool)",
  "function rootStamp(bytes32 _root) view returns (uint64 savedAt, bool epochAnchor)",
  "function isNullifierSpent(bytes32 nullifierHash) view returns (bool)",
  "function complianceKey() view returns (uint256 x, uint256 y, uint256 version)",
  "function previousComplianceKey() view returns (uint256 x, uint256 y, uint256 version, uint64 expiresAt)",
  "function spendContext() view returns (address keystore, uint256 hookRoot, uint256 previousHookRoot, uint64 previousHookRootExpiresAt)",
  "function latestCheckpoint() view returns (bytes32 root, uint256 leafCount, uint256 savedAt)",
  "function checkpointDue() view returns (bool)",
  "function checkpoint()",
  "function assetPolicy() view returns (address)",
  "function exitQueue() view returns (address)",
  "function outflowRemaining(address asset) view returns (uint256 instant, uint256 total, uint256 nextWindowAt)",
  `function deposit(bytes _proof, bytes32[] _publicInputs, ${BOUND_CONTEXT} _ctx)`,
  `function withdraw(bytes _proof, bytes32[] _publicInputs, ${BOUND_CONTEXT} _ctx, bytes32 _intentHash)`,
  `function withdrawFee(bytes _proof, bytes32[] _publicInputs, ${BOUND_CONTEXT} _ctx, bytes32 _paymentId)`,
  `function privateTransfer(bytes _proof, bytes32[] _publicInputs, ${BOUND_CONTEXT} _ctx)`,
  `function join(bytes _proof, bytes32[] _publicInputs, ${BOUND_CONTEXT} _ctx)`,
  `function split(bytes _proof, bytes32[] _publicInputs, ${BOUND_CONTEXT} _ctx)`,
  "event GenesisSeeded(uint256 indexed chainId, bytes32 genesisLeaf)",
  "event ComplianceKeyRotated(uint256 oldVersion, uint256 newVersion, uint256 newX, uint256 newY)",
  "event SenderRecord(uint256 record0, uint256 record1)",
  "event NullifierSpent(bytes32 indexed nullifierHash)",
  "event NewNote(uint256 indexed leafIndex, bytes32 indexed commitment, uint256 ephemeralPK_x, bytes32[5] packedCiphertext)",
  "event NewPrivateMemo(uint256 indexed leafIndex, bytes32 indexed commitment, uint256 indexed tag, uint256 ephemeralPK_x, uint256 cekWrap, bytes32[7] packedCiphertext)",
  "event NoteCompleted(uint256 indexed leafIndex, bytes32 indexed core)",
  "event ModuleSettled(address indexed controller, uint256 firstLeafIndex, uint256 outputCount)",
  "event CheckpointSaved(bytes32 indexed root, uint256 leafCount)",
  "event Deposited(address indexed depositor, address indexed asset, uint256 value)",
  "event Withdrawal(bytes32 indexed nullifierHash, address indexed recipient, address relayer)",
  "error ActionParamsRequired(uint256 circuitId)",
  "error AssetChainMismatch(uint256 assetChainId, uint256 localChainId)",
  "error AssetIdOutOfRange(uint256 assetId)",
  "error AssetKindUnsupported(uint256 kind)",
  "error BoundParamsExpired(uint64 expiry, uint256 nowTimestamp)",
  "error BoundParamsMismatch(uint256 expected, uint256 proven)",
  "error ComplianceKeyStale(uint256 currentVersion, uint256 currentX, uint256 currentY)",
  "error DailyOutflowLimitReached(address asset, uint256 remaining, uint256 nextWindowAt)",
  "error ERC20InsufficientAllowance(address spender, uint256 allowance, uint256 needed)",
  "error ERC20InsufficientBalance(address sender, uint256 balance, uint256 needed)",
  "error EnforcedPause()",
  "error EntryAboveDepositCap(address asset, uint256 cap, uint256 amount)",
  "error EntryCapExceeded(address asset, uint256 cap, uint256 held, uint256 amount)",
  "error EntryDenied(address asset)",
  "error EntryNotAllowlisted(address asset)",
  "error ExitQueueUnset()",
  "error ExitSuspended(uint256 circuitId, uint256 until)",
  "error FeeNotPaired()",
  "error FeeOnTransferUnsupported()",
  "error HardPauseActive(uint256 hardPausedUntil)",
  "error HatchOutflowCapped(address asset, uint256 remaining, uint256 nextWindowAt)",
  "error HookRootStale(uint256 currentHookRoot)",
  "error InstantOutflowSpent(address asset, uint256 remaining, uint256 nextWindowAt)",
  "error InvalidInputsLength()",
  "error InvalidLeaf()",
  "error InvalidProof()",
  "error InvalidRoot()",
  "error KeystoreRootNotRecent(bytes32 root)",
  "error NonCanonicalField()",
  "error NonCanonicalField(uint256 value)",
  "error NonCanonicalRecipient()",
  "error NoteValueOutOfRange(uint256 value)",
  "error NullifierAlreadySpent()",
  "error ProofAfterRootSuperseded(bytes32 root, uint256 proofNow, uint256 supersededAt)",
  "error ProofTimeOutOfRange(uint256 proofNow, uint256 blockTime)",
  "error ProofTimeOutsideWindow(uint256 circuitId, uint64 proofNow)",
  "error RecipientCannotAcceptWithdraw(address recipient)",
  "error RecipientRejectedWithdraw(address recipient)",
  "error ReentrancyGuardReentrantCall()",
  "error RootTimeMismatch(bytes32 root, uint256 timeWord)",
  "error SafeERC20FailedOperation(address token)",
  "error SecondProofRequired(bytes32 word)",
  "error SecondProofSuspended(uint256 until)",
  "error SubmitterMismatch(address expected, address actual)",
  "error TreeIsFull()",
  "error TreeReservedForExits()",
  "error UnknownCircuitId()",
  "error UnusedIntentHash()",
  "error ValueZero()",
  "error VerifierHasNoCode()",
  "error VerifierUnset(uint256 circuitId)",
] as const;

export const DARK_POOL_INTERFACE = new Interface(DARK_POOL_FRAGMENTS);

/** The one ERC20 call the runtime makes: an exact approval of the deposit amount to the pool. */
export const ERC20_INTERFACE = new Interface([
  "function approve(address spender, uint256 amount) returns (bool)",
]);

/** topic0 of every event above, as literals so a fragment edit cannot silently move a log filter. */
export const EVENT_TOPICS = {
  GenesisSeeded:
    "0x707c829c9689eb6b774ddf7479ad4c494581c7b5b36237f80738895c016166d9",
  ComplianceKeyRotated:
    "0xa9279e08847efe2bd488e211363a7bc5fd413e506b6a325134cec43f64946007",
  SenderRecord:
    "0x4e3feedeea34cfce34676138c8fd24537fbf6d2dbf4a8cc089aa556513a0a01d",
  NullifierSpent:
    "0x2d8b76eb247945151bd870d531c84c5420f53e3cb9c0ab3b350f46bb09362096",
  NewNote: "0xd84b08a4be26a82291e87d497b29af6fdfd40b83505e990925ad8fb78ee6760b",
  NewPrivateMemo:
    "0x7a202c1f6029a8f736ab7bb5da53a4930c10ccb35effa9881ece389ad9bd2544",
  NoteCompleted:
    "0xb3f5724238d4d6ed6eb4e5f577e4c0f7c9b4768f25ecd3c6d6d71832be669803",
  ModuleSettled:
    "0x7947628c9927bb6a3255c925a7345a5b521f6caabbf137ad92cc9f126ace0ab5",
  CheckpointSaved:
    "0x777fd405c816e73ab056db9927580ec91c5dcf3f8b18ff4b12af25af19ede631",
  Deposited:
    "0x8752a472e571a816aea92eec8dae9baf628e840f4929fbcc2d155e6233ff68a7",
  Withdrawal:
    "0x5d5a620a50bf9a970a972a9a4b82f1247b0a2902b92f8bfedfc88b284b043d55",
} as const;

export type DarkPoolEvent = keyof typeof EVENT_TOPICS;
