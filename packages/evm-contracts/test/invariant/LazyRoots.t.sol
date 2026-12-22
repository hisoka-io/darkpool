// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {DarkPool} from "../../contracts/DarkPool.sol";
import {IProofVerifier} from "../../contracts/interfaces/IProofVerifier.sol";
import {Keystore} from "../../contracts/keystore/Keystore.sol";
import {NoteLib} from "../../contracts/libraries/NoteLib.sol";
// solhint-disable-next-line max-line-length
import {CIRCUIT_DEPOSIT, CIRCUIT_WITHDRAW, CIRCUIT_SPLIT} from "../../contracts/libraries/CircuitIds.sol";
import {StubStatements} from "./StubStatements.sol";
import {MockERC20} from "../../contracts/mocks/MockERC20.sol";
import {StubVerifier} from "../../contracts/mocks/StubVerifier.sol";
import {FullWalkMerkleTreeHarness, MerkleTreeLibHarness} from "../../contracts/test/MerkleTreeLibHarness.sol";
import {Poseidon2} from "../../contracts/Poseidon/Poseidon2.sol";
import {Field} from "../../contracts/Poseidon/Field.sol";
import {JubjubKeys} from "./JubjubKeys.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

uint256 constant FR = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;

interface Vm {
    function warp(uint256) external;
    function roll(uint256) external;
}

Vm constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

function leafAt(uint256 seed, uint256 i) pure returns (bytes32) {
    uint256 v = uint256(keccak256(abi.encode(seed, i))) % FR;
    return bytes32(v == 0 ? 1 : v);
}

function h3(bytes32 l, bytes32 r, uint256 level) pure returns (bytes32) {
    return
        bytes32(
            Field.Type.unwrap(
                Poseidon2.hash_3(
                    Field.toField(uint256(l)),
                    Field.toField(uint256(r)),
                    Field.toField(level)
                )
            )
        );
}

/// @dev One note, one nullifier, whatever root it is proven against: the property the pool's nullifier set relies on.
function nullifierOf(bytes32 leaf, uint256 idx) pure returns (bytes32) {
    return bytes32(uint256(keccak256(abi.encode("nf", leaf, idx))) % FR);
}

/// @dev O(n) full-tree lean IMT: the reference root and path at any leaf count.
library RefTree {
    function rootAt(
        bytes32[] memory leaves,
        uint256 n
    ) internal pure returns (bytes32) {
        if (n == 0) return bytes32(0);
        bytes32[] memory cur = new bytes32[](n);
        for (uint256 i = 0; i < n; i++) cur[i] = leaves[i];
        uint256 len = n;
        uint256 level;
        while (len > 1) {
            uint256 next = (len + 1) / 2;
            for (uint256 j = 0; j < next; j++) {
                cur[j] = 2 * j + 1 < len
                    ? h3(cur[2 * j], cur[2 * j + 1], level)
                    : cur[2 * j];
            }
            len = next;
            level++;
        }
        return cur[0];
    }

    function pathAt(
        bytes32[] memory leaves,
        uint256 n,
        uint256 idx
    ) internal pure returns (bytes32[32] memory sib) {
        bytes32[] memory cur = new bytes32[](n);
        for (uint256 i = 0; i < n; i++) cur[i] = leaves[i];
        uint256 len = n;
        uint256 pos = idx;
        for (uint256 level = 0; level < 32; level++) {
            uint256 s = pos ^ 1;
            sib[level] = s < len ? cur[s] : bytes32(0);
            if (len > 1) {
                uint256 next = (len + 1) / 2;
                for (uint256 j = 0; j < next; j++) {
                    cur[j] = 2 * j + 1 < len
                        ? h3(cur[2 * j], cur[2 * j + 1], level)
                        : cur[2 * j];
                }
                len = next;
            }
            pos >>= 1;
        }
    }

    /// @dev Line-for-line the fold of `LeanRoot` in tree.circom and `foldPath` in `@hisoka/wallets`.
    function fold(
        bytes32 leaf,
        uint256 idx,
        bytes32[32] memory sib
    ) internal pure returns (bytes32 cur) {
        cur = leaf;
        for (uint256 i = 0; i < 32; i++) {
            bool bit = (idx >> i) & 1 == 1;
            if (sib[i] != bytes32(0)) {
                cur = bit ? h3(sib[i], cur, i) : h3(cur, sib[i], i);
            } else {
                require(
                    !bit,
                    "non-canonical leaf index: right child at empty level"
                );
            }
        }
    }
}

/// @dev Accepts a proof only if its path folds to the root input and the nullifier input is that note's one nullifier.
contract MembershipVerifier {
    uint256 internal immutable ROOT_INDEX;
    uint256 internal immutable NULLIFIER_INDEX;

    constructor(uint256 rootIndex, uint256 nullifierIndex) {
        ROOT_INDEX = rootIndex;
        NULLIFIER_INDEX = nullifierIndex;
    }

    function verify(
        bytes calldata proof,
        bytes32[] calldata pi
    ) external view returns (bool) {
        if (proof.length == 0) return false;
        (bytes32 leaf, uint256 idx, bytes32[32] memory sib) = abi.decode(
            proof,
            (bytes32, uint256, bytes32[32])
        );
        if (RefTree.fold(leaf, idx, sib) != pi[ROOT_INDEX]) return false;
        return pi[NULLIFIER_INDEX] == nullifierOf(leaf, idx);
    }
}

/// @dev A withdraw recipient that tries to save a checkpoint from inside the pool's own call.
contract CheckpointingRecipient {
    DarkPool internal immutable POOL;
    bool public innerReverted;

    constructor(DarkPool pool) {
        POOL = pool;
    }

    function acceptWithdraw(bytes32, uint256) external returns (bytes4) {
        try POOL.checkpoint() {
            innerReverted = false;
        } catch {
            innerReverted = true;
        }
        return this.acceptWithdraw.selector;
    }
}

/// @dev A stub-verified pool whose split and withdraw verifiers check real membership, plus a shadow leaf list.
contract LazyPool {
    DarkPool public immutable pool;
    MockERC20 public immutable token;
    bytes32[] public leaves;
    uint256 internal seed = 1;

    constructor() {
        address stub = address(new StubVerifier());
        address splitV = address(new MembershipVerifier(7, 6));
        address withdrawV = address(new MembershipVerifier(9, 8));
        DarkPool.InitParams memory p = DarkPool.InitParams({
            depositVerifier: stub,
            withdrawVerifier: withdrawV,
            transferVerifier: stub,
            joinVerifier: stub,
            splitVerifier: splitV,
            postingVerifier: splitV,
            keystore: address(
                new Keystore(
                    IProofVerifier(stub),
                    IProofVerifier(stub),
                    6 hours
                )
            ),
            compliancePkX: JubjubKeys.G_X,
            compliancePkY: JubjubKeys.G_Y,
            initialAdminDelay: 0,
            initialAdmin: address(this),
            pauser: address(this),
            upgrader: address(this),
            verifierRegistry: address(this),
            hardPauser: address(0xBEEF),
            complianceKeyVerifier: stub,
            complianceKeyProof: ""
        });
        pool = DarkPool(
            address(
                new ERC1967Proxy(
                    address(new DarkPool()),
                    abi.encodeCall(DarkPool.initialize, (p))
                )
            )
        );
        token = new MockERC20("T", "T", 18);
        token.mint(address(this), type(uint128).max);
        token.approve(address(pool), type(uint256).max);
        leaves.push(pool.getCurrentRoot());
    }

    function count() external view returns (uint256) {
        return leaves.length;
    }

    function all() external view returns (bytes32[] memory) {
        return leaves;
    }

    function mint() public returns (uint256 idx) {
        bytes32 leaf = leafAt(777, seed++);
        bytes32[] memory pi = new bytes32[](12);
        StubStatements.mint(pool, pi, CIRCUIT_DEPOSIT);
        pi[3] = leaf;
        pi[5] = bytes32(uint256(1));
        pi[6] = StubStatements.assetId(address(token));
        pool.deposit(hex"01", pi, StubStatements.openContext());
        idx = leaves.length;
        leaves.push(leaf);
    }

    function proofFor(
        uint256 idx,
        uint256 n
    ) public view returns (bytes memory proof, bytes32 root) {
        bytes32[] memory ls = leaves;
        proof = abi.encode(ls[idx], idx, RefTree.pathAt(ls, n, idx));
        root = RefTree.rootAt(ls, n);
    }

    function splitInputs(
        uint256 idx,
        uint256 n
    ) public returns (bytes memory proof, bytes32[] memory pi) {
        bytes32 root;
        (proof, root) = proofFor(idx, n);
        pi = new bytes32[](22);
        StubStatements.spendAt(pool, pi, CIRCUIT_SPLIT, bytes32(0), 7, root);
        pi[6] = nullifierOf(leaves[idx], idx);
        pi[8] = leafAt(888, seed++);
        pi[15] = leafAt(888, seed++);
    }

    /// @dev Spends `idx` proven at tree size `n`; returns false on any revert.
    function trySplit(uint256 idx, uint256 n) public returns (bool ok) {
        (bytes memory proof, bytes32[] memory pi) = splitInputs(idx, n);
        try pool.split(proof, pi, StubStatements.openContext()) {
            leaves.push(pi[8]);
            leaves.push(pi[15]);
            ok = true;
        } catch {
            ok = false;
        }
    }

    function withdrawTo(address to, uint256 idx, uint256 n) external {
        (bytes memory proof, bytes32 root) = proofFor(idx, n);
        bytes32[] memory pi = new bytes32[](18);
        StubStatements.spendAt(
            pool,
            pi,
            CIRCUIT_WITHDRAW,
            NoteLib.withdrawActionParams(to, bytes32(0)),
            9,
            root
        );
        pi[6] = bytes32(uint256(uint160(to)));
        pi[8] = nullifierOf(leaves[idx], idx);
        pi[10] = StubStatements.assetId(address(token));
        pi[11] = leafAt(999, seed++);
        pool.withdraw(proof, pi, StubStatements.openContext(), bytes32(0));
        leaves.push(pi[11]);
    }

    function pause() external {
        pool.pause();
    }

    function unpause() external {
        pool.unpause();
    }
}

/// @dev Fuzzed driver: mints, spends against random covering checkpoints (often replaced ones), and attempts double
///      spends, spends above the latest checkpoint and spends at never-saved counts; anyone checkpoints; time and
///      blocks move; the pool pauses for a few calls at a time.
contract LazyRootsHandler {
    LazyPool public immutable lp;
    DarkPool public immutable pool;

    uint256[] public savedCounts;
    mapping(uint256 => bytes32) public savedRoot;
    mapping(uint256 => bool) public spent;
    uint256[] internal spentList;
    uint256 internal pausedFor;
    uint256 public time;

    bool public validSpendRejected;
    bool public invalidSpendAccepted;
    bool public doubleSpendAccepted;
    bool public triggerLeftDue;
    bool public checkpointFailed;
    bool public rootMismatch;

    constructor() {
        lp = new LazyPool();
        pool = lp.pool();
        time = block.timestamp;
        _record();
    }

    function savedCount() external view returns (uint256) {
        return savedCounts.length;
    }

    function deposit() external {
        if (_paused()) return;
        lp.mint();
        _afterAction();
    }

    function spend(uint256 noteSeed, uint256 rootSeed) external {
        if (_paused()) return;
        (, uint256 latest, ) = pool.latestCheckpoint();
        if (latest < 2) return;
        uint256 idx = 1 + (noteSeed % (latest - 1));
        if (spent[idx]) return;
        uint256 n = _coveringCount(idx, rootSeed);
        if (lp.trySplit(idx, n)) {
            spent[idx] = true;
            spentList.push(idx);
            _afterAction();
        } else {
            validSpendRejected = true;
            _record();
        }
    }

    function doubleSpend(uint256 pick, uint256 rootSeed) external {
        if (_paused() || spentList.length == 0) return;
        uint256 idx = spentList[pick % spentList.length];
        if (lp.trySplit(idx, _coveringCount(idx, rootSeed)))
            doubleSpendAccepted = true;
        _record();
    }

    function spendUncovered(uint256 pick) external {
        if (_paused()) return;
        (, uint256 latest, ) = pool.latestCheckpoint();
        uint256 n = lp.count();
        if (n <= latest) return;
        uint256 idx = latest + (pick % (n - latest));
        if (lp.trySplit(idx, n)) invalidSpendAccepted = true;
        _record();
    }

    function spendIntermediate(uint256 pick) external {
        if (_paused()) return;
        (, uint256 latest, ) = pool.latestCheckpoint();
        if (latest < 3) return;
        uint256 n = 2 + (pick % (latest - 1));
        if (savedRoot[n] != bytes32(0)) return;
        uint256 idx = 1 + (pick % (n - 1));
        if (spent[idx]) return;
        if (lp.trySplit(idx, n)) invalidSpendAccepted = true;
        _record();
    }

    function publicCheckpoint() external {
        try pool.checkpoint() {} catch {
            checkpointFailed = true;
        }
        _record();
    }

    function warp(uint256 secondsAhead) external {
        time += secondsAhead % (20 minutes);
        VM.warp(time);
    }

    function roll(uint256 blocks) external {
        VM.roll(block.number + 1 + (blocks % 8));
    }

    function togglePause(uint256 calls) external {
        if (pool.paused()) return;
        lp.pause();
        pausedFor = 1 + (calls % 4);
    }

    function _paused() internal returns (bool) {
        if (!pool.paused()) return false;
        if (pausedFor > 0) --pausedFor;
        if (pausedFor == 0) lp.unpause();
        return true;
    }

    /// @dev A saved count covering `idx`, picked at random so replaced checkpoints are spent against too.
    function _coveringCount(
        uint256 idx,
        uint256 rootSeed
    ) internal view returns (uint256) {
        uint256 first;
        while (savedCounts[first] <= idx) first++;
        return savedCounts[first + (rootSeed % (savedCounts.length - first))];
    }

    /// @dev After a successful inserting action only: a reverted call runs no trigger.
    function _afterAction() internal {
        _record();
        (, uint256 latest, uint256 savedAt) = pool.latestCheckpoint();
        uint256 pending = pool.getNextLeafIndex() - latest;
        if (
            pending >= pool.CHECKPOINT_EVERY() ||
            (pending > 0 &&
                block.timestamp >= savedAt + pool.CHECKPOINT_MAX_AGE())
        ) triggerLeftDue = true;
    }

    function _record() internal {
        (bytes32 root, uint256 latest, ) = pool.latestCheckpoint();
        uint256 last = savedCounts.length == 0
            ? 0
            : savedCounts[savedCounts.length - 1];
        if (latest == last) return;
        savedCounts.push(latest);
        savedRoot[latest] = root;
        if (root != RefTree.rootAt(lp.all(), latest)) rootMismatch = true;
    }
}

contract LazyRootsInvariant {
    LazyRootsHandler internal handler;

    function setUp() public {
        handler = new LazyRootsHandler();
    }

    function targetContracts() public view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(handler);
    }

    /// forge-config: default.invariant.runs = 128
    /// forge-config: default.invariant.depth = 64
    function invariant_everySavedRootStaysKnown() public view {
        DarkPool pool = handler.pool();
        uint256 n = handler.savedCount();
        for (uint256 i = 0; i < n; i++) {
            require(
                pool.isKnownRoot(handler.savedRoot(handler.savedCounts(i))),
                "a saved root was forgotten"
            );
        }
    }

    /// forge-config: default.invariant.runs = 128
    /// forge-config: default.invariant.depth = 64
    function invariant_everySavedRootCarriesItsTime() public view {
        DarkPool pool = handler.pool();
        uint256 n = handler.savedCount();
        for (uint256 i = 0; i < n; i++) {
            (uint64 savedAt, ) = pool.rootStamp(
                handler.savedRoot(handler.savedCounts(i))
            );
            require(savedAt != 0, "a saved root has no time");
        }
    }

    /// forge-config: default.invariant.runs = 128
    /// forge-config: default.invariant.depth = 64
    function invariant_latestRootIsTheReferenceRootAtTheCheckpointCount()
        public
        view
    {
        DarkPool pool = handler.pool();
        (bytes32 root, uint256 latest, ) = pool.latestCheckpoint();
        require(
            root == pool.getCurrentRoot(),
            "latestCheckpoint and getCurrentRoot disagree"
        );
        require(
            root == RefTree.rootAt(handler.lp().all(), latest),
            "latest root is not the reference root"
        );
        require(
            latest <= pool.getNextLeafIndex(),
            "checkpoint beyond the tree"
        );
        require(
            pool.getNextLeafIndex() == handler.lp().count(),
            "pool and shadow leaf counts differ"
        );
        require(
            !handler.rootMismatch(),
            "a CheckpointSaved root differed from the reference"
        );
    }

    /// forge-config: default.invariant.runs = 128
    /// forge-config: default.invariant.depth = 64
    function invariant_spendsFollowCoverageAndNullifiers() public view {
        require(
            !handler.validSpendRejected(),
            "a covered note against a saved root was refused"
        );
        require(
            !handler.invalidSpendAccepted(),
            "a spend at an unsaved count was accepted"
        );
        require(!handler.doubleSpendAccepted(), "a note was spent twice");
    }

    /// forge-config: default.invariant.runs = 128
    /// forge-config: default.invariant.depth = 64
    function invariant_triggerNeverLeftDueAndCheckpointNeverFails()
        public
        view
    {
        require(
            !handler.triggerLeftDue(),
            "an action returned with the trigger met"
        );
        require(!handler.checkpointFailed(), "checkpoint() reverted");
    }
}

/// @dev The race and edge scenarios, each a deterministic test.
contract LazyRootsScenarios {
    LazyPool internal lp;
    DarkPool internal pool;

    function setUp() public {
        lp = new LazyPool();
        pool = lp.pool();
    }

    function _count() internal view returns (uint256 n) {
        (, n, ) = pool.latestCheckpoint();
    }

    function test_everyCountMatchesTheReferenceAndThePerInsertWalk() public {
        FullWalkMerkleTreeHarness eager = new FullWalkMerkleTreeHarness(32);
        eager.insert(lp.leaves(0));
        for (uint256 i = 1; i <= 128; i++) {
            uint256 idx = lp.mint();
            pool.checkpoint();
            eager.insert(lp.leaves(idx));
            bytes32 root = pool.getCurrentRoot();
            require(
                root == eager.getCurrentRoot(),
                "checkpoint root differs from the per-insert walk"
            );
            require(
                root == RefTree.rootAt(lp.all(), i + 1),
                "checkpoint root differs from the reference"
            );
        }
    }

    function test_pathAtTheCheckpointCountFoldsAndSpends() public {
        for (uint256 i = 0; i < 20; i++) lp.mint();
        pool.checkpoint();
        uint256 n = _count();
        for (uint256 i = 0; i < 5; i++) lp.mint();
        (bytes memory proof, bytes32 root) = lp.proofFor(7, n);
        (bytes32 leaf, uint256 idx, bytes32[32] memory sib) = abi.decode(
            proof,
            (bytes32, uint256, bytes32[32])
        );
        require(
            RefTree.fold(leaf, idx, sib) == root &&
                root == pool.getCurrentRoot(),
            "path does not fold"
        );
        require(
            lp.trySplit(7, n),
            "a covered note at the checkpoint count did not spend"
        );
    }

    function test_spendAgainstAReplacedRootSucceedsAndTheNewerRootCannotSpendItAgain()
        public
    {
        uint256 idx = lp.mint();
        pool.checkpoint();
        uint256 old = _count();
        for (uint256 i = 0; i < 60; i++) {
            lp.mint();
            if (i % 6 == 5) pool.checkpoint();
        }
        pool.checkpoint();
        require(lp.trySplit(idx, old), "a replaced root no longer spends");
        require(
            !lp.trySplit(idx, _count()),
            "the same note spent again against the newer root"
        );
    }

    function test_proofAtTheSyncedCountRevertsAndAtTheCheckpointCountSpends()
        public
    {
        for (uint256 i = 0; i < 3; i++) lp.mint();
        pool.checkpoint();
        lp.mint();
        require(
            !lp.trySplit(2, lp.count()),
            "a root no checkpoint saved was accepted"
        );
        require(lp.trySplit(2, _count()), "the checkpoint count did not spend");
    }

    function test_checkpointIsANoOpWhenNothingIsPending() public {
        lp.mint();
        pool.checkpoint();
        (bytes32 root, uint256 n, uint256 savedAt) = pool.latestCheckpoint();
        VM.warp(block.timestamp + 1 days);
        pool.checkpoint();
        (bytes32 root2, uint256 n2, uint256 savedAt2) = pool.latestCheckpoint();
        require(
            root2 == root && n2 == n && savedAt2 == savedAt,
            "a no-op checkpoint changed state"
        );
        require(!pool.checkpointDue(), "nothing is pending");
    }

    function test_theActionThatReachesTheCountTriggerIsInsideItsOwnRoot()
        public
    {
        uint256 before = _count();
        for (uint256 i = 0; i < 15; i++) lp.mint();
        require(_count() == before, "checkpoint before 16 pending");
        lp.mint();
        require(
            _count() == lp.count() &&
                pool.getCurrentRoot() == RefTree.rootAt(lp.all(), lp.count()),
            "16th leaf not saved"
        );
    }

    function test_manyDepositsInOneBlockCheckpointEverySixteen() public {
        for (uint256 i = 0; i < 40; i++) lp.mint();
        require(_count() == 33, "two count checkpoints over 1 + 40 leaves");
        require(
            pool.getNextLeafIndex() - _count() == 8,
            "eight leaves pending"
        );
    }

    function test_quietPoolStaysUncoveredUntilAnyoneCheckpoints() public {
        lp.mint();
        pool.checkpoint();
        uint256 idx = lp.mint();
        VM.warp(block.timestamp + 3 days);
        require(!lp.trySplit(idx, lp.count()), "an uncovered note spent");
        require(pool.checkpointDue(), "the time trigger is met");
        pool.checkpoint();
        require(
            lp.trySplit(idx, _count()),
            "the note did not spend after the checkpoint"
        );
    }

    function test_checkpointWorksWhilePausedAndTheSpendWaitsForUnpause()
        public
    {
        uint256 idx = lp.mint();
        lp.pause();
        pool.checkpoint();
        require(_count() == lp.count(), "checkpoint did not run while paused");
        require(!lp.trySplit(idx, _count()), "a spend ran while paused");
        lp.unpause();
        require(
            lp.trySplit(idx, _count()),
            "the spend did not run after unpause"
        );
    }

    function test_checkpointFromInsideAWithdrawIsRefused() public {
        uint256 idx = lp.mint();
        pool.checkpoint();
        CheckpointingRecipient recipient = new CheckpointingRecipient(pool);
        lp.withdrawTo(address(recipient), idx, _count());
        require(recipient.innerReverted(), "checkpoint() re-entered the pool");
    }

    function test_timeTriggerFiresAtExactlyTheMaxAge() public {
        lp.mint();
        pool.checkpoint();
        (, uint256 n0, uint256 savedAt) = pool.latestCheckpoint();
        uint256 maxAge = pool.CHECKPOINT_MAX_AGE();
        VM.warp(savedAt + maxAge - 1);
        lp.mint();
        require(_count() == n0, "an action one second early saved a root");
        require(!pool.checkpointDue(), "due one second early");
        VM.warp(savedAt + maxAge);
        require(pool.checkpointDue(), "not due at exactly the max age");
        lp.mint();
        require(
            _count() == lp.count(),
            "the action at exactly the max age did not save its root"
        );
    }

    function test_rootStampsCarryTheSaveTimeAndTheFirstRootOfEachEpoch()
        public
    {
        uint256 epoch = pool.ROOT_EPOCH();
        VM.warp(((block.timestamp / epoch) + 1) * epoch);
        lp.mint();
        pool.checkpoint();
        (uint64 t1, bool a1) = pool.rootStamp(pool.getCurrentRoot());
        require(
            t1 == block.timestamp && a1,
            "the first root of an epoch is an anchor"
        );
        VM.warp(block.timestamp + epoch / 2);
        lp.mint();
        pool.checkpoint();
        (uint64 t2, bool a2) = pool.rootStamp(pool.getCurrentRoot());
        require(
            t2 == block.timestamp && !a2,
            "a later root in the same epoch is not an anchor"
        );
        VM.warp(block.timestamp + epoch);
        lp.mint();
        pool.checkpoint();
        (, bool a3) = pool.rootStamp(pool.getCurrentRoot());
        require(a3, "the first root of the next epoch is an anchor");
        (uint64 t0, bool a0) = pool.rootStamp(bytes32(uint256(12345)));
        require(t0 == 0 && !a0, "an unknown root has no stamp");
    }
}

/// @dev Lazy insert + checkpoint against the per-insert walk from one warped frontier at counts in [2^20, 2^32), so
///      the fold is exercised at tree levels the 128-leaf scenarios never reach.
contract LazyRootsHighCount {
    function testFuzz_lazyRootsMatchThePerInsertWalkAtHighCounts(
        uint256 seed,
        uint32 start,
        uint8 inserts,
        uint8 every
    ) public {
        uint256 n = (1 << 20) +
            (uint256(start) % ((1 << 32) - 300 - (1 << 20)));
        uint256 k = 1 + (uint256(inserts) % 80);
        uint256 ev = 1 + (uint256(every) % 17);
        MerkleTreeLibHarness lazy = new MerkleTreeLibHarness(32);
        FullWalkMerkleTreeHarness eager = new FullWalkMerkleTreeHarness(32);
        lazy.warpTo(n, 33);
        eager.warpTo(n, 33);
        for (uint256 i = 0; i < k; ++i) {
            bytes32 leaf = leafAt(seed, i);
            lazy.insertLazy(leaf);
            eager.insert(leaf);
            if ((i + 1) % ev == 0 || i + 1 == k) {
                lazy.checkpoint();
                bytes32 root = eager.getCurrentRoot();
                require(
                    lazy.getCurrentRoot() == root,
                    "checkpoint root differs from the per-insert walk"
                );
                require(lazy.isKnownRoot(root), "checkpoint root not known");
            }
        }
    }
}
