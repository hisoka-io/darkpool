// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {DarkPool} from "../../contracts/DarkPool.sol";
import {DarkPoolHashExitHarness} from "../../contracts/test/hash-exit/DarkPoolHashExitHarness.sol";
import {HashExitLib} from "../../contracts/test/hash-exit/HashExitLib.sol";
import {WotsKeccak} from "../../contracts/test/hash-exit/WotsKeccak.sol";
import {GrumpkinNoPrecompile as Grumpkin} from "../../contracts/test/hash-exit/GrumpkinNoPrecompile.sol";
import {MockFreezableERC20} from "../../contracts/mocks/MockFreezableERC20.sol";
import {StubVerifier} from "../../contracts/mocks/StubVerifier.sol";
import {Keystore} from "../../contracts/keystore/Keystore.sol";
import {IProofVerifier} from "../../contracts/interfaces/IProofVerifier.sol";
import {VerifierRegistry} from "../../contracts/governance/VerifierRegistry.sol";
import {NoteLib} from "../../contracts/libraries/NoteLib.sol";
import {MerkleTreeLib} from "../../contracts/libraries/MerkleTreeLib.sol";
import {LibPoseidon2Yul} from "../../contracts/Poseidon/LibPoseidon2Yul.sol";
import {CIRCUIT_DEPOSIT, CIRCUIT_WITHDRAW, CIRCUIT_TRANSFER} from "../../contracts/libraries/CircuitIds.sol";
import {HonkVerifier} from "../../contracts/verifiers/KeystoreRegisterVerifier.sol";
import {StubStatements} from "./StubStatements.sol";
import {IPoolGuards} from "../../contracts/interfaces/IPoolGuards.sol";
import {ExitQueue} from "../../contracts/exit/ExitQueue.sol";
import {ExitControls} from "../../contracts/exit/ExitControls.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

interface HashExitVm {
    enum AccountAccessKind {
        Call,
        DelegateCall,
        CallCode,
        StaticCall,
        Create,
        SelfDestruct,
        Resume,
        Balance,
        Extcodesize,
        Extcodehash,
        Extcodecopy
    }

    struct ChainInfo {
        uint256 forkId;
        uint256 chainId;
    }

    struct StorageAccess {
        address account;
        bytes32 slot;
        bool isWrite;
        bytes32 previousValue;
        bytes32 newValue;
        bool reverted;
    }

    struct AccountAccess {
        ChainInfo chainInfo;
        AccountAccessKind kind;
        address account;
        address accessor;
        bool initialized;
        uint256 oldBalance;
        uint256 newBalance;
        bytes deployedCode;
        uint256 value;
        bytes data;
        bool reverted;
        StorageAccess[] storageAccesses;
        uint64 depth;
        uint64 oldNonce;
        uint64 newNonce;
    }

    function warp(uint256 newTimestamp) external;
    function prank(address sender) external;
    function chainId(uint256 newChainId) external;
    function store(address target, bytes32 slot, bytes32 value) external;
    function load(address target, bytes32 slot) external view returns (bytes32);
    function etch(address target, bytes calldata code) external;
    function expectRevert(bytes calldata revertData) external;
    function expectRevert(bytes4 selector) external;
    function expectRevert() external;
    function mockCall(
        address callee,
        bytes calldata data,
        bytes calldata returnData
    ) external;
    function mockCallRevert(
        address callee,
        bytes calldata data,
        bytes calldata revertData
    ) external;
    function clearMockedCalls() external;
    function startStateDiffRecording() external;
    function stopAndReturnStateDiff()
        external
        returns (AccountAccess[] memory accesses);
}

/// @dev forge's console, by address, so the suite needs no forge-std.
library GasLog {
    address internal constant CONSOLE =
        0x000000000000000000636F6e736F6c652e6c6f67;

    function log(string memory label, uint256 value) internal view {
        (bool ok, ) = CONSOLE.staticcall(
            abi.encodeWithSignature("log(string,uint256)", label, value)
        );
        ok;
    }

    function log(string memory label) internal view {
        (bool ok, ) = CONSOLE.staticcall(
            abi.encodeWithSignature("log(string)", label)
        );
        ok;
    }
}

/// @dev Calls modexp (0x05) and the BN254 scalar multiplication (0x07): the control that shows a removed precompile
///      breaks a caller that needs it.
contract PrecompileUser {
    function modexpTwo() external view returns (uint256) {
        (bool ok, bytes memory ret) = address(0x05).staticcall(
            abi.encode(32, 32, 32, 3, 2, 7)
        );
        require(ok && ret.length == 32, "modexp failed");
        return abi.decode(ret, (uint256));
    }

    function ecMulG() external view returns (uint256) {
        (bool ok, bytes memory ret) = address(0x07).staticcall(
            abi.encode(uint256(1), uint256(2), uint256(3))
        );
        require(ok && ret.length == 64, "ecMul failed");
        return abi.decode(ret, (uint256));
    }
}

/// @dev A pairing precompile whose answer a test sets: 0 is a wrong answer, 1 the right one.
contract SetPairing {
    uint256 public answer;

    function set(uint256 a) external {
        answer = a;
    }

    fallback(bytes calldata) external returns (bytes memory) {
        return abi.encode(answer);
    }
}

/// @dev A pairing precompile that answers 0 to a valid pairing.
contract WrongPairing {
    fallback(bytes calldata) external returns (bytes memory) {
        return abi.encode(uint256(0));
    }
}

/// @dev A pairing repriced above the forwarded gas: every call runs out of gas.
contract GasHog {
    fallback(bytes calldata) external returns (bytes memory) {
        while (true) {} // solhint-disable-line no-empty-blocks
        return "";
    }
}

/**
 * @dev The hash-only exit on the pool itself (DarkPoolHashExitHarness behind StubVerifier): notes enter the pool's real
 *      tree through its deposit entry, the main door spends through its real withdraw and transfer entries, and both
 *      doors write the pool's one nullifier set. Gas cases at depth 20 and 32 use synthetic paths whose root the test
 *      stamps into the pool's tree storage before the opening.
 */
contract HashExitTest {
    HashExitVm internal constant vm =
        HashExitVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 internal constant FR = NoteLib.FR;
    uint256 internal constant PK_ADRS = 0x0100000000;
    uint256 internal constant TAG_NF = 0xf70de79c250c01e8;
    // circuits/shared/src/keys.nr nullifier_known_answer: NK.x of 8G, (8 * C).x with C = 0x0c0ffee * G, and the
    // nullifier with psi 0x0a11ce at leaf index 1.
    uint256 internal constant KAT_NK8_X =
        0x259a6ddd9348fb5332b09c7bc0b9b840d7f6669f143c2f6c1ee17278f3e2a139;
    uint256 internal constant KAT_SHARED_X =
        0x0e6e4bcbb2eb51b119313ed5b8f81c0d22b1a67c915b50bb23a4170dc04732c2;
    uint256 internal constant KAT_NF =
        0x275061f24d636145d25ef0756a414096f5da1ec2e72f18859f8d0b1562b6d2b4;
    uint256 internal constant KAT_C = 0x0c0ffee;

    uint256 internal constant W_BIG =
        0x1d2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f70;
    /// @dev The scalar below Grumpkin's order with the most set bits (253): the dearest double-and-add.
    uint256 internal constant W_WORST = (uint256(1) << 253) - 1;
    uint256 internal constant VALUE = 1 ether;
    /// @dev DarkPoolHashExitHarness.CANARY_X and CANARY_Y, the canary point a deployment uses.
    uint256 internal constant CANARY_X =
        13903906268057218735437516819473073097403025106818911175966298069762925047388;
    uint256 internal constant CANARY_Y =
        3443558202865421321508759487088398039420622876972449810127795010152347510614;
    /// @dev The log of the canary point a test harness takes instead, so the opening can be shown.
    uint256 internal constant TEST_CANARY_LOG = 0x5eed;

    bytes32 internal constant TREE_LOCATION =
        0xbdd00c81e71bd165e3ff2099ca204334ffd58a8d7225a33b4761542b7a86e200;
    uint256 internal constant TREE_NEXT_LEAF = 2;
    uint256 internal constant TREE_ROOT_STAMPS = 4;

    address internal constant PAYOUT = address(0xBEEF);
    address internal constant PAYOUT2 = address(0xBEE2);
    address internal constant THIEF = address(0xBAD);
    address internal constant RELAYER = address(0x7E1A);
    address internal constant WITHDRAW_TO = address(0x1111);
    address internal constant COUNCIL = address(0xC0C1);
    address internal constant GUARDIAN = address(0x6A7D);

    DarkPoolHashExitHarness internal pool;
    MockFreezableERC20 internal token;
    VerifierRegistry internal registry;
    StubVerifier internal stub;
    uint256 internal cScalar;
    uint256 internal cX;
    uint256 internal cY;
    uint256 internal asset;
    /// @dev Every leaf the pool's tree holds, genesis first, as the lean path builder reads them.
    uint256[] internal leaves;

    struct Wallet {
        bytes32 skSeed;
        bytes32 pubSeed;
        bytes32[4] keyPk;
        uint256 rk;
        uint256 w;
        uint256 nkX;
        uint256 akX;
    }

    struct Exit {
        HashExitLib.NoteOpening o;
        uint256[] siblings;
        HashExitLib.OwnerOpening k;
        HashExitLib.NullifierWitness n;
        HashExitLib.PayoutSignature a;
    }

    struct Spec {
        uint256 psi;
        bool account;
        uint256 payoutWord;
        uint256 noteType;
    }

    function setUp() public {
        vm.warp(1_000_000);
        token = new MockFreezableERC20("T", "T", 18);
        stub = new StubVerifier();
        registry = new VerifierRegistry(
            address(this),
            0,
            GUARDIAN,
            COUNCIL,
            address(stub),
            new VerifierRegistry.Registration[](0)
        );
        pool = _deployPool(address(0x08), KAT_C);
        leaves.push(uint256(pool.getCurrentRoot()));
        asset = NoteLib.assetId(address(token), block.chainid);
        token.mint(address(this), 1e30);
        token.approve(address(pool), type(uint256).max);
    }

    function _deployPool(
        address pairing,
        uint256 c
    ) internal returns (DarkPoolHashExitHarness p) {
        return _deployPool(pairing, c, CANARY_X);
    }

    /// @dev A harness on `pairing` with compliance scalar `c` and canary x `canaryX`; its outflow limits for the test
    ///      token are past any balance a test holds, so a test that is not about the room pays in full.
    function _deployPool(
        address pairing,
        uint256 c,
        uint256 canaryX
    ) internal returns (DarkPoolHashExitHarness p) {
        cScalar = c;
        (cX, cY) = _mulG(c);
        DarkPool.InitParams memory init = DarkPool.InitParams({
            depositVerifier: address(stub),
            withdrawVerifier: address(stub),
            transferVerifier: address(stub),
            joinVerifier: address(stub),
            splitVerifier: address(stub),
            postingVerifier: address(stub),
            keystore: address(
                new Keystore(
                    IProofVerifier(address(stub)),
                    IProofVerifier(address(stub)),
                    6 hours
                )
            ),
            compliancePkX: cX,
            compliancePkY: cY,
            initialAdminDelay: 0,
            initialAdmin: address(this),
            pauser: address(this),
            upgrader: address(this),
            verifierRegistry: address(this),
            hardPauser: COUNCIL
        });
        address impl = address(
            new DarkPoolHashExitHarness(address(registry), pairing, canaryX)
        );
        p = DarkPoolHashExitHarness(
            address(
                new ERC1967Proxy(
                    impl,
                    abi.encodeCall(DarkPool.initialize, (init))
                )
            )
        );
        IPoolGuards(address(p)).setOutflowLimits(
            address(token),
            type(uint128).max,
            type(uint128).max
        );
    }

    /// @dev Opens the next outflow window with `r` as both its instant budget and its daily limit, which a test's
    ///      pool balance keeps above both floors.
    function _room(uint128 r) internal {
        vm.warp((block.timestamp / 1 days + 1) * 1 days);
        IPoolGuards(address(pool)).setOutflowLimits(address(token), r, r);
        (uint256 instant, uint256 total, ) = IPoolGuards(address(pool))
            .outflowRemaining(address(token));
        require(instant == r && total == r, "room above a floor");
    }

    /// @dev Ends the main-door hold the opening raised (governance) and moves past the end of the closure episode it
    ///      opened, leaving the opening standing: the pool takes notes again and the main door pays.
    function _releaseHold() internal {
        IPoolGuards(address(pool)).releaseMainDoor();
        (uint256 heldUntil, , , , , , ) = IPoolGuards(address(pool))
            .exitState();
        if (heldUntil > block.timestamp) vm.warp(heldUntil);
    }

    // ---- wallet side (test only; packages/wallets/src/keys/wots.ts is the production form) ----

    function _wotsSecret(
        bytes32 skSeed,
        bytes32 pubSeed,
        uint256 key,
        uint256 i
    ) internal pure returns (bytes32) {
        return keccak256(abi.encode(skSeed, pubSeed, key, i));
    }

    function _wotsPk(
        bytes32 skSeed,
        bytes32 pubSeed,
        uint256 key
    ) internal pure returns (bytes32) {
        bytes32[67] memory tops;
        for (uint256 i; i < 67; ++i) {
            bytes32 x = _wotsSecret(skSeed, pubSeed, key, i);
            for (uint256 j; j < 15; ++j)
                x = WotsKeccak.chainStep(pubSeed, key, i, j, x);
            tops[i] = x;
        }
        return
            keccak256(abi.encodePacked(pubSeed, PK_ADRS | (key << 40), tops));
    }

    function _wotsSign(
        bytes32 skSeed,
        bytes32 pubSeed,
        uint256 key,
        bytes32 digest
    ) internal pure returns (bytes32[] memory sig) {
        uint8[67] memory d = WotsKeccak.digits(digest);
        sig = new bytes32[](67);
        for (uint256 i; i < 67; ++i) {
            bytes32 x = _wotsSecret(skSeed, pubSeed, key, i);
            for (uint256 j; j < d[i]; ++j)
                x = WotsKeccak.chainStep(pubSeed, key, i, j, x);
            sig[i] = x;
        }
    }

    function _keyRoot(bytes32[4] memory pk) internal pure returns (bytes32) {
        return
            keccak256(
                abi.encode(
                    keccak256(abi.encode(pk[0], pk[1])),
                    keccak256(abi.encode(pk[2], pk[3]))
                )
            );
    }

    function _keyPath(
        bytes32[4] memory pk,
        uint256 key
    ) internal pure returns (bytes32[2] memory path) {
        path[0] = pk[key ^ 1];
        path[1] = key < 2
            ? keccak256(abi.encode(pk[2], pk[3]))
            : keccak256(abi.encode(pk[0], pk[1]));
    }

    function _signed(
        Wallet memory wl,
        uint256 key,
        uint256 feeBps,
        address payout
    ) internal view returns (HashExitLib.PayoutSignature memory a) {
        a.seed = wl.pubSeed;
        a.key = key;
        a.feeBps = feeBps;
        a.keyPath = _keyPath(wl.keyPk, key);
        a.sig = _wotsSign(
            wl.skSeed,
            wl.pubSeed,
            key,
            pool.payoutDigest(payout, key, feeBps)
        );
    }

    function _invMod(uint256 v) internal pure returns (uint256 r) {
        uint256 e = FR - 2;
        r = 1;
        uint256 b = v;
        while (e != 0) {
            if (e & 1 == 1) r = mulmod(r, b, FR);
            b = mulmod(b, b, FR);
            e >>= 1;
        }
    }

    function _mul(
        uint256 ax,
        uint256 ay,
        uint256 s
    ) internal pure returns (uint256, uint256) {
        (uint256 x, uint256 y, uint256 z) = Grumpkin.mulJacobian(ax, ay, s);
        uint256 zi = _invMod(z);
        uint256 zi2 = mulmod(zi, zi, FR);
        return (mulmod(x, zi2, FR), mulmod(y, mulmod(zi2, zi, FR), FR));
    }

    function _mulG(uint256 s) internal pure returns (uint256, uint256) {
        return _mul(Grumpkin.GX, Grumpkin.GY, s);
    }

    function _h(
        uint256 tag,
        uint256 a,
        uint256 b,
        uint256 c,
        uint256 n
    ) internal pure returns (uint256) {
        uint256[] memory input = new uint256[](n);
        input[0] = a;
        input[1] = b;
        if (n == 3) input[2] = c;
        return NoteLib.taggedHash(tag, input);
    }

    function _wallet(
        uint256 salt,
        uint256 w
    ) internal pure returns (Wallet memory wl) {
        wl.skSeed = keccak256(abi.encode("sk", salt));
        wl.pubSeed = keccak256(abi.encode("pub", salt));
        for (uint256 j; j < 4; ++j)
            wl.keyPk[j] = _wotsPk(wl.skSeed, wl.pubSeed, j);
        wl.rk = uint256(_keyRoot(wl.keyPk)) % FR;
        wl.w = w;
        (wl.nkX, ) = _mulG(w);
        (wl.akX, ) = _mulG(
            uint256(keccak256(abi.encode("ak", salt))) % Grumpkin.Q
        );
    }

    /// @dev The owner of `wl`'s address: a key address, an account address, or a group-style address with its payout
    ///      bound in R.
    function _owner(
        Wallet memory wl,
        Spec memory sp
    ) internal pure returns (HashExitLib.OwnerOpening memory k, uint256 owner) {
        uint256 rk = sp.payoutWord == 0
            ? wl.rk
            : uint256(keccak256(abi.encode("bound-rk", wl.skSeed))) % FR;
        uint256 r = _h(NoteLib.TAG_RECOVERY, rk, sp.payoutWord, 0, 2);
        (k.nkX, k.payoutWord, k.rk) = (wl.nkX, sp.payoutWord, rk);
        if (sp.account) {
            k.isAccount = true;
            k.first = uint256(keccak256(abi.encode("handle", wl.skSeed))) % FR;
            (k.authorityX, k.authorityY) = _mulG(77);
            uint256 w = _h(
                NoteLib.TAG_OWNER_AUTHORITY,
                k.authorityX,
                k.authorityY,
                r,
                3
            );
            owner = _h(NoteLib.TAG_OWNER_ACCOUNT, k.first, wl.nkX, w, 3);
        } else {
            k.first = wl.akX;
            owner = _h(NoteLib.TAG_OWNER, wl.akX, wl.nkX, r, 3);
        }
    }

    /// @dev The exit of a note of `wl` minted under the pool's compliance key, signed to PAYOUT with key 0 at no fee.
    function _exitOf(
        Wallet memory wl,
        Spec memory sp,
        uint256 leafIndex
    ) internal view returns (Exit memory e) {
        uint256 owner;
        (e.k, owner) = _owner(wl, sp);
        e.o.core = [uint256(1), sp.noteType, 0, owner, sp.psi, 0, cX];
        (e.o.assetId, e.o.value, e.o.leafIndex) = (asset, VALUE, leafIndex);
        (uint256 sharedX, ) = _mul(cX, cY, wl.w);
        e.n = HashExitLib.NullifierWitness({
            w: wl.w,
            cMintY: cY,
            sharedX: sharedX
        });
        if (sp.payoutWord == 0) e.a = _signed(wl, 0, 0, PAYOUT);
    }

    function _leafOf(Exit memory e) internal pure returns (uint256) {
        return
            NoteLib.noteLeaf(
                NoteLib.noteCore(e.o.core),
                e.o.assetId,
                e.o.value
            );
    }

    function _nullifierOf(Exit memory e) internal pure returns (uint256) {
        return _h(TAG_NF, e.n.sharedX, e.o.core[4], e.o.leafIndex, 3);
    }

    // ---- the pool's tree, through its real entries ----

    function _base(uint256 length) internal pure returns (bytes32[] memory pi) {
        pi = new bytes32[](length);
        for (uint256 i; i < length; ++i) pi[i] = bytes32(i + 1);
    }

    /// @dev Inserts `leaf` through the pool's deposit entry (stub-verified) with VALUE of the token behind it.
    function _depositLeaf(uint256 leaf) internal returns (uint256 index) {
        bytes32[] memory pi = _base(12);
        StubStatements.mint(pool, pi, CIRCUIT_DEPOSIT);
        pi[3] = bytes32(leaf);
        pi[5] = bytes32(VALUE);
        pi[6] = bytes32(asset);
        index = pool.getNextLeafIndex();
        pool.deposit("", pi, StubStatements.openContext());
        leaves.push(leaf);
    }

    /// @dev Deposits the note `e` opens into the pool's tree and sets its leaf index.
    function _deposit(Exit memory e) internal {
        e.o.leafIndex = pool.getNextLeafIndex();
        _depositLeaf(_leafOf(e));
    }

    /// @dev The lean path of `index` over the first `count` leaves, and the root over them.
    function _leanPath(
        uint256 index,
        uint256 count
    ) internal view returns (uint256[] memory path, uint256 root) {
        uint256[] memory level = new uint256[](count);
        for (uint256 i; i < count; ++i) level[i] = leaves[i];
        uint256 depth;
        while ((uint256(1) << depth) < count) ++depth;
        path = new uint256[](depth);
        uint256 idx = index;
        for (uint256 l; l < depth; ++l) {
            uint256 sib = idx ^ 1;
            path[l] = sib < level.length ? level[sib] : 0;
            uint256[] memory up = new uint256[]((level.length + 1) / 2);
            for (uint256 i; i < up.length; ++i) {
                uint256 left = level[2 * i];
                up[i] = 2 * i + 1 < level.length
                    ? LibPoseidon2Yul.hash_3(left, level[2 * i + 1], l)
                    : left;
            }
            level = up;
            idx >>= 1;
        }
        root = level[0];
    }

    function _pathNow(Exit memory e) internal view {
        (e.siblings, ) = _leanPath(e.o.leafIndex, leaves.length);
    }

    function _open() internal {
        vm.prank(COUNCIL);
        pool.openByCouncil();
    }

    function _hashExit(
        Exit memory e,
        address payout
    ) internal returns (uint256) {
        return pool.hashExit(e.o, e.siblings, e.k, e.n, e.a, payout);
    }

    /// @dev The note's later exits: cached shared x, stored binding, no signature.
    function _later(Exit memory e) internal pure {
        e.n = HashExitLib.NullifierWitness({w: 0, cMintY: 0, sharedX: 0});
        delete e.a;
    }

    /// @dev A deposited note of a fresh key address, with its path over the tree as it stands.
    function _note(
        uint256 salt,
        uint256 psi
    ) internal returns (Exit memory e, Wallet memory wl) {
        wl = _wallet(salt, W_BIG);
        e = _exitOf(wl, Spec(psi, false, 0, 0), 0);
        _deposit(e);
    }

    /// @dev A main-door withdraw statement spending `nf` (stub-verified): the pool's real entry and nullifier set.
    function _withdrawStatement(
        uint256 nf
    ) internal view returns (bytes32[] memory pi) {
        pi = _base(18);
        StubStatements.spend(
            pool,
            pi,
            CIRCUIT_WITHDRAW,
            NoteLib.withdrawActionParams(WITHDRAW_TO, bytes32(0)),
            9
        );
        pi[6] = bytes32(uint256(uint160(WITHDRAW_TO)));
        pi[7] = bytes32(VALUE);
        pi[8] = bytes32(nf);
        pi[10] = bytes32(asset);
    }

    function _transferStatement(
        uint256 nf
    ) internal view returns (bytes32[] memory pi) {
        pi = _base(26);
        StubStatements.spend(pool, pi, CIRCUIT_TRANSFER, bytes32(0), 7);
        pi[6] = bytes32(nf);
    }

    function _withdraw(bytes32[] memory pi) internal {
        pool.withdraw("", pi, StubStatements.openContext(), bytes32(0));
    }

    function _transfer(bytes32[] memory pi) internal {
        pool.privateTransfer("", pi, StubStatements.openContext());
    }

    function _eq(uint256 a, uint256 b, string memory what) internal pure {
        require(a == b, what);
    }

    // ---- parity with the circuits, the wallet and the pool's tree ----

    function test_nullifier_matches_circuit_known_answer() public {
        Wallet memory wl = _wallet(1, 8);
        _eq(wl.nkX, KAT_NK8_X, "NK.x of 8G");
        Exit memory e = _exitOf(wl, Spec(0x0a11ce, false, 0, 0), 0);
        _eq(e.n.sharedX, KAT_SHARED_X, "shared x");
        _deposit(e);
        _eq(e.o.leafIndex, 1, "first note after genesis");
        _open();
        _pathNow(e);
        _eq(_hashExit(e, PAYOUT), KAT_NF, "nullifier");
        require(pool.isNullifierSpent(bytes32(KAT_NF)), "pool set");
        _eq(token.balanceOf(PAYOUT), VALUE, "paid");
    }

    /// @dev packages/wallets/src/__tests__/wots.test.ts pins these under skSeed 0x5eed01, pubSeed 0x5eed02.
    function test_wots_matches_the_wallet_known_answer() public view {
        bytes32 sk = bytes32(uint256(0x5eed01));
        bytes32 pub = bytes32(uint256(0x5eed02));
        bytes32[4] memory pk;
        for (uint256 j; j < 4; ++j) pk[j] = _wotsPk(sk, pub, j);
        require(
            pk[0] ==
                0xaf229c2b5563a4d897cfeb49ab9e751e677639c21f16b7b776f5eabf202a5045 &&
                pk[1] ==
                0xec983fbe30c256de8de61f486a8c94e214ddc449369d15d600b6292dd7a6cb9d &&
                pk[2] ==
                0xdc59fc5e89c388bf35ea4bbca84ca3fabfa56a1301578dff62ab2589e9fda718 &&
                pk[3] ==
                0x48c237abec4970831fa798f14f5a89da9781c87a116b9dede8a65a4f996a78bc,
            "public keys"
        );
        bytes32 root = _keyRoot(pk);
        require(
            root ==
                0xafd114996292c156a268da18a52add01745c99f47b50ef80c0b9b17fd572ac49,
            "key root"
        );
        _eq(
            uint256(root) % FR,
            0x1ea42940befde0d9797808f520a6d3e9fbc0e11b0e249dccf513d0c40572ac46,
            "rk"
        );
        bytes32 digest = keccak256("hisoka wots kat");
        require(
            digest ==
                0x7fbabe403486fe7df3d37adc835c049e919dca264211e56e4b865720e081166a,
            "digest"
        );
        bytes32[] memory sig = _wotsSign(sk, pub, 1, digest);
        require(
            sig[0] ==
                0x16f227ccd9f4c6822d26d42301fe30902e3bb5253d4a123ca2ea8d5cc39e3e02 &&
                sig[66] ==
                0x41e7c9ec4d20cc685e135a89b7a2c342a616038edfdf2a9fc181a2b11b939119 &&
                keccak256(abi.encodePacked(sig)) ==
                0xf50fb328f001661406af384820aca66016947d07b16104b8971971131c36d333,
            "signature"
        );
        require(
            this.wotsRecover(pub, 1, digest, sig) == pk[1],
            "recovered key"
        );
    }

    function wotsRecover(
        bytes32 seed,
        uint256 key,
        bytes32 digest,
        bytes32[] calldata sig
    ) external pure returns (bytes32) {
        return WotsKeccak.publicKey(seed, key, digest, sig);
    }

    /// @dev 37 notes in the pool's tree: the lean root the test computes equals the pool's checkpoint root, and the
    ///      exit's path walk reaches it from leaves at several odd edges.
    function test_path_walk_matches_the_pool_tree() public {
        Wallet memory wl = _wallet(30, W_BIG);
        Exit memory e = _exitOf(wl, Spec(1000, false, 0, 0), 0);
        for (uint256 i; i < 36; ++i) {
            e.o.core[4] = 1000 + i;
            _deposit(e);
        }
        pool.checkpoint();
        (, uint256 root) = _leanPath(0, leaves.length);
        (bytes32 poolRoot, uint256 count, ) = pool.latestCheckpoint();
        _eq(count, 37, "leaf count");
        _eq(uint256(poolRoot), root, "lean root equals the pool's root");
        _open();
        uint256 paid;
        for (uint256 i = 1; i < 37; i += 5) {
            e.o.core[4] = 1000 + i - 1;
            e.o.leafIndex = i;
            _pathNow(e);
            _hashExit(e, PAYOUT);
            _later(e);
            paid += VALUE;
        }
        _eq(token.balanceOf(PAYOUT), paid, "every exit paid");
    }

    // ---- one nullifier set: each door closes the other ----

    function test_hash_exit_closes_the_main_door() public {
        (Exit memory e, ) = _note(2, 22);
        _open();
        _pathNow(e);
        uint256 nf = _hashExit(e, PAYOUT);
        _eq(nf, _nullifierOf(e), "the circuit's nullifier");
        _later(e);
        vm.expectRevert(DarkPool.NullifierAlreadySpent.selector);
        _hashExit(e, PAYOUT);
        _releaseHold();
        bytes32[] memory w = _withdrawStatement(nf);
        bytes32[] memory t = _transferStatement(nf);
        vm.expectRevert(DarkPool.NullifierAlreadySpent.selector);
        _withdraw(w);
        vm.expectRevert(DarkPool.NullifierAlreadySpent.selector);
        _transfer(t);
        _eq(token.balanceOf(WITHDRAW_TO), 0, "main door paid nothing");
        _eq(token.balanceOf(PAYOUT), VALUE, "paid once");
    }

    /// @dev The path is taken over a root saved before the main door's spend, so the refusal is the nullifier's.
    function test_main_door_withdraw_closes_the_hash_door() public {
        (Exit memory e, ) = _note(3, 33);
        pool.checkpoint();
        _pathNow(e);
        _withdraw(_withdrawStatement(_nullifierOf(e)));
        _eq(token.balanceOf(WITHDRAW_TO), VALUE, "main door paid");
        _open();
        vm.expectRevert(DarkPool.NullifierAlreadySpent.selector);
        _hashExit(e, PAYOUT);
        _eq(token.balanceOf(PAYOUT), 0, "hash door paid nothing");
    }

    function test_main_door_transfer_closes_the_hash_door() public {
        (Exit memory e, ) = _note(4, 44);
        pool.checkpoint();
        _pathNow(e);
        _transfer(_transferStatement(_nullifierOf(e)));
        _open();
        vm.expectRevert(DarkPool.NullifierAlreadySpent.selector);
        _hashExit(e, PAYOUT);
    }

    // ---- which roots and which leaves ----

    /// @dev A note still pending at the opening (no root saved over it) leaves: the opening saves that root.
    function test_note_pending_at_the_opening_leaves() public {
        _note(5, 1);
        pool.checkpoint();
        (Exit memory e, ) = _note(6, 2);
        _open();
        (, , uint64 cutoff) = pool.hashExitOpening();
        _eq(cutoff, 3, "cutoff is the leaf count at the opening");
        _pathNow(e);
        _hashExit(e, PAYOUT);
        _eq(token.balanceOf(PAYOUT), VALUE, "paid");
    }

    function test_note_inserted_after_the_opening_is_refused() public {
        _note(7, 1);
        _open();
        _releaseHold();
        (Exit memory e, ) = _note(8, 2);
        pool.checkpoint();
        _pathNow(e);
        vm.expectRevert(
            abi.encodeWithSelector(HashExitLib.LeafAfterCutoff.selector, 2, 2)
        );
        _hashExit(e, PAYOUT);
    }

    /// @dev An old note on a root saved after the opening is refused even though the leaf is below the cutoff: only
    ///      roots stamped no later than the opening count.
    function test_root_saved_after_the_opening_is_refused() public {
        (Exit memory e, ) = _note(9, 1);
        _open();
        (uint64 openedAt, , ) = pool.hashExitOpening();
        _releaseHold();
        vm.warp(block.timestamp + 1 hours);
        _note(10, 2);
        pool.checkpoint();
        _pathNow(e);
        (, uint256 root) = _leanPath(0, leaves.length);
        vm.expectRevert(
            abi.encodeWithSelector(
                DarkPoolHashExitHarness.RootAfterEmergency.selector,
                root,
                uint64(block.timestamp),
                openedAt
            )
        );
        _hashExit(e, PAYOUT);
        (e.siblings, ) = _leanPath(e.o.leafIndex, leaves.length - 1);
        _hashExit(e, PAYOUT);
        _eq(token.balanceOf(PAYOUT), VALUE, "paid on the opening's root");
    }

    function test_cutoff_never_moves_later() public {
        _note(11, 1);
        _open();
        _releaseHold();
        _note(12, 2);
        vm.warp(block.timestamp + 1 days);
        _open();
        (uint64 openedAt, uint8 by, uint64 cutoff) = pool.hashExitOpening();
        _eq(cutoff, 2, "cutoff fixed by the first opening");
        _eq(openedAt, 1_000_000, "first opening's time");
        _eq(by, pool.OPENED_BY_COUNCIL(), "kind");
    }

    function test_unknown_root_is_refused() public {
        (Exit memory e, ) = _note(13, 1);
        _open();
        _pathNow(e);
        e.siblings[0] = e.siblings[0] + 1;
        vm.expectRevert();
        _hashExit(e, PAYOUT);
    }

    function test_no_opening_no_exit() public {
        (Exit memory e, ) = _note(14, 1);
        pool.checkpoint();
        _pathNow(e);
        vm.expectRevert(HashExitLib.EmergencyNotDeclared.selector);
        _hashExit(e, PAYOUT);
    }

    /// @dev A registry opening blocks after the declaration binds exits to the declaration: a note made in between is
    ///      refused although it sits below the cutoff, and an older note leaves only on a root saved before it.
    function test_note_made_after_the_declaration_is_refused() public {
        (Exit memory early, ) = _note(90, 1);
        pool.checkpoint();
        vm.warp(block.timestamp + 12);
        registry.declareCryptographicEmergency();
        uint64 since = uint64(block.timestamp);
        vm.warp(block.timestamp + 6 hours);
        (Exit memory late, ) = _note(91, 2);
        vm.prank(THIEF);
        pool.openFromRegistry();
        _eq(pool.hashExitEmergencyAt(), since, "the declaration's time");
        (, , uint64 cutoff) = pool.hashExitOpening();
        require(late.o.leafIndex < cutoff, "below the cutoff");
        _pathNow(late);
        (, uint256 root) = _leanPath(0, leaves.length);
        bytes memory refused = abi.encodeWithSelector(
            DarkPoolHashExitHarness.RootAfterEmergency.selector,
            root,
            uint64(block.timestamp),
            since
        );
        vm.expectRevert(refused);
        _hashExit(late, PAYOUT);
        _pathNow(early);
        vm.expectRevert(refused);
        _hashExit(early, PAYOUT);
        (early.siblings, ) = _leanPath(early.o.leafIndex, 2);
        _hashExit(early, PAYOUT);
        _eq(token.balanceOf(PAYOUT), VALUE, "the older note paid once");
    }

    /// @dev Declared and opened in one block (a guardian batching both calls): the opening's root over a note still
    ///      pending at the declaration counts, so that note keeps its door.
    function test_opening_in_the_declaring_block_keeps_pending_notes() public {
        _note(92, 1);
        pool.checkpoint();
        (Exit memory pending, ) = _note(93, 2);
        registry.declareCryptographicEmergency();
        pool.openFromRegistry();
        _eq(
            pool.hashExitEmergencyAt(),
            block.timestamp,
            "declared and opened together"
        );
        _pathNow(pending);
        _hashExit(pending, PAYOUT);
        _eq(token.balanceOf(PAYOUT), VALUE, "pending note paid");
    }

    // ---- who opens the door ----

    function test_registry_declaration_opens_the_door() public {
        vm.expectRevert(DarkPool.NoEmergencyDeclared.selector);
        pool.openFromRegistry();
        vm.prank(THIEF);
        vm.expectRevert();
        registry.declareCryptographicEmergency();
        registry.declareCryptographicEmergency();
        vm.prank(THIEF);
        pool.openFromRegistry();
        (uint64 openedAt, uint8 by, ) = pool.hashExitOpening();
        require(openedAt != 0, "opened");
        _eq(by, pool.OPENED_BY_REGISTRY(), "kind");
    }

    function test_only_the_council_opens_directly() public {
        vm.prank(THIEF);
        vm.expectRevert();
        pool.openByCouncil();
        vm.prank(GUARDIAN);
        vm.expectRevert();
        pool.openByCouncil();
        (uint64 openedAt, , ) = pool.hashExitOpening();
        _eq(openedAt, 0, "still shut");
        _open();
        (openedAt, , ) = pool.hashExitOpening();
        require(openedAt != 0, "opened by the council");
    }

    function test_canary_does_not_open_on_a_healthy_pairing() public {
        vm.expectRevert(DarkPoolHashExitHarness.PairingAnswers.selector);
        pool.openOnMissingPairing{gas: 1_000_000}();
        (uint64 openedAt, , ) = pool.hashExitOpening();
        _eq(openedAt, 0, "still shut");
    }

    function test_canary_out_of_gas_is_never_evidence() public {
        DarkPoolHashExitHarness p = _deployPool(address(new GasHog()), KAT_C);
        vm.expectRevert(DarkPoolHashExitHarness.CanaryInconclusive.selector);
        p.openOnMissingPairing{gas: 1_000_000}();
        vm.expectRevert();
        p.openOnMissingPairing{gas: 400_000}();
        (uint64 openedAt, , ) = p.hashExitOpening();
        _eq(openedAt, 0, "still shut");
    }

    function test_canary_opens_when_the_pairing_is_gone() public {
        DarkPoolHashExitHarness p = _deployPool(address(0xC0FFEE), KAT_C);
        p.openOnMissingPairing{gas: 1_000_000}();
        (uint64 openedAt, uint8 by, ) = p.hashExitOpening();
        require(openedAt != 0, "opened");
        _eq(by, p.OPENED_BY_MISSING_PAIRING(), "kind");
    }

    function test_canary_opens_when_the_pairing_answers_wrongly() public {
        DarkPoolHashExitHarness p = _deployPool(
            address(new WrongPairing()),
            KAT_C
        );
        p.openOnMissingPairing{gas: 1_000_000}();
        (uint64 openedAt, , ) = p.hashExitOpening();
        require(openedAt != 0, "opened");
    }

    // ---- authority and front-running ----

    function test_front_runner_cannot_redirect_the_payout() public {
        (Exit memory e, ) = _note(15, 1);
        _open();
        _pathNow(e);
        vm.prank(THIEF);
        vm.expectRevert(HashExitLib.OwnerMismatch.selector);
        _hashExit(e, THIEF);
        vm.prank(THIEF);
        _hashExit(e, PAYOUT);
        _eq(token.balanceOf(PAYOUT), VALUE, "owner's payout");
        _eq(token.balanceOf(THIEF), 0, "thief");
    }

    function test_front_runner_cannot_change_the_fee() public {
        (Exit memory e, ) = _note(16, 1);
        _open();
        _pathNow(e);
        e.a.feeBps = 500;
        vm.prank(THIEF);
        vm.expectRevert(HashExitLib.OwnerMismatch.selector);
        _hashExit(e, PAYOUT);
    }

    function test_front_runner_cannot_change_the_key_index() public {
        (Exit memory e, ) = _note(17, 1);
        _open();
        _pathNow(e);
        e.a.key = 1;
        vm.prank(THIEF);
        vm.expectRevert(HashExitLib.OwnerMismatch.selector);
        _hashExit(e, PAYOUT);
    }

    /// @dev The attacker knows every Grumpkin discrete log (AK, NK, w, the compliance key) and opens the note, but
    ///      not the recovery seed: its own WOTS+ keys recover another rk, so the owner does not match.
    function test_curve_attacker_without_the_recovery_secret_is_refused()
        public
    {
        (Exit memory e, ) = _note(18, 1);
        _open();
        _pathNow(e);
        e.a = _signed(_wallet(19, W_BIG), 0, 0, THIEF);
        vm.prank(THIEF);
        vm.expectRevert(HashExitLib.OwnerMismatch.selector);
        _hashExit(e, THIEF);
        vm.prank(THIEF);
        vm.expectRevert(HashExitLib.PayoutNotAuthorised.selector);
        pool.hashExit(e.o, e.siblings, e.k, e.n, _noSignature(), THIEF);
    }

    function _noSignature()
        internal
        pure
        returns (HashExitLib.PayoutSignature memory a)
    {
        return a;
    }

    function test_signature_from_another_chain_does_not_bind_here() public {
        (Exit memory e, Wallet memory wl) = _note(20, 1);
        _open();
        _pathNow(e);
        vm.chainId(43114);
        e.a = _signed(wl, 0, 0, PAYOUT);
        vm.chainId(31337);
        vm.expectRevert(HashExitLib.OwnerMismatch.selector);
        _hashExit(e, PAYOUT);
    }

    function test_signature_for_another_pool_does_not_bind_here() public {
        (Exit memory e, Wallet memory wl) = _note(21, 1);
        DarkPoolHashExitHarness here = pool;
        pool = _deployPool(address(0x08), KAT_C);
        e.a = _signed(wl, 0, 0, PAYOUT);
        pool = here;
        _open();
        _pathNow(e);
        vm.expectRevert(HashExitLib.OwnerMismatch.selector);
        _hashExit(e, PAYOUT);
    }

    function test_used_key_cannot_rebind() public {
        Wallet memory wl = _wallet(23, W_BIG);
        pool.bindPayout(_signed(wl, 1, 0, PAYOUT), PAYOUT);
        HashExitLib.PayoutSignature memory again = _signed(wl, 1, 0, PAYOUT2);
        vm.expectRevert(
            abi.encodeWithSelector(HashExitLib.KeyAlreadyUsed.selector, 1, 2)
        );
        pool.bindPayout(again, PAYOUT2);
        HashExitLib.PayoutSignature memory lower = _signed(wl, 0, 0, PAYOUT2);
        vm.expectRevert(
            abi.encodeWithSelector(HashExitLib.KeyAlreadyUsed.selector, 0, 2)
        );
        pool.bindPayout(lower, PAYOUT2);
        require(pool.payoutBinding(wl.rk).payout == PAYOUT, "binding kept");
    }

    function test_fee_above_the_ceiling_is_refused() public {
        HashExitLib.PayoutSignature memory a = _signed(
            _wallet(24, W_BIG),
            0,
            501,
            PAYOUT
        );
        vm.expectRevert(
            abi.encodeWithSelector(HashExitLib.FeeTooHigh.selector, 501)
        );
        pool.bindPayout(a, PAYOUT);
    }

    function test_signed_fee_pays_the_submitter() public {
        (Exit memory e, Wallet memory wl) = _note(25, 1);
        e.a = _signed(wl, 0, 30, PAYOUT);
        _open();
        _pathNow(e);
        vm.prank(RELAYER);
        _hashExit(e, PAYOUT);
        _eq(token.balanceOf(RELAYER), 0.003 ether, "submitter fee");
        _eq(token.balanceOf(PAYOUT), 0.997 ether, "owner");
    }

    /// @dev The owner signs a 5 percent fee for one exit. A stranger who then pushes the address's other note out on
    ///      the stored binding, or releases what it owes, earns nothing.
    function test_stored_binding_and_releases_pay_no_fee() public {
        Wallet memory wl = _wallet(108, W_BIG);
        Exit memory e1 = _exitOf(wl, Spec(1, false, 0, 0), 0);
        Exit memory e2 = _exitOf(wl, Spec(2, false, 0, 0), 0);
        _deposit(e1);
        _deposit(e2);
        e1.a = _signed(wl, 0, 500, PAYOUT);
        _open();
        _pathNow(e1);
        _pathNow(e2);
        vm.prank(RELAYER);
        _hashExit(e1, PAYOUT);
        _eq(token.balanceOf(RELAYER), 0.05 ether, "the signed exit's fee");
        _later(e2);
        _room(0.4 ether);
        vm.prank(THIEF);
        uint256 nf = _hashExit(e2, address(0));
        _room(type(uint128).max);
        vm.prank(THIEF);
        pool.releaseClaim(nf, wl.rk, address(0), asset, 0.6 ether);
        _eq(token.balanceOf(THIEF), 0, "no fee off the stored binding");
        _eq(token.balanceOf(PAYOUT), 1.95 ether, "the owner gets the rest");
    }

    /// @dev The owner's landed signature, presented again with the address's other note, pays that note to the
    ///      binding with no fee.
    function test_a_signature_presented_again_pays_no_fee() public {
        Wallet memory wl = _wallet(109, W_BIG);
        Exit memory e1 = _exitOf(wl, Spec(1, false, 0, 0), 0);
        Exit memory e2 = _exitOf(wl, Spec(2, false, 0, 0), 0);
        _deposit(e1);
        _deposit(e2);
        e1.a = _signed(wl, 0, 500, PAYOUT);
        e2.a = e1.a;
        _open();
        _pathNow(e1);
        _pathNow(e2);
        vm.prank(RELAYER);
        _hashExit(e1, PAYOUT);
        vm.prank(THIEF);
        _hashExit(e2, PAYOUT);
        _eq(token.balanceOf(THIEF), 0, "no fee on a replay");
        _eq(token.balanceOf(PAYOUT), 1.95 ether, "both notes to the owner");
    }

    /// @dev A front-runner copies the owner's signature into bindPayout first. The owner's exit still lands, to the
    ///      same payout, and the copier earns nothing. The same key with any other payout or fee stays refused.
    function test_signature_copied_into_bind_does_not_block_the_owner() public {
        (Exit memory e, Wallet memory wl) = _note(110, 1);
        e.a = _signed(wl, 0, 30, PAYOUT);
        _open();
        _pathNow(e);
        vm.prank(THIEF);
        pool.bindPayout(e.a, PAYOUT);
        vm.prank(RELAYER);
        _hashExit(e, PAYOUT);
        _eq(token.balanceOf(PAYOUT), VALUE, "owner paid in full");
        _eq(
            token.balanceOf(RELAYER) + token.balanceOf(THIEF),
            0,
            "no fee once the binding is recorded"
        );
        HashExitLib.PayoutSignature memory otherFee = _signed(wl, 0, 0, PAYOUT);
        vm.expectRevert(
            abi.encodeWithSelector(HashExitLib.KeyAlreadyUsed.selector, 0, 1)
        );
        pool.bindPayout(otherFee, PAYOUT);
        HashExitLib.PayoutSignature memory otherPayout = _signed(
            wl,
            0,
            30,
            PAYOUT2
        );
        vm.expectRevert(
            abi.encodeWithSelector(HashExitLib.KeyAlreadyUsed.selector, 0, 1)
        );
        pool.bindPayout(otherPayout, PAYOUT2);
    }

    // ---- which notes ----

    function test_rule_note_is_refused() public {
        Wallet memory wl = _wallet(26, W_BIG);
        Exit memory e = _exitOf(wl, Spec(1, false, 0, 0), 0);
        e.o.core[2] = 123;
        _deposit(e);
        _open();
        _pathNow(e);
        vm.expectRevert(
            abi.encodeWithSelector(HashExitLib.RuleNoteRefused.selector, 123)
        );
        _hashExit(e, PAYOUT);
    }

    /// @dev `note_type` is a wallet hint: a note marked GROUP at a key address leaves under its owner's own
    ///      signature, and the group door refuses it, because the owner preimage selects the door.
    function test_note_type_selects_no_door() public {
        Exit memory e = _exitOf(_wallet(27, W_BIG), Spec(1, false, 0, 1), 0);
        _deposit(e);
        _open();
        _pathNow(e);
        Group memory g = _group(27, 2, 3);
        HashExitLib.GroupDoor memory d = _door(g, 5);
        _quorum(g, d, _members(0, 1), 0, 0, PAYOUT);
        vm.expectRevert(HashExitLib.OwnerMismatch.selector);
        pool.hashExitGroup(e.o, e.siblings, e.k, e.n, d, PAYOUT);
        _hashExit(e, PAYOUT);
        _eq(token.balanceOf(PAYOUT), VALUE, "paid under its owner's signature");
    }

    function test_group_note_pays_its_bound_payout() public {
        uint256 word = uint256(uint160(address(0x5AFE)));
        Exit memory e = _exitOf(_wallet(28, W_BIG), Spec(1, false, word, 1), 0);
        _deposit(e);
        _open();
        _pathNow(e);
        vm.prank(THIEF);
        _hashExit(e, THIEF);
        _eq(token.balanceOf(address(0x5AFE)), VALUE, "bound payout");
        _eq(token.balanceOf(THIEF), 0, "submitter");
    }

    function test_keystore_account_note_leaves() public {
        Exit memory e = _exitOf(_wallet(29, W_BIG), Spec(1, true, 0, 0), 0);
        _deposit(e);
        _open();
        _pathNow(e);
        _hashExit(e, PAYOUT);
        _eq(token.balanceOf(PAYOUT), VALUE, "paid");
    }

    function test_later_note_pays_the_stored_binding() public {
        Wallet memory wl = _wallet(31, W_BIG);
        Exit memory e1 = _exitOf(wl, Spec(1, false, 0, 0), 0);
        Exit memory e2 = _exitOf(wl, Spec(2, false, 0, 0), 0);
        _deposit(e1);
        _deposit(e2);
        _open();
        _pathNow(e1);
        _pathNow(e2);
        _later(e2);
        vm.expectRevert(HashExitLib.PayoutNotAuthorised.selector);
        _hashExit(e2, PAYOUT);
        _hashExit(e1, PAYOUT);
        vm.prank(THIEF);
        _hashExit(e2, THIEF);
        _eq(token.balanceOf(PAYOUT), 2 * VALUE, "both to the binding");
        _eq(token.balanceOf(THIEF), 0, "submitter");
    }

    function test_wrong_nullifier_scalar_is_refused() public {
        (Exit memory e, ) = _note(32, 1);
        e.n.w = W_BIG + 1;
        (e.n.sharedX, ) = _mul(cX, cY, e.n.w);
        _open();
        _pathNow(e);
        vm.expectRevert(HashExitLib.NullifierKeyMismatch.selector);
        _hashExit(e, PAYOUT);
    }

    function test_wrong_shared_x_is_refused() public {
        (Exit memory e, ) = _note(34, 1);
        e.n.sharedX = e.n.sharedX + 1;
        _open();
        _pathNow(e);
        vm.expectRevert(HashExitLib.SharedPointMismatch.selector);
        _hashExit(e, PAYOUT);
    }

    function test_negated_scalar_gives_the_same_nullifier() public {
        (Exit memory e, ) = _note(35, 1);
        uint256 expected = _nullifierOf(e);
        e.n.w = Grumpkin.Q - W_BIG;
        _open();
        _pathNow(e);
        _eq(_hashExit(e, PAYOUT), expected, "one nullifier for w and q - w");
    }

    /// @dev An off-curve mint point with its own consistent shared x would give a second nullifier for the same note,
    ///      which the main door could then spend again.
    function test_off_curve_mint_point_is_refused() public {
        (Exit memory e, ) = _note(94, 1);
        _open();
        _pathNow(e);
        uint256 honest = _nullifierOf(e);
        e.n.cMintY = e.n.cMintY + 1;
        (uint256 x, , uint256 z) = Grumpkin.mulJacobian(
            e.o.core[6],
            e.n.cMintY,
            e.n.w
        );
        e.n.sharedX = mulmod(x, _invMod(mulmod(z, z, FR)), FR);
        vm.expectRevert(HashExitLib.SharedPointMismatch.selector);
        _hashExit(e, PAYOUT);
        _releaseHold();
        _withdraw(_withdrawStatement(honest));
        _eq(token.balanceOf(PAYOUT), 0, "hash door paid nothing");
        _eq(token.balanceOf(WITHDRAW_TO), VALUE, "paid once, by the main door");
    }

    /// @dev On a root over two leaves the path has one level, so leaf indices 3, 5 and 7 would walk to the same root
    ///      as leaf 1, each with its own nullifier.
    function test_index_bits_above_the_path_are_refused() public {
        (Exit memory e, ) = _note(95, 1);
        pool.checkpoint();
        for (uint256 i; i < 6; ++i) _note(96 + i, 10 + i);
        _open();
        (e.siblings, ) = _leanPath(1, 2);
        for (uint256 k = 1; k <= 3; ++k) {
            e.o.leafIndex = 1 + (k << 1);
            vm.expectRevert(
                abi.encodeWithSelector(
                    HashExitLib.NonCanonical.selector,
                    e.o.leafIndex
                )
            );
            _hashExit(e, PAYOUT);
        }
        e.o.leafIndex = 1;
        _hashExit(e, PAYOUT);
        _eq(token.balanceOf(PAYOUT), VALUE, "paid once");
    }

    /// @dev value + p hashes to the same leaf, so an unbounded value would pay out other depositors' funds.
    function test_value_above_128_bits_is_refused() public {
        (Exit memory e, ) = _note(102, 1);
        token.mint(address(pool), 50 * VALUE);
        _open();
        _pathNow(e);
        e.o.value = VALUE + FR;
        vm.expectRevert(
            abi.encodeWithSelector(HashExitLib.NonCanonical.selector, e.o.value)
        );
        _hashExit(e, PAYOUT);
        _eq(token.balanceOf(PAYOUT), 0, "nothing paid");
    }

    /// @dev A core word plus p hashes like the word itself; only the canonical opening is accepted.
    function test_core_word_above_the_field_is_refused() public {
        (Exit memory e, ) = _note(103, 1);
        _open();
        _pathNow(e);
        e.o.core[5] = e.o.core[5] + FR;
        vm.expectRevert(
            abi.encodeWithSelector(
                HashExitLib.NonCanonical.selector,
                e.o.core[5]
            )
        );
        _hashExit(e, PAYOUT);
    }

    function test_unknown_note_version_or_type_is_refused() public {
        Exit memory v = _exitOf(_wallet(104, W_BIG), Spec(1, false, 0, 0), 0);
        v.o.core[0] = 2;
        _deposit(v);
        Exit memory t = _exitOf(_wallet(105, W_BIG), Spec(2, false, 0, 0), 0);
        t.o.core[1] = 2;
        _deposit(t);
        _open();
        _pathNow(v);
        _pathNow(t);
        vm.expectRevert(
            abi.encodeWithSelector(
                HashExitLib.UnsupportedNoteVersion.selector,
                2
            )
        );
        _hashExit(v, PAYOUT);
        vm.expectRevert(
            abi.encodeWithSelector(HashExitLib.UnsupportedNoteType.selector, 2)
        );
        _hashExit(t, PAYOUT);
    }

    function test_path_longer_than_the_tree_is_refused() public {
        (Exit memory e, ) = _note(106, 1);
        _open();
        e.siblings = new uint256[](33);
        vm.expectRevert(
            abi.encodeWithSelector(HashExitLib.PathTooLong.selector, 33)
        );
        _hashExit(e, PAYOUT);
    }

    /// @dev A bound payout word must be a 160-bit address, the form the wallet writes into R.
    function test_payout_word_above_160_bits_is_refused() public {
        uint256 word = (uint256(1) << 160) | uint256(uint160(address(0x5AFE)));
        Exit memory e = _exitOf(
            _wallet(107, W_BIG),
            Spec(1, false, word, 1),
            0
        );
        _deposit(e);
        _open();
        _pathNow(e);
        vm.expectRevert(
            abi.encodeWithSelector(HashExitLib.NonCanonical.selector, word)
        );
        _hashExit(e, address(0));
        _eq(token.balanceOf(address(0x5AFE)), 0, "nothing paid");
    }

    /// @dev A root saved over two leaves pads leaf 1's path with empty levels; setting an index bit at one of them
    ///      would reach the same root as leaf 5, a leaf below the cutoff, with another nullifier, unless refused.
    function test_flipped_index_bit_at_an_empty_level_is_refused() public {
        (Exit memory e, ) = _note(36, 1);
        pool.checkpoint();
        for (uint256 i; i < 5; ++i) _note(80 + i, 2 + i);
        _open();
        (, , uint64 cutoff) = pool.hashExitOpening();
        _eq(cutoff, 7, "cutoff");
        uint256[] memory padded = new uint256[](3);
        padded[0] = leaves[0];
        e.siblings = padded;
        e.o.leafIndex = 1 | (1 << 2);
        vm.expectRevert(
            abi.encodeWithSelector(
                HashExitLib.NonCanonical.selector,
                e.o.leafIndex
            )
        );
        _hashExit(e, PAYOUT);
        e.o.leafIndex = 1;
        _hashExit(e, PAYOUT);
        _eq(token.balanceOf(PAYOUT), VALUE, "honest index paid");
    }

    // ---- the window: a note larger than the room still leaves ----

    /// @dev The window's room pays at once and the rest stays owed; with the hash door the asset's only outflow,
    ///      the rest leaves within ceil(owed / L) windows (L = 0.1 here), the bound payHashExit states.
    function test_note_larger_than_the_room_leaves_in_parts() public {
        (Exit memory e, Wallet memory wl) = _note(37, 1);
        _open();
        _releaseHold();
        _pathNow(e);
        _room(0.1 ether);
        uint256 nf = _hashExit(e, PAYOUT);
        require(pool.isNullifierSpent(bytes32(nf)), "secured");
        _eq(token.balanceOf(PAYOUT), 0.1 ether, "the window's room at once");
        uint256 owed = VALUE - 0.1 ether;
        pool.releaseClaim(nf, wl.rk, address(0), asset, owed);
        _eq(token.balanceOf(PAYOUT), 0.1 ether, "a spent window pays no more");
        uint256 windows;
        while (owed != 0) {
            _room(0.1 ether);
            vm.prank(RELAYER);
            pool.releaseClaim(nf, wl.rk, address(0), asset, owed);
            owed = VALUE - token.balanceOf(PAYOUT);
            ++windows;
        }
        _eq(windows, 9, "ceil(0.9 / 0.1) windows");
        _eq(token.balanceOf(PAYOUT), VALUE, "paid in full");
        require(pool.claimOf(nf) == bytes32(0), "claim cleared");
        vm.expectRevert(
            abi.encodeWithSelector(
                DarkPoolHashExitHarness.ClaimMismatch.selector,
                nf
            )
        );
        pool.releaseClaim(nf, wl.rk, address(0), asset, 0.1 ether);
    }

    function test_a_claim_pays_only_its_recorded_terms() public {
        (Exit memory e, Wallet memory wl) = _note(38, 1);
        _open();
        _pathNow(e);
        _room(0.4 ether);
        uint256 nf = _hashExit(e, PAYOUT);
        _room(type(uint128).max);
        vm.expectRevert(
            abi.encodeWithSelector(
                DarkPoolHashExitHarness.ClaimMismatch.selector,
                nf
            )
        );
        pool.releaseClaim(nf, wl.rk, THIEF, asset, 0.6 ether);
        vm.expectRevert(
            abi.encodeWithSelector(
                DarkPoolHashExitHarness.ClaimMismatch.selector,
                nf
            )
        );
        pool.releaseClaim(nf, wl.rk, address(0), asset, 0.7 ether);
        pool.releaseClaim(nf, wl.rk, address(0), asset, 0.6 ether);
        _eq(token.balanceOf(PAYOUT), VALUE, "paid in full");
    }

    function test_blocked_payout_books_the_claim_and_a_later_key_rebinds()
        public
    {
        (Exit memory e, Wallet memory wl) = _note(39, 1);
        token.setFrozen(PAYOUT, true);
        _open();
        _pathNow(e);
        uint256 nf = _hashExit(e, PAYOUT);
        require(pool.isNullifierSpent(bytes32(nf)), "secured");
        _eq(token.balanceOf(PAYOUT), 0, "blocked");
        pool.bindPayout(_signed(wl, 1, 0, PAYOUT2), PAYOUT2);
        pool.releaseClaim(nf, wl.rk, address(0), asset, VALUE);
        _eq(token.balanceOf(PAYOUT2), VALUE, "rebound payout");
    }

    // ---- the main-door hold, the canaries, closing and re-arming ----

    function test_council_opening_holds_the_main_door() public {
        (Exit memory e, ) = _note(120, 1);
        (Exit memory kept, ) = _note(121, 2);
        _open();
        (uint256 since, uint256 declaredAt, bool pausedByHold) = IPoolGuards(
            address(pool)
        ).mainDoorHold();
        _eq(since, block.timestamp, "held from the opening");
        _eq(declaredAt, 0, "no declaration keys the council's hold");
        require(pausedByHold && pool.paused(), "non-exits held");
        bytes32[] memory t = _transferStatement(_nullifierOf(kept));
        bytes32[] memory w = _withdrawStatement(_nullifierOf(kept));
        (uint256 heldUntil, , , , , , ) = IPoolGuards(address(pool))
            .exitState();
        vm.expectRevert(PausableUpgradeable.EnforcedPause.selector);
        _transfer(t);
        vm.expectRevert(
            abi.encodeWithSelector(
                ExitControls.HardPauseActive.selector,
                heldUntil
            )
        );
        _withdraw(w);
        _pathNow(e);
        _hashExit(e, PAYOUT);
        _eq(
            token.balanceOf(PAYOUT),
            VALUE,
            "the hash door pays under the hold"
        );
        vm.prank(COUNCIL);
        vm.expectRevert();
        IPoolGuards(address(pool)).releaseMainDoor();
        _releaseHold();
        require(!pool.paused(), "the hold's pause lifts");
        vm.expectRevert(DarkPool.MainDoorNotHeld.selector);
        _releaseHold();
    }

    function test_registry_opening_keys_the_hold_on_its_declaration() public {
        _note(122, 1);
        registry.declareCryptographicEmergency();
        uint256 since = block.timestamp;
        vm.prank(THIEF);
        pool.openFromRegistry();
        (uint256 heldSince, uint256 declaredAt, ) = IPoolGuards(address(pool))
            .mainDoorHold();
        _eq(heldSince, block.timestamp, "held");
        _eq(declaredAt, since, "keyed on the declaration");
        pool.openFromRegistry();
        vm.prank(THIEF);
        vm.expectRevert();
        pool.closeHashDoor();
        pool.closeHashDoor();
        (heldSince, , ) = IPoolGuards(address(pool)).mainDoorHold();
        _eq(heldSince, 0, "closing released the hold");
        (uint64 openedAt, , ) = pool.hashExitOpening();
        _eq(openedAt, 0, "closed");
        vm.expectRevert(
            abi.encodeWithSelector(
                DarkPool.EmergencyHoldReleased.selector,
                since
            )
        );
        pool.openFromRegistry();
    }

    function test_governor_close_rearms_with_a_new_cutoff() public {
        _note(123, 1);
        _open();
        (, , uint64 first) = pool.hashExitOpening();
        pool.closeHashDoor();
        (uint256 heldUntil, , , , , , ) = IPoolGuards(address(pool))
            .exitState();
        vm.warp(heldUntil);
        (Exit memory later, ) = _note(124, 2);
        _open();
        (, , uint64 second) = pool.hashExitOpening();
        require(second > first, "a new record with its own cutoff");
        _releaseHold();
        _pathNow(later);
        _hashExit(later, PAYOUT);
        _eq(token.balanceOf(PAYOUT), VALUE, "a note between openings leaves");
    }

    function test_grumpkin_canary_point_is_the_documented_hash_to_curve()
        public
        pure
    {
        uint256 p = Grumpkin.P;
        uint256 seed = uint256(keccak256("hisoka.howl.canary")) % p;
        for (uint256 i; i < 4; ++i) {
            uint256 x = seed + i;
            uint256 rhs = addmod(mulmod(mulmod(x, x, p), x, p), p - 17, p);
            require(_powMod(rhs, (p - 1) / 2, p) == p - 1, "a lower i fits");
        }
        _eq(seed + 4, CANARY_X, "x = seed + 4");
        require(Grumpkin.isOnCurve(CANARY_X, CANARY_Y), "on the curve");
        _eq(CANARY_Y % 2, 0, "even root");
    }

    function test_grumpkin_canary_opens_on_a_shown_log_and_never_closes()
        public
    {
        (uint256 hx, ) = _mulG(TEST_CANARY_LOG);
        DarkPoolHashExitHarness p = _deployPool(address(0x08), KAT_C, hx);
        vm.expectRevert(DarkPoolHashExitHarness.NotACanarySolution.selector);
        p.openOnGrumpkinCanary(TEST_CANARY_LOG + 1);
        vm.prank(THIEF);
        p.openOnGrumpkinCanary(TEST_CANARY_LOG);
        (uint64 openedAt, uint8 by, ) = p.hashExitOpening();
        require(openedAt != 0, "opened");
        _eq(by, p.OPENED_BY_GRUMPKIN_CANARY(), "kind");
        require(p.paused(), "the main door held");
        vm.expectRevert(DarkPoolHashExitHarness.DoorStaysOpen.selector);
        p.closeHashDoor();
        vm.expectRevert(DarkPoolHashExitHarness.NotACanarySolution.selector);
        pool.openOnGrumpkinCanary(TEST_CANARY_LOG);
    }

    function test_pairing_canary_opening_closes_once_the_pairing_answers()
        public
    {
        SetPairing pairing = new SetPairing();
        DarkPoolHashExitHarness p = _deployPool(address(pairing), KAT_C);
        p.openOnMissingPairing{gas: 1_000_000}();
        require(!p.paused(), "no hold: the verifiers already fail closed");
        vm.prank(THIEF);
        vm.expectRevert(DarkPoolHashExitHarness.PairingStillMissing.selector);
        p.closeHashDoor();
        pairing.set(1);
        vm.prank(THIEF);
        p.closeHashDoor();
        (uint64 openedAt, , ) = p.hashExitOpening();
        _eq(openedAt, 0, "closed by anyone once the pairing answers");
        vm.expectRevert(DarkPoolHashExitHarness.DoorShut.selector);
        p.closeHashDoor();
        vm.expectRevert(DarkPoolHashExitHarness.PairingAnswers.selector);
        p.openOnMissingPairing{gas: 1_000_000}();
    }

    /// @dev Past the instant budget the exit books into the exit queue for the payout, up to the daily limit; the
    ///      rest stays owed.
    function test_hash_exit_books_past_the_instant_budget() public {
        (Exit memory e, Wallet memory wl) = _note(125, 1);
        ExitQueue queue = new ExitQueue(address(pool), 1 days);
        IPoolGuards(address(pool)).setExitQueue(address(queue));
        _open();
        _releaseHold();
        _pathNow(e);
        vm.warp((block.timestamp / 1 days + 1) * 1 days);
        IPoolGuards(address(pool)).setOutflowLimits(
            address(token),
            0.3 ether,
            0.8 ether
        );
        uint256 nf = _hashExit(e, PAYOUT);
        _eq(token.balanceOf(PAYOUT), 0.3 ether, "the instant budget at once");
        _eq(queue.payoutCount(), 1, "one booking");
        ExitQueue.Payout memory booked = queue.payout(0);
        _eq(
            uint160(booked.recipient),
            uint160(PAYOUT),
            "booked for the payout"
        );
        _eq(booked.value, 0.5 ether, "booked up to the daily limit");
        vm.warp(booked.releaseAt);
        queue.release(0);
        _eq(token.balanceOf(PAYOUT), 0.8 ether, "the booking released");
        _room(type(uint128).max);
        pool.releaseClaim(nf, wl.rk, address(0), asset, 0.2 ether);
        _eq(token.balanceOf(PAYOUT), VALUE, "the owed rest");
    }

    /// @dev Two owners in one window: the first takes the instant budget, the second books its whole note inside the
    ///      daily limit, so the window carries L of hash exits, not I.
    function test_second_hash_exit_books_once_the_instant_budget_is_spent()
        public
    {
        (Exit memory first, ) = _note(126, 1);
        (Exit memory second, ) = _note(127, 2);
        first.a = _signed(_wallet(126, W_BIG), 0, 0, PAYOUT2);
        ExitQueue queue = new ExitQueue(address(pool), 1 days);
        IPoolGuards(address(pool)).setExitQueue(address(queue));
        _open();
        _releaseHold();
        vm.warp((block.timestamp / 1 days + 1) * 1 days);
        IPoolGuards(address(pool)).setOutflowLimits(
            address(token),
            0.5 ether,
            5 ether
        );
        _pathNow(first);
        _hashExit(first, PAYOUT2);
        _pathNow(second);
        uint256 nf = _hashExit(second, PAYOUT);
        _eq(token.balanceOf(PAYOUT), 0, "the instant budget is spent");
        _eq(queue.payoutCount(), 2, "the second exit booked");
        ExitQueue.Payout memory booked = queue.payout(1);
        _eq(uint160(booked.recipient), uint160(PAYOUT), "for its payout");
        _eq(booked.value, VALUE, "the whole note inside the daily limit");
        require(pool.claimOf(nf) == bytes32(0), "nothing left owed");
    }

    /// @dev With the instant budget spent, a payout its token refuses books nothing: the zero-value transfer is
    ///      refused and the claim stays owed in full.
    function test_blocked_payout_books_nothing_past_the_instant_budget()
        public
    {
        (Exit memory first, ) = _note(128, 1);
        (Exit memory second, ) = _note(129, 2);
        first.a = _signed(_wallet(128, W_BIG), 0, 0, PAYOUT2);
        ExitQueue queue = new ExitQueue(address(pool), 1 days);
        IPoolGuards(address(pool)).setExitQueue(address(queue));
        _open();
        _releaseHold();
        vm.warp((block.timestamp / 1 days + 1) * 1 days);
        IPoolGuards(address(pool)).setOutflowLimits(
            address(token),
            0.5 ether,
            5 ether
        );
        _pathNow(first);
        _hashExit(first, PAYOUT2);
        token.setFrozen(PAYOUT, true);
        _pathNow(second);
        uint256 nf = _hashExit(second, PAYOUT);
        _eq(queue.payoutCount(), 1, "no booking for a blocked payout");
        require(pool.claimOf(nf) != bytes32(0), "still owed");
    }

    /// @dev Past the hold's closure episode the main door reopens under the soft pause; while the hold stands a
    ///      proof-verified payout fills at most half the window, and the hash exits take the rest.
    function test_hold_reserves_half_the_window_for_hash_exits() public {
        (Exit memory e, ) = _note(130, 1);
        for (uint256 i; i < 20; ++i) _note(1300 + i, 2 + i);
        ExitQueue queue = new ExitQueue(address(pool), 1 days);
        IPoolGuards(address(pool)).setExitQueue(address(queue));
        IPoolGuards(address(pool)).setOutflowLimits(address(token), 0, 0);
        _open();
        (uint256 heldUntil, , , , , , ) = IPoolGuards(address(pool))
            .exitState();
        vm.warp((heldUntil / 1 days + 1) * 1 days + 1);
        require(pool.paused(), "the hold stands");
        (, uint256 dailyRoom, ) = IPoolGuards(address(pool)).outflowRemaining(
            address(token)
        );
        uint256 mainShare = dailyRoom - dailyRoom / 2;
        bytes32[] memory pi = _withdrawStatement(
            uint256(keccak256("forged-full")) % FR
        );
        pi[7] = bytes32(mainShare + 1);
        vm.expectRevert(
            abi.encodeWithSelector(
                DarkPool.DailyOutflowLimitReached.selector,
                address(token),
                mainShare,
                (block.timestamp / 1 days + 1) * 1 days
            )
        );
        _withdraw(pi);
        pi = _withdrawStatement(uint256(keccak256("forged-half")) % FR);
        pi[7] = bytes32(mainShare);
        _withdraw(pi);
        _pathNow(e);
        uint256 nf = _hashExit(e, PAYOUT);
        uint256 bookedToOwner = queue.payout(queue.payoutCount() - 1).value;
        _eq(
            token.balanceOf(PAYOUT) + bookedToOwner,
            VALUE,
            "the owner leaves in the same window"
        );
        require(pool.claimOf(nf) == bytes32(0), "nothing left owed");
    }

    function _powMod(
        uint256 b,
        uint256 x,
        uint256 m
    ) internal pure returns (uint256 r) {
        r = 1;
        for (; x != 0; x >>= 1) {
            if (x & 1 == 1) r = mulmod(r, b, m);
            b = mulmod(b, b, m);
        }
    }

    // ---- gas at depth 20 and 32 ----

    /// @dev A note of `wl` at `leafIndex` on a synthetic path of `depth` non-zero siblings; its root is stamped into
    ///      the pool's tree storage now, the leaf count raised past the index so the next opening covers it, and its
    ///      value minted to the pool.
    function _deep(
        Wallet memory wl,
        Spec memory sp,
        uint256 leafIndex,
        uint256 depth
    ) internal returns (Exit memory e) {
        e = _exitOf(wl, sp, leafIndex);
        _deepen(e, depth);
    }

    /// @dev Puts the note `e` opens on a synthetic path of `depth` non-zero siblings salted by its psi, as `_deep`.
    function _deepen(Exit memory e, uint256 depth) internal {
        uint256 leafIndex = e.o.leafIndex;
        e.siblings = new uint256[](depth);
        uint256 node = _leafOf(e);
        for (uint256 i; i < depth; ++i) {
            uint256 s = uint256(keccak256(abi.encode("sib", e.o.core[4], i))) %
                FR;
            e.siblings[i] = s;
            node = (leafIndex >> i) & 1 == 1
                ? LibPoseidon2Yul.hash_3(s, node, i)
                : LibPoseidon2Yul.hash_3(node, s, i);
        }
        vm.store(
            address(pool),
            keccak256(
                abi.encode(node, uint256(TREE_LOCATION) + TREE_ROOT_STAMPS)
            ),
            bytes32(MerkleTreeLib.stampOf(block.timestamp, false))
        );
        token.mint(address(pool), VALUE);
        if (pool.getNextLeafIndex() <= leafIndex)
            vm.store(
                address(pool),
                bytes32(uint256(TREE_LOCATION) + TREE_NEXT_LEAF),
                bytes32(leafIndex + 1)
            );
    }

    /// @dev Logs the case and fails when its transaction estimate passes `ceiling`, so a gas regression is caught.
    function _report(
        string memory label,
        Exit memory e,
        address payout,
        uint256 execGas,
        uint256 ceiling
    ) internal view {
        bytes memory cd = abi.encodeCall(
            pool.hashExit,
            (e.o, e.siblings, e.k, e.n, e.a, payout)
        );
        uint256 intrinsic = 21000;
        for (uint256 i; i < cd.length; ++i) intrinsic += cd[i] == 0 ? 4 : 16;
        GasLog.log(label);
        GasLog.log("  calldata bytes", cd.length);
        GasLog.log("  execution gas", execGas);
        GasLog.log("  21000 + calldata gas", intrinsic);
        GasLog.log("  transaction estimate", execGas + intrinsic);
        require(execGas + intrinsic <= ceiling, "gas above its ceiling");
    }

    function _measure(
        Exit memory e,
        address payout
    ) internal returns (uint256 g) {
        g = gasleft();
        _hashExit(e, payout);
        g -= gasleft();
    }

    function _gasFirst(
        uint256 depth,
        uint256 leafIndex,
        uint256 ceiling
    ) internal {
        Exit memory e = _deep(
            _wallet(40 + depth, W_BIG),
            Spec(depth, false, 0, 0),
            leafIndex,
            depth
        );
        _open();
        _report(
            depth == 32
                ? "key owner, first exit of an address, depth 32"
                : "key owner, first exit of an address, depth 20",
            e,
            PAYOUT,
            _measure(e, PAYOUT),
            ceiling
        );
    }

    function test_gas_key_first_exit_depth20() public {
        _gasFirst(20, 0xA5A5A, 2_360_000);
    }

    function test_gas_key_first_exit_depth32() public {
        _gasFirst(32, 0xA5A5A5A5, 2_760_000);
    }

    /// @dev The first exit runs two scalar multiplications by the address's nullifier scalar; a wallet's scalar is
    ///      uniform (about 127 set bits), and this one has the most, so it bounds every first exit at depth 32. The
    ///      ceiling leaves room for the selector dispatch of the group door's entries in the same harness and library.
    function test_gas_key_first_exit_worst_scalar_depth32() public {
        Exit memory e = _deep(
            _wallet(49, W_WORST),
            Spec(49, false, 0, 0),
            0xA5A5A5A5,
            32
        );
        _open();
        _report(
            "key owner, first exit, scalar with 253 set bits, depth 32",
            e,
            PAYOUT,
            _measure(e, PAYOUT),
            3_210_000
        );
    }

    function _gasLater(
        uint256 depth,
        uint256 leafIndex,
        uint256 ceiling
    ) internal {
        Wallet memory wl = _wallet(60 + depth, W_BIG);
        Exit memory e1 = _deep(wl, Spec(1, false, 0, 0), 3, depth);
        Exit memory e2 = _deep(wl, Spec(2, false, 0, 0), leafIndex, depth);
        _open();
        _hashExit(e1, PAYOUT);
        _later(e2);
        _report(
            depth == 32
                ? "key owner, later note of the address, depth 32"
                : "key owner, later note of the address, depth 20",
            e2,
            address(0),
            _measure(e2, address(0)),
            ceiling
        );
        _eq(token.balanceOf(PAYOUT), 2 * VALUE, "both paid");
    }

    function test_gas_key_later_note_depth20() public {
        _gasLater(20, 0xA5A5A, 1_000_000);
    }

    function test_gas_key_later_note_depth32() public {
        _gasLater(32, 0xA5A5A5A5, 1_410_000);
    }

    function test_gas_account_first_exit_depth32() public {
        Exit memory e = _deep(
            _wallet(70, W_BIG),
            Spec(3, true, 0, 0),
            0xA5A5A5A5,
            32
        );
        _open();
        _report(
            "keystore-account owner, first exit, depth 32",
            e,
            PAYOUT,
            _measure(e, PAYOUT),
            2_800_000
        );
    }

    function test_gas_account_first_exit_depth20() public {
        Exit memory e = _deep(
            _wallet(71, W_BIG),
            Spec(4, true, 0, 0),
            0xA5A5A,
            20
        );
        _open();
        _report(
            "keystore-account owner, first exit, depth 20",
            e,
            PAYOUT,
            _measure(e, PAYOUT),
            2_390_000
        );
    }

    function test_gas_bound_payout_depth32() public {
        uint256 word = uint256(uint160(address(0x5AFE)));
        Exit memory e = _deep(
            _wallet(72, W_BIG),
            Spec(5, false, word, 1),
            0xA5A5A5A5,
            32
        );
        _open();
        _report(
            "group note, payout bound in R, depth 32",
            e,
            address(0),
            _measure(e, address(0)),
            2_600_000
        );
    }

    function test_gas_partial_exit_and_release_depth32() public {
        Wallet memory wl = _wallet(73, W_BIG);
        Exit memory e = _deep(wl, Spec(6, false, 0, 0), 0xA5A5A5A5, 32);
        _open();
        _room(0.4 ether);
        uint256 g = gasleft();
        uint256 nf = _hashExit(e, PAYOUT);
        g -= gasleft();
        _report(
            "key owner, first exit, room for 40 percent, depth 32",
            e,
            PAYOUT,
            g,
            2_780_000
        );
        _room(type(uint128).max);
        vm.prank(RELAYER);
        g = gasleft();
        pool.releaseClaim(nf, wl.rk, address(0), asset, 0.6 ether);
        g -= gasleft();
        GasLog.log("release of the owed rest (anyone)", g);
        require(g <= 45_000, "release gas above its ceiling");
        _eq(token.balanceOf(PAYOUT), VALUE, "paid in full");
    }

    // ---- no precompile on the exit path ----

    /// @dev Counts CALL, CALLCODE, DELEGATECALL, STATICCALL, CREATE, CREATE2 and SELFDESTRUCT opcodes that can run,
    ///      skipping PUSH immediates as the EVM's jump-destination analysis does and treating bytes after a terminator
    ///      as unreachable until the next JUMPDEST.
    function _callOpcodes(bytes memory code) internal pure returns (uint256 n) {
        bool dead;
        for (uint256 i; i < code.length; ++i) {
            uint8 op = uint8(code[i]);
            if (op == 0x5b) dead = false;
            if (op >= 0x60 && op <= 0x7f) {
                i += op - 0x5f;
                continue;
            }
            if (dead) continue;
            if (
                op == 0xf0 ||
                op == 0xf1 ||
                op == 0xf2 ||
                op == 0xf4 ||
                op == 0xf5 ||
                op == 0xfa ||
                op == 0xff
            ) n++;
            if (
                op == 0x00 ||
                op == 0x56 ||
                op == 0xf3 ||
                op == 0xfd ||
                op == 0xfe ||
                op == 0xff
            ) dead = true;
        }
    }

    /// @dev `PUSH1 precompile GAS STATICCALL` sites, the form the generated verifiers call a precompile by.
    function _precompileSites(
        bytes memory code,
        uint8 precompile
    ) internal pure returns (uint256 sites) {
        for (uint256 i; i + 3 < code.length; ++i)
            if (
                uint8(code[i]) == 0x60 &&
                uint8(code[i + 1]) == precompile &&
                code[i + 2] == 0x5a &&
                code[i + 3] == 0xfa
            ) ++sites;
    }

    /// @dev The exit library's runtime holds no reachable call of any kind, so it cannot reach 0x01, 0x05, 0x06,
    ///      0x07 or 0x08; a generated verifier, the control, calls the pairing and is counted.
    function test_library_runtime_has_no_call_opcode() public {
        bytes memory lib = type(HashExitLib).runtimeCode;
        _eq(_callOpcodes(lib), 0, "HashExitLib runtime calls something");
        GasLog.log("HashExitLib runtime bytes", lib.length);
        bytes memory verifier = address(new HonkVerifier()).code;
        require(_callOpcodes(verifier) > 0, "control: verifier counted");
        _eq(_precompileSites(verifier, 0x08), 1, "control: pairing site");
        uint8[5] memory pcs = [1, 5, 6, 7, 8];
        for (uint256 i; i < 5; ++i)
            _eq(_precompileSites(lib, pcs[i]), 0, "precompile site");
        require(
            _callOpcodes(type(PrecompileUser).runtimeCode) > 0,
            "control: a precompile caller is counted"
        );
    }

    /// @dev A whole first exit of an account note at depth 32 touches no precompile address (0x01 to 0x11) and makes
    ///      exactly four calls: the exit, the proxy's delegatecall into the pool, the pool's delegatecall into
    ///      HashExitLib and the token transfer.
    function test_exit_touches_no_precompile() public {
        Exit memory e = _deep(
            _wallet(74, W_BIG),
            Spec(7, true, 0, 0),
            0xA5A5A5A5,
            32
        );
        _open();
        vm.startStateDiffRecording();
        _hashExit(e, PAYOUT);
        HashExitVm.AccountAccess[] memory acc = vm.stopAndReturnStateDiff();
        uint256 calls;
        for (uint256 i; i < acc.length; ++i) {
            require(
                uint160(acc[i].account) > 0x11 || acc[i].account == address(0),
                "precompile touched"
            );
            HashExitVm.AccountAccessKind kind = acc[i].kind;
            if (
                kind == HashExitVm.AccountAccessKind.Call ||
                kind == HashExitVm.AccountAccessKind.StaticCall ||
                kind == HashExitVm.AccountAccessKind.DelegateCall ||
                kind == HashExitVm.AccountAccessKind.CallCode
            ) calls++;
        }
        _eq(
            calls,
            6,
            "exit, proxy delegatecall, exit library, outflow library, balance read and token transfer"
        );
    }

    /// @dev Every hash-door entry under one access record: the council opening, a first exit with a signed fee, a
    ///      later note on the stored binding, a group note's bound payout, an exit into a 40 percent room, a rebind
    ///      with a later key and the release of the rest. No address from 0x01 to 0x11 is touched. Every exit is
    ///      built before the record starts, because the test's own helpers may use precompiles.
    function test_every_hash_door_entry_touches_no_precompile() public {
        Wallet memory wl = _wallet(111, W_BIG);
        Exit memory e1 = _exitOf(wl, Spec(1, false, 0, 0), 0);
        Exit memory e2 = _exitOf(wl, Spec(2, false, 0, 0), 0);
        Exit memory eg = _exitOf(
            _wallet(112, W_BIG),
            Spec(3, false, uint256(uint160(address(0x5AFE))), 1),
            0
        );
        Wallet memory wl3 = _wallet(113, W_BIG);
        Exit memory e3 = _exitOf(wl3, Spec(4, true, 0, 0), 0);
        _deposit(e1);
        _deposit(e2);
        _deposit(eg);
        _deposit(e3);
        e1.a = _signed(wl, 0, 30, PAYOUT);
        _later(e2);
        HashExitLib.PayoutSignature memory rebind = _signed(wl3, 1, 0, PAYOUT2);
        _pathNow(e1);
        _pathNow(e2);
        _pathNow(eg);
        _pathNow(e3);
        bytes32 nf3 = bytes32(_nullifierOf(e3));

        vm.startStateDiffRecording();
        _open();
        vm.prank(RELAYER);
        _hashExit(e1, PAYOUT);
        _hashExit(e2, address(0));
        _hashExit(eg, address(0));
        _room(0.4 ether);
        _hashExit(e3, PAYOUT);
        pool.bindPayout(rebind, PAYOUT2);
        _room(type(uint128).max);
        pool.releaseClaim(uint256(nf3), wl3.rk, address(0), asset, 0.6 ether);
        HashExitVm.AccountAccess[] memory acc = vm.stopAndReturnStateDiff();

        for (uint256 i; i < acc.length; ++i)
            require(
                uint160(acc[i].account) > 0x11 || acc[i].account == address(0),
                "precompile touched"
            );
        _eq(token.balanceOf(PAYOUT2), 0.6 ether, "released to the rebinding");
        _eq(token.balanceOf(address(0x5AFE)), VALUE, "bound payout");
    }

    function test_state_diff_sees_precompile_calls_control() public {
        PrecompileUser u = new PrecompileUser();
        vm.startStateDiffRecording();
        u.modexpTwo();
        u.ecMulG();
        HashExitVm.AccountAccess[] memory acc = vm.stopAndReturnStateDiff();
        bool saw5;
        bool saw7;
        for (uint256 i; i < acc.length; ++i) {
            if (acc[i].account == address(0x05)) saw5 = true;
            if (acc[i].account == address(0x07)) saw7 = true;
        }
        require(saw5 && saw7, "the record sees precompile calls");
    }

    /// @dev forge refuses vm.etch on a precompile address, so every precompile from 0x01 to 0x11 is replaced by an
    ///      empty account: each call succeeds with no data, as a removed precompile answers. The pairing canary then
    ///      opens the door, and a first exit with its WOTS+ signature and both scalar multiplications still pays. The
    ///      control, a contract that needs modexp and the BN254 multiplication, fails.
    function test_exit_with_every_precompile_answering_empty() public {
        Exit memory e = _deep(
            _wallet(75, W_BIG),
            Spec(8, false, 0, 0),
            0xA5A5A5A5,
            32
        );
        PrecompileUser u = new PrecompileUser();
        for (uint160 p = 1; p <= 0x11; ++p) vm.mockCall(address(p), "", "");
        vm.expectRevert(bytes("modexp failed"));
        u.modexpTwo();
        vm.expectRevert(bytes("ecMul failed"));
        u.ecMulG();
        pool.openOnMissingPairing{gas: 1_000_000}();
        (uint64 openedAt, uint8 by, ) = pool.hashExitOpening();
        require(
            openedAt != 0 && by == pool.OPENED_BY_MISSING_PAIRING(),
            "the canary opened the door"
        );
        _hashExit(e, PAYOUT);
        _eq(token.balanceOf(PAYOUT), VALUE, "paid with every precompile gone");
    }

    /// @dev As above with every precompile from 0x01 to 0x11 reverting: the canary stays shut (a failed call is no
    ///      evidence), the council opens the door, and the exit still pays.
    function test_exit_with_every_precompile_reverting() public {
        Exit memory e = _deep(
            _wallet(76, W_BIG),
            Spec(9, true, 0, 0),
            0xA5A5A5A5,
            32
        );
        PrecompileUser u = new PrecompileUser();
        for (uint160 p = 1; p <= 0x11; ++p)
            vm.mockCallRevert(address(p), "", "");
        vm.expectRevert(bytes("ecMul failed"));
        u.ecMulG();
        vm.expectRevert(DarkPoolHashExitHarness.CanaryInconclusive.selector);
        pool.openOnMissingPairing{gas: 1_000_000}();
        _open();
        _hashExit(e, PAYOUT);
        _eq(token.balanceOf(PAYOUT), VALUE, "paid with every precompile gone");
    }

    /// @dev A control of the VerifierFailClosed repoint, not a detector for this path: the scan matches only the
    ///      hand-written `PUSH1 p GAS STATICCALL` form of the generated verifiers, and a call Solidity compiles (an
    ///      ecrecover, an address(0x05).staticcall) has no such adjacent form. The precompile property rests on the
    ///      library's opcode count and the access records above. Here the repointed copies of the pool's and the
    ///      library's runtimes still exit, and the generated verifier's one pairing site is found.
    function test_repoint_control_of_the_generated_verifier_form() public {
        Exit memory e = _deep(
            _wallet(77, W_BIG),
            Spec(10, false, 0, 0),
            0xA5A5A5A5,
            32
        );
        address impl = address(
            uint160(
                uint256(
                    vm.load(
                        address(pool),
                        0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc
                    )
                )
            )
        );
        address lib = _exitLibrary(e, impl);
        uint8[5] memory pcs = [1, 5, 6, 7, 8];
        uint256 sites;
        for (uint256 i; i < 5; ++i) {
            sites += _repoint(impl, pcs[i]);
            sites += _repoint(lib, pcs[i]);
        }
        _eq(sites, 0, "the exit path calls a precompile");
        _eq(
            _repoint(address(new HonkVerifier()), 8),
            1,
            "control: the verifier's pairing site is repointed"
        );
        _open();
        _hashExit(e, PAYOUT);
        _eq(token.balanceOf(PAYOUT), VALUE, "paid through repointed runtimes");
    }

    /// @dev The library the pool delegatecalls for an exit, read from a refused attempt's access record.
    function _exitLibrary(
        Exit memory e,
        address impl
    ) internal returns (address lib) {
        vm.startStateDiffRecording();
        try pool.hashExit(e.o, e.siblings, e.k, e.n, e.a, PAYOUT) returns (
            uint256
        ) {
            revert("the door was open");
        } catch {} // solhint-disable-line no-empty-blocks
        HashExitVm.AccountAccess[] memory acc = vm.stopAndReturnStateDiff();
        for (uint256 i; i < acc.length; ++i)
            if (
                acc[i].kind == HashExitVm.AccountAccessKind.DelegateCall &&
                acc[i].account != impl
            ) lib = acc[i].account;
        require(lib != address(0), "library not reached");
    }

    function _repoint(
        address at,
        uint8 precompile
    ) internal returns (uint256 sites) {
        bytes memory code = bytes.concat(at.code);
        for (uint256 i; i + 3 < code.length; ++i) {
            if (
                uint8(code[i]) == 0x60 &&
                uint8(code[i + 1]) == precompile &&
                code[i + 2] == 0x5a &&
                code[i + 3] == 0xfa
            ) {
                code[i + 1] = bytes1(uint8(0xff));
                ++sites;
            }
        }
        vm.etch(at, code);
    }

    // ---- the group door: t of n hash-only member keys ----

    bytes32 internal constant GROUP_ROOT_DOMAIN =
        keccak256("hisoka.howl.exit.group.root");
    bytes32 internal constant GROUP_RECOVERY_DOMAIN =
        keccak256("hisoka.howl.exit.group.recovery");

    /// @dev A group address's keys. `members` hold each member's door keys (only the WOTS+ fields and `rk`, the door
    ///      key root mod p, are set); `w`, `nkX` and `akX` are the group address's Grumpkin side.
    struct Group {
        Wallet[] members;
        uint256 threshold;
        uint256[] doorKeys;
        uint256 rkG;
        uint256 w;
        uint256 nkX;
        uint256 akX;
    }

    function _doorMember(uint256 salt) internal pure returns (Wallet memory m) {
        m.skSeed = keccak256(abi.encode("door-sk", salt));
        m.pubSeed = keccak256(abi.encode("door-pub", salt));
        for (uint256 j; j < 4; ++j)
            m.keyPk[j] = _wotsPk(m.skSeed, m.pubSeed, j);
        m.rk = uint256(_keyRoot(m.keyPk)) % FR;
    }

    function _groupRoot(
        uint256 t,
        uint256[] memory doorKeys
    ) internal pure returns (uint256) {
        return
            uint256(
                keccak256(
                    abi.encode(
                        GROUP_ROOT_DOMAIN,
                        t,
                        keccak256(abi.encodePacked(doorKeys))
                    )
                )
            );
    }

    function _group(
        uint256 salt,
        uint256 t,
        uint256 n
    ) internal pure returns (Group memory g) {
        g.members = new Wallet[](n);
        g.doorKeys = new uint256[](n);
        for (uint256 i; i < n; ++i) {
            g.members[i] = _doorMember(salt * 64 + i);
            g.doorKeys[i] = g.members[i].rk;
        }
        g.threshold = t;
        g.rkG = _groupRoot(t, g.doorKeys);
        g.w = W_BIG;
        (g.nkX, ) = _mulG(W_BIG);
        (g.akX, ) = _mulG(
            uint256(keccak256(abi.encode("group-ak", salt))) % Grumpkin.Q
        );
    }

    /// @dev A note at the group's address with salt `closed`, minted under the pool's compliance key.
    function _groupExitOf(
        Group memory g,
        uint256 closed,
        uint256 psi,
        uint256 leafIndex
    ) internal view returns (Exit memory e) {
        uint256 rkD = uint256(
            keccak256(abi.encode(GROUP_RECOVERY_DOMAIN, g.rkG, closed))
        ) % FR;
        uint256 r = _h(NoteLib.TAG_RECOVERY, rkD, 0, 0, 2);
        (e.k.first, e.k.nkX) = (g.akX, g.nkX);
        uint256 owner = _h(NoteLib.TAG_OWNER, g.akX, g.nkX, r, 3);
        e.o.core = [uint256(1), 0, 0, owner, psi, 0, cX];
        (e.o.assetId, e.o.value, e.o.leafIndex) = (asset, VALUE, leafIndex);
        (uint256 sharedX, ) = _mul(cX, cY, g.w);
        e.n = HashExitLib.NullifierWitness({
            w: g.w,
            cMintY: cY,
            sharedX: sharedX
        });
    }

    /// @dev The door of the group's address `closed` with no signer: the binding stored under rk_g pays.
    function _door(
        Group memory g,
        uint256 closed
    ) internal pure returns (HashExitLib.GroupDoor memory d) {
        (d.threshold, d.doorKeys, d.rkG, d.closed) = (
            g.threshold,
            g.doorKeys,
            g.rkG,
            closed
        );
    }

    function _members(
        uint256 a,
        uint256 b
    ) internal pure returns (uint256[] memory m) {
        m = new uint256[](2);
        (m[0], m[1]) = (a, b);
    }

    function _members(
        uint256 a,
        uint256 b,
        uint256 c
    ) internal pure returns (uint256[] memory m) {
        m = new uint256[](3);
        (m[0], m[1], m[2]) = (a, b, c);
    }

    function _firstMembers(
        uint256 t
    ) internal pure returns (uint256[] memory m) {
        m = new uint256[](t);
        for (uint256 i; i < t; ++i) m[i] = i;
    }

    /// @dev Members `who` of `g`, in the order given, sign key `key`'s binding of `payout` at `feeBps` for the group
    ///      root `d` names (its threshold and door keys), as the exit recomputes it.
    function _quorum(
        Group memory g,
        HashExitLib.GroupDoor memory d,
        uint256[] memory who,
        uint256 key,
        uint256 feeBps,
        address payout
    ) internal view {
        bytes32 digest = HashExitLib.groupPayoutDigest(
            address(pool),
            _groupRoot(d.threshold, d.doorKeys),
            payout,
            key,
            feeBps
        );
        (d.key, d.feeBps) = (key, feeBps);
        d.signers = new HashExitLib.DoorSignature[](who.length);
        for (uint256 i; i < who.length; ++i) {
            Wallet memory m = g.members[who[i]];
            d.signers[i] = HashExitLib.DoorSignature({
                member: who[i],
                seed: m.pubSeed,
                keyPath: _keyPath(m.keyPk, key),
                sig: _wotsSign(m.skSeed, m.pubSeed, key, digest)
            });
        }
    }

    /// @dev A deposited note of a fresh t-of-n group at its address `closed`, and that address's door.
    function _groupNote(
        uint256 salt,
        uint256 t,
        uint256 n,
        uint256 closed
    )
        internal
        returns (Exit memory e, Group memory g, HashExitLib.GroupDoor memory d)
    {
        g = _group(salt, t, n);
        e = _groupExitOf(g, closed, salt, 0);
        _deposit(e);
        d = _door(g, closed);
    }

    function _groupExit(
        Exit memory e,
        HashExitLib.GroupDoor memory d,
        address payout
    ) internal returns (uint256) {
        return pool.hashExitGroup(e.o, e.siblings, e.k, e.n, d, payout);
    }

    function groupRootOf(
        uint256 t,
        uint256[] calldata doorKeys
    ) external pure returns (uint256) {
        return HashExitLib.groupRoot(t, doorKeys);
    }

    /// @dev The same literals as packages/wallets/src/__tests__/groupDoor.test.ts: member 0's door key root is the
    ///      WOTS+ known answer's rk above.
    function test_group_door_matches_the_wallet_known_answer() public view {
        uint256[] memory keys = new uint256[](3);
        keys[
            0
        ] = 0x1ea42940befde0d9797808f520a6d3e9fbc0e11b0e249dccf513d0c40572ac46;
        keys[1] = 0x0b0b;
        keys[2] = 0x0c0c;
        uint256 rkG = this.groupRootOf(2, keys);
        _eq(
            rkG,
            0x167e212a06219a3f32cfaa0415fb365e3268d499c7aa2fdd03bad5b253ab225d,
            "rk_g"
        );
        _eq(_groupRoot(2, keys), rkG, "the test's own rk_g");
        _eq(
            HashExitLib.groupRecoveryKey(rkG, 0x0a0a),
            0x0b9e7ea45c0dd74e80384bada192768bac5b7dcb73d452b4c6c0f1831fca61be,
            "rk_d"
        );
        require(
            HashExitLib.groupPayoutDigest(
                address(0xF0),
                rkG,
                address(0xBEEF),
                1,
                30
            ) ==
                0x952315e7417a39f1c554a46a9a0152794afcf0e1369b932cd1a966062a9e4ed1,
            "group payout digest"
        );
    }

    function test_group_two_of_three_quorum_pays() public {
        (
            Exit memory e,
            Group memory g,
            HashExitLib.GroupDoor memory d
        ) = _groupNote(201, 2, 3, 0x11);
        _open();
        _pathNow(e);
        _quorum(g, d, _members(0, 2), 0, 0, PAYOUT);
        vm.prank(RELAYER);
        _groupExit(e, d, PAYOUT);
        _eq(token.balanceOf(PAYOUT), VALUE, "paid to the quorum's payout");
        HashExitLib.Binding memory b = pool.payoutBinding(g.rkG);
        require(b.payout == PAYOUT && b.nextKey == 1, "bound under rk_g");
    }

    function test_group_three_of_five_quorum_pays() public {
        (
            Exit memory e,
            Group memory g,
            HashExitLib.GroupDoor memory d
        ) = _groupNote(202, 3, 5, 0x12);
        _open();
        _pathNow(e);
        _quorum(g, d, _members(1, 2, 4), 0, 0, PAYOUT);
        _groupExit(e, d, PAYOUT);
        _eq(token.balanceOf(PAYOUT), VALUE, "paid to the quorum's payout");
    }

    function test_group_one_signer_short_is_refused() public {
        (
            Exit memory e,
            Group memory g,
            HashExitLib.GroupDoor memory d
        ) = _groupNote(203, 2, 3, 0x13);
        _open();
        _pathNow(e);
        _quorum(g, d, _firstMembers(1), 0, 0, PAYOUT);
        vm.expectRevert(
            abi.encodeWithSelector(HashExitLib.QuorumShort.selector, 1, 2)
        );
        _groupExit(e, d, PAYOUT);
        Group memory five = _group(204, 3, 5);
        HashExitLib.GroupDoor memory d5 = _door(five, 0);
        _quorum(five, d5, _members(0, 4), 0, 0, PAYOUT);
        vm.expectRevert(
            abi.encodeWithSelector(HashExitLib.QuorumShort.selector, 2, 3)
        );
        pool.bindGroupPayout(d5, PAYOUT);
        require(
            pool.payoutBinding(g.rkG).payout == address(0) &&
                pool.payoutBinding(five.rkG).payout == address(0),
            "nothing bound"
        );
    }

    /// @dev One member rewrites the door: a lower threshold over the same keys, or the other members' keys swapped
    ///      for its own. Either is another rk_g, so the owner does not match.
    function test_group_member_cannot_rewrite_the_door() public {
        (
            Exit memory e,
            Group memory g,
            HashExitLib.GroupDoor memory d
        ) = _groupNote(205, 2, 3, 0x14);
        _open();
        _pathNow(e);
        d.threshold = 1;
        _quorum(g, d, _firstMembers(1), 0, 0, THIEF);
        vm.prank(THIEF);
        vm.expectRevert(HashExitLib.OwnerMismatch.selector);
        _groupExit(e, d, THIEF);

        Group memory rogue = _group(206, 2, 3);
        rogue.members[0] = g.members[0];
        rogue.doorKeys[0] = g.doorKeys[0];
        HashExitLib.GroupDoor memory swapped = _door(g, 0x14);
        swapped.doorKeys = rogue.doorKeys;
        _quorum(rogue, swapped, _members(0, 1), 0, 0, THIEF);
        vm.prank(THIEF);
        vm.expectRevert(HashExitLib.OwnerMismatch.selector);
        _groupExit(e, swapped, THIEF);
    }

    function test_group_member_counted_once_and_in_order() public {
        (
            Exit memory e,
            Group memory g,
            HashExitLib.GroupDoor memory d
        ) = _groupNote(207, 2, 3, 0x15);
        _open();
        _pathNow(e);
        _quorum(g, d, _members(1, 1), 0, 0, PAYOUT);
        vm.expectRevert(
            abi.encodeWithSelector(HashExitLib.SignerOutOfOrder.selector, 1, 1)
        );
        _groupExit(e, d, PAYOUT);
        _quorum(g, d, _members(2, 0), 0, 0, PAYOUT);
        vm.expectRevert(
            abi.encodeWithSelector(HashExitLib.SignerOutOfOrder.selector, 1, 0)
        );
        _groupExit(e, d, PAYOUT);
        _quorum(g, d, _members(0, 2), 0, 0, PAYOUT);
        d.signers[1].member = 3;
        vm.expectRevert(
            abi.encodeWithSelector(HashExitLib.SignerOutOfOrder.selector, 1, 3)
        );
        _groupExit(e, d, PAYOUT);
    }

    function test_group_non_member_key_is_refused() public {
        (
            Exit memory e,
            Group memory g,
            HashExitLib.GroupDoor memory d
        ) = _groupNote(208, 2, 3, 0x16);
        _open();
        _pathNow(e);
        g.members[1] = _doorMember(9_999);
        _quorum(g, d, _members(0, 1), 0, 0, PAYOUT);
        vm.expectRevert(
            abi.encodeWithSelector(HashExitLib.DoorKeyMismatch.selector, 1)
        );
        _groupExit(e, d, PAYOUT);
    }

    /// @dev A copied signature set binds only the payout, fee and key it names, on this pool and chain.
    function test_group_front_runner_cannot_change_the_signed_terms() public {
        (
            Exit memory e,
            Group memory g,
            HashExitLib.GroupDoor memory d
        ) = _groupNote(209, 2, 3, 0x17);
        _open();
        _pathNow(e);
        _quorum(g, d, _members(0, 1), 0, 30, PAYOUT);
        vm.prank(THIEF);
        vm.expectRevert(
            abi.encodeWithSelector(HashExitLib.DoorKeyMismatch.selector, 0)
        );
        _groupExit(e, d, THIEF);
        d.feeBps = 500;
        vm.expectRevert(
            abi.encodeWithSelector(HashExitLib.DoorKeyMismatch.selector, 0)
        );
        _groupExit(e, d, PAYOUT);
        (d.feeBps, d.key) = (30, 1);
        vm.expectRevert(
            abi.encodeWithSelector(HashExitLib.DoorKeyMismatch.selector, 0)
        );
        _groupExit(e, d, PAYOUT);

        DarkPoolHashExitHarness here = pool;
        pool = _deployPool(address(0x08), KAT_C);
        _quorum(g, d, _members(0, 1), 0, 0, PAYOUT);
        pool = here;
        vm.expectRevert(
            abi.encodeWithSelector(HashExitLib.DoorKeyMismatch.selector, 0)
        );
        _groupExit(e, d, PAYOUT);
        vm.chainId(43114);
        _quorum(g, d, _members(0, 1), 0, 0, PAYOUT);
        vm.chainId(31337);
        vm.expectRevert(
            abi.encodeWithSelector(HashExitLib.DoorKeyMismatch.selector, 0)
        );
        _groupExit(e, d, PAYOUT);
        _eq(token.balanceOf(THIEF), 0, "thief");
    }

    /// @dev The attacker holds every Grumpkin discrete log (the group secret, every member's copy key, AK_d, NK_d, w,
    ///      the compliance key) and reads rk_g, the salt and the door keys off the board, but no member's door seed.
    function test_group_curve_attacker_without_member_door_seeds_is_refused()
        public
    {
        (
            Exit memory e,
            Group memory g,
            HashExitLib.GroupDoor memory d
        ) = _groupNote(210, 2, 3, 0x18);
        _open();
        _pathNow(e);
        vm.prank(THIEF);
        vm.expectRevert(HashExitLib.PayoutNotAuthorised.selector);
        _groupExit(e, d, THIEF);
        Group memory own = _group(211, 2, 3);
        _quorum(own, d, _members(0, 1), 0, 0, THIEF);
        vm.prank(THIEF);
        vm.expectRevert(
            abi.encodeWithSelector(HashExitLib.DoorKeyMismatch.selector, 0)
        );
        _groupExit(e, d, THIEF);
        HashExitLib.GroupDoor memory forged = _door(own, 0x18);
        _quorum(own, forged, _members(0, 1), 0, 0, THIEF);
        vm.prank(THIEF);
        vm.expectRevert(HashExitLib.OwnerMismatch.selector);
        _groupExit(e, forged, THIEF);
        pool.bindGroupPayout(forged, THIEF);
        forged.rkG = own.rkG;
        delete forged.signers;
        vm.prank(THIEF);
        vm.expectRevert(HashExitLib.OwnerMismatch.selector);
        _groupExit(e, forged, THIEF);
        _quorum(g, d, _members(1, 2), 0, 0, PAYOUT);
        _groupExit(e, d, PAYOUT);
        _eq(token.balanceOf(PAYOUT), VALUE, "the group's own quorum");
        _eq(token.balanceOf(THIEF), 0, "thief");
    }

    function test_group_later_address_pays_the_group_binding() public {
        Group memory g = _group(212, 2, 3);
        Exit memory e1 = _groupExitOf(g, 0x21, 1, 0);
        Exit memory e2 = _groupExitOf(g, 0x22, 2, 0);
        _deposit(e1);
        _deposit(e2);
        _open();
        _pathNow(e1);
        _pathNow(e2);
        HashExitLib.GroupDoor memory d1 = _door(g, 0x21);
        HashExitLib.GroupDoor memory d2 = _door(g, 0x22);
        vm.expectRevert(HashExitLib.PayoutNotAuthorised.selector);
        _groupExit(e2, d2, PAYOUT);
        _quorum(g, d1, _members(0, 1), 0, 0, PAYOUT);
        _groupExit(e1, d1, PAYOUT);
        vm.prank(THIEF);
        _groupExit(e2, d2, THIEF);
        _eq(
            token.balanceOf(PAYOUT),
            2 * VALUE,
            "both addresses to the binding"
        );
        _eq(token.balanceOf(THIEF), 0, "submitter");
    }

    /// @dev A rebind by another quorum with key 1 moves every address of the group; no key-0 set, the landed one or
    ///      a fresh one, binds again, and key 1 binds nothing else.
    function test_group_rebind_moves_every_address() public {
        Group memory g = _group(213, 2, 3);
        Exit memory e1 = _groupExitOf(g, 0x31, 1, 0);
        Exit memory e2 = _groupExitOf(g, 0x32, 2, 0);
        Exit memory e3 = _groupExitOf(g, 0x33, 3, 0);
        _deposit(e1);
        _deposit(e2);
        _deposit(e3);
        _open();
        _pathNow(e1);
        _pathNow(e2);
        _pathNow(e3);
        HashExitLib.GroupDoor memory d1 = _door(g, 0x31);
        _quorum(g, d1, _members(0, 1), 0, 0, PAYOUT);
        _groupExit(e1, d1, PAYOUT);

        HashExitLib.GroupDoor memory rebind = _door(g, 0);
        _quorum(g, rebind, _members(1, 2), 1, 0, PAYOUT2);
        pool.bindGroupPayout(rebind, PAYOUT2);
        HashExitLib.Binding memory b = pool.payoutBinding(g.rkG);
        require(b.payout == PAYOUT2 && b.nextKey == 2, "rebound under rk_g");
        _groupExit(e2, _door(g, 0x32), address(0));

        vm.expectRevert(
            abi.encodeWithSelector(HashExitLib.KeyAlreadyUsed.selector, 0, 2)
        );
        pool.bindGroupPayout(d1, PAYOUT);
        HashExitLib.GroupDoor memory stale = _door(g, 0);
        _quorum(g, stale, _members(0, 2), 0, 0, THIEF);
        vm.expectRevert(
            abi.encodeWithSelector(HashExitLib.KeyAlreadyUsed.selector, 0, 2)
        );
        pool.bindGroupPayout(stale, THIEF);
        _quorum(g, stale, _members(0, 2), 1, 0, THIEF);
        vm.expectRevert(
            abi.encodeWithSelector(HashExitLib.KeyAlreadyUsed.selector, 1, 2)
        );
        pool.bindGroupPayout(stale, THIEF);

        _groupExit(e3, _door(g, 0x33), address(0));
        _eq(token.balanceOf(PAYOUT), VALUE, "before the rebind");
        _eq(token.balanceOf(PAYOUT2), 2 * VALUE, "after the rebind");
        _eq(token.balanceOf(THIEF), 0, "thief");
    }

    /// @dev The quorum signs a 5 percent fee. A front-runner copies the set into a bind first: the group's exit still
    ///      lands with no fee, the set presented again with the group's other address pays no fee either, and the
    ///      same key with another fee is refused.
    function test_group_signature_set_copied_or_presented_again_pays_no_fee()
        public
    {
        Group memory g = _group(214, 2, 3);
        Exit memory e1 = _groupExitOf(g, 0x41, 1, 0);
        Exit memory e2 = _groupExitOf(g, 0x42, 2, 0);
        _deposit(e1);
        _deposit(e2);
        _open();
        _pathNow(e1);
        _pathNow(e2);
        HashExitLib.GroupDoor memory d = _door(g, 0x41);
        _quorum(g, d, _members(0, 2), 0, 500, PAYOUT);
        vm.prank(THIEF);
        pool.bindGroupPayout(d, PAYOUT);
        vm.prank(RELAYER);
        _groupExit(e1, d, PAYOUT);
        d.closed = 0x42;
        vm.prank(THIEF);
        _groupExit(e2, d, PAYOUT);
        _eq(token.balanceOf(PAYOUT), 2 * VALUE, "both notes in full");
        _eq(
            token.balanceOf(RELAYER) + token.balanceOf(THIEF),
            0,
            "no fee once the binding is recorded"
        );
        _quorum(g, d, _members(0, 2), 0, 0, PAYOUT);
        vm.expectRevert(
            abi.encodeWithSelector(HashExitLib.KeyAlreadyUsed.selector, 0, 1)
        );
        pool.bindGroupPayout(d, PAYOUT);
    }

    function test_group_signed_fee_pays_the_recording_submitter() public {
        (
            Exit memory e,
            Group memory g,
            HashExitLib.GroupDoor memory d
        ) = _groupNote(215, 2, 3, 0x19);
        _open();
        _pathNow(e);
        _quorum(g, d, _members(0, 1), 0, 30, PAYOUT);
        vm.prank(RELAYER);
        _groupExit(e, d, PAYOUT);
        _eq(token.balanceOf(RELAYER), 0.003 ether, "submitter fee");
        _eq(token.balanceOf(PAYOUT), 0.997 ether, "group payout");
    }

    function test_group_door_refuses_malformed_terms() public {
        (
            Exit memory e,
            Group memory g,
            HashExitLib.GroupDoor memory d
        ) = _groupNote(216, 2, 3, 0x1A);
        _open();
        _pathNow(e);
        _quorum(g, d, _members(0, 1), 0, 0, PAYOUT);
        d.threshold = 0;
        vm.expectRevert(
            abi.encodeWithSelector(
                HashExitLib.GroupDoorMalformed.selector,
                0,
                3
            )
        );
        _groupExit(e, d, PAYOUT);
        d.threshold = 4;
        vm.expectRevert(
            abi.encodeWithSelector(
                HashExitLib.GroupDoorMalformed.selector,
                4,
                3
            )
        );
        _groupExit(e, d, PAYOUT);
        d.threshold = 2;
        uint256[] memory keys = d.doorKeys;
        d.doorKeys = new uint256[](33);
        vm.expectRevert(
            abi.encodeWithSelector(
                HashExitLib.GroupDoorMalformed.selector,
                2,
                33
            )
        );
        _groupExit(e, d, PAYOUT);
        d.doorKeys = keys;
        vm.expectRevert(HashExitLib.PayoutNotAuthorised.selector);
        _groupExit(e, d, address(0));
        d.feeBps = 501;
        vm.expectRevert(
            abi.encodeWithSelector(HashExitLib.FeeTooHigh.selector, 501)
        );
        _groupExit(e, d, PAYOUT);
        (d.feeBps, d.key) = (0, 4);
        vm.expectRevert(
            abi.encodeWithSelector(HashExitLib.NonCanonical.selector, 4)
        );
        _groupExit(e, d, PAYOUT);
        d.key = 0;
        d.closed = FR;
        vm.expectRevert(
            abi.encodeWithSelector(HashExitLib.NonCanonical.selector, FR)
        );
        _groupExit(e, d, PAYOUT);
        d.closed = 0x1A;
        e.k.isAccount = true;
        vm.expectRevert(HashExitLib.GroupOwnerForm.selector);
        _groupExit(e, d, PAYOUT);
        (e.k.isAccount, e.k.payoutWord) = (false, 0x5AFE);
        vm.expectRevert(HashExitLib.GroupOwnerForm.selector);
        _groupExit(e, d, PAYOUT);
        e.k.payoutWord = 0;
        _groupExit(e, d, PAYOUT);
        _eq(token.balanceOf(PAYOUT), VALUE, "the well-formed door pays");
    }

    /// @dev A door that repeats member 0's key at position 1: member 0's one key signing at both positions is one
    ///      door key, refused; member 0 with member 2 is two distinct keys and pays.
    function test_group_repeated_door_key_counts_once() public {
        Group memory g = _group(218, 2, 3);
        g.members[1] = g.members[0];
        g.doorKeys[1] = g.doorKeys[0];
        g.rkG = _groupRoot(2, g.doorKeys);
        Exit memory e = _groupExitOf(g, 0x1C, 218, 0);
        _deposit(e);
        HashExitLib.GroupDoor memory d = _door(g, 0x1C);
        _open();
        _pathNow(e);
        _quorum(g, d, _members(0, 1), 0, 0, THIEF);
        vm.prank(THIEF);
        vm.expectRevert(
            abi.encodeWithSelector(HashExitLib.DuplicateDoorKey.selector, 1)
        );
        _groupExit(e, d, THIEF);
        _quorum(g, d, _members(0, 1, 2), 0, 0, THIEF);
        vm.expectRevert(
            abi.encodeWithSelector(HashExitLib.DuplicateDoorKey.selector, 1)
        );
        _groupExit(e, d, THIEF);
        require(
            pool.payoutBinding(g.rkG).payout == address(0),
            "nothing bound"
        );
        _quorum(g, d, _members(0, 2), 0, 0, PAYOUT);
        _groupExit(e, d, PAYOUT);
        _eq(token.balanceOf(THIEF), 0, "the repeated key took nothing");
        _eq(token.balanceOf(PAYOUT), VALUE, "two distinct keys pay");
    }

    /// @dev The group door checks the note's terms as the individual door does: a rule note, an unknown version or
    ///      type and a non-canonical core word are refused even under a valid quorum.
    function test_group_door_refuses_rule_and_unknown_notes() public {
        Group memory g = _group(219, 2, 3);
        Exit memory rule = _groupExitOf(g, 0x1D, 1, 0);
        rule.o.core[2] = 123;
        Exit memory version = _groupExitOf(g, 0x1D, 2, 0);
        version.o.core[0] = 2;
        Exit memory kind = _groupExitOf(g, 0x1D, 3, 0);
        kind.o.core[1] = 2;
        Exit memory plain = _groupExitOf(g, 0x1D, 4, 0);
        _deposit(rule);
        _deposit(version);
        _deposit(kind);
        _deposit(plain);
        HashExitLib.GroupDoor memory d = _door(g, 0x1D);
        _quorum(g, d, _members(0, 1), 0, 0, PAYOUT);
        _open();
        _pathNow(rule);
        _pathNow(version);
        _pathNow(kind);
        _pathNow(plain);
        vm.expectRevert(
            abi.encodeWithSelector(HashExitLib.RuleNoteRefused.selector, 123)
        );
        _groupExit(rule, d, PAYOUT);
        vm.expectRevert(
            abi.encodeWithSelector(
                HashExitLib.UnsupportedNoteVersion.selector,
                2
            )
        );
        _groupExit(version, d, PAYOUT);
        vm.expectRevert(
            abi.encodeWithSelector(HashExitLib.UnsupportedNoteType.selector, 2)
        );
        _groupExit(kind, d, PAYOUT);
        plain.o.core[5] = plain.o.core[5] + FR;
        vm.expectRevert(
            abi.encodeWithSelector(
                HashExitLib.NonCanonical.selector,
                plain.o.core[5]
            )
        );
        _groupExit(plain, d, PAYOUT);
        plain.o.core[5] = plain.o.core[5] - FR;
        _eq(token.balanceOf(PAYOUT), 0, "no refused note paid");
        _groupExit(plain, d, PAYOUT);
        _eq(token.balanceOf(PAYOUT), VALUE, "the plain note pays");
    }

    /// @dev Every group-door entry under one access record: a first exit with a signed fee, a later address on the
    ///      stored binding, an exit into a 40 percent room, a rebind by another quorum and the release of the rest to
    ///      the rebinding. No address from 0x01 to 0x11 is touched.
    function test_group_door_touches_no_precompile() public {
        Group memory g = _group(217, 2, 3);
        Exit memory e1 = _groupExitOf(g, 0x51, 1, 0);
        Exit memory e2 = _groupExitOf(g, 0x52, 2, 0);
        Exit memory e3 = _groupExitOf(g, 0x53, 3, 0);
        _deposit(e1);
        _deposit(e2);
        _deposit(e3);
        _pathNow(e1);
        _pathNow(e2);
        _pathNow(e3);
        _later(e2);
        HashExitLib.GroupDoor memory d1 = _door(g, 0x51);
        _quorum(g, d1, _members(0, 2), 0, 30, PAYOUT);
        HashExitLib.GroupDoor memory rebind = _door(g, 0);
        _quorum(g, rebind, _members(0, 1), 1, 0, PAYOUT2);
        HashExitLib.GroupDoor memory d2 = _door(g, 0x52);
        HashExitLib.GroupDoor memory d3 = _door(g, 0x53);
        uint256 nf3 = _nullifierOf(e3);

        vm.startStateDiffRecording();
        _open();
        vm.prank(RELAYER);
        _groupExit(e1, d1, PAYOUT);
        _groupExit(e2, d2, address(0));
        _room(0.4 ether);
        _groupExit(e3, d3, address(0));
        pool.bindGroupPayout(rebind, PAYOUT2);
        _room(type(uint128).max);
        pool.releaseClaim(nf3, g.rkG, address(0), asset, 0.6 ether);
        HashExitVm.AccountAccess[] memory acc = vm.stopAndReturnStateDiff();

        for (uint256 i; i < acc.length; ++i)
            require(
                uint160(acc[i].account) > 0x11 || acc[i].account == address(0),
                "precompile touched"
            );
        _eq(token.balanceOf(RELAYER), 0.003 ether, "the recording exit's fee");
        _eq(token.balanceOf(PAYOUT), 2.397 ether, "before the rebind");
        _eq(token.balanceOf(PAYOUT2), 0.6 ether, "released to the rebinding");
    }

    function _reportGroup(
        string memory label,
        Exit memory e,
        HashExitLib.GroupDoor memory d,
        address payout,
        uint256 execGas,
        uint256 ceiling
    ) internal view {
        bytes memory cd = abi.encodeCall(
            pool.hashExitGroup,
            (e.o, e.siblings, e.k, e.n, d, payout)
        );
        uint256 intrinsic = 21000;
        for (uint256 i; i < cd.length; ++i) intrinsic += cd[i] == 0 ? 4 : 16;
        GasLog.log(label);
        GasLog.log("  calldata bytes", cd.length);
        GasLog.log("  execution gas", execGas);
        GasLog.log("  21000 + calldata gas", intrinsic);
        GasLog.log("  transaction estimate", execGas + intrinsic);
        require(execGas + intrinsic <= ceiling, "gas above its ceiling");
    }

    /// @dev The group's first exit at `depth`, signed by members 0 to t - 1; with `later`, a second address of the
    ///      group then exits on the stored binding and the cached shared x, and that exit is the one reported.
    function _gasGroup(
        uint256 t,
        uint256 n,
        uint256 depth,
        bool later,
        uint256 ceiling,
        string memory label
    ) internal {
        _gasGroupOf(
            _group(300 + 100 * t + n, t, n),
            depth,
            later,
            ceiling,
            label
        );
    }

    function _gasGroupOf(
        Group memory g,
        uint256 depth,
        bool later,
        uint256 ceiling,
        string memory label
    ) internal {
        uint256 t = g.threshold;
        Exit memory e = _groupExitOf(
            g,
            0x61,
            depth,
            0xA5A5A5A5 >> (32 - depth)
        );
        Exit memory e2 = _groupExitOf(
            g,
            0x62,
            depth + 1,
            0xA5A5A5A4 >> (32 - depth)
        );
        _deepen(e, depth);
        _deepen(e2, depth);
        _later(e2);
        HashExitLib.GroupDoor memory d = _door(g, 0x61);
        _quorum(g, d, _firstMembers(t), 0, 0, PAYOUT);
        _open();
        uint256 gas = gasleft();
        _groupExit(e, d, PAYOUT);
        gas -= gasleft();
        if (!later) {
            _reportGroup(label, e, d, PAYOUT, gas, ceiling);
            return;
        }
        HashExitLib.GroupDoor memory d2 = _door(g, 0x62);
        gas = gasleft();
        _groupExit(e2, d2, address(0));
        gas -= gasleft();
        _reportGroup(label, e2, d2, address(0), gas, ceiling);
    }

    function test_gas_group_first_exit_2_of_3_depth20() public {
        _gasGroup(
            2,
            3,
            20,
            false,
            2_600_000,
            "group 2 of 3, first exit, depth 20"
        );
    }

    function test_gas_group_first_exit_2_of_3_depth32() public {
        _gasGroup(
            2,
            3,
            32,
            false,
            3_000_000,
            "group 2 of 3, first exit, depth 32"
        );
    }

    function test_gas_group_first_exit_3_of_5_depth32() public {
        _gasGroup(
            3,
            5,
            32,
            false,
            3_200_000,
            "group 3 of 5, first exit, depth 32"
        );
    }

    function test_gas_group_first_exit_5_of_9_depth32() public {
        _gasGroup(
            5,
            9,
            32,
            false,
            3_700_000,
            "group 5 of 9, first exit, depth 32"
        );
    }

    /// @dev The group's nullifier scalar with the most set bits, as the individual worst case: it bounds every group
    ///      first exit of a 2 of 3 group at depth 32.
    function test_gas_group_first_exit_2_of_3_worst_scalar_depth32() public {
        Group memory g = _group(323, 2, 3);
        g.w = W_WORST;
        (g.nkX, ) = _mulG(W_WORST);
        _gasGroupOf(
            g,
            32,
            false,
            3_450_000,
            "group 2 of 3, first exit, scalar with 253 set bits, depth 32"
        );
    }

    function test_gas_group_later_address_depth32() public {
        _gasGroup(
            2,
            3,
            32,
            true,
            1_410_000,
            "group, later address on the stored binding, depth 32"
        );
    }
}
