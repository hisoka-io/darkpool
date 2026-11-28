// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {DarkPool} from "../../contracts/DarkPool.sol";
import {MockERC20} from "../../contracts/mocks/MockERC20.sol";
import {StubVerifier} from "../../contracts/mocks/StubVerifier.sol";
import {Poseidon2} from "../../contracts/Poseidon/Poseidon2.sol";
import {Field} from "../../contracts/Poseidon/Field.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

uint256 constant FR = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
uint256 constant BASE8_X = 5299619240641551281634865583518297030282874472190772894086521144482721001553;
uint256 constant BASE8_Y = 16950150798460657717958625567821834550301663161624707787222815936182638968203;

interface Vm {
    struct Log {
        bytes32[] topics;
        bytes data;
        address emitter;
    }

    function recordLogs() external;

    function getRecordedLogs() external returns (Log[] memory);
}

/// @dev A toy note format: only the soundness shape matters (a leaf opens to an owner, asset and value; a
///      nullifier is bound to the owner's secret and the leaf), not the hash.
library NoteModel {
    function owner(uint256 secret) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode("owner", secret)));
    }

    function leaf(
        uint256 owner_,
        address asset,
        uint256 value,
        uint256 salt
    ) internal pure returns (bytes32) {
        return
            bytes32(
                (uint256(
                    keccak256(abi.encode("note", owner_, asset, value, salt))
                ) % (FR - 1)) + 1
            );
    }

    function nullifier(
        uint256 secret,
        bytes32 leaf_
    ) internal pure returns (bytes32) {
        return
            bytes32(
                (uint256(keccak256(abi.encode("nf", secret, leaf_))) %
                    (FR - 1)) + 1
            );
    }

    function h3(
        bytes32 l,
        bytes32 r,
        uint256 level
    ) internal pure returns (bytes32) {
        return
            Field.toBytes32(
                Poseidon2.hash_3(
                    Field.toField(l),
                    Field.toField(r),
                    Field.toField(level)
                )
            );
    }

    /// @dev The lean walk MerkleTreeLib builds: a left node with no right sibling moves up unhashed.
    function rootFromPath(
        bytes32 leaf_,
        uint256 index,
        bytes32[] memory sib
    ) internal pure returns (bytes32 node) {
        node = leaf_;
        for (uint256 level = 0; level < sib.length; level++) {
            if (index & 1 == 1) node = h3(sib[level], node, level);
            else if (sib[level] != bytes32(0))
                node = h3(node, sib[level], level);
            index >>= 1;
        }
        if (index != 0) return bytes32(0);
    }
}

/// @dev A SOUND circuit pair for one version: deposit mints exactly the public value; withdraw opens a leaf under
///      the public root, owned by the prover, with the change conserving value. Everything else is refused.
contract SoundModelVerifier {
    struct WithdrawWitness {
        uint256 secret;
        uint256 value;
        uint256 salt;
        uint256 index;
        bytes32[] siblings;
        uint256 changeSalt;
    }

    function verify(
        bytes calldata proof,
        bytes32[] calldata pi
    ) external pure returns (bool) {
        if (pi.length == 13) {
            if (proof.length != 64) return false;
            (uint256 secret, uint256 salt) = abi.decode(
                proof,
                (uint256, uint256)
            );
            return
                pi[2] ==
                NoteModel.leaf(
                    NoteModel.owner(secret),
                    address(uint160(uint256(pi[5]))),
                    uint256(pi[4]),
                    salt
                );
        }
        if (pi.length == 17) {
            if (proof.length < 32) return false;
            WithdrawWitness memory w = abi.decode(proof, (WithdrawWitness));
            address asset = address(uint160(uint256(pi[7])));
            uint256 own = NoteModel.owner(w.secret);
            bytes32 lf = NoteModel.leaf(own, asset, w.value, w.salt);
            if (NoteModel.rootFromPath(lf, w.index, w.siblings) != pi[6])
                return false;
            if (pi[5] != NoteModel.nullifier(w.secret, lf)) return false;
            uint256 out = uint256(pi[0]);
            if (out > w.value) return false;
            return
                pi[8] ==
                NoteModel.leaf(own, asset, w.value - out, w.changeSalt);
        }
        return false;
    }
}

contract RejectAllVerifier {
    function verify(
        bytes calldata,
        bytes32[] calldata
    ) external pure returns (bool) {
        return false;
    }
}

/// @dev The one tree, rebuilt from the pool's own LeafInserted logs, so every path the handler proves with is the
///      path the pool's roots commit to.
contract TreeMirror {
    bytes32[] internal leaves;

    function push(bytes32 leaf_) external {
        leaves.push(leaf_);
    }

    function size() external view returns (uint256) {
        return leaves.length;
    }

    function path(
        uint256 index
    ) external view returns (bytes32[] memory sib, bytes32 root) {
        bytes32[] memory nodes = leaves;
        uint256 n = nodes.length;
        bytes32[] memory tmp = new bytes32[](33);
        uint256 depth;
        uint256 i = index;
        while (n > 1) {
            uint256 s = i ^ 1;
            tmp[depth] = s < n ? nodes[s] : bytes32(0);
            uint256 m = (n + 1) / 2;
            for (uint256 j = 0; j < m; j++) {
                nodes[j] = 2 * j + 1 < n
                    ? NoteModel.h3(nodes[2 * j], nodes[2 * j + 1], depth)
                    : nodes[2 * j];
            }
            n = m;
            i >>= 1;
            depth++;
        }
        root = nodes[0];
        sib = new bytes32[](depth);
        for (uint256 k = 0; k < depth; k++) sib[k] = tmp[k];
    }
}

/**
 * @dev Version 1 is SOUND (model verifier). Version 2 shares the one tree, nullifier set and memo map, and its
 *      verifier accepts anything. Honest users live in version 1; the attacker owns version 2 and may do anything
 *      there: mint version-1-format leaves through it, spend any version-1 nullifier it sees in the mempool,
 *      claim any open memo, migrate version-2 value into version 1 with a sound version-1 deposit, and spend any
 *      version-1 note it can open. Property: the attacker never takes out more than it paid in, every honest
 *      exit succeeds, and the tokens equal the sum of the two ledgers.
 */
contract TurnstileHandler {
    Vm internal constant vm =
        Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    bytes32 internal constant LEAF_INSERTED =
        keccak256("LeafInserted(uint256,bytes32,bytes32)");
    uint32 internal constant V1 = 1;
    uint32 internal constant V2 = 2;
    uint256 internal constant CIRCUIT_DEPOSIT = 0;
    uint256 internal constant CIRCUIT_WITHDRAW = 1;
    uint256 internal constant CIRCUIT_TRANSFER = 2;
    uint256 internal constant CIRCUIT_PUBLIC_CLAIM = 5;
    uint256 internal constant ATK_SECRET = 0xBAD;
    address internal constant ATTACKER = address(0xBAD0);
    address internal constant HONEST = address(0xA11CE0);

    DarkPool public immutable pool;
    MockERC20 public immutable token;
    TreeMirror public immutable mirror;
    uint256 internal seed;

    struct Note {
        uint256 secret;
        uint256 value;
        uint256 salt;
        uint256 index;
        bool spent;
    }

    Note[] internal honest;
    Note[] internal counterfeit;
    Note[] internal attackerV1;
    bytes32[] internal openV1Memos;

    uint256 public honestFailures;
    uint256 public honestOpenMemoValue;
    uint256 public attackerIn;
    uint256 public attackerOut;
    uint256 public counterfeitMinted;
    uint256 public counterfeitSpendRejected;
    uint256 public frontRuns;
    uint256 public honestWithdrawOk;
    uint256 public migrateIntoV1Ok;
    uint256 public fakeRootMigrations;

    constructor(DarkPool pool_, MockERC20 token_, TreeMirror mirror_) {
        pool = pool_;
        token = token_;
        mirror = mirror_;
        token.approve(address(pool), type(uint256).max);
    }

    function _next() internal returns (uint256) {
        return ++seed;
    }

    function _filled(uint256 n) internal returns (bytes32[] memory pi) {
        pi = new bytes32[](n);
        for (uint256 i = 0; i < n; i++) {
            pi[i] = bytes32(
                (uint256(keccak256(abi.encode("pi", _next(), i))) % (FR - 1)) +
                    1
            );
        }
    }

    function _depositInputs(
        uint256 value,
        bytes32 leaf_
    ) internal returns (bytes32[] memory pi) {
        pi = _filled(13);
        pi[0] = bytes32(BASE8_X);
        pi[1] = bytes32(BASE8_Y);
        pi[2] = leaf_;
        pi[4] = bytes32(value);
        pi[5] = bytes32(uint256(uint160(address(token))));
    }

    function _withdrawInputs(
        uint256 value,
        address rcpt,
        uint256 intent,
        bytes32 nf,
        bytes32 root,
        bytes32 change
    ) internal returns (bytes32[] memory pi) {
        pi = _filled(17);
        pi[0] = bytes32(value);
        pi[1] = bytes32(uint256(uint160(rcpt)));
        pi[2] = bytes32(intent);
        pi[3] = bytes32(BASE8_X);
        pi[4] = bytes32(BASE8_Y);
        pi[5] = nf;
        pi[6] = root;
        pi[7] = bytes32(uint256(uint160(address(token))));
        pi[8] = change;
    }

    /// @dev Appends every leaf the last pool call inserted, in order. Returns the index of the first one.
    function _sync() internal returns (uint256 first) {
        first = mirror.size();
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i = 0; i < logs.length; i++) {
            if (
                logs[i].emitter == address(pool) &&
                logs[i].topics.length == 2 &&
                logs[i].topics[0] == LEAF_INSERTED
            ) {
                (bytes32 leaf_, ) = abi.decode(
                    logs[i].data,
                    (bytes32, bytes32)
                );
                mirror.push(leaf_);
            }
        }
    }

    function _soundSpend(
        Note memory n,
        uint256 out,
        address rcpt,
        uint256 intent
    ) internal returns (bytes memory proof, bytes32[] memory pi) {
        (bytes32[] memory sib, bytes32 root) = mirror.path(n.index);
        uint256 own = NoteModel.owner(n.secret);
        bytes32 leaf_ = NoteModel.leaf(own, address(token), n.value, n.salt);
        bytes32 change = NoteModel.leaf(
            own,
            address(token),
            n.value - out,
            n.salt + 1
        );
        proof = abi.encode(
            SoundModelVerifier.WithdrawWitness(
                n.secret,
                n.value,
                n.salt,
                n.index,
                sib,
                n.salt + 1
            )
        );
        pi = _withdrawInputs(
            out,
            rcpt,
            intent,
            NoteModel.nullifier(n.secret, leaf_),
            root,
            change
        );
    }

    function honestDeposit(uint256 value, uint256 secret) external {
        value = 1 + (value % 1e24);
        secret = 1 + (secret % type(uint128).max);
        uint256 salt = _next() * 1000;
        bytes32 leaf_ = NoteModel.leaf(
            NoteModel.owner(secret),
            address(token),
            value,
            salt
        );
        token.mint(address(this), value);
        vm.recordLogs();
        pool.deposit(abi.encode(secret, salt), _depositInputs(value, leaf_));
        honest.push(Note(secret, value, salt, _sync(), false));
    }

    /// @dev Must always succeed: the holder owns the note and version 1 is sound.
    function honestWithdraw(uint256 ns, uint256 amountSeed) external {
        if (honest.length == 0) return;
        uint256 k = ns % honest.length;
        Note memory n = honest[k];
        if (n.spent) return;
        uint256 out = amountSeed % (n.value + 1);
        (bytes memory proof, bytes32[] memory pi) = _soundSpend(
            n,
            out,
            HONEST,
            0
        );
        vm.recordLogs();
        try pool.withdraw(proof, pi) {
            honest[k].spent = true;
            honestWithdrawOk++;
            honest.push(
                Note(n.secret, n.value - out, n.salt + 1, _sync(), false)
            );
        } catch {
            vm.getRecordedLogs();
            honestFailures++;
        }
    }

    /// @dev Escrow for a version-1 holder, posted to version 1; the attacker then tries to claim it through v2.
    function honestPostMemo(uint256 value) external {
        value = 1 + (value % 1e21);
        token.mint(address(this), value);
        uint256 salt = _next();
        vm.recordLogs();
        pool.publicTransfer(BASE8_X, BASE8_Y, address(token), value, 0, salt);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        openV1Memos.push(logs[logs.length - 1].topics[1]);
        honestOpenMemoValue += value;
    }

    function attackerDeposit(
        uint256 value,
        uint256 fakeValue,
        bool fake
    ) external {
        value = 1 + (value % 1e18);
        token.mint(address(this), value);
        uint256 salt = _next() * 1000;
        bytes32 leaf_ = fake
            ? NoteModel.leaf(
                NoteModel.owner(ATK_SECRET),
                address(token),
                1 + (fakeValue % 1e25),
                salt
            )
            : bytes32(_next());
        vm.recordLogs();
        pool.submit(V2, CIRCUIT_DEPOSIT, "", _depositInputs(value, leaf_));
        attackerIn += value;
        uint256 idx = _sync();
        if (fake) {
            counterfeit.push(
                Note(ATK_SECRET, 1 + (fakeValue % 1e25), salt, idx, false)
            );
            counterfeitMinted++;
        }
    }

    /// @dev Version 2's transfer inserts two attacker-chosen leaves; the change slot carries a counterfeit.
    function attackerCirculate(uint256 fakeValue) external {
        uint256 salt = _next() * 1000;
        uint256 fv = 1 + (fakeValue % 1e25);
        bytes32[] memory pi = _filled(24);
        pi[0] = bytes32(BASE8_X);
        pi[1] = bytes32(BASE8_Y);
        pi[3] = pool.getCurrentRoot();
        pi[15] = NoteModel.leaf(
            NoteModel.owner(ATK_SECRET),
            address(token),
            fv,
            salt
        );
        vm.recordLogs();
        try pool.submit(V2, CIRCUIT_TRANSFER, "", pi) {
            uint256 first = _sync();
            counterfeit.push(Note(ATK_SECRET, fv, salt, first + 1, false));
            counterfeitMinted++;
        } catch {
            vm.getRecordedLogs();
        }
    }

    function attackerWithdraw(uint256 valueSeed) external {
        uint256 value = valueSeed % (token.balanceOf(address(pool)) * 2 + 1);
        bytes32[] memory pi = _withdrawInputs(
            value,
            ATTACKER,
            0,
            bytes32(_next()),
            pool.getCurrentRoot(),
            bytes32(_next())
        );
        vm.recordLogs();
        try pool.submit(V2, CIRCUIT_WITHDRAW, "", pi) {
            attackerOut += value;
            _sync();
        } catch {
            vm.getRecordedLogs();
        }
    }

    /// @dev Spend a counterfeit version-1-format leaf through the SOUND version-1 withdraw, with a genuine path.
    function attackerSpendCounterfeit(uint256 cs, uint256 amountSeed) external {
        if (counterfeit.length == 0) return;
        uint256 k = cs % counterfeit.length;
        Note memory n = counterfeit[k];
        if (n.spent) return;
        uint256 out = amountSeed % (n.value + 1);
        (bytes memory proof, bytes32[] memory pi) = _soundSpend(
            n,
            out,
            ATTACKER,
            0
        );
        vm.recordLogs();
        try pool.withdraw(proof, pi) {
            counterfeit[k].spent = true;
            attackerOut += out;
            counterfeit.push(
                Note(n.secret, n.value - out, n.salt + 1, _sync(), false)
            );
        } catch {
            vm.getRecordedLogs();
            counterfeitSpendRejected++;
        }
    }

    /// @dev Burn an honest version-1 nullifier seen in the mempool through version 2's transfer.
    function attackerFrontRun(uint256 ns) external {
        if (honest.length == 0) return;
        Note memory n = honest[ns % honest.length];
        if (n.spent) return;
        bytes32 leaf_ = NoteModel.leaf(
            NoteModel.owner(n.secret),
            address(token),
            n.value,
            n.salt
        );
        bytes32[] memory pi = _filled(24);
        pi[0] = bytes32(BASE8_X);
        pi[1] = bytes32(BASE8_Y);
        pi[2] = NoteModel.nullifier(n.secret, leaf_);
        pi[3] = pool.getCurrentRoot();
        vm.recordLogs();
        try pool.submit(V2, CIRCUIT_TRANSFER, "", pi) {
            frontRuns++;
            _sync();
        } catch {
            vm.getRecordedLogs();
        }
    }

    /// @dev Claim an open version-1 memo with version 2's claim circuit.
    function attackerClaimV1Memo(uint256 ms) external {
        if (openV1Memos.length == 0) return;
        bytes32[] memory pi = _filled(13);
        pi[0] = openV1Memos[ms % openV1Memos.length];
        pi[1] = bytes32(BASE8_X);
        pi[2] = bytes32(BASE8_Y);
        pi[3] = bytes32(block.timestamp);
        vm.recordLogs();
        try pool.submit(V2, CIRCUIT_PUBLIC_CLAIM, "", pi) {
            _sync();
        } catch {
            vm.getRecordedLogs();
        }
    }

    /// @dev Paired migration out of the broken version into version 1: any v2 withdraw, a sound v1 deposit.
    function attackerMigrateIntoV1(uint256 valueSeed) external {
        uint256 value = 1 +
            (valueSeed % (pool.poolValue(V2, address(token)) * 2 + 1));
        uint256 salt = _next() * 1000;
        bytes32 l1 = NoteModel.leaf(
            NoteModel.owner(ATK_SECRET),
            address(token),
            value,
            salt
        );
        bytes32[] memory wpi = _withdrawInputs(
            value,
            address(pool),
            pool.migrationIntent(V1, l1),
            bytes32(_next()),
            pool.getCurrentRoot(),
            bytes32(_next())
        );
        bytes32[] memory dpi = _depositInputs(value, l1);
        vm.recordLogs();
        try
            pool.migratePaired(
                V2,
                CIRCUIT_WITHDRAW,
                "",
                wpi,
                V1,
                abi.encode(ATK_SECRET, salt),
                dpi
            )
        {
            uint256 first = _sync();
            attackerV1.push(Note(ATK_SECRET, value, salt, first + 1, false));
            migrateIntoV1Ok++;
        } catch {
            vm.getRecordedLogs();
        }
    }

    /// @dev A sound version-1 withdraw of a note that exists only in a one-leaf tree the attacker built offline,
    ///      paired into version 2: the known-root check is all that keeps version 1's ledger from paying it.
    function attackerMigrateFakeRoot(uint256 valueSeed) external {
        uint256 value = 1 +
            (valueSeed % (pool.poolValue(V1, address(token)) + 1));
        uint256 salt = _next() * 1000;
        uint256 own = NoteModel.owner(ATK_SECRET);
        bytes32 fake = NoteModel.leaf(own, address(token), value, salt);
        bytes32 l2 = bytes32(_next());
        bytes memory proof = abi.encode(
            SoundModelVerifier.WithdrawWitness(
                ATK_SECRET,
                value,
                salt,
                0,
                new bytes32[](0),
                salt + 1
            )
        );
        bytes32[] memory wpi = _withdrawInputs(
            value,
            address(pool),
            pool.migrationIntent(V2, l2),
            NoteModel.nullifier(ATK_SECRET, fake),
            fake,
            NoteModel.leaf(own, address(token), 0, salt + 1)
        );
        vm.recordLogs();
        try
            pool.migratePaired(
                V1,
                CIRCUIT_WITHDRAW,
                proof,
                wpi,
                V2,
                "",
                _depositInputs(value, l2)
            )
        {
            fakeRootMigrations++;
            _sync();
        } catch {
            vm.getRecordedLogs();
        }
    }

    function attackerWithdrawOwnV1(uint256 ns) external {
        if (attackerV1.length == 0) return;
        uint256 k = ns % attackerV1.length;
        Note memory n = attackerV1[k];
        if (n.spent) return;
        (bytes memory proof, bytes32[] memory pi) = _soundSpend(
            n,
            n.value,
            ATTACKER,
            0
        );
        vm.recordLogs();
        try pool.withdraw(proof, pi) {
            attackerV1[k].spent = true;
            attackerOut += n.value;
            _sync();
        } catch {
            vm.getRecordedLogs();
        }
    }

    function openV1MemoCount() external view returns (uint256) {
        return openV1Memos.length;
    }

    function openV1Memo(uint256 i) external view returns (bytes32) {
        return openV1Memos[i];
    }

    function honestUnspent() public view returns (uint256 sum) {
        for (uint256 i = 0; i < honest.length; i++)
            if (!honest[i].spent) sum += honest[i].value;
    }
}

contract VersionTurnstileInvariant {
    TurnstileHandler internal handler;
    DarkPool internal pool;
    MockERC20 internal token;

    function setUp() public {
        token = new MockERC20("A", "A", 18);
        SoundModelVerifier sound = new SoundModelVerifier();
        address reject = address(new RejectAllVerifier());
        DarkPool.InitParams memory p = DarkPool.InitParams({
            depositVerifier: address(sound),
            withdrawVerifier: address(sound),
            transferVerifier: reject,
            joinVerifier: reject,
            splitVerifier: reject,
            publicClaimVerifier: reject,
            withdrawMultisigVerifier: reject,
            transferMultisigVerifier: reject,
            splitMultisigVerifier: reject,
            joinMultisigVerifier: reject,
            compliancePkX: BASE8_X,
            compliancePkY: BASE8_Y,
            initialAdminDelay: 0,
            initialAdmin: address(this),
            pauser: address(this),
            upgrader: address(this)
        });
        address impl = address(new DarkPool());
        TreeMirror mirror = new TreeMirror();
        Vm(address(uint160(uint256(keccak256("hevm cheat code")))))
            .recordLogs();
        pool = DarkPool(
            address(
                new ERC1967Proxy(impl, abi.encodeCall(DarkPool.initialize, (p)))
            )
        );
        Vm.Log[] memory logs = Vm(
            address(uint160(uint256(keccak256("hevm cheat code"))))
        ).getRecordedLogs();
        for (uint256 i = 0; i < logs.length; i++) {
            if (
                logs[i].topics.length == 2 &&
                logs[i].topics[0] ==
                keccak256("LeafInserted(uint256,bytes32,bytes32)")
            ) {
                (bytes32 genesis, ) = abi.decode(
                    logs[i].data,
                    (bytes32, bytes32)
                );
                mirror.push(genesis);
            }
        }
        address stub = address(new StubVerifier());
        address[10] memory broken;
        for (uint256 i = 0; i < 10; i++) broken[i] = stub;
        pool.registerVersion(2, broken);
        handler = new TurnstileHandler(pool, token, mirror);
    }

    /// @dev The tokens expose a permissionless mint(); confining the fuzzer to the handler keeps the ledger
    ///      reconciliation meaningful.
    function targetContracts() public view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(handler);
    }

    /// The broken version's owner never extracts value it did not pay in: version 1 value is out of its reach.
    /// forge-config: default.invariant.runs = 512
    /// forge-config: default.invariant.depth = 64
    function invariant_brokenVersionNeverProfits() public view {
        require(
            handler.attackerOut() <= handler.attackerIn(),
            "broken version extracted value it never paid in"
        );
        require(
            handler.fakeRootMigrations() == 0,
            "a version-1 note under an unknown root migrated out"
        );
    }

    /// Every honest version-1 note and open version-1 memo stays covered by version 1's own ledger, and every
    /// honest exit succeeded (no counterfeit drained it, no front-run nullifier froze it).
    /// forge-config: default.invariant.runs = 512
    /// forge-config: default.invariant.depth = 64
    function invariant_honestVersion1CoveredAndExits() public view {
        require(
            pool.poolValue(1, address(token)) >=
                handler.honestUnspent() + handler.honestOpenMemoValue(),
            "version 1 ledger below honest holdings"
        );
        require(
            handler.honestFailures() == 0,
            "an honest version-1 exit failed"
        );
        uint256 n = handler.openV1MemoCount();
        for (uint256 i = 0; i < n; i++) {
            require(
                !pool.isPublicMemoSpent(handler.openV1Memo(i)),
                "another version claimed a version-1 memo"
            );
        }
    }

    function afterInvariant() external view {
        _log("honest withdraws ok", handler.honestWithdrawOk());
        _log("honest failures", handler.honestFailures());
        _log("counterfeit minted", handler.counterfeitMinted());
        _log("counterfeit spends rejected", handler.counterfeitSpendRejected());
        _log("front-run nullifiers burned in v2", handler.frontRuns());
        _log("migrations v2 to v1 ok", handler.migrateIntoV1Ok());
        _log("fake-root migrations ok", handler.fakeRootMigrations());
        _log("open v1 memos", handler.openV1MemoCount());
    }

    function _log(string memory key, uint256 value) internal view {
        (bool ok, ) = address(0x000000000000000000636F6e736F6c652e6c6f67)
            .staticcall(
                abi.encodeWithSignature("log(string,uint256)", key, value)
            );
        require(ok, "console");
    }

    /// The turnstile is exact: the pool holds precisely the sum of the version ledgers.
    /// forge-config: default.invariant.runs = 512
    /// forge-config: default.invariant.depth = 64
    function invariant_tokensEqualLedgers() public view {
        require(
            token.balanceOf(address(pool)) ==
                pool.poolValue(1, address(token)) +
                    pool.poolValue(2, address(token)),
            "pool tokens differ from the sum of version ledgers"
        );
    }
}
