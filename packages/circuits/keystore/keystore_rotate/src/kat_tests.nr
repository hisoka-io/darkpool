// Golden vectors shared with wallets keystore.test.ts (evm-contracts KeystoreRealProof.test.ts pins the registered
// root): the registered leaf of keystore_register's KAT, a SCHEDULE signed by the spend key 789, a RECOVER signed by the recovery key 791 (which
// replaces the pending key and waits the delay), then a CANCEL of that recovery signed by the spend key 789.
use ecdh::Point;
use keystore_lib::{KS_DEPTH, Leaf};
use poseidon::poseidon2::Poseidon2;

global CHAIN: Field = 31337;
global SLOT: Field = 777;
global NOW: u64 = 1795000000;
global ACCOUNT: Field = 0x2c6fd1b3c01751369f21253e311d095c662e2d57559d42e59e9ce5cfb4024e77;
global NK_HASH: Field = 0x0b0b5eed;
global OWNER_COMMIT: Field = 0x2f738d7f5582f03719efd7fc4eece25ef15d1e3a14ca88bfd85e030609fb315b;
global RECOVERY_COMMIT: Field = 0x2fecd1ace380e1cc83409d9f392c4bcf9941f654d22ea124c4d86b7579be67bd;
global NEXT_COMMIT: Field = 0x29f2974b28f8318678b2e5476b3cabb9c3b1269c25a21e872790db5bc8c091d1;
global FRESH_COMMIT: Field = 0x207116c37c0c0371ac18cba28cbc47a0e689750b5b9e063ac132db7d263c7bdd;
global ROOT_REGISTERED: Field = 0x2736fbe84bc14e50d78e04e56261f8e0d930a5e92f1bca8ca816a406372c2223;
global ROOT_SCHEDULED: Field = 0x24554d8404ac88480e319771d1c5afbb59b8bcba2bf6057e6c900773af85126e;
global ROOT_RECOVERED: Field = 0x174af7f31bdc5fc542fb109c130b9b0f7a724ec6e4b8e1fb65cffaac84c8237d;
global ROOT_CANCELLED: Field = 0x1998c5e931b5e072e2024f2d41a953c4bb4c27412ed279060a068d1f0e433071;
global LEAF_SCHEDULED: Field = 0x23069fcad54dfbae61d6ee554b9e85c1c0b80cf1828d7db5bab40410e64ddae7;
global LEAF_RECOVERED: Field = 0x2cae7fdd107b4d3e6ab4a4825f8619132f2ca0a416699aaa2b0bbdaf501c9c00;
global LEAF_CANCELLED: Field = 0x1f1afa7d2c18d78b2472566157ce987eb6582ebb2d8d963d0656d7937984dc92;
global ETA: u64 = 1795172800;
global RECOVERY_ETA: u64 = 1795172860;

fn zero_path() -> [Field; KS_DEPTH] {
    let mut z = [0; KS_DEPTH];
    let mut cur = 0;
    for i in 0..KS_DEPTH {
        z[i] = cur;
        cur = Poseidon2::hash([cur, cur, i as Field], 3);
    }
    z
}

fn registered() -> Leaf {
    Leaf {
        account_id: ACCOUNT,
        nk_hash: NK_HASH,
        version: 1,
        spend_commit: OWNER_COMMIT,
        recovery_commit: RECOVERY_COMMIT,
        pending_commit: 0,
        pending_eta: 0,
    }
}

fn scheduled() -> Leaf {
    Leaf {
        account_id: ACCOUNT,
        nk_hash: NK_HASH,
        version: 2,
        spend_commit: OWNER_COMMIT,
        recovery_commit: RECOVERY_COMMIT,
        pending_commit: NEXT_COMMIT,
        pending_eta: ETA,
    }
}

fn owner() -> Point {
    Point {
        x: 0x158b1d9682257c0832785c20b002c360b7f84f59f253e667659cf90c1455f764,
        y: 0x132a0f65758b4775374cfc0a98d7f8a186e1cad626e4e4cd37b73532d7e50101,
    }
}

fn guardian() -> Point {
    Point {
        x: 0x089bf48fe52726f2389cf855e97300e1361249428a3cda95ad7c6c2cab11a38c,
        y: 0x25572d88765af49b5d546bca6f6a35ecac04365a4408711b288584d243b45337,
    }
}

fn schedule_sig() -> (Point, Field) {
    (
        Point {
            x: 0x0ecb25d6f1cb4eb689c6df0fe449837a5e82b0d9bbeeee4d2cdf0823e79dc218,
            y: 0x243d6513d7d812c2744736a13516acb8dcfc161eba391cad1a462769d4a2df80,
        }, 0x00cb6e7e445f5844f6553b9e55e37101264cb785fd866a5697b0cd15aaeea4ea,
    )
}

fn recover_sig() -> (Point, Field) {
    (
        Point {
            x: 0x238b7426158de58448bd0ed2e742b0068b975d5be50ee14986e3fda6a9a669c7,
            y: 0x13d6b67b251448088102f253a9baef560b78e2e60422c736a71fadb4734f357d,
        }, 0x0374ee3136c1b498ab2ae3b337550d30af3a612a5e0282ee3bbe41619c4173cb,
    )
}

fn cancel_sig() -> (Point, Field) {
    (
        Point {
            x: 0x25428ad22a984f31211c9623f2e92b50fa5966c54f91ace39f0f72016121c701,
            y: 0x1aac29b2f35c293ecd8721e3c5fe1ff659d7bbf3978ef93e6a2abc9ac81a18bd,
        }, 0x0006f84046ba265498481021095855c98ec28ce08e01a438c156b3c733891d5e,
    )
}

#[test]
fn kat_schedule_by_the_spend_key() {
    let (r, z) = schedule_sig();
    let out = super::main(
        CHAIN,
        SLOT,
        NOW,
        0,
        zero_path(),
        registered(),
        owner(),
        r,
        z,
        NEXT_COMMIT,
    );
    assert(
        out
            == (
                ROOT_REGISTERED, ROOT_SCHEDULED, LEAF_SCHEDULED, 2, OWNER_COMMIT, RECOVERY_COMMIT,
                NEXT_COMMIT, ETA,
            ),
    );
}

#[test]
fn kat_recover_by_the_recovery_key() {
    let (r, z) = recover_sig();
    let out = super::main(
        CHAIN,
        SLOT,
        NOW + 60,
        1,
        zero_path(),
        scheduled(),
        guardian(),
        r,
        z,
        FRESH_COMMIT,
    );
    assert(
        out
            == (
                ROOT_SCHEDULED, ROOT_RECOVERED, LEAF_RECOVERED, 3, OWNER_COMMIT, RECOVERY_COMMIT,
                FRESH_COMMIT, RECOVERY_ETA,
            ),
    );
}

#[test]
fn kat_cancel_of_the_recovery_by_the_spend_key() {
    let (r, z) = cancel_sig();
    let recovered = Leaf {
        account_id: ACCOUNT,
        nk_hash: NK_HASH,
        version: 3,
        spend_commit: OWNER_COMMIT,
        recovery_commit: RECOVERY_COMMIT,
        pending_commit: FRESH_COMMIT,
        pending_eta: RECOVERY_ETA,
    };
    let out = super::main(
        CHAIN,
        SLOT,
        NOW + 120,
        2,
        zero_path(),
        recovered,
        owner(),
        r,
        z,
        0,
    );
    assert(
        out
            == (
                ROOT_RECOVERED, ROOT_CANCELLED, LEAF_CANCELLED, 4, OWNER_COMMIT, RECOVERY_COMMIT, 0,
                0,
            ),
    );
}

#[test(should_fail_with = "FROST signature invalid")]
fn kat_schedule_signature_does_not_authorise_another_chain() {
    let (r, z) = schedule_sig();
    let _ = super::main(
        1,
        SLOT,
        NOW,
        0,
        zero_path(),
        registered(),
        owner(),
        r,
        z,
        NEXT_COMMIT,
    );
}

#[test(should_fail_with = "FROST signature invalid")]
fn kat_schedule_signature_does_not_authorise_another_time() {
    let (r, z) = schedule_sig();
    let _ = super::main(
        CHAIN,
        SLOT,
        NOW + 1,
        0,
        zero_path(),
        registered(),
        owner(),
        r,
        z,
        NEXT_COMMIT,
    );
}
