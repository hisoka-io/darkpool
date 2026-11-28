// Golden vectors shared with wallets keystore.test.ts and evm-contracts Keystore.test.ts: the registered leaf of
// keystore_register's KAT, a SCHEDULE signed by the spend key 789, then a RECOVER signed by the recovery key 791.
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
global ROOT_RECOVERED: Field = 0x1c7cd3b3f2e1e8c3b92dfaf7bb1125716f500e358d172fe9063e043b867ef843;
global LEAF_SCHEDULED: Field = 0x23069fcad54dfbae61d6ee554b9e85c1c0b80cf1828d7db5bab40410e64ddae7;
global LEAF_RECOVERED: Field = 0x10080cfee748bd77682fa4ca47a3869ddba6740a25e413e4d46223f88f495538;
global ETA: u64 = 1795172800;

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
            x: 0x042ce255c8dd15177b5b18791282ae46f77172429883a6e2cda52685dcac18a1,
            y: 0x1d464c48e5169179c4ca9ecae8ca060f9e6f1732358bfa2ac2496827f8e404d8,
        }, 0x041a9a5a94778b08705fc4dfff2b9d9a821f5d227de277b253f131fdbf26781e,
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
                ROOT_SCHEDULED, ROOT_RECOVERED, LEAF_RECOVERED, 3, FRESH_COMMIT, RECOVERY_COMMIT, 0,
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
