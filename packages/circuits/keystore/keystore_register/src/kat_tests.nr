// Golden vector shared with wallets keystore.test.ts and evm-contracts Keystore.test.ts.
use ecdh::Point;
use keystore_lib::{EMPTY_ROOT, KS_DEPTH};
use poseidon::poseidon2::Poseidon2;

global SLOT: Field = 777;
global ACC_SECRET: Field = 0x0a11ce5ec2e7;
global NK_HASH: Field = 0x0b0b5eed;

fn zero_path() -> [Field; KS_DEPTH] {
    let mut z = [0; KS_DEPTH];
    let mut cur = 0;
    for i in 0..KS_DEPTH {
        z[i] = cur;
        cur = Poseidon2::hash([cur, cur, i as Field], 3);
    }
    z
}

// 789 * BASE8, the shared owner KAT key.
fn owner() -> Point {
    Point {
        x: 0x158b1d9682257c0832785c20b002c360b7f84f59f253e667659cf90c1455f764,
        y: 0x132a0f65758b4775374cfc0a98d7f8a186e1cad626e4e4cd37b73532d7e50101,
    }
}

// 791 * BASE8.
fn guardian() -> Point {
    Point {
        x: 0x089bf48fe52726f2389cf855e97300e1361249428a3cda95ad7c6c2cab11a38c,
        y: 0x25572d88765af49b5d546bca6f6a35ecac04365a4408711b288584d243b45337,
    }
}

#[test]
fn kat_register_into_the_empty_tree() {
    let (old_root, new_root, leaf, spend, recovery) = super::main(
        SLOT,
        zero_path(),
        ACC_SECRET,
        NK_HASH,
        owner(),
        true,
        guardian(),
    );
    assert(old_root == EMPTY_ROOT);
    assert(new_root == ROOT_AFTER);
    assert(leaf == LEAF);
    assert(spend == 0x2f738d7f5582f03719efd7fc4eece25ef15d1e3a14ca88bfd85e030609fb315b);
    assert(recovery == 0x2fecd1ace380e1cc83409d9f392c4bcf9941f654d22ea124c4d86b7579be67bd);
}

global ROOT_AFTER: Field = 0x2736fbe84bc14e50d78e04e56261f8e0d930a5e92f1bca8ca816a406372c2223;
global LEAF: Field = 0x0c58da1d8a3418ff17ddc4fd5fe874c706c41dc93b8e986ba5029cf2273280c3;

// A taken slot cannot be registered again, even with the very same leaf: its honest path proves the root with
// leaf 0 there, which is not the tree's root, so the contract's old_root == current check rejects it.
#[test]
fn kat_second_registration_of_a_taken_slot_proves_a_stale_root() {
    let (old_root, new_root, _, _, _) = super::main(
        SLOT,
        zero_path(),
        ACC_SECRET,
        NK_HASH,
        owner(),
        true,
        guardian(),
    );
    assert(new_root == ROOT_AFTER);
    assert(old_root != ROOT_AFTER);
}

// The empty neighbour of a taken slot proves exactly the current root.
#[test]
fn kat_neighbour_slot_registration_proves_the_current_root() {
    let mut path = zero_path();
    path[0] = LEAF;
    let (old_root, new_root, _, _, _) =
        super::main(SLOT - 1, path, 0x5eed, NK_HASH, owner(), false, guardian());
    assert(old_root == ROOT_AFTER);
    assert(new_root != ROOT_AFTER);
}
