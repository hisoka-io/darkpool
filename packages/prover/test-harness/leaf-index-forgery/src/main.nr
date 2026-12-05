// leaf-index forgery (TEST-ONLY; not a production circuit). A spend's leaf_index feeds the nullifier as a full
// Field while the Merkle fold reads only its low 32 bits. If the fold did not bind the index to those bits, k and
// 2^32 + k would open the same leaf under one root with two nullifiers: a repeatable double spend. `main` is the
// production fold with that one binding removed (check-ablation.sh pins the difference); the tests show the
// production fold and spend refuse the forged index while the ablated fold accepts it.
use poseidon::poseidon2::Poseidon2;
use shared::{keys, TREE_DEPTH};

mod tests;

// The production fold (shared lib.nr lean_imt_inclusion_proof) with the path bits read from a hint of the low 32
// bits of leaf_index instead of a decomposition the compiler recomposes against it.
pub fn inclusion_without_index_binding<let MAX_DEPTH: u32>(
    leaf: Field,
    leaf_index: Field,
    siblings: [Field; MAX_DEPTH],
) -> Field {
    // Safety: this is the ablation under test; nothing binds the hint to leaf_index.
    let path_bits: [bool; MAX_DEPTH] = unsafe { low_bits_hint(leaf_index) };
    let mut current = leaf;

    for i in 0..MAX_DEPTH {
        let sibling = siblings[i];
        if sibling != 0 {
            let path_bit = path_bits[i] as Field;
            let left = current + path_bit * (sibling - current);
            let right = current + sibling - left;

            current = Poseidon2::hash([left, right, i as Field], 3);
        } else {
            assert(!path_bits[i], "non-canonical leaf index: right child at empty level");
        }
    }
    current
}

unconstrained fn low_bits_hint<let N: u32>(x: Field) -> [bool; N] {
    let mut v = x as u64;
    let mut bits = [false; N];
    for i in 0..N {
        bits[i] = (v & 1) == 1;
        v = v >> 1;
    }
    bits
}

// The ablated spend core: one leaf, its index and path, the spender's shared key and psi; returns (root, nullifier).
fn main(
    leaf: Field,
    leaf_index: Field,
    path: [Field; TREE_DEPTH],
    shared_x: Field,
    psi: Field,
) -> pub (Field, Field) {
    let root = inclusion_without_index_binding(leaf, leaf_index, path);
    (root, keys::nullifier_from_shared(shared_x, psi, leaf_index))
}
