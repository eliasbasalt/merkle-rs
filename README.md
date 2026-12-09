# merkle-rs

[![ci](https://github.com/eliasbasalt/merkle-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/eliasbasalt/merkle-rs/actions/workflows/ci.yml)

A binary SHA-256 Merkle tree with inclusion proofs.

Three choices that differ from the naive version:

- Leaves are hashed with a `0x00` prefix and inner nodes with `0x01`. Without that, the concatenation of two leaf hashes can be presented as a leaf, which is the classic second-preimage trick.
- An odd node at the end of a level is carried up as is. Bitcoin-style trees pair it with itself, which gives `[a, b, c]` and `[a, b, c, c]` the same root (CVE-2012-2459).
- The root is `SHA-256(0x02 || leaf_count as u64 LE || top)`. The verifier rebuilds the tree's shape from the leaf count in the proof, so that count has to be committed to. Without it, a proof for leaf 2 of `[a, b, c]` can be rewritten to claim leaf 1 of a two-leaf tree and still verify.

```rust
use merkle::MerkleTree;

let txs = [b"tx-0", b"tx-1", b"tx-2"];
let tree = MerkleTree::new(&txs).unwrap();
let proof = tree.proof(1).unwrap();
assert!(proof.verify(&tree.root(), b"tx-1"));
```

A proof carries the leaf index and the leaf count, because the verifier needs both to know which levels had no sibling. The root binds the count, so neither can be changed without breaking the proof.

`proof.compute_root(leaf)` returns the root a proof implies, or `None` if the proof doesn't fit the tree shape. Use it when a leaf may belong to any of several recent roots: compute once and look the result up, instead of calling `verify` against each root.

`proof.verify_leaf_hash(&root, &leaf_hash)` does the same check when you only hold the leaf's hash, as computed by `hash_leaf`.

If you store leaf hashes rather than leaf data, `MerkleTree::from_leaf_hashes(hashes)` builds the same tree without the data. The hashes must come from `hash_leaf`, which adds the `0x00` prefix; a plain SHA-256 of the data gives a different root.

`tree.leaf_hashes()` returns the hashed leaves in order. Search it to find which index to prove when you know a leaf but not its position.

`Proof::to_bytes` writes a proof as the index and leaf count (u64, little-endian) followed by the sibling hashes, so a proof for a tree of n leaves is at most 16 + 32 * ceil(log2 n) bytes. `Proof::from_bytes` reads it back and returns `None` for a length that can't be a proof. It only checks the shape. Whether the proof is valid is still up to `verify`.

MIT licensed.
