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

## Install

Nothing is on crates.io yet, so depend on the repo. The crate is called `merkle`:

```toml
[dependencies]
merkle = { git = "https://github.com/eliasbasalt/merkle-rs" }
```

## API

- `MerkleTree::new(&leaves)` takes anything that is `AsRef<[u8]>` and hashes it. It returns `None` for an empty slice, since there is no sensible root for zero leaves.
- `tree.root()` is the 32-byte root and `tree.len()` the number of leaves.
- `tree.proof(i)` returns the proof for leaf `i`, or `None` if `i` is out of range.
- `proof.verify(&root, leaf)` takes the raw leaf bytes, not its hash, and returns `true` only if every sibling is used exactly once and the result matches `root`. A wrong index, a wrong leaf count, extra siblings or missing siblings all fail.
- `hash_leaf(data)` is exposed so callers can match leaf hashes computed elsewhere: `SHA-256(0x00 || data)`.

## Shape of a proof

For leaf `i` in a tree of `n` leaves, the verifier walks up from the leaf. At each level, an odd index takes its sibling on the left. An even index takes one on the right only if that sibling exists, which is why the verifier needs `n`. In a 5-leaf tree, leaf 4 has no sibling on the first two levels, so its proof holds a single hash.

A proof has at most `ceil(log2 n)` siblings, so 20 hashes (640 bytes) cover a million leaves.

## Limits

- The whole tree stays in memory: about 64 bytes per leaf across all levels. There is no incremental append. Adding a leaf means building a new tree.
- One leaf per proof. Proving many leaves at once repeats the shared upper siblings.
- SHA-256 only, through the `sha2` crate. No other dependencies.

MIT licensed.
