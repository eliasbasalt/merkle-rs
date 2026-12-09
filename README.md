# merkle-rs

[![ci](https://github.com/eliasbasalt/merkle-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/eliasbasalt/merkle-rs/actions/workflows/ci.yml)

A binary SHA-256 Merkle tree with inclusion proofs.

Two choices that differ from the naive version:

- Leaves are hashed with a `0x00` prefix and inner nodes with `0x01`. Without that, the concatenation of two leaf hashes can be presented as a leaf, which is the classic second-preimage trick.
- An odd node at the end of a level is carried up as is. Bitcoin-style trees pair it with itself, which gives `[a, b, c]` and `[a, b, c, c]` the same root (CVE-2012-2459).

```rust
use merkle::MerkleTree;

let txs = [b"tx-0", b"tx-1", b"tx-2"];
let tree = MerkleTree::new(&txs).unwrap();
let proof = tree.proof(1).unwrap();
assert!(proof.verify(&tree.root(), b"tx-1"));
```

A proof carries the leaf index and the leaf count, because the verifier needs both to know which levels had no sibling.

MIT licensed.
