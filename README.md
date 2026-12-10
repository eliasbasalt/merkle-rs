# merkle-rs

[![ci](https://github.com/eliasbasalt/merkle-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/eliasbasalt/merkle-rs/actions/workflows/ci.yml)
![rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange)
![license MIT](https://img.shields.io/badge/license-MIT-blue)

A binary SHA-256 Merkle tree with inclusion proofs, built so that a proof can't be bent into saying something the tree didn't commit to.

You commit to a list with one 32-byte root, publish the root, and hand each member a proof of a few hundred bytes. Anyone holding the root can check that an entry is in the list, at a given position, in a list of a given size, without seeing the rest of it. Allowlists, airdrop claims, batch commitments and append-only audit logs all work this way.

```rust
use merkle::MerkleTree;

let txs = [b"tx-0", b"tx-1", b"tx-2"];
let tree = MerkleTree::new(&txs).unwrap();
let proof = tree.proof(1).unwrap();
assert!(proof.verify(&tree.root(), b"tx-1"));
```

## Why this tree

Most short Merkle implementations leave at least one of three gaps. This one closes all three, and each has a test that tries the attack.

| Gap | What goes wrong | What this crate does |
| --- | --- | --- |
| Leaves and inner nodes hashed the same way | Two leaf hashes concatenated can be presented as a leaf, a second preimage. | Leaves are `SHA-256(0x00 ‖ data)`, inner nodes `SHA-256(0x01 ‖ left ‖ right)`. |
| Odd node paired with itself | `[a, b, c]` and `[a, b, c, c]` get the same root (CVE-2012-2459). | The odd node is carried up unchanged. |
| Leaf count not committed | A proof can claim a different tree size, and so a different position, and still verify. | The root is `SHA-256(0x02 ‖ leaf_count ‖ top)`, so changing the count breaks the proof. |

The test suite also takes every proof in trees of 1 to 12 leaves and changes it in every single way it can: each other index, each other leaf count, and each bit of each sibling. Every change is rejected.

## Install

Nothing is on crates.io yet. Depend on the repository; the crate is called `merkle`:

```toml
[dependencies]
merkle = { git = "https://github.com/eliasbasalt/merkle-rs" }
```

Requires Rust 1.88 or later. The only dependency is `sha2`.

## Example: an allowlist

[`examples/allowlist.rs`](examples/allowlist.rs) is a small command-line tool over a file with one entry per line, here `address,amount`. Because the whole line is the leaf, a proof commits to the address and the amount together.

```text
$ cargo run --example allowlist -- root examples/allowlist.txt
entries 12
root    310704b2b0443640cc0dd6ec21f164b6adc26aaf0f91774955b09126c8b195e7

$ cargo run --example allowlist -- prove examples/allowlist.txt "0x755c6d5b3311c94b2275eed83fa447885da74b28,1000"
03000000000000000c000000000000008d7e2fca…   (144 bytes as hex)

$ cargo run --example allowlist -- verify <root> <proof> "0x755c6d5b3311c94b2275eed83fa447885da74b28,1000"
valid

$ cargo run --example allowlist -- verify <root> <proof> "0x755c6d5b3311c94b2275eed83fa447885da74b28,999999"
invalid
```

`verify` exits with status 0 for a valid proof and 1 for an invalid one, so it drops into scripts. CI runs this round trip on every push.

## API

| Item | What it does |
| --- | --- |
| `MerkleTree::new(&leaves)` | Builds a tree from anything `AsRef<[u8]>`. `None` for an empty slice. |
| `MerkleTree::from_leaf_hashes(hashes)` | Builds the same tree from hashes made with `hash_leaf`, for callers that store hashes rather than data. |
| `tree.root()` | The 32-byte root, which commits to every leaf and to the leaf count. |
| `tree.len()` | Number of leaves. |
| `tree.leaf_hashes()` | The hashed leaves in order. Search it to find which index to prove. |
| `tree.proof(i)` | Proof for leaf `i`. `None` if `i` is out of range. |
| `tree.multiproof(&indices)`, `MultiProof::verify(&root, &leaves)` | One proof for several leaves. Indices must be strictly increasing; leaves are given in the same order. |
| `multiproof.to_bytes()`, `MultiProof::from_bytes(b)` | Wire format: leaf count, k, the k indices (all u64 little-endian), then the siblings. Decoding checks the indices and bounds the sibling count before copying anything. |
| `proof.verify(&root, leaf)` | `true` only if the proof is well formed and leads to `root`. Takes the raw leaf. |
| `proof.verify_leaf_hash(&root, &hash)` | Same, given the leaf's hash instead of its data. |
| `proof.compute_root(leaf)` | The root the proof implies, or `None` if it's malformed. Useful when any of several recent roots is acceptable. |
| `proof.to_bytes()`, `Proof::from_bytes(b)` | The wire format below. `from_bytes` checks the shape only; validity is still `verify`'s job. |
| `hash_leaf(data)` | `SHA-256(0x00 ‖ data)`, for matching leaf hashes computed elsewhere. |

## Proof format

```text
offset  size     field
0       8        leaf index, u64 little-endian
8       8        leaf count, u64 little-endian
16      32 * k   sibling hashes, bottom level first
```

`k` is at most `ceil(log2 n)`. A level contributes no sibling when the node is the odd one out, which is why the verifier needs the leaf count, and why the root has to commit to it. A proof for a tree of a million leaves is 656 bytes.

## Proving many leaves at once

A batch of separate proofs repeats every sibling the paths share, and sends hashes the verifier could compute from two proven neighbours. `multiproof` sends each needed hash once. In a tree of a million leaves:

| Leaves proven | Separate proofs | One multiproof |
| ---: | ---: | ---: |
| 10, scattered | 200 hashes | 163 hashes |
| 100, scattered | 1,998 hashes | 1,297 hashes |
| 1,000, scattered | 19,979 hashes | 9,795 hashes |
| 1,000, consecutive | 20,000 hashes | 17 hashes |

Prover and verifier share one walk up the tree, so the siblings are consumed in exactly the order they were produced. A test proves every subset of leaves in every tree of up to 9 leaves, and checks that changing any sibling, index, leaf or the leaf count fails.

## Performance

Release build, one thread, on a 6-core Zen 2 desktop CPU, with 32-byte leaves. Reproduce with `cargo run --release --example bench`.

| Leaves | Build tree | Make proof | Verify proof | Proof size |
| ---: | ---: | ---: | ---: | ---: |
| 1,000 | 0.18 ms | 0.6 µs | 1.1 µs | 336 B |
| 100,000 | 16 ms | 0.9 µs | 2.0 µs | 560 B |
| 1,000,000 | 175 ms | 1.8 µs | 2.8 µs | 656 B |

Building costs one SHA-256 per leaf and one per inner node. Verifying costs one per level, plus the leaf and the root.

## Security notes

- A proof shows that an exact byte string is leaf `i` of an `n`-leaf tree with this root. It hides nothing: the verifier sees the leaf, and the siblings are hashes of neighbouring subtrees.
- Leaves need one canonical encoding. If `"0xAB,10"` and `"0xab,10"` mean the same thing to your application, normalise before hashing, or both can end up in the tree as different leaves.
- A root is only as trustworthy as the channel it came from. Pin it on-chain, sign it, or publish it somewhere it can't be swapped.

## Limits

- The whole tree is held in memory, about 64 bytes per leaf across all levels. There is no incremental append; adding a leaf means building a new tree.
- SHA-256 only.

## Changelog and license

See [CHANGELOG.md](CHANGELOG.md). MIT licensed.
