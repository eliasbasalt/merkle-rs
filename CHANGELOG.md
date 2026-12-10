# Changelog

## Unreleased

### Fixed

- The allowlist example rejects a file with a repeated entry. Each copy got its own leaf and its own valid proof, which would let a member claim twice.
- The allowlist example normalises entries (lowercase, no spaces) before hashing, so the duplicate check can't be dodged by changing the case of an address.

## 0.2.0

### Breaking

- The root now commits to the leaf count: `SHA-256(0x02 ‖ leaf_count as u64 LE ‖ top)`. Without it, a valid proof could be rewritten to claim a different tree size and still verify. Every root changes, so trees built with 0.1.0 have to be rebuilt.

### Added

- `Proof::to_bytes` and `Proof::from_bytes`, a fixed wire format for proofs.
- `Proof::compute_root`, for checking one proof against several accepted roots.
- `Proof::verify_leaf_hash`, for callers that hold the leaf hash rather than the data.
- `MerkleTree::from_leaf_hashes` and `MerkleTree::leaf_hashes`.
- `examples/allowlist.rs`, a command-line allowlist tool, and `examples/bench.rs`.
- A test that changes every field and every sibling bit of every proof in small trees and checks that each change is rejected.
- The README example runs as a doctest.
- CI: build, test, clippy with warnings denied, and the allowlist round trip.

## 0.1.0

- Binary SHA-256 tree with domain-separated leaves and inner nodes, odd nodes carried up rather than duplicated, and inclusion proofs.
