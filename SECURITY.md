# Security

## Reporting a problem

Please report anything that could let a proof verify when it shouldn't, or crash a verifier, through GitHub's private vulnerability reporting: the **Report a vulnerability** button on the [Security tab](https://github.com/eliasbasalt/merkle-rs/security). That keeps the details private until a fix is out. Ordinary bugs can go in the issue tracker.

## What the crate claims

A proof verifies against a root only if the leaf bytes are exactly leaf `i` of an `n`-leaf tree with that root, for the `i` and `n` in the proof. In particular:

- A leaf can't be presented as an inner node, or the reverse. Leaves, inner nodes and the root use different hash prefixes.
- `[a, b, c]` and `[a, b, c, c]` have different roots. Odd nodes are carried up, not duplicated.
- A proof can't claim a different leaf count or position. The root commits to the leaf count.
- Proofs with too many or too few siblings, or bytes that can't be a proof, are rejected.

Each of these has a test that tries the attack.

## What it doesn't claim

- **Privacy.** A proof reveals the leaf and the hashes of neighbouring subtrees.
- **Canonical leaves.** Two byte strings that mean the same thing to your application are different leaves here. Normalise before hashing.
- **Root authenticity.** The crate checks a proof against the root you give it. Where that root comes from is up to you.
- **Constant time.** Verification time depends on the proof's shape. Roots and proofs are public, so this isn't expected to matter.
