//! A binary Merkle tree over SHA-256 with inclusion proofs.
//!
//! Leaves and inner nodes are hashed with different prefixes (0x00 and 0x01), so a leaf can
//! never be passed off as an inner node. When a level has an odd number of nodes, the last one
//! is carried up unchanged instead of being paired with itself. Duplicating it would give
//! `[a, b, c]` and `[a, b, c, c]` the same root.
//!
//! The root also commits to the number of leaves. A proof carries its leaf count, and the
//! verifier walks the tree shape that count implies, so the count has to be bound to the root.
//! Otherwise a proof for leaf 2 of 3 can be rewritten as a proof for leaf 1 of 2 and still verify.

// Runs the README's code blocks as doctests, so the example there can't drift from the API.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

use sha2::{Digest, Sha256};

pub type Hash = [u8; 32];

const LEAF_PREFIX: u8 = 0x00;
const NODE_PREFIX: u8 = 0x01;
const ROOT_PREFIX: u8 = 0x02;

pub fn hash_leaf(data: &[u8]) -> Hash {
    Sha256::new().chain_update([LEAF_PREFIX]).chain_update(data).finalize().into()
}

fn hash_root(top: &Hash, leaf_count: usize) -> Hash {
    Sha256::new()
        .chain_update([ROOT_PREFIX])
        .chain_update((leaf_count as u64).to_le_bytes())
        .chain_update(top)
        .finalize()
        .into()
}

fn hash_node(left: &Hash, right: &Hash) -> Hash {
    Sha256::new()
        .chain_update([NODE_PREFIX])
        .chain_update(left)
        .chain_update(right)
        .finalize()
        .into()
}

#[derive(Debug, Clone)]
pub struct MerkleTree {
    // levels[0] holds the leaf hashes, the last level holds only the root.
    levels: Vec<Vec<Hash>>,
}

impl MerkleTree {
    /// Returns `None` for an empty set of leaves, which has no meaningful root.
    pub fn new<T: AsRef<[u8]>>(leaves: &[T]) -> Option<MerkleTree> {
        MerkleTree::from_leaf_hashes(leaves.iter().map(|l| hash_leaf(l.as_ref())).collect())
    }

    /// Builds the tree from leaf hashes that were already computed with [`hash_leaf`], for
    /// callers that store leaf hashes rather than leaf data. Passing raw data hashes here
    /// instead skips the leaf prefix and gives a different root.
    pub fn from_leaf_hashes(leaf_hashes: Vec<Hash>) -> Option<MerkleTree> {
        if leaf_hashes.is_empty() {
            return None;
        }
        let mut levels = vec![leaf_hashes];
        while levels.last().unwrap().len() > 1 {
            let next = levels
                .last()
                .unwrap()
                .chunks(2)
                .map(|pair| match pair {
                    [l, r] => hash_node(l, r),
                    [last] => *last,
                    _ => unreachable!(),
                })
                .collect();
            levels.push(next);
        }
        Some(MerkleTree { levels })
    }

    pub fn root(&self) -> Hash {
        hash_root(&self.levels.last().unwrap()[0], self.len())
    }

    /// The leaf hashes in order, as computed by [`hash_leaf`]. Useful for finding a leaf's index
    /// before asking for its proof, or for storing the hashes to rebuild the tree later.
    pub fn leaf_hashes(&self) -> &[Hash] {
        &self.levels[0]
    }

    pub fn len(&self) -> usize {
        self.levels[0].len()
    }

    pub fn is_empty(&self) -> bool {
        false
    }

    /// Appends a leaf and rehashes only the right edge of the tree: one hash per level, instead of
    /// rebuilding from scratch. The root changes, since it commits to the leaf count.
    pub fn push(&mut self, leaf: &[u8]) {
        self.levels[0].push(hash_leaf(leaf));
        let mut level = 1;
        while self.levels[level - 1].len() > 1 {
            let below = &self.levels[level - 1];
            let parent = (below.len() - 1) / 2;
            let hash = match below.get(2 * parent + 1) {
                Some(right) => hash_node(&below[2 * parent], right),
                None => below[2 * parent],
            };
            if level == self.levels.len() {
                self.levels.push(Vec::new());
            }
            let above = &mut self.levels[level];
            if parent < above.len() {
                above[parent] = hash;
            } else {
                above.push(hash);
            }
            level += 1;
        }
    }

    pub fn proof(&self, index: usize) -> Option<Proof> {
        if index >= self.len() {
            return None;
        }
        let mut siblings = Vec::new();
        let mut idx = index;
        for level in &self.levels[..self.levels.len() - 1] {
            let sibling = idx ^ 1;
            if sibling < level.len() {
                siblings.push(level[sibling]);
            }
            idx /= 2;
        }
        Some(Proof { index, leaf_count: self.len(), siblings })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    pub index: usize,
    pub leaf_count: usize,
    pub siblings: Vec<Hash>,
}

impl Proof {
    /// Encodes the proof as `index || leaf_count || siblings`, with both counts as u64
    /// little-endian and each sibling as its 32 raw bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + 32 * self.siblings.len());
        out.extend_from_slice(&(self.index as u64).to_le_bytes());
        out.extend_from_slice(&(self.leaf_count as u64).to_le_bytes());
        for s in &self.siblings {
            out.extend_from_slice(s);
        }
        out
    }

    /// Inverse of [`Proof::to_bytes`]. `None` if the length is not 16 plus a multiple of 32,
    /// or a count doesn't fit in `usize`.
    pub fn from_bytes(bytes: &[u8]) -> Option<Proof> {
        let (header, rest) = bytes.split_at_checked(16)?;
        let (siblings, tail) = rest.as_chunks::<32>();
        if !tail.is_empty() {
            return None;
        }
        let index = u64::from_le_bytes(header[..8].try_into().unwrap()).try_into().ok()?;
        let leaf_count = u64::from_le_bytes(header[8..].try_into().unwrap()).try_into().ok()?;
        Some(Proof { index, leaf_count, siblings: siblings.to_vec() })
    }

    pub fn verify(&self, root: &Hash, leaf: &[u8]) -> bool {
        self.compute_root(leaf).is_some_and(|r| &r == root)
    }

    /// Same as [`Proof::verify`], for a leaf hash already computed with [`hash_leaf`].
    pub fn verify_leaf_hash(&self, root: &Hash, leaf_hash: &Hash) -> bool {
        self.root_from_leaf_hash(leaf_hash).is_some_and(|r| &r == root)
    }

    /// The root this proof implies for `leaf`, for checking against a set of accepted roots
    /// instead of a single one. `None` if the proof is malformed: an index past the leaf count,
    /// or too few or too many siblings for the tree's shape.
    pub fn compute_root(&self, leaf: &[u8]) -> Option<Hash> {
        self.root_from_leaf_hash(&hash_leaf(leaf))
    }

    fn root_from_leaf_hash(&self, leaf_hash: &Hash) -> Option<Hash> {
        if self.index >= self.leaf_count {
            return None;
        }
        let mut hash = *leaf_hash;
        let mut siblings = self.siblings.iter();
        let mut idx = self.index;
        let mut width = self.leaf_count;
        while width > 1 {
            if idx % 2 == 1 {
                hash = hash_node(siblings.next()?, &hash);
            } else if idx + 1 < width {
                hash = hash_node(&hash, siblings.next()?);
            }
            idx /= 2;
            width = width.div_ceil(2);
        }
        siblings.next().is_none().then(|| hash_root(&hash, self.leaf_count))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(n: usize) -> Vec<Vec<u8>> {
        (0..n).map(|i| format!("tx-{i}").into_bytes()).collect()
    }

    #[test]
    fn empty_has_no_tree() {
        assert!(MerkleTree::new::<Vec<u8>>(&[]).is_none());
    }

    #[test]
    fn single_leaf_root_is_its_hash() {
        let tree = MerkleTree::new(&[b"only"]).unwrap();
        assert_eq!(tree.root(), hash_root(&hash_leaf(b"only"), 1));
        assert!(tree.proof(0).unwrap().siblings.is_empty());
    }

    #[test]
    fn two_leaves() {
        let tree = MerkleTree::new(&[b"a", b"b"]).unwrap();
        assert_eq!(tree.root(), hash_root(&hash_node(&hash_leaf(b"a"), &hash_leaf(b"b")), 2));
    }

    #[test]
    fn every_proof_verifies() {
        for n in 1..=33 {
            let data = leaves(n);
            let tree = MerkleTree::new(&data).unwrap();
            let root = tree.root();
            for (i, leaf) in data.iter().enumerate() {
                let proof = tree.proof(i).unwrap();
                assert!(proof.verify(&root, leaf), "n = {n}, i = {i}");
            }
            assert!(tree.proof(n).is_none());
        }
    }

    #[test]
    fn rejects_wrong_leaf_index_or_root() {
        let data = leaves(7);
        let tree = MerkleTree::new(&data).unwrap();
        let root = tree.root();
        let proof = tree.proof(2).unwrap();

        assert!(!proof.verify(&root, b"tx-3"));
        assert!(!Proof { index: 3, ..proof.clone() }.verify(&root, &data[2]));
        assert!(!Proof { index: 7, ..proof.clone() }.verify(&root, &data[2]));
        assert!(!proof.verify(&[0; 32], &data[2]));
    }

    #[test]
    fn rejects_any_single_change_to_a_proof() {
        for n in 1..=12 {
            let data = leaves(n);
            let tree = MerkleTree::new(&data).unwrap();
            let root = tree.root();
            for (i, leaf) in data.iter().enumerate() {
                let proof = tree.proof(i).unwrap();
                for index in (0..2 * n).filter(|&j| j != i) {
                    let tampered = Proof { index, ..proof.clone() };
                    assert!(!tampered.verify(&root, leaf), "n={n} i={i} index={index}");
                }
                for leaf_count in (1..2 * n).filter(|&c| c != n) {
                    let tampered = Proof { leaf_count, ..proof.clone() };
                    assert!(!tampered.verify(&root, leaf), "n={n} i={i} count={leaf_count}");
                }
                for s in 0..proof.siblings.len() {
                    for bit in 0..256 {
                        let mut tampered = proof.clone();
                        tampered.siblings[s][bit / 8] ^= 1 << (bit % 8);
                        assert!(!tampered.verify(&root, leaf), "n={n} i={i} sibling={s} bit={bit}");
                    }
                }
            }
        }
    }

    #[test]
    fn compute_root_matches_tree_and_rejects_malformed() {
        let data = leaves(9);
        let tree = MerkleTree::new(&data).unwrap();
        for (i, leaf) in data.iter().enumerate() {
            assert_eq!(tree.proof(i).unwrap().compute_root(leaf), Some(tree.root()));
        }
        let proof = tree.proof(8).unwrap();
        assert_eq!(Proof { index: 9, ..proof.clone() }.compute_root(&data[8]), None);
        assert_eq!(Proof { siblings: vec![], ..proof.clone() }.compute_root(&data[8]), None);
        let mut extra = proof.clone();
        extra.siblings.push([0; 32]);
        assert_eq!(extra.compute_root(&data[8]), None);
    }

    #[test]
    fn verify_leaf_hash_matches_verify() {
        let data = leaves(6);
        let tree = MerkleTree::new(&data).unwrap();
        let root = tree.root();
        for (i, leaf) in data.iter().enumerate() {
            let proof = tree.proof(i).unwrap();
            assert!(proof.verify_leaf_hash(&root, &hash_leaf(leaf)));
            assert!(!proof.verify_leaf_hash(&root, &hash_leaf(b"other")));
        }
    }

    #[test]
    fn proof_bytes_round_trip() {
        let data = leaves(13);
        let tree = MerkleTree::new(&data).unwrap();
        for (i, leaf) in data.iter().enumerate() {
            let proof = tree.proof(i).unwrap();
            let bytes = proof.to_bytes();
            assert_eq!(bytes.len(), 16 + 32 * proof.siblings.len());
            let decoded = Proof::from_bytes(&bytes).unwrap();
            assert_eq!(decoded, proof);
            assert!(decoded.verify(&tree.root(), leaf));
        }
    }

    #[test]
    fn from_leaf_hashes_matches_new() {
        for n in 1..=17 {
            let data = leaves(n);
            let hashed = data.iter().map(|l| hash_leaf(l)).collect();
            let from_hashes = MerkleTree::from_leaf_hashes(hashed).unwrap();
            assert_eq!(from_hashes.root(), MerkleTree::new(&data).unwrap().root(), "n = {n}");
        }
        assert!(MerkleTree::from_leaf_hashes(vec![]).is_none());
    }

    #[test]
    fn leaf_hashes_find_a_leafs_proof() {
        let data = leaves(7);
        let tree = MerkleTree::new(&data).unwrap();
        assert_eq!(tree.leaf_hashes().len(), 7);
        let target = hash_leaf(b"tx-5");
        let index = tree.leaf_hashes().iter().position(|h| *h == target).unwrap();
        assert_eq!(index, 5);
        assert!(tree.proof(index).unwrap().verify(&tree.root(), b"tx-5"));
    }

    #[test]
    fn proof_bytes_reject_bad_lengths() {
        let bytes = MerkleTree::new(&leaves(5)).unwrap().proof(2).unwrap().to_bytes();
        assert!(Proof::from_bytes(&bytes[..15]).is_none());
        assert!(Proof::from_bytes(&bytes[..bytes.len() - 1]).is_none());
        assert!(Proof::from_bytes(&[bytes.as_slice(), &[0]].concat()).is_none());
    }

    #[test]
    fn push_matches_a_rebuilt_tree() {
        let data = leaves(40);
        let mut tree = MerkleTree::new(&data[..1]).unwrap();
        for n in 2..=data.len() {
            tree.push(&data[n - 1]);
            let rebuilt = MerkleTree::new(&data[..n]).unwrap();
            assert_eq!(tree.root(), rebuilt.root(), "n = {n}");
            assert_eq!(tree.levels, rebuilt.levels, "n = {n}");
            for (i, leaf) in data[..n].iter().enumerate() {
                assert!(tree.proof(i).unwrap().verify(&tree.root(), leaf));
            }
        }
    }

    #[test]
    fn rejects_extra_or_missing_siblings() {
        let data = leaves(5);
        let tree = MerkleTree::new(&data).unwrap();
        let root = tree.root();
        let mut proof = tree.proof(4).unwrap();

        proof.siblings.push([7; 32]);
        assert!(!proof.verify(&root, &data[4]));
        proof.siblings.clear();
        assert!(!proof.verify(&root, &data[4]));
    }

    #[test]
    fn odd_level_is_not_padded_by_duplication() {
        let three = MerkleTree::new(&[b"a", b"b", b"c"]).unwrap();
        let four = MerkleTree::new(&[b"a", b"b", b"c", b"c"]).unwrap();
        assert_ne!(three.root(), four.root());
    }

    #[test]
    fn leaf_cannot_pose_as_inner_node() {
        let tree = MerkleTree::new(&[b"a", b"b"]).unwrap();
        let mut forged = Vec::new();
        forged.extend_from_slice(&hash_leaf(b"a"));
        forged.extend_from_slice(&hash_leaf(b"b"));
        assert_ne!(hash_leaf(&forged), tree.root());
    }

    #[test]
    fn proof_cannot_claim_a_smaller_tree() {
        let tree = MerkleTree::new(&[b"a", b"b", b"c"]).unwrap();
        let forged = Proof { index: 1, leaf_count: 2, siblings: vec![tree.levels[1][0]] };
        assert!(!forged.verify(&tree.root(), b"c"));
    }
}
