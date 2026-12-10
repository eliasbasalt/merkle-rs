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

/// A proof for several leaves at once. Siblings shared between the leaves' paths are sent once,
/// and nodes the verifier can compute from two proven leaves aren't sent at all, so proving k
/// leaves costs fewer hashes than k separate proofs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiProof {
    /// Leaf indices, strictly increasing.
    pub indices: Vec<usize>,
    pub leaf_count: usize,
    /// The hashes the verifier can't compute, in the order the walk asks for them.
    pub siblings: Vec<Hash>,
}

impl MerkleTree {
    /// A proof for every leaf in `indices`. `None` if the list is empty, not strictly increasing,
    /// or has an index out of range.
    pub fn multiproof(&self, indices: &[usize]) -> Option<MultiProof> {
        if !valid_indices(indices, self.len()) {
            return None;
        }
        let nodes = indices.iter().map(|&i| (i, self.levels[0][i])).collect();
        let mut siblings = Vec::new();
        walk(self.len(), nodes, |level, i| {
            let hash = self.levels[level][i];
            siblings.push(hash);
            Some(hash)
        })?;
        Some(MultiProof { indices: indices.to_vec(), leaf_count: self.len(), siblings })
    }
}

impl MultiProof {
    /// Encodes the proof as `leaf_count || k || index_1 .. index_k || siblings`, every count and
    /// index a u64 little-endian, every sibling its 32 raw bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + 8 * self.indices.len() + 32 * self.siblings.len());
        out.extend_from_slice(&(self.leaf_count as u64).to_le_bytes());
        out.extend_from_slice(&(self.indices.len() as u64).to_le_bytes());
        for &i in &self.indices {
            out.extend_from_slice(&(i as u64).to_le_bytes());
        }
        for s in &self.siblings {
            out.extend_from_slice(s);
        }
        out
    }

    /// Inverse of [`MultiProof::to_bytes`]. `None` if the bytes don't have that layout, the
    /// indices aren't strictly increasing and below the leaf count, or there are more siblings
    /// than k separate proofs would need. Everything is checked before anything is copied.
    pub fn from_bytes(bytes: &[u8]) -> Option<MultiProof> {
        let (header, rest) = bytes.split_at_checked(16)?;
        let leaf_count: usize = u64::from_le_bytes(header[..8].try_into().unwrap()).try_into().ok()?;
        let k: usize = u64::from_le_bytes(header[8..].try_into().unwrap()).try_into().ok()?;
        let (index_bytes, sibling_bytes) = rest.split_at_checked(k.checked_mul(8)?)?;
        let (siblings, tail) = sibling_bytes.as_chunks::<32>();
        let levels = (usize::BITS - leaf_count.saturating_sub(1).leading_zeros()) as usize;
        if !tail.is_empty() || siblings.len() > k.saturating_mul(levels) {
            return None;
        }
        let indices = index_bytes
            .as_chunks::<8>()
            .0
            .iter()
            .map(|b| usize::try_from(u64::from_le_bytes(*b)).ok())
            .collect::<Option<Vec<_>>>()?;
        if !valid_indices(&indices, leaf_count) {
            return None;
        }
        Some(MultiProof { indices, leaf_count, siblings: siblings.to_vec() })
    }

    /// `true` only if `leaves`, given in the same order as `indices`, are exactly those leaves of
    /// the tree with this root, and every sibling is used exactly once.
    pub fn verify<T: AsRef<[u8]>>(&self, root: &Hash, leaves: &[T]) -> bool {
        if leaves.len() != self.indices.len() || !valid_indices(&self.indices, self.leaf_count) {
            return false;
        }
        let nodes = self.indices.iter().zip(leaves).map(|(&i, l)| (i, hash_leaf(l.as_ref()))).collect();
        let mut siblings = self.siblings.iter();
        let top = walk(self.leaf_count, nodes, |_, _| siblings.next().copied());
        siblings.next().is_none() && top.is_some_and(|t| &hash_root(&t, self.leaf_count) == root)
    }
}

fn valid_indices(indices: &[usize], leaf_count: usize) -> bool {
    !indices.is_empty()
        && indices.windows(2).all(|w| w[0] < w[1])
        && indices.last().is_some_and(|&i| i < leaf_count)
}

/// Climbs from a sorted set of known nodes to the top of the tree, combining known pairs and
/// asking `sibling(level, index)` for each node it can't compute. Prover and verifier share it,
/// so siblings are consumed in the order they were produced.
fn walk(
    leaf_count: usize,
    mut nodes: Vec<(usize, Hash)>,
    mut sibling: impl FnMut(usize, usize) -> Option<Hash>,
) -> Option<Hash> {
    let mut width = leaf_count;
    let mut level = 0;
    while width > 1 {
        let mut next = Vec::with_capacity(nodes.len());
        let mut k = 0;
        while k < nodes.len() {
            let (i, hash) = nodes[k];
            if i % 2 == 1 {
                next.push((i / 2, hash_node(&sibling(level, i - 1)?, &hash)));
            } else if i + 1 == width {
                next.push((i / 2, hash));
            } else if nodes.get(k + 1).is_some_and(|&(j, _)| j == i + 1) {
                next.push((i / 2, hash_node(&hash, &nodes[k + 1].1)));
                k += 1;
            } else {
                next.push((i / 2, hash_node(&hash, &sibling(level, i + 1)?)));
            }
            k += 1;
        }
        nodes = next;
        width = width.div_ceil(2);
        level += 1;
    }
    Some(nodes[0].1)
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
    fn multiproof_verifies_every_subset() {
        for n in 1..=9 {
            let data = leaves(n);
            let tree = MerkleTree::new(&data).unwrap();
            let root = tree.root();
            for mask in 1u32..(1 << n) {
                let indices: Vec<usize> = (0..n).filter(|&i| mask & (1 << i) != 0).collect();
                let picked: Vec<&Vec<u8>> = indices.iter().map(|&i| &data[i]).collect();
                let proof = tree.multiproof(&indices).unwrap();
                assert!(proof.verify(&root, &picked), "n = {n}, indices = {indices:?}");
                let separate: usize = indices.iter().map(|&i| tree.proof(i).unwrap().siblings.len()).sum();
                assert!(proof.siblings.len() <= separate);
            }
        }
    }

    #[test]
    fn multiproof_of_every_leaf_needs_no_siblings() {
        let data = leaves(13);
        let tree = MerkleTree::new(&data).unwrap();
        let all: Vec<usize> = (0..13).collect();
        let proof = tree.multiproof(&all).unwrap();
        assert!(proof.siblings.is_empty());
        assert!(proof.verify(&tree.root(), &data));
    }

    #[test]
    fn multiproof_rejects_tampering() {
        let data = leaves(11);
        let tree = MerkleTree::new(&data).unwrap();
        let root = tree.root();
        let proof = tree.multiproof(&[1, 4, 9]).unwrap();
        let picked = [&data[1], &data[4], &data[9]];
        assert!(proof.verify(&root, &picked));
        assert!(!proof.verify(&root, &[&data[1], &data[4], &data[8]]));
        assert!(!proof.verify(&root, &[&data[4], &data[1], &data[9]]));
        assert!(!proof.verify(&root, &picked[..2]));
        assert!(!MultiProof { indices: vec![1, 4, 10], ..proof.clone() }.verify(&root, &picked));
        assert!(!MultiProof { leaf_count: 12, ..proof.clone() }.verify(&root, &picked));
        for s in 0..proof.siblings.len() {
            let mut tampered = proof.clone();
            tampered.siblings[s][0] ^= 1;
            assert!(!tampered.verify(&root, &picked), "sibling {s}");
        }
        let mut extra = proof.clone();
        extra.siblings.push([0; 32]);
        assert!(!extra.verify(&root, &picked));
        assert!(tree.multiproof(&[]).is_none());
        assert!(tree.multiproof(&[4, 1]).is_none());
        assert!(tree.multiproof(&[1, 1]).is_none());
        assert!(tree.multiproof(&[11]).is_none());
    }

    #[test]
    fn multiproof_bytes_round_trip_and_reject_bad_shapes() {
        let data = leaves(11);
        let tree = MerkleTree::new(&data).unwrap();
        let proof = tree.multiproof(&[0, 3, 4, 10]).unwrap();
        let bytes = proof.to_bytes();
        assert_eq!(bytes.len(), 16 + 8 * 4 + 32 * proof.siblings.len());
        let decoded = MultiProof::from_bytes(&bytes).unwrap();
        assert_eq!(decoded, proof);
        let picked = [&data[0], &data[3], &data[4], &data[10]];
        assert!(decoded.verify(&tree.root(), &picked));

        assert!(MultiProof::from_bytes(&bytes[..bytes.len() - 1]).is_none());
        assert!(MultiProof::from_bytes(&bytes[..15]).is_none());
        let unsorted = MultiProof { indices: vec![3, 0, 4, 10], ..proof.clone() };
        assert!(MultiProof::from_bytes(&unsorted.to_bytes()).is_none());
        let out_of_range = MultiProof { indices: vec![0, 3, 4, 11], ..proof.clone() };
        assert!(MultiProof::from_bytes(&out_of_range.to_bytes()).is_none());
        let mut huge_k = bytes.clone();
        huge_k[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(MultiProof::from_bytes(&huge_k).is_none());
        let too_many = MultiProof { siblings: vec![[0; 32]; 4 * 4 + 1], ..proof.clone() };
        assert!(MultiProof::from_bytes(&too_many.to_bytes()).is_none());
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
