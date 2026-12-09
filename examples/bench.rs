//! Rough timings for building, proving and verifying. Run with `cargo run --release --example bench`.

use std::hint::black_box;
use std::time::Instant;

use merkle::MerkleTree;

fn main() {
    for n in [1_000usize, 100_000, 1_000_000] {
        let leaves: Vec<[u8; 32]> = (0..n as u64)
            .map(|i| {
                let mut leaf = [0u8; 32];
                leaf[..8].copy_from_slice(&i.to_le_bytes());
                leaf
            })
            .collect();

        let t = Instant::now();
        let tree = MerkleTree::new(&leaves).unwrap();
        let build = t.elapsed();

        let rounds = 10_000;
        let t = Instant::now();
        let proofs: Vec<_> = (0..rounds).map(|k| black_box(tree.proof(k * 7919 % n).unwrap())).collect();
        let prove = t.elapsed() / rounds as u32;

        let root = tree.root();
        let t = Instant::now();
        for (k, p) in proofs.iter().enumerate() {
            assert!(black_box(p.verify(&root, &leaves[k * 7919 % n])));
        }
        let verify = t.elapsed() / rounds as u32;

        let size = proofs[0].to_bytes().len();
        println!("{n:>9} leaves  build {build:>10.2?}  proof {prove:>8.2?}  verify {verify:>8.2?}  proof size {size} B");
    }
}
