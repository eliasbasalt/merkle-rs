//! An allowlist tool: commit to a list of entries with one 32-byte root, hand each member a
//! proof, and check a proof against the root without the list.
//!
//! ```text
//! cargo run --example allowlist -- root   examples/allowlist.txt
//! cargo run --example allowlist -- prove  examples/allowlist.txt "<entry>"
//! cargo run --example allowlist -- proofs examples/allowlist.txt > proofs.tsv
//! cargo run --example allowlist -- verify <root-hex> <proof-hex> "<entry>"
//! ```
//!
//! Each non-empty line of the file is one leaf, so an entry like `address,amount` commits to
//! both fields at once.

use std::process::ExitCode;
use std::{env, fs};

use merkle::{Hash, MerkleTree, Proof};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let result = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["root", path] => root(path),
        ["prove", path, entry] => prove(path, entry),
        ["proofs", path] => proofs(path),
        ["verify", root, proof, entry] => verify(root, proof, entry),
        _ => Err("usage: allowlist root <file> | prove <file> <entry> | proofs <file> | verify <root> <proof> <entry>".into()),
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(2)
        }
    }
}

fn load(path: &str) -> Result<(Vec<String>, MerkleTree), String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let entries: Vec<String> = text.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect();
    let tree = MerkleTree::new(&entries).ok_or_else(|| format!("{path} has no entries"))?;
    Ok((entries, tree))
}

fn root(path: &str) -> Result<bool, String> {
    let (_, tree) = load(path)?;
    println!("entries {}", tree.len());
    println!("root    {}", to_hex(&tree.root()));
    Ok(true)
}

fn prove(path: &str, entry: &str) -> Result<bool, String> {
    let (entries, tree) = load(path)?;
    let index = entries.iter().position(|e| e == entry).ok_or("entry is not in the list")?;
    let proof = tree.proof(index).expect("index comes from the list");
    println!("{}", to_hex(&proof.to_bytes()));
    Ok(true)
}

/// Every member's proof in one pass, one `entry<TAB>proof-hex` line each, ready to publish
/// or load into a claim site. Building the tree once and proving each leaf is O(n log n), where
/// calling `prove` per member re-reads the file and rebuilds the tree every time.
fn proofs(path: &str) -> Result<bool, String> {
    let (entries, tree) = load(path)?;
    for (i, entry) in entries.iter().enumerate() {
        let proof = tree.proof(i).expect("index comes from the list");
        println!("{entry}	{}", to_hex(&proof.to_bytes()));
    }
    Ok(true)
}

fn verify(root: &str, proof: &str, entry: &str) -> Result<bool, String> {
    let root: Hash = from_hex(root)?.try_into().map_err(|_| "root must be 32 bytes")?;
    let proof = Proof::from_bytes(&from_hex(proof)?).ok_or("proof has the wrong length")?;
    let ok = proof.verify(&root, entry.as_bytes());
    println!("{}", if ok { "valid" } else { "invalid" });
    Ok(ok)
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if !s.len().is_multiple_of(2) {
        return Err("hex has an odd number of digits".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| format!("bad hex near {i}")))
        .collect()
}
