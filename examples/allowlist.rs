//! An allowlist tool: commit to a list of entries with one 32-byte root, hand each member a
//! proof, and check a proof against the root without the list.
//!
//! ```text
//! cargo run --example allowlist -- root   examples/allowlist.txt
//! cargo run --example allowlist -- prove  examples/allowlist.txt "<entry>"
//! cargo run --example allowlist -- verify <root-hex> <proof-hex> "<entry>"
//! ```
//!
//! Each non-empty line of the file is one leaf, so an entry like `address,amount` commits to
//! both fields at once. Entries are lowercased and stripped of spaces before hashing, and
//! repeated entries are rejected, since each copy would get its own proof.

use std::collections::HashMap;
use std::process::ExitCode;
use std::{env, fs};

use merkle::{Hash, MerkleTree, Proof};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let result = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["root", path] => root(path),
        ["prove", path, entry] => prove(path, entry),
        ["verify", root, proof, entry] => verify(root, proof, entry),
        _ => Err("usage: allowlist root <file> | prove <file> <entry> | verify <root> <proof> <entry>".into()),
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
    let entries: Vec<String> = text.lines().map(normalize).filter(|l| !l.is_empty()).collect();
    // A repeated entry would get two leaves and two valid proofs, so a member could claim twice.
    let mut seen = HashMap::new();
    for (i, entry) in entries.iter().enumerate() {
        if let Some(first) = seen.insert(entry.as_str(), i) {
            return Err(format!("{path}: entry {} repeats entry {}: {entry}", i + 1, first + 1));
        }
    }
    let tree = MerkleTree::new(&entries).ok_or_else(|| format!("{path} has no entries"))?;
    Ok((entries, tree))
}

/// One spelling per entry: hex is case-insensitive and spaces carry no meaning, so
/// `0xAB, 10` and `0xab,10` must hash to the same leaf. Without this, the duplicate check could be
/// dodged by changing the case of an address.
fn normalize(entry: &str) -> String {
    entry.chars().filter(|c| !c.is_whitespace()).flat_map(char::to_lowercase).collect()
}

fn root(path: &str) -> Result<bool, String> {
    let (_, tree) = load(path)?;
    println!("entries {}", tree.len());
    println!("root    {}", to_hex(&tree.root()));
    Ok(true)
}

fn prove(path: &str, entry: &str) -> Result<bool, String> {
    let (entries, tree) = load(path)?;
    let entry = normalize(entry);
    let index = entries.iter().position(|e| *e == entry).ok_or("entry is not in the list")?;
    let proof = tree.proof(index).expect("index comes from the list");
    println!("{}", to_hex(&proof.to_bytes()));
    Ok(true)
}

fn verify(root: &str, proof: &str, entry: &str) -> Result<bool, String> {
    let root: Hash = from_hex(root)?.try_into().map_err(|_| "root must be 32 bytes")?;
    let proof = Proof::from_bytes(&from_hex(proof)?).ok_or("proof has the wrong length")?;
    let ok = proof.verify(&root, normalize(entry).as_bytes());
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
