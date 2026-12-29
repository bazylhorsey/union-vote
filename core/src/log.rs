//! The public record: an RFC 6962 Merkle log with C2SP checkpoints. The log
//! signs each new size, and rival witnesses co-sign it after checking that
//! nothing old changed. These are the formats Tessera writes, so its tools
//! can read this log.

use crate::base::*;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

pub type Hash = [u8; 32];

pub fn leaf(data: &[u8]) -> Hash {
    sha256(&[&[0u8], data].concat())
}
fn node(l: &Hash, r: &Hash) -> Hash {
    sha256(&[&[1u8][..], l, r].concat())
}
/// Largest power of two below n.
fn split(n: usize) -> usize {
    1 << (usize::BITS - 1 - (n - 1).leading_zeros())
}
pub fn root(leaves: &[Hash]) -> Hash {
    match leaves.len() {
        0 => sha256(b""),
        1 => leaves[0],
        n => node(&root(&leaves[..split(n)]), &root(&leaves[split(n)..])),
    }
}
pub fn inclusion(i: usize, leaves: &[Hash]) -> Vec<Hash> {
    let n = leaves.len();
    if n <= 1 {
        return vec![];
    }
    let k = split(n);
    let (mut p, other) = if i < k {
        (inclusion(i, &leaves[..k]), root(&leaves[k..]))
    } else {
        (inclusion(i - k, &leaves[k..]), root(&leaves[..k]))
    };
    p.push(other);
    p
}
pub fn check_inclusion(i: usize, size: usize, leaf: &Hash, proof: &[Hash], root: &Hash) -> bool {
    fn up(i: usize, n: usize, leaf: &Hash, p: &[Hash]) -> Option<Hash> {
        if n == 1 {
            return p.is_empty().then_some(*leaf);
        }
        let (last, rest) = p.split_last()?;
        let k = split(n);
        if i < k {
            Some(node(&up(i, k, leaf, rest)?, last))
        } else {
            Some(node(last, &up(i - k, n - k, leaf, rest)?))
        }
    }
    i < size && up(i, size, leaf, proof).as_ref() == Some(root)
}
/// Proof that the first `m` entries are still exactly as they were.
pub fn consistency(m: usize, leaves: &[Hash]) -> Vec<Hash> {
    fn sub(m: usize, l: &[Hash], whole: bool) -> Vec<Hash> {
        let n = l.len();
        if m == n {
            return if whole { vec![] } else { vec![root(l)] };
        }
        let k = split(n);
        if m <= k {
            let mut p = sub(m, &l[..k], whole);
            p.push(root(&l[k..]));
            p
        } else {
            let mut p = sub(m - k, &l[k..], false);
            p.push(root(&l[..k]));
            p
        }
    }
    if m == 0 || m >= leaves.len() {
        return vec![];
    }
    sub(m, leaves, true)
}
pub fn check_consistency(m: usize, n: usize, old: &Hash, new: &Hash, proof: &[Hash]) -> bool {
    // Returns (old root, new root) as rebuilt from the proof.
    fn up(m: usize, n: usize, whole: bool, old: &Hash, p: &[Hash]) -> Option<(Hash, Hash)> {
        if m == n {
            return if whole {
                p.is_empty().then_some((*old, *old))
            } else {
                (p.len() == 1).then(|| (p[0], p[0]))
            };
        }
        let (last, rest) = p.split_last()?;
        let k = split(n);
        if m <= k {
            let (o, w) = up(m, k, whole, old, rest)?;
            Some((o, node(&w, last)))
        } else {
            let (o, w) = up(m - k, n - k, false, old, rest)?;
            Some((node(last, &o), node(last, &w)))
        }
    }
    if m == 0 {
        return true;
    }
    if m > n {
        return false;
    }
    up(m, n, true, old, proof) == Some((*old, *new))
}

// ------------------------------------------------------------- checkpoints

pub const LOG_KEY: u8 = 1;
pub const WITNESS_KEY: u8 = 4;

fn key_id(name: &str, kind: u8, pk: &[u8]) -> [u8; 4] {
    sha256(&[name.as_bytes(), b"\n", &[kind], pk].concat())[..4].try_into().unwrap()
}
/// A key as text, in Go's signed-note form.
pub fn vkey(name: &str, kind: u8, pk: &VerifyingKey) -> String {
    let b = pk.as_bytes();
    format!("{name}+{}+{}", hex(&key_id(name, kind, b)), b64([&[kind][..], b].concat()))
}
pub fn body(origin: &str, size: usize, root: &Hash) -> String {
    format!("{origin}\n{size}\n{}\n", b64(root))
}
fn cosign_text(time: u64, body: &str) -> String {
    format!("cosignature/v1\ntime {time}\n{body}")
}
fn line(name: &str, id: [u8; 4], sig: &[u8]) -> String {
    format!("\u{2014} {name} {}\n", b64([&id[..], sig].concat()))
}
pub fn sign_log(name: &str, k: &SigningKey, body: &str) -> String {
    line(name, key_id(name, LOG_KEY, k.verifying_key().as_bytes()), &k.sign(body.as_bytes()).to_bytes())
}
pub fn cosign(name: &str, k: &SigningKey, time: u64, body: &str) -> String {
    let sig = k.sign(cosign_text(time, body).as_bytes()).to_bytes();
    line(name, key_id(name, WITNESS_KEY, k.verifying_key().as_bytes()), &[&time.to_be_bytes()[..], &sig].concat())
}

/// Read a checkpoint and count which known keys truly signed it.
pub fn open_checkpoint(note: &str, log_vkey: &str, witnesses: &[String]) -> Res<(String, usize, Hash, Vec<usize>)> {
    let cut = note.find("\n\n").ok_or("checkpoint has no signatures")? + 1;
    let (text, sigs) = (&note[..cut], &note[cut + 1..]);
    let mut l = text.lines();
    let origin = l.next().ok_or("empty checkpoint")?.to_string();
    let size: usize = l.next().and_then(|x| x.parse().ok()).ok_or("bad checkpoint size")?;
    let hash: Hash = unb64(l.next().ok_or("no root hash")?)?.try_into().map_err(|_| "bad root hash")?;
    let good = |key: &str| -> Res<bool> {
        let mut p = key.splitn(3, '+');
        let (name, _, data) = (p.next().unwrap(), p.next(), unb64(p.next().ok_or("bad key")?)?);
        let pk: [u8; 32] = data.get(1..).and_then(|x| x.try_into().ok()).ok_or("bad key")?;
        let (kind, vk) = (data[0], VerifyingKey::from_bytes(&pk).map_err(|_| "bad key")?);
        let id = key_id(name, kind, &pk);
        for s in sigs.lines() {
            let Some((n, blob)) = s.strip_prefix("\u{2014} ").and_then(|x| x.split_once(' ')) else { continue };
            let blob = unb64(blob)?;
            if n != name || blob.len() < 4 || blob[..4] != id {
                continue;
            }
            let (msg, sig) = if kind == WITNESS_KEY && blob.len() == 76 {
                (cosign_text(u64::from_be_bytes(blob[4..12].try_into().unwrap()), text), &blob[12..])
            } else {
                (text.to_string(), &blob[4..])
            };
            if let Ok(s) = Signature::from_slice(sig) {
                return Ok(vk.verify_strict(msg.as_bytes(), &s).is_ok());
            }
        }
        Ok(false)
    };
    if !good(log_vkey)? {
        return Err("the log did not sign this checkpoint".into());
    }
    let mut by = vec![];
    for (i, w) in witnesses.iter().enumerate() {
        if good(w)? {
            by.push(i);
        }
    }
    Ok((origin, size, hash, by))
}
