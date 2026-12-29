//! The phone's side of the parts Swiss Post's TypeScript library doesn't cover.
//! It reuses the Rust library of the first prototype. A Swift or Kotlin app
//! would call the same functions.

use ddcore::{base::*, blindrsa, log};
use ed25519_dalek::{Signer, SigningKey};
use wasm_bindgen::prelude::*;

fn js(e: impl ToString) -> JsError {
    JsError::new(&e.to_string())
}

/// The public key of a digital ID.
#[wasm_bindgen]
pub fn id_public(seed: &[u8]) -> Result<Vec<u8>, JsError> {
    let seed: [u8; 32] = seed.try_into().map_err(|_| js("an ID key has 32 bytes"))?;
    Ok(SigningKey::from_bytes(&seed).verifying_key().to_bytes().to_vec())
}
#[wasm_bindgen]
pub fn id_sign(seed: &[u8], msg: &[u8]) -> Result<Vec<u8>, JsError> {
    let seed: [u8; 32] = seed.try_into().map_err(|_| js("an ID key has 32 bytes"))?;
    Ok(SigningKey::from_bytes(&seed).sign(msg).to_bytes().to_vec())
}

/// A token on its way to being signed without the auditors seeing it.
#[wasm_bindgen]
pub struct Request {
    pk: blindrsa::RsaPublic,
    msg: Vec<u8>,
    blinded: Vec<u8>,
    secret: blindrsa::Blinding,
}
#[wasm_bindgen]
impl Request {
    #[wasm_bindgen(constructor)]
    pub fn new(n: &[u8], msg: &[u8]) -> Request {
        let pk = blindrsa::RsaPublic::from_bytes(n);
        let (blinded, secret) = blindrsa::blind(&pk, msg);
        Request { pk, msg: msg.to_vec(), blinded, secret }
    }
    pub fn blinded(&self) -> Vec<u8> {
        self.blinded.clone()
    }
    /// Join three auditors' parts and take the blinding off. `parts` holds them one
    /// after another, each as CIRCL writes it.
    pub fn finish(&self, auditors: usize, parts: &[u8]) -> Result<Vec<u8>, JsError> {
        let (mut rest, mut list) = (parts, vec![]);
        while !rest.is_empty() {
            let num = |at: usize| rest.get(at..at + 2).map(|b| u16::from_be_bytes([b[0], b[1]]) as usize);
            let (i, len) = num(4).zip(num(6)).ok_or_else(|| js("a part is cut short"))?;
            list.push((i, rest.get(8..8 + len).ok_or_else(|| js("a part is cut short"))?.to_vec()));
            rest = &rest[8 + len..];
        }
        let joined = blindrsa::join_parts(&self.pk, auditors, &self.blinded, &list).ok_or_else(|| js("the parts don't fit"))?;
        let sig = blindrsa::unblind(&self.pk, &self.secret, &joined);
        if !blindrsa::verify(&self.pk, &self.msg, &sig) {
            return Err(js("an auditor sent a false part"));
        }
        Ok(sig)
    }
}

/// Checks a checkpoint: the log signed it, at least three auditors co-signed it,
/// and it covers exactly these leaf hashes. Returns how many there are.
#[wasm_bindgen]
pub fn check_record(note: &str, log_key: &str, witnesses: Vec<String>, leaves: &[u8]) -> Result<usize, JsError> {
    let (_, size, root, by) = log::open_checkpoint(note, log_key, &witnesses).map_err(js)?;
    if by.len() < 3 {
        return Err(js(format!("only {} auditors co-signed the record", by.len())));
    }
    let leaves: Vec<log::Hash> = leaves.chunks(32).map(|c| c.try_into().map_err(|_| js("bad leaf"))).collect::<Result<_, _>>()?;
    if leaves.len() != size || log::root(&leaves) != root {
        return Err(js("the record does not match its checkpoint"));
    }
    Ok(size)
}
#[wasm_bindgen]
pub fn leaf_hash(entry: &[u8]) -> Vec<u8> {
    log::leaf(entry).to_vec()
}
#[wasm_bindgen]
pub fn record_root(leaves: &[u8]) -> Vec<u8> {
    let l: Vec<log::Hash> = leaves.chunks_exact(32).map(|c| c.try_into().unwrap()).collect();
    log::root(&l).to_vec()
}
#[wasm_bindgen]
pub fn sha256_hex(b: &[u8]) -> String {
    hex(&sha256(b))
}
