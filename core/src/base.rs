//! Hashing, encoding and randomness shared by every module.
//!
//! Every hash is SHA-512 over length-prefixed parts, so no two different
//! inputs can ever run together into the same bytes.

use base64::{engine::general_purpose::STANDARD, Engine};
use curve25519_dalek::{
    constants::RISTRETTO_BASEPOINT_TABLE,
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
    traits::VartimeMultiscalarMul,
};
use sha2::{Digest, Sha256, Sha512};

pub type P = RistrettoPoint;
pub type S = Scalar;
pub type Res<T> = Result<T, String>;

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("the system must supply randomness");
    b
}
pub fn random_scalar() -> S {
    S::from_bytes_mod_order_wide(&random::<64>())
}
/// A uniform number in 0..n, by rejection.
pub fn random_below(n: usize) -> usize {
    assert!(n > 0);
    let n = n as u64;
    let limit = u64::MAX - u64::MAX % n;
    loop {
        let x = u64::from_le_bytes(random::<8>());
        if x < limit {
            return (x % n) as usize;
        }
    }
}
pub fn shuffle_in_place<T>(v: &mut [T]) {
    for i in (1..v.len()).rev() {
        v.swap(i, random_below(i + 1));
    }
}

pub fn hash512(label: &str, parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update((label.len() as u32).to_be_bytes());
    h.update(label.as_bytes());
    for p in parts {
        h.update((p.len() as u32).to_be_bytes());
        h.update(p);
    }
    h.finalize().into()
}
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}
pub fn h2s(label: &str, parts: &[&[u8]]) -> S {
    S::from_bytes_mod_order_wide(&hash512(label, parts))
}
/// Hash to a group element whose discrete log nobody knows.
pub fn h2g(label: &str, parts: &[&[u8]]) -> P {
    P::from_uniform_bytes(&hash512(label, parts))
}

pub fn g(s: &S) -> P {
    RISTRETTO_BASEPOINT_TABLE * s
}
pub fn msm<'a>(s: &[S], p: impl IntoIterator<Item = &'a P>) -> P {
    P::vartime_multiscalar_mul(s, p)
}

pub fn b64(b: impl AsRef<[u8]>) -> String {
    STANDARD.encode(b)
}
pub fn unb64(s: &str) -> Res<Vec<u8>> {
    STANDARD.decode(s).map_err(|_| "bad base64".into())
}
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn point_bytes<'a>(ps: impl IntoIterator<Item = &'a P>) -> Vec<u8> {
    let mut out = vec![];
    for p in ps {
        out.extend_from_slice(p.compress().as_bytes());
    }
    out
}
pub fn scalar_bytes<'a>(ss: impl IntoIterator<Item = &'a S>) -> Vec<u8> {
    let mut out = vec![];
    for s in ss {
        out.extend_from_slice(s.as_bytes());
    }
    out
}
pub fn read_points(b: &[u8]) -> Res<Vec<P>> {
    if b.len() % 32 != 0 {
        return Err("point list has the wrong length".into());
    }
    b.chunks(32)
        .map(|c| {
            CompressedRistretto::from_slice(c)
                .ok()
                .and_then(|c| c.decompress())
                .ok_or_else(|| "not a valid group element".to_string())
        })
        .collect()
}
pub fn read_scalars(b: &[u8]) -> Res<Vec<S>> {
    if b.len() % 32 != 0 {
        return Err("number list has the wrong length".into());
    }
    b.chunks(32)
        .map(|c| {
            Option::from(S::from_canonical_bytes(c.try_into().unwrap()))
                .ok_or_else(|| "number out of range".to_string())
        })
        .collect()
}
pub fn points64(s: &str) -> Res<Vec<P>> {
    read_points(&unb64(s)?)
}
pub fn scalars64(s: &str) -> Res<Vec<S>> {
    read_scalars(&unb64(s)?)
}

/// Lagrange weights at zero for a set of 1-based share holders.
pub fn lagrange(ids: &[usize]) -> Vec<S> {
    ids.iter()
        .map(|&i| {
            let (mut n, mut d) = (S::ONE, S::ONE);
            for &j in ids {
                if j != i {
                    n *= S::from(j as u64);
                    d *= S::from(j as u64) - S::from(i as u64);
                }
            }
            n * d.invert()
        })
        .collect()
}
