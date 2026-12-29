//! Blind RSA signatures (RFC 9474, RSABSSA-SHA384-PSS-Deterministic) with the
//! signing key split among auditors (Shoup 2000).
//!
//! The issuers see only a blinded number, so they can check who is asking and
//! still never recognise the finished token. Any `t` of them must cooperate.
//!
//! Prototype limit: one dealer makes the key, splits it and forgets it.

use crate::base::*;
use num_bigint::{BigInt, BigUint, Sign};
use num_integer::Integer;
use num_traits::{One, Signed, ToPrimitive, Zero};
use sha2::{Digest, Sha384};

pub const BITS: usize = 2048;
pub const LEN: usize = BITS / 8;
const E: u32 = 65537;
const HLEN: usize = 48;

#[derive(Clone)]
pub struct RsaPublic {
    pub n: BigUint,
    pub e: BigUint,
}
#[derive(Clone)]
pub struct RsaShare {
    pub i: usize,
    s: BigUint,
}

fn random_bits(bits: usize) -> BigUint {
    let mut b = vec![0u8; bits / 8];
    getrandom::fill(&mut b).expect("the system must supply randomness");
    BigUint::from_bytes_be(&b)
}
fn random_under(n: &BigUint) -> BigUint {
    loop {
        let x = random_bits(n.bits().div_ceil(8) as usize * 8);
        if &x < n && !x.is_zero() {
            return x;
        }
    }
}
fn small_primes(limit: usize) -> Vec<u32> {
    let mut sieve = vec![true; limit];
    let mut out = vec![];
    for i in 2..limit {
        if sieve[i] {
            out.push(i as u32);
            for j in (i * i..limit).step_by(i) {
                sieve[j] = false;
            }
        }
    }
    out
}
fn is_prime(n: &BigUint, rounds: usize) -> bool {
    let one = BigUint::one();
    let m = n - &one;
    let k = m.trailing_zeros().unwrap_or(0);
    let d = &m >> k;
    'next: for round in 0..rounds {
        let a = if round == 0 { BigUint::from(2u8) } else { random_under(&(n - 3u8)) + 2u8 };
        let mut x = a.modpow(&d, n);
        if x == one || x == m {
            continue;
        }
        for _ in 1..k {
            x = &x * &x % n;
            if x == m {
                continue 'next;
            }
        }
        return false;
    }
    true
}
fn random_prime(bits: usize) -> BigUint {
    let small = small_primes(8000);
    loop {
        let mut start = random_bits(bits);
        for b in [0, bits as u64 - 1, bits as u64 - 2] {
            start.set_bit(b, true);
        }
        // Sieve a window so that only good candidates get the slow test.
        let window = 4000usize;
        let mut ok = vec![true; window];
        for &p in &small[1..] {
            let r = (&start % p).to_u32().unwrap();
            let inv2 = p.div_ceil(2);
            let mut k = ((p - r) % p) as u64 * inv2 as u64 % p as u64;
            while (k as usize) < window {
                ok[k as usize] = false;
                k += p as u64;
            }
        }
        for (k, _) in ok.iter().enumerate().filter(|(_, x)| **x) {
            let c = &start + 2 * k;
            if c.bits() as usize == bits && (&c - 1u8) % E != BigUint::zero() && is_prime(&c, 1) && is_prime(&c, 12) {
                return c;
            }
        }
    }
}
fn factorial(n: usize) -> u64 {
    (1..=n as u64).product()
}

/// Make a key and split it so that any `t` of `n` can sign.
pub fn deal(n_holders: usize, t: usize) -> (RsaPublic, Vec<RsaShare>) {
    let (p, q) = loop {
        let (p, q) = (random_prime(BITS / 2), random_prime(BITS / 2));
        if p != q {
            break (p, q);
        }
    };
    let n = &p * &q;
    let order = (&p - 1u8).lcm(&(&q - 1u8));
    let e = BigUint::from(E);
    let d = e.modinv(&order).expect("e has an inverse");
    let mut poly = vec![d];
    poly.extend((1..t).map(|_| random_under(&order)));
    let shares = (1..=n_holders)
        .map(|i| RsaShare { i, s: poly.iter().rev().fold(BigUint::zero(), |acc, a| (acc * i + a) % &order) })
        .collect();
    (RsaPublic { n, e }, shares)
}

impl RsaPublic {
    pub fn from_bytes(n: &[u8]) -> RsaPublic {
        RsaPublic { n: BigUint::from_bytes_be(n), e: BigUint::from(E) }
    }
    pub fn n_bytes(&self) -> Vec<u8> {
        fixed(&self.n)
    }
}
fn fixed(x: &BigUint) -> Vec<u8> {
    let b = x.to_bytes_be();
    let mut out = vec![0u8; LEN - b.len()];
    out.extend(b);
    out
}
fn mgf(seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = vec![];
    let mut i = 0u32;
    while out.len() < len {
        out.extend(Sha384::new().chain_update(seed).chain_update(i.to_be_bytes()).finalize());
        i += 1;
    }
    out.truncate(len);
    out
}
fn inner_hash(msg: &[u8], salt: &[u8]) -> Vec<u8> {
    Sha384::new().chain_update([0u8; 8]).chain_update(Sha384::digest(msg)).chain_update(salt).finalize().to_vec()
}
fn pss_encode(msg: &[u8], salt: &[u8; HLEN]) -> Vec<u8> {
    let h = inner_hash(msg, salt);
    let mut db = vec![0u8; LEN - HLEN - 1];
    let at = db.len() - HLEN - 1;
    db[at] = 1;
    db[at + 1..].copy_from_slice(salt);
    let mask = mgf(&h, db.len());
    db.iter_mut().zip(mask).for_each(|(a, b)| *a ^= b);
    db[0] &= 0x7f;
    db.extend(h);
    db.push(0xbc);
    db
}

/// What the phone keeps while it waits for the blind signature.
#[derive(Clone)]
pub struct Blinding {
    inv: BigUint,
}
/// Returns the number to send to the auditors and what is needed to unblind.
pub fn blind(pk: &RsaPublic, msg: &[u8]) -> (Vec<u8>, Blinding) {
    blind_with(pk, msg, &random::<HLEN>(), None)
}
pub fn blind_with(pk: &RsaPublic, msg: &[u8], salt: &[u8; HLEN], fixed_inv: Option<BigUint>) -> (Vec<u8>, Blinding) {
    let m = BigUint::from_bytes_be(&pss_encode(msg, salt));
    let (r, inv) = match fixed_inv {
        Some(inv) => (inv.modinv(&pk.n).unwrap(), inv),
        None => loop {
            let r = random_under(&pk.n);
            if let Some(inv) = r.modinv(&pk.n) {
                break (r, inv);
            }
        },
    };
    let z = m * r.modpow(&pk.e, &pk.n) % &pk.n;
    (fixed(&z), Blinding { inv })
}
/// One auditor's part of the blind signature.
pub fn sign_part(pk: &RsaPublic, share: &RsaShare, holders: usize, blinded: &[u8]) -> (usize, Vec<u8>) {
    let x = BigUint::from_bytes_be(blinded);
    let exp = &share.s * 2u8 * factorial(holders);
    (share.i, fixed(&x.modpow(&exp, &pk.n)))
}
/// Join `t` parts into one blind signature. Wrong or missing parts give a
/// number that fails `verify`.
pub fn join_parts(pk: &RsaPublic, holders: usize, blinded: &[u8], parts: &[(usize, Vec<u8>)]) -> Option<Vec<u8>> {
    let delta = BigInt::from(factorial(holders));
    let n = BigInt::from(pk.n.clone());
    let pow = |b: &BigInt, e: &BigInt| -> Option<BigInt> {
        let b = if e.is_negative() { b.modinv(&n)? } else { b.clone() };
        Some(b.modpow(&e.abs(), &n))
    };
    let mut w = BigInt::one();
    for (i, xi) in parts {
        let (mut num, mut den) = (delta.clone(), BigInt::one());
        for (j, _) in parts {
            if j != i {
                num *= -(*j as i64);
                den *= *i as i64 - *j as i64;
            }
        }
        let lam = num / den;
        w = w * pow(&BigInt::from_bytes_be(Sign::Plus, xi), &(lam * 2))? % &n;
    }
    // w^e = x^(4*delta^2), and e shares no factor with 4*delta^2.
    let four = BigInt::from(4) * &delta * &delta;
    let gcd = four.extended_gcd(&BigInt::from(pk.e.clone()));
    let x = BigInt::from_bytes_be(Sign::Plus, blinded);
    let y = pow(&w, &gcd.x)? * pow(&x, &gcd.y)? % &n;
    Some(fixed(&y.to_biguint()?))
}
pub fn unblind(pk: &RsaPublic, b: &Blinding, blind_sig: &[u8]) -> Vec<u8> {
    fixed(&(BigUint::from_bytes_be(blind_sig) * &b.inv % &pk.n))
}
/// Plain RSA-PSS check, so any standard library can do it too.
pub fn verify(pk: &RsaPublic, msg: &[u8], sig: &[u8]) -> bool {
    let s = BigUint::from_bytes_be(sig);
    if sig.len() != LEN || s >= pk.n {
        return false;
    }
    let em = fixed(&s.modpow(&pk.e, &pk.n));
    let (db, tail) = em.split_at(LEN - HLEN - 1);
    let (h, end) = tail.split_at(HLEN);
    if end != [0xbc] || db[0] & 0x80 != 0 {
        return false;
    }
    let mut db: Vec<u8> = db.iter().zip(mgf(h, db.len())).map(|(a, b)| a ^ b).collect();
    db[0] &= 0x7f;
    let at = db.len() - HLEN - 1;
    db[..at].iter().all(|x| *x == 0) && db[at] == 1 && inner_hash(msg, &db[at + 1..]) == h
}

// ------------------------------------- carrying a signature inside points

/// 29 bytes fit in one group element, so a signature takes nine.
pub const CHUNK: usize = 29;
pub const CHUNKS: usize = LEN.div_ceil(CHUNK);

pub fn to_points(sig: &[u8]) -> Vec<P> {
    sig.chunks(CHUNK)
        .map(|c| {
            let mut b = [0u8; 32];
            b[1..1 + c.len()].copy_from_slice(c);
            for ctr in 0u32..1 << 15 {
                b[0] = ((ctr & 0x7f) << 1) as u8;
                b[30] = (ctr >> 7) as u8;
                if let Ok(p) = read_points(&b) {
                    return p[0];
                }
            }
            unreachable!("about one in eight encodings is valid")
        })
        .collect()
}
pub fn from_points(ps: &[P]) -> Vec<u8> {
    let mut out: Vec<u8> = ps.iter().flat_map(|p| p.compress().as_bytes()[1..1 + CHUNK].to_vec()).collect();
    out.truncate(LEN);
    out
}
