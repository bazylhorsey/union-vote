//! ElGamal ciphertexts, split keys made without a dealer, and proofs that a
//! key-holder used the right share.

use crate::base::*;
use curve25519_dalek::traits::Identity;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Ct {
    pub a: P,
    pub b: P,
}
pub type Row = Vec<Ct>;

impl Ct {
    pub fn enc(pk: &P, m: &P, r: &S) -> Ct {
        Ct { a: g(r), b: m + pk * r }
    }
    /// A ciphertext with no randomness: anyone can recompute it.
    pub fn open(m: &P) -> Ct {
        Ct { a: P::identity(), b: *m }
    }
    pub fn div(&self, o: &Ct) -> Ct {
        Ct { a: self.a - o.a, b: self.b - o.b }
    }
}
pub fn row_bytes<'a>(rows: impl IntoIterator<Item = &'a Row>) -> Vec<u8> {
    let mut out = vec![];
    for r in rows {
        for c in r {
            out.extend_from_slice(c.a.compress().as_bytes());
            out.extend_from_slice(c.b.compress().as_bytes());
        }
    }
    out
}
pub fn read_rows(b: &[u8], width: usize) -> Res<Vec<Row>> {
    if width == 0 || b.len() % (64 * width) != 0 {
        return Err("ciphertext table has the wrong shape".into());
    }
    let ps = read_points(b)?;
    Ok(ps
        .chunks(2 * width)
        .map(|r| r.chunks(2).map(|c| Ct { a: c[0], b: c[1] }).collect())
        .collect())
}

// ---------------------------------------------------------------- split keys

/// What the holders publish while making a key together: each holder's
/// commitments, and a proof that the holder knows their own secret.
#[derive(Clone, Serialize, Deserialize)]
pub struct KeyRecord {
    pub n: usize,
    pub t: usize,
    pub com: Vec<String>,
    pub pok: Vec<String>,
}
#[derive(Clone)]
pub struct PublicKeys {
    pub pk: P,
    /// shares[i] is the public half of holder i+1's share.
    pub shares: Vec<P>,
    pub t: usize,
}

/// Every holder deals a random polynomial to the others. The key is the sum,
/// so it never exists in one place. Returns each holder's private share.
pub fn make_split_key(name: &str, eid: &str, n: usize, t: usize) -> (KeyRecord, Vec<S>) {
    let mut com = vec![];
    let mut pok = vec![];
    let mut shares = vec![S::ZERO; n];
    for dealer in 1..=n {
        let poly: Vec<S> = (0..t).map(|_| random_scalar()).collect();
        let public: Vec<P> = poly.iter().map(g).collect();
        let w = random_scalar();
        let c = key_challenge(name, eid, dealer, &public[0], &g(&w));
        pok.push(b64(scalar_bytes(&[c, w + c * poly[0]])));
        for (j, share) in shares.iter_mut().enumerate() {
            let x = S::from(j as u64 + 1);
            let piece = poly.iter().rev().fold(S::ZERO, |acc, a| acc * x + a);
            // The receiver checks the piece against the dealer's commitments.
            assert_eq!(g(&piece), eval_commit(&public, j + 1), "dealer sent a bad piece");
            *share += piece;
        }
        com.push(b64(point_bytes(&public)));
    }
    (KeyRecord { n, t, com, pok }, shares)
}
fn key_challenge(name: &str, eid: &str, dealer: usize, y: &P, a: &P) -> S {
    h2s(
        "ddv1/key",
        &[name.as_bytes(), eid.as_bytes(), &(dealer as u32).to_be_bytes(), &point_bytes([y, a])],
    )
}
fn eval_commit(com: &[P], at: usize) -> P {
    let x = S::from(at as u64);
    com.iter().rev().fold(P::identity(), |acc, c| acc * x + c)
}
impl KeyRecord {
    pub fn check(&self, name: &str, eid: &str) -> Res<PublicKeys> {
        if self.com.len() != self.n || self.pok.len() != self.n || self.t == 0 || self.t > self.n {
            return Err(format!("{name} key: wrong number of holders"));
        }
        let mut sum = vec![P::identity(); self.t];
        for d in 0..self.n {
            let com = points64(&self.com[d])?;
            let pok = scalars64(&self.pok[d])?;
            if com.len() != self.t || pok.len() != 2 {
                return Err(format!("{name} key: holder {} sent the wrong shape", d + 1));
            }
            let a = g(&pok[1]) - com[0] * pok[0];
            if key_challenge(name, eid, d + 1, &com[0], &a) != pok[0] {
                return Err(format!("{name} key: holder {} does not know their secret", d + 1));
            }
            for (s, c) in sum.iter_mut().zip(&com) {
                *s += c;
            }
        }
        Ok(PublicKeys {
            pk: sum[0],
            shares: (1..=self.n).map(|j| eval_commit(&sum, j)).collect(),
            t: self.t,
        })
    }
}

// --------------------------------------------- using a share, with a proof

/// Holder `i` raised a list of elements to their secret share.
#[derive(Clone, Serialize, Deserialize)]
pub struct Partial {
    pub i: usize,
    pub d: String,
    pub p: String,
}

fn batch_weights(ctx: &str, y: &P, bases: &[P], outs: &[P]) -> Vec<S> {
    let seed = hash512("ddv1/share-seed", &[ctx.as_bytes(), &point_bytes([y]), &point_bytes(bases), &point_bytes(outs)]);
    (0..bases.len()).map(|k| h2s("ddv1/share-weight", &[&seed, &(k as u32).to_be_bytes()])).collect()
}
fn share_challenge(ctx: &str, pts: [&P; 5]) -> S {
    h2s("ddv1/share", &[ctx.as_bytes(), &point_bytes(pts)])
}
/// One short proof covers the whole list, however long it is.
pub fn use_share(ctx: &str, i: usize, x: &S, bases: &[P]) -> Partial {
    let y = g(x);
    let outs: Vec<P> = bases.iter().map(|b| b * x).collect();
    let w = batch_weights(ctx, &y, bases, &outs);
    let (bb, dd) = (msm(&w, bases), msm(&w, &outs));
    let r = random_scalar();
    let c = share_challenge(ctx, [&y, &bb, &dd, &g(&r), &(bb * r)]);
    Partial { i, d: b64(point_bytes(&outs)), p: b64(scalar_bytes(&[c, r + c * x])) }
}
pub fn check_share(ctx: &str, y: &P, bases: &[P], part: &Partial) -> Res<Vec<P>> {
    let outs = points64(&part.d)?;
    let p = scalars64(&part.p)?;
    if outs.len() != bases.len() || p.len() != 2 {
        return Err(format!("share from holder {} has the wrong shape", part.i));
    }
    let w = batch_weights(ctx, y, bases, &outs);
    let (bb, dd) = (msm(&w, bases), msm(&w, &outs));
    let (c, z) = (p[0], p[1]);
    if share_challenge(ctx, [y, &bb, &dd, &(g(&z) - y * c), &(bb * z - dd * c)]) != c {
        return Err(format!("share from holder {} is false", part.i));
    }
    Ok(outs)
}
/// Check every share, then combine: returns base^secret for each base.
pub fn combine(ctx: &str, keys: &PublicKeys, bases: &[P], parts: &[Partial]) -> Res<Vec<P>> {
    if parts.len() < keys.t {
        return Err(format!("{} shares given, {} needed", parts.len(), keys.t));
    }
    let parts = &parts[..keys.t];
    let ids: Vec<usize> = parts.iter().map(|p| p.i).collect();
    for (k, i) in ids.iter().enumerate() {
        if *i == 0 || *i > keys.shares.len() || ids[..k].contains(i) {
            return Err("a holder is unknown or listed twice".into());
        }
    }
    let lists: Vec<Vec<P>> =
        parts.iter().map(|p| check_share(ctx, &keys.shares[p.i - 1], bases, p)).collect::<Res<_>>()?;
    let l = lagrange(&ids);
    Ok((0..bases.len()).map(|k| msm(&l, lists.iter().map(|v| &v[k]))).collect())
}
/// Open ciphertexts from the checked shares.
pub fn decrypt(ctx: &str, keys: &PublicKeys, cts: &[Ct], parts: &[Partial]) -> Res<Vec<P>> {
    let bases: Vec<P> = cts.iter().map(|c| c.a).collect();
    let masks = combine(ctx, keys, &bases, parts)?;
    Ok(cts.iter().zip(masks).map(|(c, m)| c.b - m).collect())
}

// ------------------------------------------- "one is later than the other"

/// Bits used when proving that one ballot came after another.
pub const ORDER_BITS: usize = 16;

/// Encrypt each bit of `v` and prove that each really is 0 or 1. Returns the
/// ciphertexts, the proofs, and the total randomness.
pub fn prove_bits(ctx: &str, pk: &P, v: u64) -> (Vec<Ct>, Vec<S>, S) {
    let one = g(&S::ONE);
    let (mut cts, mut proof, mut total) = (vec![], vec![], S::ZERO);
    for l in 0..ORDER_BITS {
        let bit = (v >> l) & 1 == 1;
        let r = random_scalar();
        let ct = Ct::enc(pk, &if bit { one } else { P::identity() }, &r);
        proof.extend(prove_choice(&format!("{ctx}/bit{l}"), pk, &ct, &[P::identity(), one], bit as usize, &r));
        total += r * S::from(1u64 << l);
        cts.push(ct);
    }
    (cts, proof, total)
}
/// Check the bits and return the ciphertext of the whole number.
pub fn check_bits(ctx: &str, pk: &P, cts: &[Ct], proof: &[S]) -> Res<Ct> {
    if cts.len() != ORDER_BITS || proof.len() != 4 * ORDER_BITS {
        return Err("order proof has the wrong shape".into());
    }
    let one = g(&S::ONE);
    let mut sum = Ct::open(&P::identity());
    for l in 0..ORDER_BITS {
        check_choice(&format!("{ctx}/bit{l}"), pk, &cts[l], &[P::identity(), one], &proof[4 * l..4 * l + 4])?;
        let w = S::from(1u64 << l);
        sum = Ct { a: sum.a + cts[l].a * w, b: sum.b + cts[l].b * w };
    }
    Ok(sum)
}

// ------------------------------------------------ "it is one of these"

fn choice_challenge(ctx: &str, pk: &P, ct: &Ct, opts: &[P], t: &[P]) -> S {
    h2s(
        "ddv1/choice",
        &[ctx.as_bytes(), &point_bytes([pk, &ct.a, &ct.b]), &point_bytes(opts), &point_bytes(t)],
    )
}
/// Prove that `ct` holds one of `opts` without saying which.
/// The proof is c_0, z_0, c_1, z_1, ...
pub fn prove_choice(ctx: &str, pk: &P, ct: &Ct, opts: &[P], pick: usize, r: &S) -> Vec<S> {
    let w = random_scalar();
    let mut cz: Vec<(S, S)> = opts.iter().map(|_| (random_scalar(), random_scalar())).collect();
    let mut t = vec![];
    for (m, o) in opts.iter().enumerate() {
        if m == pick {
            t.extend([g(&w), pk * w]);
        } else {
            let (c, z) = cz[m];
            t.extend([g(&z) - ct.a * c, pk * z - (ct.b - o) * c]);
        }
    }
    let total = choice_challenge(ctx, pk, ct, opts, &t);
    let others: S = cz.iter().enumerate().filter(|(m, _)| *m != pick).map(|(_, x)| x.0).sum();
    let c = total - others;
    cz[pick] = (c, w + c * r);
    cz.into_iter().flat_map(|(c, z)| [c, z]).collect()
}
pub fn check_choice(ctx: &str, pk: &P, ct: &Ct, opts: &[P], proof: &[S]) -> Res<()> {
    if proof.len() != 2 * opts.len() {
        return Err("choice proof has the wrong shape".into());
    }
    let mut t = vec![];
    for (o, cz) in opts.iter().zip(proof.chunks(2)) {
        let (c, z) = (cz[0], cz[1]);
        t.extend([g(&z) - ct.a * c, pk * z - (ct.b - o) * c]);
    }
    let total: S = proof.chunks(2).map(|x| x[0]).sum();
    if choice_challenge(ctx, pk, ct, opts, &t) != total {
        return Err("the sealed value is not one of the allowed choices".into());
    }
    Ok(())
}
