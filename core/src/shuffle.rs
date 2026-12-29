//! Verifiable shuffle (Terelius and Wikström 2010, in the form written out by
//! Haenni, Locher, Koenig and Dubuis 2017), extended to rows of many
//! ciphertexts that must move together.

use crate::{base::*, elgamal::*};
use curve25519_dalek::traits::Identity;
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
pub struct ShuffleProof {
    /// Commitment to the order.
    pub c: String,
    /// Commitment chain.
    pub h: String,
    /// challenge, s1, s2, s3, s4 for each column, then the two lists of N.
    pub s: String,
}

/// Bases nobody can have tampered with: each is a hash. (The 2019 Swiss
/// system let the mixer pick these, which allowed a forged shuffle.)
fn bases(eid: &str, n: usize) -> Vec<P> {
    (0..=n).map(|i| h2g("ddv1/shuffle-base", &[eid.as_bytes(), &(i as u32).to_be_bytes()])).collect()
}
fn weights(ctx: &str, pk: &P, input: &[u8], output: &[u8], c: &[P]) -> Vec<S> {
    let seed = hash512("ddv1/shuffle-seed", &[ctx.as_bytes(), &point_bytes([pk]), input, output, &point_bytes(c)]);
    (0..c.len()).map(|i| h2s("ddv1/shuffle-weight", &[&seed, &(i as u32).to_be_bytes()])).collect()
}
fn challenge(ctx: &str, pk: &P, input: &[u8], output: &[u8], c: &[P], h: &[P], t: &[P]) -> S {
    h2s(
        "ddv1/shuffle",
        &[ctx.as_bytes(), &point_bytes([pk]), input, output, &point_bytes(c), &point_bytes(h), &point_bytes(t)],
    )
}
fn column(rows: &[Row], w: usize, second: bool) -> Vec<P> {
    rows.iter().map(|r| if second { r[w].b } else { r[w].a }).collect()
}

/// Re-encrypt and reorder the rows. Only the returned proof leaves the mixer.
pub fn mix(ctx: &str, eid: &str, pk: &P, input: &[Row]) -> (Vec<Row>, ShuffleProof) {
    let n = input.len();
    let width = input.first().map_or(0, |r| r.len());
    let mut perm: Vec<usize> = (0..n).collect();
    shuffle_in_place(&mut perm);
    let rho: Vec<Vec<S>> = (0..n).map(|_| (0..width).map(|_| random_scalar()).collect()).collect();
    let output: Vec<Row> = (0..n)
        .map(|i| {
            input[perm[i]]
                .iter()
                .zip(&rho[i])
                .map(|(c, r)| Ct { a: c.a + g(r), b: c.b + pk * r })
                .collect()
        })
        .collect();
    let proof = prove(ctx, eid, pk, input, &output, &perm, &rho);
    (output, proof)
}

pub fn prove(ctx: &str, eid: &str, pk: &P, input: &[Row], output: &[Row], perm: &[usize], rho: &[Vec<S>]) -> ShuffleProof {
    let n = input.len();
    let width = input.first().map_or(0, |r| r.len());
    let hs = bases(eid, n);
    let (inb, outb) = (row_bytes(input), row_bytes(output));

    let mut c = vec![P::identity(); n];
    let mut r = vec![S::ZERO; n];
    for i in 0..n {
        let x = random_scalar();
        r[perm[i]] = x;
        c[perm[i]] = g(&x) + hs[i + 1];
    }
    let u = weights(ctx, pk, &inb, &outb, &c);
    let up: Vec<S> = perm.iter().map(|&j| u[j]).collect();

    let mut chain = vec![];
    let mut rh = vec![];
    let mut prev = hs[0];
    for x in &up {
        let k = random_scalar();
        prev = g(&k) + prev * x;
        chain.push(prev);
        rh.push(k);
    }
    // v_i is the product of the later weights.
    let mut v = vec![S::ONE; n];
    for i in (0..n.saturating_sub(1)).rev() {
        v[i] = up[i + 1] * v[i + 1];
    }
    let r_bar: S = r.iter().sum();
    let r_hat: S = rh.iter().zip(&v).map(|(a, b)| a * b).sum();
    let r_til: S = r.iter().zip(&u).map(|(a, b)| a * b).sum();
    let r_col: Vec<S> = (0..width).map(|w| rho.iter().zip(&up).map(|(a, b)| a[w] * b).sum()).collect();

    let (w1, w2, w3) = (random_scalar(), random_scalar(), random_scalar());
    let w4: Vec<S> = (0..width).map(|_| random_scalar()).collect();
    let wh: Vec<S> = (0..n).map(|_| random_scalar()).collect();
    let wp: Vec<S> = (0..n).map(|_| random_scalar()).collect();

    let mut t = vec![g(&w1), g(&w2), g(&w3) + msm(&wp, &hs[1..])];
    for w in 0..width {
        t.push(msm(&wp, &column(output, w, false)) - g(&w4[w]));
        t.push(msm(&wp, &column(output, w, true)) - pk * w4[w]);
    }
    for i in 0..n {
        t.push(g(&wh[i]) + if i == 0 { hs[0] } else { chain[i - 1] } * wp[i]);
    }
    let ch = challenge(ctx, pk, &inb, &outb, &c, &chain, &t);

    let mut s = vec![ch, w1 + ch * r_bar, w2 + ch * r_hat, w3 + ch * r_til];
    s.extend((0..width).map(|w| w4[w] + ch * r_col[w]));
    s.extend((0..n).map(|i| wh[i] + ch * rh[i]));
    s.extend((0..n).map(|i| wp[i] + ch * up[i]));
    ShuffleProof { c: b64(point_bytes(&c)), h: b64(point_bytes(&chain)), s: b64(scalar_bytes(&s)) }
}

pub fn check(ctx: &str, eid: &str, pk: &P, input: &[Row], output: &[Row], proof: &ShuffleProof) -> Res<()> {
    let n = input.len();
    let width = input.first().map_or(0, |r| r.len());
    let (c, chain, s) = (points64(&proof.c)?, points64(&proof.h)?, scalars64(&proof.s)?);
    if output.len() != n
        || c.len() != n
        || chain.len() != n
        || s.len() != 4 + width + 2 * n
        || input.iter().chain(output).any(|r| r.len() != width)
    {
        return Err("shuffle has the wrong shape".into());
    }
    if n == 0 {
        return Ok(());
    }
    let hs = bases(eid, n);
    let (inb, outb) = (row_bytes(input), row_bytes(output));
    let u = weights(ctx, pk, &inb, &outb, &c);
    let ch = s[0];
    let (s4, rest) = s[4..].split_at(width);
    let (sh, sp) = rest.split_at(n);

    let c_bar: P = c.iter().sum::<P>() - hs[1..].iter().sum::<P>();
    let prod: S = u.iter().product();
    let c_hat = chain[n - 1] - hs[0] * prod;
    let c_til = msm(&u, &c);

    let mut t = vec![
        g(&s[1]) - c_bar * ch,
        g(&s[2]) - c_hat * ch,
        g(&s[3]) + msm(sp, &hs[1..]) - c_til * ch,
    ];
    for w in 0..width {
        for second in [false, true] {
            let before = msm(&u, &column(input, w, second));
            let base = if second { pk * s4[w] } else { g(&s4[w]) };
            t.push(msm(sp, &column(output, w, second)) - base - before * ch);
        }
    }
    for i in 0..n {
        let prev = if i == 0 { hs[0] } else { chain[i - 1] };
        t.push(g(&sh[i]) + msm(&[sp[i], -ch], [&prev, &chain[i]]));
    }
    if challenge(ctx, pk, &inb, &outb, &c, &chain, &t) != ch {
        return Err("the shuffle changed, added or dropped a row".into());
    }
    Ok(())
}
