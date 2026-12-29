//! The sealed ballot, the token inside it, and the mailed code card.

use crate::{base::*, blindrsa, elgamal::*};
use serde::{Deserialize, Serialize};

/// A ballot row: the token, its signature in nine pieces, and the vote.
pub const TOKEN_COLS: usize = 1 + blindrsa::CHUNKS;
pub const COLS: usize = TOKEN_COLS + 1;

pub fn choice_points(eid: &str, n: usize) -> Vec<P> {
    (0..n).map(|m| h2g("ddv1/vote", &[eid.as_bytes(), &(m as u32).to_be_bytes()])).collect()
}

/// A voting token. `t` never leaves the phone, not even to the auditors, so
/// nobody who sees the token can vote with it.
#[derive(Clone)]
pub struct Token {
    pub t: S,
    pub point: P,
    pub sig: Vec<u8>,
}
pub fn token_msg(eid: &str, point: &P) -> Vec<u8> {
    [b"ddv1 token\n", eid.as_bytes(), b"\n", point.compress().as_bytes()].concat()
}

#[derive(Clone)]
pub struct Sealed {
    pub row: Row,
    /// challenge, s_t, one number per token column, then the choice proof.
    pub proof: Vec<S>,
}
impl Sealed {
    pub fn hash(&self) -> [u8; 64] {
        hash512("ddv1/ballot-hash", &[&row_bytes([&self.row]), &scalar_bytes(&self.proof)])
    }
}
fn choice_ctx(eid: &str, row: &Row) -> String {
    format!("{eid}/ballot/{}", hex(&sha256(&row_bytes([row]))))
}
fn ballot_challenge(eid: &str, pk: &P, row: &Row, t: &[P], choice: &[S]) -> S {
    h2s(
        "ddv1/ballot",
        &[eid.as_bytes(), &point_bytes([pk]), &row_bytes([row]), &point_bytes(t), &scalar_bytes(choice)],
    )
}
/// Seal a vote. Also returns the randomness of the token columns, which the
/// phone shows the auditors so they can check the token.
pub fn seal(eid: &str, pk: &P, choices: &[P], token: &Token, pick: usize) -> (Sealed, Vec<S>, S) {
    let mut plain = vec![token.point];
    plain.extend(blindrsa::to_points(&token.sig));
    plain.push(choices[pick]);
    let rs: Vec<S> = plain.iter().map(|_| random_scalar()).collect();
    let row: Row = plain.iter().zip(&rs).map(|(m, r)| Ct::enc(pk, m, r)).collect();
    let r_vote = rs[TOKEN_COLS];
    let choice = prove_choice(&choice_ctx(eid, &row), pk, &row[TOKEN_COLS], choices, pick, &r_vote);
    let wt = random_scalar();
    let ws: Vec<S> = (0..TOKEN_COLS).map(|_| random_scalar()).collect();
    let mut t = vec![g(&wt) + pk * ws[0]];
    t.extend(ws.iter().map(g));
    let c = ballot_challenge(eid, pk, &row, &t, &choice);
    let mut proof = vec![c, wt + c * token.t];
    proof.extend(ws.iter().zip(&rs).map(|(w, r)| w + c * r));
    proof.extend(choice);
    (Sealed { row, proof }, rs[..TOKEN_COLS].to_vec(), r_vote)
}
/// Is this ballot well formed, and made by someone who holds the token's
/// secret? A copied or edited ballot fails.
pub fn check_ballot(eid: &str, pk: &P, choices: &[P], b: &Sealed) -> Res<()> {
    if b.row.len() != COLS || b.proof.len() != 2 + TOKEN_COLS + 2 * choices.len() {
        return Err("ballot has the wrong shape".into());
    }
    let (c, st) = (b.proof[0], b.proof[1]);
    let (ss, choice) = b.proof[2..].split_at(TOKEN_COLS);
    let mut t = vec![g(&st) + pk * ss[0] - b.row[0].b * c];
    t.extend(ss.iter().zip(&b.row).map(|(s, ct)| g(s) - ct.a * c));
    if ballot_challenge(eid, pk, &b.row, &t, choice) != c {
        return Err("the sender does not hold the token's secret".into());
    }
    check_choice(&choice_ctx(eid, &b.row), pk, &b.row[TOKEN_COLS], choices, choice)
}

// --------------------------------------------------------------- code card

/// One line of a card: good for one vote. Its key must be typed or scanned
/// before the phone can vote, so malware can't quietly vote again later.
#[derive(Clone, Serialize, Deserialize, PartialEq, Debug)]
pub struct CardLine {
    pub key: String,
    pub codes: Vec<String>,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Debug)]
pub struct Card {
    pub id: String,
    pub lines: Vec<CardLine>,
}
pub fn new_cast_key() -> String {
    const ABC: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let k: String = random::<12>().iter().map(|b| ABC[(b & 31) as usize] as char).collect();
    format!("{}-{}-{}", &k[..4], &k[4..8], &k[8..])
}
pub fn cast_secret(eid: &str, card: &str, line: usize, key: &str) -> S {
    let clean: String = key.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_uppercase()).collect();
    h2s("ddv1/cast-key", &[eid.as_bytes(), card.as_bytes(), &(line as u32).to_be_bytes(), clean.as_bytes()])
}
/// The input to the code function. Hashing here matters: without it, one
/// voter's codes could be turned into another's with simple arithmetic.
pub fn code_base(eid: &str, card: &str, line: usize, p: &P) -> P {
    h2g("ddv1/code", &[eid.as_bytes(), card.as_bytes(), &(line as u32).to_be_bytes(), &point_bytes([p])])
}
pub fn code_text(p: &P) -> String {
    let h = hash512("ddv1/code-text", &[&point_bytes([p])]);
    format!("{:04}", u64::from_be_bytes(h[..8].try_into().unwrap()) % 10_000)
}
pub fn card_commit(eid: &str, card: &Card, salt: &[u8]) -> [u8; 32] {
    let mut parts: Vec<&[u8]> = vec![eid.as_bytes(), salt, card.id.as_bytes()];
    for l in &card.lines {
        parts.push(l.key.as_bytes());
        parts.extend(l.codes.iter().map(|c| c.as_bytes()));
    }
    hash512("ddv1/card", &parts)[..32].try_into().unwrap()
}

/// Proof to the auditors that `p` is the sealed choice raised to the secret
/// of this card line. It gives them what they need for the code and nothing
/// they can turn back into the choice.
#[derive(Clone)]
pub struct CardProof {
    pub p: P,
    c: S,
    zk: S,
    zs: S,
}
fn card_challenge(ctx: &[&[u8]], pts: &[P]) -> S {
    let b = point_bytes(pts);
    let mut parts = ctx.to_vec();
    parts.push(&b);
    h2s("ddv1/card-proof", &parts)
}
pub fn prove_card(eid: &str, pk: &P, b: &Sealed, card: &str, line: usize, k: &S, m: &P, r: &S) -> CardProof {
    let v = b.row[TOKEN_COLS];
    let (p, big_k) = (m * k, g(k));
    let (wk, ws) = (random_scalar(), random_scalar());
    let t = [g(&wk), v.a * wk - g(&ws), v.b * wk - pk * ws];
    let l = (line as u32).to_be_bytes();
    let c = card_challenge(&[eid.as_bytes(), card.as_bytes(), &l, &b.hash()], &[big_k, p, t[0], t[1], t[2]]);
    CardProof { p, c, zk: wk + c * k, zs: ws + c * (k * r) }
}
pub fn check_card(eid: &str, pk: &P, b: &Sealed, card: &str, line: usize, big_k: &P, q: &CardProof) -> bool {
    let v = b.row[TOKEN_COLS];
    let t = [
        g(&q.zk) - big_k * q.c,
        v.a * q.zk - g(&q.zs),
        v.b * q.zk - pk * q.zs - q.p * q.c,
    ];
    let l = (line as u32).to_be_bytes();
    card_challenge(&[eid.as_bytes(), card.as_bytes(), &l, &b.hash()], &[*big_k, q.p, t[0], t[1], t[2]]) == q.c
}
