//! The separate parties. Each struct holds only what that party would know,
//! and they talk only through the messages below.

use crate::{ballot::*, base::*, blindrsa::*, elgamal::*, log, record::*};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use std::collections::{HashMap, HashSet};

pub fn new_signing_key() -> SigningKey {
    SigningKey::from_bytes(&random::<32>())
}
fn draw_msg(eid: &str, who: &str) -> [u8; 64] {
    hash512("ddv1/ok-draw", &[eid.as_bytes(), who.as_bytes()])
}
fn test_msg(eid: &str, by: usize, card: &str, c: &str) -> [u8; 64] {
    hash512("ddv1/ok-test", &[eid.as_bytes(), &(by as u32).to_be_bytes(), card.as_bytes(), c.as_bytes()])
}
fn ballot_msg(eid: &str, b: &Sealed) -> [u8; 64] {
    hash512("ddv1/ok-ballot", &[eid.as_bytes(), &b.hash()])
}
/// Which auditors truly signed `msg`? Errors unless enough did.
fn check_ok(setup: &Setup, msg: &[u8], ok: &[Approval]) -> Res<()> {
    let mut seen = HashSet::new();
    for o in ok {
        let a = setup.auditors.get(o.a).ok_or("unknown auditor")?;
        let k: [u8; 32] = unb64(&a.key)?.try_into().map_err(|_| "bad auditor key")?;
        let k = VerifyingKey::from_bytes(&k).map_err(|_| "bad auditor key")?;
        let s = Signature::from_slice(&unb64(&o.s)?).map_err(|_| "bad signature")?;
        k.verify_strict(msg, &s).map_err(|_| format!("signature of {} is false", a.name))?;
        seen.insert(o.a);
    }
    if seen.len() < setup.need {
        return Err(format!("{} auditors agreed, {} needed", seen.len(), setup.need));
    }
    Ok(())
}
pub fn check_draw_ok(s: &Setup, who: &str, ok: &[Approval]) -> Res<()> {
    check_ok(s, &draw_msg(&s.eid, who), ok)
}
pub fn check_test_ok(s: &Setup, by: usize, card: &str, c: &str, ok: &[Approval]) -> Res<()> {
    check_ok(s, &test_msg(&s.eid, by, card, c), ok)
}
pub fn check_ballot_ok(s: &Setup, b: &Sealed, ok: &[Approval]) -> Res<()> {
    check_ok(s, &ballot_msg(&s.eid, b), ok)
}

// ---------------------------------------------------------------- messages

/// "I am member X, please sign this blinded number", signed with their ID.
#[derive(Clone)]
pub struct DrawRequest {
    pub member: String,
    pub blinded: Vec<u8>,
    pub id_sig: Vec<u8>,
}
pub fn id_msg(eid: &str, member: &str, blinded: &[u8]) -> [u8; 64] {
    hash512("ddv1/id-draw", &[eid.as_bytes(), member.as_bytes(), blinded])
}
#[derive(Clone)]
pub struct Submission {
    pub ballot: Sealed,
    pub card: String,
    pub line: usize,
    pub proof: CardProof,
    pub token: P,
    pub sig: Vec<u8>,
    /// Randomness of the token columns only, never of the vote.
    pub opening: Vec<S>,
}
#[derive(Clone)]
pub struct RollLine {
    pub id_key: VerifyingKey,
    pub who: String,
}

/// What every party knows once setup is public.
#[derive(Clone)]
pub struct Shared {
    pub setup: Setup,
    pub rsa: RsaPublic,
    pub vote: PublicKeys,
    pub tag: PublicKeys,
    pub code: PublicKeys,
    pub choices: Vec<P>,
}

// ----------------------------------------------------------------- auditor

/// One of the rival auditors. Any `need` of them, together, can hand out a
/// token, accept a ballot or work out a code. Each also watches the log.
#[derive(Clone)]
pub struct Auditor {
    pub idx: usize,
    pub name: String,
    pub online: bool,
    pub sign: SigningKey,
    pub witness: SigningKey,
    pub witness_name: String,
    rsa: RsaShare,
    code: S,
    roll: HashMap<String, RollLine>,
    card_keys: HashMap<(String, usize), P>,
    drawn: HashMap<String, Vec<u8>>,
    /// Draws seen on the public record, whoever signed them.
    logged: HashSet<String>,
    tests: usize,
    used: HashSet<(String, usize)>,
    waiting: HashMap<[u8; 64], (String, usize, P)>,
    seen: (usize, log::Hash),
}
impl Auditor {
    pub fn new(idx: usize, name: &str, witness_name: &str, rsa: RsaShare, code: S) -> Auditor {
        Auditor {
            idx,
            name: name.into(),
            online: true,
            sign: new_signing_key(),
            witness: new_signing_key(),
            witness_name: witness_name.into(),
            rsa,
            code,
            roll: HashMap::new(),
            card_keys: HashMap::new(),
            drawn: HashMap::new(),
            logged: HashSet::new(),
            tests: 0,
            used: HashSet::new(),
            waiting: HashMap::new(),
            seen: (0, log::root(&[])),
        }
    }
    pub fn learn(&mut self, roll: HashMap<String, RollLine>, card_keys: HashMap<(String, usize), P>) {
        self.roll = roll;
        self.card_keys = card_keys;
    }
    fn ok(&self, msg: &[u8]) -> Approval {
        Approval { a: self.idx, s: b64(self.sign.sign(msg).to_bytes()) }
    }
    /// The code key's part, used by the print office before voting starts.
    pub fn print_part(&self, bases: &[P]) -> Partial {
        use_share("print", self.idx + 1, &self.code, bases)
    }
    /// Sign a blinded token for a person on the roll. One person, one token.
    pub fn issue(&mut self, sh: &Shared, q: &DrawRequest) -> Res<(String, Approval, (usize, Vec<u8>))> {
        let line = self.roll.get(&q.member).ok_or("not on the roll")?.clone();
        let sig = Signature::from_slice(&q.id_sig).map_err(|_| "bad ID signature")?;
        line.id_key
            .verify(&id_msg(&sh.setup.eid, &q.member, &q.blinded), &sig)
            .map_err(|_| "the ID signature is false")?;
        match self.drawn.get(&q.member) {
            Some(b) if *b != q.blinded => return Err("this person already drew their token".into()),
            None if self.logged.contains(&line.who) => return Err("this person already drew their token".into()),
            _ => self.drawn.insert(q.member.clone(), q.blinded.clone()),
        };
        let part = sign_part(&sh.rsa, &self.rsa, sh.setup.auditors.len(), &q.blinded);
        Ok((line.who.clone(), self.ok(&draw_msg(&sh.setup.eid, &line.who)), part))
    }
    /// Auditors watch the record, so one who was not asked still knows.
    pub fn saw_draw(&mut self, who: &str) {
        self.logged.insert(who.into());
    }
    /// Sign a blinded token for another auditor's test vote.
    pub fn issue_test(&mut self, sh: &Shared, by: usize, card: &str, c: &str, blinded: &[u8]) -> Res<(Approval, (usize, Vec<u8>))> {
        if self.tests >= sh.setup.max_tests {
            return Err("all test votes are used up".into());
        }
        self.tests += 1;
        let part = sign_part(&sh.rsa, &self.rsa, sh.setup.auditors.len(), blinded);
        Ok((self.ok(&test_msg(&sh.setup.eid, by, card, c)), part))
    }
    /// What a dishonest auditor could do alone: sign anything.
    pub fn rogue_part(&self, sh: &Shared, blinded: &[u8]) -> (usize, Vec<u8>) {
        sign_part(&sh.rsa, &self.rsa, sh.setup.auditors.len(), blinded)
    }
    /// Check a ballot at the door.
    pub fn accept(&mut self, sh: &Shared, q: &Submission) -> Res<Approval> {
        let eid = &sh.setup.eid;
        check_ballot(eid, &sh.vote.pk, &sh.choices, &q.ballot)?;
        if !verify(&sh.rsa, &token_msg(eid, &q.token), &q.sig) {
            return Err("the token was not signed by enough auditors".into());
        }
        let mut plain = vec![q.token];
        plain.extend(to_points(&q.sig));
        if q.opening.len() != TOKEN_COLS
            || (0..TOKEN_COLS).any(|i| Ct::enc(&sh.vote.pk, &plain[i], &q.opening[i]) != q.ballot.row[i])
        {
            return Err("the sealed token is not the one shown".into());
        }
        let at = (q.card.clone(), q.line);
        let k = self.card_keys.get(&at).ok_or("no such card line")?;
        if !check_card(eid, &sh.vote.pk, &q.ballot, &q.card, q.line, k, &q.proof) {
            return Err("the card's cast key for this line was not entered".into());
        }
        if self.used.contains(&at) {
            return Err("this card line was already used".into());
        }
        self.used.insert(at);
        self.waiting.insert(q.ballot.hash(), (q.card.clone(), q.line, q.proof.p));
        Ok(self.ok(&ballot_msg(eid, &q.ballot)))
    }
    /// Give out this auditor's part of the code, but only once the ballot is
    /// on a co-signed record. So a right code also means "stored".
    pub fn code_part(&mut self, sh: &Shared, policy: &Policy, note: &str, entry: &str, i: usize, path: &[log::Hash], h: &[u8; 64]) -> Res<Partial> {
        let (_, size, root, by) = log::open_checkpoint(note, &policy.log, &policy.witnesses)?;
        if by.len() < policy.quorum || !log::check_inclusion(i, size, &log::leaf(entry.as_bytes()), path, &root) {
            return Err("the ballot is not on a co-signed record".into());
        }
        let Ok(Entry::Ballot { ct, p, .. }) = serde_json::from_str(entry) else {
            return Err("that entry is not a ballot".into());
        };
        let b = read_ballot(&ct, &p)?;
        if b.hash() != *h {
            return Err("that entry is a different ballot".into());
        }
        let (card, line, p) = self.waiting.remove(h).ok_or("no code is waiting for this ballot")?;
        let base = code_base(&sh.setup.eid, &card, line, &p);
        Ok(use_share("code", self.idx + 1, &self.code, &[base]))
    }
    /// Co-sign a new checkpoint, only if everything seen before is unchanged.
    pub fn cosign(&mut self, time: u64, origin: &str, size: usize, root: &log::Hash, proof: &[log::Hash]) -> Res<String> {
        let (m, old) = self.seen;
        if size < m {
            return Err(format!("the record shrank from {m} to {size} entries"));
        }
        if !log::check_consistency(m, size, &old, root, proof) {
            return Err(format!("one of the first {m} entries was changed"));
        }
        self.seen = (size, *root);
        Ok(log::cosign(&self.witness_name, &self.witness, time, &log::body(origin, size, root)))
    }
    /// Only for the demo of a corrupt witness: sign without looking back.
    pub fn forget(&mut self) {
        self.seen = (0, log::root(&[]));
    }
    pub fn last_seen(&self) -> usize {
        self.seen.0
    }
}

pub fn read_ballot(ct: &str, p: &str) -> Res<Sealed> {
    let mut rows = read_rows(&unb64(ct)?, COLS)?;
    if rows.len() != 1 {
        return Err("a ballot is one row".into());
    }
    Ok(Sealed { row: rows.remove(0), proof: scalars64(p)? })
}

// ------------------------------------------------------------- key-holders

#[derive(Clone)]
pub struct Holder {
    pub i: usize,
    pub name: String,
    pub lost: bool,
    vote: S,
    tag: S,
}
impl Holder {
    pub fn new(i: usize, name: &str, vote: S, tag: S) -> Holder {
        Holder { i, name: name.into(), lost: false, vote, tag }
    }
    pub fn open_part(&self, ctx: &str, bases: &[P]) -> Partial {
        use_share(ctx, self.i, &self.vote, bases)
    }
    pub fn tag_part(&self, ctx: &str, bases: &[P]) -> Partial {
        use_share(ctx, self.i, &self.tag, bases)
    }
}

// ------------------------------------------------------------------ voter

/// A member and their phone.
#[derive(Clone)]
pub struct Voter {
    pub member: String,
    pub id: SigningKey,
    pub card: Card,
    pub token: Option<Token>,
    pub next_line: usize,
}
impl Voter {
    /// Start drawing a token: returns the request and what the phone keeps.
    pub fn ask(&self, sh: &Shared) -> (DrawRequest, S, Blinding) {
        let t = random_scalar();
        let (blinded, keep) = blind(&sh.rsa, &token_msg(&sh.setup.eid, &g(&t)));
        let id_sig = self.id.sign(&id_msg(&sh.setup.eid, &self.member, &blinded)).to_bytes().to_vec();
        (DrawRequest { member: self.member.clone(), blinded, id_sig }, t, keep)
    }
}
pub fn finish_token(sh: &Shared, t: S, keep: &Blinding, blinded: &[u8], parts: &[(usize, Vec<u8>)]) -> Res<Token> {
    let need = sh.setup.need;
    let point = g(&t);
    // If an auditor sent a bad part, some other set of `need` still works.
    for set in subsets(parts.len(), need) {
        let some: Vec<_> = set.iter().map(|&i| parts[i].clone()).collect();
        if let Some(b) = join_parts(&sh.rsa, sh.setup.auditors.len(), blinded, &some) {
            let sig = unblind(&sh.rsa, keep, &b);
            if verify(&sh.rsa, &token_msg(&sh.setup.eid, &point), &sig) {
                return Ok(Token { t, point, sig });
            }
        }
    }
    Err("the auditors' parts do not make a valid token".into())
}
fn subsets(n: usize, k: usize) -> Vec<Vec<usize>> {
    (0usize..1 << n)
        .filter(|m| m.count_ones() as usize == k)
        .map(|m| (0..n).filter(|i| m >> i & 1 == 1).collect())
        .collect()
}
/// Everything the phone sends for one vote.
pub fn prepare(sh: &Shared, token: &Token, card: &str, line: usize, key: &str, pick: usize) -> Submission {
    let eid = &sh.setup.eid;
    let (ballot, opening, r) = seal(eid, &sh.vote.pk, &sh.choices, token, pick);
    let k = cast_secret(eid, card, line, key);
    let proof = prove_card(eid, &sh.vote.pk, &ballot, card, line, &k, &sh.choices[pick], &r);
    Submission { ballot, card: card.into(), line, proof, token: token.point, sig: token.sig.clone(), opening }
}
