//! Every kind of entry on the public record. An entry is one line of JSON,
//! and the log hashes exactly those bytes.

use crate::{ballot::CardLine, elgamal::{KeyRecord, Partial}, shuffle::ShuffleProof};
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
pub struct AuditorInfo {
    pub name: String,
    pub key: String,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct CardSeal {
    pub id: String,
    pub c: String,
}
/// An auditor's signature.
#[derive(Clone, Serialize, Deserialize)]
pub struct Approval {
    pub a: usize,
    pub s: String,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Setup {
    pub eid: String,
    pub title: String,
    pub question: String,
    pub choices: Vec<String>,
    pub days: u32,
    pub holders: Vec<String>,
    pub mixers: Vec<String>,
    pub auditors: Vec<AuditorInfo>,
    /// Auditors who must agree.
    pub need: usize,
    /// Most test votes the auditors may cast.
    pub max_tests: usize,
    /// One sealed line for each person on the roll. No names.
    pub roll: Vec<String>,
    /// One sealed line for each printed card.
    pub cards: Vec<CardSeal>,
    pub lines: usize,
    pub rsa_n: String,
    pub code_key: KeyRecord,
    pub vote_key: KeyRecord,
    pub tag_key: KeyRecord,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Dropped {
    pub i: usize,
    pub later: usize,
    pub bits: String,
    pub p: String,
    pub dec: Vec<Partial>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "lowercase")]
pub enum Entry {
    Setup(Box<Setup>),
    /// Every key-holder opens a dummy vote before voting starts.
    Drill { shares: Vec<Partial> },
    Open { day: u32 },
    Draw { day: u32, who: String, ok: Vec<Approval> },
    TestDraw { day: u32, by: usize, card: String, c: String, ok: Vec<Approval> },
    Ballot { day: u32, ct: String, p: String, ok: Vec<Approval> },
    /// Voters who said their code was wrong. Claims, not proof. Added up at
    /// the end of the day, so a report can't be matched to a ballot.
    Report { day: u32, count: usize },
    Outage { day: u32 },
    Close { day: u32, ballots: usize },
    TestOpen { draw: usize, ballot: usize, token: String, nonce: String, salt: String, card: Vec<CardLine>, want: usize, got: usize, dec: Vec<Partial> },
    Mix { stage: usize, by: usize, out: String, p: ShuffleProof },
    Tags { raise: Vec<Partial>, dec: Vec<Partial>, tags: String },
    Repeats { keep: Vec<usize>, drop: Vec<Dropped> },
    Tokens { dec: Vec<Partial>, points: String, sigs: String, valid: Vec<bool> },
    Votes { dec: Vec<Partial>, picks: Vec<usize> },
    Result { counts: Vec<usize>, tests: usize, failed: usize, margin: usize, projected: usize, verdict: String },
}

/// The keys a checker must know in advance, from somewhere other than the log.
#[derive(Clone, Serialize, Deserialize)]
pub struct Policy {
    pub origin: String,
    pub log: String,
    pub witnesses: Vec<String>,
    pub quorum: usize,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct PublicRecord {
    pub policy: Policy,
    pub checkpoint: String,
    pub entries: Vec<String>,
}

/// The redo rule. Each altered ballot can move the gap between first and
/// second place by two: one vote lost here, one gained there.
pub fn redo(counts: &[usize], tests: usize, failed: usize) -> (usize, usize, &'static str) {
    let mut c = counts.to_vec();
    c.sort_unstable_by(|a, b| b.cmp(a));
    let margin = c[0] - c.get(1).copied().unwrap_or(0);
    let total: usize = counts.iter().sum();
    let projected = if tests == 0 { 0 } else { (failed * total).div_ceil(tests) };
    let verdict = match () {
        _ if failed > 0 && 2 * projected >= margin => "rerun",
        _ if margin == 0 => "tie",
        _ => "stands",
    };
    (margin, projected, verdict)
}
