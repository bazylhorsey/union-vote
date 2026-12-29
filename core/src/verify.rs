//! Re-check a whole election from the public record alone. This file uses
//! nothing private and shares no logic with the code that ran the election,
//! apart from the crypto modules. `checker/` holds a second program, in Go.

use crate::{ballot::*, base::*, blindrsa, elgamal::*, log, record::*, roles::*, shuffle};
use curve25519_dalek::traits::Identity;
use serde::Serialize;
use std::{
    cell::Cell,
    collections::{HashMap, HashSet},
};

#[derive(Clone, Serialize)]
pub struct Check {
    pub id: &'static str,
    /// None means the election has not got that far.
    pub ok: Option<bool>,
    pub detail: String,
}
pub const CHECKS: [&str; 10] =
    ["record", "keys", "draws", "ballots", "tests", "shuffles", "repeats", "tokens", "count", "rule"];

struct Seen {
    voters: usize,
    tests: Vec<(usize, usize, String, String)>, // entry, by, card, commitment
    ballots: Vec<(usize, Sealed)>,
}

pub fn verify(rec: &PublicRecord) -> Vec<Check> {
    let (mut passed, now) = (HashMap::new(), Cell::new(CHECKS[0]));
    let stopped = run(rec, &mut passed, &now).err();
    CHECKS
        .iter()
        .map(|&id| match (passed.remove(id), &stopped) {
            (Some(detail), _) => Check { id, ok: Some(true), detail },
            (None, Some(Stop::Failed(e))) if now.get() == id => Check { id, ok: Some(false), detail: e.clone() },
            (None, Some(Stop::Failed(_))) => Check { id, ok: None, detail: "Not reached.".into() },
            (None, _) => Check { id, ok: None, detail: "Not yet: the count has not happened.".into() },
        })
        .collect()
}
enum Stop {
    Failed(String),
    Early,
}
impl From<String> for Stop {
    fn from(s: String) -> Stop {
        Stop::Failed(s)
    }
}
impl From<&str> for Stop {
    fn from(s: &str) -> Stop {
        Stop::Failed(s.into())
    }
}
fn ensure(ok: bool, why: impl Into<String>) -> Result<(), Stop> {
    if ok { Ok(()) } else { Err(Stop::Failed(why.into())) }
}

fn run(rec: &PublicRecord, passed: &mut HashMap<&'static str, String>, now: &Cell<&'static str>) -> Result<(), Stop> {
    let mut pass = |id: &'static str, detail: String| {
        passed.insert(id, detail);
    };

    // record: the entries are the ones the log and the witnesses signed.
    let pol = &rec.policy;
    let (origin, size, root, by) = log::open_checkpoint(&rec.checkpoint, &pol.log, &pol.witnesses)?;
    ensure(origin == pol.origin, "this is a different log")?;
    ensure(size == rec.entries.len(), format!("the checkpoint covers {size} entries, the file has {}", rec.entries.len()))?;
    let leaves: Vec<_> = rec.entries.iter().map(|e| log::leaf(e.as_bytes())).collect();
    ensure(log::root(&leaves) == root, "an entry was changed after it was signed")?;
    ensure(by.len() >= pol.quorum, format!("{} witnesses signed, {} needed", by.len(), pol.quorum))?;
    pass("record", format!("{size} entries match a checkpoint signed by {} of {} witnesses.", by.len(), pol.witnesses.len()));

    now.set("keys");
    let entries: Vec<Entry> = rec
        .entries
        .iter()
        .enumerate()
        .map(|(i, e)| serde_json::from_str(e).map_err(|_| Stop::Failed(format!("entry {i} can't be read"))))
        .collect::<Result<_, _>>()?;

    // keys
    let Some(Entry::Setup(s)) = entries.first() else { return Err("the record does not start with a setup".into()) };
    let eid = s.eid.as_str();
    let vote = s.vote_key.check("vote", eid)?;
    let tag = s.tag_key.check("tag", eid)?;
    let code = s.code_key.check("code", eid)?;
    ensure(
        s.vote_key.n == s.holders.len() && s.tag_key.n == s.holders.len() && s.tag_key.t == s.vote_key.t,
        "the keys do not match the list of key-holders",
    )?;
    ensure(code.shares.len() == s.auditors.len() && code.t == s.need, "the code key does not match the auditors")?;
    ensure(2 * s.need > s.auditors.len() && s.choices.len() >= 2, "the setup is not sound")?;
    let rsa = blindrsa::RsaPublic::from_bytes(&unb64(&s.rsa_n)?);
    ensure(rsa.n.bits() as usize == blindrsa::BITS, "the token key has the wrong size")?;
    let choices = choice_points(eid, s.choices.len());
    let Some(Entry::Drill { shares }) = entries.get(1) else { return Err("there was no key drill".into()) };
    let dummy = drill_vote(eid, &vote.pk);
    let mut drilled = HashSet::new();
    for p in shares {
        ensure(p.i >= 1 && p.i <= s.holders.len(), "unknown key-holder in the drill")?;
        check_share(&format!("{eid}/drill"), &vote.shares[p.i - 1], &[dummy.a], p)?;
        drilled.insert(p.i);
    }
    ensure(drilled.len() == s.holders.len(), "a key-holder skipped the drill")?;
    ensure(matches!(entries.get(2), Some(Entry::Open { day: 1 })), "voting was not opened")?;
    pass("keys", format!("{} key-holders made the key together, and all of them opened a dummy vote.", s.holders.len()));

    // draws and ballots, in order, until the close
    now.set("draws");
    let mut seen = Seen { voters: 0, tests: vec![], ballots: vec![] };
    let roll: HashSet<&String> = s.roll.iter().collect();
    let mut drew = HashSet::new();
    let mut bad_ballot: Option<Stop> = None;
    let mut day = 1;
    let mut at = 3;
    let mut step = |d: u32| -> Result<(), Stop> {
        ensure(d >= day && d <= s.days, "the days are out of order")?;
        day = d;
        Ok(())
    };
    while let Some(e) = entries.get(at) {
        match e {
            Entry::Draw { day, who, ok } => {
                step(*day)?;
                ensure(roll.contains(who), format!("entry {at}: this person is not on the roll"))?;
                ensure(drew.insert(who), format!("entry {at}: this person drew twice"))?;
                check_draw_ok(s, who, ok)?;
                seen.voters += 1;
            }
            Entry::TestDraw { day, by, card, c, ok } => {
                step(*day)?;
                check_test_ok(s, *by, card, c, ok)?;
                seen.tests.push((at, *by, card.clone(), c.clone()));
            }
            Entry::Ballot { day, ct, p, ok } => {
                step(*day)?;
                let one = || -> Result<Sealed, Stop> {
                    let b = read_ballot(ct, p)?;
                    check_ballot(eid, &vote.pk, &choices, &b)?;
                    check_ballot_ok(s, &b, ok)?;
                    Ok(b)
                };
                match one() {
                    Ok(b) => seen.ballots.push((at, b)),
                    Err(Stop::Failed(x)) if bad_ballot.is_none() => bad_ballot = Some(Stop::Failed(format!("entry {at}: {x}"))),
                    _ => {}
                }
            }
            Entry::Report { day, .. } | Entry::Outage { day } => step(*day)?,
            _ => break,
        }
        at += 1;
    }
    ensure(seen.tests.len() <= s.max_tests, "too many test votes")?;
    pass("draws", format!(
        "{} members drew one token each, out of {} on the roll. Auditors drew {} for test votes.",
        seen.voters,
        s.roll.len(),
        seen.tests.len()
    ));
    now.set("ballots");
    if let Some(e) = bad_ballot {
        return Err(e);
    }
    let unique: HashSet<_> = seen.ballots.iter().map(|(_, b)| b.hash()).collect();
    ensure(unique.len() == seen.ballots.len(), "the same ballot is listed twice")?;
    pass("ballots", format!("{} sealed ballots are well formed and were accepted by enough auditors.", seen.ballots.len()));

    now.set("tests");
    let Some(e) = entries.get(at) else { return Err(Stop::Early) };
    let Entry::Close { ballots, .. } = e else { return Err(format!("entry {at} does not belong here").into()) };
    ensure(*ballots == seen.ballots.len(), "the closing entry has the wrong number of ballots")?;
    at += 1;

    // tests
    let mut opened: HashMap<usize, usize> = HashMap::new();
    let (mut tests, mut failed) = (0, 0);
    while let Some(Entry::TestOpen { draw, ballot, token, nonce, salt, card, want, got, dec }) = entries.get(at) {
        let t = seen.tests.iter().find(|t| t.0 == *draw).ok_or("an opened test was never drawn")?;
        let b = &seen.ballots.iter().find(|b| b.0 == *ballot).ok_or("an opened test has no ballot")?.1;
        ensure(ballot > draw && opened.insert(*ballot, *draw).is_none(), "a test vote was opened twice")?;
        ensure(opened.values().filter(|d| *d == draw).count() == 1, "a test vote was opened twice")?;
        ensure(test_commit(eid, &unb64(token)?, &unb64(nonce)?) == t.3, "a test token does not match its sealed line")?;
        let seal = s.cards.iter().find(|c| c.id == t.2).ok_or("a test used an unknown card")?;
        let full = Card { id: t.2.clone(), lines: card.clone() };
        ensure(b64(card_commit(eid, &full, &unb64(salt)?)) == seal.c, "a test card does not match its sealed line")?;
        let cts = [b.row[0], b.row[TOKEN_COLS]];
        let m = decrypt(&format!("{eid}/test/{ballot}"), &vote, &cts, dec)?;
        ensure(point_bytes([&m[0]]) == unb64(token)?, "that ballot is not the test vote it is said to be")?;
        ensure(choices.get(*got) == Some(&m[1]), "a test vote was opened wrongly")?;
        ensure(lottery(eid, &log::root(&leaves[..=*draw]), s.choices.len()) == *want, "a test vote was not cast as drawn")?;
        tests += 1;
        failed += (want != got) as usize;
        at += 1;
    }
    if entries.get(at).is_none() {
        return Err(Stop::Early);
    }
    ensure(tests == seen.tests.len(), "a test vote was never opened")?;
    pass("tests", if failed == 0 {
        format!("All {tests} test votes were stored exactly as cast.")
    } else {
        format!("{failed} of {tests} test votes were stored as a different choice. That is proof of tampering.")
    });

    // shuffles, repeats, tokens, count: replayed in the order they happened.
    let mut rows: Vec<Row> = seen
        .ballots
        .iter()
        .filter(|(i, _)| !opened.contains_key(i))
        .enumerate()
        .map(|(k, (_, b))| {
            let mut r = b.row.clone();
            r.push(Ct::open(&g(&S::from(k as u64 + 1))));
            r
        })
        .collect();
    let voted = rows.len();
    let mixes = |stage: usize, rows: &mut Vec<Row>, at: &mut usize| -> Result<(), Stop> {
        now.set("shuffles");
        let width = rows.first().map_or(1, |r| r.len());
        for m in 0..s.mixers.len() {
            let Some(e) = entries.get(*at) else { return Err(Stop::Early) };
            let Entry::Mix { stage: st, by, out, p } = e else { return Err(format!("shuffle {stage} is missing").into()) };
            ensure(*st == stage && *by == m, "the shuffles are out of order")?;
            let next = read_rows(&unb64(out)?, width)?;
            shuffle::check(&format!("{eid}/mix/{stage}/{m}"), eid, &vote.pk, rows, &next, p)
                .map_err(|x| Stop::Failed(format!("shuffle {stage} by {}: {x}", s.mixers[m])))?;
            *rows = next;
            *at += 1;
        }
        Ok(())
    };

    mixes(1, &mut rows, &mut at)?;
    now.set("repeats");
    let Some(e) = entries.get(at) else { return Err(Stop::Early) };
    let Entry::Tags { raise, dec, tags } = e else { return Err("the token tags are missing".into()) };
    let ab: Vec<P> = rows.iter().flat_map(|r| [r[0].a, r[0].b]).collect();
    let raised = combine(&format!("{eid}/tag"), &tag, &ab, raise)?;
    let raised: Vec<Ct> = raised.chunks(2).map(|c| Ct { a: c[0], b: c[1] }).collect();
    let mine = decrypt(&format!("{eid}/tags"), &vote, &raised, dec)?;
    ensure(point_bytes(&mine) == unb64(tags)?, "the token tags are wrong")?;
    at += 1;

    let Some(e) = entries.get(at) else { return Err(Stop::Early) };
    let Entry::Repeats { keep, drop } = e else { return Err("the list of repeats is missing".into()) };
    let kept: HashSet<_> = keep.iter().copied().collect();
    let gone: HashSet<_> = drop.iter().map(|d| d.i).collect();
    ensure(
        kept.len() == keep.len() && gone.len() == drop.len() && kept.is_disjoint(&gone)
            && kept.len() + gone.len() == rows.len() && kept.iter().chain(&gone).all(|i| *i < rows.len()),
        "a ballot is neither kept nor dropped",
    )?;
    let tag_of = |i: usize| mine[i].compress().to_bytes();
    let tags_kept: HashSet<_> = keep.iter().map(|&i| tag_of(i)).collect();
    ensure(tags_kept.len() == keep.len(), "two votes with the same token were kept")?;
    for d in drop {
        ensure(kept.contains(&d.later) && tag_of(d.i) == tag_of(d.later), "a vote was dropped without a newer one")?;
        let (new, old) = (rows[d.later][COLS], rows[d.i][COLS]);
        let ctx = format!("{eid}/order/{}", d.i);
        let bits = read_rows(&unb64(&d.bits)?, ORDER_BITS)?;
        ensure(bits.len() == 1, "an order proof has the wrong shape")?;
        let whole = check_bits(&ctx, &vote.pk, &bits[0], &scalars64(&d.p)?)?;
        let rest = new.div(&old).div(&Ct::open(&g(&S::ONE))).div(&whole);
        let zero = decrypt(&ctx, &vote, &[rest], &d.dec)?;
        ensure(zero[0] == P::identity(), "the kept vote is not the newest")?;
    }
    at += 1;
    let mut rows: Vec<Row> = keep.iter().map(|&i| rows[i][..COLS].to_vec()).collect();

    mixes(2, &mut rows, &mut at)?;
    now.set("tokens");
    let Some(e) = entries.get(at) else { return Err(Stop::Early) };
    let Entry::Tokens { dec, points, sigs, valid } = e else { return Err("the opened tokens are missing".into()) };
    let cts: Vec<Ct> = rows.iter().flat_map(|r| r[..TOKEN_COLS].to_vec()).collect();
    let plain = decrypt(&format!("{eid}/tokens"), &vote, &cts, dec)?;
    let mut distinct = HashSet::new();
    let (mut my_points, mut my_sigs, mut my_valid) = (vec![], vec![], vec![]);
    for r in plain.chunks(TOKEN_COLS) {
        let sig = blindrsa::from_points(&r[1..]);
        let ok = blindrsa::verify(&rsa, &token_msg(eid, &r[0]), &sig);
        ensure(distinct.insert(r[0].compress().to_bytes()), "a token was used twice")?;
        my_points.push(r[0]);
        my_sigs.extend(sig);
        my_valid.push(ok);
    }
    ensure(
        point_bytes(&my_points) == unb64(points)? && my_sigs == unb64(sigs)? && my_valid == *valid,
        "the opened tokens are wrong",
    )?;
    let good = valid.iter().filter(|v| **v).count();
    ensure(good <= seen.voters, format!("{good} tokens were used but only {} were drawn", seen.voters))?;
    at += 1;
    let mut rows: Vec<Row> =
        rows.iter().zip(valid).filter(|(_, v)| **v).map(|(r, _)| vec![r[TOKEN_COLS]]).collect();

    mixes(3, &mut rows, &mut at)?;
    pass("shuffles", format!("All {} shuffles kept every row and changed none.", 3 * s.mixers.len()));
    pass("repeats", format!("{} older votes were replaced by a newer one with the same token. {} of {voted} remain.", drop.len(), keep.len()));
    pass("tokens", format!("{good} votes carry a genuine token, each used once. {} members had drawn one.", seen.voters));

    now.set("count");
    let Some(e) = entries.get(at) else { return Err(Stop::Early) };
    let Entry::Votes { dec, picks } = e else { return Err("the opened votes are missing".into()) };
    let cts: Vec<Ct> = rows.iter().map(|r| r[0]).collect();
    let plain = decrypt(&format!("{eid}/votes"), &vote, &cts, dec)?;
    ensure(picks.len() == plain.len(), "the number of opened votes is wrong")?;
    let mut mine = vec![0usize; s.choices.len()];
    for (m, p) in plain.iter().zip(picks) {
        ensure(choices.get(*p) == Some(m), "a vote was opened as the wrong choice")?;
        mine[*p] += 1;
    }
    at += 1;
    let Some(e) = entries.get(at) else { return Err(Stop::Early) };
    let Entry::Result { counts, tests: t2, failed: f2, margin, projected, verdict } = e else {
        return Err("the result is missing".into());
    };
    ensure(*counts == mine, format!("the announced count {counts:?} is not the real one {mine:?}"))?;
    pass("count", format!(
        "Counted again from the opened votes: {}.",
        s.choices.iter().zip(&mine).map(|(c, n)| format!("{c} {n}")).collect::<Vec<_>>().join(", ")
    ));
    now.set("rule");
    let (m, p, v) = redo(&mine, tests, failed);
    ensure(
        (*t2, *f2, *margin, *projected, verdict.as_str()) == (tests, failed, m, p, v),
        "the redo rule was applied wrongly",
    )?;
    ensure(entries.len() == at + 1, "there are entries after the result")?;
    pass("rule", match v {
        "rerun" => format!("Test votes point to about {p} altered ballots and the margin is {m}. The vote is rerun on paper."),
        "tie" => "The vote is tied.".into(),
        _ => format!("The margin is {m} and no test vote failed badly enough to doubt it. The result stands."),
    });
    Ok(())
}

/// A vote that everyone can compute, for the key drill.
pub fn drill_vote(eid: &str, pk: &P) -> Ct {
    Ct::enc(pk, &h2g("ddv1/drill", &[eid.as_bytes()]), &h2s("ddv1/drill", &[eid.as_bytes()]))
}
pub fn test_commit(eid: &str, token: &[u8], nonce: &[u8]) -> String {
    b64(&hash512("ddv1/test-token", &[eid.as_bytes(), token, nonce])[..32])
}
/// Which choice a test vote must use. The record's own hash decides, so an
/// auditor can't pick a choice and then claim to have meant another.
pub fn lottery(eid: &str, root: &log::Hash, n: usize) -> usize {
    let h = hash512("ddv1/lottery", &[eid.as_bytes(), root]);
    (u64::from_be_bytes(h[..8].try_into().unwrap()) % n as u64) as usize
}
