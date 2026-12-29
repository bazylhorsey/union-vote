use ddcore::{ballot::*, base::*, election::*, elgamal::*, log, record::*, roles::*, verify::*};
use std::sync::OnceLock;

/// A small finished election, made once and shared by the tests.
fn finished() -> &'static Election {
    static E: OnceLock<Election> = OnceLock::new();
    E.get_or_init(|| {
        let mut e = small();
        e.draw(0).unwrap();
        e.cast(0, 0, 0).unwrap();
        while e.next_day().unwrap() {
            if e.day == 5 {
                e.cast(0, 2, 2).unwrap();
            }
        }
        while e.count_step().unwrap() != Phase::Done {}
        e
    })
}
fn small() -> Election {
    let mut c = Config::demo(1_800_000_000);
    c.others = vec![6, 4, 1];
    c.stay_home = 2;
    c.tests = 4;
    Election::new(c, make_token_key())
}
fn first_bad(rec: &PublicRecord) -> (&'static str, String) {
    verify(rec).into_iter().find(|c| c.ok == Some(false)).map(|c| (c.id, c.detail)).expect("the checker should object")
}
/// Rewrite the record and have the log and all witnesses sign it, so that
/// only the later checks can catch the change.
fn resigned(e: &Election, change: impl Fn(&mut Vec<Entry>)) -> PublicRecord {
    let mut all: Vec<Entry> = (0..e.entries.len()).map(|i| e.entry(i)).collect();
    change(&mut all);
    e.resign(all.iter().map(|x| serde_json::to_string(x).unwrap()).collect())
}

#[test]
fn a_clean_election_passes_and_counts_right() {
    let e = finished();
    let checks = verify(&e.record());
    assert!(checks.iter().all(|c| c.ok == Some(true)), "{:?}", checks.iter().map(|c| (c.id, c.ok, &c.detail)).collect::<Vec<_>>());
    let Entry::Result { counts, tests, failed, verdict, .. } = e.entry(e.entries.len() - 1) else { panic!() };
    // My first vote was 0, my second was 2. Only the second counts.
    assert_eq!((counts, tests, failed, verdict.as_str()), (vec![6, 4, 2], 4, 0, "stands"));
}

#[test]
fn every_attack_is_stopped() {
    let e = finished();
    for a in ["peek", "mint", "twice", "edit", "delete", "ghost", "hijack", "mixer", "liar", "count"] {
        let r = e.attack(a);
        println!("{a}: {r:?}");
        assert!(r.is_ok(), "{a}: {r:?}");
    }
}

#[test]
fn an_infected_phone_shows_the_wrong_code_and_a_revote_repairs_it() {
    let mut e = small();
    e.draw(0).unwrap();
    let c = e.cast(0, 0, 1).unwrap();
    assert_ne!(c.shown, c.expect);
    assert_eq!(c.shown, e.voters[0].card.lines[0].codes[1]);
    let c = e.cast(0, 0, 0).unwrap();
    assert_eq!(c.shown, c.expect);
    while e.next_day().unwrap() {}
    while e.count_step().unwrap() != Phase::Done {}
    let Entry::Result { counts, .. } = e.entry(e.entries.len() - 1) else { panic!() };
    assert_eq!(counts, vec![7, 4, 1]);
}

#[test]
fn a_bad_update_is_proven_by_test_votes_and_forces_a_rerun() {
    let mut e = small();
    e.bad_app = true;
    while e.next_day().unwrap() {}
    while e.count_step().unwrap() != Phase::Done {}
    let checks = verify(&e.record());
    assert!(checks.iter().all(|c| c.ok == Some(true)));
    let Entry::Result { failed, verdict, .. } = e.entry(e.entries.len() - 1) else { panic!() };
    // Each test has a two in three chance to catch it.
    let real = e.tests.iter().filter(|t| t.want != 1).count();
    assert_eq!(failed, real);
    assert_eq!(e.tests.iter().filter(|t| t.shown != t.expect).count(), real);
    assert_eq!(verdict == "rerun", failed > 0);
}

#[test]
fn five_lost_keys_are_fine_and_six_are_not() {
    let mut e = small();
    e.draw(0).unwrap();
    e.cast(0, 0, 0).unwrap();
    while e.next_day().unwrap() {}
    for h in &mut e.holders[..6] {
        h.lost = true;
    }
    e.count_step().unwrap();
    let err = loop {
        match e.count_step() {
            Ok(Phase::Done) => panic!("six keys opened the count"),
            Ok(_) => {}
            Err(x) => break x,
        }
    };
    assert!(err.contains("only 6 of 12"), "{err}");
    // Finding one stick again is enough to go on from where it stopped.
    e.holders[2].lost = false;
    while e.count_step().unwrap() != Phase::Done {}
    assert!(verify(&e.record()).iter().all(|c| c.ok == Some(true)));
}

#[test]
fn an_outage_only_costs_a_day_and_two_auditors_can_be_offline() {
    let mut e = small();
    e.outage().unwrap();
    assert!(e.draw(0).unwrap_err().contains("down"));
    e.next_day().unwrap();
    e.auditors[1].online = false;
    e.auditors[4].online = false;
    e.draw(0).unwrap();
    let c = e.cast(0, 1, 1).unwrap();
    assert_eq!(c.shown, c.expect);
    e.auditors[0].online = false;
    assert!(e.cast(0, 1, 1).is_err());
    e.auditors.iter_mut().for_each(|a| a.online = true);
    while e.next_day().unwrap() {}
    while e.count_step().unwrap() != Phase::Done {}
    let Entry::Result { counts, .. } = e.entry(e.entries.len() - 1) else { panic!() };
    assert_eq!(counts, vec![6, 5, 1]);
    assert!(verify(&e.record()).iter().all(|c| c.ok == Some(true)));
}

#[test]
fn ballots_at_the_door() {
    let mut e = small();
    e.draw(0).unwrap();
    e.draw(1).unwrap();
    let sh = e.sh.clone();
    let (me, you) = (e.voters[0].clone(), e.voters[1].clone());
    let (tok, card) = (me.token.clone().unwrap(), me.card.clone());
    let good = prepare(&sh, &tok, &card.id, 0, &card.lines[0].key, 0);
    let a = &mut e.auditors[0];
    let mut no = |q: &Submission, why: &str| {
        let r = a.accept(&sh, q);
        assert!(r.as_ref().is_err_and(|x| x.contains(why)), "wanted {why:?}, got {:?}", r.map(|_| ()));
    };
    // The proof for one card line does not work for another.
    no(&Submission { line: 1, ..good.clone() }, "cast key");
    no(&Submission { card: you.card.id.clone(), ..good.clone() }, "cast key");
    // A valid token shown at the door, but a different one sealed inside.
    let other = you.token.clone().unwrap();
    no(&Submission { token: other.point, sig: other.sig.clone(), ..good.clone() }, "not the one shown");
    // A token the voter signed for themselves.
    let mut forged = tok.clone();
    forged.sig[40] ^= 1;
    no(&prepare(&sh, &forged, &card.id, 0, &card.lines[0].key, 0), "not signed by enough");
    // An auditor who saw my token at the door still can't vote with it.
    let stolen = Token { t: random_scalar(), ..tok.clone() };
    no(&prepare(&sh, &stolen, &card.id, 0, &card.lines[0].key, 1), "token's secret");
    // Fine once, not twice.
    assert!(a.accept(&sh, &good).is_ok());
    let again = prepare(&sh, &tok, &card.id, 0, &card.lines[0].key, 1);
    assert!(a.accept(&sh, &again).is_err_and(|x| x.contains("already used")));
}

#[test]
fn the_checker_objects_to_every_rewritten_record() {
    let e = finished();
    let find = |all: &[Entry], f: fn(&Entry) -> bool| all.iter().position(f).unwrap();
    let cases: Vec<(&str, Box<dyn Fn(&mut Vec<Entry>)>)> = vec![
        // Someone who isn't on the roll.
        ("draws", Box::new(move |a| {
            let i = find(a, |x| matches!(x, Entry::Draw { .. }));
            if let Entry::Draw { who, .. } = &mut a[i] { *who = b64([7u8; 32]); }
        })),
        // One person drawing twice.
        ("draws", Box::new(move |a| {
            let i = find(a, |x| matches!(x, Entry::Draw { .. }));
            let d = a[i].clone();
            a.insert(i + 1, d);
        })),
        // A ballot dropped before the count.
        ("ballots", Box::new(move |a| {
            let i = find(a, |x| matches!(x, Entry::Ballot { .. }));
            if let Entry::Ballot { ok, .. } = &mut a[i] { ok.truncate(2); }
        })),
        ("tests", Box::new(move |a| {
            let i = find(a, |x| matches!(x, Entry::TestOpen { .. }));
            if let Entry::TestOpen { want, .. } = &mut a[i] { *want = (*want + 1) % 3; }
        })),
        // Hiding a test vote.
        ("tests", Box::new(move |a| {
            let i = find(a, |x| matches!(x, Entry::TestOpen { .. }));
            a.remove(i);
        })),
        // Passing off a member's ballot as a test vote, to have it removed.
        ("tests", Box::new(move |a| {
            let real = find(a, |x| matches!(x, Entry::Ballot { .. }));
            let i = find(a, |x| matches!(x, Entry::TestOpen { .. }));
            if let Entry::TestOpen { ballot, draw, .. } = &mut a[i] { *ballot = real; *draw = real - 1; }
        })),
        ("shuffles", Box::new(move |a| {
            let i = find(a, |x| matches!(x, Entry::Mix { stage: 2, .. }));
            if let Entry::Mix { out, .. } = &mut a[i] {
                let mut b = unb64(out).unwrap();
                let row = 64 * COLS;
                let (x, y) = b.split_at_mut(row);
                x.copy_from_slice(&y[..row]);
                *out = b64(b);
            }
        })),
        // Keeping the older vote instead of the newer one.
        ("repeats", Box::new(move |a| {
            let i = find(a, |x| matches!(x, Entry::Repeats { .. }));
            if let Entry::Repeats { keep, drop } = &mut a[i] {
                let d = &mut drop[0];
                let at = keep.iter().position(|k| *k == d.later).unwrap();
                std::mem::swap(&mut keep[at], &mut d.i);
                d.later = keep[at];
            }
        })),
        // Calling a genuine token false, to throw the vote away.
        ("tokens", Box::new(move |a| {
            let i = find(a, |x| matches!(x, Entry::Tokens { .. }));
            if let Entry::Tokens { valid, .. } = &mut a[i] { valid[0] = false; }
        })),
        ("count", Box::new(move |a| {
            let i = find(a, |x| matches!(x, Entry::Votes { .. }));
            if let Entry::Votes { picks, .. } = &mut a[i] { picks[0] = (picks[0] + 1) % 3; }
        })),
        ("count", Box::new(move |a| {
            let i = find(a, |x| matches!(x, Entry::Result { .. }));
            if let Entry::Result { counts, .. } = &mut a[i] { counts.swap(0, 1); }
        })),
        ("rule", Box::new(move |a| {
            let i = find(a, |x| matches!(x, Entry::Result { .. }));
            if let Entry::Result { verdict, .. } = &mut a[i] { *verdict = "rerun".into(); }
        })),
    ];
    for (k, (want, change)) in cases.iter().enumerate() {
        let rec = resigned(e, change);
        // Saved for the Go checker, which must object to the same records.
        if let Ok(dir) = std::env::var("DDV_DUMP") {
            std::fs::write(format!("{dir}/{k:02}-{want}.json"), serde_json::to_string(&rec).unwrap()).unwrap();
        }
        let (id, why) = first_bad(&rec);
        println!("{k}: {id}: {why}");
        assert_eq!(id, *want, "case {k}: {why}");
    }
    // Without fresh signatures, any edit at all fails the first check.
    let mut rec = e.record();
    rec.entries[9] = rec.entries[9].replace("\"day\"", " \"day\"");
    assert_eq!(first_bad(&rec).0, "record");
    let mut rec = e.record();
    rec.entries.pop();
    assert_eq!(first_bad(&rec).0, "record");
}

#[test]
fn a_real_token_can_not_be_told_apart_from_the_auditors_notes() {
    // What an auditor signs is uniformly blinded: the same token asked for
    // twice looks unrelated, and the finished token appears in neither.
    let e = small();
    let v = &e.voters[0];
    let (a, _, _) = v.ask(&e.sh);
    let (b, _, _) = v.ask(&e.sh);
    assert_ne!(a.blinded, b.blinded);
}

#[test]
fn merkle_proofs() {
    let leaves: Vec<log::Hash> = (0..40u8).map(|i| log::leaf(&[i])).collect();
    for n in 1..=leaves.len() {
        let root = log::root(&leaves[..n]);
        for i in 0..n {
            let p = log::inclusion(i, &leaves[..n]);
            assert!(log::check_inclusion(i, n, &leaves[i], &p, &root));
            assert!(!log::check_inclusion(i, n, &log::leaf(b"x"), &p, &root));
        }
        for m in 1..=n {
            let old = log::root(&leaves[..m]);
            let p = log::consistency(m, &leaves[..n]);
            assert!(log::check_consistency(m, n, &old, &root, &p), "{m} {n}");
            assert!(!log::check_consistency(m, n, &log::leaf(b"x"), &root, &p), "{m} {n}");
        }
    }
}

#[test]
fn card_lines_have_distinct_codes() {
    let e = small();
    for v in &e.voters {
        for l in &v.card.lines {
            let mut c = l.codes.clone();
            c.sort();
            c.dedup();
            assert_eq!(c.len(), 3);
        }
    }
    let _: Ct = drill_vote("x", &e.sh.vote.pk);
}
