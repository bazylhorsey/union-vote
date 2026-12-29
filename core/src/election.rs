//! Runs a whole election with every party in one place, for the demo and the
//! tests. `Voter` 0 is the person using the demo. The rest are simulated.

use crate::{ballot::*, base::*, blindrsa, elgamal::*, log, record::*, roles::*, shuffle, verify};
use curve25519_dalek::traits::Identity;
use ed25519_dalek::SigningKey;
use std::collections::HashMap;

#[derive(Clone)]
pub struct Config {
    pub title: String,
    pub question: String,
    pub choices: Vec<String>,
    pub org: String,
    pub holders: Vec<String>,
    pub mixers: Vec<String>,
    pub auditors: Vec<String>,
    pub days: u32,
    /// How the simulated members vote, for each choice.
    pub others: Vec<usize>,
    pub revotes: usize,
    pub stay_home: usize,
    pub tests: usize,
    pub start: u64,
}
impl Config {
    pub fn demo(start: u64) -> Config {
        let v = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        Config {
            title: "Contract vote".into(),
            question: "Accept the new three-year contract?".into(),
            choices: v(&["Accept", "Reject", "Abstain"]),
            org: "harbor-workers.example".into(),
            holders: v(&[
                "Accept campaign 1", "Accept campaign 2", "Accept campaign 3", "Reject campaign 1", "Reject campaign 2",
                "Reject campaign 3", "Court A", "Court B", "Court C", "University A", "University B", "University C",
            ]),
            mixers: v(&["Accept campaign", "Reject campaign", "University A"]),
            auditors: v(&["Accept campaign", "Reject campaign", "University B", "Retired members", "City law clinic"]),
            days: 10,
            others: vec![16, 12, 3],
            revotes: 3,
            stay_home: 8,
            tests: 8,
            start,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Phase {
    Voting,
    Counting(usize),
    Done,
}
#[derive(Clone)]
struct Plan {
    day: u32,
    voter: usize,
    pick: usize,
}
#[derive(Clone)]
pub struct TestVote {
    pub day: u32,
    pub by: usize,
    pub draw: usize,
    pub ballot: usize,
    pub card: Card,
    pub want: usize,
    pub shown: String,
    pub expect: String,
    token: P,
    nonce: [u8; 32],
}
#[derive(Clone)]
pub struct Cast {
    pub index: usize,
    pub day: u32,
    pub line: usize,
    pub pick: usize,
    pub sealed: usize,
    pub shown: String,
    pub expect: String,
}

#[derive(Clone)]
pub struct Election {
    pub cfg: Config,
    pub sh: Shared,
    pub policy: Policy,
    log_key: SigningKey,
    pub entries: Vec<String>,
    leaves: Vec<log::Hash>,
    pub checkpoint: String,
    pub cosigned: Vec<usize>,
    pub auditors: Vec<Auditor>,
    pub holders: Vec<Holder>,
    pub voters: Vec<Voter>,
    spare: Vec<Card>,
    salts: HashMap<String, [u8; 16]>,
    plan: Vec<Plan>,
    pub day: u32,
    pub phase: Phase,
    /// Every phone got a bad app update: it seals choice 1 whatever you pick.
    pub bad_app: bool,
    pub down: bool,
    pub tests: Vec<TestVote>,
    pub mine: Vec<Cast>,
    pub reports: usize,
    new_reports: usize,
    /// Members who saw a wrong code and now use a computer at the union hall.
    careful: Vec<usize>,
    rows: Vec<Row>,
    pub skipped_holders: Vec<String>,
}
type Keys = (blindrsa::RsaPublic, Vec<blindrsa::RsaShare>);

/// The slow part of setup, on its own so a page can show progress.
pub fn make_token_key() -> Keys {
    blindrsa::deal(5, 3)
}

impl Election {
    pub fn new(cfg: Config, (rsa, rsa_shares): Keys) -> Election {
        let eid = format!("{}/{}", cfg.org, hex(&random::<8>()));
        let (na, need, nh, t) = (cfg.auditors.len(), 3, cfg.holders.len(), 7);
        let lines = 3;
        let members = 1 + cfg.others.iter().sum::<usize>() + cfg.stay_home;
        let max_tests = cfg.tests + 6;

        let (vote_key, xs) = make_split_key("vote", &eid, nh, t);
        let (tag_key, zs) = make_split_key("tag", &eid, nh, t);
        let (code_key, ks) = make_split_key("code", &eid, na, need);
        let vote = vote_key.check("vote", &eid).unwrap();
        let tag = tag_key.check("tag", &eid).unwrap();
        let code = code_key.check("code", &eid).unwrap();
        let holders: Vec<Holder> =
            (0..nh).map(|i| Holder::new(i + 1, &cfg.holders[i], xs[i], zs[i])).collect();
        let mut auditors: Vec<Auditor> = rsa_shares
            .into_iter()
            .enumerate()
            .map(|(i, r)| {
                let wname = format!("witness.{}/{}", cfg.org, cfg.auditors[i].to_lowercase().replace(' ', "-"));
                Auditor::new(i, &cfg.auditors[i], &wname, r, ks[i])
            })
            .collect();

        // The print office: makes every card, then shuffles the envelopes.
        let choices = choice_points(&eid, cfg.choices.len());
        let mut cards = print_cards(&eid, &choices, &code, &auditors[..need], members + max_tests, lines);
        let salts: HashMap<String, [u8; 16]> = cards.iter().map(|c| (c.id.clone(), random())).collect();
        let seals = cards.iter().map(|c| CardSeal { id: c.id.clone(), c: b64(card_commit(&eid, c, &salts[&c.id])) }).collect();
        let card_keys: HashMap<(String, usize), P> = cards
            .iter()
            .flat_map(|c| (0..lines).map(|l| ((c.id.clone(), l), g(&cast_secret(&eid, &c.id, l, &c.lines[l].key)))).collect::<Vec<_>>())
            .collect();
        shuffle_in_place(&mut cards);
        let spare = cards.split_off(members);

        let voters: Vec<Voter> = cards
            .into_iter()
            .enumerate()
            .map(|(i, card)| Voter { member: format!("M-{:04}", 1000 + i), id: new_signing_key(), card, token: None, next_line: 0 })
            .collect();
        let roll: HashMap<String, RollLine> = voters
            .iter()
            .map(|v| {
                let who = b64(&hash512("ddv1/roll", &[eid.as_bytes(), v.member.as_bytes(), &random::<16>()])[..32]);
                (v.member.clone(), RollLine { id_key: v.id.verifying_key(), who })
            })
            .collect();
        for a in &mut auditors {
            a.learn(roll.clone(), card_keys.clone());
        }
        let mut lines_on_roll: Vec<String> = roll.values().map(|r| r.who.clone()).collect();
        lines_on_roll.sort();

        let setup = Setup {
            eid: eid.clone(),
            title: cfg.title.clone(),
            question: cfg.question.clone(),
            choices: cfg.choices.clone(),
            days: cfg.days,
            holders: cfg.holders.clone(),
            mixers: cfg.mixers.clone(),
            auditors: auditors
                .iter()
                .map(|a| AuditorInfo { name: a.name.clone(), key: b64(a.sign.verifying_key().as_bytes()) })
                .collect(),
            need,
            max_tests,
            roll: lines_on_roll,
            cards: seals,
            lines,
            rsa_n: b64(rsa.n_bytes()),
            code_key,
            vote_key,
            tag_key,
        };
        let log_key = new_signing_key();
        let origin = format!("log.{}", cfg.org);
        let policy = Policy {
            log: log::vkey(&origin, log::LOG_KEY, &log_key.verifying_key()),
            origin,
            witnesses: auditors.iter().map(|a| log::vkey(&a.witness_name, log::WITNESS_KEY, &a.witness.verifying_key())).collect(),
            quorum: need,
        };
        let plan = make_plan(&cfg);
        let mut el = Election {
            cfg,
            sh: Shared { setup: setup.clone(), rsa, vote, tag, code, choices },
            policy,
            log_key,
            entries: vec![],
            leaves: vec![],
            checkpoint: String::new(),
            cosigned: vec![],
            auditors,
            holders,
            voters,
            spare,
            salts,
            plan,
            day: 1,
            phase: Phase::Voting,
            bad_app: false,
            down: false,
            tests: vec![],
            mine: vec![],
            reports: 0,
            new_reports: 0,
            careful: vec![],
            rows: vec![],
            skipped_holders: vec![],
        };
        el.publish(Entry::Setup(Box::new(setup))).unwrap();
        let ctx = format!("{eid}/drill");
        let dummy = verify::drill_vote(&eid, &el.sh.vote.pk);
        let shares = el.holders.iter().map(|h| h.open_part(&ctx, &[dummy.a])).collect();
        el.publish(Entry::Drill { shares }).unwrap();
        el.publish(Entry::Open { day: 1 }).unwrap();
        el
    }

    fn eid(&self) -> &str {
        &self.sh.setup.eid
    }
    pub fn entry(&self, i: usize) -> Entry {
        serde_json::from_str(&self.entries[i]).unwrap()
    }

    // ------------------------------------------------------------ the log

    /// Add an entry, then ask the witnesses to co-sign the new record.
    fn publish(&mut self, e: Entry) -> Res<usize> {
        let text = serde_json::to_string(&e).unwrap();
        self.entries.push(text.clone());
        self.leaves.push(log::leaf(text.as_bytes()));
        let (note, by) = sign_record(self.now(), &self.policy, &self.log_key, &self.leaves, &mut self.auditors);
        if by.len() < self.policy.quorum {
            self.entries.pop();
            self.leaves.pop();
            return Err(format!("only {} witnesses co-signed, {} needed", by.len(), self.policy.quorum));
        }
        self.checkpoint = note;
        self.cosigned = by;
        Ok(self.entries.len() - 1)
    }
    fn now(&self) -> u64 {
        self.cfg.start + (self.day as u64 - 1) * 86_400 + self.entries.len() as u64 * 60
    }
    pub fn record(&self) -> PublicRecord {
        PublicRecord { policy: self.policy.clone(), checkpoint: self.checkpoint.clone(), entries: self.entries.clone() }
    }
    pub fn root(&self) -> log::Hash {
        log::root(&self.leaves)
    }

    // ----------------------------------------------------------- voting

    fn voting(&self) -> Res<()> {
        if self.phase != Phase::Voting {
            return Err("voting is closed".into());
        }
        if self.down {
            return Err("the service is down today".into());
        }
        Ok(())
    }
    /// Use a member's ID to draw their one token.
    pub fn draw(&mut self, v: usize) -> Res<usize> {
        self.voting()?;
        let (q, t, keep) = self.voters[v].ask(&self.sh);
        let (mut ok, mut parts, mut who, mut why) = (vec![], vec![], String::new(), String::new());
        for a in self.auditors.iter_mut().filter(|a| a.online) {
            if parts.len() == self.sh.setup.need {
                break;
            }
            match a.issue(&self.sh, &q) {
                Ok((w, o, p)) => {
                    who = w;
                    ok.push(o);
                    parts.push(p);
                }
                Err(e) => why = e,
            }
        }
        if parts.len() < self.sh.setup.need {
            return Err(if why.is_empty() { "not enough auditors are online".into() } else { why });
        }
        let token = finish_token(&self.sh, t, &keep, &q.blinded, &parts)?;
        let i = self.publish(Entry::Draw { day: self.day, who: who.clone(), ok })?;
        self.auditors.iter_mut().filter(|a| a.online).for_each(|a| a.saw_draw(&who));
        self.voters[v].token = Some(token);
        Ok(i)
    }
    /// Send a ballot. Returns its place on the record and the code that the
    /// auditors worked out from what was really sealed.
    fn send(&mut self, q: &Submission) -> Res<(usize, String)> {
        self.voting()?;
        let (mut ok, mut why) = (vec![], String::new());
        for a in self.auditors.iter_mut().filter(|a| a.online) {
            match a.accept(&self.sh, q) {
                Ok(o) => ok.push(o),
                Err(e) => why = e,
            }
        }
        if ok.len() < self.sh.setup.need {
            return Err(if why.is_empty() { "not enough auditors are online".into() } else { why });
        }
        let e = Entry::Ballot {
            day: self.day,
            ct: b64(row_bytes([&q.ballot.row])),
            p: b64(scalar_bytes(&q.ballot.proof)),
            ok,
        };
        let i = self.publish(e)?;
        let path = log::inclusion(i, &self.leaves);
        let h = q.ballot.hash();
        let mut parts = vec![];
        for a in self.auditors.iter_mut().filter(|a| a.online) {
            parts.push(a.code_part(&self.sh, &self.policy, &self.checkpoint, &self.entries[i], i, &path, &h)?);
        }
        let base = code_base(self.eid(), &q.card, q.line, &q.proof.p);
        let c = combine("code", &self.sh.code, &[base], &parts)?;
        Ok((i, code_text(&c[0])))
    }
    /// Vote as member `v`. `sealed` is what the phone really seals, which on
    /// an infected phone is not what the member picked.
    pub fn cast(&mut self, v: usize, pick: usize, sealed: usize) -> Res<Cast> {
        self.voting()?;
        let me = &self.voters[v];
        let line = me.next_line;
        let token = me.token.as_ref().ok_or("draw a token first")?;
        let l = me.card.lines.get(line).ok_or("every line on the card is used")?;
        let expect = l.codes[pick].clone();
        let q = prepare(&self.sh, token, &me.card.id, line, &l.key, sealed);
        let (index, shown) = self.send(&q)?;
        self.voters[v].next_line += 1;
        let c = Cast { index, day: self.day, line, pick, sealed, shown, expect };
        if v == 0 {
            self.mine.push(c.clone());
        }
        Ok(c)
    }
    /// Say that a code was wrong. It goes on the record at the day's end.
    pub fn report(&mut self) {
        self.reports += 1;
        self.new_reports += 1;
    }
    /// An auditor opens a card pulled from the print run and votes with it,
    /// on an ordinary phone. The record's own hash decides the choice.
    pub fn test_vote(&mut self, by: usize) -> Res<()> {
        self.voting()?;
        let card = self.spare.last().ok_or("no test cards left")?.clone();
        let eid = self.eid().to_string();
        let t = random_scalar();
        let point = g(&t);
        let nonce = random::<32>();
        let c = verify::test_commit(&eid, &point_bytes([&point]), &nonce);
        let (blinded, keep) = blindrsa::blind(&self.sh.rsa, &token_msg(&eid, &point));
        let (mut ok, mut parts) = (vec![], vec![]);
        for a in self.auditors.iter_mut().filter(|a| a.online).take(self.sh.setup.need) {
            let (o, p) = a.issue_test(&self.sh, by, &card.id, &c, &blinded)?;
            ok.push(o);
            parts.push(p);
        }
        let token = finish_token(&self.sh, t, &keep, &blinded, &parts)?;
        let draw = self.publish(Entry::TestDraw { day: self.day, by, card: card.id.clone(), c, ok })?;
        self.spare.pop();
        let want = verify::lottery(&eid, &self.root(), self.sh.choices.len());
        let sealed = if self.bad_app { 1 } else { want };
        let q = prepare(&self.sh, &token, &card.id, 0, &card.lines[0].key, sealed);
        let (ballot, shown) = self.send(&q)?;
        let expect = card.lines[0].codes[want].clone();
        self.tests.push(TestVote { day: self.day, by, draw, ballot, card, want, shown, expect, token: point, nonce });
        Ok(())
    }
    /// Take the service down until tomorrow.
    pub fn outage(&mut self) -> Res<()> {
        self.voting()?;
        self.publish(Entry::Outage { day: self.day })?;
        self.down = true;
        // Everyone who meant to vote today does it later.
        let (day, last) = (self.day, self.cfg.days);
        if day == last {
            return Ok(());
        }
        for p in self.plan.iter_mut().filter(|p| p.day == day) {
            p.day = day + 1 + random_below((last - day) as usize) as u32;
        }
        Ok(())
    }
    /// Let the other members do whatever they do today.
    pub fn live_today(&mut self) -> Res<()> {
        if self.phase != Phase::Voting || self.down {
            return Ok(());
        }
        let (mut today, later): (Vec<Plan>, Vec<Plan>) = self.plan.drain(..).partition(|p| p.day <= self.day);
        self.plan = later;
        // Tokens first, ballots after, in another order. A draw followed at
        // once by a ballot would tell the auditors whose ballot it is.
        for p in &today {
            if self.voters[p.voter].token.is_none() {
                self.draw(p.voter)?;
            }
        }
        shuffle_in_place(&mut today);
        for p in today {
            let sealed = if self.bad_app && !self.careful.contains(&p.voter) { 1 } else { p.pick };
            let c = self.cast(p.voter, p.pick, sealed)?;
            // Seven in ten compare the code with their card. Those who see a
            // wrong one report it and vote again on a clean computer.
            if c.shown != c.expect && random_below(10) < 7 {
                self.report();
                self.careful.push(p.voter);
                self.cast(p.voter, p.pick, p.pick)?;
            }
        }
        let count = std::mem::take(&mut self.new_reports);
        if count > 0 {
            self.publish(Entry::Report { day: self.day, count })?;
        }
        let due = self.tests_due(self.day);
        // Reports are not proof, but they are a good reason to look harder.
        for _ in 0..(due + if count > 0 { 2 } else { 0 }) {
            if !self.spare.is_empty() {
                let by = self.tests.len() % self.auditors.len();
                self.test_vote(by)?;
            }
        }
        Ok(())
    }
    /// Test votes are spread evenly over the days.
    fn tests_due(&self, day: u32) -> usize {
        let (n, d) = (self.cfg.tests as u32, self.cfg.days);
        (n * day / d - n * (day - 1) / d) as usize
    }
    /// Finish today and move to the next day. Returns false after the last.
    pub fn next_day(&mut self) -> Res<bool> {
        if self.phase != Phase::Voting {
            return Err("voting is closed".into());
        }
        self.live_today()?;
        self.down = false;
        if self.day == self.cfg.days {
            return Ok(false);
        }
        self.day += 1;
        Ok(true)
    }

    // ------------------------------------------------------------ count

    /// Collect shares from working key-holders. A false share is caught by
    /// its proof, the holder is named, and the next one is asked.
    fn shares(&mut self, ctx: &str, bases: &[P], tag: bool) -> Res<Vec<Partial>> {
        let need = self.sh.vote.t;
        let keys = if tag { &self.sh.tag } else { &self.sh.vote };
        let mut out = vec![];
        for h in self.holders.iter().filter(|h| !h.lost) {
            let p = if tag { h.tag_part(ctx, bases) } else { h.open_part(ctx, bases) };
            match check_share(ctx, &keys.shares[h.i - 1], bases, &p) {
                Ok(_) => out.push(p),
                Err(_) => self.skipped_holders.push(h.name.clone()),
            }
            if out.len() == need {
                return Ok(out);
            }
        }
        Err(format!("only {} of {} keys work and {need} are needed", out.len(), self.holders.len()))
    }
    fn open(&mut self, what: &str, cts: &[Ct]) -> Res<(Vec<P>, Vec<Partial>)> {
        let ctx = format!("{}/{what}", self.eid());
        let bases: Vec<P> = cts.iter().map(|c| c.a).collect();
        let parts = self.shares(&ctx, &bases, false)?;
        Ok((decrypt(&ctx, &self.sh.vote, cts, &parts)?, parts))
    }
    fn mix_once(&mut self, stage: usize, by: usize) -> Res<()> {
        let ctx = format!("{}/mix/{stage}/{by}", self.eid());
        let (out, p) = shuffle::mix(&ctx, self.eid(), &self.sh.vote.pk, &self.rows);
        self.publish(Entry::Mix { stage, by, out: b64(row_bytes(&out)), p })?;
        self.rows = out;
        Ok(())
    }

    pub const STEPS: usize = 15;
    /// Do the next step of the count. If too few keys work, nothing changes
    /// and the step can be tried again.
    pub fn count_step(&mut self) -> Res<Phase> {
        let step = match self.phase {
            Phase::Voting if self.day == self.cfg.days => 0,
            Phase::Voting => return Err("voting is still open".into()),
            Phase::Counting(s) => s,
            Phase::Done => return Ok(Phase::Done),
        };
        match step {
            0 => {
                self.down = false;
                let ballots = (0..self.entries.len()).filter(|i| matches!(self.entry(*i), Entry::Ballot { .. })).count();
                self.publish(Entry::Close { day: self.day, ballots })?;
            }
            1 => self.open_tests()?,
            2..=4 => self.mix_once(1, step - 2)?,
            5 => self.make_tags()?,
            6 => self.drop_repeats()?,
            7..=9 => self.mix_once(2, step - 7)?,
            10 => self.open_tokens()?,
            11..=13 => self.mix_once(3, step - 11)?,
            _ => self.open_votes()?,
        }
        self.phase = if step + 1 == Self::STEPS { Phase::Done } else { Phase::Counting(step + 1) };
        Ok(self.phase)
    }
    fn open_tests(&mut self) -> Res<()> {
        let mut out = vec![];
        for t in self.tests.clone() {
            let Entry::Ballot { ct, p, .. } = self.entry(t.ballot) else { unreachable!() };
            let b = read_ballot(&ct, &p)?;
            let (m, dec) = self.open(&format!("test/{}", t.ballot), &[b.row[0], b.row[TOKEN_COLS]])?;
            let got = self.sh.choices.iter().position(|c| *c == m[1]).ok_or("a test vote has no choice")?;
            out.push(Entry::TestOpen {
                draw: t.draw,
                ballot: t.ballot,
                token: b64(point_bytes([&t.token])),
                nonce: b64(t.nonce),
                salt: b64(self.salts[&t.card.id]),
                card: t.card.lines.clone(),
                want: t.want,
                got,
                dec,
            });
        }
        for e in out {
            self.publish(e)?;
        }
        let tests: Vec<usize> = self.tests.iter().map(|t| t.ballot).collect();
        let mut rows = vec![];
        for i in 0..self.entries.len() {
            if tests.contains(&i) {
                continue;
            }
            if let Entry::Ballot { ct, p, .. } = self.entry(i) {
                let mut r = read_ballot(&ct, &p)?.row;
                // The ballot's place in line, sealed so that it can travel
                // through the shuffle and still settle which vote is newest.
                r.push(Ct::open(&g(&S::from(rows.len() as u64 + 1))));
                rows.push(r);
            }
        }
        self.rows = rows;
        Ok(())
    }
    /// Turn each sealed token into a tag: the same token always gives the
    /// same tag, and nobody can work back from a tag to a token.
    fn make_tags(&mut self) -> Res<()> {
        let ctx = format!("{}/tag", self.eid());
        let ab: Vec<P> = self.rows.iter().flat_map(|r| [r[0].a, r[0].b]).collect();
        let raise = self.shares(&ctx, &ab, true)?;
        let up = combine(&ctx, &self.sh.tag, &ab, &raise)?;
        let cts: Vec<Ct> = up.chunks(2).map(|c| Ct { a: c[0], b: c[1] }).collect();
        let (tags, dec) = self.open("tags", &cts)?;
        self.publish(Entry::Tags { raise, dec, tags: b64(point_bytes(&tags)) })?;
        Ok(())
    }
    /// Keep the newest vote for each tag. For the others, prove that the
    /// kept one is newer without saying which ballots they were.
    fn drop_repeats(&mut self) -> Res<()> {
        let Entry::Tags { tags, .. } = self.entry(self.entries.len() - 1) else { return Err("no tags".into()) };
        let mut groups: HashMap<Vec<u8>, Vec<usize>> = HashMap::new();
        for (i, t) in unb64(&tags)?.chunks(32).enumerate() {
            groups.entry(t.to_vec()).or_default().push(i);
        }
        let n = self.rows.len() as i64;
        let (mut keep, mut drop) = (vec![], vec![]);
        for ids in groups.values() {
            // The key-holders learn only the gaps between these ballots, and
            // keep them to themselves.
            let mut gap = vec![0i64];
            for &i in &ids[1..] {
                let d = self.rows[i][COLS].div(&self.rows[ids[0]][COLS]);
                let (m, _) = self.open("private-gap", &[d])?;
                gap.push((-n..=n).find(|x| signed(*x) == m[0]).ok_or("a place in line is out of range")?);
            }
            let best = (0..ids.len()).max_by_key(|k| gap[*k]).unwrap();
            keep.push(ids[best]);
            for k in (0..ids.len()).filter(|k| *k != best) {
                drop.push((ids[k], ids[best], (gap[best] - gap[k]) as u64));
            }
        }
        keep.sort_unstable();
        drop.sort_unstable();
        let mut list = vec![];
        for (i, later, d) in drop {
            let ctx = format!("{}/order/{i}", self.eid());
            let (bits, p, r) = prove_bits(&ctx, &self.sh.vote.pk, d - 1);
            let whole = Ct::enc(&self.sh.vote.pk, &g(&S::from(d - 1)), &r);
            let rest = self.rows[later][COLS].div(&self.rows[i][COLS]).div(&Ct::open(&g(&S::ONE))).div(&whole);
            let (zero, dec) = self.open(&format!("order/{i}"), &[rest])?;
            if zero[0] != P::identity() {
                return Err("the order proof does not add up".into());
            }
            list.push(Dropped { i, later, bits: b64(row_bytes([&bits])), p: b64(scalar_bytes(&p)), dec });
        }
        self.rows = keep.iter().map(|&i| self.rows[i][..COLS].to_vec()).collect();
        self.publish(Entry::Repeats { keep, drop: list })?;
        Ok(())
    }
    fn open_tokens(&mut self) -> Res<()> {
        let cts: Vec<Ct> = self.rows.iter().flat_map(|r| r[..TOKEN_COLS].to_vec()).collect();
        let (plain, dec) = self.open("tokens", &cts)?;
        let (mut points, mut sigs, mut valid) = (vec![], vec![], vec![]);
        for r in plain.chunks(TOKEN_COLS) {
            let sig = blindrsa::from_points(&r[1..]);
            valid.push(blindrsa::verify(&self.sh.rsa, &token_msg(self.eid(), &r[0]), &sig));
            points.push(r[0]);
            sigs.extend(sig);
        }
        self.rows = self.rows.iter().zip(&valid).filter(|(_, v)| **v).map(|(r, _)| vec![r[TOKEN_COLS]]).collect();
        self.publish(Entry::Tokens { dec, points: b64(point_bytes(&points)), sigs: b64(sigs), valid })?;
        Ok(())
    }
    fn open_votes(&mut self) -> Res<()> {
        let cts: Vec<Ct> = self.rows.iter().map(|r| r[0]).collect();
        let (plain, dec) = self.open("votes", &cts)?;
        let mut picks = vec![];
        let mut counts = vec![0; self.sh.choices.len()];
        for m in plain {
            let p = self.sh.choices.iter().position(|c| *c == m).ok_or("a vote has no choice")?;
            counts[p] += 1;
            picks.push(p);
        }
        self.publish(Entry::Votes { dec, picks })?;
        let tests = self.tests.len();
        let failed = (0..self.entries.len())
            .filter(|i| matches!(self.entry(*i), Entry::TestOpen { want, got, .. } if want != got))
            .count();
        let (margin, projected, v) = redo(&counts, tests, failed);
        self.publish(Entry::Result { counts, tests, failed, margin, projected, verdict: v.into() })?;
        Ok(())
    }

    /// The record as it would look if the log and every witness conspired to
    /// sign a rewritten one. For tests and for the "false count" demo.
    pub fn resign(&self, entries: Vec<String>) -> PublicRecord {
        let leaves: Vec<_> = entries.iter().map(|e| log::leaf(e.as_bytes())).collect();
        let mut rogue = self.auditors.clone();
        rogue.iter_mut().for_each(Auditor::forget);
        let (checkpoint, _) = sign_record(self.now(), &self.policy, &self.log_key, &leaves, &mut rogue);
        PublicRecord { policy: self.policy.clone(), checkpoint, entries }
    }

    // ---------------------------------------------------------- attacks

    /// Try an attack on a copy of the election. Ok means it was stopped, and
    /// says how. Err means it worked.
    pub fn attack(&self, name: &str) -> Res<String> {
        let mut e = self.clone();
        let eid = self.eid().to_string();
        let ballots: Vec<usize> =
            (0..self.entries.len()).filter(|i| matches!(self.entry(*i), Entry::Ballot { .. })).collect();
        let target = self.mine.last().map(|c| c.index).or(ballots.last().copied());
        let sealed = |i: usize| -> Sealed {
            let Entry::Ballot { ct, p, .. } = self.entry(i) else { unreachable!() };
            read_ballot(&ct, &p).unwrap()
        };
        let need_ballot = "there is no ballot to attack yet";
        match name {
            "peek" => {
                let v = sealed(target.ok_or(need_ballot)?).row[TOKEN_COLS];
                let ids: Vec<usize> = (1..=6).collect();
                let parts: Vec<P> =
                    ids.iter().map(|&i| points64(&self.holders[i - 1].open_part("peek", &[v.a]).d).unwrap()[0]).collect();
                let m = v.b - msm(&lagrange(&ids), &parts);
                if self.sh.choices.contains(&m) {
                    return Err("six keys opened a vote".into());
                }
                Ok("Both campaigns pooled all six of their keys. The result matches none of the choices, so they learned nothing.".into())
            }
            "mint" => {
                let t = random_scalar();
                let msg = token_msg(&eid, &g(&t));
                let (z, keep) = blindrsa::blind(&self.sh.rsa, &msg);
                let parts: Vec<_> = self.auditors[..2].iter().map(|a| a.rogue_part(&self.sh, &z)).collect();
                let sig = blindrsa::join_parts(&self.sh.rsa, 5, &z, &parts).map(|b| blindrsa::unblind(&self.sh.rsa, &keep, &b));
                if sig.is_some_and(|s| blindrsa::verify(&self.sh.rsa, &msg, &s)) {
                    return Err("two auditors made a token".into());
                }
                Ok(format!("{} and {} signed a token for a voter who doesn't exist. Two signatures don't add up to a valid one. It takes three.", self.auditors[0].name, self.auditors[1].name))
            }
            "twice" => {
                let v = (0..self.voters.len()).find(|v| self.voters[*v].token.is_some()).ok_or("nobody has drawn a token yet")?;
                let (q, _, _) = self.voters[v].ask(&self.sh);
                let no: Vec<String> = e.auditors.iter_mut().filter_map(|a| a.issue(&self.sh, &q).err()).collect();
                if self.auditors.len() - no.len() >= self.sh.setup.need {
                    return Err("a second token was given out".into());
                }
                Ok(format!("{} of {} auditors refused: {}.", no.len(), self.auditors.len(), no[0]))
            }
            "edit" | "delete" => {
                let i = target.ok_or(need_ballot)?;
                if name == "edit" {
                    let other = ballots.iter().find(|j| **j != i).map_or(0, |j| *j);
                    e.entries[i] = self.entries[other].clone();
                    e.leaves[i] = self.leaves[other];
                } else {
                    e.entries.remove(i);
                    e.leaves.remove(i);
                }
                let mut why = String::new();
                let mut signed = 0;
                let (origin, root, n) = (e.policy.origin.clone(), log::root(&e.leaves), e.leaves.len());
                for a in &mut e.auditors {
                    match a.cosign(0, &origin, n, &root, &log::consistency(a.last_seen().min(n), &e.leaves)) {
                        Ok(_) => signed += 1,
                        Err(x) => why = x,
                    }
                }
                if signed >= self.policy.quorum {
                    return Err("the witnesses signed a changed record".into());
                }
                Ok(format!("{signed} of {} witnesses would sign the new record. Each one compared it with the copy they signed before: {why}.", self.auditors.len()))
            }
            "ghost" => {
                let v = (0..self.voters.len()).find(|v| self.voters[*v].token.is_some() && self.voters[*v].next_line > 0).ok_or(need_ballot)?;
                let me = &self.voters[v];
                let line = me.next_line.min(self.sh.setup.lines - 1);
                let q = prepare(&self.sh, me.token.as_ref().unwrap(), &me.card.id, line, &new_cast_key(), 1);
                let no: Vec<String> = e.auditors.iter_mut().filter_map(|a| a.accept(&self.sh, &q).err()).collect();
                if self.auditors.len() - no.len() >= self.sh.setup.need {
                    return Err("malware voted again unseen".into());
                }
                Ok(format!("The malware had the token but had to guess the next cast key on the paper card. {} of {} auditors refused: {}.", no.len(), self.auditors.len(), no[0]))
            }
            "hijack" => {
                let mut b = sealed(target.ok_or(need_ballot)?);
                let pk = &self.sh.vote.pk;
                // Refresh the stolen token so it looks new, then attach a vote.
                for c in &mut b.row[..TOKEN_COLS] {
                    let r = random_scalar();
                    *c = Ct { a: c.a + g(&r), b: c.b + pk * r };
                }
                b.row[TOKEN_COLS] = Ct::enc(pk, &self.sh.choices[1], &random_scalar());
                match check_ballot(&eid, pk, &self.sh.choices, &b) {
                    Ok(_) => Err("a stolen token was accepted".into()),
                    Err(x) => Ok(format!("The ballot was refused: {x}.")),
                }
            }
            "mixer" => {
                let rows: Vec<Row> = ballots.iter().map(|i| sealed(*i).row).collect();
                if rows.len() < 2 {
                    return Err("there are not enough ballots to shuffle yet".into());
                }
                let pk = &self.sh.vote.pk;
                let (mut out, p) = shuffle::mix("attack", &eid, pk, &rows);
                out[0][TOKEN_COLS] = Ct::enc(pk, &self.sh.choices[1], &random_scalar());
                match shuffle::check("attack", &eid, pk, &rows, &out, &p) {
                    Ok(_) => Err("a changed shuffle was accepted".into()),
                    Err(x) => Ok(format!("One vote of {} was swapped during the shuffle. Anyone checking the proof sees it: {x}.", rows.len())),
                }
            }
            "liar" => {
                let v = sealed(target.ok_or(need_ballot)?).row[TOKEN_COLS];
                let h = &self.holders[3];
                let mut p = use_share("liar", h.i, &random_scalar(), &[v.a]);
                p.i = h.i;
                match check_share("liar", &self.sh.vote.shares[h.i - 1], &[v.a], &p) {
                    Ok(_) => Err("a false key was accepted".into()),
                    Err(_) => Ok(format!("{} handed in a false key to spoil the count. The proof that goes with each key names them at once, and a spare key takes over.", h.name)),
                }
            }
            "count" => {
                if self.phase != Phase::Done {
                    return Err("the votes have not been counted yet".into());
                }
                let last = self.entries.len() - 1;
                let Entry::Result { mut counts, tests, failed, margin, projected, verdict } = self.entry(last) else { unreachable!() };
                counts.swap(0, 1);
                let mut entries = self.entries.clone();
                entries[last] = serde_json::to_string(&Entry::Result { counts, tests, failed, margin, projected, verdict }).unwrap();
                // Suppose the log and every witness went along with it.
                let bad = verify::verify(&self.resign(entries)).into_iter().find(|c| c.ok == Some(false));
                match bad {
                    None => Err("a false count passed the check".into()),
                    Some(c) => Ok(format!("Suppose the log and all {} witnesses were in on it. Anyone who counts again at home still sees it: {}.", self.auditors.len(), c.detail)),
                }
            }
            _ => Err("unknown attack".into()),
        }
    }
}

fn signed(x: i64) -> P {
    let s = S::from(x.unsigned_abs());
    g(&if x < 0 { -s } else { s })
}

fn sign_record(time: u64, pol: &Policy, key: &SigningKey, leaves: &[log::Hash], auditors: &mut [Auditor]) -> (String, Vec<usize>) {
    let (n, root) = (leaves.len(), log::root(leaves));
    let body = log::body(&pol.origin, n, &root);
    let mut note = format!("{body}\n{}", log::sign_log(&pol.origin, key, &body));
    let mut by = vec![];
    for a in auditors.iter_mut().filter(|a| a.online) {
        let proof = log::consistency(a.last_seen(), leaves);
        if let Ok(l) = a.cosign(time, &pol.origin, n, &root, &proof) {
            note.push_str(&l);
            by.push(a.idx);
        }
    }
    (note, by)
}

fn print_cards(eid: &str, choices: &[P], code: &PublicKeys, auditors: &[Auditor], n: usize, lines: usize) -> Vec<Card> {
    let mut left: Vec<String> = (1..=n).map(|i| format!("C-{:03}", 100 + i)).collect();
    let mut done = vec![];
    while !left.is_empty() {
        let keys: Vec<Vec<String>> = left.iter().map(|_| (0..lines).map(|_| new_cast_key()).collect()).collect();
        let mut bases = vec![];
        for (id, ks) in left.iter().zip(&keys) {
            for (l, key) in ks.iter().enumerate() {
                let k = cast_secret(eid, id, l, key);
                bases.extend(choices.iter().map(|m| code_base(eid, id, l, &(m * k))));
            }
        }
        let parts: Vec<Partial> = auditors.iter().map(|a| a.print_part(&bases)).collect();
        let codes: Vec<String> = combine("print", code, &bases, &parts).unwrap().iter().map(code_text).collect();
        let mut again = vec![];
        for ((id, ks), cs) in left.iter().zip(keys).zip(codes.chunks(lines * choices.len())) {
            let card = Card {
                id: id.clone(),
                lines: ks.into_iter().zip(cs.chunks(choices.len())).map(|(key, c)| CardLine { key, codes: c.to_vec() }).collect(),
            };
            // Two choices with the same code would hide a swap: print again.
            let clash = card.lines.iter().any(|l| (1..l.codes.len()).any(|i| l.codes[..i].contains(&l.codes[i])));
            if clash { again.push(id.clone()) } else { done.push(card) }
        }
        left = again;
    }
    done
}

/// Who votes when. Re-voters change their mind in ways that cancel out, so
/// the final numbers are the ones in the config.
fn make_plan(cfg: &Config) -> Vec<Plan> {
    let mut picks: Vec<usize> = cfg.others.iter().enumerate().flat_map(|(c, n)| vec![c; *n]).collect();
    shuffle_in_place(&mut picks);
    let mut plan = vec![];
    for (i, &pick) in picks.iter().enumerate() {
        let voter = i + 1;
        let day = 1 + random_below(cfg.days as usize) as u32;
        if i < cfg.revotes && cfg.days > 1 {
            let first = 1 + random_below(cfg.days as usize - 1) as u32;
            let again = first + 1 + random_below((cfg.days - first) as usize) as u32;
            plan.push(Plan { day: first, voter, pick: (pick + 1 + i) % cfg.choices.len() });
            plan.push(Plan { day: again, voter, pick });
        } else {
            plan.push(Plan { day, voter, pick });
        }
    }
    plan
}
