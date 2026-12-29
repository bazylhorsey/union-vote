//! The same code, offered to a web page. Everything goes in and out as JSON.

use crate::{base::*, election::*, record::*, verify};
use serde_json::{json, Value};
use wasm_bindgen::prelude::*;

type Out = Result<String, JsError>;
fn js(e: String) -> JsError {
    JsError::new(&e)
}

#[wasm_bindgen]
pub struct Demo {
    keys: Option<(crate::blindrsa::RsaPublic, Vec<crate::blindrsa::RsaShare>)>,
    e: Option<Election>,
}

#[wasm_bindgen]
impl Demo {
    #[wasm_bindgen(constructor)]
    #[allow(clippy::new_without_default)]
    pub fn new() -> Demo {
        Demo { keys: None, e: None }
    }
    /// Slow: finds two large primes.
    pub fn make_keys(&mut self) {
        self.keys = Some(make_token_key());
    }
    pub fn start(&mut self, unix: f64) -> Out {
        let k = self.keys.take().ok_or_else(|| js("make the keys first".into()))?;
        self.e = Some(Election::new(Config::demo(unix as u64), k));
        self.state()
    }
    fn el(&mut self) -> Result<&mut Election, JsError> {
        self.e.as_mut().ok_or_else(|| js("the election has not started".into()))
    }
    pub fn state(&mut self) -> Out {
        Ok(state(self.el()?).to_string())
    }
    pub fn draw(&mut self) -> Out {
        self.el()?.draw(0).map_err(js)?;
        self.state()
    }
    /// `sealed` is what the phone really seals. A clean phone seals `pick`.
    pub fn cast(&mut self, pick: usize, sealed: usize) -> Out {
        self.el()?.cast(0, pick, sealed).map_err(js)?;
        self.state()
    }
    pub fn report(&mut self) -> Out {
        self.el()?.report();
        self.state()
    }
    pub fn next_day(&mut self) -> Out {
        self.el()?.next_day().map_err(js)?;
        self.state()
    }
    pub fn outage(&mut self) -> Out {
        self.el()?.outage().map_err(js)?;
        self.state()
    }
    pub fn bad_app(&mut self, on: bool) -> Out {
        self.el()?.bad_app = on;
        self.state()
    }
    pub fn set_key(&mut self, i: usize, lost: bool) -> Out {
        let e = self.el()?;
        e.holders.get_mut(i).ok_or_else(|| js("no such key".into()))?.lost = lost;
        self.state()
    }
    pub fn count_step(&mut self) -> Out {
        self.el()?.count_step().map_err(js)?;
        self.state()
    }
    pub fn attack(&mut self, name: &str) -> Out {
        Ok(match self.el()?.attack(name) {
            Ok(t) => json!({ "stopped": true, "text": t }),
            Err(t) => json!({ "stopped": false, "text": t }),
        }
        .to_string())
    }
    pub fn record(&mut self) -> Out {
        serde_json::to_string(&self.el()?.record()).map_err(|e| js(e.to_string()))
    }
    pub fn verify(&mut self) -> Out {
        serde_json::to_string(&verify::verify(&self.el()?.record())).map_err(|e| js(e.to_string()))
    }
    /// One short line for each entry from `from` on.
    pub fn lines(&mut self, from: usize) -> Out {
        let e = self.el()?;
        let v: Vec<Value> = (from..e.entries.len()).map(|i| line(e, i)).collect();
        Ok(Value::from(v).to_string())
    }
    pub fn entry(&mut self, i: usize) -> Out {
        self.el()?.entries.get(i).cloned().ok_or_else(|| js("no such entry".into()))
    }
}

fn state(e: &Election) -> Value {
    let me = &e.voters[0];
    let (phase, step) = match e.phase {
        Phase::Voting => ("voting", 0),
        Phase::Counting(s) => ("counting", s),
        Phase::Done => ("done", Election::STEPS),
    };
    let result = match e.entries.last().map(|_| e.entry(e.entries.len() - 1)) {
        Some(Entry::Result { counts, tests, failed, margin, projected, verdict }) => json!({
            "counts": counts, "tests": tests, "failed": failed, "margin": margin,
            "projected": projected, "verdict": verdict,
        }),
        _ => Value::Null,
    };
    json!({
        "phase": phase, "step": step, "steps": Election::STEPS,
        "day": e.day, "days": e.cfg.days, "down": e.down, "badApp": e.bad_app,
        "title": e.cfg.title, "question": e.cfg.question, "choices": e.cfg.choices,
        "roll": e.voters.len(), "drew": e.voters.iter().filter(|v| v.token.is_some()).count(),
        "size": e.entries.len(), "root": b64(e.root()), "checkpoint": e.checkpoint,
        "signed": e.cosigned, "reports": e.reports,
        "auditors": e.cfg.auditors, "mixers": e.cfg.mixers,
        "holders": e.holders.iter().map(|h| json!({ "name": h.name, "lost": h.lost })).collect::<Vec<_>>(),
        "me": {
            "member": me.member, "card": me.card, "token": me.token.is_some(), "line": me.next_line,
            "votes": e.mine.iter().map(|c| json!({
                "index": c.index, "day": c.day, "line": c.line, "pick": c.pick, "shown": c.shown, "expect": c.expect,
            })).collect::<Vec<_>>(),
        },
        "tests": e.tests.iter().map(|t| json!({
            "day": t.day, "by": t.by, "want": t.want, "shown": t.shown, "expect": t.expect, "index": t.ballot,
        })).collect::<Vec<_>>(),
        "result": result,
    })
}

fn line(e: &Election, i: usize) -> Value {
    let (kind, day, note) = match e.entry(i) {
        Entry::Setup(_) => ("setup", 1, "Rules, keys and sealed lists".to_string()),
        Entry::Drill { .. } => ("drill", 1, "All 12 keys opened a dummy vote".into()),
        Entry::Open { day } => ("open", day, "Voting opened".into()),
        Entry::Draw { day, who, .. } => ("draw", day, format!("Someone on the roll drew a token ({}…)", &who[..6])),
        Entry::TestDraw { day, by, card, .. } => ("testdraw", day, format!("{} pulled test card {card}", e.cfg.auditors[by])),
        Entry::Ballot { day, .. } => ("ballot", day, "Sealed ballot".into()),
        Entry::Report { day, count } => ("report", day, format!("Voters who reported a wrong code today: {count}")),
        Entry::Outage { day } => ("outage", day, "Service down for the day".into()),
        Entry::Close { day, ballots } => ("close", day, format!("Voting closed with {ballots} ballots")),
        Entry::TestOpen { ballot, want, got, .. } => (
            "testopen",
            e.day,
            if want == got {
                format!("Test ballot {ballot} opened: stored as cast")
            } else {
                format!("Test ballot {ballot} opened: cast as {}, stored as {}", e.cfg.choices[want], e.cfg.choices[got])
            },
        ),
        Entry::Mix { stage, by, .. } => ("mix", e.day, format!("Shuffle {stage} by {}", e.cfg.mixers[by])),
        Entry::Tags { .. } => ("tags", e.day, "Tokens turned into tags".into()),
        Entry::Repeats { drop, .. } => ("repeats", e.day, format!("{} older votes replaced", drop.len())),
        Entry::Tokens { valid, .. } => ("tokens", e.day, format!("{} tokens opened and checked", valid.len())),
        Entry::Votes { picks, .. } => ("votes", e.day, format!("{} votes opened", picks.len())),
        Entry::Result { .. } => ("result", e.day, "Result".into()),
    };
    json!({
        "i": i, "kind": kind, "day": day, "note": note,
        "bytes": e.entries[i].len(), "hash": hex(&crate::log::leaf(e.entries[i].as_bytes())[..6]),
    })
}
