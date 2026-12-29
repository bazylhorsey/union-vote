//! ddv run [--members N] [--bad-app DAY] [--out FILE]   run a whole election
//! ddv verify FILE                                       check a public record

use ddcore::{election::*, record::*, verify::verify};
use std::time::Instant;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |n: &str| args.iter().position(|a| a == n).and_then(|i| args.get(i + 1)).cloned();
    match args.first().map(String::as_str) {
        Some("run") => {
            let start = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
            let mut cfg = Config::demo(start);
            if let Some(n) = flag("--members").and_then(|n| n.parse::<usize>().ok()) {
                let voters = (n * 4 / 5).max(3);
                cfg.others = vec![voters / 2, voters * 2 / 5, voters - voters / 2 - voters * 2 / 5];
                cfg.revotes = voters / 10;
                cfg.stay_home = (n - voters).max(1) - 1;
            }
            let bad = flag("--bad-app").and_then(|n| n.parse::<u32>().ok());
            let t = Instant::now();
            let mut e = Election::new(cfg, make_token_key());
            println!("setup      {:>7.2?}", t.elapsed());
            let t = Instant::now();
            loop {
                e.bad_app = bad.is_some_and(|d| e.day >= d);
                if !e.next_day().expect("a day of voting") {
                    break;
                }
            }
            println!("voting     {:>7.2?}  {} entries", t.elapsed(), e.entries.len());
            let t = Instant::now();
            while e.count_step().expect("a step of the count") != Phase::Done {}
            println!("count      {:>7.2?}", t.elapsed());
            let rec = e.record();
            let json = serde_json::to_string(&rec).unwrap();
            println!("record     {:>7} KB", json.len() / 1024);
            if let Some(f) = flag("--out") {
                std::fs::write(&f, &json).expect("write the record");
                println!("saved      {f}");
            }
            report(&rec);
        }
        Some("verify") if args.len() == 2 => {
            let s = std::fs::read_to_string(&args[1]).expect("read the record");
            report(&serde_json::from_str(&s).expect("a public record"));
        }
        _ => eprintln!("usage: ddv run [--members N] [--bad-app DAY] [--out FILE] | ddv verify FILE"),
    }
}
fn report(rec: &PublicRecord) {
    let t = Instant::now();
    let checks = verify(rec);
    println!("verify     {:>7.2?}\n", t.elapsed());
    for c in &checks {
        let mark = match c.ok {
            Some(true) => "ok  ",
            Some(false) => "FAIL",
            None => "-   ",
        };
        println!("{mark} {:<9} {}", c.id, c.detail);
    }
    if checks.iter().any(|c| c.ok == Some(false)) {
        std::process::exit(1);
    }
}
