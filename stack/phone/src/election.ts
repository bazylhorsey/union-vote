// Runs an election from the outside: the union office that hands out the cards,
// a crowd of simulated voters with real phone code, the test voters, and a few
// attackers. Each command does one stage, so parties can be stopped in between.
import { createHash, randomInt, randomUUID } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { extname, join } from "node:path";
import { isMainThread, parentPort, Worker } from "node:worker_threads";
import { id_public } from "../core-js/phonecore.js";
import { b64, hex, unhex } from "./group";
import * as phone from "./phone";
import type { Identity, Net, Rules, Token, Vote } from "./phone";

const env = (k: string, def = "") => process.env[k] || def;
const net: Net = { auditors: env("AUDITORS").split(","), board: env("BOARD"), log: env("LOG") };
const KEY = { "X-Service-Key": env("SERVICE_KEY") };
const PUBLIC = env("PUBLIC", "/public"), MAIL = env("MAIL", "/mail"), VOTERS = env("VOTERS", "/voters"), OUT = env("OUT", "/out");
const people = Number(env("PEOPLE", "24")), testers = Number(env("TESTERS", "6")), DAYS = 10;

interface CardLine { line: number; key: string; codes: string[] }
interface Card { card: string; questions: Record<string, CardLine[]> }
interface Person extends Identity { name: string; email: string; card?: Card; tokens: Record<string, Token>; used: Record<string, number>; wants: Record<string, number>; counted: Record<string, number> }
interface State { people: Person[]; testers: Person[]; rules?: Rules; day: number; votes: Record<string, Vote>; spied: { member: string; door: any }[] }

const file = join(VOTERS, "state.json");
const load = (): State => JSON.parse(readFileSync(file, "utf8"));
const save = (s: State) => writeFileSync(file, JSON.stringify(s));
const say = (s: string) => console.log(s);
const record = (type: string, body: unknown) => phone.call(net.board + "/entries", { type, q: "", body }, KEY);

/** Starts a long job at the tally office and waits until its last entry is on the record. */
async function office(job: string, body: unknown, last: string) {
  let bad: Error | undefined;
  phone.call(env("TALLY") + job, body, KEY).catch((e: Error) => {
    // A connection that closes early says nothing about the job itself.
    if (!/timeout|fetch failed/i.test(e.message)) bad = e;
  });
  for (let i = 0; i < 1200; i++) {
    if (bad) throw bad;
    const { counts } = await phone.call(net.board + "/state");
    if (counts[last]) return phone.call(`${net.board}/latest/${last}`);
    await new Promise((r) => setTimeout(r, 3000));
  }
  throw new Error("the tally office takes too long");
}

// ------------------------------------------------- phones, a few at a time

type Task = { f: "draw" | "vote" | "code" | "testChoice" | "onRecord"; a: any[] };
if (!isMainThread) {
  parentPort!.on("message", async ({ n, f, a }) => {
    try {
      let door: any;
      const got = f === "vote" ? await phone.vote(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7] ?? undefined, (d) => (door = d)) : await (phone as any)[f](...a);
      parentPort!.postMessage({ n, got, door });
    } catch (e) {
      parentPort!.postMessage({ n, bad: (e as Error).message });
    }
  });
}
const crowd: Worker[] = [], waiting = new Map<number, (r: any) => void>();
let next = 0;
function run({ f, a }: Task): Promise<{ got: any; door?: any }> {
  while (crowd.length < Number(env("PHONES", "3"))) {
    const w = new Worker(__filename);
    w.on("message", (r) => { waiting.get(r.n)!(r); waiting.delete(r.n); });
    crowd.push(w);
  }
  const n = next++;
  return new Promise((ok, bad) => {
    waiting.set(n, (r) => (r.bad === undefined ? ok(r) : bad(new Error(r.bad))));
    crowd[n % crowd.length].postMessage({ n, f, a });
  });
}
async function refused(what: string, f: () => Promise<unknown>) {
  let why = "";
  try { await f(); } catch (e) { why = (e as Error).message; }
  if (!why) throw new Error(`${what}: this should have been refused`);
  say(`  attack refused: ${what} ("${why}")`);
}

// ---------------------------------------------------------------- the setup

const questions = [
  { id: "contract", text: "Do you accept the new contract?", options: ["Yes", "No", "Not sure"] },
  { id: "chair", text: "Who should chair the union?", options: ["Robin Vale", "Sam Ortega"] },
];

async function setup() {
  if (existsSync(file)) throw new Error("there is an election already. Run `docker compose down -v` for a new one");
  mkdirSync(VOTERS, { recursive: true });
  const make = (n: number, kind: string, name: string): Person => ({
    member: `${kind}-${n + 1}`, name: `${name} ${n + 1}`, email: `${kind}-${n + 1}@members.example`, seed: hex(crypto.getRandomValues(new Uint8Array(32))),
    tokens: {}, used: {}, wants: {}, counted: {},
  });
  const s: State = {
    people: Array.from({ length: people }, (_, i) => make(i, "member", "Member")),
    testers: Array.from({ length: testers }, (_, i) => make(i, "tester", "Test voter")), day: 0, votes: {}, spied: [],
  };
  const all = [...s.people, ...s.testers];
  writeFileSync(join(PUBLIC, "roll.json"), JSON.stringify(all.map((p) => ({ id: p.member, name: p.name, email: p.email, key: b64(id_public(unhex(p.seed))) }))));
  say(`roll: ${people} members and ${testers} test voters`);
  await office("/setup", { election: `demo-${randomUUID().slice(0, 8)}`, questions, members: all.length, tests: testers, lines: 4, days: DAYS }, "cards");
  say("keys and cards are ready");

  // The office shuffles the sealed envelopes. Test voters pull theirs first.
  const envelopes = Object.values(JSON.parse(readFileSync(join(MAIL, "cards.json"), "utf8")) as Record<string, Card>);
  for (let i = envelopes.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [envelopes[i], envelopes[j]] = [envelopes[j], envelopes[i]];
  }
  s.testers.forEach((p, i) => (p.card = envelopes[i]));
  s.people.forEach((p, i) => (p.card = envelopes[testers + i]));
  const commits: string[] = [];
  for (const [i, p] of s.testers.entries()) commits.push(await phone.call(owner(i) + "/test/commit", { index: i, card: p.card!.card }, KEY));
  await record("tests", commits);
  await record("open", {});
  s.rules = await phone.readRules(net);
  save(s);
  say("the vote is open");
}
/** Each auditor runs its own test voters and tells nobody which cards they hold. */
const owner = (i: number) => net.auditors[i % net.auditors.length];

// ------------------------------------------------------------ the ten days

// Who does what. Everyone else votes once and is done.
const you = 0; // this member votes in the browser
const infected = new Map([[3, "compares the code"], [8, "compares the code"], [13, "does not look"]]);
const changesMind = [5, 10];
const infectedTester = 1;

async function cast(s: State, p: Person, q: string, choice: number, malware?: number) {
  p.tokens[q] ??= (await run({ f: "draw", a: [net, s.rules, p, q] })).got;
  const line = (p.used[q] ?? 0) + 1, l = p.card!.questions[q][line - 1];
  const { got: v, door } = await run({ f: "vote", a: [net, s.rules, p.tokens[q], p.card!.card, line, l.key, choice, malware] });
  p.used[q] = line;
  p.counted[q] = malware ?? choice;
  s.votes[`${p.member} ${q}`] = v;
  const { got: shown } = await run({ f: "code", a: [net, s.rules, v] });
  return { v: v as Vote, door, right: shown === l.codes[choice], shown, want: l.codes[choice] };
}

async function day(s: State) {
  const d = ++s.day, start = Date.now();
  await record("day", { day: d });
  const jobs: Promise<unknown>[] = [];
  let votes = 0;
  const go = (f: () => Promise<void>) => jobs.push(f());

  s.people.forEach((p, i) => {
    if (i === you) return;
    const first = (i % 8) + 1; // the last two days are for second thoughts
    for (const { id: q, options } of questions) {
      // The contract passes clearly. The chair race is close.
      const want = q === "contract" ? (i % 7 === 0 ? 2 : i % 4 === 1 ? 1 : 0) : i % 2;
      if (d === first) go(async () => {
        const malware = infected.has(i) ? (want + 1) % options.length : undefined;
        p.wants[q] = want;
        const r = await cast(s, p, q, want, malware);
        votes++;
        if (malware === undefined && !r.right) throw new Error(`${p.member}: honest phone, wrong code ${r.shown}, card says ${r.want}`);
        if (malware !== undefined) {
          if (r.right) throw new Error("malware got a right code");
          say(`  malware on the phone of ${p.member} changed a vote. The phone shows ${r.shown}, the card says ${r.want}. This voter ${infected.get(i)}.`);
        }
        if (infected.get(i) === "compares the code") {
          const again = await cast(s, p, q, want);
          votes++;
          if (!again.right) throw new Error("wrong code on a clean phone");
          say(`  ${p.member} voted again on a clean phone with the next card line, and the code was right`);
        }
      });
      if (d === 9 && changesMind.includes(i)) go(async () => {
        p.wants[q] = (want + 1) % options.length;
        const r = await cast(s, p, q, p.wants[q]);
        votes++;
        if (!r.right) throw new Error("wrong code on a re-vote");
        say(`  ${p.member} changed their mind on "${q}" and voted again`);
      });
    }
  });
  s.testers.forEach((p, i) => {
    if (d !== i + 1) return;
    for (const { id: q, options } of questions) go(async () => {
      const { got: t } = await run({ f: "testChoice", a: [net, s.rules, i, q] });
      const r = await cast(s, p, q, t.choice, i === infectedTester ? (t.choice + 1) % options.length : undefined);
      await phone.call(owner(i) + "/test/record", { index: i, vote: { q, ballot: r.v.ballot, size: t.size, choice: t.choice } }, KEY);
      if (i === infectedTester) say(`  a test voter got a phone with malware on it`);
    });
  });
  await Promise.all(jobs);
  if (d === 5) await attacks(s);
  save(s);
  say(`day ${d}: ${votes} votes in ${((Date.now() - start) / 1000).toFixed(0)} s`);
}

async function attacks(s: State) {
  const [a, b] = [s.people[1], s.people[2]], q = "chair", rules = s.rules!;
  const l = (p: Person, line: number) => p.card!.questions[q][line - 1].key;
  await refused("a stolen ID draws a second token", () => phone.draw(net, rules, a, q));
  await refused("a token drawn with a false ID", () => phone.draw(net, rules, { ...b, seed: a.seed }, q));
  await refused("a vote with a guessed cast key", () => phone.vote(net, rules, a.tokens[q], a.card!.card, 2, "AAAA-BBBB-CCCC", 1));
  await refused("a used card line", () => phone.vote(net, rules, a.tokens[q], a.card!.card, 1, l(a, 1), 1));
  await refused("a token with someone else's card", () => phone.vote(net, rules, a.tokens[q], b.card!.card, 2, l(b, 2), 1));
  const forged = { ...a.tokens[q], sig: b64(crypto.getRandomValues(new Uint8Array(256)).fill(1, 0, 1)) };
  await refused("a home-made token", () => phone.vote(net, rules, forged, a.card!.card, 2, l(a, 2), 1));
  await refused("a ballot box that takes a ballot without the auditors", async () => {
    let door: any;
    await phone.vote({ ...net, board: "http://127.0.0.1:1" }, rules, a.tokens[q], a.card!.card, 2, l(a, 2), 1, undefined, (d) => (door = d)).catch(() => {});
    await phone.call(net.board + "/ballots", { q, ballot: { ct: door.ct, sigs: [{ by: 1, sig: b64(new Uint8Array(64)) }] } });
  });
  a.used[q] = 2; // that ballot reached the auditors, so the line is gone
}

async function vote(upTo: number) {
  const s = load();
  while (s.day < upTo) await day(s);
}

// --------------------------------------------------------------- the count

async function close() {
  const s = load();
  if ((await phone.call(net.board + "/state")).phase === "open") await record("close", {});
  for (const p of s.people) for (const { id: q } of questions) {
    const v = s.votes[`${p.member} ${q}`];
    if (v && !(await phone.onRecord(net, s.rules!, v))) throw new Error(`a ballot of ${p.member} is not on the record`);
  }
  say("the vote is closed, and every voter found their ballot on the co-signed record");
}
async function count() {
  const s = load();
  const r = await office("/count", {}, "result");
  for (const { id: q, text, options } of questions) {
    const x = r[q], want = options.map((_, i) => s.people.filter((p) => p.counted[q] === i).length);
    say(`\n${text}`);
    options.forEach((o, i) => say(`  ${o.padEnd(12)} ${x.votes[i]}`));
    say(`  re-votes replaced ${x.repeats}, tokens drawn ${x.draws}, altered test votes ${x.wrongTests} of ${x.tests}`);
    say(x.paperRerun ? "  PAPER RERUN: the tests found enough tampering to change this result" : "  The tampering found is too small to change this result");
    // Someone may have voted in the browser, and only they know what.
    const extra = x.votes.reduce((a: number, b: number) => a + b, 0) - want.reduce((a, b) => a + b, 0);
    if (extra < 0 || extra > 1 || x.votes.some((n: number, i: number) => n < want[i])) throw new Error(`the count is wrong, expected ${want}`);
  }
  say("\nThe count matches what the simulated voters' phones sent");
}

/** Saves the public record, and copies of it that someone changed afterwards. */
async function exportRecord() {
  const raw = JSON.stringify(await phone.call(net.board + "/record"));
  const change = (name: string, f: (r: any, at: (type: string) => number) => void) => {
    const r = JSON.parse(raw);
    f(r, (type) => r.entries.findIndex((e: string) => JSON.parse(e).type === type));
    writeFileSync(join(OUT, `${name}.json`), JSON.stringify(r));
  };
  // Puts a new body in and mends the hash that names it, as an insider would.
  const swap = (r: any, i: number, f: (b: any) => void) => {
    const e = JSON.parse(r.entries[i]), b = JSON.parse(r.blobs[e.blob]);
    f(b);
    const text = JSON.stringify(b);
    e.blob = createHash("sha256").update(text).digest("hex");
    r.blobs[e.blob] = text;
    r.entries[i] = JSON.stringify(e);
  };
  writeFileSync(join(OUT, "record.json"), raw);
  change("changed-body", (r, at) => { const b = JSON.parse(r.entries[at("ballot")]).blob; r.blobs[b] = r.blobs[b].replace(/"gamma":"./, '"gamma":"5'); });
  change("dropped-ballot", (r, at) => r.entries.splice(at("ballot"), 1));
  change("changed-result", (r, at) => swap(r, at("result"), (b) => b.chair.votes.reverse()));
  const paper = join(PUBLIC, "paper-rerun.html");
  if (existsSync(paper)) copyFileSync(paper, join(OUT, "paper-rerun.html"));
  say("the record and three changed copies are in out/");
}

// ------------------------------------------------- the page for a real person

function web() {
  const root = env("WEB_ROOT", join(__dirname, "public"));
  const types: Record<string, string> = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".json": "application/json" };
  // Only what a phone needs. The page can't reach the services' own endpoints.
  const allowed = [/^GET \/board\/(state|entries|blobs\/[0-9a-f]{64}|latest\/[a-z-]+)$/, /^POST \/board\/ballots$/, /^GET \/log\/checkpoint$/, /^POST \/auditor\/[1-5]\/(draw|door|code)$/];
  createServer(async (req, res) => {
    const path = new URL(req.url!, "http://x").pathname;
    const send = (code: number, type: string, b: string | Buffer) => { res.writeHead(code, { "Content-Type": type, "Content-Security-Policy": "default-src 'self' 'wasm-unsafe-eval'; style-src 'unsafe-inline'", "Cache-Control": "no-store" }); res.end(b); };
    try {
      if (path === "/health") return send(200, "text/plain", "ok");
      if (path === "/envelope") { // stands for the ID card and the letter
        if (!existsSync(file)) return send(404, "text/plain", "no election yet");
        const p = load().people[you];
        return send(200, types[".json"], JSON.stringify({ member: p.member, name: p.name, seed: p.seed, card: p.card }));
      }
      if (allowed.some((a) => a.test(`${req.method} ${path}`))) {
        const [, who, ...rest] = path.split("/");
        const url = who === "auditor" ? net.auditors[Number(rest.shift()) - 1] : who === "board" ? net.board : net.log;
        const chunks: Buffer[] = [];
        for await (const c of req) chunks.push(c as Buffer);
        const r = await fetch(`${url}/${rest.join("/")}`, { method: req.method, body: req.method === "POST" ? Buffer.concat(chunks) : undefined });
        return send(r.status, r.headers.get("content-type") ?? "text/plain", Buffer.from(await r.arrayBuffer()));
      }
      const f = path === "/" ? "/index.html" : path;
      if (!/^\/[a-z]+\.(html|js)$/.test(f) || !existsSync(root + f)) return send(404, "text/plain", "not found");
      send(200, types[extname(f)], readFileSync(root + f));
    } catch (e) {
      send(502, "text/plain", (e as Error).message);
    }
  }).listen(Number(env("PORT", "8080")), () => say("the voting page is up"));
}

if (isMainThread) {
  const [cmd, arg] = process.argv.slice(2);
  const all: Record<string, () => unknown> = { setup, vote: () => vote(Number(arg ?? DAYS)), close, count, export: exportRecord, web };
  if (!all[cmd]) {
    console.error("usage: setup | vote [up to day] | close | count | export | web");
    process.exit(2);
  }
  Promise.resolve(all[cmd]()).then(
    () => cmd !== "web" && process.exit(0),
    (e) => { console.error("FAIL " + (e.cause ?? e.message)); process.exit(1); },
  );
}
