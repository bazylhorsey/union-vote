// What a voter's phone does. The same file runs in the browser and in the
// simulated voters. It only talks to the auditors, the ballot box and the log.
import { initSync, check_record, id_sign, leaf_hash, Request, sha256_hex } from "../core-js/phonecore.js";
import wasm from "../core-js/phonecore_bg.wasm";
import {
  argon2, b64, bytes, choicePrimes, el, g, GqElement, hash, hashToGroup, hashToZq, hex, lagrange, out, product, prove, randZq, seal, shareKey,
  square, unb64, utf8, verify, zq, zqHex, type ZqElement,
} from "./group";
import { ImmutableArray } from "crypto-primitives-ts/lib/esm/immutable_array";

initSync({ module: wasm });

export interface Net { auditors: string[]; board: string; log: string }
export interface Config {
  election: string; members: number; lines: number; log: string;
  questions: { id: string; text: string; options: string[] }[];
  auditors: { name: string; witness: string }[];
}
interface Deal { commit: string[] }
export interface Rules { config: Config; pk: string[]; tokenKeys: Record<string, string>; codeKeys: string[] }
export interface Identity { member: string; seed: string }
export interface Token { q: string; secret: string; t: string; sig: string }
export interface Vote { q: string; choice: number; card: string; line: number; ballot: string; index: number; p: string }
type Json = any;

const need = 3;

export async function call(url: string, body?: unknown, headers: Record<string, string> = {}): Promise<Json> {
  const r = await fetch(url, {
    method: body === undefined ? "GET" : "POST", headers,
    body: body === undefined ? undefined : JSON.stringify(body), signal: AbortSignal.timeout(180_000),
  });
  const text = await r.text();
  if (!r.ok) throw new Error(text.trim() || `${r.status}`);
  return url.endsWith("/checkpoint") ? text : JSON.parse(text);
}

/** Asks all five auditors. Three answers are enough, so two may be down. */
async function auditors(net: Net, path: string, body: unknown): Promise<{ by: number; got: Json }[]> {
  const all = await Promise.allSettled(net.auditors.map((a) => call(a + path, body)));
  const good = all.flatMap((r, i) => (r.status === "fulfilled" ? [{ by: i + 1, got: r.value }] : []));
  if (good.length < need) {
    const why = all.filter((r) => r.status === "rejected").map((r) => (r as PromiseRejectedResult).reason.message as string);
    throw new Error(why.find((w) => !/fetch|resolve|502/.test(w)) ?? `only ${good.length} auditors answered`);
  }
  return good;
}

// ------------------------------------------------------------- the public log

interface Row { index: number; type: string; q: string; blob: string }

/**
 * Reads the whole log and checks that three auditors co-signed exactly this
 * list. A real app would carry the log's and auditors' keys inside it. Here the
 * first entry names them, and entry 0 can't change once the auditors co-sign.
 */
export async function readLog(net: Net, config?: Config) {
  const note: string = await call(net.log + "/checkpoint");
  const size = Number(note.split("\n")[1]);
  let rows: Row[] = [];
  for (let i = 0; rows.length < size; i++) {
    if (i > 10) throw new Error("the ballot box is behind the log");
    if (i) await new Promise((r) => setTimeout(r, 300));
    rows = (await call(net.board + "/entries")) as Row[];
  }
  rows = rows.slice(0, size);
  config ??= (await body(net, rows[0])) as Config;
  const leaves = new Uint8Array(32 * size);
  rows.forEach((r, i) => leaves.set(leaf_hash(utf8(JSON.stringify({ type: r.type, ...(r.q ? { q: r.q } : {}), blob: r.blob }))), 32 * i));
  check_record(note, config.log, config.auditors.map((a) => a.witness), leaves);
  return { config, rows, size, root: unb64(note.split("\n")[2]) };
}
async function body(net: Net, r: Row) {
  const res = await fetch(`${net.board}/blobs/${r.blob}`);
  const raw = new Uint8Array(await res.arrayBuffer());
  if (!res.ok || sha256_hex(raw) !== r.blob) throw new Error("the ballot box gave a body that doesn't match the log");
  return JSON.parse(new TextDecoder().decode(raw));
}

/** The public keys, taken from the co-signed record. */
export async function readRules(net: Net): Promise<Rules> {
  const { config, rows } = await readLog(net);
  const of = async (type: string) => body(net, rows.find((r) => r.type === type) ?? fail(`no ${type} on the record`));
  const holders = (await of("holder-keys")).slots as Deal[][];
  const tokens = await of("token-keys");
  const codes = (tokens.codes.deals as Deal[]).map((d) => d.commit.map(el));
  return {
    config,
    pk: holders.slice(0, 4).map((ds) => out(product(ds.map((d) => el(d.commit[0]))))),
    tokenKeys: Object.fromEntries(Object.entries(tokens.token).map(([q, t]) => [q, (t as { n: string }).n])),
    codeKeys: net.auditors.map((_, i) => out(shareKey(codes, i + 1))),
  };
}
function fail(m: string): never { throw new Error(m); }

/** Is this ballot on the co-signed record, unchanged? */
export async function onRecord(net: Net, rules: Rules, v: Vote) {
  const { rows } = await readLog(net, rules.config);
  const r = rows[v.index];
  if (!r || r.type !== "ballot" || r.q !== v.q) return false;
  return ballotId(v.q, (await body(net, r)).ct) === v.ballot;
}

// ------------------------------------------------------------------ the token

/** Draws the one token this ID gets for a question. No auditor sees the token. */
export async function draw(net: Net, rules: Rules, me: Identity, q: string): Promise<Token> {
  const secret = randZq(), t = g.exponentiate(secret);
  const req = new Request(evenHex(rules.tokenKeys[q]), hash("uv2/token", q, t.value));
  const blinded = b64(req.blinded()), nonce = hex(crypto.getRandomValues(new Uint8Array(32)));
  const sig = b64(id_sign(evenHex(me.seed), utf8(`uv2/id\n${rules.config.election}\n${[q, me.member, blinded, nonce].join("\n")}`)));
  const parts = (await auditors(net, "/draw", { q, member: me.member, blinded, nonce, sig })).slice(0, need).map((a) => unb64(a.got.part));
  const joined = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  parts.reduce((at, p) => (joined.set(p, at), at + p.length), 0);
  return { q, secret: out(secret), t: out(t), sig: b64(req.finish(rules.config.auditors.length, joined)) };
}
const evenHex = (s: string) => Uint8Array.from((s.length % 2 ? "0" + s : s).match(/../g)!, (x) => parseInt(x, 16));

// ------------------------------------------------------------------ the ballot

function ballotId(q: string, ct: { gamma: string; phis: string[] }) {
  return hex(hash("uv2/ballot", q, ImmutableArray.from([el(ct.gamma), ...ct.phis.map(el)].map((x) => x.value))));
}
/** The secret behind a card line. Slow on purpose, so a cast key can't be guessed from public data. */
async function lineSecret(election: string, card: string, q: string, line: number, castKey: string): Promise<ZqElement> {
  const salt = hash("uv2/salt", election, card, q, `${line}`).slice(0, 16);
  return hashToZq("uv2/cast", election, card, q, `${line}`, await argon2(utf8(castKey.toUpperCase().replace(/[^A-Z0-9]/g, "")), salt));
}

/**
 * Seals a choice and gets it on the record. `infected` stands for malware that
 * votes for something else than the screen says.
 */
export async function vote(
  net: Net, rules: Rules, token: Token, card: string, line: number, castKey: string, choice: number,
  infected?: number, spy?: (door: Json) => void,
): Promise<Vote> {
  const { q } = token, { election } = rules.config, pk = rules.pk.map(el);
  const options = rules.config.questions.find((x) => x.id === q)!.options.length;
  const t = el(token.t), s2 = square(unb64(token.sig)), m = choicePrimes(options)[infected ?? choice], n = g.exponentiate(zq(line));
  const r = randZq(), k = await lineSecret(election, card, q, line, castKey);
  const c = seal([t, s2, m, n], r, pk);
  const phi = c.stream().slice(-4), gamma = c.gamma;
  const ct = { gamma: out(gamma), phis: phi.map(out) };
  const id = ballotId(q, ct);
  const p = m.exponentiate(k), a = gamma.exponentiate(k), b = phi[2].exponentiate(k), key = g.exponentiate(k);
  const aux = ["uv2/door", election, q, card, `${line}`, id, out(p)];
  const door = {
    q, ct, token: token.t, signature: token.sig, card, line, p: out(p), ctK: [out(a), out(b)],
    opening: prove([g, pk[0], pk[1], pk[3]], r, [gamma, phi[0].divide(t), phi[1].divide(s2), phi[3].divide(n)], aux),
    cardProof: prove([g, gamma, phi[2]], k, [key, a, b], aux),
    codeProof: prove([g, pk[2]], r.multiply(k), [a, b.divide(p)], aux),
    tokenProof: prove([g], zqHex(token.secret), [t], aux),
  };
  spy?.(door);
  const sigs = (await auditors(net, "/door", door)).map(({ by, got }) => ({ by, sig: got.sig }));
  const { index } = await call(net.board + "/ballots", { q, ballot: { ct, sigs } });
  return { q, choice, card, line, ballot: id, index, p: out(p) };
}

/** The four digits to compare with the paper card. */
export async function code(net: Net, rules: Rules, v: Vote): Promise<string> {
  const base = hashToGroup("uv2/code", v.q, v.card, `${v.line}`, el(v.p).value);
  const parts = await auditors(net, "/code", { q: v.q, card: v.card, line: v.line, ballot: v.ballot, index: v.index });
  const good: { by: number; x: GqElement }[] = [];
  for (const { by, got } of parts) {
    if (good.length === need) break;
    const x = el(got.out[0]);
    if (verify([g, base], [el(rules.codeKeys[by - 1]), x], got.proof, ["uv2/code", `${by}`])) good.push({ by, x });
  }
  if (good.length < need) throw new Error("not enough auditors gave a true part of the code");
  const w = lagrange(good.map((p) => p.by));
  const h = hash("uv2/digits", product(good.map((p, i) => p.x.exponentiate(w[i]))).value);
  return `${(((h[0] << 24) >>> 0) + (h[1] << 16) + (h[2] << 8) + h[3]) % 10000}`.padStart(4, "0");
}

/** The choice a test voter has to make, picked by the record itself. */
export async function testChoice(net: Net, rules: Rules, index: number, q: string) {
  const { size, root } = await readLog(net, rules.config);
  const h = hash("uv2/test-choice", bytes(root), `${index}`, q);
  const options = rules.config.questions.find((x) => x.id === q)!.options.length;
  return { size, choice: ((h[0] << 16) | (h[1] << 8) | h[2]) % options };
}
