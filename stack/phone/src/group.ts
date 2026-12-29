// Thin names over Swiss Post's crypto-primitives-ts. All arithmetic, hashing,
// encryption and proofs below are theirs.
import { ElGamalMultiRecipientCiphertext as Ct } from "crypto-primitives-ts/lib/esm/elgamal/elgamal_multi_recipient_ciphertext";
import { ElGamalMultiRecipientMessage } from "crypto-primitives-ts/lib/esm/elgamal/elgamal_multi_recipient_message";
import { ElGamalMultiRecipientPublicKey } from "crypto-primitives-ts/lib/esm/elgamal/elgamal_multi_recipient_public_key";
import { GroupVector } from "crypto-primitives-ts/lib/esm/group_vector";
import { Argon2Profile } from "crypto-primitives-ts/lib/esm/hashing/argon2_profile";
import { Argon2Service } from "crypto-primitives-ts/lib/esm/hashing/argon2_service";
import { HashService } from "crypto-primitives-ts/lib/esm/hashing/hash_service";
import type { Hashable } from "crypto-primitives-ts/lib/esm/hashing/hashable";
import { ImmutableArray } from "crypto-primitives-ts/lib/esm/immutable_array";
import { ImmutableBigInteger as Big } from "crypto-primitives-ts/lib/esm/immutable_big_integer";
import { ImmutableUint8Array } from "crypto-primitives-ts/lib/esm/immutable_uint8Array";
import { GqElement } from "crypto-primitives-ts/lib/esm/math/gq_element";
import { GqGroup } from "crypto-primitives-ts/lib/esm/math/gq_group";
import { RandomService } from "crypto-primitives-ts/lib/esm/math/random_service";
import { ZqElement } from "crypto-primitives-ts/lib/esm/math/zq_element";
import { ZqGroup } from "crypto-primitives-ts/lib/esm/math/zq_group";
import { ZeroKnowledgeProofService } from "crypto-primitives-ts/lib/esm/zeroknowledgeproofs/zero_knowledge_proof_service";

export type { Hashable };
export { Big, Ct, GqElement, ZqElement };

// What crypto-primitives gives for getEncryptionParameters("union-vote/v2").
const P = Big.fromString(
  "85857193b4ab3b73366a0f859d6515ae94655a8bb740894a26037be144b8af548a4e5cb17ca350c9acb5ea0db90ee1983daef39890bfb7979c336a8d89b758773d194b90c805d6cf28cf580339899f72c5180641de9cdb82fa6c75b89c4d861c86061cc11184d3235b5fe77826d50a62a837f614b7682dabefae7861ea17a560a32da8320c34d42c65f337aec9ab00d8619d02c4ff5a4d81be1302b7a521ba551eaa6eee6f1535089cb52d608f00a77cd2086d079ea3a9df5b3975c18ead285f94e880ca3031e8b6410710b4bba5b16ecb9aba3e541a3830861293c2bbb7de458b4f4eaed334978edf2b168d508aa77a916db1f6c9f8803ffdef1a3048b8e6bc9ae8151130d8a833d977b6dc15dca6b90b497b2d22df5de505a884c8a47dd28f5b6ee97288ba2c6a634d51d3297826283124c69e36cc49ea296cc9ce236f7db740ea857b1c971e99fdc69d4be18085e51fc642258980734afa3c0410183a3b49ba583ab2a39ba404479e8515723d12ec537c29c17801c948ce8f693ec4f30143",
  16,
);
export const group = new GqGroup(P, P.subtract(Big.ONE).divide(Big.TWO), Big.fromNumber(3));
export const g = group.generator;
const zqs = ZqGroup.sameOrderAs(group);
const hasher = new HashService();
const random = new RandomService();
const proofs = new ZeroKnowledgeProofService();

export const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
export const unhex = (s: string) => Uint8Array.from(s.match(/../g) ?? [], (x) => parseInt(x, 16));
export const b64 = (b: Uint8Array) => btoa(String.fromCharCode(...b));
export const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
export const utf8 = (s: string) => new TextEncoder().encode(s);

export const hash = (...v: Hashable[]) => hasher.recursiveHash(...v).value();
export const hashToZq = (...v: Hashable[]) => hasher.recursiveHashToZq(group.q, ...v);
/** A group element whose logarithm nobody knows. */
export const hashToGroup = (...v: Hashable[]) => GqElement.fromSquareRoot(hashToZq(...v).value.add(Big.ONE), group);

export const el = (s: string) => {
  if (!/^[0-9a-f]+$/.test(s)) throw new Error("not a number");
  return GqElement.fromValue(Big.fromString(s, 16), group);
};
/** Lower-case hex without leading zeros, as the other parties write it. */
export const out = (x: GqElement | ZqElement) => x.value.toString(16).toLowerCase().replace(/^0+(?=.)/, "");
export const zq = (n: number) => ZqElement.create(n, zqs);
export const zqHex = (s: string) => ZqElement.create(Big.fromString(s, 16), zqs);
export const randZq = () => ZqElement.create(random.genRandomInteger(group.q), zqs);
export const square = (b: Uint8Array) => GqElement.fromSquareRoot(Big.fromString(hex(b), 16), group);
export const product = (xs: GqElement[]) => xs.reduce((a, b) => a.multiply(b), group.identity);
export const bytes = (b: Uint8Array) => ImmutableUint8Array.from(b as Uint8Array<ArrayBuffer>);

export function seal(message: GqElement[], r: ZqElement, pk: GqElement[]) {
  return Ct.getCiphertext(new ElGamalMultiRecipientMessage(message), r, new ElGamalMultiRecipientPublicKey(pk));
}
export function prove(bases: GqElement[], x: ZqElement, ys: GqElement[], aux: string[]) {
  const p = proofs.genExponentiationProof(GroupVector.from(bases), x, GroupVector.from(ys), ImmutableArray.from(aux));
  return { e: out(p.e), z: out(p.z) };
}
/** The TypeScript library only makes these proofs, so the check is written here. */
export function verify(bases: GqElement[], ys: GqElement[], proof: { e: string; z: string }, aux: string[]) {
  const e = zqHex(proof.e), z = zqHex(proof.z);
  const c = bases.map((b, i) => b.exponentiate(z).divide(ys[i].exponentiate(e)));
  const list = (xs: GqElement[]) => ImmutableArray.from<Hashable>(xs.map((x) => x.value));
  const h = hash(
    ImmutableArray.from<Hashable>([group.p, group.q, list(bases)]), list(ys), list(c),
    ImmutableArray.from<Hashable>(["ExponentiationProof", ImmutableArray.from<Hashable>(aux)]),
  );
  return Big.fromString(hex(h), 16).equals(e.value);
}

/** Weights that join shares i of a secret. */
export function lagrange(ids: number[]) {
  return ids.map((i) => {
    let n = Big.ONE, d = Big.ONE;
    for (const j of ids) {
      if (j === i) continue;
      n = n.multiply(Big.fromNumber(j)).mod(group.q);
      d = d.multiply(Big.fromNumber(j - i)).mod(group.q);
    }
    return ZqElement.create(n.multiply(d.modInverse(group.q)).mod(group.q), zqs);
  });
}
/** Public key of holder i's share, from what every dealer published. */
export function shareKey(commits: GqElement[][], i: number) {
  return product(commits.map((c) => c.reduceRight((v, x) => v.exponentiate(zq(i)).multiply(x), group.identity)));
}

/** The smallest primes above 3 in the group. Choice i is sealed as the i-th. */
export function choicePrimes(n: number) {
  const found: GqElement[] = [];
  for (let x = 5; found.length < n; x += 2) {
    let prime = true;
    for (let d = 3; d * d <= x; d += 2) if (x % d === 0) prime = false;
    if (prime && group.isGroupMember(Big.fromNumber(x))) found.push(GqElement.fromValue(Big.fromNumber(x), group));
  }
  return found;
}

const argon = new Argon2Service(random, Argon2Profile.LESS_MEMORY);
export const argon2 = async (secret: Uint8Array, salt: Uint8Array) => argon.getArgon2id(bytes(secret), bytes(salt));
