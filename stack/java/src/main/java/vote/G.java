package vote;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.IntStream;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import ch.post.it.evoting.cryptoprimitives.collection.AuxiliaryInformation;
import ch.post.it.evoting.cryptoprimitives.elgamal.ElGamalMultiRecipientCiphertext;
import ch.post.it.evoting.cryptoprimitives.elgamal.ElGamalMultiRecipientPublicKey;
import ch.post.it.evoting.cryptoprimitives.hashing.Hash;
import ch.post.it.evoting.cryptoprimitives.hashing.HashFactory;
import ch.post.it.evoting.cryptoprimitives.hashing.Hashable;
import ch.post.it.evoting.cryptoprimitives.hashing.HashableList;
import ch.post.it.evoting.cryptoprimitives.hashing.HashableString;
import ch.post.it.evoting.cryptoprimitives.math.GqElement;
import ch.post.it.evoting.cryptoprimitives.math.GqElement.GqElementFactory;
import ch.post.it.evoting.cryptoprimitives.math.GqGroup;
import ch.post.it.evoting.cryptoprimitives.math.GroupVector;
import ch.post.it.evoting.cryptoprimitives.math.Random;
import ch.post.it.evoting.cryptoprimitives.math.RandomFactory;
import ch.post.it.evoting.cryptoprimitives.math.ZqElement;
import ch.post.it.evoting.cryptoprimitives.math.ZqGroup;
import ch.post.it.evoting.cryptoprimitives.mixnet.*;
import ch.post.it.evoting.cryptoprimitives.zeroknowledgeproofs.ExponentiationProof;
import ch.post.it.evoting.cryptoprimitives.zeroknowledgeproofs.ZeroKnowledgeProof;
import ch.post.it.evoting.cryptoprimitives.zeroknowledgeproofs.ZeroKnowledgeProofFactory;

/** The group all votes are sealed in, and how its numbers travel as JSON. Swiss Post's library does the mathematics. */
final class G {
	/** getEncryptionParameters(SEED) gives this group, so nobody could pick it to have a weakness. */
	static final String SEED = "union-vote/v2";
	static final BigInteger P = new BigInteger("85857193b4ab3b73366a0f859d6515ae94655a8bb740894a26037be144b8af548a4e5cb17ca350c9acb5ea0db90ee1983daef39890bfb7979c336a8d89b758773d194b90c805d6cf28cf580339899f72c5180641de9cdb82fa6c75b89c4d861c86061cc11184d3235b5fe77826d50a62a837f614b7682dabefae7861ea17a560a32da8320c34d42c65f337aec9ab00d8619d02c4ff5a4d81be1302b7a521ba551eaa6eee6f1535089cb52d608f00a77cd2086d079ea3a9df5b3975c18ead285f94e880ca3031e8b6410710b4bba5b16ecb9aba3e541a3830861293c2bbb7de458b4f4eaed334978edf2b168d508aa77a916db1f6c9f8803ffdef1a3048b8e6bc9ae8151130d8a833d977b6dc15dca6b90b497b2d22df5de505a884c8a47dd28f5b6ee97288ba2c6a634d51d3297826283124c69e36cc49ea296cc9ce236f7db740ea857b1c971e99fdc69d4be18085e51fc642258980734afa3c0410183a3b49ba583ab2a39ba404479e8515723d12ec537c29c17801c948ce8f693ec4f30143", 16);
	static final GqGroup GROUP = new GqGroup(P, P.shiftRight(1), BigInteger.valueOf(3));
	static final ZqGroup ZQ = ZqGroup.sameOrderAs(GROUP);
	static final GqElement g = GROUP.getGenerator();
	static final Hash HASH = HashFactory.createHash();
	static final Random RANDOM = RandomFactory.createRandom();
	static final ZeroKnowledgeProof ZK = ZeroKnowledgeProofFactory.createZeroKnowledgeProof();
	static final Mixnet MIXNET = MixnetFactory.createMixnet();

	/** What each ballot seals, in this order. The fifth key makes tags. */
	static final int TOKEN = 0, SIGNATURE = 1, CHOICE = 2, LINE = 3, SLOTS = 4, TAG = 4;

	private G() {
	}

	static GqElement gq(final JsonNode n) {
		return GqElementFactory.fromValue(num(n), GROUP);
	}

	static ZqElement zq(final JsonNode n) {
		return ZqElement.create(num(n), ZQ);
	}

	static ZqElement zq(final long n) {
		return ZqElement.create(BigInteger.valueOf(n).mod(GROUP.getQ()), ZQ);
	}

	static BigInteger num(final JsonNode n) {
		final String s = n == null ? "" : n.asText();
		if (s.isEmpty() || s.length() > 1200 || !s.chars().allMatch(c -> c >= '0' && c <= '9' || c >= 'a' && c <= 'f')) {
			throw new IllegalArgumentException("not a number in lower-case hex");
		}
		return new BigInteger(s, 16);
	}

	static String hex(final GqElement x) {
		return x.getValue().toString(16);
	}

	static String hex(final ZqElement x) {
		return x.getValue().toString(16);
	}

	static ZqElement random() {
		return ZqElement.create(RANDOM.genRandomInteger(GROUP.getQ()), ZQ);
	}

	static GqElement product(final List<GqElement> xs) {
		return xs.stream().reduce(GROUP.getIdentity(), GqElement::multiply);
	}

	static List<GqElement> gqs(final JsonNode n) {
		final List<JsonNode> all = new ArrayList<>();
		n.forEach(all::add);
		return all.parallelStream().map(G::gq).toList();
	}

	static ArrayNode json(final Iterable<GqElement> xs) {
		final ArrayNode a = Http.JSON.createArrayNode();
		xs.forEach(x -> a.add(hex(x)));
		return a;
	}

	static ArrayNode jsonZ(final Iterable<ZqElement> xs) {
		final ArrayNode a = Http.JSON.createArrayNode();
		xs.forEach(x -> a.add(hex(x)));
		return a;
	}

	static GroupVector<GqElement, GqGroup> vec(final List<GqElement> xs) {
		return GroupVector.from(xs);
	}

	// ------------------------------------------------------------------ hashing

	private static Hashable[] hashables(final Object... xs) {
		final Hashable[] out = new Hashable[xs.length];
		for (int i = 0; i < xs.length; i++) {
			out[i] = xs[i] instanceof final Hashable h ? h : HashableString.from(xs[i].toString());
		}
		return out;
	}

	static byte[] hash(final Object... xs) {
		return HASH.recursiveHash(hashables(xs)).elements();
	}

	static Hashable list(final List<? extends Hashable> xs) {
		return HashableList.of(xs.toArray(Hashable[]::new));
	}

	static ZqElement hashToZq(final Object... xs) {
		return HASH.recursiveHashToZq(GROUP.getQ(), hashables(xs));
	}

	static GqElement hashToGroup(final Object... xs) {
		return GqElementFactory.fromSquareRoot(hashToZq(xs).getValue().add(BigInteger.ONE), GROUP);
	}

	// ------------------------------------------------------------------- proofs

	static ObjectNode prove(final List<GqElement> bases, final ZqElement x, final List<GqElement> ys, final String... aux) {
		final ExponentiationProof p = ZK.genExponentiationProof(vec(bases), x, vec(ys), AuxiliaryInformation.of(aux));
		return Http.JSON.createObjectNode().put("e", hex(p.get_e())).put("z", hex(p.get_z()));
	}

	static boolean verify(final List<GqElement> bases, final List<GqElement> ys, final JsonNode p, final String... aux) {
		return bases.size() == ys.size() && ZK.verifyExponentiation(vec(bases), vec(ys), new ExponentiationProof(zq(p.get("e")), zq(p.get("z"))),
				AuxiliaryInformation.of(aux));
	}

	// -------------------------------------------------------------- shared keys

	/** The weight of each holder's share for the value at zero. */
	static List<ZqElement> lagrange(final List<Integer> ids) {
		return ids.stream().map(i -> {
			BigInteger num = BigInteger.ONE;
			BigInteger den = BigInteger.ONE;
			for (final int j : ids) {
				if (j != i) {
					num = num.multiply(BigInteger.valueOf(j));
					den = den.multiply(BigInteger.valueOf((long) j - i));
				}
			}
			return ZqElement.create(num.multiply(den.modInverse(GROUP.getQ())).mod(GROUP.getQ()), ZQ);
		}).toList();
	}

	/** g to the share that a dealer with these commitments owes holder i. */
	static GqElement shareKey(final List<GqElement> commit, final int i) {
		GqElement v = GROUP.getIdentity();
		for (int k = commit.size() - 1; k >= 0; k--) {
			v = v.exponentiate(zq(i)).multiply(commit.get(k));
		}
		return v;
	}

	static void checkDeals(final List<JsonNode> deals, final int parties, final int quorum, final String label) {
		require(deals.size() == parties, label + ": wrong number of deals");
		IntStream.range(0, parties).parallel().forEach(i -> {
			final List<GqElement> c = gqs(deals.get(i).get("commit"));
			require(c.size() == quorum && verify(List.of(g), c.subList(0, 1), deals.get(i).get("proof"), "uv2/deal", label, "" + (i + 1)),
					label + ": the deal of party " + (i + 1) + " is false");
		});
	}

	static void require(final boolean ok, final String what) {
		if (!ok) {
			throw new IllegalArgumentException(what);
		}
	}

	// ------------------------------------------------------------- sealed rows

	static ElGamalMultiRecipientCiphertext ct(final JsonNode n) {
		return ElGamalMultiRecipientCiphertext.create(gq(n.get("gamma")), vec(gqs(n.get("phis"))));
	}

	static ObjectNode json(final ElGamalMultiRecipientCiphertext c) {
		final ObjectNode o = Http.JSON.createObjectNode();
		o.put("gamma", hex(c.getGamma()));
		o.set("phis", json(c.getPhis()));
		return o;
	}

	static List<ElGamalMultiRecipientCiphertext> cts(final JsonNode n) {
		final List<JsonNode> all = new ArrayList<>();
		n.forEach(all::add);
		return all.parallelStream().map(G::ct).toList();
	}

	static ArrayNode jsonRows(final Iterable<ElGamalMultiRecipientCiphertext> cs) {
		final ArrayNode a = Http.JSON.createArrayNode();
		cs.forEach(c -> a.add(json(c)));
		return a;
	}

	static ElGamalMultiRecipientPublicKey key(final List<GqElement> xs) {
		return new ElGamalMultiRecipientPublicKey(vec(xs));
	}

	private static GroupVector<ZqElement, ZqGroup> zqs(final JsonNode n) {
		final List<ZqElement> out = new ArrayList<>();
		n.forEach(x -> out.add(zq(x)));
		return GroupVector.from(out);
	}

	static ObjectNode json(final ShuffleArgument s) {
		final ObjectNode o = Http.JSON.createObjectNode();
		o.set("cA", json(s.get_c_A()));
		o.set("cB", json(s.get_c_B()));
		final SingleValueProductArgument v = s.getProductArgument().getSingleValueProductArgument();
		final ObjectNode p = o.putObject("product");
		p.put("cd", hex(v.get_c_d())).put("cLowDelta", hex(v.get_c_delta())).put("cDelta", hex(v.get_c_Delta()));
		p.set("a", jsonZ(v.get_a_tilde()));
		p.set("b", jsonZ(v.get_b_tilde()));
		p.put("r", hex(v.get_r_tilde())).put("s", hex(v.get_s_tilde()));
		final MultiExponentiationArgument x = s.getMultiExponentiationArgument();
		final ObjectNode m = o.putObject("multi");
		m.put("cA0", hex(x.getc_A_0()));
		m.set("cB", json(x.get_c_B()));
		m.set("e", jsonRows(x.get_E()));
		m.set("a", jsonZ(x.get_a()));
		m.put("r", hex(x.get_r())).put("b", hex(x.get_b())).put("s", hex(x.get_s())).put("tau", hex(x.get_tau()));
		return o;
	}

	static ShuffleArgument shuffleArgument(final JsonNode o) {
		final JsonNode p = o.get("product");
		final JsonNode m = o.get("multi");
		final SingleValueProductArgument v = new SingleValueProductArgument.Builder().with_c_d(gq(p.get("cd"))).with_c_delta(gq(p.get("cLowDelta")))
				.with_c_Delta(gq(p.get("cDelta"))).with_a_tilde(zqs(p.get("a"))).with_b_tilde(zqs(p.get("b"))).with_r_tilde(zq(p.get("r")))
				.with_s_tilde(zq(p.get("s"))).build();
		final MultiExponentiationArgument x = new MultiExponentiationArgument.Builder().with_c_A_0(gq(m.get("cA0"))).with_c_B(vec(gqs(m.get("cB"))))
				.with_E(GroupVector.from(cts(m.get("e")))).with_a(zqs(m.get("a"))).with_r(zq(m.get("r"))).with_b(zq(m.get("b"))).with_s(zq(m.get("s")))
				.with_tau(zq(m.get("tau"))).build();
		return new ShuffleArgument.Builder().with_c_A(vec(gqs(o.get("cA")))).with_c_B(vec(gqs(o.get("cB")))).with_productArgument(new ProductArgument(v))
				.with_multiExponentiationArgument(x).build();
	}

	/** The smallest n primes above 3 in the group. Choice i is sealed as the i-th of them. */
	static List<GqElement> choicePrimes(final int n) {
		final List<GqElement> out = new ArrayList<>();
		for (BigInteger x = BigInteger.valueOf(5); out.size() < n; x = x.nextProbablePrime()) {
			if (GROUP.isGroupMember(x)) {
				out.add(GqElementFactory.fromValue(x, GROUP));
			}
		}
		return out;
	}
}
