package vote;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.IntStream;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.node.ObjectNode;

import ch.post.it.evoting.cryptoprimitives.elgamal.ElGamalFactory;
import ch.post.it.evoting.cryptoprimitives.elgamal.ElGamalMultiRecipientCiphertext;
import ch.post.it.evoting.cryptoprimitives.elgamal.ElGamalMultiRecipientMessage;
import ch.post.it.evoting.cryptoprimitives.math.GqElement;
import ch.post.it.evoting.cryptoprimitives.math.GroupVector;
import ch.post.it.evoting.cryptoprimitives.math.ZqElement;

class VectorsTest {
	/** Writes what Swiss Post's library computes, for the Go code to check against. */
	@Test
	void writeVectorsForGo() throws Exception {
		final ObjectNode o = Http.JSON.createObjectNode();
		o.put("hash", Sig.hex(G.hash("a", new ch.post.it.evoting.cryptoprimitives.collection.ImmutableByteArray(new byte[] { 1, 0 }), G.vec(List.of(G.g, G.g)), "é")));
		o.put("toGroup", G.hex(G.hashToGroup("uv2", G.g, "x")));
		final ZqElement x = G.random();
		final List<GqElement> bases = List.of(G.g, G.hashToGroup("b"));
		final List<GqElement> ys = bases.stream().map(b -> b.exponentiate(x)).toList();
		o.set("bases", G.json(bases));
		o.set("ys", G.json(ys));
		o.set("proof", G.prove(bases, x, ys, "one", "two"));
		final var kp = ElGamalFactory.createElGamal().genKeyPair(G.GROUP, 3, G.RANDOM);
		final List<ElGamalMultiRecipientCiphertext> in = IntStream.range(0, 4).mapToObj(i -> ElGamalFactory.createElGamal()
				.getCiphertext(new ElGamalMultiRecipientMessage(G.vec(List.of(G.hashToGroup("" + i), G.g, G.g))), G.random(), kp.getPublicKey())).toList();
		final var v = G.MIXNET.genVerifiableShuffle(GroupVector.from(in), kp.getPublicKey());
		o.set("pk", G.json(kp.getPublicKey().stream().toList()));
		o.set("in", G.jsonRows(in));
		o.set("out", G.jsonRows(v.shuffledCiphertexts()));
		o.set("shuffle", G.json(v.shuffleArgument()));
		assertTrue(G.MIXNET.verifyShuffle(GroupVector.from(in), v.shuffledCiphertexts(), G.shuffleArgument(o.get("shuffle")), kp.getPublicKey()).isVerified());
		final Path dir = Path.of("../go/internal/group/testdata");
		if (Boolean.getBoolean("vectors")) {
			Files.createDirectories(dir);
			Files.writeString(dir.resolve("swisspost.json"), o.toString());
		}
	}

	@Test
	void anySevenOfTwelve() {
		final List<ZqElement> poly = IntStream.range(0, 7).mapToObj(_ -> G.random()).toList();
		final List<Integer> ids = List.of(2, 3, 5, 7, 8, 11, 12);
		final List<ZqElement> w = G.lagrange(ids);
		final List<GqElement> parts = new ArrayList<>();
		for (int a = 0; a < 7; a++) {
			ZqElement s = G.zq(0);
			for (int k = 6; k >= 0; k--) {
				s = s.multiply(G.zq(ids.get(a))).add(poly.get(k));
			}
			assertEquals(G.g.exponentiate(s), G.shareKey(poly.stream().map(G.g::exponentiate).toList(), ids.get(a)));
			parts.add(G.g.exponentiate(s).exponentiate(w.get(a)));
		}
		assertEquals(G.g.exponentiate(poly.getFirst()), G.product(parts));
		assertFalse(G.g.exponentiate(poly.getFirst()).equals(G.product(parts.subList(0, 6))));
	}

	@Test
	void merkleRootMatchesRfc6962() {
		// The empty tree and the first test leaf of Certificate Transparency.
		assertEquals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", Sig.hex(Count.root(List.of())));
		assertEquals("6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d", Sig.hex(Count.root(List.of(Sig.sha256(new byte[] { 0 })))));
	}

	@Test
	void groupIsSafe() {
		assertTrue(G.P.isProbablePrime(20) && G.P.shiftRight(1).isProbablePrime(20));
		assertEquals(3072, G.P.bitLength());
		assertEquals(BigInteger.valueOf(3), G.g.getValue());
	}
}
