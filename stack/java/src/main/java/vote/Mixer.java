package vote;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.List;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpServer;

import ch.post.it.evoting.cryptoprimitives.elgamal.ElGamalMultiRecipientCiphertext;
import ch.post.it.evoting.cryptoprimitives.math.GroupVector;
import ch.post.it.evoting.cryptoprimitives.mixnet.VerifiableShuffle;

/** One of three mixers. It seals the rows anew in a secret order and proves it changed nothing. One honest mixer hides who cast what. */
final class Mixer {
	private Count count = new Count(_ -> {
	});

	static void run() throws Exception {
		final Mixer m = new Mixer();
		final String board = Http.env("BOARD", "");
		final Path file = Path.of(Http.env("DATA", "/data"), "seed");
		if (!Files.exists(file)) {
			final byte[] b = new byte[32];
			new SecureRandom().nextBytes(b);
			Files.write(file, b);
		}
		final byte[] seed = Files.readAllBytes(file);
		final HttpServer s = Http.server();
		Http.on(s, "/info", _ -> Http.JSON.createObjectNode().put("key", Sig.b64(Sig.edPublic(seed))));
		Http.on(s, "/mix", in -> m.mix(board, seed, in));
		s.start();
		System.out.println("mixer " + Http.env("MIXER", "?") + " is ready");
	}

	private synchronized JsonNode mix(final String board, final byte[] seed, final JsonNode in) throws Exception {
		try {
			count.refresh(board);
		} catch (final IllegalArgumentException e) {
			count = new Count(_ -> {
			});
			throw new SecurityException("the record is not in order: " + e.getMessage());
		}
		final Count.Question q = count.questions.get(in.get("q").asText());
		final String step = in.get("step").asText();
		if (q == null || !q.next.equals(step) || !step.startsWith("mix/") || !step.endsWith("/" + Http.env("MIXER", ""))) {
			throw new SecurityException("the record does not call for this step");
		}
		final VerifiableShuffle v = G.MIXNET.genVerifiableShuffle(GroupVector.from(q.rows), G.key(count.mixKey(q)));
		final List<ElGamalMultiRecipientCiphertext> rows = v.shuffledCiphertexts().stream().toList();
		final ObjectNode out = Http.JSON.createObjectNode().put("step", step);
		out.set("rows", G.jsonRows(rows));
		out.set("proof", G.json(v.shuffleArgument()));
		return out.put("sig", Sig.sign(Sig.edKey(seed), Sig.message("mix", count.election, Sig.hex(Count.rowsHash(q.id, step, rows)))));
	}
}
