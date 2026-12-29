package vote;

import static vote.G.require;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.IntStream;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpServer;

import ch.post.it.evoting.cryptoprimitives.math.GqElement;
import ch.post.it.evoting.cryptoprimitives.math.ZqElement;

/**
 * One of twelve key-holders. Together they make the vote key, and any seven can use it. A holder reads the public record itself and helps only with
 * the step the record calls for, so nobody can have a single ballot opened.
 */
final class Holder {
	private final int me = Integer.parseInt(Http.env("HOLDER", "1"));
	private final Path file = Path.of(Http.env("DATA", "/data"), "shares.json");
	private final String board = Http.env("BOARD", "");
	private final Hsm hsm;
	private Count count = new Count(_ -> {
	});

	private Holder() throws Exception {
		hsm = new Hsm(Http.env("PKCS11_LIB", "/usr/lib/softhsm/libsofthsm2.so"), Http.env("HSM_PIN", ""));
	}

	static void run() throws Exception {
		final Holder h = new Holder();
		final HttpServer s = Http.server();
		Http.on(s, "/info", _ -> Http.JSON.createObjectNode().put("key", Sig.b64(h.hsm.pub.getEncoded())));
		Http.on(s, "/deal", h::deal);
		Http.on(s, "/accept", h::accept);
		Http.on(s, "/part", h::part);
		s.start();
		System.out.println("key-holder " + h.me + " is ready");
	}

	private static byte[] label(final int from, final int to, final String group) {
		return ("uv2/share\n" + from + "\n" + to + "\n" + group).getBytes(StandardCharsets.UTF_8);
	}

	/** Names the set of holders, so shares for one group can't be replayed in another. */
	private static String group(final JsonNode keys) {
		return Sig.hex(Sig.sha256(keys.toString().getBytes(StandardCharsets.UTF_8)));
	}

	/** Step one: this holder's random part of each key, with a sealed share for every other holder. */
	private synchronized JsonNode deal(final JsonNode in) throws Exception {
		require(!Files.exists(file), "this holder already has its shares");
		final JsonNode keys = in.get("keys");
		final int quorum = in.get("quorum").asInt();
		require(keys.size() >= me && Sig.b64(hsm.pub.getEncoded()).equals(keys.get(me - 1).asText()), "my key is not in the list");
		require(quorum > keys.size() / 2, "too few holders would be needed");
		final List<List<ZqElement>> polys = new ArrayList<>();
		final ObjectNode out = Http.JSON.createObjectNode().put("from", me).put("group", group(keys)).put("quorum", quorum);
		final ArrayNode slots = out.putArray("slots");
		for (int k = 0; k <= G.SLOTS; k++) {
			final List<ZqElement> c = IntStream.range(0, quorum).mapToObj(_ -> G.random()).toList();
			final List<GqElement> pub = c.parallelStream().map(G.g::exponentiate).toList();
			final ObjectNode d = slots.addObject();
			d.set("commit", G.json(pub));
			d.set("proof", G.prove(List.of(G.g), c.getFirst(), pub.subList(0, 1), "uv2/deal", Count.label(k), "" + me));
			polys.add(c);
		}
		final ArrayNode sealed = out.putArray("sealed");
		for (int j = 1; j <= keys.size(); j++) {
			final ZqElement x = G.zq(j);
			final ArrayNode mine = Http.JSON.createArrayNode();
			for (final List<ZqElement> c : polys) {
				ZqElement v = G.zq(0);
				for (int i = quorum - 1; i >= 0; i--) {
					v = v.multiply(x).add(c.get(i));
				}
				mine.add(G.hex(v));
			}
			sealed.add(Sig.b64(Hsm.seal((RSAPublicKey) Hsm.publicKey(Sig.unb64(keys.get(j - 1).asText())), mine.toString().getBytes(StandardCharsets.UTF_8),
					label(me, j, group(keys)))));
		}
		final String payload = out.toString();
		return Http.JSON.createObjectNode().put("payload", payload).put("sig", Sig.b64(hsm.sign(payload.getBytes(StandardCharsets.UTF_8))));
	}

	/** Step two: check every share that arrived. They stay sealed to the security module on disk. */
	private synchronized JsonNode accept(final JsonNode in) throws Exception {
		require(!Files.exists(file), "this holder already has its shares");
		final JsonNode keys = in.get("keys");
		final JsonNode deals = in.get("deals");
		require(deals.size() == keys.size(), "a deal is missing");
		final ObjectNode save = Http.JSON.createObjectNode();
		save.set("keys", keys);
		final ArrayNode mine = save.putArray("sealed");
		for (int i = 1; i <= deals.size(); i++) {
			final String payload = deals.get(i - 1).get("payload").asText();
			require(Hsm.verify(Hsm.publicKey(Sig.unb64(keys.get(i - 1).asText())), payload.getBytes(StandardCharsets.UTF_8),
					Sig.unb64(deals.get(i - 1).get("sig").asText())), "holder " + i + " did not sign its deal");
			final JsonNode d = Http.JSON.readTree(payload);
			require(d.get("from").asInt() == i && d.get("group").asText().equals(group(keys)), "holder " + i + " made its deal for another group");
			final String sealed = d.get("sealed").get(me - 1).asText();
			final JsonNode shares = openShares(sealed, i, keys);
			for (int k = 0; k <= G.SLOTS; k++) {
				final List<GqElement> c = G.gqs(d.get("slots").get(k).get("commit"));
				require(c.size() == d.get("quorum").asInt() && G.g.exponentiate(G.zq(shares.get(k))).equals(G.shareKey(c, me)),
						"holder " + i + " sent a false share");
			}
			mine.add(sealed);
		}
		final Path tmp = file.resolveSibling("shares.tmp");
		Files.writeString(tmp, save.toString());
		Files.move(tmp, file, StandardCopyOption.ATOMIC_MOVE);
		return Http.JSON.getNodeFactory().textNode("ok");
	}

	private JsonNode openShares(final String sealed, final int from, final JsonNode keys) throws Exception {
		return Http.JSON.readTree(hsm.open(Sig.unb64(sealed), label(from, me, group(keys))));
	}

	/** The holder's share of one key. It is in memory only while a step runs. */
	private ZqElement share(final int key) throws Exception {
		final JsonNode saved = Http.JSON.readTree(Files.readString(file));
		require(saved.get("keys").equals(count.cfg.get("holderKeys")), "the record names other key-holders");
		ZqElement s = ZqElement.create(BigInteger.ZERO, G.ZQ);
		for (int i = 1; i <= saved.get("sealed").size(); i++) {
			s = s.add(G.zq(openShares(saved.get("sealed").get(i - 1).asText(), i, saved.get("keys")).get(key)));
		}
		require(G.g.exponentiate(s).equals(count.shares[key][me - 1]), "my share does not fit the key on the record");
		return s;
	}

	private synchronized JsonNode part(final JsonNode in) throws Exception {
		try {
			count.refresh(board);
		} catch (final IllegalArgumentException e) {
			count = new Count(_ -> { // start over next time, from the first entry
			});
			throw new SecurityException("the record is not in order: " + e.getMessage());
		}
		final Count.Question q = count.questions.get(in.get("q").asText());
		if (!count.phase.equals("closed") || q == null || !q.next.equals(in.get("step").asText())) {
			throw new SecurityException("the record does not call for this step");
		}
		final ObjectNode out = Http.JSON.createObjectNode().put("holder", me);
		final ArrayNode jobs = out.putArray("jobs");
		for (final Count.Job j : count.jobs(q)) {
			final ZqElement x = share(j.key());
			final List<GqElement> bases = new ArrayList<>(List.of(G.g));
			bases.addAll(j.bases());
			final List<GqElement> ys = bases.parallelStream().map(b -> b.exponentiate(x)).toList();
			final ObjectNode o = jobs.addObject();
			o.set("out", G.json(ys.subList(1, ys.size())));
			o.set("proof", G.prove(bases, x, ys, count.aux(q, j.key(), me)));
		}
		return out;
	}
}
