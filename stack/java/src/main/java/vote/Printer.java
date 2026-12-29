package vote;

import static vote.G.require;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.IntStream;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpServer;

import ch.post.it.evoting.cryptoprimitives.collection.ImmutableByteArray;
import ch.post.it.evoting.cryptoprimitives.hashing.Argon2;
import ch.post.it.evoting.cryptoprimitives.hashing.Argon2Factory;
import ch.post.it.evoting.cryptoprimitives.hashing.Argon2Profile;
import ch.post.it.evoting.cryptoprimitives.math.GqElement;
import ch.post.it.evoting.cryptoprimitives.math.ZqElement;

/**
 * The print office. It makes the paper cards with the auditors' help and keeps nothing. No card carries a name, and the envelopes are handed out in
 * random order, so it never learns who gets which.
 */
final class Printer {
	private static final String LETTERS = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // no I, O, 0 or 1
	private static final Argon2 ARGON = Argon2Factory.createArgon2(Argon2Profile.LESS_MEMORY);
	private static final SecureRandom RND = new SecureRandom();

	private record Line(String card, String q, int line, String key, ZqElement k, GqElement pub, List<GqElement> p) {
	}

	static void run() throws Exception {
		final HttpServer s = Http.server();
		Http.on(s, "/print", in -> new Printer().print(in));
		s.start();
		System.out.println("the print office is ready");
	}

	/** The secret behind one card line, from the cast key printed on it. The phone does the same. */
	static ZqElement lineSecret(final String election, final String card, final String q, final int line, final String key) {
		final byte[] salt = Arrays.copyOf(G.hash("uv2/salt", election, card, q, "" + line), 16);
		final ImmutableByteArray slow = ARGON.getArgon2id(new ImmutableByteArray(key.replace("-", "").getBytes(StandardCharsets.UTF_8)),
				new ImmutableByteArray(salt));
		return G.hashToZq("uv2/cast", election, card, q, "" + line, slow);
	}

	static GqElement codeBase(final String q, final String card, final int line, final GqElement p) {
		return G.hashToGroup("uv2/code", q, card, "" + line, p);
	}

	static String code(final GqElement c) {
		final byte[] h = G.hash("uv2/digits", c);
		return "%04d".formatted(((h[0] & 255L) << 24 | (h[1] & 255) << 16 | (h[2] & 255) << 8 | h[3] & 255) % 10000);
	}

	private static String castKey() {
		final StringBuilder b = new StringBuilder();
		for (int i = 0; i < 12; i++) {
			b.append(i > 0 && i % 4 == 0 ? "-" : "").append(LETTERS.charAt(RND.nextInt(LETTERS.length())));
		}
		return b.toString();
	}

	private JsonNode print(final JsonNode in) throws Exception {
		final JsonNode cfg = in.get("config");
		final String election = cfg.get("election").asText();
		final String[] auditors = Http.env("AUDITORS", "").split(",");
		final Set<String> ids = new HashSet<>();
		while (ids.size() < cfg.get("members").asInt()) {
			ids.add("%08d".formatted(RND.nextInt(100_000_000)));
		}
		record Slot(String card, JsonNode q, int line) {
		}
		final List<Slot> slots = new ArrayList<>();
		ids.stream().sorted().forEach(id -> cfg.get("questions").forEach(q -> IntStream.rangeClosed(1, cfg.get("lines").asInt()).forEach(l -> slots.add(new Slot(id, q, l)))));
		final List<Line> lines = slots.parallelStream().map(s -> {
			final String q = s.q.get("id").asText();
			final String key = castKey();
			final ZqElement k = lineSecret(election, s.card, q, s.line, key);
			return new Line(s.card, q, s.line, key, k, G.g.exponentiate(k),
					G.choicePrimes(s.q.get("options").size()).stream().map(m -> m.exponentiate(k)).toList());
		}).toList();
		final List<GqElement> bases = lines.parallelStream().flatMap(l -> l.p.stream().map(p -> codeBase(l.q, l.card, l.line, p))).toList();
		final List<GqElement> codes = raise(auditors, in.get("codes"), bases);

		// The auditors get the public half of each line, with the choices hidden and sorted.
		final ArrayNode table = Http.JSON.createArrayNode();
		for (final Line l : lines) {
			final ObjectNode o = table.addObject().put("card", l.card).put("q", l.q).put("line", l.line).put("k", G.hex(l.pub));
			final ArrayNode allow = o.putArray("allow");
			l.p.stream().map(p -> Sig.hex(G.hash("uv2/allow", l.q, l.card, "" + l.line, p))).sorted().forEach(allow::add);
		}
		final StringBuilder text = new StringBuilder();
		for (final JsonNode o : table) {
			final List<String> allow = new ArrayList<>();
			o.get("allow").forEach(a -> allow.add(a.asText()));
			text.append(String.join("|", o.get("card").asText(), o.get("q").asText(), o.get("line").asText(), o.get("k").asText(), String.join(",", allow)))
					.append("\n");
		}
		final ObjectNode out = Http.JSON.createObjectNode().put("table", Sig.hex(Sig.sha256(text.toString().getBytes(StandardCharsets.UTF_8))));
		final ArrayNode sigs = out.putArray("sigs");
		for (int i = 0; i < auditors.length; i++) {
			sigs.addObject().put("by", i + 1).put("sig", Http.post(auditors[i] + "/cards", table).asText());
		}
		mail(cfg, lines, codes);
		return out;
	}

	/** Three auditors raise the bases to their shares of the code key. */
	private static List<GqElement> raise(final String[] auditors, final JsonNode deals, final List<GqElement> bases) throws Exception {
		final List<Integer> ids = List.of(1, 2, 3);
		final List<ZqElement> w = G.lagrange(ids);
		final List<List<GqElement>> commits = Count.list(deals).stream().map(d -> G.gqs(d.get("commit"))).toList();
		final List<GqElement> in = new ArrayList<>(List.of(G.g));
		in.addAll(bases);
		final List<List<GqElement>> parts = new ArrayList<>();
		for (final int i : ids) {
			final JsonNode r = Http.post(auditors[i - 1] + "/print", G.json(bases));
			final List<GqElement> ys = new ArrayList<>(List.of(G.product(commits.stream().map(c -> G.shareKey(c, i)).toList())));
			ys.addAll(G.gqs(r.get("out")));
			require(G.verify(in, ys, r.get("proof"), "uv2/code", "" + i), "auditor " + i + " gave a false part of the codes");
			parts.add(ys);
		}
		return IntStream.range(0, bases.size()).parallel()
				.mapToObj(n -> G.product(IntStream.range(0, 3).mapToObj(a -> parts.get(a).get(n + 1).exponentiate(w.get(a))).toList())).toList();
	}

	private static void mail(final JsonNode cfg, final List<Line> lines, final List<GqElement> codes) throws Exception {
		final Path dir = Path.of(Http.env("MAIL", "/mail"));
		final StringBuilder html = new StringBuilder("""
				<!doctype html><meta charset="utf-8"><title>Voting cards</title><style>body{font:15px system-ui;margin:2rem}section{break-after:page;max-width:46rem}
				table{border-collapse:collapse;margin:.5rem 0 1.5rem}td,th{border:1px solid #999;padding:.35rem .7rem;text-align:left}code{font-size:1.1em}</style>
				""");
		final ObjectNode cards = Http.JSON.createObjectNode();
		int at = 0;
		for (final Line l : lines) {
			final ObjectNode card = cards.has(l.card) ? (ObjectNode) cards.get(l.card) : cards.putObject(l.card).put("card", l.card);
			final ObjectNode qs = card.has("questions") ? (ObjectNode) card.get("questions") : card.putObject("questions");
			final ArrayNode q = qs.has(l.q) ? (ArrayNode) qs.get(l.q) : qs.putArray(l.q);
			final ArrayNode c = q.addObject().put("line", l.line).put("key", l.key).putArray("codes");
			final Set<String> different = new HashSet<>();
			for (int i = 0; i < l.p.size(); i++) {
				final String s = code(codes.get(at++));
				different.add(s);
				c.add(s);
			}
			if (different.size() < l.p.size()) {
				// Rare with four digits. The setup prints again, with new keys.
				throw new IllegalStateException("two choices got the same code");
			}
		}
		for (final JsonNode card : cards) {
			final String id = card.get("card").asText();
			html.append("<section><h1>Voting card ").append(id).append("</h1><p>Use one line for each vote, from the top. Type its cast key. The app must then show the code printed for your choice. If it shows another, call the union office.</p>");
			for (final JsonNode q : cfg.get("questions")) {
				html.append("<h2>").append(esc(q.get("text").asText())).append("</h2><table><tr><th>Line<th>Cast key");
				q.get("options").forEach(o -> html.append("<th>").append(esc(o.asText())));
				for (final JsonNode l : card.get("questions").get(q.get("id").asText())) {
					html.append("<tr><td>").append(l.get("line").asInt()).append("<td><code>").append(l.get("key").asText()).append("</code>");
					l.get("codes").forEach(c -> html.append("<td><code>").append(c.asText()).append("</code>"));
				}
				html.append("</table>");
			}
			html.append("</section>");
		}
		Files.writeString(dir.resolve("cards.json"), cards.toString());
		Files.writeString(dir.resolve("cards.html"), html.toString());
	}

	static String esc(final String s) {
		return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
	}
}
