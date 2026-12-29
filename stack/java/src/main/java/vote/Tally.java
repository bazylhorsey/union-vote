package vote;

import static vote.G.require;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpServer;

/**
 * Runs the setup and the count by asking each party for its step. It holds no secret and is trusted with nothing: every party checks the record itself
 * before it acts, and anyone can check the result.
 */
final class Tally {
	private final String board = Http.env("BOARD", "");
	private final String[] auditors = Http.env("AUDITORS", "").split(",");
	private final String[] holders = Http.env("HOLDERS", "").split(",");
	private final String[] mixers = Http.env("MIXERS", "").split(",");
	private final Path open = Path.of(Http.env("PUBLIC", "/public"));

	static void run() throws Exception {
		final Tally t = new Tally();
		final HttpServer s = Http.server();
		Http.on(s, "/setup", t::setup);
		Http.on(s, "/count", _ -> t.count());
		s.start();
		System.out.println("the tally office is ready");
	}

	private void post(final String type, final String q, final JsonNode body) throws Exception {
		final ObjectNode e = Http.JSON.createObjectNode().put("type", type).put("q", q);
		e.set("body", body);
		Http.post(board + "/entries", e);
	}

	private interface Ask {
		JsonNode ask(int i) throws Exception;
	}

	/** Asks many parties at once. A party that fails leaves null. */
	private static List<JsonNode> all(final int n, final Ask f) throws Exception {
		try (ExecutorService x = Executors.newVirtualThreadPerTaskExecutor()) {
			final List<Future<JsonNode>> fs = new ArrayList<>();
			for (int i = 0; i < n; i++) {
				final int k = i;
				fs.add(x.submit(() -> {
					try {
						return f.ask(k);
					} catch (final Exception e) {
						System.err.println(e.getMessage());
						return null;
					}
				}));
			}
			final List<JsonNode> out = new ArrayList<>();
			for (final Future<JsonNode> r : fs) {
				out.add(r.get());
			}
			return out;
		}
	}

	private static List<JsonNode> everyone(final String who, final int n, final Ask f) throws Exception {
		final List<JsonNode> out = all(n, f);
		require(!out.contains(null), "the setup needs all " + who);
		return out;
	}

	private synchronized JsonNode setup(final JsonNode def) throws Exception {
		final long start = System.nanoTime();
		final ObjectNode cfg = def.deepCopy();
		cfg.put("seed", G.SEED).put("p", G.P.toString(16)).put("holders", holders.length).put("holderQuorum", 7).put("mixers", mixers.length);
		cfg.put("roll", Sig.hex(Sig.sha256(Files.readAllBytes(open.resolve("roll.json")))));
		cfg.put("log", Http.retry("log", () -> Http.get(Http.env("LOG", "") + "/info")).get("key").asText());
		final ArrayNode as = cfg.putArray("auditors");
		for (final String a : auditors) {
			final ObjectNode i = (ObjectNode) Http.retry(a, () -> Http.get(a + "/info"));
			i.remove("index");
			as.add(i);
		}
		final ArrayNode hs = cfg.putArray("holderKeys");
		for (final String h : holders) {
			hs.add(Http.retry(h, () -> Http.get(h + "/info")).get("key"));
		}
		final ArrayNode ms = cfg.putArray("mixerKeys");
		for (final String m : mixers) {
			ms.add(Http.retry(m, () -> Http.get(m + "/info")).get("key"));
		}
		post("config", "", cfg);

		System.out.println("the five auditors make the token keys together");
		final ArrayNode qs = Http.JSON.createArrayNode();
		cfg.get("questions").forEach(q -> qs.add(q.get("id").asText()));
		everyone("auditors", auditors.length, i -> Http.post(auditors[i] + "/keys", qs));
		System.out.println("the twelve key-holders make the vote key together");
		final ObjectNode ask = Http.JSON.createObjectNode().put("quorum", 7);
		ask.set("keys", hs);
		final List<JsonNode> deals = everyone("key-holders", holders.length, i -> Http.post(holders[i] + "/deal", ask));
		final ObjectNode acc = Http.JSON.createObjectNode();
		acc.set("keys", hs);
		deals.forEach(acc.putArray("deals")::add);
		everyone("key-holders", holders.length, i -> Http.post(holders[i] + "/accept", acc));
		final ObjectNode hk = Http.JSON.createObjectNode();
		final ArrayNode slots = hk.putArray("slots");
		for (int k = 0; k <= G.SLOTS; k++) {
			final ArrayNode s = slots.addArray();
			for (final JsonNode d : deals) {
				s.add(Http.JSON.readTree(d.get("payload").asText()).get("slots").get(k));
			}
		}
		post("holder-keys", "", hk);

		final List<JsonNode> keys = new ArrayList<>();
		for (final String a : auditors) {
			keys.add(Http.retry(a + " keys", () -> {
				final JsonNode k = Http.get(a + "/keys");
				require(k.get("ready").asBoolean() && !k.path("codes").isEmpty(), "not ready " + k.path("error").asText(""));
				return k;
			}));
		}
		final ObjectNode tk = Http.JSON.createObjectNode();
		final ObjectNode token = tk.putObject("token");
		for (final JsonNode q : qs) {
			final ObjectNode t = token.putObject(q.asText());
			t.set("n", keys.getFirst().get("token").get(q.asText()));
			signatures(keys, q.asText(), t.putArray("sigs"));
		}
		final ObjectNode codes = tk.putObject("codes");
		codes.set("deals", keys.getFirst().get("codes"));
		signatures(keys, "codes", codes.putArray("sigs"));
		post("token-keys", "", tk);

		System.out.println("the print office makes the cards");
		final ObjectNode pr = Http.JSON.createObjectNode();
		pr.set("config", cfg);
		pr.set("codes", codes.get("deals"));
		JsonNode cards = null;
		for (int i = 0; cards == null; i++) {
			try {
				cards = Http.post(Http.env("PRINTER", "") + "/print", pr);
			} catch (final java.io.IOException e) {
				if (i == 5 || !e.getMessage().contains("same code")) {
					throw e;
				}
			}
		}
		post("cards", "", cards);
		System.out.printf("setup done in %d s%n", (System.nanoTime() - start) / 1_000_000_000);
		return Http.JSON.getNodeFactory().textNode("ok");
	}

	private static void signatures(final List<JsonNode> keys, final String what, final ArrayNode out) {
		for (int i = 0; i < keys.size(); i++) {
			out.addObject().put("by", i + 1).set("sig", keys.get(i).get("sigs").get(what));
		}
	}

	// ---------------------------------------------------------------- the count

	private synchronized JsonNode count() throws Exception {
		final long start = System.nanoTime();
		final Count c = new Count(System.out::println);
		c.refresh(board);
		require(c.phase.equals("closed"), "the vote is not closed");
		if (c.questions.values().iterator().next().next.equals("reveal")) {
			reveal(c);
			c.refresh(board);
		}
		for (final Count.Question q : c.questions.values()) {
			while (!q.next.equals("done")) {
				final String step = q.next;
				final ObjectNode ask = Http.JSON.createObjectNode().put("q", q.id).put("step", step);
				if (step.startsWith("mix/")) {
					post("mix", q.id, Http.post(mixers[Integer.parseInt(step.substring(6)) - 1] + "/mix", ask));
				} else {
					post("open-part", q.id, parts(c, q, ask));
				}
				c.refresh(board);
			}
		}
		final ObjectNode r = c.compute();
		post("result", "", r);
		c.refresh(board);
		notice(c, r);
		System.out.printf("count done in %d s%n", (System.nanoTime() - start) / 1_000_000_000);
		return r;
	}

	/** Any seven key-holders will do. If some are lost, others take their place. */
	private JsonNode parts(final Count c, final Count.Question q, final ObjectNode ask) throws Exception {
		final Map<Integer, JsonNode> good = new HashMap<>();
		int next = 0;
		while (good.size() < c.quorum) {
			final int from = next;
			final int n = Math.min(c.quorum - good.size(), holders.length - from);
			require(n > 0, "only " + good.size() + " key-holders answered, and the count needs " + c.quorum);
			next += n;
			final List<JsonNode> got = all(n, i -> Http.post(holders[from + i] + "/part", ask));
			for (int i = 0; i < n; i++) {
				final int h = from + i + 1;
				final JsonNode p = got.get(i);
				final List<Count.Job> jobs = c.jobs(q);
				boolean ok = p != null;
				for (int k = 0; ok && k < jobs.size(); k++) {
					ok = c.checkPart(q, jobs.get(k), h, p.get("jobs").get(k));
				}
				if (ok) {
					good.put(h, p);
				} else {
					System.out.println("key-holder " + h + " can't help, asking another");
				}
			}
		}
		final ObjectNode out = Http.JSON.createObjectNode();
		out.set("step", ask.get("step"));
		final ArrayNode parts = out.putArray("parts");
		good.keySet().stream().sorted().forEach(h -> parts.add(good.get(h)));
		return out;
	}

	private void reveal(final Count c) throws Exception {
		final Map<Integer, JsonNode> ts = new java.util.TreeMap<>();
		for (final JsonNode l : all(auditors.length, i -> Http.post(auditors[i] + "/test/reveal", Http.JSON.createObjectNode()))) {
			if (l != null) {
				l.forEach(t -> ts.put(t.get("index").asInt(), t));
			}
		}
		require(ts.size() == c.commits.size(), "the auditors showed " + ts.size() + " of " + c.commits.size() + " test cards. An auditor who is away must come back first");
		final ArrayNode list = Http.JSON.createArrayNode();
		ts.values().forEach(list::add);
		final ObjectNode out = Http.JSON.createObjectNode().put("payload", list.toString());
		final ArrayNode sigs = out.putArray("sigs");
		final List<JsonNode> ss = all(auditors.length, i -> Http.post(auditors[i] + "/test/sign", out.get("payload")));
		for (int i = 0; i < ss.size(); i++) {
			if (ss.get(i) != null) {
				sigs.addObject().put("by", i + 1).set("sig", ss.get(i));
			}
		}
		post("reveal", "", out);
	}

	/** If the test votes show enough tampering to change the result, print what the paper vote needs. */
	private void notice(final Count c, final ObjectNode r) throws Exception {
		final StringBuilder b = new StringBuilder();
		for (final JsonNode q : c.cfg.get("questions")) {
			if (r.get(q.get("id").asText()).get("paperRerun").asBoolean()) {
				b.append("<section><h1>Paper ballot</h1><p>This question is voted on again, on paper, by ").append(LocalDate.now().plusDays(30))
						.append(". Mark one box.</p><h2>").append(Printer.esc(q.get("text").asText())).append("</h2>");
				q.get("options").forEach(o -> b.append("<p>&#9744; ").append(Printer.esc(o.asText())).append("</p>"));
				b.append("</section>");
			}
		}
		final Path f = open.resolve("paper-rerun.html");
		Files.deleteIfExists(f);
		if (!b.isEmpty()) {
			Files.writeString(f, "<!doctype html><meta charset=\"utf-8\"><title>Paper rerun</title><style>body{font:18px system-ui;margin:3rem}section{break-after:page}</style>" + b);
			System.out.println("PAPER RERUN: ballots are in public/paper-rerun.html");
		}
	}
}
