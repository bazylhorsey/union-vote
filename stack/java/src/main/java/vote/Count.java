package vote;

import static vote.G.require;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Consumer;
import java.util.stream.IntStream;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import ch.post.it.evoting.cryptoprimitives.elgamal.ElGamalMultiRecipientCiphertext;
import ch.post.it.evoting.cryptoprimitives.math.GqElement;
import ch.post.it.evoting.cryptoprimitives.math.GroupVector;
import ch.post.it.evoting.cryptoprimitives.math.ZqElement;

/**
 * Follows the public record from the first entry and checks every step. The key-holders and mixers run this before they act, so the party that
 * coordinates the count can't make them open anything the rules don't allow. The Java checker is the same code run to the end.
 */
final class Count {
	/** What the key-holders must compute next: all bases raised to their share of one key. */
	record Job(int key, List<GqElement> bases) {
	}

	/** One question on its way through the count. */
	static final class Question {
		final String id;
		final int options;
		final BigInteger tokenKey;
		final LinkedHashMap<String, ElGamalMultiRecipientCiphertext> ballots = new LinkedHashMap<>();
		final Map<String, Integer> at = new LinkedHashMap<>();
		int draws;
		String next = "reveal";
		int[] slots;
		List<ElGamalMultiRecipientCiphertext> rows;
		List<TestBallot> tests = new ArrayList<>();
		List<GqElement> tagGamma;
		List<GqElement> tagPhi;
		int repeats;
		int refused;
		int wrongTests;
		int spoiled;
		int[] votes;

		Question(final String id, final int options, final BigInteger tokenKey) {
			this.id = id;
			this.options = options;
			this.tokenKey = tokenKey;
		}
	}

	record TestBallot(String ballot, int choice) {
	}

	final List<String> lines = new ArrayList<>();
	final List<byte[]> leaves = new ArrayList<>();
	final Map<String, Question> questions = new TreeMap<>();
	JsonNode cfg;
	String election;
	int holders;
	int quorum;
	List<GqElement> keys;
	/** shares[key][holder - 1] = g to that holder's share. */
	GqElement[][] shares;
	List<String> commits = new ArrayList<>();
	String phase = "setup";
	int openedAt;
	int days;
	ObjectNode result;
	private final Consumer<String> say;

	Count(final Consumer<String> say) {
		this.say = say;
	}

	// --------------------------------------------------------------- the record

	/** Reads the newest record and checks what was added since the last time. */
	Count refresh(final JsonNode rec) {
		final int had = lines.size();
		final JsonNode es = rec.get("entries");
		require(rec.get("from").asInt() == had, "asked for another part of the record");
		es.forEach(e -> leaves.add(Sig.sha256(new byte[] { 0 }, e.asText().getBytes(StandardCharsets.UTF_8))));
		final String logKey;
		final List<String> witnesses = new ArrayList<>();
		try {
			final JsonNode c = cfg != null ? cfg : body(rec, es.get(0).asText());
			logKey = c.get("log").asText();
			c.get("auditors").forEach(a -> witnesses.add(a.get("witness").asText()));
			checkpoint(rec.get("checkpoint").asText(), logKey, witnesses);
			for (int i = had; i < had + es.size(); i++) {
				final String line = es.get(i - had).asText();
				final JsonNode e = Http.JSON.readTree(line);
				try {
					entry(i, e.get("type").asText(), e.path("q").asText(""), body(rec, line));
				} catch (final RuntimeException x) {
					throw new IllegalArgumentException("entry " + i + " (" + e.get("type").asText() + "): " + x.getMessage(), x);
				}
				lines.add(line);
			}
		} catch (final com.fasterxml.jackson.core.JsonProcessingException e) {
			throw new IllegalArgumentException("bad JSON on the record", e);
		}
		return this;
	}

	/** Asks the ballot box for what is new. The checkpoint covers the old part too, so a change there would show. */
	Count refresh(final String board) throws java.io.IOException, InterruptedException {
		return refresh(Http.get(board + "/record?from=" + lines.size()));
	}

	private static JsonNode body(final JsonNode rec, final String line) throws com.fasterxml.jackson.core.JsonProcessingException {
		final String sha = Http.JSON.readTree(line).get("blob").asText();
		final JsonNode b = rec.get("blobs").get(sha);
		require(b != null && Sig.hex(Sig.sha256(b.asText().getBytes(StandardCharsets.UTF_8))).equals(sha), "a body does not match its hash");
		return Http.JSON.readTree(b.asText());
	}

	static byte[] root(final List<byte[]> leaves) {
		final int n = leaves.size();
		if (n == 0) {
			return Sig.sha256();
		}
		if (n == 1) {
			return leaves.getFirst();
		}
		final int k = Integer.highestOneBit(n - 1);
		return Sig.sha256(new byte[] { 1 }, root(leaves.subList(0, k)), root(leaves.subList(k, n)));
	}

	private void checkpoint(final String note, final String logKey, final List<String> witnesses) {
		final int cut = note.indexOf("\n\n");
		require(cut > 0, "the checkpoint has no signatures");
		final String text = note.substring(0, cut + 1);
		final String[] l = text.split("\n");
		require(l.length >= 3 && l[1].equals("" + leaves.size()), "the checkpoint is for another size");
		require(Arrays.equals(Sig.unb64(l[2]), root(leaves)), "the record does not match its checkpoint");
		require(signed(note.substring(cut + 2), text, logKey), "the log did not sign the checkpoint");
		final long n = witnesses.stream().distinct().filter(w -> signed(note.substring(cut + 2), text, w)).count();
		require(n >= 3, "only " + n + " auditors co-signed the record");
	}

	private static boolean signed(final String sigs, final String text, final String vkey) {
		final String[] k = vkey.split("\\+", 3);
		final byte[] raw = Sig.unb64(k[2]);
		final byte[] pub = Arrays.copyOfRange(raw, 1, raw.length);
		for (final String line : sigs.split("\n")) {
			final String[] w = line.split(" ");
			if (w.length != 3 || !w[1].equals(k[0])) {
				continue;
			}
			final byte[] s = Sig.unb64(w[2]);
			if (s.length < 4 || !Sig.hex(Arrays.copyOf(s, 4)).equals(k[1])) {
				continue;
			}
			if (raw[0] == 4 && s.length == 76) {
				final long time = new BigInteger(1, Arrays.copyOfRange(s, 4, 12)).longValueExact();
				return Sig.verifyRaw(pub, Arrays.copyOfRange(s, 12, 76), ("cosignature/v1\ntime " + time + "\n" + text).getBytes(StandardCharsets.UTF_8));
			}
			return raw[0] == 1 && Sig.verifyRaw(pub, Arrays.copyOfRange(s, 4, s.length), text.getBytes(StandardCharsets.UTF_8));
		}
		return false;
	}

	// ------------------------------------------------------------- the entries

	private void entry(final int i, final String type, final String q, final JsonNode b) {
		require(i == 0 == type.equals("config"), "the setup must be the first entry, and only that");
		switch (type) {
		case "config" -> config(b);
		case "token-keys" -> tokenKeys(b);
		case "holder-keys" -> holderKeys(b);
		case "cards" -> {
			require(phase.equals("setup"), "too late");
			Sig.checkQuorum(cfg, b.get("sigs"), "cards", b.get("table").asText());
			say.accept("three auditors hold the same card table");
		}
		case "tests" -> {
			require(phase.equals("setup") && commits.isEmpty(), "too late");
			b.forEach(x -> commits.add(x.asText()));
			require(commits.size() == cfg.get("tests").asInt(), "wrong number of test cards");
		}
		case "open" -> {
			require(phase.equals("setup") && keys != null && !questions.isEmpty() && commits.size() == cfg.get("tests").asInt(), "not ready to open");
			phase = "open";
			openedAt = i;
		}
		case "day" -> {
			require(phase.equals("open"), "the vote is not open");
			days++;
		}
		case "draw" -> draw(question(q), b);
		case "ballot" -> ballot(i, question(q), b);
		case "close" -> close();
		case "reveal" -> reveal(b);
		case "mix" -> mix(question(q), b);
		case "open-part" -> opened(question(q), b);
		case "result" -> result(b);
		default -> throw new IllegalArgumentException("unknown entry");
		}
	}

	private Question question(final String q) {
		require(questions.containsKey(q), "unknown question");
		return questions.get(q);
	}

	private void config(final JsonNode b) {
		cfg = b;
		election = b.get("election").asText();
		holders = b.get("holders").asInt();
		quorum = b.get("holderQuorum").asInt();
		require(b.get("seed").asText().equals(G.SEED) && G.num(b.get("p")).equals(G.P), "wrong group");
		require(b.get("auditors").size() == 5 && b.get("holderKeys").size() == holders && b.get("mixerKeys").size() == b.get("mixers").asInt()
				&& quorum > holders / 2, "wrong number of parties");
	}

	static byte[] dealsHash(final JsonNode deals) {
		final List<GqElement> all = new ArrayList<>();
		deals.forEach(d -> all.addAll(G.gqs(d.get("commit"))));
		return G.hash("uv2/codes", G.vec(all));
	}

	private void tokenKeys(final JsonNode b) {
		require(phase.equals("setup") && questions.isEmpty(), "too late");
		cfg.get("questions").forEach(q -> {
			final String id = q.get("id").asText();
			final JsonNode t = b.get("token").get(id);
			final BigInteger n = G.num(t.get("n"));
			require(n.bitLength() == 2048, "a token key has the wrong size");
			Sig.checkQuorum(cfg, t.get("sigs"), "token-key", id + "\n" + n.toString(16));
			questions.put(id, new Question(id, q.get("options").size(), n));
		});
		G.checkDeals(list(b.get("codes").get("deals")), 5, 3, "codes");
		Sig.checkQuorum(cfg, b.get("codes").get("sigs"), "codes", Sig.hex(dealsHash(b.get("codes").get("deals"))));
		say.accept("the auditors vouch for the token keys and the code key");
	}

	static String label(final int key) {
		return key == G.TAG ? "tag" : "vote/" + key;
	}

	static List<JsonNode> list(final JsonNode n) {
		final List<JsonNode> out = new ArrayList<>();
		n.forEach(out::add);
		return out;
	}

	private void holderKeys(final JsonNode b) {
		require(phase.equals("setup") && keys == null, "too late");
		final List<GqElement> ks = new ArrayList<>();
		final GqElement[][] sh = new GqElement[G.SLOTS + 1][holders];
		require(b.get("slots").size() == G.SLOTS + 1, "wrong number of keys");
		for (int k = 0; k <= G.SLOTS; k++) {
			final List<JsonNode> deals = list(b.get("slots").get(k));
			G.checkDeals(deals, holders, quorum, label(k));
			final List<List<GqElement>> commits = deals.stream().map(d -> G.gqs(d.get("commit"))).toList();
			ks.add(G.product(commits.stream().map(List::getFirst).toList()));
			final int key = k;
			IntStream.range(0, holders).parallel()
					.forEach(h -> sh[key][h] = G.product(commits.stream().map(c -> G.shareKey(c, h + 1)).toList()));
		}
		shares = sh;
		keys = List.copyOf(ks);
		say.accept("the vote key came from all " + holders + " key-holders, and any " + quorum + " can use it");
	}

	private void draw(final Question q, final JsonNode b) {
		require(phase.equals("open"), "the vote is not open");
		Sig.checkQuorum(cfg, b.get("sigs"), "draw", q.id + "\n" + b.get("line").asText());
		q.draws++;
		require(q.draws <= cfg.get("members").asInt(), "more tokens than people on the roll");
	}

	static String ballotId(final String q, final ElGamalMultiRecipientCiphertext c) {
		return Sig.hex(G.hash("uv2/ballot", q, c));
	}

	private void ballot(final int i, final Question q, final JsonNode b) {
		require(phase.equals("open"), "the vote is not open");
		final ElGamalMultiRecipientCiphertext c = G.ct(b.get("ct"));
		require(c.size() == G.SLOTS, "malformed ballot");
		final String id = ballotId(q.id, c);
		Sig.checkQuorum(cfg, b.get("sigs"), "ballot", q.id + "\n" + id);
		require(q.ballots.put(id, c) == null, "the same ballot twice");
		q.at.put(id, i);
	}

	private void close() {
		require(phase.equals("open") && days == cfg.get("days").asInt(), "the vote can't close yet");
		phase = "closed";
		questions.values().forEach(q -> say.accept(q.id + ": " + q.ballots.size() + " ballots and " + q.draws + " token draws, each signed by three auditors"));
	}

	private void reveal(final JsonNode b) {
		require(phase.equals("closed"), "the vote is still open");
		final String payload = b.get("payload").asText();
		Sig.checkQuorum(cfg, b.get("sigs"), "tests", payload);
		final JsonNode ts;
		try {
			ts = Http.JSON.readTree(payload);
		} catch (final com.fasterxml.jackson.core.JsonProcessingException e) {
			throw new IllegalArgumentException("bad list of test votes", e);
		}
		final Set<String> seen = new HashSet<>();
		final Set<Integer> cards = new HashSet<>();
		for (final JsonNode t : ts) {
			final int n = t.get("index").asInt();
			require(n >= 0 && n < commits.size() && cards.add(n) && commits.get(n).equals(Sig.hex(G.hash("uv2/test", t.get("card").asText(), t.get("nonce").asText()))),
					"a test card was not set aside before the vote");
			for (final JsonNode v : t.get("votes")) {
				final Question q = question(v.get("q").asText());
				final String id = v.get("ballot").asText();
				final int size = v.get("size").asInt();
				require(q.next.equals("reveal") && q.at.containsKey(id) && seen.add(id), "a test ballot is not on the record");
				require(size > openedAt && size <= q.at.get(id), "a test choice was not fixed before its ballot");
				final byte[] h = G.hash("uv2/test-choice", new ch.post.it.evoting.cryptoprimitives.collection.ImmutableByteArray(root(leaves.subList(0, size))),
						"" + n, q.id);
				final int want = ((h[0] & 255) << 16 | (h[1] & 255) << 8 | h[2] & 255) % q.options;
				require(want == v.get("choice").asInt(), "a test vote carried a choice the record did not pick");
				q.tests.add(new TestBallot(id, want));
			}
		}
		// A test vote that stays hidden would count as a real one.
		require(cards.size() == commits.size(), "only " + cards.size() + " of " + commits.size() + " test cards were revealed");
		for (final Question q : questions.values()) {
			require(q.next.equals("reveal"), "revealed twice");
			q.next = "tests";
			if (q.tests.isEmpty()) {
				startCount(q);
			}
		}
		say.accept("the test votes came from cards set aside before the vote");
	}

	private static void startCount(final Question q) {
		q.tests.forEach(t -> q.ballots.remove(t.ballot));
		q.rows = List.copyOf(q.ballots.values());
		q.slots = new int[] { G.TOKEN, G.SIGNATURE, G.CHOICE, G.LINE };
		require(q.rows.size() >= 2, "too few votes to hide who cast them");
		q.next = "mix/1/1";
	}

	static byte[] rowsHash(final String q, final String step, final List<ElGamalMultiRecipientCiphertext> rows) {
		return G.hash("uv2/mix", q, step, GroupVector.from(rows));
	}

	List<GqElement> mixKey(final Question q) {
		return Arrays.stream(q.slots).mapToObj(keys::get).toList();
	}

	private void mix(final Question q, final JsonNode b) {
		final String step = b.get("step").asText();
		require(step.equals(q.next) && step.startsWith("mix/"), "not the next step");
		final int mixer = Integer.parseInt(step.substring(6));
		final List<ElGamalMultiRecipientCiphertext> out = G.cts(b.get("rows"));
		require(Sig.verifyRaw(Sig.unb64(cfg.get("mixerKeys").get(mixer - 1).asText()), Sig.unb64(b.get("sig").asText()),
				Sig.message("mix", election, Sig.hex(rowsHash(q.id, step, out)))), "not signed by mixer " + mixer);
		require(G.MIXNET.verifyShuffle(GroupVector.from(q.rows), GroupVector.from(out), G.shuffleArgument(b.get("proof")), G.key(mixKey(q))).isVerified(),
				"the shuffle is false");
		q.rows = out;
		final char round = step.charAt(4);
		if (mixer < cfg.get("mixers").asInt()) {
			q.next = "mix/" + round + "/" + (mixer + 1);
		} else {
			q.next = switch (round) {
				case '1' -> "tag";
				case '2' -> "tokens";
				default -> "choices";
			};
			say.accept(q.id + ": shuffle " + round + " by " + mixer + " mixers is honest");
		}
	}

	private List<GqElement> column(final List<ElGamalMultiRecipientCiphertext> rows, final int slot, final int[] slots) {
		final int k = IntStream.range(0, slots.length).filter(i -> slots[i] == slot).findFirst().orElseThrow();
		return rows.stream().map(r -> r.get(k)).toList();
	}

	private static List<GqElement> gammas(final List<ElGamalMultiRecipientCiphertext> rows) {
		return rows.stream().map(ElGamalMultiRecipientCiphertext::getGamma).toList();
	}

	/** What the key-holders owe for the next step. Empty if it isn't their turn. */
	List<Job> jobs(final Question q) {
		return switch (q.next) {
			case "tests" -> List.of(new Job(G.CHOICE, gammas(q.tests.stream().map(t -> q.ballots.get(t.ballot)).toList())));
			case "tag" -> {
				final List<GqElement> b = new ArrayList<>(gammas(q.rows));
				b.addAll(column(q.rows, G.TOKEN, q.slots));
				yield List.of(new Job(G.TAG, b));
			}
			case "tag-open" -> List.of(new Job(G.TOKEN, q.tagGamma), new Job(G.LINE, gammas(q.rows)));
			case "tokens" -> List.of(new Job(G.TOKEN, gammas(q.rows)), new Job(G.SIGNATURE, gammas(q.rows)));
			case "choices" -> List.of(new Job(G.CHOICE, gammas(q.rows)));
			default -> List.of();
		};
	}

	String[] aux(final Question q, final int key, final int holder) {
		return new String[] { "uv2/open", election, q.id, q.next, label(key), "" + holder };
	}

	boolean checkPart(final Question q, final Job j, final int holder, final JsonNode part) {
		final List<GqElement> bases = new ArrayList<>(List.of(G.g));
		bases.addAll(j.bases);
		final List<GqElement> ys = new ArrayList<>(List.of(shares[j.key][holder - 1]));
		ys.addAll(G.gqs(part.get("out")));
		return G.verify(bases, ys, part.get("proof"), aux(q, j.key, holder));
	}

	private void opened(final Question q, final JsonNode b) {
		require(b.get("step").asText().equals(q.next), "not the next step");
		final List<Job> jobs = jobs(q);
		require(!jobs.isEmpty(), "not a step for the key-holders");
		final List<Integer> ids = new ArrayList<>();
		for (final JsonNode p : b.get("parts")) {
			final int h = p.get("holder").asInt();
			require(h >= 1 && h <= holders && !ids.contains(h) && p.get("jobs").size() == jobs.size(), "malformed part");
			ids.add(h);
		}
		require(ids.size() == quorum, "wrong number of key-holders");
		final List<ZqElement> w = G.lagrange(ids);
		final List<List<GqElement>> joined = new ArrayList<>();
		for (int k = 0; k < jobs.size(); k++) {
			final Job j = jobs.get(k);
			final List<List<GqElement>> outs = new ArrayList<>();
			for (int a = 0; a < ids.size(); a++) {
				final JsonNode part = b.get("parts").get(a).get("jobs").get(k);
				require(checkPart(q, j, ids.get(a), part), "key-holder " + ids.get(a) + " gave a false part");
				outs.add(G.gqs(part.get("out")));
			}
			joined.add(IntStream.range(0, j.bases.size()).parallel()
					.mapToObj(i -> G.product(IntStream.range(0, ids.size()).mapToObj(a -> outs.get(a).get(i).exponentiate(w.get(a))).toList())).toList());
		}
		final int n = q.rows == null ? 0 : q.rows.size();
		switch (q.next) {
		case "tests" -> {
			for (int i = 0; i < q.tests.size(); i++) {
				final TestBallot t = q.tests.get(i);
				if (!q.ballots.get(t.ballot).get(G.CHOICE).divide(joined.getFirst().get(i)).equals(G.choicePrimes(q.options).get(t.choice))) {
					q.wrongTests++;
				}
			}
			say.accept(q.id + ": " + q.wrongTests + " of " + q.tests.size() + " test votes were altered");
			startCount(q);
		}
		case "tag" -> {
			q.tagGamma = joined.getFirst().subList(0, n);
			q.tagPhi = joined.getFirst().subList(n, 2 * n);
			q.next = "tag-open";
		}
		case "tag-open" -> dropRepeats(q, joined);
		case "tokens" -> checkTokens(q, joined);
		default -> tally(q, joined.getFirst());
		}
	}

	private List<ElGamalMultiRecipientCiphertext> keep(final Question q, final List<Integer> rows, final int... slots) {
		return rows.stream().map(i -> {
			final ElGamalMultiRecipientCiphertext r = q.rows.get(i);
			return ElGamalMultiRecipientCiphertext.create(r.getGamma(),
					G.vec(Arrays.stream(slots).mapToObj(s -> column(List.of(r), s, q.slots).getFirst()).toList()));
		}).toList();
	}

	/** Equal tags mean the same token. The ballot from the highest card line counts. */
	private void dropRepeats(final Question q, final List<List<GqElement>> joined) {
		final int max = cfg.get("lines").asInt();
		final List<GqElement> lineOf = IntStream.rangeClosed(0, max).mapToObj(k -> G.g.exponentiate(G.zq(k))).toList();
		final List<GqElement> col = column(q.rows, G.LINE, q.slots);
		final Map<GqElement, Integer> best = new LinkedHashMap<>();
		final int[] line = new int[q.rows.size()];
		for (int i = 0; i < line.length; i++) {
			line[i] = lineOf.indexOf(col.get(i).divide(joined.get(1).get(i)));
			require(line[i] >= 1, "a ballot has no card line");
			final GqElement tag = q.tagPhi.get(i).divide(joined.get(0).get(i));
			final Integer old = best.get(tag);
			require(old == null || line[old] != line[i], "one card line voted twice");
			if (old == null || line[old] < line[i]) {
				best.put(tag, i);
			}
		}
		final List<Integer> rows = best.values().stream().sorted().toList();
		q.repeats = q.rows.size() - rows.size();
		q.rows = keep(q, rows, G.TOKEN, G.SIGNATURE, G.CHOICE);
		q.slots = new int[] { G.TOKEN, G.SIGNATURE, G.CHOICE };
		require(q.rows.size() >= 2, "too few votes to hide who cast them");
		q.next = "mix/2/1";
		say.accept(q.id + ": " + q.repeats + " earlier votes were replaced by a re-vote");
	}

	private void checkTokens(final Question q, final List<List<GqElement>> joined) {
		final List<GqElement> t = column(q.rows, G.TOKEN, q.slots);
		final List<GqElement> s = column(q.rows, G.SIGNATURE, q.slots);
		final Set<GqElement> seen = new HashSet<>();
		final List<Integer> good = new ArrayList<>();
		for (int i = 0; i < q.rows.size(); i++) {
			final GqElement token = t.get(i).divide(joined.get(0).get(i));
			BigInteger root = s.get(i).divide(joined.get(1).get(i)).getValue().modPow(G.P.add(BigInteger.ONE).shiftRight(2), G.P);
			if (root.compareTo(G.GROUP.getQ()) > 0) {
				root = G.P.subtract(root);
			}
			final byte[] sig = new byte[256];
			final byte[] r = root.toByteArray();
			final int from = r[0] == 0 ? 1 : 0;
			if (r.length - from <= 256) {
				System.arraycopy(r, from, sig, 256 - r.length + from, r.length - from);
				if (Sig.token(q.tokenKey, G.hash("uv2/token", q.id, token), sig) && seen.add(token)) {
					good.add(i);
				}
			}
		}
		q.refused = q.rows.size() - good.size();
		require(good.size() <= q.draws, "more tokens voted than were drawn");
		q.rows = keep(q, good, G.CHOICE);
		q.slots = new int[] { G.CHOICE };
		require(q.rows.size() >= 2, "too few votes to hide who cast them");
		q.next = "mix/3/1";
		say.accept(q.id + ": " + good.size() + " votes carry a signed token, " + q.refused + " don't");
	}

	private void tally(final Question q, final List<GqElement> masks) {
		final List<GqElement> primes = G.choicePrimes(q.options);
		q.votes = new int[q.options];
		for (int i = 0; i < q.rows.size(); i++) {
			final int c = primes.indexOf(q.rows.get(i).get(0).divide(masks.get(i)));
			if (c < 0) {
				q.spoiled++;
			} else {
				q.votes[c]++;
			}
		}
		q.next = "done";
		say.accept(q.id + ": the choices add up to " + Arrays.toString(q.votes));
	}

	/** The result that follows from the record. Both checkers must write exactly this. */
	ObjectNode compute() {
		final ObjectNode out = Http.JSON.createObjectNode();
		for (final Question q : questions.values()) {
			require(q.next.equals("done"), q.id + " is not counted yet: " + q.next);
			final int[] top = Arrays.stream(q.votes).sorted().toArray();
			final int margin = top.length < 2 ? top[0] : top[top.length - 1] - top[top.length - 2];
			final int counted = Arrays.stream(q.votes).sum();
			// About counted * wrong / tests ballots were altered, and each moves the margin by two.
			final boolean redo = q.wrongTests > 0 && 2L * counted * q.wrongTests >= (long) margin * q.tests.size();
			final ObjectNode r = out.putObject(q.id);
			final ArrayNode v = r.putArray("votes");
			Arrays.stream(q.votes).forEach(v::add);
			r.put("spoiled", q.spoiled).put("repeats", q.repeats).put("refused", q.refused).put("draws", q.draws);
			r.put("tests", q.tests.size()).put("wrongTests", q.wrongTests).put("margin", margin).put("paperRerun", redo);
		}
		return out;
	}

	private void result(final JsonNode b) {
		require(result == null, "announced twice");
		final ObjectNode r = compute();
		require(r.equals(b), "the announced result is not what the record gives: " + r);
		result = r;
		phase = "counted";
		say.accept("the announced result is right");
	}
}
