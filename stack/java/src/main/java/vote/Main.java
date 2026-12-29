package vote;

import java.io.File;

import com.fasterxml.jackson.databind.node.ObjectNode;

/** One program for all the Java parties. The first argument says which one this is. */
final class Main {
	public static void main(final String[] args) throws Exception {
		switch (args.length == 0 ? "" : args[0]) {
		case "holder" -> Holder.run();
		case "mixer" -> Mixer.run();
		case "printer" -> Printer.run();
		case "tally" -> Tally.run();
		case "check" -> check(args[1]);
		default -> {
			System.err.println("usage: holder | mixer | printer | tally | check <record.json or address of the ballot box>");
			System.exit(2);
		}
		}
	}

	/** The first checker. It trusts nothing but the record. */
	private static void check(final String from) throws Exception {
		try {
			final Count c = new Count(s -> System.out.println("ok   " + s));
			c.refresh(from.startsWith("http") ? Http.get(from + "/record") : Http.JSON.readTree(new File(from)));
			if (c.result == null) {
				throw new IllegalArgumentException("the vote is not counted yet");
			}
			final ObjectNode out = Http.JSON.createObjectNode();
			out.set("result", c.result);
			System.out.println(out);
		} catch (final IllegalArgumentException | NullPointerException e) {
			System.out.println("FAIL " + e.getMessage());
			System.exit(1);
		}
	}
}
