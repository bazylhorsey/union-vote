package vote;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;

import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.core.JsonFactory;
import com.sun.net.httpserver.HttpServer;

/** JSON over HTTP between the parties. */
final class Http {
	static final JsonMapper JSON = JsonMapper.builder(
			JsonFactory.builder().streamReadConstraints(StreamReadConstraints.builder().maxStringLength(200_000_000).build()).build()).build();
	private static final String KEY = env("SERVICE_KEY", "");
	private static final HttpClient CLIENT = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).connectTimeout(Duration.ofSeconds(5)).build();

	private Http() {
	}

	interface Handler {
		JsonNode handle(JsonNode in) throws Exception;
	}

	static String env(final String k, final String def) {
		final String v = System.getenv(k);
		return v == null || v.isEmpty() ? def : v;
	}

	static HttpServer server() throws IOException {
		final HttpServer s = HttpServer.create(new InetSocketAddress(Integer.parseInt(env("PORT", "8080"))), 0);
		s.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
		s.createContext("/health", x -> {
			x.sendResponseHeaders(200, 2);
			try (OutputStream o = x.getResponseBody()) {
				o.write("ok".getBytes(StandardCharsets.UTF_8));
			}
		});
		return s;
	}

	/** Only services that share SERVICE_KEY may call these. */
	static void on(final HttpServer s, final String path, final Handler h) {
		s.createContext(path, x -> {
			byte[] out;
			int code = 200;
			try {
				final String k = x.getRequestHeaders().getFirst("X-Service-Key");
				if (KEY.isEmpty() || k == null || !MessageDigest.isEqual(k.getBytes(StandardCharsets.UTF_8), KEY.getBytes(StandardCharsets.UTF_8))) {
					throw new SecurityException("not allowed");
				}
				final byte[] in = x.getRequestBody().readAllBytes();
				out = JSON.writeValueAsBytes(h.handle(in.length == 0 ? JSON.nullNode() : JSON.readTree(in)));
			} catch (final Exception e) {
				code = e instanceof SecurityException ? 403 : 500;
				out = (e.getMessage() == null ? e.toString() : e.getMessage()).getBytes(StandardCharsets.UTF_8);
				System.err.println(path + ": " + e);
			}
			x.sendResponseHeaders(code, out.length);
			try (OutputStream o = x.getResponseBody()) {
				o.write(out);
			}
		});
	}

	static byte[] raw(final String url, final Object body) throws IOException, InterruptedException {
		final HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofMinutes(10)).header("X-Service-Key", KEY);
		if (body != null) {
			b.POST(HttpRequest.BodyPublishers.ofByteArray(JSON.writeValueAsBytes(body)));
		}
		final HttpResponse<byte[]> r = CLIENT.send(b.build(), HttpResponse.BodyHandlers.ofByteArray());
		if (r.statusCode() != 200) {
			throw new IOException(url + ": " + r.statusCode() + " " + new String(r.body(), StandardCharsets.UTF_8).trim());
		}
		return r.body();
	}

	static JsonNode get(final String url) throws IOException, InterruptedException {
		return JSON.readTree(raw(url, null));
	}

	static JsonNode post(final String url, final Object body) throws IOException, InterruptedException {
		return JSON.readTree(raw(url, body));
	}

	static <T> T retry(final String what, final Callable<T> f) throws Exception {
		for (int i = 0; ; i++) {
			try {
				return f.call();
			} catch (final Exception e) {
				if (i == 120) {
					throw new IOException(what + ": " + e.getMessage(), e);
				}
				Thread.sleep(1000);
			}
		}
	}
}
