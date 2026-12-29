package vote;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.EdECPrivateKeySpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.NamedParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Set;

import com.fasterxml.jackson.databind.JsonNode;

/** Signatures of the parties, in the same form as in the Go services. */
final class Sig {
	private static final byte[] ED_PREFIX = HexFormat.of().parseHex("302a300506032b6570032100");

	private Sig() {
	}

	static String b64(final byte[] b) {
		return Base64.getEncoder().encodeToString(b);
	}

	static byte[] unb64(final String s) {
		return Base64.getDecoder().decode(s);
	}

	static byte[] sha256(final byte[]... parts) {
		try {
			final MessageDigest d = MessageDigest.getInstance("SHA-256");
			for (final byte[] p : parts) {
				d.update(p);
			}
			return d.digest();
		} catch (final GeneralSecurityException e) {
			throw new IllegalStateException(e);
		}
	}

	static String hex(final byte[] b) {
		return HexFormat.of().formatHex(b);
	}

	static byte[] message(final String kind, final String election, final String payload) {
		return ("uv2/" + kind + "\n" + election + "\n" + payload).getBytes(StandardCharsets.UTF_8);
	}

	static boolean verifyRaw(final byte[] pub, final byte[] sig, final byte[] msg) {
		try {
			final byte[] der = new byte[44];
			System.arraycopy(ED_PREFIX, 0, der, 0, 12);
			G.require(pub.length == 32, "bad key");
			System.arraycopy(pub, 0, der, 12, 32);
			final Signature s = Signature.getInstance("Ed25519");
			s.initVerify(KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(der)));
			s.update(msg);
			return s.verify(sig);
		} catch (final GeneralSecurityException e) {
			return false;
		}
	}

	static void checkQuorum(final JsonNode cfg, final JsonNode sigs, final String kind, final String payload) {
		final Set<Integer> by = new HashSet<>();
		for (final JsonNode s : sigs) {
			final int i = s.get("by").asInt();
			G.require(i >= 1 && i <= cfg.get("auditors").size()
							&& verifyRaw(unb64(cfg.get("auditors").get(i - 1).get("sign").asText()), unb64(s.get("sig").asText()),
							message(kind, cfg.get("election").asText(), payload)),
					kind + ": a signature is false");
			by.add(i);
		}
		G.require(by.size() >= 3, kind + ": too few auditors signed");
	}

	static PrivateKey edKey(final byte[] seed) throws GeneralSecurityException {
		return KeyFactory.getInstance("Ed25519").generatePrivate(new EdECPrivateKeySpec(NamedParameterSpec.ED25519, seed));
	}

	static byte[] edPublic(final byte[] seed) {
		return new org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters(seed).generatePublicKey().getEncoded();
	}

	static String sign(final PrivateKey k, final byte[] msg) throws GeneralSecurityException {
		final Signature s = Signature.getInstance("Ed25519");
		s.initSign(k);
		s.update(msg);
		return b64(s.sign());
	}

	/** A finished token is an ordinary RSA-PSS signature. */
	static boolean token(final BigInteger n, final byte[] msg, final byte[] sig) {
		try {
			final PublicKey k = KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(n, BigInteger.valueOf(65537)));
			final Signature s = Signature.getInstance("RSASSA-PSS");
			s.setParameter(new PSSParameterSpec("SHA-384", "MGF1", MGF1ParameterSpec.SHA384, 48, 1));
			s.initVerify(k);
			s.update(msg);
			return s.verify(sig);
		} catch (final GeneralSecurityException e) {
			return false;
		}
	}
}
