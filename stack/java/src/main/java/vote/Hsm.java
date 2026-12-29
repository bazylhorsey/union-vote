package vote;

import java.io.FileNotFoundException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Date;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.security.auth.x500.X500Principal;

import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/**
 * A key-holder's security module, over PKCS#11. The demo loads SoftHSM. A real key-holder points PKCS11_LIB at the driver of a hardware module, and
 * different holders should use different makers. The module makes an RSA key that never leaves it. Everything secret the holder keeps on disk is
 * sealed to that key.
 */
final class Hsm {
	private final Provider provider;
	private final PrivateKey key;
	final RSAPublicKey pub;

	Hsm(final String library, final String pin) throws Exception {
		final Path cfg = Files.createTempFile("pkcs11", ".cfg");
		Files.writeString(cfg, "name=HSM\nlibrary=" + library + "\nslotListIndex=0\n" //
				+ "attributes(generate,CKO_PRIVATE_KEY,CKK_RSA)={\nCKA_SENSITIVE=true\nCKA_EXTRACTABLE=false\nCKA_DECRYPT=true\nCKA_SIGN=true\n}\n");
		provider = Security.getProvider("SunPKCS11").configure(cfg.toString());
		final KeyStore ks = KeyStore.getInstance("PKCS11", provider);
		ks.load(null, pin.toCharArray());
		if (!ks.containsAlias("holder")) {
			final KeyPairGenerator g = KeyPairGenerator.getInstance("RSA", provider);
			g.initialize(3072);
			final KeyPair kp = g.generateKeyPair();
			// PKCS#11 key stores want a certificate next to a key. This one only names it.
			final X500Principal me = new X500Principal("CN=key-holder");
			final Certificate c = new JcaX509CertificateConverter().getCertificate(new JcaX509v3CertificateBuilder(me, BigInteger.ONE, new Date(),
					new Date(System.currentTimeMillis() + 10L * 365 * 86400_000), me, kp.getPublic()).build(
					new JcaContentSignerBuilder("SHA256withRSA").setProvider(provider).build(kp.getPrivate())));
			ks.setKeyEntry("holder", kp.getPrivate(), null, new Certificate[] { c });
		}
		final Key k = ks.getKey("holder", null);
		if (k == null) {
			throw new FileNotFoundException("no key in the security module");
		}
		if (k.getEncoded() != null) {
			throw new GeneralSecurityException("the security module lets its key out");
		}
		key = (PrivateKey) k;
		pub = (RSAPublicKey) publicKey(ks.getCertificate("holder").getPublicKey().getEncoded());
	}

	static PublicKey publicKey(final byte[] der) throws GeneralSecurityException {
		return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
	}

	synchronized byte[] sign(final byte[] msg) throws GeneralSecurityException {
		final Signature s = Signature.getInstance("SHA256withRSA", provider);
		s.initSign(key);
		s.update(msg);
		return s.sign();
	}

	static boolean verify(final PublicKey k, final byte[] msg, final byte[] sig) throws GeneralSecurityException {
		final Signature s = Signature.getInstance("SHA256withRSA");
		s.initVerify(k);
		s.update(msg);
		return s.verify(sig);
	}

	private static byte[] fixed(final BigInteger x, final int len) {
		final byte[] b = x.toByteArray();
		final int from = Math.max(0, b.length - len);
		final byte[] out = new byte[len];
		System.arraycopy(b, from, out, len - b.length + from, b.length - from);
		return out;
	}

	private static Cipher aes(final int mode, final byte[] secret, final byte[] label) throws GeneralSecurityException {
		final Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
		c.init(mode, new SecretKeySpec(Sig.sha256("uv2/seal".getBytes(), secret), "AES"), new GCMParameterSpec(128, new byte[12])); // each key is used once
		c.updateAAD(label);
		return c;
	}

	/** RSA-KEM: a random number under the module's key, and AES-GCM under its hash. */
	static byte[] seal(final RSAPublicKey to, final byte[] data, final byte[] label) throws GeneralSecurityException {
		final int len = (to.getModulus().bitLength() + 7) / 8;
		BigInteger m;
		do {
			m = new BigInteger(to.getModulus().bitLength(), new SecureRandom());
		} while (m.compareTo(to.getModulus()) >= 0);
		final byte[] head = fixed(m.modPow(to.getPublicExponent(), to.getModulus()), len);
		final byte[] body = aes(Cipher.ENCRYPT_MODE, fixed(m, len), label).doFinal(data);
		final byte[] out = Arrays.copyOf(head, len + body.length);
		System.arraycopy(body, 0, out, len, body.length);
		return out;
	}

	synchronized byte[] open(final byte[] sealed, final byte[] label) throws GeneralSecurityException {
		final int len = (pub.getModulus().bitLength() + 7) / 8;
		final Cipher c = Cipher.getInstance("RSA/ECB/NoPadding", provider);
		c.init(Cipher.DECRYPT_MODE, key);
		final byte[] m = c.doFinal(sealed, 0, len);
		return aes(Cipher.DECRYPT_MODE, fixed(new BigInteger(1, m), len), label).doFinal(sealed, len, sealed.length - len);
	}
}
