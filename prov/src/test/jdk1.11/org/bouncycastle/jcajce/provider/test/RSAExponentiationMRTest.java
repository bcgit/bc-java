package org.bouncycastle.jcajce.provider.test;

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.spec.RSAPrivateKeySpec;

import javax.crypto.Cipher;

import junit.framework.TestCase;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jce.provider.test.PSSTest;
import org.bouncycastle.jce.provider.test.RSATest;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.test.SimpleTestResult;

/**
 * Runs RSA private key operations against the multi-release jar, so that the Java 11 copy of the
 * RSAExponentiation hook (META-INF/versions/11) is the one exercised: CRT keys, a key with no CRT
 * values, and the provider RSA and PSS test suites.
 */
public class RSAExponentiationMRTest
    extends TestCase
{
    protected void setUp()
    {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null)
        {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    public void testProviderRSASuites()
    {
        SimpleTestResult result = (SimpleTestResult)new RSATest().perform();
        assertTrue(result.toString(), result.isSuccessful());

        result = (SimpleTestResult)new PSSTest().perform();
        assertTrue(result.toString(), result.isSuccessful());
    }

    public void testProviderRoundTrips()
        throws Exception
    {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA", "BC");
        kpg.initialize(2048, new SecureRandom());
        KeyPair kp = kpg.generateKeyPair();
        RSAPrivateCrtKey crt = (RSAPrivateCrtKey)kp.getPrivate();

        byte[] msg = new byte[32];
        new SecureRandom().nextBytes(msg);

        Cipher enc = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding", "BC");
        enc.init(Cipher.ENCRYPT_MODE, kp.getPublic());
        byte[] ct = enc.doFinal(msg);

        Cipher dec = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding", "BC");
        dec.init(Cipher.DECRYPT_MODE, crt);
        assertTrue(Arrays.areEqual(msg, dec.doFinal(ct)));

        // a private key with no CRT values takes the plain exponentiation path
        KeyFactory kf = KeyFactory.getInstance("RSA", "BC");
        java.security.PrivateKey plain = kf.generatePrivate(new RSAPrivateKeySpec(crt.getModulus(), crt.getPrivateExponent()));
        dec.init(Cipher.DECRYPT_MODE, plain);
        assertTrue(Arrays.areEqual(msg, dec.doFinal(ct)));

        Signature signer = Signature.getInstance("SHA256withRSA", "BC");
        signer.initSign(crt);
        signer.update(msg);
        byte[] sig = signer.sign();

        signer.initSign(plain);
        signer.update(msg);
        assertTrue("PKCS#1 v1.5 signatures must not depend on the key form", Arrays.areEqual(sig, signer.sign()));

        Signature verifier = Signature.getInstance("SHA256withRSA", "BC");
        verifier.initVerify(kp.getPublic());
        verifier.update(msg);
        assertTrue(verifier.verify(sig));

    }
}
