package org.bouncycastle.pqc.jcajce.provider.test;

import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import java.security.SignatureException;

import junit.framework.TestCase;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider;
import org.bouncycastle.util.Strings;

/**
 * java.security.Signature records an init only once it has succeeded, so after a refused one it goes on passing
 * update(), sign() and verify() to the SPI. The PQC signature SPIs must then refuse, not sign or verify under the
 * key of the init before.
 */
public class PQCRefusedInitTest
    extends TestCase
{
    // provider, Signature, the key pair it is used with, and a key pair it refuses
    private static final String[][] CASES = {
        {"BCPQC", "MAYO-1", "MAYO-1", "MAYO-2"},
        {"BCPQC", "SNOVA_24_5_4_SSK", "SNOVA_24_5_4_SSK", "SNOVA_24_5_4_ESK"},
        {"BCPQC", "UOV-IS", "UOV-IS", "UOV-IP"},
        {"BCPQC", "QRUOV1Q127L3V156M54", "QRUOV1Q127L3V156M54", "QRUOV1Q31L3V165M60"},
        {"BCPQC", "FAEST_128F", "FAEST_128F", "FAEST_128S"},
        {"BCPQC", "SDITH-HYPERCUBE-CAT1-GF256", "SDITH-HYPERCUBE-CAT1-GF256", "SDITH-HYPERCUBE-CAT3-GF256"},
        {"BCPQC", "MQOM2-CAT1-GF2-FAST-R3", "MQOM2-CAT1-GF2-FAST-R3", "MQOM2-CAT1-GF2-FAST-R5"},
        {"BCPQC", "AIMer-128f", "AIMer-128f", "AIMer-128s"},
        {"BCPQC", "FALCON-512", "FALCON-512", "FALCON-1024"},
        {"BCPQC", "HAETAE-2", "HAETAE-2", "HAETAE-3"},
        {"BC", "ML-DSA-44", "ML-DSA-44", "ML-DSA-65"},
        {"BC", "ML-DSA-44-WITH-SHA512", "ML-DSA-44-WITH-SHA512", "ML-DSA-65-WITH-SHA512"},
        {"BC", "SLH-DSA", "SLH-DSA-SHA2-128F", "ML-DSA-44"},
        {"BC", "HASH-SLH-DSA", "SLH-DSA-SHA2-128F-WITH-SHA256", "ML-DSA-44"},
    };

    public void setUp()
    {
        if (Security.getProvider(BouncyCastlePQCProvider.PROVIDER_NAME) == null)
        {
            Security.addProvider(new BouncyCastlePQCProvider());
        }
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null)
        {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    public void testRefusedInitLeavesSignatureUninitialised()
        throws Exception
    {
        for (int i = 0; i < CASES.length; i++)
        {
            checkRefusedInit(CASES[i][0], CASES[i][1], CASES[i][2], CASES[i][3]);
        }
    }

    private void checkRefusedInit(String provider, String alg, String keyAlg, String otherKeyAlg)
        throws Exception
    {
        byte[] msg = Strings.toByteArray("the cat sat on the mat");

        KeyPair kp = generate(provider, keyAlg);
        KeyPair other = generate(provider, otherKeyAlg);

        Signature sig = Signature.getInstance(alg, provider);
        sig.initSign(kp.getPrivate(), new SecureRandom());
        sig.update(msg);
        byte[] s = sig.sign();

        // a refused initSign while signing
        sig.initSign(kp.getPrivate(), new SecureRandom());
        sig.update(msg);
        refuseInitSign(alg, sig, other);
        assertUninitialised(alg, sig, true, s);

        // a refused initVerify while verifying
        sig.initVerify(kp.getPublic());
        sig.update(msg);
        try
        {
            sig.initVerify(other.getPublic());
            fail(alg + " initVerify accepted a key for a different parameter set");
        }
        catch (InvalidKeyException e)
        {
            // expected
        }
        assertUninitialised(alg, sig, false, s);

        // a refused initSign while verifying: verify() must not check s under the earlier public key
        sig.initVerify(kp.getPublic());
        sig.update(msg);
        refuseInitSign(alg, sig, other);
        assertUninitialised(alg, sig, false, s);

        // a successful init makes the object usable again
        sig.initVerify(kp.getPublic());
        sig.update(msg);
        assertTrue(alg + " verify after a successful init", sig.verify(s));
    }

    private static KeyPair generate(String provider, String alg)
        throws Exception
    {
        return KeyPairGenerator.getInstance(alg, provider).generateKeyPair();
    }

    private static void refuseInitSign(String alg, Signature sig, KeyPair other)
    {
        try
        {
            sig.initSign(other.getPrivate());
            fail(alg + " initSign accepted a key for a different parameter set");
        }
        catch (InvalidKeyException e)
        {
            // expected
        }
    }

    private static void assertUninitialised(String alg, Signature sig, boolean signing, byte[] s)
    {
        try
        {
            sig.update((byte)0);
            fail(alg + " update() after a refused init");
        }
        catch (SignatureException e)
        {
            // expected
        }
        try
        {
            if (signing)
            {
                sig.sign();
                fail(alg + " sign() after a refused init");
            }
            else
            {
                sig.verify(s);
                fail(alg + " verify() after a refused init");
            }
        }
        catch (SignatureException e)
        {
            // expected
        }
    }
}
