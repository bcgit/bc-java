package org.bouncycastle.pqc.jcajce.provider.test;

import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import java.security.SignatureException;

import junit.framework.TestCase;
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider;
import org.bouncycastle.util.Strings;

/**
 * java.security.Signature records an init only once it has succeeded, so after a refused one it goes on passing
 * update(), sign() and verify() to the SPI. The SPIs of the NIST additional-signature candidates must then refuse,
 * not sign or verify under the key of the init before.
 */
public class PQCRefusedInitTest
    extends TestCase
{
    // a parameter-set Signature, and a key pair of another set that it refuses
    private static final String[][] PAIRS = {
        {"MAYO-1", "MAYO-2"},
        {"SNOVA_24_5_4_SSK", "SNOVA_24_5_4_ESK"},
        {"UOV-IS", "UOV-IP"},
        {"QRUOV1Q127L3V156M54", "QRUOV1Q31L3V165M60"},
        {"FAEST_128F", "FAEST_128S"},
        {"SDITH-HYPERCUBE-CAT1-GF256", "SDITH-HYPERCUBE-CAT3-GF256"},
        {"MQOM2-CAT1-GF2-FAST-R3", "MQOM2-CAT1-GF2-FAST-R5"},
        {"AIMer-128f", "AIMer-128s"},
    };

    public void setUp()
    {
        if (Security.getProvider(BouncyCastlePQCProvider.PROVIDER_NAME) == null)
        {
            Security.addProvider(new BouncyCastlePQCProvider());
        }
    }

    public void testRefusedInitLeavesSignatureUninitialised()
        throws Exception
    {
        for (int i = 0; i < PAIRS.length; i++)
        {
            checkRefusedInit(PAIRS[i][0], PAIRS[i][1]);
        }
    }

    private void checkRefusedInit(String alg, String otherAlg)
        throws Exception
    {
        byte[] msg = Strings.toByteArray("the cat sat on the mat");

        KeyPair kp = generate(alg);
        KeyPair other = generate(otherAlg);

        Signature sig = Signature.getInstance(alg, "BCPQC");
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

    private static KeyPair generate(String alg)
        throws Exception
    {
        return KeyPairGenerator.getInstance(alg, "BCPQC").generateKeyPair();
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
