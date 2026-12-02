package org.bouncycastle.jcajce.provider.test;

import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.Signature;

import junit.framework.TestCase;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.Strings;

/**
 * The BC ML-DSA signature SPIs accept the JDK's own ML-DSA keys (SUN, from Java 24), which is what
 * a JCA caller gets when SUN is ahead of BC and asks BC for an algorithm only BC has, such as
 * ML-DSA-EXTERNAL-MU (github #2587).
 */
public class MLDSASunKeyMRTest
    extends TestCase
{
    private static final String[] NAMES = new String[]{ "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" };

    protected void setUp()
    {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null)
        {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    public void testSunKeysWithBCSignatures()
        throws Exception
    {
        byte[] msg = Strings.toByteArray("hello, world!");

        for (int i = 0; i != NAMES.length; i++)
        {
            String name = NAMES[i];
            KeyPair sunKp = KeyPairGenerator.getInstance(name, "SUN").generateKeyPair();

            // mu from a SUN key, signed as external mu by BC, verifies under SUN's own ML-DSA
            Signature calcMu = Signature.getInstance("ML-DSA-CALCULATE-MU", "BC");
            calcMu.initSign(sunKp.getPrivate());
            calcMu.update(msg);
            byte[] mu = calcMu.sign();

            Signature extMu = Signature.getInstance("ML-DSA-EXTERNAL-MU", "BC");
            extMu.initSign(sunKp.getPrivate());
            extMu.update(mu);
            byte[] sig = extMu.sign();

            Signature sunVerifier = Signature.getInstance(name, "SUN");
            sunVerifier.initVerify(sunKp.getPublic());
            sunVerifier.update(msg);
            assertTrue(name + ": external mu signature", sunVerifier.verify(sig));

            // pure ML-DSA, signed by BC with the SUN key, verifies under SUN
            String[] pureAlgs = new String[]{ "ML-DSA", name };
            for (int j = 0; j != pureAlgs.length; j++)
            {
                Signature bcSigner = Signature.getInstance(pureAlgs[j], "BC");
                bcSigner.initSign(sunKp.getPrivate());
                bcSigner.update(msg);
                sig = bcSigner.sign();

                sunVerifier.initVerify(sunKp.getPublic());
                sunVerifier.update(msg);
                assertTrue(name + ": " + pureAlgs[j], sunVerifier.verify(sig));
            }

            // HashML-DSA, which SUN does not offer, with both halves of the SUN key pair
            Signature hashSig = Signature.getInstance(name + "-WITH-SHA512", "BC");
            hashSig.initSign(sunKp.getPrivate());
            hashSig.update(msg);
            sig = hashSig.sign();
            hashSig.initVerify(sunKp.getPublic());
            hashSig.update(msg);
            assertTrue(name + ": HashML-DSA", hashSig.verify(sig));

            // the parameter set check still applies to the converted key
            String other = NAMES[(i + 1) % NAMES.length];
            try
            {
                Signature.getInstance(other, "BC").initSign(sunKp.getPrivate());
                fail(name + ": accepted by " + other);
            }
            catch (InvalidKeyException e)
            {
                assertEquals("signature configured for " + other, e.getMessage());
            }
        }
    }
}
