package org.bouncycastle.crypto.engines;

import java.math.BigInteger;
import java.security.SecureRandom;

import junit.framework.TestCase;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.generators.RSAKeyPairGenerator;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.params.RSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.RSAKeyParameters;
import org.bouncycastle.crypto.params.RSAPrivateCrtKeyParameters;
import org.bouncycastle.util.BigIntegers;

/**
 * Checks the per-operation blinding of the CRT exponents in {@link RSACoreEngine}.
 */
public class RSAExponentBlindingTest
    extends TestCase
{
    private static final SecureRandom RANDOM = new SecureRandom();

    private static RSAPrivateCrtKeyParameters privKey;

    private static synchronized RSAPrivateCrtKeyParameters getKey()
    {
        if (privKey == null)
        {
            RSAKeyPairGenerator kpg = new RSAKeyPairGenerator();
            kpg.init(new RSAKeyGenerationParameters(BigInteger.valueOf(65537), RANDOM, 1024, 100));
            AsymmetricCipherKeyPair kp = kpg.generateKeyPair();
            privKey = (RSAPrivateCrtKeyParameters)kp.getPrivate();
        }
        return privKey;
    }

    public void testBlindedExponentShape()
    {
        RSAPrivateCrtKeyParameters key = getKey();
        BigInteger dP = key.getDP();
        BigInteger pSub1 = key.getP().subtract(BigIntegers.ONE);

        BigInteger previous = null;
        for (int i = 0; i < 100; i++)
        {
            BigInteger blinded = RSACoreEngine.blindExponent(dP, pSub1, RANDOM);

            BigInteger[] qr = blinded.subtract(dP).divideAndRemainder(pSub1);
            assertEquals("not a multiple of p - 1", 0, qr[1].signum());
            assertEquals("blinding multiplier has the wrong length", RSACoreEngine.EXPONENT_BLIND_BITS, qr[0].bitLength());

            assertFalse("blinded exponent repeated", blinded.equals(previous));
            previous = blinded;
        }
    }

    public void testBlindedExponentGivesSamePower()
    {
        RSAPrivateCrtKeyParameters key = getKey();
        BigInteger p = key.getP();
        BigInteger dP = key.getDP();
        BigInteger pSub1 = p.subtract(BigIntegers.ONE);

        BigInteger[] bases = new BigInteger[]{ BigIntegers.ZERO, BigIntegers.ONE, BigIntegers.TWO, pSub1,
            BigIntegers.createRandomInRange(BigIntegers.TWO, pSub1, RANDOM) };

        for (int i = 0; i < bases.length; i++)
        {
            BigInteger blinded = RSACoreEngine.blindExponent(dP, pSub1, RANDOM);
            assertEquals("base " + i, bases[i].modPow(dP, p), bases[i].modPow(blinded, p));
        }
    }

    public void testRepeatedPrivateOperations()
    {
        RSAPrivateCrtKeyParameters key = getKey();
        BigInteger n = key.getModulus();
        BigInteger p = key.getP();

        BigInteger[] inputs = new BigInteger[]{ BigIntegers.ZERO, BigIntegers.ONE, n.subtract(BigIntegers.ONE),
            p.multiply(BigIntegers.TWO).mod(n), key.getQ() };

        RSACoreEngine core = new RSACoreEngine();
        core.init(false, key);

        for (int i = 0; i < inputs.length; i++)
        {
            assertEquals("edge input " + i, inputs[i].modPow(key.getExponent(), n), core.processBlock(inputs[i]));
        }

        for (int i = 0; i < 200; i++)
        {
            BigInteger m = BigIntegers.createRandomInRange(BigIntegers.TWO, n.subtract(BigIntegers.TWO), RANDOM);
            BigInteger c = m.modPow(key.getPublicExponent(), n);
            assertEquals("round " + i, m, core.processBlock(c));
        }
    }

    public void testBlindedEngineRoundTrip()
    {
        RSAPrivateCrtKeyParameters key = getKey();
        RSAKeyParameters pub = new RSAKeyParameters(false, key.getModulus(), key.getPublicExponent());

        RSABlindedEngine enc = new RSABlindedEngine();
        enc.init(true, pub);
        RSABlindedEngine dec = new RSABlindedEngine();
        dec.init(false, new ParametersWithRandom(key, RANDOM));

        byte[] msg = new byte[64];
        for (int i = 0; i < 50; i++)
        {
            RANDOM.nextBytes(msg);
            msg[0] |= 1;
            byte[] ct = enc.processBlock(msg, 0, msg.length);
            byte[] pt = dec.processBlock(ct, 0, ct.length);
            assertTrue("round " + i, org.bouncycastle.util.Arrays.areEqual(msg, pt));
        }
    }

    public void testPrivateOperationDrawsBlindingRandomness()
    {
        RSAPrivateCrtKeyParameters key = getKey();
        CountingRandom counting = new CountingRandom();

        RSACoreEngine core = new RSACoreEngine();
        core.init(false, new ParametersWithRandom(key, counting));

        int before = counting.count;
        core.processBlock(BigInteger.valueOf(12345));
        assertTrue("private operation did not draw blinding randomness", counting.count > before);
    }

    private static class CountingRandom
        extends SecureRandom
    {
        int count;

        public void nextBytes(byte[] bytes)
        {
            count++;
            super.nextBytes(bytes);
        }
    }
}
