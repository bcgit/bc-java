package org.bouncycastle.crypto.signers.slhdsa;

import java.security.SecureRandom;

import junit.framework.TestCase;
import org.bouncycastle.util.Arrays;

/**
 * WOTS+ chain lengths against FIPS 205 Algorithms 4, 7 and 8, computed independently here, and the WOTS+
 * signature round trip, for every Winternitz parameter the engine accepts.
 */
public class WotsPlusTest
    extends TestCase
{
    private static final SecureRandom random = new SecureRandom();

    public void testChainLengthsMatchFips205()
    {
        int[] ns = { 16, 24, 32 };
        int[] ws = { 16, 256 };

        for (int i = 0; i < ws.length; i++)
        {
            for (int j = 0; j < ns.length; j++)
            {
                SLHDSAEngine engine = new SLHDSAEngine.Sha2Engine(ns[j], ws[i], 1, 4, 4, 4);
                WotsPlus wots = new WotsPlus(engine);

                for (int count = 0; count < 100; count++)
                {
                    byte[] m = new byte[ns[j]];
                    random.nextBytes(m);
                    checkChainLengths(engine, wots, m);
                }

                // the extremes: the largest checksum, and a checksum of zero
                checkChainLengths(engine, wots, new byte[ns[j]]);
                byte[] ones = new byte[ns[j]];
                Arrays.fill(ones, (byte)0xff);
                checkChainLengths(engine, wots, ones);
            }
        }
    }

    public void testRoundTrip()
    {
        int[] ws = { 16, 256 };

        for (int i = 0; i < ws.length; i++)
        {
            roundTrip(new SLHDSAEngine.Sha2Engine(16, ws[i], 1, 4, 4, 4));
            roundTrip(new SLHDSAEngine.Sha2Engine(32, ws[i], 1, 4, 4, 4));
            roundTrip(new SLHDSAEngine.Shake256Engine(16, ws[i], 1, 4, 4, 4));
        }
    }

    private static void checkChainLengths(SLHDSAEngine engine, WotsPlus wots, byte[] m)
    {
        int[] expected = fips205ChainLengths(m, engine.WOTS_LOGW, engine.WOTS_LEN1, engine.WOTS_LEN2);

        assertTrue("w=" + engine.WOTS_W + " n=" + engine.N, Arrays.areEqual(expected, wots.chainLengths(m)));
    }

    private static void roundTrip(SLHDSAEngine engine)
    {
        byte[] skSeed = new byte[engine.N];
        byte[] pkSeed = new byte[engine.N];
        byte[] m = new byte[engine.N];
        random.nextBytes(skSeed);
        random.nextBytes(pkSeed);
        random.nextBytes(m);

        engine.init(pkSeed);
        WotsPlus wots = new WotsPlus(engine);

        ADRS adrs = new ADRS();
        adrs.setKeyPairAddress(3);

        byte[] pk = wots.pkGen(skSeed, pkSeed, new ADRS(adrs));
        byte[] sig = wots.sign(m, skSeed, pkSeed, new ADRS(adrs));

        String label = "w=" + engine.WOTS_W + " n=" + engine.N;
        assertTrue(label, Arrays.areEqual(pk, wots.pkFromSig(sig, m, pkSeed, new ADRS(adrs))));

        m[0] ^= 1;
        assertFalse(label, Arrays.areEqual(pk, wots.pkFromSig(sig, m, pkSeed, new ADRS(adrs))));
    }

    /**
     * FIPS 205 Algorithms 4 and 7: the message in base 2^lgw followed by the checksum, shifted left by
     * (8 - ((len2 * lgw) mod 8)) mod 8 and encoded in ceil(len2 * lgw / 8) bytes, in base 2^lgw.
     */
    private static int[] fips205ChainLengths(byte[] m, int lgw, int len1, int len2)
    {
        int w = 1 << lgw;
        int[] lengths = new int[len1 + len2];

        int csum = 0;
        for (int i = 0; i < len1; i++)
        {
            lengths[i] = bits(m, i * lgw, lgw);
            csum += w - 1 - lengths[i];
        }

        csum <<= (8 - ((len2 * lgw) % 8)) % 8;

        byte[] csumBytes = new byte[(len2 * lgw + 7) / 8];
        for (int i = csumBytes.length - 1; i >= 0; i--)
        {
            csumBytes[i] = (byte)csum;
            csum >>>= 8;
        }

        for (int i = 0; i < len2; i++)
        {
            lengths[len1 + i] = bits(csumBytes, i * lgw, lgw);
        }

        return lengths;
    }

    // the count bits of x starting at bit position pos, most significant bit first
    private static int bits(byte[] x, int pos, int count)
    {
        int v = 0;
        for (int i = pos; i < pos + count; i++)
        {
            v = (v << 1) | ((x[i / 8] >>> (7 - (i % 8))) & 1);
        }
        return v;
    }
}
