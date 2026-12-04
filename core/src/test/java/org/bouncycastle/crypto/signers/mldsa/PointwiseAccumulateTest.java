package org.bouncycastle.crypto.signers.mldsa;

import java.math.BigInteger;
import java.util.Random;

import junit.framework.TestCase;
import org.bouncycastle.crypto.params.MLDSAParameters;

/**
 * Checks Poly.pointwiseAccountMontgomery (the matrix-vector product of ML-DSA) against the exact
 * value: every output is u . v * 2^-32 mod q and lies in (-q, q). The extreme cases put a row of A at
 * its largest value, q - 1, against vector entries of +-(9q - 1), the bound of the NTT's output for
 * a short input, with L up to 7.
 */
public class PointwiseAccumulateTest
    extends TestCase
{
    private static final int Q = MLDSAEngine.DilithiumQ;
    private static final BigInteger BQ = BigInteger.valueOf(Q);
    private static final BigInteger INV_R = BigInteger.ONE.shiftLeft(32).modInverse(BQ);

    public void testRandom()
    {
        Random random = new Random(1);
        MLDSAParameters[] params = { MLDSAParameters.ml_dsa_44, MLDSAParameters.ml_dsa_65, MLDSAParameters.ml_dsa_87 };
        for (int p = 0; p < params.length; p++)
        {
            for (int n = 0; n < 50; n++)
            {
                check(MLDSAEngine.getInstance(params[p], null), random, 0, 0);
            }
        }
    }

    public void testExtremes()
    {
        Random random = new Random(2);
        MLDSAEngine engine = MLDSAEngine.getInstance(MLDSAParameters.ml_dsa_87, null);
        int[] us = { 0, 1, Q - 1 };
        int[] vs = { 9 * Q - 1, -(9 * Q - 1), 1, -1 };
        for (int i = 0; i < us.length; i++)
        {
            for (int j = 0; j < vs.length; j++)
            {
                check(engine, random, us[i], vs[j]);
            }
        }
    }

    /**
     * u, v: a fixed value for every coefficient, or 0 for random ones (u in [0, q), v in (-9q, 9q)).
     */
    private static void check(MLDSAEngine engine, Random random, int u, int v)
    {
        int L = engine.getDilithiumL();
        PolyVec a = new PolyVec(engine, L), b = new PolyVec(engine, L);
        for (int i = 0; i < L; i++)
        {
            for (int j = 0; j < MLDSAEngine.DilithiumN; j++)
            {
                a.getVectorIndex(i).setCoeffIndex(j, u != 0 ? u : random.nextInt(Q));
                b.getVectorIndex(i).setCoeffIndex(j, v != 0 ? v : random.nextInt(18 * Q - 1) - (9 * Q - 1));
            }
        }

        Poly out = new Poly(engine);
        out.pointwiseAccountMontgomery(a, b);
        for (int j = 0; j < MLDSAEngine.DilithiumN; j++)
        {
            BigInteger sum = BigInteger.ZERO;
            for (int i = 0; i < L; i++)
            {
                sum = sum.add(BigInteger.valueOf((long)a.getVectorIndex(i).getCoeffIndex(j) * b.getVectorIndex(i).getCoeffIndex(j)));
            }
            int r = out.getCoeffIndex(j);
            assertTrue("coefficient " + j + " = " + r + " out of (-q, q)", r > -Q && r < Q);
            assertEquals("coefficient " + j, sum.multiply(INV_R).mod(BQ).intValue(), BigInteger.valueOf(r).mod(BQ).intValue());
        }
    }
}
