package org.bouncycastle.crypto.kems.mlkem;

import java.util.Random;

import junit.framework.TestCase;

/**
 * Checks PolyVec.pointwiseAccumulate, with the products of PolyVec.mulCache, against the exact value:
 * the sum over the vectors of the products modulo X^2 - r, times -2^-32, with r the root of the pair of
 * coefficients. The extreme cases put the first vector at +-4095, the largest 12-bit value, against the
 * second at 0, q and +-14,984, the bound of an NTT without its final reduction, with k up to 4. The result is in [-(q + 1) / 2, q / 2], the inverse NTT's input
 * condition. Also checks whole polynomial products, against the schoolbook product mod X^256 + 1.
 */
public class PointwiseAccumulateTest
    extends TestCase
{
    private static final int N = MLKEMEngine.N;
    private static final int Q = MLKEMEngine.Q;
    private static final int MIN = -(Q + 1) / 2, MAX = Q / 2;
    private static final int M32 = (int)(((-(1L << 32)) % Q + Q) % Q); // -2^32 mod q

    private static int mod(long x)
    {
        return (int)(((x % Q) + Q) % Q);
    }

    private static int pow(int base, int e)
    {
        int r = 1;
        for (int i = 0; i < e; i++)
        {
            r = r * base % Q;
        }
        return r;
    }

    private static int brv7(int x)
    {
        int r = 0;
        for (int i = 0; i < 7; i++)
        {
            r = (r << 1) | ((x >> i) & 1);
        }
        return r;
    }

    private static PolyVec random(int k, int lo, int hi, Random random)
    {
        PolyVec v = new PolyVec(k);
        for (int i = 0; i < k; i++)
        {
            for (int j = 0; j < N; j++)
            {
                v.getVectorIndex(i).setCoeffIndex(j, (short)(lo + random.nextInt(hi - lo + 1)));
            }
        }
        return v;
    }

    private static PolyVec filled(int k, int value)
    {
        PolyVec v = new PolyVec(k);
        for (int i = 0; i < k; i++)
        {
            for (int j = 0; j < N; j++)
            {
                v.getVectorIndex(i).setCoeffIndex(j, (short)value);
            }
        }
        return v;
    }

    /** The exact coefficients of the sum of the products, times -2^-32 mod q. */
    private static int[] expected(PolyVec a, PolyVec b)
    {
        int inv = pow(M32, Q - 2);
        int[] r = new int[N];
        for (int p = 0; p < N / 2; p++)
        {
            int root = pow(17, brv7(64 + (p >> 1)));
            if ((p & 1) != 0)
            {
                root = Q - root;
            }
            long c0 = 0, c1 = 0;
            for (int i = 0; i < a.vec.length; i++)
            {
                short[] x = a.getVectorIndex(i).getCoeffs();
                short[] y = b.getVectorIndex(i).getCoeffs();
                long a0 = x[2 * p], a1 = x[2 * p + 1], b0 = y[2 * p], b1 = y[2 * p + 1];
                c0 += a0 * b0 + a1 * b1 * root;
                c1 += a0 * b1 + a1 * b0;
            }
            r[2 * p] = mod((long)mod(c0) * inv);
            r[2 * p + 1] = mod((long)mod(c1) * inv);
        }
        return r;
    }

    private static void check(String name, PolyVec a, PolyVec b)
    {
        Poly out = new Poly();
        PolyVec.pointwiseAccumulate(out, a, b.mulCache());
        int[] expected = expected(a, b);
        for (int j = 0; j < N; j++)
        {
            int r = out.getCoeffIndex(j);
            assertTrue(name + " coefficient " + j + ": " + r, r >= MIN && r <= MAX);
            assertEquals(name + " coefficient " + j, expected[j], mod(r));
        }
    }

    public void testRandom()
    {
        Random random = new Random(1);
        for (int k = 2; k <= 4; k++)
        {
            for (int n = 0; n < 50; n++)
            {
                check("k = " + k, random(k, -4095, 4095, random), random(k, 0, Q, random));
                check("k = " + k + ", unreduced", random(k, -4095, 4095, random), random(k, -14984, 14984, random));
            }
        }
    }

    public void testExtremes()
    {
        int[] as = { -4095, 0, 4095 };
        int[] bs = { -14984, 0, 1, Q - 1, Q, 14984 };
        for (int k = 2; k <= 4; k++)
        {
            for (int i = 0; i < as.length; i++)
            {
                for (int j = 0; j < bs.length; j++)
                {
                    check("k = " + k + ", a = " + as[i] + ", b = " + bs[j], filled(k, as[i]), filled(k, bs[j]));
                }
            }
        }
    }

    /**
     * Polynomials in their NTT form, through the base multiplication and the inverse NTT, give the sum of
     * the products mod X^256 + 1; removePlantardFactor gives the product's NTT form itself.
     */
    public void testProduct()
    {
        Random random = new Random(2);
        for (int k = 2; k <= 4; k++)
        {
            for (int n = 0; n < 5; n++)
            {
                PolyVec a = random(k, 0, Q - 1, random);
                PolyVec b = random(k, -2, 2, random);
                long[] sum = new long[N];
                for (int i = 0; i < k; i++)
                {
                    short[] x = a.getVectorIndex(i).getCoeffs();
                    short[] y = b.getVectorIndex(i).getCoeffs();
                    for (int s = 0; s < N; s++)
                    {
                        for (int t = 0; t < N; t++)
                        {
                            int d = s + t;
                            sum[d & (N - 1)] += d < N ? (long)x[s] * y[t] : -((long)x[s] * y[t]);
                        }
                    }
                }
                a.polyVecNtt();
                b.polyVecNtt();

                Poly product = new Poly();
                PolyVec.pointwiseAccumulate(product, a, b.mulCache());
                Poly domain = new Poly();
                PolyVec.pointwiseAccumulate(domain, a, b.mulCache());
                domain.removePlantardFactor();

                product.polyInverseNtt();
                Poly exact = new Poly();
                for (int j = 0; j < N; j++)
                {
                    assertEquals("k = " + k + " coefficient " + j, mod(sum[j]), mod(product.getCoeffIndex(j)));
                    exact.setCoeffIndex(j, (short)mod(sum[j]));
                }
                exact.polyNtt();
                for (int j = 0; j < N; j++)
                {
                    assertEquals("k = " + k + " NTT coefficient " + j, mod(exact.getCoeffIndex(j)),
                        mod(domain.getCoeffIndex(j)));
                }
            }
        }
    }

    /** Clearing a cache overwrites its products, and a product with it afterwards fails. */
    public void testClearedCache()
    {
        Random random = new Random(4);
        PolyVec a = random(3, -4095, 4095, random), b = random(3, 0, Q, random);
        PolyVec.MulCache cache = b.mulCache();
        short[][] products = (short[][])cache.products.clone();
        cache.clear();
        for (int i = 0; i < products.length; i++)
        {
            assertNull(cache.products[i]);
            for (int j = 0; j < products[i].length; j++)
            {
                assertEquals(0, products[i][j]);
            }
        }
        try
        {
            PolyVec.pointwiseAccumulate(new Poly(), a, cache);
            fail("product with a cleared cache");
        }
        catch (NullPointerException e)
        {
            // expected
        }
    }
}
