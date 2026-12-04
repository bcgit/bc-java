package org.bouncycastle.crypto.signers.mldsa;

import java.util.Random;

import junit.framework.TestCase;
import org.bouncycastle.util.Arrays;

/**
 * Checks MergedLayerNtt against the definition of the ML-DSA NTT, evaluated directly mod q: output i of
 * the forward transform is the input polynomial at 1753^(2 brv8(i) + 1), and the inverse multiplies by
 * 2^32 besides, the Montgomery factor. Also checks that both give, value for value, what the layers give
 * when they are run one after the other, that the inverse is exact for inputs within 2^23 of 0, and that
 * its results are within q / 2 + 20,989 of 0 whatever the input, which signing relies on.
 */
public class MergedLayerNttTest
    extends TestCase
{
    private static final int N = MLDSAEngine.DilithiumN;
    private static final int Q = MLDSAEngine.DilithiumQ;
    private static final int RANDOM_INPUTS = 60;
    private static final int LAYER_INPUTS = 1000;
    private static final int INV_BOUND = (Q + 41978) / 2; // q / 2 + 20,989

    private static int mod(long x)
    {
        return (int)(((x % Q) + Q) % Q);
    }

    private static int pow(long base, int e)
    {
        long r = 1, b = base % Q;
        for (; e != 0; e >>= 1)
        {
            if ((e & 1) != 0)
            {
                r = r * b % Q;
            }
            b = b * b % Q;
        }
        return (int)r;
    }

    private static int brv8(int x)
    {
        int r = 0;
        for (int i = 0; i < 8; i++)
        {
            r = (r << 1) | ((x >> i) & 1);
        }
        return r;
    }

    private static int[] forward(int[] f)
    {
        int[] r = new int[N];
        for (int i = 0; i < N; i++)
        {
            long root = pow(1753, 2 * brv8(i) + 1), p = 1, sum = 0;
            for (int j = 0; j < N; j++)
            {
                sum = (sum + mod(f[j]) * p) % Q;
                p = p * root % Q;
            }
            r[i] = (int)sum;
        }
        return r;
    }

    private static int[] inverse(int[] f)
    {
        long scale = mod((1L << 32) % Q * pow(N, Q - 2));
        int[] r = new int[N];
        long[] sums = new long[N];
        for (int i = 0; i < N; i++)
        {
            long root = pow(pow(1753, 2 * brv8(i) + 1), Q - 2), p = 1;
            for (int j = 0; j < N; j++)
            {
                sums[j] = (sums[j] + mod(f[i]) * p) % Q;
                p = p * root % Q;
            }
        }
        for (int j = 0; j < N; j++)
        {
            r[j] = (int)(sums[j] * scale % Q);
        }
        return r;
    }

    private static void layerNtt(int[] r)
    {
        int k = 0;
        for (int len = 128; len > 0; len >>= 1)
        {
            for (int start = 0; start < N; start += 2 * len)
            {
                int zeta = Ntt.nttZetas[++k];
                for (int j = start; j < start + len; j++)
                {
                    int t = Reduce.montgomeryReduce((long)zeta * r[j + len]);
                    r[j + len] = r[j] - t;
                    r[j] = r[j] + t;
                }
            }
        }
    }

    private static void layerInvNttToMont(int[] r)
    {
        int k = 256;
        for (int len = 1; len < N; len <<= 1)
        {
            for (int start = 0; start < N; start += 2 * len)
            {
                int zeta = -Ntt.nttZetas[--k];
                for (int j = start; j < start + len; j++)
                {
                    int t = r[j];
                    r[j] = t + r[j + len];
                    r[j + len] = Reduce.montgomeryReduce((long)zeta * (t - r[j + len]));
                }
            }
        }
        for (int j = 0; j < N; j++)
        {
            r[j] = Reduce.montgomeryReduce(41978L * r[j]);
        }
    }

    /**
     * Random inputs over (-q, q), q - 1 or 1 - q everywhere, both by each bit of the index, and a single
     * coefficient at q - 1 or 1 - q in every position.
     */
    private static int[][] inputs(long seed)
    {
        Random random = new Random(seed);
        int[][] in = new int[RANDOM_INPUTS + 2 + 8 + 2 * N][N];
        int n = 0;
        for (; n < RANDOM_INPUTS; n++)
        {
            for (int j = 0; j < N; j++)
            {
                in[n][j] = random.nextInt(2 * Q - 1) - (Q - 1);
            }
        }
        Arrays.fill(in[n++], Q - 1);
        Arrays.fill(in[n++], 1 - Q);
        for (int bit = 0; bit < 8; bit++)
        {
            for (int j = 0; j < N; j++)
            {
                in[n][j] = ((j >> bit) & 1) == 0 ? Q - 1 : 1 - Q;
            }
            n++;
        }
        for (int j = 0; j < N; j++)
        {
            in[n++][j] = Q - 1;
            in[n++][j] = 1 - Q;
        }
        return in;
    }

    public void testForward()
    {
        int[][] in = inputs(1L);
        for (int n = 0; n < in.length; n++)
        {
            int[] r = Arrays.clone(in[n]);
            MergedLayerNtt.ntt(r);
            int[] expected = forward(in[n]);
            for (int j = 0; j < N; j++)
            {
                assertTrue("input " + n + " coefficient " + j + ": " + r[j], Math.abs((long)r[j]) < 9L * Q);
                assertEquals("input " + n + " coefficient " + j, expected[j], mod(r[j]));
            }
        }
    }

    public void testInverse()
    {
        int[][] in = inputs(2L);
        for (int n = 0; n < in.length; n++)
        {
            int[] r = Arrays.clone(in[n]);
            MergedLayerNtt.invNttToMont(r);
            int[] expected = inverse(in[n]);
            for (int j = 0; j < N; j++)
            {
                assertTrue("input " + n + " coefficient " + j + ": " + r[j], Math.abs(r[j]) <= INV_BOUND);
                assertEquals("input " + n + " coefficient " + j, expected[j], mod(r[j]));
            }
        }
    }

    /** Over the whole int range, where the sums and products wrap: the same values as layer by layer. */
    public void testSameAsLayers()
    {
        Random random = new Random(3);
        for (int n = 0; n < LAYER_INPUTS; n++)
        {
            int[] f = new int[N];
            for (int j = 0; j < N; j++)
            {
                f[j] = random.nextInt();
            }
            int[] expected = Arrays.clone(f);
            int[] actual = Arrays.clone(f);
            layerNtt(expected);
            MergedLayerNtt.ntt(actual);
            assertTrue("forward, input " + n, Arrays.areEqual(expected, actual));

            expected = Arrays.clone(f);
            actual = Arrays.clone(f);
            layerInvNttToMont(expected);
            MergedLayerNtt.invNttToMont(actual);
            assertTrue("inverse, input " + n, Arrays.areEqual(expected, actual));
            for (int j = 0; j < N; j++)
            {
                assertTrue("inverse, input " + n + " coefficient " + j + ": " + actual[j],
                    Math.abs(actual[j]) <= INV_BOUND);
            }
        }
    }

    /**
     * Coefficient 0 of the inverse adds up all 256 inputs in an int before the final scaling: inputs within
     * 2^23 of 0 keep the sum inside an int and the result exact, and 2^23 everywhere does not.
     */
    public void testInverseInputRange()
    {
        assertTrue(exactInverse(filled((1 << 23) - 1)));
        assertTrue(exactInverse(filled(1 - (1 << 23))));
        assertFalse(exactInverse(filled(1 << 23)));
    }

    private static int[] filled(int value)
    {
        int[] r = new int[N];
        Arrays.fill(r, value);
        return r;
    }

    private static boolean exactInverse(int[] in)
    {
        int[] r = Arrays.clone(in);
        MergedLayerNtt.invNttToMont(r);
        int[] expected = inverse(in);
        for (int j = 0; j < N; j++)
        {
            if (expected[j] != mod(r[j]))
            {
                return false;
            }
        }
        return true;
    }
}
