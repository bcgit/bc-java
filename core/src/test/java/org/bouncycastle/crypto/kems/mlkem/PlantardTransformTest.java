package org.bouncycastle.crypto.kems.mlkem;

import java.util.Random;

import junit.framework.TestCase;
import org.bouncycastle.util.Arrays;

/**
 * Checks PlantardTransform against the definition of the ML-KEM NTT, evaluated directly mod q: output
 * pair i of the forward transform is the input polynomial modulo X^2 - r_i, r_i = 17^(2 brv7(i) + 1).
 * The inverse also multiplies by -2^32, the factor that the base multiplication leaves behind.
 */
public class PlantardTransformTest
    extends TestCase
{
    private static final int N = MLKEMEngine.N;
    private static final int Q = MLKEMEngine.Q;
    private static final int MIN = -(Q + 1) / 2, MAX = Q / 2;          // the range of a Plantard result
    private static final int M32 = (int)(((-(1L << 32)) % Q + Q) % Q); // -2^32 mod q
    private static final int RANDOM_INPUTS = 300;

    // r_i^j and r_i^-j for i, j < 128
    private static final int[][] POWERS = new int[N / 2][N / 2];
    private static final int[][] INV_POWERS = new int[N / 2][N / 2];

    static
    {
        for (int i = 0; i < N / 2; i++)
        {
            int root = pow(17, 2 * brv7(i) + 1);
            int invRoot = pow(root, Q - 2);
            POWERS[i][0] = 1;
            INV_POWERS[i][0] = 1;
            for (int j = 1; j < N / 2; j++)
            {
                POWERS[i][j] = POWERS[i][j - 1] * root % Q;
                INV_POWERS[i][j] = INV_POWERS[i][j - 1] * invRoot % Q;
            }
        }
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

    private static int mod(long x)
    {
        return (int)(((x % Q) + Q) % Q);
    }

    private static int[] forward(short[] f)
    {
        int[] r = new int[N];
        for (int i = 0; i < N / 2; i++)
        {
            long c0 = 0, c1 = 0;
            for (int j = 0; j < N / 2; j++)
            {
                c0 += f[2 * j] * POWERS[i][j];
                c1 += f[2 * j + 1] * POWERS[i][j];
            }
            r[2 * i] = mod(c0);
            r[2 * i + 1] = mod(c1);
        }
        return r;
    }

    private static int[] inverse(short[] f)
    {
        int scale = mod((long)M32 * pow(128, Q - 2));
        int[] r = new int[N];
        for (int j = 0; j < N / 2; j++)
        {
            long c0 = 0, c1 = 0;
            for (int i = 0; i < N / 2; i++)
            {
                c0 += f[2 * i] * INV_POWERS[i][j];
                c1 += f[2 * i + 1] * INV_POWERS[i][j];
            }
            r[2 * j] = mod((long)mod(c0) * scale);
            r[2 * j + 1] = mod((long)mod(c1) * scale);
        }
        return r;
    }

    private static short[] filled(int value)
    {
        short[] r = new short[N];
        Arrays.fill(r, (short)value);
        return r;
    }

    /**
     * Random inputs over [lo, hi], inputs that are lo or hi everywhere, and lo and hi chosen by each bit
     * of the index, and inputs with a single coefficient at lo or hi in every position.
     */
    private static short[][] inputs(int lo, int hi, long seed)
    {
        Random random = new Random(seed);
        short[][] in = new short[RANDOM_INPUTS + 2 + 8 + 2 * N][];
        int n = 0;
        for (int i = 0; i < RANDOM_INPUTS; i++)
        {
            in[n] = new short[N];
            for (int j = 0; j < N; j++)
            {
                in[n][j] = (short)(lo + random.nextInt(hi - lo + 1));
            }
            n++;
        }
        in[n++] = filled(lo);
        in[n++] = filled(hi);
        for (int bit = 0; bit < 8; bit++)
        {
            in[n] = new short[N];
            for (int j = 0; j < N; j++)
            {
                in[n][j] = (short)(((j >> bit) & 1) == 0 ? lo : hi);
            }
            n++;
        }
        for (int j = 0; j < N; j++)
        {
            in[n] = new short[N];
            in[n++][j] = (short)lo;
            in[n] = new short[N];
            in[n++][j] = (short)hi;
        }
        return in;
    }

    public void testForward()
    {
        // the callers transform short vectors, decompressed ciphertexts and, through these, up to q
        short[][] in = inputs(-Q, Q, 1L);
        int bound = Q + 7 * ((Q + 1) / 2);
        for (int n = 0; n < in.length; n++)
        {
            short[] r = Arrays.clone(in[n]);
            PlantardTransform.ntt(r);
            int[] expected = forward(in[n]);
            for (int j = 0; j < N; j++)
            {
                assertTrue("input " + n + " coefficient " + j + ": " + r[j], Math.abs(r[j]) <= bound);
                assertEquals("input " + n + " coefficient " + j, expected[j], mod(r[j]));
            }
        }
    }

    public void testInverse()
    {
        short[][] in = inputs(MIN, MAX, 2L);
        for (int n = 0; n < in.length; n++)
        {
            short[] r = Arrays.clone(in[n]);
            PlantardTransform.invNtt(r);
            int[] expected = inverse(in[n]);
            for (int j = 0; j < N; j++)
            {
                assertTrue("input " + n + " coefficient " + j + ": " + r[j], r[j] >= MIN && r[j] <= MAX);
                assertEquals("input " + n + " coefficient " + j, expected[j], mod(r[j]));
            }
        }
    }

    /**
     * The len = 16 sum adds 16 inputs in a short before its Barrett reduction. Inputs from -2048 to 2047
     * keep it inside a short and the result exact, with room around [MIN, MAX], the range the inverse
     * transform is given; q everywhere, inside the range [0, q] of Poly.reduce(), does not, so the
     * precondition of Poly.polyInverseNtt is needed.
     */
    public void testInverseInputRange()
    {
        assertTrue(exactInverse(filled(-2048)));
        assertTrue(exactInverse(filled(2047)));
        assertFalse(exactInverse(filled(Q)));
    }

    private static boolean exactInverse(short[] in)
    {
        short[] r = Arrays.clone(in);
        PlantardTransform.invNtt(r);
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
