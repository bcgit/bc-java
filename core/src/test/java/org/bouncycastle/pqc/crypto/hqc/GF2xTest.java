package org.bouncycastle.pqc.crypto.hqc;

import java.util.Random;

import junit.framework.TestCase;
import org.bouncycastle.util.Arrays;

/**
 * Tests for HQC's GF(2)[X] / (X^n - 1) multiplication.
 * <p>
 * {@link GF2x#mul} is constant-time in its second operand only, so HQC passes secret values second. That relies on
 * the product not depending on the operand order, which is what is checked here.
 */
public class GF2xTest
    extends TestCase
{
    private static final int[] N = new int[]{ 17669, 35851, 57637 };

    public void testMulCommutes()
    {
        Random random = new Random(0x4851435F4D554CL);

        for (int i = 0; i < N.length; ++i)
        {
            GF2x gf2x = new GF2x(N[i]);

            for (int count = 0; count < 20; ++count)
            {
                long[] a = randomElement(random, N[i], gf2x);
                long[] b = (count == 0) ? sparseElement(random, N[i], gf2x) : randomElement(random, N[i], gf2x);
                long[] ab = gf2x.create();
                long[] ba = gf2x.create();

                gf2x.mul(a, b, ab);
                gf2x.mul(b, a, ba);

                assertTrue("n = " + N[i], Arrays.areEqual(ab, ba));
            }
        }
    }

    public void testMulByX()
    {
        Random random = new Random(0x4851435F58L);

        for (int i = 0; i < N.length; ++i)
        {
            int n = N[i];
            GF2x gf2x = new GF2x(n);
            long[] a = randomElement(random, n, gf2x);
            long[] x = gf2x.create();
            x[0] = 2L;

            long[] expected = gf2x.create();
            for (int bit = 0; bit < n; ++bit)
            {
                if ((a[bit >>> 6] & (1L << (bit & 63))) != 0)
                {
                    int to = (bit + 1) % n;
                    expected[to >>> 6] |= 1L << (to & 63);
                }
            }

            long[] ax = gf2x.create();
            long[] xa = gf2x.create();
            gf2x.mul(a, x, ax);
            gf2x.mul(x, a, xa);

            assertTrue("a * X, n = " + n, Arrays.areEqual(expected, ax));
            assertTrue("X * a, n = " + n, Arrays.areEqual(expected, xa));
        }
    }

    private static long[] randomElement(Random random, int n, GF2x gf2x)
    {
        long[] z = gf2x.create();
        for (int i = 0; i < z.length; ++i)
        {
            z[i] = random.nextLong();
        }
        z[z.length - 1] &= (1L << (n & 63)) - 1L;
        return z;
    }

    private static long[] sparseElement(Random random, int n, GF2x gf2x)
    {
        long[] z = gf2x.create();
        for (int i = 0; i < 66; ++i)
        {
            int bit = random.nextInt(n);
            z[bit >>> 6] |= 1L << (bit & 63);
        }
        return z;
    }
}
