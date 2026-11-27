package org.bouncycastle.math.ec.rfc7748.test;

import java.math.BigInteger;
import java.security.SecureRandom;

import junit.framework.TestCase;
import org.bouncycastle.math.ec.rfc7748.X448Field;
import org.bouncycastle.util.Arrays;

public class X448FieldTest
    extends TestCase
{
    private static final BigInteger P =
        BigInteger.ONE.shiftLeft(448).subtract(BigInteger.ONE.shiftLeft(224)).subtract(BigInteger.ONE);

    private static final SecureRandom RANDOM = new SecureRandom();

    public void testMulSmall()
    {
        /*
         * The constants that the library uses, then some much larger ones, up to Integer.MAX_VALUE: mul takes y as a
         * non-negative int. (bc-csharp, where y is a uint, passes the same algorithm with y up to 2^32 - 1.)
         */
        int[] ys = { 1, 2, 4, 39081, 39082, 156326, (1 << 26) + 1, Integer.MAX_VALUE };

        for (int j = 0; j < ys.length; ++j)
        {
            int y = ys[j];
            boolean isSmall = y < (1 << 20);

            for (int k = 0; k < 200; ++k)
            {
                int[] x = randomLimbs(1 + (k & 1));
                BigInteger expected = toBigInteger(x).multiply(BigInteger.valueOf(y)).mod(P);
                String text = "y = " + y + ", x = " + toString(x);

                int[] z = X448Field.create();
                X448Field.mul(x, y, z);
                assertEquals(text, expected, toBigInteger(z).mod(P));

                if (isSmall)
                {
                    // The result is as for carry: only limbs 1, 5, 9, 13 can be out of range, and only by one
                    for (int i = 0; i < X448Field.SIZE; ++i)
                    {
                        int slack = (i & 3) == 1 ? 1 : 0;
                        assertTrue(text, z[i] >= 0 && z[i] <= 0x0FFFFFFF + slack);
                    }
                }

                // The result may overwrite the input
                X448Field.mul(x, y, x);
                assertTrue(text, Arrays.areEqual(z, x));
            }
        }
    }

    private static int[] randomLimbs(int magnitude)
    {
        // Non-negative limbs, each up to the given multiple of a fully reduced one (and often exactly that)
        int[] x = X448Field.create();
        int bound = magnitude * ((1 << 28) - 1);
        for (int i = 0; i < X448Field.SIZE; ++i)
        {
            x[i] = RANDOM.nextInt(3) == 0 ? RANDOM.nextInt(bound) : bound;
        }
        return x;
    }

    private static BigInteger toBigInteger(int[] x)
    {
        // The value of the limbs as they are, which need not be reduced
        BigInteger v = BigInteger.ZERO;
        for (int i = 0; i < X448Field.SIZE; ++i)
        {
            v = v.add(BigInteger.valueOf(x[i] & 0xFFFFFFFFL).shiftLeft(28 * i));
        }
        return v;
    }

    private static String toString(int[] x)
    {
        StringBuffer sb = new StringBuffer();
        for (int i = 0; i < x.length; ++i)
        {
            if (i > 0)
            {
                sb.append(',');
            }
            sb.append(x[i]);
        }
        return sb.toString();
    }
}
