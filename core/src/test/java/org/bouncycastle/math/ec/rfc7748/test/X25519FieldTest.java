package org.bouncycastle.math.ec.rfc7748.test;

import java.math.BigInteger;
import java.security.SecureRandom;

import junit.framework.TestCase;
import org.bouncycastle.math.ec.rfc7748.X25519Field;
import org.bouncycastle.util.Arrays;

public class X25519FieldTest
    extends TestCase
{
    private static final BigInteger P = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19));

    // The position and size in bits of each limb
    private static final int[] LIMB_OFFSETS = { 0, 26, 52, 77, 103, 128, 154, 180, 205, 231 };
    private static final int[] LIMB_BITS = { 26, 26, 25, 26, 25, 26, 26, 25, 26, 25 };

    private static final SecureRandom RANDOM = new SecureRandom();

    public void testMulSmall()
    {
        // The constants that the library uses, then some much larger ones
        int[] ys = { 1, 2, 19, 38, 121665, 121666, 486662, -486662, (1 << 24) + 1, Integer.MAX_VALUE >> 1 };

        for (int j = 0; j < ys.length; ++j)
        {
            int y = ys[j];
            boolean isSmall = y > -(1 << 20) && y < (1 << 20);

            for (int k = 0; k < 200; ++k)
            {
                int[] x = randomLimbs(isSmall ? 1 + (k & 1) : 1);
                BigInteger expected = toBigInteger(x).multiply(BigInteger.valueOf(y)).mod(P);
                String text = "y = " + y + ", x = " + toString(x);

                int[] z = X25519Field.create();
                X25519Field.mul(x, y, z);
                assertEquals(text, expected, toBigInteger(z).mod(P));

                if (isSmall)
                {
                    // The result is as for carry: only limbs 2, 4, 7, 9 can be out of range, and only by one
                    for (int i = 0; i < X25519Field.SIZE; ++i)
                    {
                        int slack = LIMB_BITS[i] == 25 ? 1 : 0;
                        assertTrue(text, z[i] >= -slack && z[i] <= (1 << LIMB_BITS[i]) - 1 + slack);
                    }
                }

                // The result may overwrite the input
                X25519Field.mul(x, y, x);
                assertTrue(text, Arrays.areEqual(z, x));
            }
        }
    }

    private static int[] randomLimbs(int magnitude)
    {
        // Limbs of either sign, each up to the given multiple of a fully reduced one (and often exactly that)
        int[] x = X25519Field.create();
        int sign = RANDOM.nextInt(3) - 1;
        for (int i = 0; i < X25519Field.SIZE; ++i)
        {
            int bound = magnitude * ((1 << LIMB_BITS[i]) - 1);
            int limb = RANDOM.nextInt(3) == 0 ? RANDOM.nextInt(bound) : bound;
            x[i] = (sign == 0 ? RANDOM.nextInt(2) * 2 - 1 : sign) * limb;
        }
        return x;
    }

    private static BigInteger toBigInteger(int[] x)
    {
        // The value of the limbs as they are, which need not be reduced (or non-negative)
        BigInteger v = BigInteger.ZERO;
        for (int i = 0; i < X25519Field.SIZE; ++i)
        {
            v = v.add(BigInteger.valueOf(x[i]).shiftLeft(LIMB_OFFSETS[i]));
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
