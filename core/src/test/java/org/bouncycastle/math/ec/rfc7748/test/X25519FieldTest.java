package org.bouncycastle.math.ec.rfc7748.test;

import java.math.BigInteger;
import java.security.SecureRandom;

import junit.framework.TestCase;
import org.bouncycastle.math.ec.rfc7748.X25519Field;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.encoders.Hex;

public class X25519FieldTest
    extends TestCase
{
    private static final BigInteger P = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19));

    // The position and size in bits of each limb
    private static final int[] LIMB_OFFSETS = { 0, 26, 52, 77, 103, 128, 154, 180, 205, 231 };
    private static final int[] LIMB_BITS = { 26, 26, 25, 26, 25, 26, 26, 25, 26, 25 };

    // i == 2^((p - 1)/4), the square root of -1 that sqrtRatio is documented to use
    private static final String ROOT_NEG_ONE = "2b8324804fc1df0b2b4d00993dfbd7a72f431806ad2fe478c4ee1b274a0ea0b0";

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

    public void testNormalize()
    {
        int[] p = toLimbs(P);

        // The values from P to 2^255 - 1, whose limbs are all in range without being reduced
        for (int d = 0; d < 19; ++d)
        {
            checkNormalize(toLimbs(P.add(BigInteger.valueOf(d))));
        }

        // Values at either end of the range, held as limbs that are far from reduced
        for (int k = 0; k < 2000; ++k)
        {
            BigInteger v = BigInteger.valueOf(RANDOM.nextInt(64));
            if ((k & 1) != 0)
            {
                v = P.subtract(BigInteger.ONE).subtract(v);
            }

            // Add a small multiple of P, then move part of each limb into the next one
            int[] x = toLimbs(v);
            int m = RANDOM.nextInt(7) - 3;
            for (int i = 0; i < X25519Field.SIZE; ++i)
            {
                x[i] += m * p[i];
            }
            for (int i = 0; i < X25519Field.SIZE - 1; ++i)
            {
                int c = RANDOM.nextInt(16) - 8;
                x[i] += c << LIMB_BITS[i];
                x[i + 1] -= c;
            }

            checkNormalize(x);
        }

        // Any limbs at all, favouring the extremes
        int[] extremes = { Integer.MIN_VALUE, Integer.MIN_VALUE + 1, -1, 0, 1, Integer.MAX_VALUE - 1,
            Integer.MAX_VALUE };

        for (int j = 0; j < extremes.length; ++j)
        {
            int[] x = X25519Field.create();
            for (int i = 0; i < X25519Field.SIZE; ++i)
            {
                x[i] = extremes[j];
            }

            checkNormalize(x);
        }

        for (int k = 0; k < 2000; ++k)
        {
            int[] x = X25519Field.create();
            for (int i = 0; i < X25519Field.SIZE; ++i)
            {
                x[i] = RANDOM.nextInt(2) == 0 ? RANDOM.nextInt() : extremes[RANDOM.nextInt(extremes.length)];
            }

            checkNormalize(x);
        }
    }

    public void testSqrtRatio()
    {
        int[] i = X25519Field.create();
        X25519Field.decode255(Arrays.reverse(Hex.decodeStrict(ROOT_NEG_ONE)), i);

        int squares = 0, nonSquares = 0;
        for (int k = 0; k < 1000; ++k)
        {
            int[] u = randomElement();
            int[] v = randomElement();
            String text = "u = " + encode(u) + ", v = " + encode(v);

            int[] z = X25519Field.create();
            int isSquare = X25519Field.sqrtRatio(u, v, z);
            assertTrue(text, isSquare == 0 || isSquare == -1);

            int[] t = X25519Field.create();
            assertEquals(text, X25519Field.sqrtRatioVar(u, v, t), isSquare != 0);

            // v * z^2 == u if u/v is a square, otherwise v * z^2 == i * u
            int[] expected = X25519Field.create();
            if (isSquare != 0)
            {
                X25519Field.copy(u, 0, expected, 0);
                ++squares;
            }
            else
            {
                X25519Field.mul(u, i, expected);
                ++nonSquares;
            }

            X25519Field.sqr(z, t);
            X25519Field.mul(t, v, t);
            assertEquals(text, encode(expected), encode(t));

            // The result may overwrite either input
            int[] a = X25519Field.create();
            X25519Field.copy(u, 0, a, 0);
            assertEquals(text, isSquare, X25519Field.sqrtRatio(a, v, a));
            assertEquals(text, encode(z), encode(a));

            X25519Field.copy(v, 0, a, 0);
            assertEquals(text, isSquare, X25519Field.sqrtRatio(u, a, a));
            assertEquals(text, encode(z), encode(a));
        }

        assertTrue(squares > 0 && nonSquares > 0);
    }

    public void testSqrtRatioUnreduced()
    {
        // Sums, differences and negations of reduced values, so with larger limbs of either sign
        for (int k = 0; k < 300; ++k)
        {
            int[] a = randomElement();
            int[] b = randomElement();
            int[] c = randomElement();

            int[] u = X25519Field.create();
            int[] v = X25519Field.create();
            switch (k % 3)
            {
            case 0:
                X25519Field.add(a, b, u);
                break;
            case 1:
                X25519Field.sub(a, b, u);
                break;
            default:
                X25519Field.negate(a, u);
                break;
            }
            if ((k & 1) == 0)
            {
                X25519Field.copy(c, 0, v, 0);
            }
            else
            {
                X25519Field.sub(c, a, v);
            }

            // The same values, fully reduced
            int[] ru = X25519Field.create();
            int[] rv = X25519Field.create();
            X25519Field.copy(u, 0, ru, 0);
            X25519Field.copy(v, 0, rv, 0);
            X25519Field.normalize(ru);
            X25519Field.normalize(rv);
            String text = "u = " + encode(ru) + ", v = " + encode(rv) + ", k = " + k;

            int[] z = X25519Field.create();
            int[] rz = X25519Field.create();
            int isSquare = X25519Field.sqrtRatio(u, v, z);
            assertEquals(text, X25519Field.sqrtRatio(ru, rv, rz), isSquare);
            assertEquals(text, encode(rz), encode(z));
        }
    }

    public void testSqrtRatioZero()
    {
        int[] zero = X25519Field.create();
        int[] one = X25519Field.create();
        X25519Field.one(one);
        int[] u = randomElement();
        int[] z = X25519Field.create();

        // 0/v is a square, with root zero (also if v is zero)
        assertEquals(-1, X25519Field.sqrtRatio(zero, one, z));
        X25519Field.normalize(z);
        assertTrue(X25519Field.isZeroVar(z));
        assertEquals(-1, X25519Field.sqrtRatio(zero, u, z));
        X25519Field.normalize(z);
        assertTrue(X25519Field.isZeroVar(z));
        X25519Field.one(z);
        assertEquals(-1, X25519Field.sqrtRatio(zero, zero, z));
        X25519Field.normalize(z);
        assertTrue(X25519Field.isZeroVar(z));

        // u/0 is reported as not a square, with result zero
        X25519Field.one(z);
        assertEquals(0, X25519Field.sqrtRatio(one, zero, z));
        X25519Field.normalize(z);
        assertTrue(X25519Field.isZeroVar(z));
        X25519Field.one(z);
        assertEquals(0, X25519Field.sqrtRatio(u, zero, z));
        X25519Field.normalize(z);
        assertTrue(X25519Field.isZeroVar(z));
    }

    private static void checkNormalize(int[] x)
    {
        // The result must be the one fully reduced representation, limb for limb
        String text = "x = " + toString(x);
        int[] expected = toLimbs(toBigInteger(x).mod(P));

        int[] z = X25519Field.create();
        X25519Field.copy(x, 0, z, 0);
        X25519Field.normalize(z);
        assertTrue(text, Arrays.areEqual(expected, z));
    }

    private static String encode(int[] x)
    {
        int[] t = X25519Field.create();
        X25519Field.copy(x, 0, t, 0);
        X25519Field.normalize(t);

        byte[] bs = new byte[32];
        X25519Field.encode(t, bs);
        return Hex.toHexString(Arrays.reverse(bs));
    }

    private static int[] randomElement()
    {
        byte[] bs = new byte[32];
        int[] x = X25519Field.create();
        do
        {
            RANDOM.nextBytes(bs);
            X25519Field.decode255(bs, x);

            int[] t = X25519Field.create();
            X25519Field.copy(x, 0, t, 0);
            X25519Field.normalize(t);
            if (!X25519Field.isZeroVar(t))
            {
                return x;
            }
        }
        while (true);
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

    private static int[] toLimbs(BigInteger v)
    {
        // The limbs, all in range, for a value in [0, 2^255); they are the fully reduced ones if it is below P
        int[] x = X25519Field.create();
        for (int i = 0; i < X25519Field.SIZE; ++i)
        {
            x[i] = v.shiftRight(LIMB_OFFSETS[i]).intValue() & ((1 << LIMB_BITS[i]) - 1);
        }
        return x;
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
