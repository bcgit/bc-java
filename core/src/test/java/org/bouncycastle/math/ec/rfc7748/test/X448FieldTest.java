package org.bouncycastle.math.ec.rfc7748.test;

import java.math.BigInteger;
import java.security.SecureRandom;

import junit.framework.TestCase;
import org.bouncycastle.math.ec.rfc7748.X448Field;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.encoders.Hex;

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

    public void testNormalize()
    {
        int[] p = toLimbs(P);

        // Values from P to 2^448 - 1 (both included), whose limbs are all in range without being reduced
        BigInteger gap = BigInteger.ONE.shiftLeft(224);
        BigInteger[] ds = { BigInteger.ZERO, BigInteger.ONE, gap.subtract(BigInteger.ONE), gap };
        for (int j = 0; j < ds.length; ++j)
        {
            checkNormalize(toLimbs(P.add(ds[j])));
        }

        // Values at either end of the range, held as limbs that are far from reduced
        for (int k = 0; k < 2000; ++k)
        {
            BigInteger v = BigInteger.valueOf(RANDOM.nextInt(64));
            if ((k & 1) != 0)
            {
                v = P.subtract(BigInteger.ONE).subtract(v);
            }

            // Add a small multiple of P, then move part of each limb into the one before it (limbs are unsigned)
            int[] x = toLimbs(v);
            int m = RANDOM.nextInt(16);
            for (int i = 0; i < X448Field.SIZE; ++i)
            {
                x[i] += m * p[i];
            }
            for (int i = 0; i < X448Field.SIZE - 1; ++i)
            {
                long room = Math.min((0xFFFFFFFFL - (x[i] & 0xFFFFFFFFL)) >>> 28, x[i + 1] & 0xFFFFFFFFL);
                int c = RANDOM.nextInt((int)Math.min(room, 15L) + 1);
                x[i] += c << 28;
                x[i + 1] -= c;
            }

            checkNormalize(x);
        }

        // Any limbs at all, favouring the extremes
        int[] extremes = { 0, 1, 0x0FFFFFFF, 0x10000000, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFE, 0xFFFFFFFF };

        for (int j = 0; j < extremes.length; ++j)
        {
            int[] x = X448Field.create();
            for (int i = 0; i < X448Field.SIZE; ++i)
            {
                x[i] = extremes[j];
            }

            checkNormalize(x);
        }

        for (int k = 0; k < 2000; ++k)
        {
            int[] x = X448Field.create();
            for (int i = 0; i < X448Field.SIZE; ++i)
            {
                x[i] = RANDOM.nextInt(2) == 0 ? RANDOM.nextInt() : extremes[RANDOM.nextInt(extremes.length)];
            }

            checkNormalize(x);
        }
    }

    public void testSqrtRatio()
    {
        int squares = 0, nonSquares = 0;
        for (int k = 0; k < 1000; ++k)
        {
            int[] u = randomElement();
            int[] v = randomElement();
            String text = "u = " + encode(u) + ", v = " + encode(v);

            int[] z = X448Field.create();
            int isSquare = X448Field.sqrtRatio(u, v, z);
            assertTrue(text, isSquare == 0 || isSquare == -1);

            int[] t = X448Field.create();
            assertEquals(text, X448Field.sqrtRatioVar(u, v, t), isSquare != 0);

            // v * z^2 == u if u/v is a square, otherwise v * z^2 == -u
            int[] expected = X448Field.create();
            if (isSquare != 0)
            {
                X448Field.copy(u, 0, expected, 0);
                ++squares;
            }
            else
            {
                X448Field.negate(u, expected);
                ++nonSquares;
            }

            X448Field.sqr(z, t);
            X448Field.mul(t, v, t);
            assertEquals(text, encode(expected), encode(t));

            // The result may overwrite either input
            int[] a = X448Field.create();
            X448Field.copy(u, 0, a, 0);
            assertEquals(text, isSquare, X448Field.sqrtRatio(a, v, a));
            assertEquals(text, encode(z), encode(a));

            X448Field.copy(v, 0, a, 0);
            assertEquals(text, isSquare, X448Field.sqrtRatio(u, a, a));
            assertEquals(text, encode(z), encode(a));
        }

        assertTrue(squares > 0 && nonSquares > 0);
    }

    public void testSqrtRatioUnreduced()
    {
        // Sums of reduced values, so with larger limbs
        for (int k = 0; k < 300; ++k)
        {
            int[] a = randomElement();
            int[] b = randomElement();
            int[] c = randomElement();

            int[] u = X448Field.create();
            int[] v = X448Field.create();
            X448Field.add(a, b, u);
            if ((k & 1) == 0)
            {
                X448Field.copy(c, 0, v, 0);
            }
            else
            {
                X448Field.add(c, a, v);
            }

            // The same values, fully reduced
            int[] ru = X448Field.create();
            int[] rv = X448Field.create();
            X448Field.copy(u, 0, ru, 0);
            X448Field.copy(v, 0, rv, 0);
            X448Field.normalize(ru);
            X448Field.normalize(rv);
            String text = "u = " + encode(ru) + ", v = " + encode(rv) + ", k = " + k;

            int[] z = X448Field.create();
            int[] rz = X448Field.create();
            int isSquare = X448Field.sqrtRatio(u, v, z);
            assertEquals(text, X448Field.sqrtRatio(ru, rv, rz), isSquare);
            assertEquals(text, encode(rz), encode(z));
        }
    }

    public void testSqrtRatioZero()
    {
        int[] zero = X448Field.create();
        int[] one = X448Field.create();
        X448Field.one(one);
        int[] u = randomElement();
        int[] z = X448Field.create();

        // 0/v is a square, with root zero (also if v is zero)
        assertEquals(-1, X448Field.sqrtRatio(zero, one, z));
        X448Field.normalize(z);
        assertTrue(X448Field.isZeroVar(z));
        assertEquals(-1, X448Field.sqrtRatio(zero, u, z));
        X448Field.normalize(z);
        assertTrue(X448Field.isZeroVar(z));
        X448Field.one(z);
        assertEquals(-1, X448Field.sqrtRatio(zero, zero, z));
        X448Field.normalize(z);
        assertTrue(X448Field.isZeroVar(z));

        // u/0 is reported as not a square, with result zero
        X448Field.one(z);
        assertEquals(0, X448Field.sqrtRatio(one, zero, z));
        X448Field.normalize(z);
        assertTrue(X448Field.isZeroVar(z));
        X448Field.one(z);
        assertEquals(0, X448Field.sqrtRatio(u, zero, z));
        X448Field.normalize(z);
        assertTrue(X448Field.isZeroVar(z));
    }

    private static void checkNormalize(int[] x)
    {
        // The result must be the one fully reduced representation, limb for limb
        String text = "x = " + toString(x);
        int[] expected = toLimbs(toBigInteger(x).mod(P));

        int[] z = X448Field.create();
        X448Field.copy(x, 0, z, 0);
        X448Field.normalize(z);
        assertTrue(text, Arrays.areEqual(expected, z));
    }

    private static String encode(int[] x)
    {
        int[] t = X448Field.create();
        X448Field.copy(x, 0, t, 0);
        X448Field.normalize(t);

        byte[] bs = new byte[56];
        X448Field.encode(t, bs);
        return Hex.toHexString(Arrays.reverse(bs));
    }

    private static int[] randomElement()
    {
        byte[] bs = new byte[56];
        int[] x = X448Field.create();
        do
        {
            RANDOM.nextBytes(bs);
            X448Field.decode448(bs, x);

            int[] t = X448Field.create();
            X448Field.copy(x, 0, t, 0);
            X448Field.normalize(t);
            if (!X448Field.isZeroVar(t))
            {
                return x;
            }
        }
        while (true);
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

    private static int[] toLimbs(BigInteger v)
    {
        // The limbs, all in range, for a value in [0, 2^448); they are the fully reduced ones if it is below P
        int[] x = X448Field.create();
        for (int i = 0; i < X448Field.SIZE; ++i)
        {
            x[i] = v.shiftRight(28 * i).intValue() & 0x0FFFFFFF;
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
