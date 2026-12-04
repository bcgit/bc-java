package org.bouncycastle.crypto.kems.mlkem;

import java.math.BigInteger;
import java.util.Random;

import junit.framework.TestCase;

/**
 * Checks the tables of PlantardNtt and the Plantard arithmetic in Reduce: the tables and constants
 * recomputed with BigInteger, the multiplication exact over every 16-bit input for every table
 * constant (Poly.mulCache's negated constants bit for bit), and the reduction over its whole input
 * range, at the ends of the exact range and in its output range for every int.
 */
public class PlantardNttTest
    extends TestCase
{
    private static final int Q = MLKEMEngine.Q;
    private static final BigInteger BQ = BigInteger.valueOf(Q);
    private static final BigInteger TWO32 = BigInteger.ONE.shiftLeft(32);
    private static final int M32 = (int)(((-(1L << 32)) % Q + Q) % Q);   // -2^32 mod q
    private static final int PL_MIN = -(Q + 1) / 2, PL_MAX = Q / 2;
    private static final int LIMIT = Q * Q * 64;                         // q^2 * 2^6

    /** The constant encoding of Reduce.plantardMul: ((-2^32 * c) mod q) * q^-1 mod 2^32, signed. */
    static int encode(long c)
    {
        BigInteger hat = BigInteger.valueOf(c).multiply(TWO32.negate()).mod(BQ);
        return hat.multiply(BQ.modInverse(TWO32)).mod(TWO32).intValue();
    }

    static int mod(long x)
    {
        return (int)(((x % Q) + Q) % Q);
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

    /** The forward NTT's twiddle i, 17^brv7(i) mod q. */
    private static int zeta(int i)
    {
        return BigInteger.valueOf(17).modPow(BigInteger.valueOf(brv7(i)), BQ).intValue();
    }

    /**
     * The inverse NTT's twiddle i, -17^brv7(127 - i) mod q; for i = 127, which the inverse NTT does
     * not use (see PlantardNtt.INV_F), 2^16 / 128.
     */
    private static int zetaInv(int i)
    {
        return i < 127 ? mod(-zeta(127 - i)) : (1 << 16) / 128;
    }

    public void testConstants()
    {
        for (int i = 0; i < 128; i++)
        {
            assertEquals("ZETAS[" + i + "]", encode(zeta(i)), PlantardNtt.ZETAS[i]);
            assertEquals("ZETAS_INV[" + i + "]", encode(zetaInv(i)), PlantardNtt.ZETAS_INV[i]);
        }
        int inv128 = BigInteger.valueOf(128).modInverse(BQ).intValue();
        assertEquals("INV_F", encode(mod((long)M32 * inv128)), PlantardNtt.INV_F);
        assertEquals("CONV_F", encode(M32), PlantardNtt.CONV_F);
    }

    public void testPlantardMulExhaustive()
    {
        int n = 128 + 128 + 2 + 64;
        int[] enc = new int[n];
        int[] std = new int[n];
        int p = 0;
        for (int i = 0; i < 128; i++, p++)
        {
            enc[p] = PlantardNtt.ZETAS[i];
            std[p] = zeta(i);
        }
        for (int i = 0; i < 128; i++, p++)
        {
            enc[p] = PlantardNtt.ZETAS_INV[i];
            std[p] = zetaInv(i);
        }
        int inv128 = BigInteger.valueOf(128).modInverse(BQ).intValue();
        enc[p] = PlantardNtt.INV_F;
        std[p++] = mod((long)M32 * inv128);
        enc[p] = PlantardNtt.CONV_F;
        std[p++] = M32;
        for (int i = 64; i < 128; i++, p++)
        {
            enc[p] = -PlantardNtt.ZETAS[i];           // Poly.mulCache's -zeta
            std[p] = mod(-zeta(i));
        }
        for (int c = 0; c < n; c++)
        {
            for (int a = Short.MIN_VALUE; a <= Short.MAX_VALUE; a++)
            {
                short r = Reduce.plantardMul(a, enc[c]);
                if (r < PL_MIN || r > PL_MAX || mod(r - (long)a * std[c]) != 0)
                {
                    fail("constant " + c + ", a = " + a + ": " + r);
                }
            }
        }
    }

    public void testPlantardReduce()
    {
        Random random = new Random(3);
        int[] fixed = { 0, 1, -1, LIMIT, -LIMIT, 109058040, -109058040, Q, -Q };
        for (int i = 0; i < fixed.length + 1000000; i++)
        {
            int a = i < fixed.length ? fixed[i] : (int)(random.nextLong() % (LIMIT + 1L));
            short r = Reduce.plantardReduce(a);
            assertTrue("a = " + a + ": " + r, r >= PL_MIN && r <= PL_MAX);
            assertEquals("a = " + a, mod(a), mod((long)r * M32));
        }
    }

    /**
     * Poly.mulCache multiplies by -ZETAS[i], which is the encoding of the negated twiddle minus one:
     * its products are the same bit for bit as with the encoding itself, and the negations of the
     * products by ZETAS[i].
     */
    public void testNegatedConstants()
    {
        for (int i = 64; i < 128; i++)
        {
            int zeta = PlantardNtt.ZETAS[i];
            int negated = encode(mod(-zeta(i)));
            assertEquals("ZETAS[" + i + "]", negated - 1, -zeta);
            for (int a = Short.MIN_VALUE; a <= Short.MAX_VALUE; a++)
            {
                short r = Reduce.plantardMul(a, -zeta);
                if (r != Reduce.plantardMul(a, negated) || r != -Reduce.plantardMul(a, zeta))
                {
                    fail("ZETAS[" + i + "], a = " + a + ": " + r);
                }
            }
        }
    }

    /**
     * Whatever its input, a Plantard multiplication returns ((h + 8) * q) >> 16 for the 16-bit high
     * half h of a * cPrime, so plantardReduce lies in [-(q + 1) / 2, q / 2] for every int, which is
     * the input condition of PlantardTransform's inverse NTT. With cPrime = q^-1, a = h * 2^16 * q
     * gives the high half h, so the first loop goes through every result the reduction can return.
     */
    public void testPlantardAnyInput()
    {
        int min = 0, max = 0;
        for (int h = Short.MIN_VALUE; h <= Short.MAX_VALUE; h++)
        {
            short r = Reduce.plantardReduce((h << 16) * Q);
            if (r < PL_MIN || r > PL_MAX)
            {
                fail("h = " + h + ": " + r);
            }
            min = Math.min(min, r);
            max = Math.max(max, r);
        }
        assertEquals(PL_MIN, min);
        assertEquals(PL_MAX, max);
        Random random = new Random(11);
        int[] fixed = { Integer.MIN_VALUE, Integer.MIN_VALUE + 1, Integer.MAX_VALUE, -LIMIT - 1, LIMIT + 1 };
        for (int i = 0; i < fixed.length + 1000000; i++)
        {
            int a = i < fixed.length ? fixed[i] : random.nextInt();
            short r = Reduce.plantardReduce(a);
            if (r < PL_MIN || r > PL_MAX)
            {
                fail("a = " + a + ": " + r);
            }
        }
    }

    /**
     * plantardMul is congruent while P = a * ((-2^32 * c) mod q) lies in
     * [-458,753 q, 2^32 - 2^19 q - 1]; for plantardReduce P = a,
     * and the upper end is past Integer.MAX_VALUE. Checks the 2^20 values from the lower end up and
     * those up to Integer.MAX_VALUE, and that some of the 2^20 values below the lower end go wrong.
     */
    public void testPlantardExactRange()
    {
        int lo = -458753 * Q;
        assertEquals(-1527188737, lo);
        for (int a = lo; a < lo + (1 << 20); a++)
        {
            if (mod(a) != mod((long)Reduce.plantardReduce(a) * M32))
            {
                fail("a = " + a);
            }
        }
        for (int a = Integer.MAX_VALUE - (1 << 20); ; a++)
        {
            if (mod(a) != mod((long)Reduce.plantardReduce(a) * M32))
            {
                fail("a = " + a);
            }
            if (a == Integer.MAX_VALUE)
            {
                break;
            }
        }
        int wrong = 0;
        for (int a = lo - 1; a >= lo - (1 << 20); a--)
        {
            if (mod(a) != mod((long)Reduce.plantardReduce(a) * M32))
            {
                wrong++;
            }
        }
        assertTrue("no wrong result below the lower end", wrong > 0);
    }
}
