package org.bouncycastle.pqc.crypto.sqisign;

/**
 * The GF(p) kernels of {@link Fp2Field} for the SQIsign v3 parameter set p324_3, p = 3 * 2^324 - 1 (NIST
 * security level I): Montgomery multiplication, addition and subtraction.
 * <p>
 * Representation: radix 2^28, 12 int limbs, R = 2^336. A cell holds a representative v of x R mod p with
 * 0 &lt;= v &lt; 2p; limbs 0 to 10 lie in [0, 2^28) and limb 11 holds v &gt;&gt; 308, which is below 0x60000, so
 * every v has one limb form. Every method reads and writes limbs 0 to 11 only, takes its inputs in this form
 * and returns its output in it; the output array may be either input array, or both.
 * </p>
 * <p>
 * {@link #mul} scans the product column by column with Montgomery-friendly reduction: p = -1 mod 2^28, so the
 * quotient digit of column j is its own low 28 bits, and since p + 1 = 0x30000 * 2^308, the digit times 0x30000 is
 * added at column j + 11. The result is (a b + V p) / R &lt; 4p^2 / R + p &lt; 2p, because R &gt; 4p (R / 4p
 * is about 2^8.4). Every column sum, carry included, is below 2^60, so the long accumulator cannot overflow.
 * {@link #add} computes a + b - 2p and {@link #sub} a - b, each then adding 2p back when the result is
 * negative; their intermediate values stay below 2^31 in absolute value.
 * </p>
 * <p>
 * The branches are the loop bounds, which depend only on p, so the time taken does not depend on the values.
 * Generated code, do not edit by hand: the bodies are the frozen int.e multiplication and int.add.l / int.sub.l
 * kernels against which this representation was measured, each renamed.
 * </p>
 */
final class FpP324
{
    private FpP324()
    {
    }

    /** z = a b / R mod p. */
    static void mul(int[] a, int[] b, int[] z)
    {
        long a0 = a[0], b0 = b[0];
        long a1 = a[1], b1 = b[1];
        long a2 = a[2], b2 = b[2];
        long a3 = a[3], b3 = b[3];
        long a4 = a[4], b4 = b[4];
        long a5 = a[5], b5 = b[5];
        long a6 = a[6], b6 = b[6];
        long a7 = a[7], b7 = b[7];
        long a8 = a[8], b8 = b[8];
        long a9 = a[9], b9 = b[9];
        long a10 = a[10], b10 = b[10];
        long a11 = a[11], b11 = b[11];
        final long M = 0xfffffffL, P = 0x30000L;
        long t = 0;
        long v0;
        long v1;
        long v2;
        long v3;
        long v4;
        long v5;
        long v6;
        long v7;
        long v8;
        long v9;
        long v10;
        long v11;
        t += a0 * b0;
        v0 = t & M;
        t >>>= 28;
        t += a0 * b1 + a1 * b0;
        v1 = t & M;
        t >>>= 28;
        t += a0 * b2 + a1 * b1 + a2 * b0;
        v2 = t & M;
        t >>>= 28;
        t += a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0;
        v3 = t & M;
        t >>>= 28;
        t += a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;
        v4 = t & M;
        t >>>= 28;
        t += a0 * b5 + a1 * b4 + a2 * b3 + a3 * b2 + a4 * b1 + a5 * b0;
        v5 = t & M;
        t >>>= 28;
        t += a0 * b6 + a1 * b5 + a2 * b4 + a3 * b3 + a4 * b2 + a5 * b1 + a6 * b0;
        v6 = t & M;
        t >>>= 28;
        t += a0 * b7 + a1 * b6 + a2 * b5 + a3 * b4 + a4 * b3 + a5 * b2 + a6 * b1 + a7 * b0;
        v7 = t & M;
        t >>>= 28;
        t += a0 * b8 + a1 * b7 + a2 * b6 + a3 * b5 + a4 * b4 + a5 * b3 + a6 * b2 + a7 * b1 + a8 * b0;
        v8 = t & M;
        t >>>= 28;
        t += a0 * b9 + a1 * b8 + a2 * b7 + a3 * b6 + a4 * b5 + a5 * b4 + a6 * b3 + a7 * b2 + a8 * b1 + a9 * b0;
        v9 = t & M;
        t >>>= 28;
        t += a0 * b10 + a1 * b9 + a2 * b8 + a3 * b7 + a4 * b6 + a5 * b5 + a6 * b4 + a7 * b3 + a8 * b2 + a9 * b1
            + a10 * b0;
        v10 = t & M;
        t >>>= 28;
        t += a0 * b11 + a1 * b10 + a2 * b9 + a3 * b8 + a4 * b7 + a5 * b6 + a6 * b5 + a7 * b4 + a8 * b3 + a9 * b2
            + a10 * b1 + a11 * b0 + v0 * P;
        v11 = t & M;
        t >>>= 28;
        t += a1 * b11 + a2 * b10 + a3 * b9 + a4 * b8 + a5 * b7 + a6 * b6 + a7 * b5 + a8 * b4 + a9 * b3 + a10 * b2
            + a11 * b1 + v1 * P;
        z[0] = (int)(t & M);
        t >>>= 28;
        t += a2 * b11 + a3 * b10 + a4 * b9 + a5 * b8 + a6 * b7 + a7 * b6 + a8 * b5 + a9 * b4 + a10 * b3 + a11 * b2
            + v2 * P;
        z[1] = (int)(t & M);
        t >>>= 28;
        t += a3 * b11 + a4 * b10 + a5 * b9 + a6 * b8 + a7 * b7 + a8 * b6 + a9 * b5 + a10 * b4 + a11 * b3 + v3 * P;
        z[2] = (int)(t & M);
        t >>>= 28;
        t += a4 * b11 + a5 * b10 + a6 * b9 + a7 * b8 + a8 * b7 + a9 * b6 + a10 * b5 + a11 * b4 + v4 * P;
        z[3] = (int)(t & M);
        t >>>= 28;
        t += a5 * b11 + a6 * b10 + a7 * b9 + a8 * b8 + a9 * b7 + a10 * b6 + a11 * b5 + v5 * P;
        z[4] = (int)(t & M);
        t >>>= 28;
        t += a6 * b11 + a7 * b10 + a8 * b9 + a9 * b8 + a10 * b7 + a11 * b6 + v6 * P;
        z[5] = (int)(t & M);
        t >>>= 28;
        t += a7 * b11 + a8 * b10 + a9 * b9 + a10 * b8 + a11 * b7 + v7 * P;
        z[6] = (int)(t & M);
        t >>>= 28;
        t += a8 * b11 + a9 * b10 + a10 * b9 + a11 * b8 + v8 * P;
        z[7] = (int)(t & M);
        t >>>= 28;
        t += a9 * b11 + a10 * b10 + a11 * b9 + v9 * P;
        z[8] = (int)(t & M);
        t >>>= 28;
        t += a10 * b11 + a11 * b10 + v10 * P;
        z[9] = (int)(t & M);
        t >>>= 28;
        t += a11 * b11 + v11 * P;
        z[10] = (int)(t & M);
        t >>>= 28;
        z[11] = (int)t;
    }

    /** z = a + b mod p. */
    static void add(int[] a, int[] b, int[] z)
    {
        final int M = 0xfffffff;
        long t = 2;
        for (int i = 0; i < 11; i++)
        {
            t += (long)a[i] + b[i];
            z[i] = (int)(t & M);
            t >>= 28;
        }
        t += (long)a[11] + b[11] - 0x60000L;
        z[11] = (int)t;
        int neg = (int)(t >> 63);
        long u = -(2 & neg);
        for (int i = 0; i < 11; i++)
        {
            u += z[i];
            z[i] = (int)(u & M);
            u >>= 28;
        }
        u += (long)z[11] + (0x60000L & neg);
        z[11] = (int)u;
    }

    /** z = a - b mod p. */
    static void sub(int[] a, int[] b, int[] z)
    {
        final int M = 0xfffffff;
        long t = 0;
        for (int i = 0; i < 11; i++)
        {
            t += (long)a[i] - b[i];
            z[i] = (int)(t & M);
            t >>= 28;
        }
        t += (long)a[11] - b[11];
        z[11] = (int)t;
        int neg = (int)(t >> 63);
        long u = -(2 & neg);
        for (int i = 0; i < 11; i++)
        {
            u += z[i];
            z[i] = (int)(u & M);
            u >>= 28;
        }
        u += (long)z[11] + (0x60000L & neg);
        z[11] = (int)u;
    }
}
