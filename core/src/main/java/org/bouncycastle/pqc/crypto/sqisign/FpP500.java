package org.bouncycastle.pqc.crypto.sqisign;

/**
 * The GF(p) kernels of {@link Fp2Field} for the SQIsign v3 parameter set p500_27, p = 27 * 2^500 - 1 (NIST
 * security level III): Montgomery multiplication, addition and subtraction.
 * <p>
 * Representation: radix 2^29, 18 int limbs, R = 2^522. A cell holds a representative v of x R mod p with
 * 0 &lt;= v &lt; 2p; limbs 0 to 16 lie in [0, 2^29) and limb 17 holds v &gt;&gt; 493, which is below 0x1b00, so
 * every v has one limb form. Every method reads and writes limbs 0 to 17 only, takes its inputs in this form
 * and returns its output in it; the output array may be either input array, or both.
 * </p>
 * <p>
 * {@link #mul} scans the product column by column with Montgomery-friendly reduction: p = -1 mod 2^29, so the
 * quotient digit of column j is its own low 29 bits, and since p + 1 = 0xd80 * 2^493, the digit times 0xd80 is
 * added at column j + 17. The result is (a b + V p) / R &lt; 4p^2 / R + p &lt; 2p, because R &gt; 4p (R / 4p
 * is about 2^15.2). Every column sum, carry included, is below 2^63, so the long accumulator cannot overflow.
 * {@link #add} computes a + b - 2p and {@link #sub} a - b, each then adding 2p back when the result is
 * negative; their intermediate values stay below 2^31 in absolute value.
 * </p>
 * <p>
 * The branches are the loop bounds, which depend only on p, so the time taken does not depend on the values.
 * Generated code, do not edit by hand: the bodies are the frozen int.e multiplication and int.add.l / int.sub.l
 * kernels against which this representation was measured, each renamed.
 * </p>
 */
final class FpP500
{
    private FpP500()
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
        long a12 = a[12], b12 = b[12];
        long a13 = a[13], b13 = b[13];
        long a14 = a[14], b14 = b[14];
        long a15 = a[15], b15 = b[15];
        long a16 = a[16], b16 = b[16];
        long a17 = a[17], b17 = b[17];
        final long M = 0x1fffffffL, P = 0xd80L;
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
        long v12;
        long v13;
        long v14;
        long v15;
        long v16;
        long v17;
        t += a0 * b0;
        v0 = t & M;
        t >>>= 29;
        t += a0 * b1 + a1 * b0;
        v1 = t & M;
        t >>>= 29;
        t += a0 * b2 + a1 * b1 + a2 * b0;
        v2 = t & M;
        t >>>= 29;
        t += a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0;
        v3 = t & M;
        t >>>= 29;
        t += a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;
        v4 = t & M;
        t >>>= 29;
        t += a0 * b5 + a1 * b4 + a2 * b3 + a3 * b2 + a4 * b1 + a5 * b0;
        v5 = t & M;
        t >>>= 29;
        t += a0 * b6 + a1 * b5 + a2 * b4 + a3 * b3 + a4 * b2 + a5 * b1 + a6 * b0;
        v6 = t & M;
        t >>>= 29;
        t += a0 * b7 + a1 * b6 + a2 * b5 + a3 * b4 + a4 * b3 + a5 * b2 + a6 * b1 + a7 * b0;
        v7 = t & M;
        t >>>= 29;
        t += a0 * b8 + a1 * b7 + a2 * b6 + a3 * b5 + a4 * b4 + a5 * b3 + a6 * b2 + a7 * b1 + a8 * b0;
        v8 = t & M;
        t >>>= 29;
        t += a0 * b9 + a1 * b8 + a2 * b7 + a3 * b6 + a4 * b5 + a5 * b4 + a6 * b3 + a7 * b2 + a8 * b1 + a9 * b0;
        v9 = t & M;
        t >>>= 29;
        t += a0 * b10 + a1 * b9 + a2 * b8 + a3 * b7 + a4 * b6 + a5 * b5 + a6 * b4 + a7 * b3 + a8 * b2 + a9 * b1
            + a10 * b0;
        v10 = t & M;
        t >>>= 29;
        t += a0 * b11 + a1 * b10 + a2 * b9 + a3 * b8 + a4 * b7 + a5 * b6 + a6 * b5 + a7 * b4 + a8 * b3 + a9 * b2
            + a10 * b1 + a11 * b0;
        v11 = t & M;
        t >>>= 29;
        t += a0 * b12 + a1 * b11 + a2 * b10 + a3 * b9 + a4 * b8 + a5 * b7 + a6 * b6 + a7 * b5 + a8 * b4 + a9 * b3
            + a10 * b2 + a11 * b1 + a12 * b0;
        v12 = t & M;
        t >>>= 29;
        t += a0 * b13 + a1 * b12 + a2 * b11 + a3 * b10 + a4 * b9 + a5 * b8 + a6 * b7 + a7 * b6 + a8 * b5 + a9 * b4
            + a10 * b3 + a11 * b2 + a12 * b1 + a13 * b0;
        v13 = t & M;
        t >>>= 29;
        t += a0 * b14 + a1 * b13 + a2 * b12 + a3 * b11 + a4 * b10 + a5 * b9 + a6 * b8 + a7 * b7 + a8 * b6 + a9 * b5
            + a10 * b4 + a11 * b3 + a12 * b2 + a13 * b1 + a14 * b0;
        v14 = t & M;
        t >>>= 29;
        t += a0 * b15 + a1 * b14 + a2 * b13 + a3 * b12 + a4 * b11 + a5 * b10 + a6 * b9 + a7 * b8 + a8 * b7 + a9 * b6
            + a10 * b5 + a11 * b4 + a12 * b3 + a13 * b2 + a14 * b1 + a15 * b0;
        v15 = t & M;
        t >>>= 29;
        t += a0 * b16 + a1 * b15 + a2 * b14 + a3 * b13 + a4 * b12 + a5 * b11 + a6 * b10 + a7 * b9 + a8 * b8 + a9 * b7
            + a10 * b6 + a11 * b5 + a12 * b4 + a13 * b3 + a14 * b2 + a15 * b1 + a16 * b0;
        v16 = t & M;
        t >>>= 29;
        t += a0 * b17 + a1 * b16 + a2 * b15 + a3 * b14 + a4 * b13 + a5 * b12 + a6 * b11 + a7 * b10 + a8 * b9 + a9 * b8
            + a10 * b7 + a11 * b6 + a12 * b5 + a13 * b4 + a14 * b3 + a15 * b2 + a16 * b1 + a17 * b0 + v0 * P;
        v17 = t & M;
        t >>>= 29;
        t += a1 * b17 + a2 * b16 + a3 * b15 + a4 * b14 + a5 * b13 + a6 * b12 + a7 * b11 + a8 * b10 + a9 * b9 + a10 * b8
            + a11 * b7 + a12 * b6 + a13 * b5 + a14 * b4 + a15 * b3 + a16 * b2 + a17 * b1 + v1 * P;
        z[0] = (int)(t & M);
        t >>>= 29;
        t += a2 * b17 + a3 * b16 + a4 * b15 + a5 * b14 + a6 * b13 + a7 * b12 + a8 * b11 + a9 * b10 + a10 * b9
            + a11 * b8 + a12 * b7 + a13 * b6 + a14 * b5 + a15 * b4 + a16 * b3 + a17 * b2 + v2 * P;
        z[1] = (int)(t & M);
        t >>>= 29;
        t += a3 * b17 + a4 * b16 + a5 * b15 + a6 * b14 + a7 * b13 + a8 * b12 + a9 * b11 + a10 * b10 + a11 * b9
            + a12 * b8 + a13 * b7 + a14 * b6 + a15 * b5 + a16 * b4 + a17 * b3 + v3 * P;
        z[2] = (int)(t & M);
        t >>>= 29;
        t += a4 * b17 + a5 * b16 + a6 * b15 + a7 * b14 + a8 * b13 + a9 * b12 + a10 * b11 + a11 * b10 + a12 * b9
            + a13 * b8 + a14 * b7 + a15 * b6 + a16 * b5 + a17 * b4 + v4 * P;
        z[3] = (int)(t & M);
        t >>>= 29;
        t += a5 * b17 + a6 * b16 + a7 * b15 + a8 * b14 + a9 * b13 + a10 * b12 + a11 * b11 + a12 * b10 + a13 * b9
            + a14 * b8 + a15 * b7 + a16 * b6 + a17 * b5 + v5 * P;
        z[4] = (int)(t & M);
        t >>>= 29;
        t += a6 * b17 + a7 * b16 + a8 * b15 + a9 * b14 + a10 * b13 + a11 * b12 + a12 * b11 + a13 * b10 + a14 * b9
            + a15 * b8 + a16 * b7 + a17 * b6 + v6 * P;
        z[5] = (int)(t & M);
        t >>>= 29;
        t += a7 * b17 + a8 * b16 + a9 * b15 + a10 * b14 + a11 * b13 + a12 * b12 + a13 * b11 + a14 * b10 + a15 * b9
            + a16 * b8 + a17 * b7 + v7 * P;
        z[6] = (int)(t & M);
        t >>>= 29;
        t += a8 * b17 + a9 * b16 + a10 * b15 + a11 * b14 + a12 * b13 + a13 * b12 + a14 * b11 + a15 * b10 + a16 * b9
            + a17 * b8 + v8 * P;
        z[7] = (int)(t & M);
        t >>>= 29;
        t += a9 * b17 + a10 * b16 + a11 * b15 + a12 * b14 + a13 * b13 + a14 * b12 + a15 * b11 + a16 * b10 + a17 * b9
            + v9 * P;
        z[8] = (int)(t & M);
        t >>>= 29;
        t += a10 * b17 + a11 * b16 + a12 * b15 + a13 * b14 + a14 * b13 + a15 * b12 + a16 * b11 + a17 * b10 + v10 * P;
        z[9] = (int)(t & M);
        t >>>= 29;
        t += a11 * b17 + a12 * b16 + a13 * b15 + a14 * b14 + a15 * b13 + a16 * b12 + a17 * b11 + v11 * P;
        z[10] = (int)(t & M);
        t >>>= 29;
        t += a12 * b17 + a13 * b16 + a14 * b15 + a15 * b14 + a16 * b13 + a17 * b12 + v12 * P;
        z[11] = (int)(t & M);
        t >>>= 29;
        t += a13 * b17 + a14 * b16 + a15 * b15 + a16 * b14 + a17 * b13 + v13 * P;
        z[12] = (int)(t & M);
        t >>>= 29;
        t += a14 * b17 + a15 * b16 + a16 * b15 + a17 * b14 + v14 * P;
        z[13] = (int)(t & M);
        t >>>= 29;
        t += a15 * b17 + a16 * b16 + a17 * b15 + v15 * P;
        z[14] = (int)(t & M);
        t >>>= 29;
        t += a16 * b17 + a17 * b16 + v16 * P;
        z[15] = (int)(t & M);
        t >>>= 29;
        t += a17 * b17 + v17 * P;
        z[16] = (int)(t & M);
        t >>>= 29;
        z[17] = (int)t;
    }

    /** z = a + b mod p. */
    static void add(int[] a, int[] b, int[] z)
    {
        final int M = 0x1fffffff;
        long t = 2;
        for (int i = 0; i < 17; i++)
        {
            t += (long)a[i] + b[i];
            z[i] = (int)(t & M);
            t >>= 29;
        }
        t += (long)a[17] + b[17] - 0x1b00L;
        z[17] = (int)t;
        int neg = (int)(t >> 63);
        long u = -(2 & neg);
        for (int i = 0; i < 17; i++)
        {
            u += z[i];
            z[i] = (int)(u & M);
            u >>= 29;
        }
        u += (long)z[17] + (0x1b00L & neg);
        z[17] = (int)u;
    }

    /** z = a - b mod p. */
    static void sub(int[] a, int[] b, int[] z)
    {
        final int M = 0x1fffffff;
        long t = 0;
        for (int i = 0; i < 17; i++)
        {
            t += (long)a[i] - b[i];
            z[i] = (int)(t & M);
            t >>= 29;
        }
        t += (long)a[17] - b[17];
        z[17] = (int)t;
        int neg = (int)(t >> 63);
        long u = -(2 & neg);
        for (int i = 0; i < 17; i++)
        {
            u += z[i];
            z[i] = (int)(u & M);
            u >>= 29;
        }
        u += (long)z[17] + (0x1b00L & neg);
        z[17] = (int)u;
    }
}
