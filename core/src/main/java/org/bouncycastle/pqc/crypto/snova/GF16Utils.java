package org.bouncycastle.pqc.crypto.snova;

import org.bouncycastle.math.raw.GF16;

/**
 * GF(16) matrix products for SNOVA. Every product is table-free and branch-free, so the products
 * are constant time in their operands, which the signer relies on for its secret matrices.
 * Matrices are flat arrays of GF(16) elements, one per byte, stored row-major from an offset.
 * <p>
 * The packed products hold up to eight GF(16) elements in the byte lanes of a long, element j in
 * lane j. {@link #mulLanes(int, long)} multiplies the lanes by one element as carryless products
 * that are not yet reduced: each lane then holds a polynomial of degree at most 6, which still fits
 * its byte, so any number of products can be added (XORed) before one {@link #reduce(long)}. The
 * reduction is GF(2)-linear, so reducing the sum is the same as summing the reduced products.
 * </p>
 */
class GF16Utils
{
    private static final long LANE_LOW = 0x0F0F0F0F0F0F0F0FL;
    private static final long LANE_HIGH = 0xF0F0F0F0F0F0F0F0L;

    /**
     * Pack the cols (at most eight) GF(16) elements a[off], a[off + 1], ... into the byte lanes of
     * a long.
     */
    static long pack(byte[] a, int off, int cols)
    {
        long v = 0;
        for (int j = cols - 1; j >= 0; j--)
        {
            v = (v << 8) | (a[off + j] & 0x0F);
        }
        return v;
    }

    /**
     * c[off + j] ^= lane j of the reduced packed row v, for j below cols.
     */
    static void unpackXor(long v, byte[] c, int off, int cols)
    {
        for (int j = 0; j < cols; j++, v >>>= 8)
        {
            c[off + j] ^= (byte)(v & 0x0F);
        }
    }

    /**
     * The products of the GF(16) element s with the GF(16) elements in the byte lanes of w, not
     * reduced. Masks taken from the bits of s select the shifted copies of w, so there is no table
     * and no branch on either operand.
     */
    static long mulLanes(int s, long w)
    {
        return (w & -(long)(s & 1)) ^ ((w << 1) & -(long)((s >>> 1) & 1))
            ^ ((w << 2) & -(long)((s >>> 2) & 1)) ^ ((w << 3) & -(long)((s >>> 3) & 1));
    }

    /**
     * Reduce every lane of a sum of {@link #mulLanes(int, long)} products modulo x^4 + x + 1: the
     * high part h of a lane is folded back as h * (x + 1).
     */
    static long reduce(long p)
    {
        long h = p & LANE_HIGH;
        return (p ^ (h >>> 4) ^ (h >>> 3)) & LANE_LOW;
    }

    /**
     * acc[t] ^= the sum, over blocks j below count and positions k below kCount, of the GF(16)
     * element a[aOff + j * aBlockStride + k * aColStride] times the packed row
     * w[wOff + (j * kCount + k) * fan + t], for every t below fan, the products not reduced. Each
     * element of a thus multiplies fan consecutive packed rows, the same element going to every
     * accumulator. Every index and loop bound is a function of the arguments alone, never of the
     * elements.
     */
    static void mulAddRun(byte[] a, int aOff, int aBlockStride, int aColStride, int count, int kCount,
                          long[] w, int wOff, int fan, long[] acc)
    {
        if (kCount == fan)
        {
            if (fan == 4)
            {
                mulAddRun4(a, aOff, aBlockStride, aColStride, count, w, wOff, acc);
                return;
            }
            if (fan == 5)
            {
                mulAddRun5(a, aOff, aBlockStride, aColStride, count, w, wOff, acc);
                return;
            }
        }

        for (int j = 0; j < count; j++, aOff += aBlockStride)
        {
            for (int k = 0, ak = aOff; k < kCount; k++, ak += aColStride)
            {
                int s = a[ak];
                long m0 = -(long)(s & 1);
                long m1 = -(long)((s >>> 1) & 1);
                long m2 = -(long)((s >>> 2) & 1);
                long m3 = -(long)((s >>> 3) & 1);
                for (int t = 0; t < fan; t++, wOff++)
                {
                    long x = w[wOff];
                    acc[t] ^= (x & m0) ^ ((x << 1) & m1) ^ ((x << 2) & m2) ^ ((x << 3) & m3);
                }
            }
        }
    }

    // mulAddRun with kCount = fan = 4, the accumulators held in locals
    private static void mulAddRun4(byte[] a, int aOff, int aBlockStride, int aColStride, int count, long[] w,
                                   int wOff, long[] acc)
    {
        long c0 = acc[0], c1 = acc[1], c2 = acc[2], c3 = acc[3];
        for (int j = 0; j < count; j++, aOff += aBlockStride)
        {
            for (int k = 0, ak = aOff; k < 4; k++, ak += aColStride, wOff += 4)
            {
                int s = a[ak];
                long m0 = -(long)(s & 1);
                long m1 = -(long)((s >>> 1) & 1);
                long m2 = -(long)((s >>> 2) & 1);
                long m3 = -(long)((s >>> 3) & 1);
                long x = w[wOff];
                c0 ^= (x & m0) ^ ((x << 1) & m1) ^ ((x << 2) & m2) ^ ((x << 3) & m3);
                x = w[wOff + 1];
                c1 ^= (x & m0) ^ ((x << 1) & m1) ^ ((x << 2) & m2) ^ ((x << 3) & m3);
                x = w[wOff + 2];
                c2 ^= (x & m0) ^ ((x << 1) & m1) ^ ((x << 2) & m2) ^ ((x << 3) & m3);
                x = w[wOff + 3];
                c3 ^= (x & m0) ^ ((x << 1) & m1) ^ ((x << 2) & m2) ^ ((x << 3) & m3);
            }
        }
        acc[0] = c0;
        acc[1] = c1;
        acc[2] = c2;
        acc[3] = c3;
    }

    // mulAddRun with kCount = fan = 5, the accumulators held in locals
    private static void mulAddRun5(byte[] a, int aOff, int aBlockStride, int aColStride, int count, long[] w,
                                   int wOff, long[] acc)
    {
        long c0 = acc[0], c1 = acc[1], c2 = acc[2], c3 = acc[3], c4 = acc[4];
        for (int j = 0; j < count; j++, aOff += aBlockStride)
        {
            for (int k = 0, ak = aOff; k < 5; k++, ak += aColStride, wOff += 5)
            {
                int s = a[ak];
                long m0 = -(long)(s & 1);
                long m1 = -(long)((s >>> 1) & 1);
                long m2 = -(long)((s >>> 2) & 1);
                long m3 = -(long)((s >>> 3) & 1);
                long x = w[wOff];
                c0 ^= (x & m0) ^ ((x << 1) & m1) ^ ((x << 2) & m2) ^ ((x << 3) & m3);
                x = w[wOff + 1];
                c1 ^= (x & m0) ^ ((x << 1) & m1) ^ ((x << 2) & m2) ^ ((x << 3) & m3);
                x = w[wOff + 2];
                c2 ^= (x & m0) ^ ((x << 1) & m1) ^ ((x << 2) & m2) ^ ((x << 3) & m3);
                x = w[wOff + 3];
                c3 ^= (x & m0) ^ ((x << 1) & m1) ^ ((x << 2) & m2) ^ ((x << 3) & m3);
                x = w[wOff + 4];
                c4 ^= (x & m0) ^ ((x << 1) & m1) ^ ((x << 2) & m2) ^ ((x << 3) & m3);
            }
        }
        acc[0] = c0;
        acc[1] = c1;
        acc[2] = c2;
        acc[3] = c3;
        acc[4] = c4;
    }

    /**
     * c ^= a * b, where a is rows x inner, b is inner x cols and c is rows x cols.
     */
    static void mulAdd(byte[] a, int aOff, byte[] b, int bOff, byte[] c, int cOff, int rows, int inner, int cols)
    {
        for (int i = 0; i < rows; i++, aOff += inner, cOff += cols)
        {
            for (int j = 0; j < cols; j++)
            {
                byte sum = 0;
                for (int k = 0, bIdx = bOff + j; k < inner; k++, bIdx += cols)
                {
                    sum ^= GF16.mul(a[aOff + k], b[bIdx]);
                }
                c[cOff + j] ^= sum;
            }
        }
    }

    /**
     * c ^= transpose(a) * b, where a is inner x rows, b is inner x cols and c is rows x cols.
     */
    static void transposedMulAdd(byte[] a, int aOff, byte[] b, int bOff, byte[] c, int cOff, int inner, int rows,
                                 int cols)
    {
        for (int i = 0; i < rows; i++, cOff += cols)
        {
            for (int j = 0; j < cols; j++)
            {
                byte sum = 0;
                for (int k = 0, aIdx = aOff + i, bIdx = bOff + j; k < inner; k++, aIdx += rows, bIdx += cols)
                {
                    sum ^= GF16.mul(a[aIdx], b[bIdx]);
                }
                c[cOff + j] ^= sum;
            }
        }
    }

    /**
     * Constant-time GF16 != 0 check: 1 if val is non-zero, else 0.
     */
    static int ctGF16IsNotZero(byte val)
    {
        int v = val & 0xFF;
        return (v | (v >>> 1) | (v >>> 2) | (v >>> 3)) & 1;
    }
}
