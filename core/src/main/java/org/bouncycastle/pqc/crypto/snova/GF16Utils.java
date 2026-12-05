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
     * Pack the cols (at most eight) GF(16) elements a[off], a[off + stride], a[off + 2 * stride],
     * ... into the byte lanes of a long.
     */
    static long packStrided(byte[] a, int off, int stride, int cols)
    {
        long v = 0;
        for (int j = cols - 1; j >= 0; j--)
        {
            v = (v << 8) | (a[off + j * stride] & 0x0F);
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
     * XOR the cols (at most eight) lanes of row into lanes first, first + 1, ... of the packed
     * vector starting at v[vOff], whose lane e is lane e % 8 of v[vOff + e / 8].
     */
    static void xorLanes(long[] v, int vOff, int first, long row, int cols)
    {
        int idx = vOff + (first >>> 3), shift = (first & 7) << 3;
        v[idx] ^= row << shift;
        if (shift + (cols << 3) > 64)
        {
            v[idx + 1] ^= row >>> (64 - shift);
        }
    }

    /**
     * The cols (at most eight) lanes first, first + 1, ... of the packed vector starting at
     * v[vOff], as a packed row.
     */
    static long getLanes(long[] v, int vOff, int first, int cols)
    {
        int idx = vOff + (first >>> 3), shift = (first & 7) << 3;
        long row = v[idx] >>> shift;
        if (shift + (cols << 3) > 64)
        {
            row |= v[idx + 1] << (64 - shift);
        }
        return cols == 8 ? row : row & ((1L << (cols << 3)) - 1);
    }

    /**
     * The products of the GF(16) element s with the GF(16) elements in the byte lanes of w, not
     * reduced. Masks taken from the bits of s select the shifted copies of w, so there is no table
     * and no branch on either operand.
     */
    static long mulLanes(int s, long w)
    {
        long ls = s;
        return (w & ((ls << 63) >> 63)) ^ ((w << 1) & ((ls << 62) >> 63))
            ^ ((w << 2) & ((ls << 61) >> 63)) ^ ((w << 3) & ((ls << 60) >> 63));
    }

    /**
     * acc[accOff + t * accStride] ^= the product, not reduced, of the GF(16) element s with the
     * packed row w[wOff + t], for t below count, the masks taken from the bits of s shared by all
     * of them.
     */
    static void mulAddScalar(int s, long[] w, int wOff, int count, long[] acc, int accOff, int accStride)
    {
        long ls = s;
        long m0 = (ls << 63) >> 63, m1 = (ls << 62) >> 63, m2 = (ls << 61) >> 63, m3 = (ls << 60) >> 63;
        for (int t = 0; t < count; t++, accOff += accStride)
        {
            long x = w[wOff + t];
            acc[accOff] ^= (x & m0) ^ ((x << 1) & m1) ^ ((x << 2) & m2) ^ ((x << 3) & m3);
        }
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
     * The reduced value of the lane at the given bit shift of a word whose lanes may hold sums of
     * {@link #mulLanes(int, long)} products, as {@link #reduce(long)} reduces it.
     */
    static byte reducedLane(long word, int shift)
    {
        return (byte)(reduce(word >>> shift) & 0x0F);
    }

    /**
     * acc[t] ^= the sum, over blocks j below count and positions k below kCount, of the GF(16)
     * element a[aOff + j * aBlockStride + k * aColStride] times the packed vector element
     * w[wOff + (j * kCount + k) * fan + t], for every t below fan, the products not reduced. Each
     * element of a thus multiplies a packed vector of fan longs, the masks taken from its bits being
     * shared by all of them. Every index and loop bound is a function of the arguments alone, never
     * of the elements.
     */
    static void mulAddRun(byte[] a, int aOff, int aBlockStride, int aColStride, int count, int kCount,
                          long[] w, int wOff, int fan, long[] acc)
    {
        switch (fan)
        {
        case 2:
            mulAddRun2(a, aOff, aBlockStride, aColStride, count, kCount, w, wOff, acc);
            return;
        case 3:
            mulAddRun3(a, aOff, aBlockStride, aColStride, count, kCount, w, wOff, acc);
            return;
        case 4:
            mulAddRun4(a, aOff, aBlockStride, aColStride, count, kCount, w, wOff, acc);
            return;
        case 5:
            mulAddRun5(a, aOff, aBlockStride, aColStride, count, kCount, w, wOff, acc);
            return;
        default:
            break;
        }

        for (int j = 0; j < count; j++, aOff += aBlockStride)
        {
            for (int k = 0, ak = aOff; k < kCount; k++, ak += aColStride)
            {
                long s = a[ak];
                long m0 = (s << 63) >> 63, m1 = (s << 62) >> 63, m2 = (s << 61) >> 63, m3 = (s << 60) >> 63;
                for (int t = 0; t < fan; t++, wOff++)
                {
                    long x = w[wOff];
                    acc[t] ^= (x & m0) ^ ((x << 1) & m1) ^ ((x << 2) & m2) ^ ((x << 3) & m3);
                }
            }
        }
    }

    // mulAddRun for fan = 2, with the accumulators in locals
    private static void mulAddRun2(byte[] a, int aOff, int aBlockStride, int aColStride, int count, int kCount,
                                   long[] w, int wOff, long[] acc)
    {
        long c0 = acc[0], c1 = acc[1];
        for (int j = 0; j < count; j++, aOff += aBlockStride)
        {
            for (int k = 0, ak = aOff; k < kCount; k++, ak += aColStride, wOff += 2)
            {
                long s = a[ak];
                long m0 = (s << 63) >> 63, m1 = (s << 62) >> 63, m2 = (s << 61) >> 63, m3 = (s << 60) >> 63;
                long x = w[wOff];
                c0 ^= (x & m0) ^ ((x << 1) & m1) ^ ((x << 2) & m2) ^ ((x << 3) & m3);
                x = w[wOff + 1];
                c1 ^= (x & m0) ^ ((x << 1) & m1) ^ ((x << 2) & m2) ^ ((x << 3) & m3);
            }
        }
        acc[0] = c0;
        acc[1] = c1;
    }

    // mulAddRun for fan = 3, with the accumulators in locals
    private static void mulAddRun3(byte[] a, int aOff, int aBlockStride, int aColStride, int count, int kCount,
                                   long[] w, int wOff, long[] acc)
    {
        long c0 = acc[0], c1 = acc[1], c2 = acc[2];
        for (int j = 0; j < count; j++, aOff += aBlockStride)
        {
            for (int k = 0, ak = aOff; k < kCount; k++, ak += aColStride, wOff += 3)
            {
                long s = a[ak];
                long m0 = (s << 63) >> 63, m1 = (s << 62) >> 63, m2 = (s << 61) >> 63, m3 = (s << 60) >> 63;
                long x = w[wOff];
                c0 ^= (x & m0) ^ ((x << 1) & m1) ^ ((x << 2) & m2) ^ ((x << 3) & m3);
                x = w[wOff + 1];
                c1 ^= (x & m0) ^ ((x << 1) & m1) ^ ((x << 2) & m2) ^ ((x << 3) & m3);
                x = w[wOff + 2];
                c2 ^= (x & m0) ^ ((x << 1) & m1) ^ ((x << 2) & m2) ^ ((x << 3) & m3);
            }
        }
        acc[0] = c0;
        acc[1] = c1;
        acc[2] = c2;
    }

    // mulAddRun for fan = 4, with the accumulators in locals
    private static void mulAddRun4(byte[] a, int aOff, int aBlockStride, int aColStride, int count, int kCount,
                                   long[] w, int wOff, long[] acc)
    {
        long c0 = acc[0], c1 = acc[1], c2 = acc[2], c3 = acc[3];
        for (int j = 0; j < count; j++, aOff += aBlockStride)
        {
            for (int k = 0, ak = aOff; k < kCount; k++, ak += aColStride, wOff += 4)
            {
                long s = a[ak];
                long m0 = (s << 63) >> 63, m1 = (s << 62) >> 63, m2 = (s << 61) >> 63, m3 = (s << 60) >> 63;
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

    // mulAddRun for fan = 5, with the accumulators in locals
    private static void mulAddRun5(byte[] a, int aOff, int aBlockStride, int aColStride, int count, int kCount,
                                   long[] w, int wOff, long[] acc)
    {
        long c0 = acc[0], c1 = acc[1], c2 = acc[2], c3 = acc[3], c4 = acc[4];
        for (int j = 0; j < count; j++, aOff += aBlockStride)
        {
            for (int k = 0, ak = aOff; k < kCount; k++, ak += aColStride, wOff += 5)
            {
                long s = a[ak];
                long m0 = (s << 63) >> 63, m1 = (s << 62) >> 63, m2 = (s << 61) >> 63, m3 = (s << 60) >> 63;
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
     * Constant-time GF16 != 0 check: 1 if val is non-zero, else 0.
     */
    static int ctGF16IsNotZero(byte val)
    {
        int v = val & 0xFF;
        return (v | (v >>> 1) | (v >>> 2) | (v >>> 3)) & 1;
    }
}
