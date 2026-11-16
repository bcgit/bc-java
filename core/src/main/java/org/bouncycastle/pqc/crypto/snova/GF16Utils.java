package org.bouncycastle.pqc.crypto.snova;

import org.bouncycastle.math.raw.GF16;

/**
 * GF(16) matrix products for SNOVA. Every product goes through the table-free, branch-free
 * {@link GF16#mul(byte, byte)}, so the products are constant time in their operands, which the
 * signer relies on for its secret matrices. Matrices are flat arrays of GF(16) elements, one per
 * byte, stored row-major from an offset.
 */
class GF16Utils
{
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
