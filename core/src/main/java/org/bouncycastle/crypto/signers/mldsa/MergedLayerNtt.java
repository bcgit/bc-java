package org.bouncycastle.crypto.signers.mldsa;

/**
 * The ML-DSA NTT and inverse NTT (the inverse to the Montgomery domain) with the twiddles of
 * {@link Ntt#nttZetas}, with pairs of layers merged, four coefficients and three twiddles at a time.
 * <p>
 * A pair covers the layers with butterfly distances 2s and s, for s = 64, 16, 4, 1 in the forward NTT
 * and s = 1, 4, 16, 64 in the inverse. It goes through the n = 64 / s blocks of 4s coefficients, and for
 * each i &lt; s works on x0, x1, x2, x3 at distances 0, s, 2s, 3s; for s = 4 the four values of i are
 * written out. In block b the forward NTT pairs x0 with x2 and x1 with x3 (z1 = nttZetas[n + b]), then
 * x0 with x1 (z2 = nttZetas[2n + 2b]) and x2 with x3 (z3 = nttZetas[2n + 2b + 1]). The inverse pairs x0
 * with x1 (z1 = -nttZetas[4n - 1 - 2b]) and x2 with x3 (z2 = -nttZetas[4n - 2 - 2b]), then x0 with x2
 * and x1 with x3 (z3 = -nttZetas[2n - 1 - b]), and ends with a Montgomery multiplication of every
 * coefficient by 2^64 / 256.
 * All values and all results are those of the layers run one after the other.
 */
class MergedLayerNtt
{
    static void ntt(int[] r)
    {
        int z1128 = Ntt.nttZetas[1];
        int z2128 = Ntt.nttZetas[2];
        int z3128 = Ntt.nttZetas[3];
        for (int i = 0; i < 64; ++i)
        {
            int x0 = r[i];
            int x1 = r[i + 64];
            int x2 = r[i + 128];
            int x3 = r[i + 192];
            int t = Reduce.montgomeryReduce((long)z1128 * (long)x2);
            x2 = x0 - t;
            x0 = x0 + t;
            t = Reduce.montgomeryReduce((long)z1128 * (long)x3);
            x3 = x1 - t;
            x1 = x1 + t;
            t = Reduce.montgomeryReduce((long)z2128 * (long)x1);
            x1 = x0 - t;
            x0 = x0 + t;
            t = Reduce.montgomeryReduce((long)z3128 * (long)x3);
            x3 = x2 - t;
            x2 = x2 + t;
            r[i] = x0;
            r[i + 64] = x1;
            r[i + 128] = x2;
            r[i + 192] = x3;
        }
        for (int b = 0; b < 4; ++b)
        {
            int z1 = Ntt.nttZetas[4 + b];
            int z2 = Ntt.nttZetas[8 + 2 * b];
            int z3 = Ntt.nttZetas[9 + 2 * b];
            int o = 64 * b;
            for (int i = 0; i < 16; ++i)
            {
                int x0 = r[o + i];
                int x1 = r[o + i + 16];
                int x2 = r[o + i + 32];
                int x3 = r[o + i + 48];
                int t = Reduce.montgomeryReduce((long)z1 * (long)x2);
                x2 = x0 - t;
                x0 = x0 + t;
                t = Reduce.montgomeryReduce((long)z1 * (long)x3);
                x3 = x1 - t;
                x1 = x1 + t;
                t = Reduce.montgomeryReduce((long)z2 * (long)x1);
                x1 = x0 - t;
                x0 = x0 + t;
                t = Reduce.montgomeryReduce((long)z3 * (long)x3);
                x3 = x2 - t;
                x2 = x2 + t;
                r[o + i] = x0;
                r[o + i + 16] = x1;
                r[o + i + 32] = x2;
                r[o + i + 48] = x3;
            }
        }
        for (int b = 0; b < 16; ++b)
        {
            int z1 = Ntt.nttZetas[16 + b];
            int z2 = Ntt.nttZetas[32 + 2 * b];
            int z3 = Ntt.nttZetas[33 + 2 * b];
            int o = 16 * b;
            int x0, x1, x2, x3, t;
            x0 = r[o];
            x1 = r[o + 4];
            x2 = r[o + 8];
            x3 = r[o + 12];
            t = Reduce.montgomeryReduce((long)z1 * (long)x2);
            x2 = x0 - t;
            x0 = x0 + t;
            t = Reduce.montgomeryReduce((long)z1 * (long)x3);
            x3 = x1 - t;
            x1 = x1 + t;
            t = Reduce.montgomeryReduce((long)z2 * (long)x1);
            x1 = x0 - t;
            x0 = x0 + t;
            t = Reduce.montgomeryReduce((long)z3 * (long)x3);
            x3 = x2 - t;
            x2 = x2 + t;
            r[o] = x0;
            r[o + 4] = x1;
            r[o + 8] = x2;
            r[o + 12] = x3;
            x0 = r[o + 1];
            x1 = r[o + 5];
            x2 = r[o + 9];
            x3 = r[o + 13];
            t = Reduce.montgomeryReduce((long)z1 * (long)x2);
            x2 = x0 - t;
            x0 = x0 + t;
            t = Reduce.montgomeryReduce((long)z1 * (long)x3);
            x3 = x1 - t;
            x1 = x1 + t;
            t = Reduce.montgomeryReduce((long)z2 * (long)x1);
            x1 = x0 - t;
            x0 = x0 + t;
            t = Reduce.montgomeryReduce((long)z3 * (long)x3);
            x3 = x2 - t;
            x2 = x2 + t;
            r[o + 1] = x0;
            r[o + 5] = x1;
            r[o + 9] = x2;
            r[o + 13] = x3;
            x0 = r[o + 2];
            x1 = r[o + 6];
            x2 = r[o + 10];
            x3 = r[o + 14];
            t = Reduce.montgomeryReduce((long)z1 * (long)x2);
            x2 = x0 - t;
            x0 = x0 + t;
            t = Reduce.montgomeryReduce((long)z1 * (long)x3);
            x3 = x1 - t;
            x1 = x1 + t;
            t = Reduce.montgomeryReduce((long)z2 * (long)x1);
            x1 = x0 - t;
            x0 = x0 + t;
            t = Reduce.montgomeryReduce((long)z3 * (long)x3);
            x3 = x2 - t;
            x2 = x2 + t;
            r[o + 2] = x0;
            r[o + 6] = x1;
            r[o + 10] = x2;
            r[o + 14] = x3;
            x0 = r[o + 3];
            x1 = r[o + 7];
            x2 = r[o + 11];
            x3 = r[o + 15];
            t = Reduce.montgomeryReduce((long)z1 * (long)x2);
            x2 = x0 - t;
            x0 = x0 + t;
            t = Reduce.montgomeryReduce((long)z1 * (long)x3);
            x3 = x1 - t;
            x1 = x1 + t;
            t = Reduce.montgomeryReduce((long)z2 * (long)x1);
            x1 = x0 - t;
            x0 = x0 + t;
            t = Reduce.montgomeryReduce((long)z3 * (long)x3);
            x3 = x2 - t;
            x2 = x2 + t;
            r[o + 3] = x0;
            r[o + 7] = x1;
            r[o + 11] = x2;
            r[o + 15] = x3;
        }
        for (int b = 0; b < 64; ++b)
        {
            int z1 = Ntt.nttZetas[64 + b];
            int z2 = Ntt.nttZetas[128 + 2 * b];
            int z3 = Ntt.nttZetas[129 + 2 * b];
            int o = 4 * b;
            int x0, x1, x2, x3, t;
            x0 = r[o];
            x1 = r[o + 1];
            x2 = r[o + 2];
            x3 = r[o + 3];
            t = Reduce.montgomeryReduce((long)z1 * (long)x2);
            x2 = x0 - t;
            x0 = x0 + t;
            t = Reduce.montgomeryReduce((long)z1 * (long)x3);
            x3 = x1 - t;
            x1 = x1 + t;
            t = Reduce.montgomeryReduce((long)z2 * (long)x1);
            x1 = x0 - t;
            x0 = x0 + t;
            t = Reduce.montgomeryReduce((long)z3 * (long)x3);
            x3 = x2 - t;
            x2 = x2 + t;
            r[o] = x0;
            r[o + 1] = x1;
            r[o + 2] = x2;
            r[o + 3] = x3;
        }
    }

    /**
     * The inverse NTT, to the Montgomery domain.
     * <p>
     * The result is exact mod q only if every input is within 2^23 of 0, which is not checked: the
     * coefficient at index 0 adds up all 256 inputs in an int. Montgomery products and sums of products
     * reduced once are within q of 0, 8,191 inside this bound, and the results of {@link Reduce#reduce32}
     * are inside it too. Whatever the input, the results are within (q + 41,978) / 2 = q / 2 + 20,989 of
     * 0, the bound of the final Montgomery multiplication by 41,978, which signing relies on.
     */
    static void invNttToMont(int[] r)
    {
        for (int b = 0; b < 64; ++b)
        {
            int z1 = -Ntt.nttZetas[255 - 2 * b];
            int z2 = -Ntt.nttZetas[254 - 2 * b];
            int z3 = -Ntt.nttZetas[127 - b];
            int o = 4 * b;
            int x0, x1, x2, x3, t;
            x0 = r[o];
            x1 = r[o + 1];
            x2 = r[o + 2];
            x3 = r[o + 3];
            t = x0;
            x0 = t + x1;
            x1 = Reduce.montgomeryReduce((long)z1 * (long)(t - x1));
            t = x2;
            x2 = t + x3;
            x3 = Reduce.montgomeryReduce((long)z2 * (long)(t - x3));
            t = x0;
            x0 = t + x2;
            x2 = Reduce.montgomeryReduce((long)z3 * (long)(t - x2));
            t = x1;
            x1 = t + x3;
            x3 = Reduce.montgomeryReduce((long)z3 * (long)(t - x3));
            r[o] = x0;
            r[o + 1] = x1;
            r[o + 2] = x2;
            r[o + 3] = x3;
        }
        for (int b = 0; b < 16; ++b)
        {
            int z1 = -Ntt.nttZetas[63 - 2 * b];
            int z2 = -Ntt.nttZetas[62 - 2 * b];
            int z3 = -Ntt.nttZetas[31 - b];
            int o = 16 * b;
            int x0, x1, x2, x3, t;
            x0 = r[o];
            x1 = r[o + 4];
            x2 = r[o + 8];
            x3 = r[o + 12];
            t = x0;
            x0 = t + x1;
            x1 = Reduce.montgomeryReduce((long)z1 * (long)(t - x1));
            t = x2;
            x2 = t + x3;
            x3 = Reduce.montgomeryReduce((long)z2 * (long)(t - x3));
            t = x0;
            x0 = t + x2;
            x2 = Reduce.montgomeryReduce((long)z3 * (long)(t - x2));
            t = x1;
            x1 = t + x3;
            x3 = Reduce.montgomeryReduce((long)z3 * (long)(t - x3));
            r[o] = x0;
            r[o + 4] = x1;
            r[o + 8] = x2;
            r[o + 12] = x3;
            x0 = r[o + 1];
            x1 = r[o + 5];
            x2 = r[o + 9];
            x3 = r[o + 13];
            t = x0;
            x0 = t + x1;
            x1 = Reduce.montgomeryReduce((long)z1 * (long)(t - x1));
            t = x2;
            x2 = t + x3;
            x3 = Reduce.montgomeryReduce((long)z2 * (long)(t - x3));
            t = x0;
            x0 = t + x2;
            x2 = Reduce.montgomeryReduce((long)z3 * (long)(t - x2));
            t = x1;
            x1 = t + x3;
            x3 = Reduce.montgomeryReduce((long)z3 * (long)(t - x3));
            r[o + 1] = x0;
            r[o + 5] = x1;
            r[o + 9] = x2;
            r[o + 13] = x3;
            x0 = r[o + 2];
            x1 = r[o + 6];
            x2 = r[o + 10];
            x3 = r[o + 14];
            t = x0;
            x0 = t + x1;
            x1 = Reduce.montgomeryReduce((long)z1 * (long)(t - x1));
            t = x2;
            x2 = t + x3;
            x3 = Reduce.montgomeryReduce((long)z2 * (long)(t - x3));
            t = x0;
            x0 = t + x2;
            x2 = Reduce.montgomeryReduce((long)z3 * (long)(t - x2));
            t = x1;
            x1 = t + x3;
            x3 = Reduce.montgomeryReduce((long)z3 * (long)(t - x3));
            r[o + 2] = x0;
            r[o + 6] = x1;
            r[o + 10] = x2;
            r[o + 14] = x3;
            x0 = r[o + 3];
            x1 = r[o + 7];
            x2 = r[o + 11];
            x3 = r[o + 15];
            t = x0;
            x0 = t + x1;
            x1 = Reduce.montgomeryReduce((long)z1 * (long)(t - x1));
            t = x2;
            x2 = t + x3;
            x3 = Reduce.montgomeryReduce((long)z2 * (long)(t - x3));
            t = x0;
            x0 = t + x2;
            x2 = Reduce.montgomeryReduce((long)z3 * (long)(t - x2));
            t = x1;
            x1 = t + x3;
            x3 = Reduce.montgomeryReduce((long)z3 * (long)(t - x3));
            r[o + 3] = x0;
            r[o + 7] = x1;
            r[o + 11] = x2;
            r[o + 15] = x3;
        }
        for (int b = 0; b < 4; ++b)
        {
            int z1 = -Ntt.nttZetas[15 - 2 * b];
            int z2 = -Ntt.nttZetas[14 - 2 * b];
            int z3 = -Ntt.nttZetas[7 - b];
            int o = 64 * b;
            for (int i = 0; i < 16; ++i)
            {
                int x0 = r[o + i];
                int x1 = r[o + i + 16];
                int x2 = r[o + i + 32];
                int x3 = r[o + i + 48];
                int t = x0;
                x0 = t + x1;
                x1 = Reduce.montgomeryReduce((long)z1 * (long)(t - x1));
                t = x2;
                x2 = t + x3;
                x3 = Reduce.montgomeryReduce((long)z2 * (long)(t - x3));
                t = x0;
                x0 = t + x2;
                x2 = Reduce.montgomeryReduce((long)z3 * (long)(t - x2));
                t = x1;
                x1 = t + x3;
                x3 = Reduce.montgomeryReduce((long)z3 * (long)(t - x3));
                r[o + i] = x0;
                r[o + i + 16] = x1;
                r[o + i + 32] = x2;
                r[o + i + 48] = x3;
            }
        }
        int z1128 = -Ntt.nttZetas[3];
        int z2128 = -Ntt.nttZetas[2];
        int z3128 = -Ntt.nttZetas[1];
        for (int i = 0; i < 64; ++i)
        {
            int x0 = r[i];
            int x1 = r[i + 64];
            int x2 = r[i + 128];
            int x3 = r[i + 192];
            int t = x0;
            x0 = t + x1;
            x1 = Reduce.montgomeryReduce((long)z1128 * (long)(t - x1));
            t = x2;
            x2 = t + x3;
            x3 = Reduce.montgomeryReduce((long)z2128 * (long)(t - x3));
            t = x0;
            x0 = t + x2;
            x2 = Reduce.montgomeryReduce((long)z3128 * (long)(t - x2));
            t = x1;
            x1 = t + x3;
            x3 = Reduce.montgomeryReduce((long)z3128 * (long)(t - x3));
            r[i] = x0;
            r[i + 64] = x1;
            r[i + 128] = x2;
            r[i + 192] = x3;
        }
        final int f = 41978; // (mont^2)/256
        for (int i = 0; i < 256; ++i)
        {
            r[i] = Reduce.montgomeryReduce((long)f * (long)r[i]);
        }
    }
}
