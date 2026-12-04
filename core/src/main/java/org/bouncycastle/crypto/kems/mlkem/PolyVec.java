package org.bouncycastle.crypto.kems.mlkem;

import org.bouncycastle.util.Arrays;

class PolyVec
{
    final Poly[] vec;

    PolyVec(int K)
    {
        this.vec = new Poly[K];
        for (int i = 0; i < K; i++)
        {
            vec[i] = new Poly();
        }
    }

    Poly getVectorIndex(int i)
    {
        return vec[i];
    }

    void clear()
    {
        for (int i = 0; i < vec.length; i++)
        {
            vec[i].clear();
        }
    }

    void polyVecNtt()
    {
        for (int i = 0; i < vec.length; i++)
        {
            vec[i].polyNtt();
        }
    }

    /**
     * The forward NTT without the Barrett reduction of {@link Poly#polyNtt()}. Each of the 7 layers adds a
     * Plantard product in [-(q + 1) / 2, q / 2] to a coefficient or subtracts it, so inputs of at most q in
     * absolute value give outputs of at most q + 7 * (q + 1) / 2 = 14,984 (PlantardTransformTest). That is
     * enough for the second operand of {@link #pointwiseAccumulate} and for a sum with a coefficient of at
     * most (q + 1) / 2 that is reduced before it is used.
     */
    void polyVecNttUnreduced()
    {
        for (int i = 0; i < vec.length; i++)
        {
            PlantardTransform.ntt(vec[i].getCoeffs());
        }
    }

    void polyVecInverseNtt()
    {
        for (int i = 0; i < vec.length; i++)
        {
            vec[i].polyInverseNtt();
        }
    }

    /**
     * Compress to 11 bits for k = 4 and to 10 bits otherwise. Every coefficient must lie in [-1667, 3331];
     * the result is then the same as for the coefficient mod q (CompressTest).
     */
    void compressPolyVec(byte[] rBuf, int rOff)
    {
        int pos = rOff;

        if (vec.length == 4)
        {
            // PolyVecCompressedBytes == K * 352

            short[] t = new short[8];
            for (int i = 0; i < vec.length; i++)
            {
                for (int j = 0; j < MLKEMEngine.N / 8; j++)
                {
                    for (int k = 0; k < 8; k++)
                    {
                        /*t[k] = (short)
                            (
                                (
                                    ((this.getVectorIndex(i).getCoeffIndex(8 * j + k) << 11)
                                        + (KyberEngine.KyberQ / 2))
                                        / KyberEngine.KyberQ)
                                    & 0x7ff);*/
                        // Fix for KyberSlash2: division by KyberQ above is not
                        // constant time.
                        long t_k = vec[i].getCoeffIndex(8 * j + k);
                        t_k <<= 11;
                        // 5160669 / 2^34 approximates 1 / q closely enough to be exact on [-1667, 3331];
                        // 645084 / 2^31 was exact only on [0, q]
                        t_k += 1665;
                        t_k *= 5160669;
                        t_k >>= 34;
                        t_k &= 0x7ff;
                        t[k] = (short)t_k;
                    }
                    rBuf[pos + 0] = (byte)((t[0] >> 0));
                    rBuf[pos + 1] = (byte)((t[0] >> 8) | (t[1] << 3));
                    rBuf[pos + 2] = (byte)((t[1] >> 5) | (t[2] << 6));
                    rBuf[pos + 3] = (byte)((t[2] >> 2));
                    rBuf[pos + 4] = (byte)((t[2] >> 10) | (t[3] << 1));
                    rBuf[pos + 5] = (byte)((t[3] >> 7) | (t[4] << 4));
                    rBuf[pos + 6] = (byte)((t[4] >> 4) | (t[5] << 7));
                    rBuf[pos + 7] = (byte)((t[5] >> 1));
                    rBuf[pos + 8] = (byte)((t[5] >> 9) | (t[6] << 2));
                    rBuf[pos + 9] = (byte)((t[6] >> 6) | (t[7] << 5));
                    rBuf[pos + 10] = (byte)((t[7] >> 3));
                    pos += 11;
                }
            }
        }
        else
        {
            // PolyVecCompressedBytes == K * 320

            short[] t = new short[4];
            for (int i = 0; i < vec.length; i++)
            {
                for (int j = 0; j < MLKEMEngine.N / 4; j++)
                {
                    for (int k = 0; k < 4; k++)
                    {
                        /*t[k] = (short)
                            (
                                (
                                    ((this.getVectorIndex(i).getCoeffIndex(4 * j + k) << 10)
                                        + (KyberEngine.KyberQ / 2))
                                        / KyberEngine.KyberQ)
                                    & 0x3ff);*/
                        // Fix for KyberSlash2: division by KyberQ above is not
                        // constant time.
                        long t_k = vec[i].getCoeffIndex(4 * j + k);
                        t_k <<= 10;
                        t_k += 1665;
                        t_k *= 1290167;
                        t_k >>= 32;
                        t_k &= 0x3ff;
                        t[k] = (short)t_k;
                    }
                    rBuf[pos + 0] = (byte)(t[0] >> 0);
                    rBuf[pos + 1] = (byte)((t[0] >> 8) | (t[1] << 2));
                    rBuf[pos + 2] = (byte)((t[1] >> 6) | (t[2] << 4));
                    rBuf[pos + 3] = (byte)((t[2] >> 4) | (t[3] << 6));
                    rBuf[pos + 4] = (byte)((t[3] >> 2));
                    pos += 5;
                }
            }
        }
    }

    void decompressPolyVec(byte[] cBuf, int cOff)
    {
        int pos = cOff;

        if (vec.length == 4)
        {
            // PolyVecCompressedBytes == K * 352
            
            short[] t = new short[8];
            for (int i = 0; i < vec.length; i++)
            {
                for (int j = 0; j < MLKEMEngine.N / 8; j++)
                {
                    t[0] = (short)(((cBuf[pos] & 0xFF) >> 0) | ((short)(cBuf[pos + 1] & 0xFF) << 8));
                    t[1] = (short)(((cBuf[pos + 1] & 0xFF) >> 3) | ((short)(cBuf[pos + 2] & 0xFF) << 5));
                    t[2] = (short)(((cBuf[pos + 2] & 0xFF) >> 6) | ((short)(cBuf[pos + 3] & 0xFF) << 2) | ((short)((cBuf[pos + 4] & 0xFF) << 10)));
                    t[3] = (short)(((cBuf[pos + 4] & 0xFF) >> 1) | ((short)(cBuf[pos + 5] & 0xFF) << 7));
                    t[4] = (short)(((cBuf[pos + 5] & 0xFF) >> 4) | ((short)(cBuf[pos + 6] & 0xFF) << 4));
                    t[5] = (short)(((cBuf[pos + 6] & 0xFF) >> 7) | ((short)(cBuf[pos + 7] & 0xFF) << 1) | ((short)((cBuf[pos + 8] & 0xFF) << 9)));
                    t[6] = (short)(((cBuf[pos + 8] & 0xFF) >> 2) | ((short)(cBuf[pos + 9] & 0xFF) << 6));
                    t[7] = (short)(((cBuf[pos + 9] & 0xFF) >> 5) | ((short)(cBuf[pos + 10] & 0xFF) << 3));
                    pos += 11;
                    for (int k = 0; k < 8; k++)
                    {
                        this.vec[i].setCoeffIndex(8 * j + k, (short)(((t[k] & 0x7FF) * MLKEMEngine.Q + 1024) >> 11));
                    }
                }
            }
        }
        else
        {
            // PolyVecCompressedBytes == K * 320

            short[] t = new short[4];
            for (int i = 0; i < vec.length; i++)
            {
                for (int j = 0; j < MLKEMEngine.N / 4; j++)
                {
                    t[0] = (short)(((cBuf[pos] & 0xFF) >> 0) | (short)((cBuf[pos + 1] & 0xFF) << 8));
                    t[1] = (short)(((cBuf[pos + 1] & 0xFF) >> 2) | (short)((cBuf[pos + 2] & 0xFF) << 6));
                    t[2] = (short)(((cBuf[pos + 2] & 0xFF) >> 4) | (short)((cBuf[pos + 3] & 0xFF) << 4));
                    t[3] = (short)(((cBuf[pos + 3] & 0xFF) >> 6) | (short)((cBuf[pos + 4] & 0xFF) << 2));
                    pos += 5;
                    for (int k = 0; k < 4; k++)
                    {
                        this.vec[i].setCoeffIndex(4 * j + k, (short)(((t[k] & 0x3FF) * MLKEMEngine.Q + 512) >> 10));
                    }
                }
            }
        }
    }

    /**
     * This vector together with the products that its base multiplications need. Made once, it serves
     * every product against this vector.
     */
    MulCache mulCache()
    {
        return new MulCache(this);
    }

    /**
     * A vector in the NTT domain and, for each of its polynomials, the N / 2 products of
     * {@link Poly#mulCache(short[])}. They are taken from the vector when this is made: the vector must
     * not change while this is in use.
     */
    static class MulCache
    {
        final PolyVec vector;
        final short[][] products;

        MulCache(PolyVec vector)
        {
            this.vector = vector;
            this.products = new short[vector.vec.length][MLKEMEngine.N / 2];
            for (int i = 0; i < products.length; i++)
            {
                vector.vec[i].mulCache(products[i]);
            }
        }

        /**
         * Overwrite the products and drop them: a product with this afterwards throws a
         * NullPointerException instead of using stale values.
         */
        void clear()
        {
            for (int i = 0; i < products.length; i++)
            {
                Arrays.fill(products[i], (short)0);
                products[i] = null;
            }
        }
    }

    /**
     * out = inp1 . inp2 * -2^-32 in the NTT domain, each output coefficient in [-(q + 1) / 2, q / 2].
     * <p>
     * The products are summed exactly and each output coefficient is reduced once, by a Plantard
     * reduction. With |inp1| &lt;= 4095 (the 12-bit encoding, which a private key's s is not checked
     * against q), |inp2| &lt;= 14,984 (the bound of {@link #polyVecNttUnreduced()}) and its cached products
     * at most (q + 1) / 2 in absolute value, a sum over k &lt;= 4 terms is at most 8 * 4095 * 14,984 =
     * 490,875,840 in absolute value, inside the q^2 * 2^6 = 709,263,424 the Plantard reduction is exact
     * for. Below 2^31 its result is the centred remainder ({@link Reduce#plantardMul}), so it is the same
     * whichever representative of inp2 mod q is used. The factor of -2^-32 is removed by the inverse
     * NTT's final scaling, or by {@link Poly#removePlantardFactor()}.
     */
    static void pointwiseAccumulate(Poly out, PolyVec inp1, MulCache inp2)
    {
        int[] acc = new int[MLKEMEngine.N];
        for (int i = 0; i < inp1.vec.length; i++)
        {
            short[] a = inp1.vec[i].getCoeffs();
            short[] b = inp2.vector.vec[i].getCoeffs();
            short[] bz = inp2.products[i];
            for (int j = 0; j < MLKEMEngine.N; j += 2)
            {
                int a0 = a[j], a1 = a[j + 1];
                acc[j] += a0 * b[j] + a1 * bz[j >> 1];
                acc[j + 1] += a0 * b[j + 1] + a1 * b[j];
            }
        }
        short[] r = out.getCoeffs();
        for (int j = 0; j < MLKEMEngine.N; j++)
        {
            r[j] = Reduce.plantardReduce(acc[j]);
        }
        Arrays.fill(acc, 0);
    }

    void reducePoly()
    {
        for (int i = 0; i < vec.length; i++)
        {
            vec[i].reduce();
        }
    }

    void addPoly(PolyVec b)
    {
        for (int i = 0; i < vec.length; i++)
        {
            vec[i].add(b.vec[i]);
        }
    }

    void toBytes(byte[] buf, int off)
    {
        for (int i = 0; i < vec.length; i++)
        {
            vec[i].toBytes(buf, off + i * MLKEMEngine.PolyBytes);
        }
    }

    void fromBytes(byte[] buf, int off)
    {
        for (int i = 0; i < vec.length; i++)
        {
            vec[i].fromBytes(buf, off + i * MLKEMEngine.PolyBytes);
        }
    }

    static int checkModulus(MLKEMEngine engine, byte[] inputBytes)
    {
        int result = -1;
        for (int i = 0, k = engine.getK(); i < k; i++)
        {
            result &= Poly.checkModulus(inputBytes, i * MLKEMEngine.PolyBytes);
        }
        return result;
    }
}
