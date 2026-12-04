package org.bouncycastle.crypto.kems.mlkem;

/**
 * The ML-KEM NTT and inverse NTT with Plantard multiplication (see {@link Reduce#plantardMul(int, int)})
 * and the twiddles of {@link PlantardNtt}, with one loop per layer.
 * <p>
 * The forward NTT takes the layers with len = 128, 64, ..., 2 in that order, len being the distance
 * between the two coefficients of a butterfly, and the inverse NTT takes them in the opposite order.
 * A layer goes through its 128 / len blocks of 2 * len coefficients, one twiddle per block, and
 * through the len butterflies of each block; the layers with len = 2 and len = 4 have so few of them
 * that they are written out. Block b of the layer uses ZETAS[128 / len + b] in the forward NTT and
 * ZETAS_INV[128 - 256 / len + b] in the inverse, which ends with a scaling by INV_F.
 * <p>
 * The inverse NTT reduces lazily: the sum arm is Barrett-reduced only at len = 16, 128 reductions in
 * place of 896. It needs inputs in [-(q + 1) / 2, q / 2], and its outputs lie in the same range. In
 * absolute value, the values it stores and the differences it takes are at most 8q = 26,632, and the
 * sum that the Barrett reduction at len = 16 takes, which is not stored, is at most 16 * (q + 1) / 2 =
 * 26,640. Both fit a short, and inputs that are all -(q + 1) / 2 reach the second bound. Inputs in
 * [0, q] would make that sum 16q = 53,264, which overflows. Its one caller,
 * {@link Poly#polyInverseNtt()}, takes its inputs straight from {@link PolyVec#pointwiseAccumulate},
 * whose {@link Reduce#plantardReduce} returns a value in [-(q + 1) / 2, q / 2] for every int: the
 * condition holds whatever the accumulated sums are.
 */
class PlantardTransform
{
    static void ntt(short[] r)
    {
        int zeta128 = PlantardNtt.ZETAS[1];
        for (int i = 0; i < 128; ++i)
        {
            short a = r[i], t = Reduce.plantardMul(r[i + 128], zeta128);
            r[i + 128] = (short)(a - t);
            r[i] = (short)(a + t);
        }
        for (int b = 0; b < 2; ++b)
        {
            int zeta = PlantardNtt.ZETAS[2 + b];
            int o = 128 * b;
            for (int i = 0; i < 64; ++i)
            {
                short a = r[o + i], t = Reduce.plantardMul(r[o + i + 64], zeta);
                r[o + i + 64] = (short)(a - t);
                r[o + i] = (short)(a + t);
            }
        }
        for (int b = 0; b < 4; ++b)
        {
            int zeta = PlantardNtt.ZETAS[4 + b];
            int o = 64 * b;
            for (int i = 0; i < 32; ++i)
            {
                short a = r[o + i], t = Reduce.plantardMul(r[o + i + 32], zeta);
                r[o + i + 32] = (short)(a - t);
                r[o + i] = (short)(a + t);
            }
        }
        for (int b = 0; b < 8; ++b)
        {
            int zeta = PlantardNtt.ZETAS[8 + b];
            int o = 32 * b;
            for (int i = 0; i < 16; ++i)
            {
                short a = r[o + i], t = Reduce.plantardMul(r[o + i + 16], zeta);
                r[o + i + 16] = (short)(a - t);
                r[o + i] = (short)(a + t);
            }
        }
        for (int b = 0; b < 16; ++b)
        {
            int zeta = PlantardNtt.ZETAS[16 + b];
            int o = 16 * b;
            for (int i = 0; i < 8; ++i)
            {
                short a = r[o + i], t = Reduce.plantardMul(r[o + i + 8], zeta);
                r[o + i + 8] = (short)(a - t);
                r[o + i] = (short)(a + t);
            }
        }
        for (int b = 0; b < 32; ++b)
        {
            int zeta = PlantardNtt.ZETAS[32 + b];
            int o = 8 * b;
            short a, t;
            a = r[o];
            t = Reduce.plantardMul(r[o + 4], zeta);
            r[o + 4] = (short)(a - t);
            r[o] = (short)(a + t);
            a = r[o + 1];
            t = Reduce.plantardMul(r[o + 5], zeta);
            r[o + 5] = (short)(a - t);
            r[o + 1] = (short)(a + t);
            a = r[o + 2];
            t = Reduce.plantardMul(r[o + 6], zeta);
            r[o + 6] = (short)(a - t);
            r[o + 2] = (short)(a + t);
            a = r[o + 3];
            t = Reduce.plantardMul(r[o + 7], zeta);
            r[o + 7] = (short)(a - t);
            r[o + 3] = (short)(a + t);
        }
        for (int b = 0; b < 64; ++b)
        {
            int zeta = PlantardNtt.ZETAS[64 + b];
            int o = 4 * b;
            short a, t;
            a = r[o];
            t = Reduce.plantardMul(r[o + 2], zeta);
            r[o + 2] = (short)(a - t);
            r[o] = (short)(a + t);
            a = r[o + 1];
            t = Reduce.plantardMul(r[o + 3], zeta);
            r[o + 3] = (short)(a - t);
            r[o + 1] = (short)(a + t);
        }
    }

    static void invNtt(short[] r)
    {
        for (int b = 0; b < 64; ++b)
        {
            int zeta = PlantardNtt.ZETAS_INV[b];
            int o = 4 * b;
            short a, c;
            a = r[o];
            c = r[o + 2];
            r[o] = (short)(a + c);
            r[o + 2] = Reduce.plantardMul((short)(a - c), zeta);
            a = r[o + 1];
            c = r[o + 3];
            r[o + 1] = (short)(a + c);
            r[o + 3] = Reduce.plantardMul((short)(a - c), zeta);
        }
        for (int b = 0; b < 32; ++b)
        {
            int zeta = PlantardNtt.ZETAS_INV[64 + b];
            int o = 8 * b;
            short a, c;
            a = r[o];
            c = r[o + 4];
            r[o] = (short)(a + c);
            r[o + 4] = Reduce.plantardMul((short)(a - c), zeta);
            a = r[o + 1];
            c = r[o + 5];
            r[o + 1] = (short)(a + c);
            r[o + 5] = Reduce.plantardMul((short)(a - c), zeta);
            a = r[o + 2];
            c = r[o + 6];
            r[o + 2] = (short)(a + c);
            r[o + 6] = Reduce.plantardMul((short)(a - c), zeta);
            a = r[o + 3];
            c = r[o + 7];
            r[o + 3] = (short)(a + c);
            r[o + 7] = Reduce.plantardMul((short)(a - c), zeta);
        }
        for (int b = 0; b < 16; ++b)
        {
            int zeta = PlantardNtt.ZETAS_INV[96 + b];
            int o = 16 * b;
            for (int i = 0; i < 8; ++i)
            {
                short a = r[o + i], c = r[o + i + 8];
                r[o + i] = (short)(a + c);
                r[o + i + 8] = Reduce.plantardMul((short)(a - c), zeta);
            }
        }
        for (int b = 0; b < 8; ++b)
        {
            int zeta = PlantardNtt.ZETAS_INV[112 + b];
            int o = 32 * b;
            for (int i = 0; i < 16; ++i)
            {
                short a = r[o + i], c = r[o + i + 16];
                r[o + i] = Reduce.barrettReduce((short)(a + c));
                r[o + i + 16] = Reduce.plantardMul((short)(a - c), zeta);
            }
        }
        for (int b = 0; b < 4; ++b)
        {
            int zeta = PlantardNtt.ZETAS_INV[120 + b];
            int o = 64 * b;
            for (int i = 0; i < 32; ++i)
            {
                short a = r[o + i], c = r[o + i + 32];
                r[o + i] = (short)(a + c);
                r[o + i + 32] = Reduce.plantardMul((short)(a - c), zeta);
            }
        }
        for (int b = 0; b < 2; ++b)
        {
            int zeta = PlantardNtt.ZETAS_INV[124 + b];
            int o = 128 * b;
            for (int i = 0; i < 64; ++i)
            {
                short a = r[o + i], c = r[o + i + 64];
                r[o + i] = (short)(a + c);
                r[o + i + 64] = Reduce.plantardMul((short)(a - c), zeta);
            }
        }
        int zeta128 = PlantardNtt.ZETAS_INV[126];
        for (int i = 0; i < 128; ++i)
        {
            short a = r[i], c = r[i + 128];
            r[i] = (short)(a + c);
            r[i + 128] = Reduce.plantardMul((short)(a - c), zeta128);
        }
        for (int i = 0; i < 256; ++i)
        {
            r[i] = Reduce.plantardMul(r[i], PlantardNtt.INV_F);
        }
    }
}
