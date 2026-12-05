package org.bouncycastle.pqc.crypto.snova;

import java.util.HashMap;
import java.util.Map;

import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.modes.CTRModeCipher;
import org.bouncycastle.crypto.modes.SICBlockCipher;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithIV;
import org.bouncycastle.math.raw.GF16;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Pack;
import org.bouncycastle.util.Strings;

/**
 * The SNOVA round 3 key expansion and central map evaluation shared by key generation, signing and
 * verification, following the reference implementation's {@code snova_ref.c}.
 * <p>
 * Matrices are flat arrays of GF(16) elements, one per byte, row-major. A variable is an l x r
 * block; the public and central map matrices are l x l blocks. The block of P11 for map i, row
 * block j and column block k is at ((i * v + j) * v + k) * l^2 of the public expansion, which
 * holds P11, then P12, then P21, each for every one of the m1 maps (Algorithm 8).
 * </p>
 */
class SnovaEngine
{
    private static final byte[] ABQ_SEED = Strings.toByteArray("SNOVA_ABQ");

    private final SnovaParameters params;
    final int v;
    final int o;
    final int l;
    final int r;
    final int m1;
    final int n;
    final int lsq;
    final int rsq;
    final int lr;
    // the number of longs a packed vector of l * r GF(16) elements takes, one element per byte lane
    final int lrLongs;
    final int alpha;

    // offsets of P12 and P21 in the public expansion, which starts with P11
    private final int p12Off;
    private final int p21Off;

    // the powers S^0 ... S^(l-1) of the symmetric l x l matrix S, S^a at a * l^2, and their rows
    // packed, row i of S^a at sRows[a * l + i]
    private final byte[] S;
    private final long[] sRows;

    // The fixed A (r x r), B (r x l), q1 and q2 (l coefficients each) of Algorithm 7, and Q1, the
    // l x l polynomial in S that q1 gives; Q2, the one q2 gives, is kept only as the packed rows
    // q2Rows below. These are public constants of the parameter set; the entry for equation i and
    // term a is number i * alpha + a.
    private final byte[] aAlpha;
    private final byte[] bAlpha;
    private final byte[] q1;
    private final byte[] q2;
    private final byte[] qAlpha1;

    // the rows of each B, packed: row k of the B for entry id is bRows[id * r + k]
    private final long[] bRows;
    // the rows of each A and of each Q2 and the columns of each B, packed for the signer's oil
    // coefficients: row k of A at aRows[id * r + k], row k of Q2 at q2Rows[id * l + k] and column
    // k of B at bCols[id * l + k]
    private final long[] aRows;
    private final long[] q2Rows;
    private final long[] bCols;

    // one engine for each parameter set, built when first asked for
    private static final Map engines = new HashMap();

    /**
     * The engine of a parameter set. An engine holds only the fixed constants of its parameter set and
     * is never modified once built, so every signer and key pair generator of the set shares one.
     */
    static SnovaEngine getInstance(SnovaParameters params)
    {
        synchronized (engines)
        {
            SnovaEngine engine = (SnovaEngine)engines.get(params);
            if (engine == null)
            {
                engine = new SnovaEngine(params);
                engines.put(params, engine);
            }
            return engine;
        }
    }

    private SnovaEngine(SnovaParameters params)
    {
        this.params = params;
        this.v = params.getV();
        this.o = params.getO();
        this.l = params.getL();
        this.r = params.getR();
        this.m1 = params.getM1();
        this.n = params.getN();
        this.lsq = l * l;
        this.rsq = r * r;
        this.lr = l * r;
        this.lrLongs = (lr + 7) >>> 3;
        this.alpha = params.getAlpha();
        this.p12Off = m1 * v * v * lsq;
        this.p21Off = m1 * v * n * lsq;

        S = new byte[l * lsq];
        for (int i = 0; i < l; i++)
        {
            S[i * (l + 1)] = 1;
        }
        // S[i][j] = 8 - (i + j), with S[4][4] = 9 when l = 5 (spec section 1.7)
        for (int i = 0; i < l; i++)
        {
            for (int j = 0; j < l; j++)
            {
                S[lsq + i * l + j] = (byte)((8 - (i + j)) & 0x0F);
            }
        }
        if (l == 5)
        {
            S[lsq + 24] = 9;
        }
        for (int a = 2; a < l; a++)
        {
            GF16Utils.mulAdd(S, lsq, S, (a - 1) * lsq, S, a * lsq, l, l, l);
        }
        sRows = new long[lsq];
        for (int ai = 0; ai < lsq; ai++)
        {
            sRows[ai] = GF16Utils.pack(S, ai * l, l);
        }

        int oAlpha = o * alpha;
        aAlpha = new byte[oAlpha * rsq];
        bAlpha = new byte[oAlpha * lr];
        q1 = new byte[oAlpha * l];
        q2 = new byte[oAlpha * l];
        qAlpha1 = new byte[oAlpha * lsq];
        genFixedABQ();

        bRows = new long[oAlpha * r];
        for (int idk = 0; idk < bRows.length; idk++)
        {
            bRows[idk] = GF16Utils.pack(bAlpha, idk * l, l);
        }
        aRows = new long[oAlpha * r];
        for (int idk = 0; idk < aRows.length; idk++)
        {
            aRows[idk] = GF16Utils.pack(aAlpha, idk * r, r);
        }
        byte[] qAlpha2 = new byte[oAlpha * lsq];
        for (int id = 0; id < oAlpha; id++)
        {
            genAFqS(q2, id * l, qAlpha2, id * lsq);
        }
        q2Rows = new long[oAlpha * l];
        bCols = new long[oAlpha * l];
        for (int idk = 0; idk < q2Rows.length; idk++)
        {
            q2Rows[idk] = GF16Utils.pack(qAlpha2, idk * l, l);
            bCols[idk] = GF16Utils.packStrided(bAlpha, (idk / l) * lr + idk % l, l, r);
        }
    }

    /**
     * The fixed A, B, Q1 and Q2 (Algorithm 7): SHAKE256 of "SNOVA_ABQ", read as GF(16) elements,
     * gives all of A, then all of B, then q1 and q2. A and B are made invertible by adding
     * multiples of S when they are square, that is when r = l. This forms Q1 from q1; the
     * constructor forms the rows of Q2 from q2.
     */
    private void genFixedABQ()
    {
        int oAlpha = o * alpha;
        int count = oAlpha * (rsq + lr + 2 * l);
        byte[] prngOutput = new byte[(count + 1) >>> 1];
        SHAKEDigest shake = new SHAKEDigest(256);
        shake.update(ABQ_SEED, 0, ABQ_SEED.length);
        shake.doFinal(prngOutput, 0, prngOutput.length);

        byte[] dq = new byte[count];
        GF16.decode(prngOutput, dq, count);

        int off = 0;
        System.arraycopy(dq, off, aAlpha, 0, aAlpha.length);
        off += aAlpha.length;
        System.arraycopy(dq, off, bAlpha, 0, bAlpha.length);
        off += bAlpha.length;
        System.arraycopy(dq, off, q1, 0, q1.length);
        off += q1.length;
        System.arraycopy(dq, off, q2, 0, q2.length);

        for (int id = 0; id < oAlpha; id++)
        {
            if (r == l)
            {
                makeInvertibleByAddingAS(aAlpha, id * rsq);
                makeInvertibleByAddingAS(bAlpha, id * lr);
            }
            genAFqS(q1, id * l, qAlpha1, id * lsq);
        }
    }

    /**
     * out = sum over j of c[j] * S^j, for the l coefficients c[cOff..], a row at a time from the
     * packed rows of the powers of S. Used for the secret T12, so table-free and branch-free.
     */
    private void genAFqS(byte[] c, int cOff, byte[] out, int outOff)
    {
        for (int i = 0; i < l; i++, outOff += l)
        {
            long sum = 0;
            for (int j = 0; j < l; j++)
            {
                sum ^= GF16Utils.mulLanes(c[cOff + j], sRows[j * l + i]);
            }
            long row = GF16Utils.reduce(sum);
            for (int k = 0; k < l; k++, row >>>= 8)
            {
                out[outOff + k] = (byte)(row & 0x0F);
            }
        }
    }

    /**
     * Add 1 * S, 2 * S, ... in turn to a singular l x l matrix until it is invertible. A and B are
     * public, so this may branch on them.
     */
    private void makeInvertibleByAddingAS(byte[] source, int off)
    {
        if (determinant(source, off) != 0)
        {
            return;
        }

        for (int a = 1; a < 16; a++)
        {
            for (int ij = 0; ij < lsq; ij++)
            {
                source[off + ij] ^= GF16.mul(S[lsq + ij], (byte)a);
            }

            if (determinant(source, off) != 0)
            {
                return;
            }
        }
    }

    private byte determinant(byte[] matrix, int off)
    {
        switch (l)
        {
        case 4:
            return determinant4x4(matrix, off);
        case 5:
            return determinant5x5(matrix, off);
        default:
            throw new IllegalStateException();
        }
    }

    private static byte determinant4x4(byte[] m, int off)
    {
        byte m00 = m[off++];
        byte m01 = m[off++];
        byte m02 = m[off++];
        byte m03 = m[off++];
        byte m10 = m[off++];
        byte m11 = m[off++];
        byte m12 = m[off++];
        byte m13 = m[off++];
        byte m20 = m[off++];
        byte m21 = m[off++];
        byte m22 = m[off++];
        byte m23 = m[off++];
        byte m30 = m[off++];
        byte m31 = m[off++];
        byte m32 = m[off++];
        byte m33 = m[off];

        byte m22xm33_m23xm32 = (byte)(GF16.mul(m22, m33) ^ GF16.mul(m23, m32));
        byte m21xm33_m23xm31 = (byte)(GF16.mul(m21, m33) ^ GF16.mul(m23, m31));
        byte m21xm32_m22xm31 = (byte)(GF16.mul(m21, m32) ^ GF16.mul(m22, m31));
        byte m20xm33_m23xm30 = (byte)(GF16.mul(m20, m33) ^ GF16.mul(m23, m30));
        byte m20xm32_m22xm30 = (byte)(GF16.mul(m20, m32) ^ GF16.mul(m22, m30));
        byte m20xm31_m21xm30 = (byte)(GF16.mul(m20, m31) ^ GF16.mul(m21, m30));
        // POD -> entry[a][b] * (entry[c][d] * entry[e][f] + entry[g][h] * entry[i][j])
        return (byte)(GF16.mul(m00, GF16.mul(m11, m22xm33_m23xm32) ^
            GF16.mul(m12, m21xm33_m23xm31) ^ GF16.mul(m13, m21xm32_m22xm31)) ^
            GF16.mul(m01, GF16.mul(m10, m22xm33_m23xm32) ^
                GF16.mul(m12, m20xm33_m23xm30) ^ GF16.mul(m13, m20xm32_m22xm30)) ^
            GF16.mul(m02, GF16.mul(m10, m21xm33_m23xm31) ^
                GF16.mul(m11, m20xm33_m23xm30) ^ GF16.mul(m13, m20xm31_m21xm30)) ^
            GF16.mul(m03, GF16.mul(m10, m21xm32_m22xm31) ^
                GF16.mul(m11, m20xm32_m22xm30) ^ GF16.mul(m12, m20xm31_m21xm30)));
    }

    private static byte determinant5x5(byte[] m, int off)
    {
        byte m00 = m[off++];
        byte m01 = m[off++];
        byte m02 = m[off++];
        byte m03 = m[off++];
        byte m04 = m[off++];
        byte m10 = m[off++];
        byte m11 = m[off++];
        byte m12 = m[off++];
        byte m13 = m[off++];
        byte m14 = m[off++];
        byte m20 = m[off++];
        byte m21 = m[off++];
        byte m22 = m[off++];
        byte m23 = m[off++];
        byte m24 = m[off++];
        byte m30 = m[off++];
        byte m31 = m[off++];
        byte m32 = m[off++];
        byte m33 = m[off++];
        byte m34 = m[off++];
        byte m40 = m[off++];
        byte m41 = m[off++];
        byte m42 = m[off++];
        byte m43 = m[off++];
        byte m44 = m[off];

        byte m10xm21_m11xm20 = (byte)(GF16.mul(m10, m21) ^ GF16.mul(m11, m20));
        byte m10xm22_m12xm20 = (byte)(GF16.mul(m10, m22) ^ GF16.mul(m12, m20));
        byte m10xm23_m13xm20 = (byte)(GF16.mul(m10, m23) ^ GF16.mul(m13, m20));
        byte m10xm24_m14xm20 = (byte)(GF16.mul(m10, m24) ^ GF16.mul(m14, m20));
        byte m11xm22_m12xm21 = (byte)(GF16.mul(m11, m22) ^ GF16.mul(m12, m21));
        byte m11xm23_m13xm21 = (byte)(GF16.mul(m11, m23) ^ GF16.mul(m13, m21));
        byte m11xm24_m14xm21 = (byte)(GF16.mul(m11, m24) ^ GF16.mul(m14, m21));
        byte m12xm23_m13xm22 = (byte)(GF16.mul(m12, m23) ^ GF16.mul(m13, m22));
        byte m12xm24_m14xm22 = (byte)(GF16.mul(m12, m24) ^ GF16.mul(m14, m22));
        byte m13xm24_m14xm23 = (byte)(GF16.mul(m13, m24) ^ GF16.mul(m14, m23));

        byte result = (byte)GF16.mul(//determinant3x3(m, off, 0, 1, 2),
            (GF16.mul(m00, m11xm22_m12xm21) ^
                GF16.mul(m01, m10xm22_m12xm20) ^
                GF16.mul(m02, m10xm21_m11xm20)),
            (GF16.mul(m33, m44) ^ GF16.mul(m34, m43)));
        result ^= GF16.mul(//determinant3x3(m, off, 0, 1, 3),
            (GF16.mul(m00, m11xm23_m13xm21) ^
                GF16.mul(m01, m10xm23_m13xm20) ^
                GF16.mul(m03, m10xm21_m11xm20)),
            (GF16.mul(m32, m44) ^ GF16.mul(m34, m42)));
        result ^= GF16.mul(//determinant3x3(m, off, 0, 1, 4),
            (GF16.mul(m00, m11xm24_m14xm21) ^
                GF16.mul(m01, m10xm24_m14xm20) ^
                GF16.mul(m04, m10xm21_m11xm20)),
            (GF16.mul(m32, m43) ^ GF16.mul(m33, m42)));
        result ^= GF16.mul(//determinant3x3(m, off, 0, 2, 3),
            (GF16.mul(m00, m12xm23_m13xm22) ^
                GF16.mul(m02, m10xm23_m13xm20) ^
                GF16.mul(m03, m10xm22_m12xm20)),
            (GF16.mul(m31, m44) ^ GF16.mul(m34, m41)));
        result ^= GF16.mul(//determinant3x3(m, off, 0, 2, 4),
            (GF16.mul(m00, m12xm24_m14xm22) ^
                GF16.mul(m02, m10xm24_m14xm20) ^
                GF16.mul(m04, m10xm22_m12xm20)),
            (GF16.mul(m31, m43) ^ GF16.mul(m33, m41)));
        result ^= GF16.mul(//determinant3x3(m, off, 0, 3, 4),
            (GF16.mul(m00, m13xm24_m14xm23) ^
                GF16.mul(m03, m10xm24_m14xm20) ^
                GF16.mul(m04, m10xm23_m13xm20)),
            (GF16.mul(m31, m42) ^ GF16.mul(m32, m41)));
        result ^= GF16.mul(//determinant3x3(m, off, 1, 2, 3),
            (GF16.mul(m01, m12xm23_m13xm22) ^
                GF16.mul(m02, m11xm23_m13xm21) ^
                GF16.mul(m03, m11xm22_m12xm21)),
            (GF16.mul(m30, m44) ^ GF16.mul(m34, m40)));
        result ^= GF16.mul(//determinant3x3(m, off, 1, 2, 4),
            (GF16.mul(m01, m12xm24_m14xm22) ^
                GF16.mul(m02, m11xm24_m14xm21) ^
                GF16.mul(m04, m11xm22_m12xm21)),
            (GF16.mul(m30, m43) ^ GF16.mul(m33, m40)));
        result ^= GF16.mul(//determinant3x3(m, off, 1, 3, 4),
            (GF16.mul(m01, m13xm24_m14xm23) ^
                GF16.mul(m03, m11xm24_m14xm21) ^
                GF16.mul(m04, m11xm23_m13xm21)),
            (GF16.mul(m30, m42) ^ GF16.mul(m32, m40)));
        result ^= GF16.mul(//determinant3x3(m, off, 2, 3, 4),
            (GF16.mul(m02, m13xm24_m14xm23) ^
                GF16.mul(m03, m12xm24_m14xm22) ^
                GF16.mul(m04, m12xm23_m13xm22)),
            (GF16.mul(m30, m41) ^ GF16.mul(m31, m40)));
        return result;
    }

    /**
     * T12 (Algorithm 4): SHAKE256 of the private seed, read as GF(16) elements, gives l coefficients
     * for each of the v x o blocks, the block for row j and column k being their polynomial in S, at
     * (j * o + k) * l^2. Every block is symmetric, since S is.
     */
    void genT12(byte[] skSeed, int skSeedOff, byte[] t12)
    {
        int count = v * o * l;
        // both allocated before the seed is expanded, so that no allocation can fail with the
        // expansion in either of them
        byte[] prngOutput = new byte[(count + 1) >>> 1];
        byte[] coefficients = new byte[count];
        SHAKEDigest shake = new SHAKEDigest(256);
        shake.update(skSeed, skSeedOff, SnovaKeyPairGenerator.privateSeedLength);
        shake.doFinal(prngOutput, 0, prngOutput.length);

        GF16.decode(prngOutput, coefficients, count);

        for (int jk = 0, vo = v * o; jk < vo; jk++)
        {
            genAFqS(coefficients, jk * l, t12, jk * lsq);
        }

        Arrays.fill(prngOutput, (byte)0);
        Arrays.fill(coefficients, (byte)0);
    }

    /**
     * Expand P11, P12 and P21 of the m1 public matrices from the public seed (Algorithms 5 and 8),
     * with SHAKE128 in counter mode or AES-128-CTR.
     */
    byte[] genPublicMatrices(byte[] pkSeed, int pkSeedOff)
    {
        int count = m1 * (v * v + 2 * v * o) * lsq;
        byte[] prngOutput = new byte[(count + 1) >>> 1];

        if (params.isPkExpandShake())
        {
            // SHAKE128 of the seed and an 8-byte little-endian block counter, 168 bytes per block
            final int shake128Rate = 168;
            byte[] counterBytes = new byte[8];
            SHAKEDigest shake = new SHAKEDigest(128);
            long blockCounter = 0;
            for (int offset = 0; offset < prngOutput.length; offset += shake128Rate)
            {
                shake.update(pkSeed, pkSeedOff, SnovaKeyPairGenerator.publicSeedLength);
                Pack.longToLittleEndian(blockCounter++, counterBytes, 0);
                shake.update(counterBytes, 0, 8);
                shake.doFinal(prngOutput, offset, Math.min(prngOutput.length - offset, shake128Rate));
            }
        }
        else
        {
            // the AES-128-CTR key stream from a zero IV
            CTRModeCipher ctrCipher = SICBlockCipher.newInstance(AESEngine.newInstance());
            ctrCipher.init(true, new ParametersWithIV(
                new KeyParameter(pkSeed, pkSeedOff, SnovaKeyPairGenerator.publicSeedLength), new byte[16]));
            ctrCipher.processBytes(prngOutput, 0, prngOutput.length, prngOutput, 0);
        }

        byte[] p = new byte[count];
        GF16.decode(prngOutput, p, count);
        return p;
    }

    /**
     * F12 = P12 + P11 * T12, for every one of the m1 maps (see {@link #genF12(byte[], long[], byte[])}).
     */
    void genF12(byte[] p, byte[] t12, byte[] f12)
    {
        long[] t12Rows = packBlockRows(t12, v);
        try
        {
            genF12(p, t12Rows, f12);
        }
        finally
        {
            Arrays.fill(t12Rows, 0L);
        }
    }

    /**
     * F12 and P22 for key generation, from the rows of T12 packed once for both.
     */
    void genF12AndP22(byte[] p, byte[] t12, byte[] f12, byte[] p22)
    {
        long[] t12Rows = packBlockRows(t12, v);
        try
        {
            genF12(p, t12Rows, f12);
            genP22(p, t12, t12Rows, f12, p22);
        }
        finally
        {
            Arrays.fill(t12Rows, 0L);
        }
    }

    /**
     * F12 = P12 + P11 * T12, for every one of the m1 maps. Row k of F12[i][j][c] is formed for
     * every c at once, as the sum over blocks idx and positions kk of element (k, kk) of
     * P11[i][j][idx] times row kk of T12[idx][c], with T12 packed by {@link #packBlockRows}.
     */
    private void genF12(byte[] p, long[] t12Rows, byte[] f12)
    {
        System.arraycopy(p, p12Off, f12, 0, m1 * v * o * lsq);

        final int olLongs = (o * l + 7) >>> 3;
        long[] acc = new long[olLongs];
        for (int mi = 0; mi < m1; mi++)
        {
            for (int j = 0; j < v; j++)
            {
                for (int k = 0; k < l; k++)
                {
                    Arrays.fill(acc, 0L);
                    GF16Utils.mulAddRun(p, ((mi * v + j) * v) * lsq + k * l, lsq, 1, v, l, t12Rows, 0, olLongs, acc);
                    unpackBlockRow(acc, f12, ((mi * v + j) * o) * lsq + k * l);
                }
            }
        }
        Arrays.fill(acc, 0L);
    }

    /**
     * P22 = transpose(T12) * F12 + P21 * T12, for every one of the m1 maps, the block for map i, row
     * j and column c at ((i * o + j) * o + c) * l^2. Row k of P22[i][j][c] is formed for every c at
     * once from F12 and T12 packed by {@link #packBlockRows}. The blocks of T12 are symmetric, so
     * transpose(T12[idx][j]) is T12[idx][j] itself.
     */
    private void genP22(byte[] p, byte[] t12, long[] t12Rows, byte[] f12, byte[] p22)
    {
        final int olLongs = (o * l + 7) >>> 3;
        // acc first, so that no allocation can fail with F12 in f12Rows
        long[] acc = new long[olLongs];
        long[] f12Rows = packBlockRows(f12, m1 * v);
        for (int mi = 0; mi < m1; mi++)
        {
            for (int j = 0; j < o; j++)
            {
                for (int k = 0; k < l; k++)
                {
                    Arrays.fill(acc, 0L);
                    GF16Utils.mulAddRun(t12, j * lsq + k * l, o * lsq, 1, v, l, f12Rows, mi * v * l * olLongs,
                        olLongs, acc);
                    GF16Utils.mulAddRun(p, p21Off + ((mi * o + j) * v) * lsq + k * l, lsq, 1, v, l, t12Rows, 0,
                        olLongs, acc);
                    unpackBlockRow(acc, p22, ((mi * o + j) * o) * lsq + k * l);
                }
            }
        }
        Arrays.fill(f12Rows, 0L);
        Arrays.fill(acc, 0L);
    }

    /**
     * The rows of count block rows of o blocks each, block (j, c) at (j * o + c) * l^2, packed for
     * products with the blocks on the right: row kk of block (j, c) for every c is one vector of
     * o * l elements from rows[(j * l + kk) * olLongs], lane c * l + e holding its element e.
     */
    private long[] packBlockRows(byte[] blocks, int count)
    {
        final int olLongs = (o * l + 7) >>> 3;
        long[] rows = new long[count * l * olLongs];
        for (int j = 0; j < count; j++)
        {
            for (int kk = 0; kk < l; kk++)
            {
                for (int c = 0; c < o; c++)
                {
                    GF16Utils.xorLanes(rows, (j * l + kk) * olLongs, c * l,
                        GF16Utils.pack(blocks, (j * o + c) * lsq + kk * l, l), l);
                }
            }
        }
        return rows;
    }

    /**
     * Reduce acc, an unreduced packed vector of o * l elements laid out as {@link #packBlockRows}
     * lays out a row, and XOR its lanes c * l to c * l + l - 1 into out[off + c * l^2], for each of
     * the o blocks c.
     */
    private void unpackBlockRow(long[] acc, byte[] out, int off)
    {
        for (int t = 0; t < acc.length; t++)
        {
            acc[t] = GF16Utils.reduce(acc[t]);
        }
        for (int c = 0; c < o; c++)
        {
            GF16Utils.unpackXor(GF16Utils.getLanes(acc, 0, c * l, l), out, off + c * lsq, l);
        }
    }

    /**
     * Whip the variables: whipped[(a * blocks + j) * l * r] = S^a * u[j], for a below l and each of
     * the given number of l x r blocks of u. The same rows also go to w packed, as
     * {@link #evaluate} reads them: row k of S^a * u[j] for every a as one vector of l * r
     * elements from w[(j * l + k) * lrLongs], lane a * r + c holding its element c.
     */
    void whip(byte[] u, int blocks, byte[] whipped, long[] w)
    {
        Arrays.fill(whipped, 0, l * blocks * lr, (byte)0);
        Arrays.fill(w, 0, blocks * l * lrLongs, 0L);
        long[] uRows = new long[l];
        for (int j = 0; j < blocks; j++)
        {
            for (int k = 0; k < l; k++)
            {
                uRows[k] = GF16Utils.pack(u, (j * l + k) * r, r);
            }
            for (int k = 0; k < l; k++)
            {
                for (int a = 0; a < l; a++)
                {
                    long sum = 0;
                    for (int kk = 0, sOff = a * lsq + k * l; kk < l; kk++)
                    {
                        sum ^= GF16Utils.mulLanes(S[sOff + kk], uRows[kk]);
                    }
                    long row = GF16Utils.reduce(sum);
                    GF16Utils.unpackXor(row, whipped, (a * blocks + j) * lr + k * r, r);
                    GF16Utils.xorLanes(w, (j * l + k) * lrLongs, a * r, row, r);
                }
            }
        }
        Arrays.fill(uRows, 0L);
    }

    /**
     * The products of the public matrices with the whipped variables, the first step of
     * {@link #evaluate}: for every map i, block row j of P[i] and power b, the l x r matrix
     * sumT0[i][b][j], the sum over nj of P[i][j][nj] * S^b * u[nj], row k for every b going to the
     * packed vector t0[((i * dim + j) * l + k) * lrLongs ..], laid out as w is. u has dim blocks,
     * dim being v or n, and w is the whipped variables packed as {@link #whip} gives them. P[i] is
     * the dim x dim block matrix whose blocks are read where they are: P11, P12 and P21 from the
     * public expansion p, P22 from p22. With dim = v, P[i] is P11 alone and p22 is not read.
     * <p>
     * Each element of P[i] multiplies the l rows S^b u of one row of u together. The whipped
     * variables are secret when signing, so every product is the table-free, branch-free product
     * of {@link GF16Utils}, and every index and loop bound is a function of the parameter set
     * alone.
     * </p>
     */
    void mulMapsByWhipped(byte[] p, byte[] p22, int dim, long[] w, long[] t0)
    {
        long[] acc = new long[lrLongs];

        // Row j of the blocks of P[i] is a run of v blocks, row j of P11 or of P21, then for dim = n
        // a run of o blocks, row j of P12 or of P22.
        for (int mi = 0; mi < m1; mi++)
        {
            for (int ni = 0; ni < dim; ni++)
            {
                byte[] runV, runO;
                int runVOff, runOOff;
                if (ni < v)
                {
                    runV = p;
                    runVOff = ((mi * v + ni) * v) * lsq;
                    runO = p;
                    runOOff = p12Off + ((mi * v + ni) * o) * lsq;
                }
                else
                {
                    runV = p;
                    runVOff = p21Off + ((mi * o + ni - v) * v) * lsq;
                    runO = p22;
                    runOOff = ((mi * o + ni - v) * o) * lsq;
                }

                for (int k = 0, t0Off = (mi * dim + ni) * l * lrLongs; k < l; k++, t0Off += lrLongs)
                {
                    Arrays.fill(acc, 0L);
                    GF16Utils.mulAddRun(runV, runVOff + k * l, lsq, 1, v, l, w, 0, lrLongs, acc);
                    GF16Utils.mulAddRun(runO, runOOff + k * l, lsq, 1, dim - v, l, w, v * l * lrLongs, lrLongs, acc);
                    for (int t = 0; t < lrLongs; t++)
                    {
                        t0[t0Off + t] = GF16Utils.reduce(acc[t]);
                    }
                }
            }
        }

        Arrays.fill(acc, 0L);
    }

    /**
     * Evaluate the whipped central map (Algorithms 16 and 21) for whipped variables u: add, for each
     * of the o equations i, the r x l matrix sum over terms a of
     * A[i, a] * transpose(u) * Q1[i, a] * P[i'] * Q2[i, a] * u * B[i, a], with i' = (i + a) mod m1,
     * into out[i * l * r]. u has dim blocks, dim being v or n, whipped is the whipped variables as
     * {@link #whip} gives them, and t0 the products P[i'] * S^b * u as
     * {@link #mulMapsByWhipped} gives them.
     * <p>
     * The products with the Q matrices are taken apart into the powers of S: first
     * D[i', a, b] = transpose(S^a u) * P[i'] * (S^b u) for every i', a and b, then the scalar
     * combinations by q1 and q2 for each term.
     * </p>
     * <p>
     * The products are formed a row at a time from packed rows (see {@link GF16Utils}): the
     * elements of one matrix multiply the packed rows of the other, and the sums stay unreduced
     * until a row is complete. The whipped variables are secret when signing, so every product is
     * the table-free, branch-free {@link GF16Utils#mulLanes(int, long)}, and every index and loop
     * bound is a function of the parameter set alone.
     * </p>
     */
    void evaluate(int dim, byte[] whipped, long[] t0, byte[] out)
    {
        // all allocated before the whipped variables are read, so that no allocation can fail with
        // a secret in one of them
        long[] acc = new long[Math.max(lrLongs, r)];
        long[] t1 = new long[m1 * lsq * r];
        byte[] q12 = new byte[lsq];
        long[] temp1 = new long[r];
        long[] temp2 = new long[r];
        long[] outRows = new long[r];

        // t1[((i * l + a) * l + b) * r + j1] is row j1 of D[i][a][b], the sum over j of
        // transpose(S^a * u[j]) * sumT0[i][b][j]
        for (int mi = 0; mi < m1; mi++)
        {
            for (int a = 0; a < l; a++)
            {
                for (int j1 = 0; j1 < r; j1++)
                {
                    Arrays.fill(acc, 0, lrLongs, 0L);
                    GF16Utils.mulAddRun(whipped, a * dim * lr + j1, lr, r, dim, l, t0, mi * dim * l * lrLongs,
                        lrLongs, acc);
                    for (int t = 0; t < lrLongs; t++)
                    {
                        acc[t] = GF16Utils.reduce(acc[t]);
                    }
                    for (int b = 0, t1Off = (mi * l + a) * lr + j1; b < l; b++, t1Off += r)
                    {
                        t1[t1Off] = GF16Utils.getLanes(acc, 0, b * r, r);
                    }
                }
            }
        }

        // For each equation i and term a, with id = i * alpha + a:
        // temp1 = sum over c, d of q1[c] * q2[d] * D[i'][c][d], then out[i] += A * temp1 * B.
        for (int mi = 0; mi < o; mi++)
        {
            Arrays.fill(outRows, 0L);
            for (int a = 0, miPrime = mi % m1; a < alpha; a++)
            {
                int id = mi * alpha + a;

                for (int c = 0; c < l; c++)
                {
                    byte q1c = q1[id * l + c];
                    for (int d = 0; d < l; d++)
                    {
                        q12[c * l + d] = GF16.mul(q1c, q2[id * l + d]);
                    }
                }
                Arrays.fill(acc, 0, r, 0L);
                GF16Utils.mulAddRun(q12, 0, l, 1, l, l, t1, miPrime * lsq * r, r, acc);
                for (int j1 = 0; j1 < r; j1++)
                {
                    temp1[j1] = GF16Utils.reduce(acc[j1]);
                }

                // temp2 = temp1 * B, r x l
                for (int j1 = 0; j1 < r; j1++)
                {
                    long row = temp1[j1], sum = 0;
                    for (int k = 0; k < r; k++, row >>>= 8)
                    {
                        sum ^= GF16Utils.mulLanes((int)row & 0x0F, bRows[id * r + k]);
                    }
                    temp2[j1] = GF16Utils.reduce(sum);
                }

                // out[i] += A * temp2, the sums over every term reduced once
                for (int i = 0; i < r; i++)
                {
                    long sum = outRows[i];
                    for (int k = 0, aOff = id * rsq + i * r; k < r; k++)
                    {
                        sum ^= GF16Utils.mulLanes(aAlpha[aOff + k], temp2[k]);
                    }
                    outRows[i] = sum;
                }

                if (++miPrime == m1)
                {
                    miPrime = 0;
                }
            }

            for (int i = 0; i < r; i++)
            {
                GF16Utils.unpackXor(GF16Utils.reduce(outRows[i]), out, mi * lr + i * l, l);
            }
        }

        Arrays.fill(acc, 0L);
        Arrays.fill(t1, 0L);
        Arrays.fill(temp1, 0L);
        Arrays.fill(temp2, 0L);
        Arrays.fill(outRows, 0L);
    }

    /**
     * The whipped F21 of the signer: row j of the l x r matrix for map i, power b and oil block k,
     * whippedF21[((i * l + b) * o + k) * l + j], packed, receives row j of the sum over
     * the v vinegar blocks nj of F21[i][k][nj] * S^b * u[nj], for every map i, oil block k and power b,
     * where F21 = P21 + transpose(T12) * P11. The products P11 * S^b * u are t0, from
     * {@link #mulMapsByWhipped} with dim = v, so this is P21 * S^b * u plus T12 times t0, and F21
     * itself is never formed. The blocks of T12 are symmetric, so transpose(T12[idx][k]) is
     * T12[idx][k] itself.
     */
    void whipF21(byte[] p, byte[] t12, long[] w, long[] t0, long[] whippedF21)
    {
        long[] acc = new long[lrLongs];
        for (int mi = 0; mi < m1; mi++)
        {
            for (int k = 0; k < o; k++)
            {
                for (int i = 0; i < l; i++)
                {
                    Arrays.fill(acc, 0L);
                    GF16Utils.mulAddRun(p, p21Off + ((mi * o + k) * v) * lsq + i * l, lsq, 1, v, l, w, 0, lrLongs,
                        acc);
                    GF16Utils.mulAddRun(t12, k * lsq + i * l, o * lsq, 1, v, l, t0, mi * v * l * lrLongs, lrLongs,
                        acc);
                    storeWhippedRows(acc, whippedF21, (mi * l * o + k) * l + i, o * l);
                }
            }
        }
        Arrays.fill(acc, 0L);
    }

    /**
     * The whipped F12 of the signer: row j of the l x r matrix for map i, power b and oil block k,
     * whippedF12[((i * l + b) * o + k) * l + j], packed, receives row j of the sum over the v
     * vinegar blocks nj of transpose(F12[i][nj][k]) * S^b * u[nj].
     */
    void whipF12(byte[] f12, long[] w, long[] whippedF12)
    {
        long[] acc = new long[lrLongs];
        for (int mi = 0; mi < m1; mi++)
        {
            for (int k = 0; k < o; k++)
            {
                for (int i = 0; i < l; i++)
                {
                    Arrays.fill(acc, 0L);
                    GF16Utils.mulAddRun(f12, (mi * v * o + k) * lsq + i, o * lsq, l, v, l, w, 0, lrLongs, acc);
                    storeWhippedRows(acc, whippedF12, (mi * l * o + k) * l + i, o * l);
                }
            }
        }
        Arrays.fill(acc, 0L);
    }

    /**
     * Reduce acc, an unreduced packed vector laid out as a row of {@link #whip}'s w, and store its
     * lanes b * r to b * r + r - 1 as the packed row out[off + b * stride], for each power b.
     */
    private void storeWhippedRows(long[] acc, long[] out, int off, int stride)
    {
        for (int t = 0; t < acc.length; t++)
        {
            acc[t] = GF16Utils.reduce(acc[t]);
        }
        for (int b = 0; b < l; b++)
        {
            out[off + b * stride] = GF16Utils.getLanes(acc, 0, b * r, r);
        }
    }

    /**
     * Add the coefficients of the oil variables to the signer's linear system (Algorithm 17). For
     * equation i, term a and oil block k, with i' = (i + a) mod m1 and id = i * alpha + a, the F21
     * term is A * transpose(X[k]) * x21 and the F12 term is x12 * X[k] * B, where
     * x21 = Q1 * (sum over b of q2[b] * whippedF21[i'][b][k]) * B and
     * x12 = A * transpose(sum over b of q1[b] * whippedF12[i'][b][k]) * Q2, X[k] being the l x r
     * matrix of oil block k. Row t1 * l + t2 of the r x l result of equation i is row
     * i * l * r + t1 * l + t2 of gauss, and the coefficient of element (c1, c2) of X[k] in it is
     * column k * l * r + c1 * r + c2. The rows of gauss are packed, words longs a row, column c in
     * lane c.
     * <p>
     * whippedF21 and whippedF12 are packed rows as {@link #whipF21} and {@link #whipF12} give them.
     * For each equation and oil block the coefficients of every term are added unreduced and
     * reduced once. The whipped matrices are secret, so every product is the table-free,
     * branch-free product of {@link GF16Utils}, and every index and loop bound is a function of
     * the parameter set alone.
     * </p>
     */
    void addOilCoefficients(long[] whippedF21, long[] whippedF12, long[] gauss, int words)
    {
        long[] temp21 = new long[l];
        long[] temp21xB = new long[l];
        long[] x21 = new long[l];
        long[] v12 = new long[l];
        long[] temp12 = new long[r];
        long[] axTemp12 = new long[r];
        long[] x12 = new long[r];
        // coefficient rows: row c1 of the r x l block of (t1, t2) is coeffs[(t1 * l + t2) * l + c1]
        long[] coeffs = new long[r * lsq];

        for (int mi = 0; mi < o; mi++)
        {
            for (int idx = 0; idx < o; idx++)
            {
                Arrays.fill(coeffs, 0L);
                for (int a = 0, miPrime = mi % m1; a < alpha; a++)
                {
                    int id = mi * alpha + a;

                    // temp21 = sum over b of q2[b] * whippedF21[i'][b][k], and v12 the same with q1 and
                    // whippedF12, both l x r
                    Arrays.fill(temp21, 0L);
                    Arrays.fill(v12, 0L);
                    for (int b = 0, wOff = (miPrime * l * o + idx) * l; b < l; b++, wOff += o * l)
                    {
                        GF16Utils.mulAddScalar(q2[id * l + b], whippedF21, wOff, l, temp21, 0, 1);
                        GF16Utils.mulAddScalar(q1[id * l + b], whippedF12, wOff, l, v12, 0, 1);
                    }

                    // x21 = Q1 * temp21 * B, l x l
                    for (int i1 = 0; i1 < l; i1++)
                    {
                        long row = GF16Utils.reduce(temp21[i1]), sum = 0;
                        for (int k = 0; k < r; k++, row >>>= 8)
                        {
                            sum ^= GF16Utils.mulLanes((int)row & 0x0F, bRows[id * r + k]);
                        }
                        temp21xB[i1] = GF16Utils.reduce(sum);
                    }
                    for (int i1 = 0, qOff = id * lsq; i1 < l; i1++)
                    {
                        long sum = 0;
                        for (int k = 0; k < l; k++)
                        {
                            sum ^= GF16Utils.mulLanes(qAlpha1[qOff + i1 * l + k], temp21xB[k]);
                        }
                        x21[i1] = GF16Utils.reduce(sum);
                    }

                    // x12 = A * transpose(v12) * Q2, r x l
                    for (int j1 = 0; j1 < r; j1++)
                    {
                        temp12[j1] = 0;
                    }
                    for (int i1 = 0; i1 < l; i1++)
                    {
                        long row = GF16Utils.reduce(v12[i1]);
                        for (int j1 = 0; j1 < r; j1++, row >>>= 8)
                        {
                            temp12[j1] |= (row & 0x0F) << (i1 << 3);
                        }
                    }
                    for (int t1 = 0, aOff = id * rsq; t1 < r; t1++)
                    {
                        long sum = 0;
                        for (int k = 0; k < r; k++)
                        {
                            sum ^= GF16Utils.mulLanes(aAlpha[aOff + t1 * r + k], temp12[k]);
                        }
                        axTemp12[t1] = GF16Utils.reduce(sum);
                    }
                    for (int t1 = 0; t1 < r; t1++)
                    {
                        long row = axTemp12[t1], sum = 0;
                        for (int k = 0; k < l; k++, row >>>= 8)
                        {
                            sum ^= GF16Utils.mulLanes((int)row & 0x0F, q2Rows[id * l + k]);
                        }
                        x12[t1] = GF16Utils.reduce(sum);
                    }

                    // row (t1, t2), element (c1, c2): x21[c1][t2] * A[t1][c2] + x12[t1][c1] * B[c2][t2], formed
                    // as rows over c2 from the rows of A and the columns of B
                    for (int c1 = 0; c1 < l; c1++)
                    {
                        long row = x21[c1];
                        for (int t2 = 0; t2 < l; t2++, row >>>= 8)
                        {
                            GF16Utils.mulAddScalar((int)row & 0x0F, aRows, id * r, r, coeffs, t2 * l + c1, lsq);
                        }
                    }
                    for (int t1 = 0; t1 < r; t1++)
                    {
                        long row = x12[t1];
                        for (int c1 = 0; c1 < l; c1++, row >>>= 8)
                        {
                            GF16Utils.mulAddScalar((int)row & 0x0F, bCols, id * l, l, coeffs, t1 * lsq + c1, l);
                        }
                    }

                    if (++miPrime == m1)
                    {
                        miPrime = 0;
                    }
                }

                for (int t = 0; t < r * l; t++)
                {
                    for (int c1 = 0; c1 < l; c1++)
                    {
                        GF16Utils.xorLanes(gauss, (mi * lr + t) * words, idx * lr + c1 * r,
                            GF16Utils.reduce(coeffs[t * l + c1]), r);
                    }
                }
            }
        }

        Arrays.fill(temp21, 0L);
        Arrays.fill(temp21xB, 0L);
        Arrays.fill(x21, 0L);
        Arrays.fill(v12, 0L);
        Arrays.fill(temp12, 0L);
        Arrays.fill(axTemp12, 0L);
        Arrays.fill(x12, 0L);
        Arrays.fill(coeffs, 0L);
    }
}

