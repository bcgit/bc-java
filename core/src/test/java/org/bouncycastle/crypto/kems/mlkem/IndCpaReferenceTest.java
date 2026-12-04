package org.bouncycastle.crypto.kems.mlkem;

import java.util.Random;

import junit.framework.TestCase;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.crypto.params.MLKEMParameters;
import org.bouncycastle.util.Arrays;

/**
 * Checks MLKEMIndCpa.encrypt and decrypt against the same computation done with schoolbook
 * multiplication mod X^256 + 1 and q, at the extremes of their inputs: 12-bit key coefficients of up
 * to 4095, which neither the private key nor the public key inside it is checked against, and
 * ciphertexts that decompress to the largest values.
 * <p>
 * Poly.polyInverseNtt is exact only for inputs in [-(q + 1) / 2, q / 2], the range of
 * PolyVec.pointwiseAccumulate, and does not check it (PlantardTransformTest.testInverseInputRange shows
 * that [0, q] fails). This test fails if a change to either path gives the inverse NTT anything else
 * that takes it out of range, or if the results after it leave the ranges the compressions accept.
 */
public class IndCpaReferenceTest
    extends TestCase
{
    private static final int N = MLKEMEngine.N;
    private static final int Q = MLKEMEngine.Q;
    private static final int RANDOM_CASES = 4;

    // r_i^-j for the root r_i = 17^(2 brv7(i) + 1) of pair i, and 128^-1
    private static final int[][] INV_POWERS = new int[N / 2][N / 2];
    private static final int INV128 = pow(128, Q - 2);

    static
    {
        for (int i = 0; i < N / 2; i++)
        {
            int invRoot = pow(pow(17, 2 * brv7(i) + 1), Q - 2);
            INV_POWERS[i][0] = 1;
            for (int j = 1; j < N / 2; j++)
            {
                INV_POWERS[i][j] = INV_POWERS[i][j - 1] * invRoot % Q;
            }
        }
    }

    private static final MLKEMParameters[] PARAMETERS = {
        MLKEMParameters.ml_kem_512, MLKEMParameters.ml_kem_768, MLKEMParameters.ml_kem_1024 };

    private static int pow(int base, int e)
    {
        int r = 1;
        for (int i = 0; i < e; i++)
        {
            r = r * base % Q;
        }
        return r;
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

    private static int mod(long x)
    {
        return (int)(((x % Q) + Q) % Q);
    }

    /**
     * The polynomial whose NTT is a, from the definition: a holds f mod (X^2 - r_i) as the pair
     * (a[2i], a[2i + 1]), so f[2j] = 128^-1 * sum_i a[2i] * r_i^-j, and likewise for f[2j + 1].
     */
    private static int[] inverseNtt(Poly a)
    {
        short[] c = a.getCoeffs();
        int[] f = new int[N];
        for (int j = 0; j < N / 2; j++)
        {
            long f0 = 0, f1 = 0;
            for (int i = 0; i < N / 2; i++)
            {
                f0 += (long)mod(c[2 * i]) * INV_POWERS[i][j];
                f1 += (long)mod(c[2 * i + 1]) * INV_POWERS[i][j];
            }
            f[2 * j] = mod(mod(f0) * (long)INV128);
            f[2 * j + 1] = mod(mod(f1) * (long)INV128);
        }
        return f;
    }

    /**
     * acc += a * b mod (X^256 + 1, q).
     */
    private static void mulAdd(long[] acc, int[] a, short[] b)
    {
        for (int i = 0; i < N; i++)
        {
            for (int j = 0; j < N; j++)
            {
                long p = (long)a[i] * mod(b[j]);
                if (i + j < N)
                {
                    acc[i + j] += p;
                }
                else
                {
                    acc[i + j - N] -= p;
                }
            }
        }
    }

    private static Poly toPoly(long[] acc)
    {
        Poly p = new Poly();
        for (int i = 0; i < N; i++)
        {
            p.setCoeffIndex(i, (short)mod(acc[i]));
        }
        return p;
    }

    private static void addTo(long[] acc, Poly p)
    {
        for (int i = 0; i < N; i++)
        {
            acc[i] += p.getCoeffIndex(i);
        }
    }

    private static byte[] referenceDecrypt(MLKEMEngine engine, byte[] sk, byte[] ct)
    {
        int k = engine.getK();
        PolyVec s = new PolyVec(k), u = new PolyVec(k);
        Poly v = new Poly();
        s.fromBytes(sk, 0);
        u.decompressPolyVec(ct, 0);
        if (k == 4)
        {
            v.decompressPoly160(ct, engine.getPolyVecCompressedBytes());
        }
        else
        {
            v.decompressPoly128(ct, engine.getPolyVecCompressedBytes());
        }

        // w = v - s . u
        long[] w = new long[N];
        for (int i = 0; i < k; i++)
        {
            mulAdd(w, inverseNtt(s.getVectorIndex(i)), u.getVectorIndex(i).getCoeffs());
        }
        byte[] m = new byte[N / 8];
        for (int i = 0; i < N; i++)
        {
            int x = mod(v.getCoeffIndex(i) - w[i]);
            int bit = (((x << 1) + Q / 2) / Q) & 1;
            m[i >> 3] |= (byte)(bit << (i & 7));
        }
        return m;
    }

    private static byte[] referenceEncrypt(MLKEMEngine engine, MLKEMIndCpa indCpa, byte[] pk, byte[] msg, byte[] coins)
    {
        int k = engine.getK();
        PolyVec t = new PolyVec(k);
        byte[] rho = indCpa.unpackPublicKey(t, pk, 0);
        PolyVec[] at = new PolyVec[k];
        for (int i = 0; i < k; i++)
        {
            at[i] = new PolyVec(k);
        }
        indCpa.generateMatrixA(at, rho, true);

        // the noise, sampled as encrypt does: r with eta1, then e1 and e2 with eta2
        SHAKEDigest xof = new SHAKEDigest(256);
        byte nonce = 0;
        Poly[] r = new Poly[k], e1 = new Poly[k];
        for (int i = 0; i < k; i++)
        {
            r[i] = new Poly();
            if (engine.getEta1() == 2)
            {
                r[i].getNoiseEta2(xof, coins, 0, nonce++);
            }
            else
            {
                r[i].getNoiseEta3(xof, coins, 0, nonce++);
            }
        }
        for (int i = 0; i < k; i++)
        {
            e1[i] = new Poly();
            e1[i].getNoiseEta2(xof, coins, 0, nonce++);
        }
        Poly e2 = new Poly();
        e2.getNoiseEta2(xof, coins, 0, nonce);
        Poly mu = new Poly();
        mu.fromMsg(msg, 0);

        // u = A^T r + e1, v = t . r + e2 + mu, all mod q
        PolyVec u = new PolyVec(k);
        for (int i = 0; i < k; i++)
        {
            long[] acc = new long[N];
            for (int j = 0; j < k; j++)
            {
                mulAdd(acc, inverseNtt(at[i].getVectorIndex(j)), r[j].getCoeffs());
            }
            addTo(acc, e1[i]);
            u.vec[i] = toPoly(acc);
        }
        long[] acc = new long[N];
        for (int j = 0; j < k; j++)
        {
            mulAdd(acc, inverseNtt(t.getVectorIndex(j)), r[j].getCoeffs());
        }
        addTo(acc, e2);
        addTo(acc, mu);
        Poly v = toPoly(acc);

        // the compressions are exact on [0, q) (CompressTest)
        byte[] ct = new byte[engine.getCipherTextBytes()];
        u.compressPolyVec(ct, 0);
        byte[] cv = (k == 4) ? v.compressPoly160() : v.compressPoly128();
        System.arraycopy(cv, 0, ct, engine.getPolyVecCompressedBytes(), cv.length);
        return ct;
    }

    /**
     * A 12-bit encoding of k polynomials with every coefficient set to value.
     */
    private static byte[] filled12(int k, int value)
    {
        byte[] r = new byte[k * MLKEMEngine.PolyBytes];
        for (int i = 0; i < r.length; i += 3)
        {
            r[i] = (byte)value;
            r[i + 1] = (byte)((value >> 8) | (value << 4));
            r[i + 2] = (byte)(value >> 4);
        }
        return r;
    }

    private static byte[] filled(int len, int value)
    {
        byte[] r = new byte[len];
        Arrays.fill(r, (byte)value);
        return r;
    }

    private static byte[] random(int len, Random random)
    {
        byte[] r = new byte[len];
        random.nextBytes(r);
        return r;
    }

    public void testDecrypt()
    {
        Random random = new Random(1L);
        for (int p = 0; p < PARAMETERS.length; p++)
        {
            MLKEMEngine engine = MLKEMEngine.getInstance(PARAMETERS[p]);
            MLKEMIndCpa indCpa = new MLKEMIndCpa(engine);
            int k = engine.getK();
            int ctLen = engine.getCipherTextBytes();

            byte[][] keys = { filled12(k, 4095), filled12(k, Q), filled12(k, Q - 1), filled12(k, 0),
                random(k * MLKEMEngine.PolyBytes, random) };
            byte[][] cts = { filled(ctLen, 0xFF), filled(ctLen, 0x00), filled(ctLen, 0x55),
                random(ctLen, random) };
            for (int i = 0; i < keys.length; i++)
            {
                for (int j = 0; j < cts.length; j++)
                {
                    checkDecrypt(engine, indCpa, keys[i], cts[j], "k = " + k + ", key " + i + ", ciphertext " + j);
                }
            }
            for (int n = 0; n < RANDOM_CASES; n++)
            {
                checkDecrypt(engine, indCpa, random(k * MLKEMEngine.PolyBytes, random), random(ctLen, random),
                    "k = " + k + ", random " + n);
            }
        }
    }

    private static void checkDecrypt(MLKEMEngine engine, MLKEMIndCpa indCpa, byte[] sk, byte[] ct, String label)
    {
        byte[] m = new byte[N / 8];
        indCpa.decrypt(Arrays.clone(sk), ct, m);
        assertTrue(label, Arrays.areEqual(referenceDecrypt(engine, sk, ct), m));
    }

    public void testEncrypt()
    {
        Random random = new Random(2L);
        for (int p = 0; p < PARAMETERS.length; p++)
        {
            MLKEMEngine engine = MLKEMEngine.getInstance(PARAMETERS[p]);
            MLKEMIndCpa indCpa = new MLKEMIndCpa(engine);
            int k = engine.getK();
            byte[] rho = random(MLKEMEngine.SymBytes, random);

            byte[][] keys = { filled12(k, 4095), filled12(k, Q), filled12(k, Q - 1), filled12(k, 0),
                random(k * MLKEMEngine.PolyBytes, random) };
            byte[][] msgs = { filled(MLKEMEngine.SymBytes, 0xFF), filled(MLKEMEngine.SymBytes, 0x00),
                random(MLKEMEngine.SymBytes, random) };
            for (int i = 0; i < keys.length; i++)
            {
                byte[] pk = Arrays.concatenate(keys[i], rho);
                for (int j = 0; j < msgs.length; j++)
                {
                    checkEncrypt(engine, indCpa, pk, msgs[j], random(MLKEMEngine.SymBytes, random),
                        "k = " + k + ", key " + i + ", message " + j);
                }
            }
            for (int n = 0; n < RANDOM_CASES; n++)
            {
                byte[] pk = Arrays.concatenate(random(k * MLKEMEngine.PolyBytes, random), random(MLKEMEngine.SymBytes, random));
                checkEncrypt(engine, indCpa, pk, random(MLKEMEngine.SymBytes, random),
                    random(MLKEMEngine.SymBytes, random), "k = " + k + ", random " + n);
            }
        }
    }

    private static void checkEncrypt(MLKEMEngine engine, MLKEMIndCpa indCpa, byte[] pk, byte[] msg, byte[] coins,
        String label)
    {
        byte[] ct = indCpa.encrypt(pk, 0, msg, 0, coins, 0);
        assertTrue(label, Arrays.areEqual(referenceEncrypt(engine, indCpa, pk, msg, coins), ct));
    }
}
