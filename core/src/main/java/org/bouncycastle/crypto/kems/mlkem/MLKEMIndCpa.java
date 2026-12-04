package org.bouncycastle.crypto.kems.mlkem;

import org.bouncycastle.crypto.CryptoServicePurpose;
import org.bouncycastle.crypto.Xof;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.util.Arrays;

class MLKEMIndCpa
{
    private static final int SHAKE128_RATE = 168;

    private static final int NUM_MATRIX_BLOCKS =
        (((12 * MLKEMEngine.N / 8) << 12) / MLKEMEngine.Q + SHAKE128_RATE) / SHAKE128_RATE;

    private final MLKEMEngine engine;

    MLKEMIndCpa(MLKEMEngine engine)
    {
        this.engine = engine;
    }

    /**
     * Generates IndCpa Key Pair
     *
     * @return KeyPair where each key is represented as bytes
     */
    byte[][] generateKeyPair(byte[] d)
    {
        int K = engine.getK();

        PolyVec secretKey = new PolyVec(K);
        PolyVec e = new PolyVec(K);

        // (p, sigma) <- G(d || k)

        byte[] buf = new byte[2 * MLKEMEngine.SymBytes];
        byte[] dK = Arrays.append(d, (byte)K);
        MLKEMEngine.hash_G(dK, buf);
        Arrays.clear(dK);

        PolyVec[] matrixA = new PolyVec[K];
        for (int i = 0; i < K; i++)
        {
            matrixA[i] = new PolyVec(K);
        }
        generateMatrixA(matrixA, buf, false);

        SHAKEDigest xof = new SHAKEDigest(256, CryptoServicePurpose.INTERNAL);

        byte nonce = 0;
        if (engine.getEta1() == 2)
        {
            for (int i = 0; i < K; i++)
            {
                secretKey.getVectorIndex(i).getNoiseEta2(xof, buf, MLKEMEngine.SymBytes, nonce++);
            }

            for (int i = 0; i < K; i++)
            {
                e.getVectorIndex(i).getNoiseEta2(xof, buf, MLKEMEngine.SymBytes, nonce++);
            }
        }
        else
        {
            for (int i = 0; i < K; i++)
            {
                secretKey.getVectorIndex(i).getNoiseEta3(xof, buf, MLKEMEngine.SymBytes, nonce++);
            }

            for (int i = 0; i < K; i++)
            {
                e.getVectorIndex(i).getNoiseEta3(xof, buf, MLKEMEngine.SymBytes, nonce++);
            }
        }

        secretKey.polyVecNtt();

        e.polyVecNttUnreduced();

        PolyVec publicKey = new PolyVec(K);
        PolyVec.MulCache secretKeyCache = secretKey.mulCache();
        for (int i = 0; i < K; i++)
        {
            PolyVec.pointwiseAccumulate(publicKey.getVectorIndex(i), matrixA[i], secretKeyCache);
            publicKey.getVectorIndex(i).removePlantardFactor();
        }
        secretKeyCache.clear();
        publicKey.addPoly(e);
        publicKey.reducePoly();

        byte[][] keyPair = new byte[][]{ packPublicKey(publicKey, buf), packSecretKey(secretKey) };

        // buf holds the noise seed sigma
        Arrays.clear(buf);
        secretKey.clear();
        e.clear();

        return keyPair;
    }

    void decrypt(byte[] secretKey, byte[] cipherText, byte[] m)
    {
        int K = engine.getK();

        PolyVec bp = new PolyVec(K), skpv = new PolyVec(K);
        Poly v = new Poly(), mp = new Poly();

        unpackCipherText(bp, v, cipherText, 0);
        unpackSecretKey(skpv, secretKey);

        bp.polyVecNttUnreduced();

        PolyVec.pointwiseAccumulate(mp, skpv, bp.mulCache());

        mp.polyInverseNtt();
        mp.subtract(v);
        mp.reduce();
        mp.toMsg(m);

        skpv.clear();
        mp.clear();
    }

    byte[] encrypt(byte[] pk, int pkOff, byte[] msg, int msgOff, byte[] coins, int coinsOff)
    {
        int K = engine.getK();

        byte nonce = (byte)0;
        PolyVec sp = new PolyVec(K), pkpv = new PolyVec(K), ep = new PolyVec(K), bp = new PolyVec(K);
        Poly errorPoly = new Poly(), v = new Poly(), k = new Poly();

        byte[] seed = unpackPublicKey(pkpv, pk, pkOff);

        k.fromMsg(msg, msgOff);

        PolyVec[] matrixATransposed = new PolyVec[engine.getK()];
        for (int i = 0; i < K; i++)
        {
            matrixATransposed[i] = new PolyVec(K);
        }
        generateMatrixA(matrixATransposed, seed, true);

        SHAKEDigest xof = new SHAKEDigest(256, CryptoServicePurpose.INTERNAL);

        if (engine.getEta1() == 2)
        {
            for (int i = 0; i < K; i++)
            {
                sp.getVectorIndex(i).getNoiseEta2(xof, coins, coinsOff, nonce++);
            }
        }
        else
        {
            for (int i = 0; i < K; i++)
            {
                sp.getVectorIndex(i).getNoiseEta3(xof, coins, coinsOff, nonce++);
            }
        }

        for (int i = 0; i < K; i++)
        {
            ep.getVectorIndex(i).getNoiseEta2(xof, coins, coinsOff, nonce++);
        }
        errorPoly.getNoiseEta2(xof, coins, coinsOff, nonce);

        sp.polyVecNttUnreduced();

        PolyVec.MulCache spCache = sp.mulCache();
        for (int i = 0; i < K; i++)
        {
            PolyVec.pointwiseAccumulate(bp.getVectorIndex(i), matrixATransposed[i], spCache);
        }

        PolyVec.pointwiseAccumulate(v, pkpv, spCache);
        spCache.clear();

        bp.polyVecInverseNtt();

        v.polyInverseNtt();

        bp.addPoly(ep);

        v.add(errorPoly);
        v.add(k);

        // bp and v are in [-1667, 3331]: the inverse NTT's [-(q + 1) / 2, q / 2], an error in [-2, 2] and,
        // for v, a message coefficient of 0 or (q + 1) / 2. Every compression gives the same result there as
        // on the coefficients mod q (CompressTest), so they are not reduced first.
        byte[] cipherText = packCipherText(bp, v);

        // the uncompressed bp and v carry more of sp, the errors and the message than the ciphertext does
        sp.clear();
        ep.clear();
        errorPoly.clear();
        k.clear();
        bp.clear();
        v.clear();

        return cipherText;
    }

    private byte[] packCipherText(PolyVec b, Poly v)
    {
        int polyVecCompressedBytes = engine.getPolyVecCompressedBytes();

        byte[] outBuf = new byte[engine.getCipherTextBytes()];
        b.compressPolyVec(outBuf, 0);

        byte[] compressedPoly;
        if (engine.getK() == 4)
        {
            compressedPoly = v.compressPoly160();
        }
        else
        {
            compressedPoly = v.compressPoly128();
        }

        System.arraycopy(compressedPoly, 0, outBuf, polyVecCompressedBytes, engine.getPolyCompressedBytes());
        return outBuf;
    }

    private void unpackCipherText(PolyVec b, Poly v, byte[] cBuf, int cOff)
    {
        b.decompressPolyVec(cBuf, cOff);
        cOff += engine.getPolyVecCompressedBytes();

        if (engine.getK() == 4)
        {
            v.decompressPoly160(cBuf, cOff);
        }
        else
        {
            v.decompressPoly128(cBuf, cOff);
        }
    }

    byte[] packPublicKey(PolyVec publicKeyPolyVec, byte[] seed)
    {
        int indCpaPublicKeyBytes = engine.getPublicKeyBytes();
        int polyVecBytes = engine.getPolyVecBytes();

        byte[] buf = new byte[indCpaPublicKeyBytes];
        publicKeyPolyVec.toBytes(buf, 0);
        System.arraycopy(seed, 0, buf, polyVecBytes, MLKEMEngine.SymBytes);
        return buf;
    }

    byte[] unpackPublicKey(PolyVec publicKeyPolyVec, byte[] pk, int pkOff)
    {
        int polyVecBytes = engine.getPolyVecBytes();

        byte[] outputSeed = new byte[MLKEMEngine.SymBytes];
        publicKeyPolyVec.fromBytes(pk, pkOff);
        System.arraycopy(pk, pkOff + polyVecBytes, outputSeed, 0, MLKEMEngine.SymBytes);
        return outputSeed;
    }

    byte[] packSecretKey(PolyVec secretKeyPolyVec)
    {
        byte[] r = new byte[engine.getPolyVecBytes()];
        secretKeyPolyVec.toBytes(r, 0);
        return r;
    }

    void unpackSecretKey(PolyVec secretKeyPolyVec, byte[] secretKey)
    {
        secretKeyPolyVec.fromBytes(secretKey, 0);
    }

    void generateMatrixA(PolyVec[] aMatrix, byte[] seed, boolean transpose)
    {
        int K = engine.getK();
        SHAKEDigest xof = new SHAKEDigest(128, CryptoServicePurpose.INTERNAL);

        byte[] buf = new byte[NUM_MATRIX_BLOCKS * SHAKE128_RATE + 2];
        for (int i = 0; i < K; i++)
        {
            for (int j = 0; j < K; j++)
            {
                xof.reset();

                xof.update(seed, 0, MLKEMEngine.SymBytes);

                if (transpose)
                {
                    xof.update((byte)i);
                    xof.update((byte)j);
                }
                else
                {
                    xof.update((byte)j);
                    xof.update((byte)i);
                }

                sampleNtt(xof, aMatrix[i].getVectorIndex(j), buf);
            }
        }
    }

    /**
     * FIPS 203 Algorithm 7 (SampleNTT): fill a with coefficients rejection sampled from the XOF output, read as one
     * continuous stream. buf must hold at least NUM_MATRIX_BLOCKS * SHAKE128_RATE + 2 bytes.
     */
    static void sampleNtt(Xof xof, Poly a, byte[] buf)
    {
        int buflen = NUM_MATRIX_BLOCKS * SHAKE128_RATE;
        xof.doOutput(buf, 0, buflen);

        int ctr = rejectionSampling(a, 0, MLKEMEngine.N, buf, buflen);
        while (ctr < MLKEMEngine.N)
        {
            int off = buflen % 3;
            for (int k = 0; k < off; k++)
            {
                buf[k] = buf[buflen - off + k];
            }

            xof.doOutput(buf, off, SHAKE128_RATE);

            buflen = off + SHAKE128_RATE;
            ctr += rejectionSampling(a, ctr, MLKEMEngine.N - ctr, buf, buflen);
        }
    }

    /**
     * Accept the 12-bit candidates below q into outputBuffer[coeffOff], ..., outputBuffer[coeffOff + len - 1]
     * and return how many were accepted. Each candidate is written to the next free slot, and the slot is
     * only taken (ctr advances) if the candidate is below q, so no candidate's acceptance is branched on
     * directly; about one candidate in five, at random, is rejected. The checks of ctr &lt; len, here and
     * in the loop condition, still depend on how many candidates were accepted, so the time taken shows
     * how many candidates were read, though not which were rejected. The matrix is derived from the public
     * seed rho, so neither is secret. A rejected candidate can be left in slot coeffOff + ctr, which is
     * still free (ctr &lt; len): the next candidate is written there again, and {@link #sampleNtt} goes on
     * until all N slots hold accepted candidates.
     */
    private static int rejectionSampling(Poly outputBuffer, int coeffOff, int len, byte[] inpBuf, int inpBufLen)
    {
        short Q = (short)MLKEMEngine.Q;

        int ctr = 0, pos = 0;
        while (ctr < len && pos + 3 <= inpBufLen)
        {
            short d1 = (short)(((((short)(inpBuf[pos + 0] & 0xFF)) >> 0) | (((short)(inpBuf[pos + 1] & 0xFF)) << 8)) & 0xFFF);
            short d2 = (short)(((((short)(inpBuf[pos + 1] & 0xFF)) >> 4) | (((short)(inpBuf[pos + 2] & 0xFF)) << 4)) & 0xFFF);
            pos += 3;

            // (d - Q) >>> 31 is 1 if d < Q and 0 otherwise, as 0 <= d < 4096
            outputBuffer.setCoeffIndex(coeffOff + ctr, d1);
            ctr += (d1 - Q) >>> 31;
            if (ctr < len)
            {
                outputBuffer.setCoeffIndex(coeffOff + ctr, d2);
                ctr += (d2 - Q) >>> 31;
            }
        }
        return ctr;
    }
}
