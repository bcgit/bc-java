package org.bouncycastle.pqc.crypto.snova;

import java.security.SecureRandom;

import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.math.raw.GF16;
import org.bouncycastle.pqc.crypto.MessageSigner;
import org.bouncycastle.util.Arrays;

/**
 * Implementation of the SNOVA digital signature scheme, following the round 3 specification
 * (SNOVA v3.0). This class provides functionality for both signature generation and verification.
 *
 * <p>SNOVA is a candidate in the <b>NIST Post-Quantum Cryptography: Additional Digital Signature Schemes</b> project,
 * currently in Round 3 of evaluations. For more details about the NIST standardization process, see:
 * <a href="https://csrc.nist.gov/Projects/pqc-dig-sig">NIST PQC Additional Digital Signatures</a>.</p>
 *
 * <p>References:</p>
 * <ul>
 *   <li><a href="https://snova.pqclab.org/">SNOVA Official Website</a></li>
 *   <li><a href="https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/SNOVA_specifications.pdf">SNOVA Specification, version 3.0</a></li>
 *   <li><a href="https://github.com/PQCLAB-SNOVA/SNOVA">SNOVA Reference Implementation</a></li>
 * </ul>
 */
public class SnovaSigner
    implements MessageSigner
{
    private static final int digestLength = 64;
    // signing gives up when the attempt counter, a single byte, reaches 255, as the reference does
    private static final int maxAttemptCounter = 255;

    private SnovaParameters params;
    private SnovaEngine engine;
    private SecureRandom random;
    private final SHAKEDigest shake = new SHAKEDigest(256);
    private SnovaPublicKeyParameters pubKey;
    private SnovaPrivateKeyParameters privKey;

    @Override
    public void init(boolean forSigning, CipherParameters param)
    {
        SnovaParameters previous = params;

        if (forSigning)
        {
            pubKey = null;

            if (param instanceof ParametersWithRandom)
            {
                ParametersWithRandom withRandom = (ParametersWithRandom)param;
                privKey = (SnovaPrivateKeyParameters)withRandom.getParameters();
                random = withRandom.getRandom();
            }
            else
            {
                privKey = (SnovaPrivateKeyParameters)param;
                random = CryptoServicesRegistrar.getSecureRandom();
            }
            params = privKey.getParameters();
        }
        else
        {
            pubKey = (SnovaPublicKeyParameters)param;
            params = pubKey.getParameters();
            privKey = null;
            random = null;
        }

        // the engine holds only the fixed constants of a parameter set, so a key of the same set keeps it
        if (engine == null || params != previous)
        {
            engine = new SnovaEngine(params);
        }
    }

    @Override
    public byte[] generateSignature(byte[] message)
    {
        byte[] digest = getMessageHash(message);
        byte[] salt = new byte[params.getSaltLength()];
        random.nextBytes(salt);
        byte[] signature = new byte[params.getSignatureLength()];
        byte[] sk = privKey.getPrivateKey();
        try
        {
            signDigestCore(signature, digest, salt, sk);
        }
        finally
        {
            Arrays.fill(sk, (byte)0);
        }
        return signature;
    }

    @Override
    public boolean verifySignature(byte[] message, byte[] signature)
    {
        // A SNOVA signature is exactly the encoded variables plus the salt, so require that
        // length: a shorter buffer would be indexed past its end, and accepting a longer one would
        // make the encoding non-unique - trailing bytes could be added to a valid signature and it
        // would still verify. Every parameter set has an even number of GF(16) elements in its
        // signature, so no byte carries an unused nibble.
        if (signature.length != params.getSignatureLength())
        {
            return false;
        }

        final int m1 = params.getM1();
        final int o = params.getO();
        final int v = params.getV();
        final int n = params.getN();
        final int l = params.getL();
        final int lsq = params.getLsq();
        final int lr = l * params.getR();
        final int olr = o * lr;
        final int saltLength = params.getSaltLength();

        byte[] digest = getMessageHash(message);
        byte[] pk = pubKey.getEncoded();

        // the signed hash absorbs a hash of the whole public key
        byte[] pkHash = new byte[SnovaKeyPairGenerator.publicKeyHashLength];
        shake.update(pk, 0, pk.length);
        shake.doFinal(pkHash, 0, pkHash.length);

        byte[] signedHash = new byte[(olr + 1) >>> 1];
        createSignedHash(pkHash, 0, digest, signature, signature.length - saltLength, signedHash);
        // the o * l * r GF(16) elements signing reads from the signed hash, so that the spare nibble an
        // odd count would leave in its last byte plays no part in the comparison
        byte[] hashInGF16 = new byte[olr];
        GF16.decode(signedHash, hashInGF16, olr);

        // assemble the m1 public matrices, each n x n blocks of l x l
        byte[] p = engine.genPublicMatrices(pk, 0);
        byte[] p22 = new byte[m1 * o * o * lsq];
        GF16.decode(pk, SnovaKeyPairGenerator.publicSeedLength, p22, 0, p22.length);

        byte[] pFull = new byte[m1 * n * n * lsq];
        for (int mi = 0; mi < m1; mi++)
        {
            for (int ni = 0; ni < v; ni++)
            {
                int row = (mi * n + ni) * n * lsq;
                System.arraycopy(p, ((mi * v + ni) * v) * lsq, pFull, row, v * lsq);
                System.arraycopy(p, engine.p12Off + ((mi * v + ni) * o) * lsq, pFull, row + v * lsq, o * lsq);
            }
            for (int ni = 0; ni < o; ni++)
            {
                int row = (mi * n + v + ni) * n * lsq;
                System.arraycopy(p, engine.p21Off + ((mi * o + ni) * v) * lsq, pFull, row, v * lsq);
                System.arraycopy(p22, ((mi * o + ni) * o) * lsq, pFull, row + v * lsq, o * lsq);
            }
        }

        byte[] u = new byte[n * lr];
        GF16.decode(signature, u, u.length);

        byte[] whipped = new byte[l * n * lr];
        engine.whip(u, n, whipped);

        byte[] computed = new byte[olr];
        engine.evaluate(pFull, n, whipped, computed);

        return Arrays.constantTimeAreEqual(hashInGF16, computed);
    }

    /**
     * The signed hash: SHAKE256 of the public key hash, the message digest and the salt.
     */
    private void createSignedHash(byte[] pkHash, int pkHashOff, byte[] digest, byte[] salt, int saltOff,
                                  byte[] signedHashOut)
    {
        shake.update(pkHash, pkHashOff, SnovaKeyPairGenerator.publicKeyHashLength);
        shake.update(digest, 0, digestLength);
        shake.update(salt, saltOff, params.getSaltLength());
        shake.doFinal(signedHashOut, 0, signedHashOut.length);
    }

    /**
     * Sign a message digest (Algorithm 17): solve the whipped central map, with fresh vinegar
     * variables for as long as the linear system for the oil variables is singular, and map the
     * solution back through T12.
     */
    private void signDigestCore(byte[] signature, byte[] digest, byte[] salt, byte[] sk)
    {
        final int m1 = params.getM1();
        final int o = params.getO();
        final int v = params.getV();
        final int n = params.getN();
        final int l = params.getL();
        final int r = params.getR();
        final int lsq = params.getLsq();
        final int rsq = r * r;
        final int lr = l * r;
        final int olr = o * lr;
        final int alpha = params.getAlpha();
        final int saltLength = params.getSaltLength();
        final int publicSeedLength = SnovaKeyPairGenerator.publicSeedLength;
        final int privateSeedLength = SnovaKeyPairGenerator.privateSeedLength;

        // the private key is the public seed, the private seed and the public key hash
        byte[] t12 = new byte[v * o * lsq];
        engine.genT12(sk, publicSeedLength, t12);
        byte[] p = engine.genPublicMatrices(sk, 0);

        // F11 = P11 (which starts the public expansion), F12 and F21
        byte[] f12 = new byte[m1 * v * o * lsq];
        byte[] f21 = new byte[m1 * o * v * lsq];
        engine.genF12(p, t12, f12);
        engine.genF21(p, t12, f21);

        byte[] signedHash = new byte[(olr + 1) >>> 1];
        createSignedHash(sk, publicSeedLength + privateSeedLength, digest, salt, 0, signedHash);
        byte[] hashInGF16 = new byte[olr];
        GF16.decode(signedHash, hashInGF16, olr);

        byte[][] gauss = new byte[olr][olr + 1];
        byte[] solution = new byte[olr];
        byte[] u = new byte[n * lr];
        byte[] vinegarBytes = new byte[(v * lr + 1) >>> 1];
        byte[] whipped = new byte[l * v * lr];
        byte[] fvv = new byte[olr];
        byte[] whippedF21 = new byte[m1 * l * o * lr];
        byte[] whippedF12 = new byte[m1 * l * o * lr];
        byte[] temp21 = new byte[lr];
        byte[] temp21xB = new byte[lsq];
        byte[] x21 = new byte[lsq];
        byte[] temp12 = new byte[lr];
        byte[] axTemp12 = new byte[lr];
        byte[] x12 = new byte[lr];

        int flagRedo;
        int numSign = 0;
        try
        {
            do
            {
                if (++numSign == maxAttemptCounter)
                {
                    throw new IllegalStateException("unable to generate SNOVA signature");
                }

                for (int i = 0; i < olr; i++)
                {
                    Arrays.fill(gauss[i], (byte)0);
                }
                Arrays.fill(fvv, (byte)0);
                Arrays.fill(whippedF21, (byte)0);
                Arrays.fill(whippedF12, (byte)0);

                // the vinegar variables, v blocks of l x r
                shake.update(sk, publicSeedLength, privateSeedLength);
                shake.update(digest, 0, digestLength);
                shake.update(salt, 0, saltLength);
                shake.update((byte)numSign);
                shake.doFinal(vinegarBytes, 0, vinegarBytes.length);
                GF16.decode(vinegarBytes, u, v * lr);

                engine.whip(u, v, whipped);

                // the vinegar part of the central map, which F11 = P11 alone gives
                engine.evaluate(p, v, whipped, fvv);
                for (int i = 0; i < olr; i++)
                {
                    gauss[i][olr] = (byte)(hashInGF16[i] ^ fvv[i]);
                }

                // whipped F21 and F12: F21[i][k] * S^b * V and transpose(F12[i][k]) * S^b * V, summed over
                // the vinegar blocks
                for (int mi = 0; mi < m1; mi++)
                {
                    for (int idx = 0; idx < o; idx++)
                    {
                        for (int b = 0; b < l; b++)
                        {
                            int wOff = ((mi * l + b) * o + idx) * lr;
                            for (int nj = 0; nj < v; nj++)
                            {
                                int sOff = (b * v + nj) * lr;
                                GF16Utils.mulAdd(f21, ((mi * o + idx) * v + nj) * lsq, whipped, sOff, whippedF21, wOff,
                                    l, l, r);
                                GF16Utils.transposedMulAdd(f12, ((mi * v + nj) * o + idx) * lsq, whipped, sOff,
                                    whippedF12, wOff, l, l, r);
                            }
                        }
                    }
                }

                // The coefficients of the oil variables. For equation i, term a and oil block k, with
                // i' = (i + a) mod m1, the F21 term is A * transpose(X[k]) * x21 and the F12 term is
                // x12 * X[k] * B, where x21 = Q1 * (sum over b of q2[b] * whippedF21[i'][b][k]) * B and
                // x12 = A * transpose(sum over b of q1[b] * whippedF12[i'][b][k]) * Q2.
                for (int mi = 0; mi < o; mi++)
                {
                    for (int idx = 0; idx < o; idx++)
                    {
                        int colOff = idx * lr;
                        for (int a = 0, miPrime = mi % m1; a < alpha; a++)
                        {
                            int id = mi * alpha + a;
                            int aOff = id * rsq;
                            int bOff = id * lr;
                            int qOff = id * l;

                            Arrays.fill(temp21, (byte)0);
                            Arrays.fill(temp21xB, (byte)0);
                            Arrays.fill(x21, (byte)0);
                            Arrays.fill(temp12, (byte)0);
                            Arrays.fill(axTemp12, (byte)0);
                            Arrays.fill(x12, (byte)0);

                            for (int b = 0; b < l; b++)
                            {
                                int wOff = ((miPrime * l + b) * o + idx) * lr;
                                byte q2b = engine.q2[qOff + b];
                                byte q1b = engine.q1[qOff + b];
                                for (int i1 = 0; i1 < l; i1++)
                                {
                                    for (int j1 = 0; j1 < r; j1++)
                                    {
                                        int w = wOff + i1 * r + j1;
                                        temp21[i1 * r + j1] ^= GF16.mul(whippedF21[w], q2b);
                                        // transposed, r x l
                                        temp12[j1 * l + i1] ^= GF16.mul(whippedF12[w], q1b);
                                    }
                                }
                            }

                            GF16Utils.mulAdd(temp21, 0, engine.bAlpha, bOff, temp21xB, 0, l, r, l);
                            GF16Utils.mulAdd(engine.qAlpha1, id * lsq, temp21xB, 0, x21, 0, l, l, l);

                            GF16Utils.mulAdd(engine.aAlpha, aOff, temp12, 0, axTemp12, 0, r, r, l);
                            GF16Utils.mulAdd(axTemp12, 0, engine.qAlpha2, id * lsq, x12, 0, r, l, l);

                            // row ti1 * l + ti2 of the equation's r x l block, column tj1 * r + tj2 of X[k]
                            for (int ti1 = 0; ti1 < r; ti1++)
                            {
                                for (int ti2 = 0; ti2 < l; ti2++)
                                {
                                    byte[] row = gauss[mi * lr + ti1 * l + ti2];
                                    for (int tj1 = 0; tj1 < l; tj1++)
                                    {
                                        byte x21Value = x21[tj1 * l + ti2];
                                        byte x12Value = x12[ti1 * l + tj1];
                                        for (int tj2 = 0; tj2 < r; tj2++)
                                        {
                                            row[colOff + tj1 * r + tj2] ^=
                                                GF16.mul(x21Value, engine.aAlpha[aOff + ti1 * r + tj2])
                                                    ^ GF16.mul(x12Value, engine.bAlpha[bOff + tj2 * l + ti2]);
                                        }
                                    }
                                }
                            }

                            if (++miPrime == m1)
                            {
                                miPrime = 0;
                            }
                        }
                    }
                }

                flagRedo = performGaussianElimination(gauss, solution, olr);
            }
            while (flagRedo != 0);

            // the signature: the vinegar blocks plus T12 times the oil blocks, then the oil blocks
            for (int j = 0; j < v; j++)
            {
                for (int k = 0; k < o; k++)
                {
                    GF16Utils.mulAdd(t12, (j * o + k) * lsq, solution, k * lr, u, j * lr, l, l, r);
                }
            }
            System.arraycopy(solution, 0, u, v * lr, olr);
            GF16.encode(u, signature, n * lr);
            System.arraycopy(salt, 0, signature, signature.length - saltLength, saltLength);
        }
        finally
        {
            Arrays.fill(t12, (byte)0);
            Arrays.fill(f12, (byte)0);
            Arrays.fill(f21, (byte)0);
            for (int i = 0; i < olr; i++)
            {
                Arrays.fill(gauss[i], (byte)0);
            }
            Arrays.fill(solution, (byte)0);
            Arrays.fill(u, (byte)0);
            Arrays.fill(vinegarBytes, (byte)0);
            Arrays.fill(whipped, (byte)0);
            Arrays.fill(fvv, (byte)0);
            Arrays.fill(whippedF21, (byte)0);
            Arrays.fill(whippedF12, (byte)0);
            Arrays.fill(temp21, (byte)0);
            Arrays.fill(temp21xB, (byte)0);
            Arrays.fill(x21, (byte)0);
            Arrays.fill(temp12, (byte)0);
            Arrays.fill(axTemp12, (byte)0);
            Arrays.fill(x12, (byte)0);
        }
    }

    private int performGaussianElimination(byte[][] Gauss, byte[] solution, int size)
    {
        final int cols = size + 1;
        int flagRedo = 0;

        for (int i = 0; i < size; i++)
        {
            /*
             * Branchless pivot. The previous form searched downward for the first non-zero
             * pivot, swapped rows, and skipped the row-add when the factor was zero - three
             * branches on the secret Gauss matrix (derived from the private key and the
             * per-signature vinegar), i.e. a timing / branch-prediction leak. Instead, add
             * every lower row into the pivot row under a mask that is all-ones only while
             * the pivot is still zero, so the work is the same whatever the data is.
             */
            int mask = GF16Utils.ctGF16IsNotZero(Gauss[i][i]) - 1;
            for (int j = i + 1; j < size; j++)
            {
                byte[] gi = Gauss[i], gj = Gauss[j];
                for (int k = i; k < cols; k++)
                {
                    gi[k] ^= (byte)(gj[k] & mask);
                }
                mask = GF16Utils.ctGF16IsNotZero(Gauss[i][i]) - 1;
            }
            // Still zero after trying every lower row => singular. Accumulate rather than
            // returning here, so the loop trip count does not depend on the matrix.
            flagRedo |= mask;

            // Normalize pivot row
            byte invPivot = GF16.inv(Gauss[i][i]);
            byte[] gi = Gauss[i];
            for (int k = i; k < cols; k++)
            {
                gi[k] = GF16.mul(gi[k], invPivot);
            }

            // Eliminate below; a zero factor makes GF16.mul a no-op, so no if-guard is needed
            for (int j = i + 1; j < size; j++)
            {
                byte factor = Gauss[j][i];
                byte[] gj = Gauss[j];
                for (int k = i; k < cols; k++)
                {
                    gj[k] ^= GF16.mul(gi[k], factor);
                }
            }
        }

        if (flagRedo != 0)
        {
            return 1; // singular system, the caller resamples (matches the reference do-while)
        }

        // Back substitution
        for (int i = size - 1; i >= 0; i--)
        {
            byte tmp = Gauss[i][size];
            for (int j = i + 1; j < size; j++)
            {
                tmp ^= GF16.mul(Gauss[i][j], solution[j]);
            }
            solution[i] = tmp;
        }
        return 0;
    }

    private byte[] getMessageHash(byte[] message)
    {
        byte[] hash = new byte[digestLength];
        shake.update(message, 0, message.length);
        shake.doFinal(hash, 0, hash.length);
        return hash;
    }
}
