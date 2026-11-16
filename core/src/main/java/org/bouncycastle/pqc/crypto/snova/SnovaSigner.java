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
    // the hash of the public key that the signed hash absorbs, formed once when initialised to verify
    private byte[] pubKeyHash;
    private SnovaPrivateKeyParameters privKey;

    @Override
    public void init(boolean forSigning, CipherParameters param)
    {
        // an init that fails leaves the signer without a key, rather than with the key of an earlier init
        pubKey = null;
        pubKeyHash = null;
        privKey = null;
        random = null;

        SnovaParameters previous = params;

        if (forSigning)
        {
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
            SnovaPublicKeyParameters key = (SnovaPublicKeyParameters)param;
            byte[] pk = key.getEncoded();
            byte[] pkHash = new byte[SnovaKeyPairGenerator.publicKeyHashLength];
            shake.update(pk, 0, pk.length);
            shake.doFinal(pkHash, 0, pkHash.length);

            pubKey = key;
            pubKeyHash = pkHash;
            params = key.getParameters();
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
        if (privKey == null)
        {
            throw new IllegalStateException("SNOVA signer not initialised for signing");
        }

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
        if (pubKey == null)
        {
            throw new IllegalStateException("SNOVA signer not initialised for verification");
        }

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
        final int n = params.getN();
        final int l = params.getL();
        final int lsq = params.getLsq();
        final int lr = l * params.getR();
        final int olr = o * lr;
        final int saltLength = params.getSaltLength();

        byte[] digest = getMessageHash(message);
        byte[] pk = pubKey.getEncoded();

        // the signed hash absorbs a hash of the whole public key
        byte[] signedHash = new byte[(olr + 1) >>> 1];
        createSignedHash(pubKeyHash, 0, digest, signature, signature.length - saltLength, signedHash);
        // the o * l * r GF(16) elements signing reads from the signed hash, so that the spare nibble an
        // odd count would leave in its last byte plays no part in the comparison
        byte[] hashInGF16 = new byte[olr];
        GF16.decode(signedHash, hashInGF16, olr);

        // the m1 public matrices, each n x n blocks of l x l: P11, P12 and P21 from the public
        // expansion, P22 from the public key, which the evaluation reads where they are
        byte[] p = engine.genPublicMatrices(pk, 0);
        byte[] p22 = new byte[m1 * o * o * lsq];
        GF16.decode(pk, SnovaKeyPairGenerator.publicSeedLength, p22, 0, p22.length);

        byte[] u = new byte[n * lr];
        GF16.decode(signature, u, u.length);

        byte[] whipped = new byte[l * n * lr];
        long[] whippedRows = new long[n * l * engine.lrLongs];
        engine.whip(u, n, whipped, whippedRows);

        long[] t0 = new long[m1 * n * l * engine.lrLongs];
        engine.mulMapsByWhipped(p, p22, n, whippedRows, t0);

        byte[] computed = new byte[olr];
        engine.evaluate(n, whipped, t0, computed);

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
        final int lr = l * r;
        final int olr = o * lr;
        final int saltLength = params.getSaltLength();
        final int publicSeedLength = SnovaKeyPairGenerator.publicSeedLength;
        final int privateSeedLength = SnovaKeyPairGenerator.privateSeedLength;

        // the private key is the public seed, the private seed and the public key hash
        byte[] t12 = new byte[v * o * lsq];
        engine.genT12(sk, publicSeedLength, t12);
        byte[] p = engine.genPublicMatrices(sk, 0);

        // F11 = P11 (which starts the public expansion) and F12; F21 is not formed, see whipF21
        byte[] f12 = new byte[m1 * v * o * lsq];
        engine.genF12(p, t12, f12);

        byte[] signedHash = new byte[(olr + 1) >>> 1];
        createSignedHash(sk, publicSeedLength + privateSeedLength, digest, salt, 0, signedHash);
        byte[] hashInGF16 = new byte[olr];
        GF16.decode(signedHash, hashInGF16, olr);

        // the linear system for the oil variables, packed: olr rows of olr coefficients and the
        // right-hand side, gaussWords longs a row
        final int gaussWords = (olr + 1 + 7) >>> 3;
        long[] gauss = new long[olr * gaussWords];
        byte[] solution = new byte[olr];
        byte[] u = new byte[n * lr];
        byte[] vinegarBytes = new byte[(v * lr + 1) >>> 1];
        byte[] whipped = new byte[l * v * lr];
        long[] whippedRows = new long[v * l * engine.lrLongs];
        long[] t0 = new long[m1 * v * l * engine.lrLongs];
        byte[] fvv = new byte[olr];
        long[] whippedF21 = new long[m1 * l * o * l];
        long[] whippedF12 = new long[m1 * l * o * l];
        long[] oilRows = new long[o * l];
        long[] oilAcc = new long[1];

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

                Arrays.fill(gauss, 0L);
                Arrays.fill(fvv, (byte)0);

                // the vinegar variables, v blocks of l x r
                shake.update(sk, publicSeedLength, privateSeedLength);
                shake.update(digest, 0, digestLength);
                shake.update(salt, 0, saltLength);
                shake.update((byte)numSign);
                shake.doFinal(vinegarBytes, 0, vinegarBytes.length);
                GF16.decode(vinegarBytes, u, v * lr);

                engine.whip(u, v, whipped, whippedRows);

                // the vinegar part of the central map, which F11 = P11 alone gives
                engine.mulMapsByWhipped(p, null, v, whippedRows, t0);
                engine.evaluate(v, whipped, t0, fvv);
                for (int i = 0; i < olr; i++)
                {
                    GF16Utils.xorLanes(gauss, i * gaussWords, olr, (hashInGF16[i] ^ fvv[i]) & 0x0F, 1);
                }

                // whipped F21 and F12: F21[i][k] * S^b * V and transpose(F12[i][k]) * S^b * V, summed over
                // the vinegar blocks
                engine.whipF21(p, t12, whippedRows, t0, whippedF21);
                engine.whipF12(f12, whippedRows, whippedF12);

                // the coefficients of the oil variables
                engine.addOilCoefficients(whippedF21, whippedF12, gauss, gaussWords);

                flagRedo = performGaussianElimination(gauss, gaussWords, solution, olr);
            }
            while (flagRedo != 0);

            // the signature: the vinegar blocks plus T12 times the oil blocks, then the oil blocks
            for (int kk = 0; kk < o * l; kk++)
            {
                oilRows[kk] = GF16Utils.pack(solution, kk * r, r);
            }
            for (int j = 0; j < v; j++)
            {
                for (int i = 0; i < l; i++)
                {
                    oilAcc[0] = 0;
                    GF16Utils.mulAddRun(t12, j * o * lsq + i * l, lsq, 1, o, l, oilRows, 0, 1, oilAcc);
                    GF16Utils.unpackXor(GF16Utils.reduce(oilAcc[0]), u, j * lr + i * r, r);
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
            Arrays.fill(gauss, 0L);
            Arrays.fill(solution, (byte)0);
            Arrays.fill(u, (byte)0);
            Arrays.fill(vinegarBytes, (byte)0);
            Arrays.fill(whipped, (byte)0);
            Arrays.fill(whippedRows, 0L);
            Arrays.fill(t0, 0L);
            Arrays.fill(fvv, (byte)0);
            Arrays.fill(whippedF21, 0L);
            Arrays.fill(whippedF12, 0L);
            Arrays.fill(oilRows, 0L);
            Arrays.fill(oilAcc, 0L);
        }
    }

    /**
     * Solve the size x size system whose augmented rows are packed in gauss, words longs a row
     * (see {@link GF16Utils}), row i holding its coefficients in lanes 0 to size - 1 and its
     * right-hand side in lane size, by Gauss-Jordan elimination: 0 with the solution in solution,
     * or 1 if the system is singular.
     * <p>
     * A row operation multiplies whole words of the pivot row by one element at a time. The rows
     * below a pivot are left unreduced, each lane holding a sum of carryless products that still
     * fits its byte (see {@link GF16Utils}); a pivot row is reduced before it is normalised, and an
     * element read as a pivot or a factor is reduced when it is read. The lanes before a pivot that
     * a whole-word operation also touches hold, in a solvable system, elements already eliminated,
     * whose reduced value is zero, so the solution is the one the element-wise elimination gives.
     * </p>
     */
    private static int performGaussianElimination(long[] gauss, int words, byte[] solution, int size)
    {
        int flagRedo = 0;

        for (int i = 0; i < size; i++)
        {
            final int wi = i >>> 3, shift = (i & 7) << 3, ri = i * words;

            /*
             * Branchless pivot. The previous form searched downward for the first non-zero
             * pivot, swapped rows, and skipped the row-add when the factor was zero - three
             * branches on the secret Gauss matrix (derived from the private key and the
             * per-signature vinegar), i.e. a timing / branch-prediction leak. Instead, add
             * every lower row into the pivot row under a mask that is all-ones only while
             * the pivot is still zero, so the work is the same whatever the data is.
             */
            int mask = GF16Utils.ctGF16IsNotZero(reducedLane(gauss[ri + wi], shift)) - 1;
            for (int j = i + 1; j < size; j++)
            {
                long wordMask = mask;
                for (int w = wi, rj = j * words; w < words; w++)
                {
                    gauss[ri + w] ^= gauss[rj + w] & wordMask;
                }
                mask = GF16Utils.ctGF16IsNotZero(reducedLane(gauss[ri + wi], shift)) - 1;
            }
            // Still zero after trying every lower row => singular. Accumulate rather than
            // returning here, so the loop trip count does not depend on the matrix.
            flagRedo |= mask;

            // Reduce and normalize the pivot row
            long inv = GF16.inv(reducedLane(gauss[ri + wi], shift));
            long m0 = (inv << 63) >> 63, m1 = (inv << 62) >> 63, m2 = (inv << 61) >> 63, m3 = (inv << 60) >> 63;
            for (int w = wi; w < words; w++)
            {
                long x = GF16Utils.reduce(gauss[ri + w]);
                gauss[ri + w] = GF16Utils.reduce((x & m0) ^ ((x << 1) & m1) ^ ((x << 2) & m2) ^ ((x << 3) & m3));
            }

            // Eliminate below; a zero factor gives a zero product, so no if-guard is needed
            for (int j = i + 1; j < size; j++)
            {
                final int rj = j * words;
                long factor = reducedLane(gauss[rj + wi], shift);
                m0 = (factor << 63) >> 63;
                m1 = (factor << 62) >> 63;
                m2 = (factor << 61) >> 63;
                m3 = (factor << 60) >> 63;
                for (int w = wi; w < words; w++)
                {
                    long x = gauss[ri + w];
                    gauss[rj + w] ^= (x & m0) ^ ((x << 1) & m1) ^ ((x << 2) & m2) ^ ((x << 3) & m3);
                }
            }
        }

        if (flagRedo != 0)
        {
            return 1; // singular system, the caller resamples (matches the reference do-while)
        }

        // Back substitution, from the normalized rows, which are reduced
        for (int i = size - 1; i >= 0; i--)
        {
            final int ri = i * words;
            int tmp = (int)(gauss[ri + (size >>> 3)] >>> ((size & 7) << 3)) & 0x0F;
            for (int j = i + 1; j < size; j++)
            {
                tmp ^= GF16.mul((int)(gauss[ri + (j >>> 3)] >>> ((j & 7) << 3)) & 0x0F, solution[j]);
            }
            solution[i] = (byte)tmp;
        }
        return 0;
    }

    /**
     * The reduced value of the lane at the given bit shift of a word whose lanes may hold sums of
     * unreduced carryless products.
     */
    private static byte reducedLane(long word, int shift)
    {
        int x = (int)(word >>> shift) & 0x7F, h = x & 0x70;
        return (byte)((x ^ (h >>> 4) ^ (h >>> 3)) & 0x0F);
    }

    private byte[] getMessageHash(byte[] message)
    {
        byte[] hash = new byte[digestLength];
        shake.update(message, 0, message.length);
        shake.doFinal(hash, 0, hash.length);
        return hash;
    }
}
