package org.bouncycastle.pqc.crypto.mayo;

import java.security.SecureRandom;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.AsymmetricCipherKeyPairGenerator;
import org.bouncycastle.crypto.KeyGenerationParameters;
import org.bouncycastle.math.raw.Nat;
import org.bouncycastle.util.Arrays;

/**
 * Implementation of the MAYO asymmetric key pair generator following the MAYO signature scheme specifications.
 * <p>
 * This generator produces {@link MayoPublicKeyParameters} and {@link MayoPrivateKeyParameters} based on the
 * MAYO algorithm parameters. The implementation follows the specification defined in the official MAYO
 * documentation and reference implementation.
 * </p>
 *
 * <p>References:</p>
 * <ul>
 *   <li><a href="https://pqmayo.org/">MAYO Official Website</a></li>
 *   <li><a href="https://pqmayo.org/assets/specs/mayo-round3.pdf">MAYO Specification Document (Round 3)</a></li>
 *   <li><a href="https://github.com/PQCMayo/MAYO-C">MAYO Reference Implementation (C)</a></li>
 * </ul>
 *
 */
public class MayoKeyPairGenerator
    implements AsymmetricCipherKeyPairGenerator
{
    private MayoParameters p;
    private SecureRandom random;

    public void init(KeyGenerationParameters param)
    {
        this.p = ((MayoKeyGenerationParameters)param).getParameters();
        this.random = param.getRandom();
    }

    /**
     * Generates a new asymmetric key pair following the MAYO algorithm specifications.
     * <p>
     * The key generation process follows these steps:
     * </p>
     * <ol>
     *   <li>Initializes parameter dimensions from {@link MayoParameters}</li>
     *   <li>Generates secret key seed using a secure random generator</li>
     *   <li>Derives public key seed using SHAKE-256</li>
     *   <li>Expands matrix parameters P1 and P2</li>
     *   <li>Performs GF(16) matrix operations for key material generation</li>
     *   <li>Assembles and packages the public key components</li>
     *   <li>Securely clears temporary buffers containing sensitive data</li>
     * </ol>
     *
     * @return A valid MAYO key pair containing public and private key parameters
     */
    @Override
    public AsymmetricCipherKeyPair generateKeyPair()
    {
        // seed_sk points to csk.
        byte[] seed_sk = new byte[p.getCskBytes()];

        try
        {
            // Generate secret key seed (seed_sk) using a secure random generator.
            random.nextBytes(seed_sk);

            MayoPublicKeyParameters pubKey = new MayoPublicKeyParameters(p, computePublicKey(seed_sk));
            // the private key copies the seed, and the public key just derived from it needs no check
            return new AsymmetricCipherKeyPair(pubKey, new MayoPrivateKeyParameters(p, seed_sk, pubKey, false));
        }
        finally
        {
            // the private key holds its own copy of the seed
            Arrays.clear(seed_sk);
        }
    }

    /**
     * The compact public key cpk = seed_pk || packed Upper(P3) of the private seed
     * {@code seed_sk} (mayo.c mayo_keypair_compact, from the seed on), which this method reads
     * and leaves as it is.
     */
    byte[] computePublicKey(byte[] seed_sk)
    {
        // Retrieve parameters from p.
        int mVecLimbs = p.getMVecLimbs();
        int m = p.getM();
        int v = p.getV();
        int o = p.getO();
        int oBytes = p.getOBytes();
        int p3Limbs = p.getP3Limbs();
        int pkSeedBytes = p.getPkSeedBytes();

        // cpk doubles as S = seed_pk || Encode(O); Upper(P3) later overwrites the encoded O
        byte[] cpk = new byte[p.getCpkBytes()];

        // L = P1 * O + P2; P1 is streamed a row at a time rather than materialised
        long[] L = new long[p.getP2Limbs()];
        long[] p1Row = new long[v * mVecLimbs];

        // Allocate P3 as a long array of size (O_MAX * O_MAX * M_VEC_LIMBS_MAX), zero-initialized.
        long[] P3 = new long[o * o * mVecLimbs];

        byte[] O = new byte[v * o];

        try
        {
            // S <- shake256(seed_sk), O <- Decode(tail of S), P1 and P2 streamed from seed_pk
            MVecKeystream ks;

            try
            {
                ks = expandSk(seed_sk, cpk, O);
            }
            finally
            {
                // clear the encoded O from cpk here: cpk is returned, so the outer finally cannot
                Arrays.fill(cpk, pkSeedBytes, pkSeedBytes + oBytes, (byte)0);
            }

            p1TimesOPlusP2(mVecLimbs, ks, O, L, p1Row, v, o);

            // P3 = O^T * (P1 * O + P2) (mayo.c mul_add_mat_trans_x_m_mat), the (1, o) strides reading O transposed
            GF16Utils.mulAddStridedMatXMMat(mVecLimbs, O, 1, o, L, 0, P3, o, v, o);

            // Allocate an array for the "upper" part of P3.
            long[] P3_upper = new long[p3Limbs];

            // Compute Upper(P3) and store the result in P3_upper.
            int mVecsStored = 0;
            int omVecLimbs = o * mVecLimbs;
            for (int r = 0, rmVecLimbs = 0, romVecLimbs = 0; r < o; r++, romVecLimbs += omVecLimbs, rmVecLimbs += mVecLimbs)
            {
                for (int c = r, cmVecLimbs = rmVecLimbs, comVecLimbs = romVecLimbs; c < o; c++, cmVecLimbs += mVecLimbs, comVecLimbs += omVecLimbs)
                {
                    // Copy the vector at (r, c) into the output.
                    System.arraycopy(P3, romVecLimbs + cmVecLimbs, P3_upper, mVecsStored, mVecLimbs);

                    // If off-diagonal, add (XOR) the vector at (c, r) into the same output vector.
                    if (r != c)
                    {
                        Nat.xorTo64(mVecLimbs, P3, comVecLimbs + rmVecLimbs, P3_upper, mVecsStored);
                    }
                    mVecsStored += mVecLimbs;
                }
            }

            // pack Upper(P3) into cpk after seed_pk
            Utils.packMVecs(P3_upper, cpk, pkSeedBytes, p3Limbs / mVecLimbs, m);
            return cpk;
        }
        finally
        {
            // clear every array declared above but cpk and P3_upper (the returned public key) and p1Row (public)
            Arrays.clear(O);
            Arrays.clear(P3);
            Arrays.clear(L);
        }
    }

    /**
     * The compact public key of the private seed {@code seed_sk} under {@code params}, as key
     * generation forms it, for a private key whose public key is asked for or checked. It takes
     * about as long as generating a key pair.
     */
    static byte[] derivePublicKey(MayoParameters params, byte[] seed_sk)
    {
        MayoKeyPairGenerator generator = new MayoKeyPairGenerator();
        generator.p = params;
        return generator.computePublicKey(seed_sk);
    }

    /**
     * S = seed_pk || Encode(O) at the head of {@code cpk}, the oil space decoded out of its tail
     * into {@code O}, and the keystream P1 and P2 are read from opened on the public seed at its
     * head - which is {@link Utils#expandSkStreamed}, called through a method of its own.
     * <p>
     * Package-private and not static for the reason {@link #p1TimesOPlusP2} gives for being so:
     * the expansion is a static helper that nothing outside this class can make fail, and this is
     * the seam a test needs to reach the finally around the call - the one that clears the
     * encoded oil space back out of the public key. It hands the buffer out at the same time,
     * which a test otherwise has no way of seeing either, generateKeyPair returning nothing on
     * the path in question.
     */
    MVecKeystream expandSk(byte[] seed_sk, byte[] cpk, byte[] O)
    {
        return Utils.expandSkStreamed(p, seed_sk, cpk, O);
    }

    /**
     * L <- P1 * O + P2 (mayo.c P1_times_O), reading P1 and P2 straight out of the keystream that
     * produces them rather than from an array of their own. Row r of P1's upper triangle is the
     * v - r entries (r, r) .. (r, v - 1), and entry (r, c) weights row c of O into row r of L, so
     * a row is all of P1 that has to exist at once; P2 follows it in the same keystream and is
     * added last, which is the same sum the reference gets by accumulating P1 * O into P2 in
     * place, GF(16) addition being XOR.
     * <p>
     * This is a method of its own rather than a block of {@link #computePublicKey(byte[])} because it is
     * where nearly all of key generation's time goes: inlined there it costs about a tenth more,
     * the enclosing method being too large by then for the loops to be compiled as well. It is
     * package-private and not static so that a test can override it and throw, which is the only
     * seam this generator offers for reaching the path its finally exists for - the same reason
     * MayoSigner.sampleSolution is overridable.
     */
    void p1TimesOPlusP2(int mVecLimbs, MVecKeystream ks, byte[] O, long[] L,
                        long[] p1Row, int v, int o)
    {
        for (int r = 0, accRow = 0; r < v; r++, accRow += o * mVecLimbs)
        {
            ks.next(p1Row, v - r);
            GF16Utils.mulAddMVecRowXMat(mVecLimbs, p1Row, v - r, O, r * o, o, L, accRow);
        }

        // What is left of the keystream is P2, which is added into L whole.
        ks.xorNextTo(p1Row, v, o, L);
    }
}
