package org.bouncycastle.pqc.crypto.mayo;

import java.security.SecureRandom;

import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.math.raw.GF16;
import org.bouncycastle.math.raw.Nat;
import org.bouncycastle.pqc.crypto.MessageSigner;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Bytes;
import org.bouncycastle.util.Pack;

/**
 * Implementation of the MAYO digital signature scheme as specified in the MAYO documentation.
 * This class provides functionality for both signature generation and verification.
 *
 * <p>MAYO is a candidate in the <b>NIST Post-Quantum Cryptography: Additional Digital Signature Schemes</b> project,
 * currently in Round 3 of evaluations. For more details about the NIST standardization process, see:
 * <a href="https://csrc.nist.gov/Projects/pqc-dig-sig">NIST PQC Additional Digital Signatures</a>.</p>
 *
 * <p>References:</p>
 * <ul>
 *   <li><a href="https://pqmayo.org/">MAYO Official Website</a></li>
 *   <li><a href="https://pqmayo.org/assets/specs/mayo-round3.pdf">MAYO Specification Document (Round 3)</a></li>
 *   <li><a href="https://github.com/PQCMayo/MAYO-C">MAYO Reference Implementation (C)</a></li>
 * </ul>
 */
public class MayoSigner
    implements MessageSigner
{
    /**
     * Rows of P2 taken from the keystream at a time by {@link #rowsP1P2}. Sixteen rows are 5120 to
     * 13824 bytes across the parameter sets, and make each read 128 to 208 m-vectors long.
     */
    static final int P2_ROWS_HELD = 16;

    private SecureRandom random;
    private MayoParameters params;
    private MayoPublicKeyParameters pubKey;
    private MayoPrivateKeyParameters privKey;

    /**
     * Initializes the signer for either signature generation or verification.
     * <p>
     * A rejected {@code param} leaves the signer exactly as the last successful call to this
     * method left it, rather than partly updated.
     *
     * @param forSigning {@code true} for signing mode, {@code false} for verification
     * @param param      CipherParameters containing:
     *                   <ul>
     *                     <li>{@link ParametersWithRandom} with {@link MayoPrivateKeyParameters} (for signing)</li>
     *                     <li>{@link MayoPublicKeyParameters} (for verification)</li>
     *                   </ul>
     * @throws ClassCastException   if {@code param} is not of the type the requested mode needs
     * @throws NullPointerException if {@code param} is null
     */
    @Override
    public void init(boolean forSigning, CipherParameters param)
    {
        // check param before any field is written
        if (forSigning)
        {
            MayoPrivateKeyParameters key;
            SecureRandom keyRandom;

            if (param instanceof ParametersWithRandom)
            {
                ParametersWithRandom withRandom = (ParametersWithRandom)param;
                key = (MayoPrivateKeyParameters)withRandom.getParameters();
                keyRandom = withRandom.getRandom();
            }
            else
            {
                key = (MayoPrivateKeyParameters)param;
                keyRandom = CryptoServicesRegistrar.getSecureRandom();
            }

            MayoParameters keyParams = key.getParameters();

            this.pubKey = null;
            this.privKey = key;
            this.random = keyRandom;
            this.params = keyParams;
        }
        else
        {
            MayoPublicKeyParameters key = (MayoPublicKeyParameters)param;
            MayoParameters keyParams = key.getParameters();

            this.pubKey = key;
            this.privKey = null;
            this.random = null;
            this.params = keyParams;
        }
    }

    /**
     * Generates a MAYO signature for the given message using the initialized private key.
     * Follows the signature generation process outlined in the MAYO specification document.
     *
     * @param message The message to be signed
     * @return The signature bytes, {@link MayoParameters#getSigBytes()} of them
     * @throws IllegalStateException if the signer was not last initialised for signing
     * @see <a href="https://pqmayo.org/assets/specs/mayo-round3.pdf">MAYO Spec Algorithm 7 and 9</a>
     */
    @Override
    public byte[] generateSignature(byte[] message)
    {
        if (privKey == null)
        {
            throw new IllegalStateException("MayoSigner not initialised for signing");
        }

        int k = params.getK();
        int v = params.getV();
        int o = params.getO();
        int n = params.getN();
        int m = params.getM();
        int vbytes = params.getVBytes();
        int saltBytes = params.getSaltBytes();
        int mVecLimbs = params.getMVecLimbs();
        int digestBytes = params.getDigestBytes();
        int skSeedBytes = params.getSkSeedBytes();
        byte[] tenc = new byte[params.getMBytes() + Utils.LAMBDA_SEED_BYTES];
        byte[] t = new byte[m];
        byte[] y = new byte[m];
        byte[] salt = new byte[saltBytes];
        byte[] V = new byte[k * vbytes + params.getRBytes()];
        byte[] Vdec = new byte[v * k];
        int ok = k * o;
        int nk = k * n;
        byte[] A = new byte[((m + 7) / 8 * 8) * (ok + 1)];
        // r is decoded into x and sampleSolution corrects it into the solution in place; x[ok] stays zero
        byte[] x = new byte[ok + 1];
        byte[] s = new byte[nk];
        byte[] tmp = new byte[digestBytes + saltBytes + skSeedBytes + 1];
        byte[] sig = new byte[params.getSigBytes()];
        // P1 and P2 are streamed a row at a time and M is accumulated from the rows, so L is never formed
        boolean withPt = k < o;
        long[] p1Row = new long[v * mVecLimbs];
        long[] p1OP2Row = new long[o * mVecLimbs];
        byte[] O = new byte[v * o];
        long[] Mtmp = new long[ok * mVecLimbs];
        long[] vPv = new long[k * k * mVecLimbs];
        // row r of P1 * Vdec^t, followed where k < o by the v rows of P1^t * Vdec^t
        long[] pvRow = new long[(withPt ? v + 1 : 1) * k * mVecLimbs];
        long[] lambda = new long[n * mVecLimbs];
        // computeA's accumulator and its bytes, allocated once for every ctr attempt
        long[] aPacked = new long[aWidth(params) * aBlocks(params)];
        byte[] aPackedBytes = new byte[aPacked.length << 3];
        // ef's packed matrix, allocated once for every ctr attempt
        long[] efPacked = new long[m * ((params.getACols() + 15) >> 4)];
        byte[] Ox = new byte[v];

        // declared outside the try so the finally clears it however this method leaves
        byte[] seed_sk = privKey.getSeedSk();
        SHAKEDigest shake = new SHAKEDigest(256);
        try
        {
            // expand the secret key: O, and two streams over the public keystream, at P1 and at P2
            MVecKeystream ksP1 = Utils.expandSkStreamed(params, seed_sk, O);
            MVecKeystream ksP2 = new MVecKeystream(ksP1, params.getP1Limbs() / mVecLimbs);

            // Hash message
            shake.update(message, 0, message.length);
            shake.doFinal(tmp, 0, digestBytes);

            // Generate random salt
            random.nextBytes(salt);

            System.arraycopy(salt, 0, tmp, digestBytes, salt.length);

            // Hash to salt
            System.arraycopy(seed_sk, 0, tmp, digestBytes + saltBytes, skSeedBytes);

            shake.update(tmp, 0, digestBytes + saltBytes + skSeedBytes);
            shake.doFinal(salt, 0, saltBytes);

            // t and Lambda come from one squeeze and do not change between ctr attempts
            System.arraycopy(salt, 0, tmp, digestBytes, saltBytes);
            deriveTargetAndLambda(shake, tmp, tenc, t, lambda);
            boolean solFound = false;
            for (int ctr = 0; ctr <= 255; ctr++)
            {
                tmp[tmp.length - 1] = (byte)ctr;

                // Generate V
                shake.update(tmp, 0, tmp.length);
                shake.doFinal(V, 0, V.length);

                // Decode vectors
                for (int i = 0; i < k; i++)
                {
                    GF16.decode(V, i * vbytes, Vdec, i * v, v);
                }

                // mayo.c m_calculate_M_and_VPV with use_l = 0: VP1V (transposed) and M in one pass over P1 and P2
                ksP1.reset();
                ksP2.reset();
                if (withPt)
                {
                    rowsVP1VMWithPt(mVecLimbs, ksP1, ksP2, p1Row, p1OP2Row, Vdec, O, lambda, pvRow,
                        vPv, Mtmp, v, k, o);
                }
                else
                {
                    rowsVP1VM(mVecLimbs, ksP1, ksP2, p1Row, p1OP2Row, Vdec, O, lambda, pvRow, vPv,
                        Mtmp, v, k, o);
                }

                // Lambda_o into block 0 of M (mayo.c m_lambda_oil); it must stay in the loop, after the Mtmp clear
                Nat.xorTo64(o * mVecLimbs, lambda, v * mVecLimbs, Mtmp, 0);

                computeRHS(vPv, y);
                // What sampleSolution solves against is t + P*(s).
                Bytes.xorTo(m, t, y);
                computeA(Mtmp, A, aPacked, aPackedBytes);

                // r into the first ok entries of x; x[ok] stays zero (see sampleSolution)
                GF16.decode(V, k * vbytes, x, 0, ok);

                if (sampleSolution(A, y, x, efPacked))
                {
                    solFound = true;
                    break;
                }
                else
                {
                    Arrays.fill(Mtmp, 0L);
                    Arrays.fill(vPv, 0L);
                    // the row pass resets pvRow and p1OP2Row itself on every attempt (MayoRetryTest)
                }
            }

            // no attempt gave a full-rank system (the reference returns MAYO_ERR)
            if (!solFound)
            {
                throw new IllegalStateException("unable to generate MAYO signature");
            }

            // Compute final signature components

            for (int i = 0, io = 0, in = 0, iv = 0; i < k; i++, io += o, in += n, iv += v)
            {
                GF16Utils.matMul(O, x, io, Ox, o, v);
                Bytes.xor(v, Vdec, iv, Ox, s, in);
                System.arraycopy(x, io, s, in + v, o);
            }

            // Encode and add salt
            GF16.encode(s, sig, nk);
            System.arraycopy(salt, 0, sig, sig.length - saltBytes, saltBytes);

            return sig;
        }
        finally
        {
            // every array declared above is cleared here but p1Row (public) and sig (returned)
            Arrays.fill(tenc, (byte)0);
            Arrays.fill(t, (byte)0);
            Arrays.fill(y, (byte)0);
            Arrays.fill(salt, (byte)0);
            Arrays.fill(V, (byte)0);
            Arrays.fill(Vdec, (byte)0);
            Arrays.fill(A, (byte)0);
            Arrays.fill(x, (byte)0);
            Arrays.fill(s, (byte)0);
            Arrays.fill(tmp, (byte)0);
            // the oil space, the central map intermediates and the linear system, as mayo.c mayo_sign_signature clears
            Arrays.fill(O, (byte)0);
            Arrays.fill(Ox, (byte)0);
            Arrays.fill(seed_sk, (byte)0);
            Arrays.fill(aPackedBytes, (byte)0);
            Arrays.clear(p1OP2Row);
            Arrays.clear(Mtmp);
            Arrays.clear(vPv);
            Arrays.clear(pvRow);
            Arrays.clear(lambda);
            Arrays.clear(aPacked);
            Arrays.clear(efPacked);
        }
    }

    /**
     * VP1V = Vdec * (P1 * Vdec^t), and M = Vdec * L for L = (P1 + P1^t) * O + P2, in one pass over
     * the keystream that takes a row of P1 and the matching row of P2 at a time, so that nothing
     * of size v * o or v * k is built, L included. This is the route the reference takes for a
     * compact key, mayo.c m_calculate_M_and_VPV with use_l = 0.
     * <p>
     * Row r of P1 * Vdec^t, {@code pvRow}, depends on row r of the triangle alone, so it is reduced
     * into VP1V before row r + 1 begins and the whole of P1 * Vdec^t - v * k m-vectors, 11680 to
     * 122688 bytes - never has to exist; pvRow is cleared at the head of every row, which leaves a
     * retry nothing of it to clear.
     * <p>
     * M is built from that row and from row r of P1 * O + P2, {@code p1OP2Row}, which are the two
     * halves of L as seen from row r: entry (r, c) of the triangle is in L's row r weighted by O's
     * row c, and in L's row c weighted by O's row r. The first is what row r of P1 * O carries; the
     * second reaches M through row r of P1 * Vdec^t, as Vdec[i][c] is what weights L's row c into
     * block i. So row r's share of M is two outer products, {@link #addRowToM}: entry i of pvRow
     * against row r of O, and Vdec[i][r] against p1OP2Row, each into block i. The diagonal entry
     * (r, r) is in both, as Vdec[i][r] * P1[r][r] * O[r][j] each time, and so cancels, as it does
     * in P1 + P1^t in characteristic two - which is why neither row is taken without it.
     * <p>
     * The vinegar half of the round-3 linear term rides on both halves of the pass. Lambda's row r
     * goes into column 0 of pvRow, where the reduction turns it into Lambda_v(v_i) in column 0 of
     * VP1V, row 0 of vPv as {@link #reducePvRow} lays it out, and the first outer product turns it
     * into O^t Lambda_v in block 0 of M: one m-vector XOR a row for both, where O^t Lambda_v used
     * to take a pass over O of its own. Column 0 and block 0 are where the term goes because the
     * whipping schedule visits the pair {i, 0} under label i, so {@link #computeRHS} and
     * {@link #computeA} weight it by E_{i,0} along with everything else. Lambda_o weights the oil
     * variables, so it has no row of P1 to ride on and is the caller's. The verifier puts the same
     * term in as it builds PS, in {@link #mayoGenericMCalculatePS}, and cannot share code with
     * this, having PS where the signer has M and VP1V; so the three places are a set, and a change
     * to what Lambda contributes has to move all of them.
     * <p>
     * An entry of the triangle is weighted by each of the k vinegar vectors and each of the o
     * columns of O, k + o multiplies of an m-vector, where it was k + 2o while this pass built L,
     * L's rows r and c taking it once each; the outer products cost 2ko a row, where Vdec * L cost
     * ko. The reference's own form of the route accumulates P1^t * Vdec^t beside P1 * Vdec^t
     * instead, 2k an entry, in v x k arrays of m-vectors - two of them in its generic backend. 2k
     * is fewer than k + o exactly where k < o, and {@link #rowsVP1VMWithPt} is that form for those
     * sets; where k >= o it is not fewer, and this form holds nothing of size v x k.
     * <p>
     * Every ctr attempt makes this same pass. The first attempt used to build L and a retry read
     * it back; with no L, a retry redoes the whole pass, P2's rows included. Retries and all, at
     * the rate distinct messages meet them, a signature measured faster than with L by 6.0% on
     * MAYO-1, 10.4% on MAYO-2, 10.1% on MAYO-3 and 7.6% on MAYO-5, by the median of nine JVMs a
     * cell; the fastest JVM of each cell gives the same figures to within 0.3 of a point, and the
     * cells vary by 2.5% to 6% of themselves, bar one MAYO-1 JVM. It allocates 55124, 37906, 91320
     * and 140656 bytes a signature where it allocated 78980, 66690, 149368 and 261200, the
     * difference being L less p1OP2Row and the second stream's buffers. MAYO-2 has since moved to
     * {@link #rowsVP1VMWithPt}.
     * <p>
     * {@link #pvRowOf}, {@link #addRowToM} and {@link #reducePvRow} are methods of their own, but
     * the statements that drive them are written out in the loop below rather than wrapped in a
     * method a row: with that one extra frame, the form of this pass that built L measured about
     * 7% slower on MAYO-3 and MAYO-5, in cells varying by 1.3% and 0.8% of themselves, and 2.5% on
     * MAYO-1.
     * <p>
     * Secret data - Vdec, O and everything accumulated from them - reaches the arithmetic only as
     * the scalars and the operands of the GF16Utils mask kernels, and every index and every bound
     * here is the parameter set's or the row count's, so nothing secret decides a branch or an
     * address.
     *
     * @param mVecLimbs number of limbs per m-vector
     * @param ksP1      the keystream, positioned at P1's first m-vector
     * @param ksP2      the keystream, positioned at P2's first m-vector
     * @param p1Row     scratch for one row of P1, v m-vectors
     * @param p1OP2Row  scratch for one row of P1 * O + P2, o m-vectors
     * @param Vdec      the k vinegar vectors, v entries each, row-major
     * @param O         the oil space, (v x o), row-major
     * @param lambda    Lambda's limbs, of which the v vinegar rows are read
     * @param pvRow     scratch for one row of P1 * Vdec^t, k m-vectors
     * @param vPv       the VP1V accumulator, k x k m-vectors, filled transposed; see
     *                  {@link #reducePvRow}
     * @param Mtmp      the M accumulator, k blocks of o m-vectors
     * @param v         the number of vinegar variables, and so the triangle's row count
     * @param k         the number of whipped vectors
     * @param o         the number of oil variables
     */
    private static void rowsVP1VM(int mVecLimbs, MVecKeystream ksP1, MVecKeystream ksP2,
                                  long[] p1Row, long[] p1OP2Row, byte[] Vdec, byte[] O,
                                  long[] lambda, long[] pvRow, long[] vPv, long[] Mtmp,
                                  int v, int k, int o)
    {
        for (int r = 0, lambdaRow = 0, oRow = 0; r < v; r++, lambdaRow += mVecLimbs, oRow += o)
        {
            ksP1.next(p1Row, v - r);
            Arrays.fill(pvRow, 0L);
            Nat.xorTo64(mVecLimbs, lambda, lambdaRow, pvRow, 0);
            pvRowOf(mVecLimbs, p1Row, Vdec, r, v, k, pvRow);
            ksP2.next(p1OP2Row, o);
            GF16Utils.mulAddMVecRowXMat(mVecLimbs, p1Row, v - r, O, oRow, o, p1OP2Row, 0);
            addRowToM(mVecLimbs, pvRow, p1OP2Row, Vdec, O, r, v, k, o, Mtmp);
            reducePvRow(mVecLimbs, pvRow, Vdec, r, v, k, vPv);
        }
    }

    /**
     * Row r's share of M, into its k blocks: entry i of row r of P1 * Vdec^t against row r of O,
     * and entry r of vinegar vector i against row r of P1 * O + P2. See {@link #rowsVP1VM}. The
     * form of the pass for k < o, {@link #rowsVP1VMWithPt}, hands in row r of (P1 + P1^t) * Vdec^t
     * and row r of P2 in their places: the same two outer products, of the other factoring of M.
     * <p>
     * The first is one m-vector against the o scalars of O's row, into o consecutive m-vectors of
     * block i, which is the fan-out shape the GF16Utils cascade is written for, eight at a time.
     * The second is one scalar against the o m-vectors of p1OP2Row, into all of block i, and both
     * of those are one run of limbs, so it is one {@link GF16Utils#mVecMulAdd} over the run - the
     * call Vdec * L made for each row of L, made here for the row it has.
     */
    private static void addRowToM(int mVecLimbs, long[] pvRow, long[] p1OP2Row, byte[] Vdec,
                                  byte[] O, int r, int v, int k, int o, long[] Mtmp)
    {
        int oRow = r * o, blockLimbs = o * mVecLimbs, step4 = 4 * mVecLimbs;

        for (int i = 0, src = 0, blk = 0, vIdx = r; i < k;
             i++, src += mVecLimbs, blk += blockLimbs, vIdx += v)
        {
            int j = 0, dst = blk;

            for (; j + 7 < o; j += 8, dst += 2 * step4)
            {
                GF16Utils.mVecMulAdd4x2(mVecLimbs, pvRow, src, O, oRow + j, oRow + j + 4, 1,
                                        Mtmp, dst, dst + step4);
            }
            for (; j + 3 < o; j += 4, dst += step4)
            {
                GF16Utils.mVecMulAdd4(mVecLimbs, pvRow, src, O, oRow + j, 1, Mtmp, dst);
            }
            for (; j + 1 < o; j += 2, dst += 2 * mVecLimbs)
            {
                GF16Utils.mVecMulAdd2(mVecLimbs, pvRow, src, O, oRow + j, oRow + j + 1,
                                      Mtmp, dst, dst + mVecLimbs);
            }
            if (j < o)
            {
                GF16Utils.mVecMulAdd(mVecLimbs, pvRow, src, O[oRow + j], Mtmp, dst);
            }

            GF16Utils.mVecMulAdd(blockLimbs, p1OP2Row, 0, Vdec[vIdx], Mtmp, blk);
        }
    }

    /**
     * One row of P1 * Vdec^t: entries r to v - 1 of row r of the triangle, each against the
     * matching entry of every row of Vdec.
     * <p>
     * Eight rows of Vdec at a time, so that an entry of the triangle is read once for eight of
     * the k products it enters rather than once for each, and eight independent
     * multiply-accumulate chains run in the limb loop rather than one: it is the same
     * {@link GF16Utils#mVecMulAdd4x2} that P1 * O's row takes its eight from, reaching the
     * matching entry of every row through the stride between them. What eight does not divide
     * falls through four, a pair and a single - MAYO-1's ten rows leave a pair, MAYO-3's eleven a
     * pair and a single, MAYO-5's twelve a four, and MAYO-2's five never reach eight at all,
     * taking a four and a single.
     */
    private static void pvRowOf(int mVecLimbs, long[] p1Row, byte[] Vdec, int r, int v,
                                int k, long[] pvRow)
    {
        for (int c = r, src = 0; c < v; c++, src += mVecLimbs)
        {
            int col = 0, vIdx = c, dst = 0;

            for (; col + 7 < k; col += 8, vIdx += 8 * v, dst += 8 * mVecLimbs)
            {
                GF16Utils.mVecMulAdd4x2(mVecLimbs, p1Row, src, Vdec, vIdx, vIdx + 4 * v, v,
                                        pvRow, dst, dst + 4 * mVecLimbs);
            }
            for (; col + 3 < k; col += 4, vIdx += 4 * v, dst += 4 * mVecLimbs)
            {
                GF16Utils.mVecMulAdd4(mVecLimbs, p1Row, src, Vdec, vIdx, v, pvRow, dst);
            }
            for (; col + 1 < k; col += 2, vIdx += 2 * v, dst += 2 * mVecLimbs)
            {
                GF16Utils.mVecMulAdd2(mVecLimbs, p1Row, src, Vdec, vIdx, vIdx + v,
                                      pvRow, dst, dst + mVecLimbs);
            }
            if (col < k)
            {
                GF16Utils.mVecMulAdd(mVecLimbs, p1Row, src, Vdec[vIdx], pvRow, dst);
            }
        }
    }

    /**
     * Row r of P1 * Vdec^t into VP1V, which {@code vPv} holds transposed: entry i of the row,
     * weighted by entry r of vinegar vector j, belongs in entry (j, i) of VP1V and goes into entry
     * (i, j) of vPv.
     * <p>
     * Transposed, this is the fan-out shape of {@link #pvRowOf}: one m-vector against k scalars,
     * column r of Vdec at the stride v between its rows, into k consecutive m-vectors, eight at a
     * time through {@link GF16Utils#mVecMulAdd4x2} and falling through four, a pair and a single
     * as that does. In VP1V's own layout the k products of an entry go down a column, a row of vPv
     * apart, where the cascade's kernels, which write consecutive m-vectors, cannot follow, and
     * they were k * k single-chain {@link GF16Utils#mVecMulAdd} calls a row: 18 to 31 ns an
     * m-vector multiply by a profile of the pass, against 6.4 to 11.6 for {@link #pvRowOf} and
     * P1 * O.
     * <p>
     * Nothing downstream sees the transpose. {@link #computeRHS}, the one reader of vPv, reads
     * entry (i, j) only in its sum with entry (j, i), and a diagonal entry alone, and masks the
     * tail of every m-vector alike, so the right-hand side it makes, and the signature with it,
     * are those of VP1V.
     * <p>
     * Against the single-chain form, a signature measured faster by 4.8% on MAYO-1, 1.0% on
     * MAYO-2, 3.9% on MAYO-3 and 4.4% on MAYO-5 by the median of nine JVMs a cell, and by 5.1%,
     * 1.2%, 4.1% and 4.2% by the fastest, in cells varying by 1.2% to 3.3% of themselves bar one
     * round in which MAYO-2 ran a quarter slower in both arms; MAYO-2 has 25 products a row here
     * where the others have 100 to 144. Widening it the way that keeps VP1V's layout - row j of
     * VP1V taking the whole row against entry r of vinegar vector j, one run of limbs as in the
     * second outer product of {@link #addRowToM}, its masks computed once a row - measured 0.3% to
     * 0.9% faster than the single-chain form by the median, and this form 3.5% to 3.9% faster
     * than that on MAYO-1, MAYO-3 and MAYO-5 and 0.7% on MAYO-2: the run reads an entry once for
     * each of its k products, where this reads it once for up to eight.
     * <p>
     * What is secret, Vdec and the row, reaches the arithmetic only as the scalars and the
     * operands of the GF16Utils mask kernels, and every index and every bound is k's, v's or r's,
     * so nothing secret decides a branch or an address in either layout.
     */
    private static void reducePvRow(int mVecLimbs, long[] pvRow, byte[] Vdec, int r, int v, int k,
                                    long[] vPv)
    {
        int rowLimbs = k * mVecLimbs, step4 = 4 * mVecLimbs;

        for (int i = 0, src = 0, blk = 0; i < k; i++, src += mVecLimbs, blk += rowLimbs)
        {
            int j = 0, vIdx = r, dst = blk;

            for (; j + 7 < k; j += 8, vIdx += 8 * v, dst += 2 * step4)
            {
                GF16Utils.mVecMulAdd4x2(mVecLimbs, pvRow, src, Vdec, vIdx, vIdx + 4 * v, v,
                                        vPv, dst, dst + step4);
            }
            for (; j + 3 < k; j += 4, vIdx += 4 * v, dst += step4)
            {
                GF16Utils.mVecMulAdd4(mVecLimbs, pvRow, src, Vdec, vIdx, v, vPv, dst);
            }
            for (; j + 1 < k; j += 2, vIdx += 2 * v, dst += 2 * mVecLimbs)
            {
                GF16Utils.mVecMulAdd2(mVecLimbs, pvRow, src, Vdec, vIdx, vIdx + v,
                                      vPv, dst, dst + mVecLimbs);
            }
            if (j < k)
            {
                GF16Utils.mVecMulAdd(mVecLimbs, pvRow, src, Vdec[vIdx], vPv, dst);
            }
        }
    }

    /**
     * {@link #rowsVP1VM} in the reference's own form of the compact-key route, mayo.c
     * compute_M_and_VPV_implicit, which multiplies less where there are fewer whipped vectors than
     * oil variables, k < o: of the four parameter sets, MAYO-2 alone, k = 5 against o = 13. It
     * reads the same rows of P1 and P2 in the same order and leaves the same VP1V and M.
     * <p>
     * Entry (r, c) of the triangle goes into row r of P1 * Vdec^t, weighted by column c of Vdec as
     * {@link #rowsVP1VM} weights it, and into row c of P1^t * Vdec^t, weighted by column r: 2k
     * multiplies of an m-vector, where the row of P1 * O that {@link #rowsVP1VM} takes in the
     * second's place makes it k + o. For MAYO-2 that is ten against eighteen, over 2701 entries an
     * attempt.
     * <p>
     * Row r of P1^t * Vdec^t is complete once row r of the triangle has been read, the diagonal
     * entry being the last to reach it, so folding it into pvRow then gives row r of
     * (P1 + P1^t) * Vdec^t, the diagonal cancelling in characteristic two. {@link #addRowToM} takes
     * that row against row r of O, and column r of Vdec against row r of P2:
     * Vdec * (P1 + P1^t) * O + Vdec * P2, which is M. Lambda's row r rides in column 0 of pvRow as
     * it does in {@link #rowsVP1VM}, into VP1V through the reduction, which comes before the fold,
     * and into block 0 of M through the fold.
     * <p>
     * The price is the rows of P1^t * Vdec^t still being accumulated. Row 0 of the triangle reaches
     * all v of them, so all v are held, k * v m-vectors, 11680 bytes for MAYO-2, where
     * {@link #rowsVP1VM} holds nothing that size. They follow pvRow in one array because
     * {@link GF16Utils#mVecMulAdd4x2}, which takes an entry's two runs of scalars, writes both runs
     * into one. Each row is zeroed as it is folded, so a pass leaves them as it found them and a
     * retry has none of them to clear.
     * <p>
     * Against {@link #rowsVP1VM}, retries and all at the rate distinct messages meet them, a MAYO-2
     * signature measured 16.2% faster by the median of nine JVMs a cell and 15.8% by the fastest,
     * in cells varying by 2.0% and 2.1% of themselves, and allocates 49586 bytes where it allocated
     * 37906, the difference being the v x k array. Forced onto the other three sets, this form
     * measured 5.3% slower on MAYO-1 by the median and level on MAYO-3, 1.1% slower in cells
     * varying by 2.9% and 4.0%. On MAYO-5, where 2k and k + o tie, it measured 2.2% faster by the
     * median and 3.1% by the fastest JVM, about what its cells vary by, 2.7% and 3.0%, for 122688
     * bytes more a signature - an array that fits the 128 KB first-level data cache of the
     * performance cores of the M1 Max it was measured on and not the 64 KB of its efficiency cores.
     * That does not move the boundary off k < o.
     * <p>
     * What is secret reaches the arithmetic here as it does in {@link #rowsVP1VM}, only as the
     * scalars and the operands of the GF16Utils mask kernels, and every index and every bound is
     * the parameter set's or the row count's; which of the two passes runs is decided by k and o
     * alone.
     *
     * @param mVecLimbs number of limbs per m-vector
     * @param ksP1      the keystream, positioned at P1's first m-vector
     * @param ksP2      the keystream, positioned at P2's first m-vector
     * @param p1Row     scratch for one row of P1, v m-vectors
     * @param p2Row     scratch for one row of P2, o m-vectors
     * @param Vdec      the k vinegar vectors, v entries each, row-major
     * @param O         the oil space, (v x o), row-major
     * @param lambda    Lambda's limbs, of which the v vinegar rows are read
     * @param pvPt      pvRow, k m-vectors, then the v rows of P1^t * Vdec^t, k m-vectors each and
     *                  all of them zero on entry
     * @param vPv       the VP1V accumulator, k x k m-vectors, filled transposed; see
     *                  {@link #reducePvRow}
     * @param Mtmp      the M accumulator, k blocks of o m-vectors
     * @param v         the number of vinegar variables, and so the triangle's row count
     * @param k         the number of whipped vectors
     * @param o         the number of oil variables
     */
    private static void rowsVP1VMWithPt(int mVecLimbs, MVecKeystream ksP1, MVecKeystream ksP2,
                                        long[] p1Row, long[] p2Row, byte[] Vdec, byte[] O,
                                        long[] lambda, long[] pvPt, long[] vPv, long[] Mtmp,
                                        int v, int k, int o)
    {
        int rowLimbs = k * mVecLimbs;

        for (int r = 0, lambdaRow = 0, ptRow = rowLimbs; r < v;
             r++, lambdaRow += mVecLimbs, ptRow += rowLimbs)
        {
            ksP1.next(p1Row, v - r);
            Arrays.fill(pvPt, 0, rowLimbs, 0L);
            Nat.xorTo64(mVecLimbs, lambda, lambdaRow, pvPt, 0);
            pvPtRowOf(mVecLimbs, p1Row, Vdec, r, v, k, pvPt);
            reducePvRow(mVecLimbs, pvPt, Vdec, r, v, k, vPv);
            Nat.xorTo64(rowLimbs, pvPt, ptRow, pvPt, 0);
            Arrays.fill(pvPt, ptRow, ptRow + rowLimbs, 0L);
            ksP2.next(p2Row, o);
            addRowToM(mVecLimbs, pvPt, p2Row, Vdec, O, r, v, k, o, Mtmp);
        }
    }

    /**
     * Row r of the triangle into row r of P1 * Vdec^t, at the head of {@code pvPt}, and into rows r
     * to v - 1 of P1^t * Vdec^t, which follow it: entry (r, c) against column c of Vdec into the
     * first, as in {@link #pvRowOf}, and against column r into row c of the second.
     * <p>
     * An entry's two runs of k scalars go through {@link GF16Utils#mVecMulAdd4x2} four of each at a
     * time, eight chains on one read of the entry, and through {@link GF16Utils#mVecMulAdd2} a pair
     * at a time for what four does not divide: MAYO-2's five take one of each.
     * <p>
     * P1^t * Vdec^t could instead be kept transposed, k rows of v m-vectors. The vinegar entry that
     * weights row r of the triangle into it is then one scalar for the whole row, a run as in the
     * second outer product of {@link #addRowToM}, its masks computed once a row rather than once an
     * entry - but the row is read once for every two runs, where this form reads an entry once for
     * up to eight of its products. With P1 * Vdec^t left to {@link #pvRowOf} and the runs taken a
     * pair at a time through {@link GF16Utils#mVecMulAdd2}, that form measured 7.7% slower than
     * this one on MAYO-2 by the median of seven JVMs an arm, 9.0% by the fastest, in cells varying
     * by 0.6% and 2.2% of themselves.
     */
    private static void pvPtRowOf(int mVecLimbs, long[] p1Row, byte[] Vdec, int r, int v, int k,
                                  long[] pvPt)
    {
        int rowLimbs = k * mVecLimbs, step4 = 4 * mVecLimbs;

        for (int c = r, src = 0, ptRow = (r + 1) * rowLimbs; c < v;
             c++, src += mVecLimbs, ptRow += rowLimbs)
        {
            int col = 0, dst = 0, vc = c, vr = r;

            for (; col + 3 < k; col += 4, dst += step4, vc += 4 * v, vr += 4 * v)
            {
                GF16Utils.mVecMulAdd4x2(mVecLimbs, p1Row, src, Vdec, vc, vr, v, pvPt, dst,
                                        ptRow + dst);
            }
            for (; col < k; col++, dst += mVecLimbs, vc += v, vr += v)
            {
                GF16Utils.mVecMulAdd2(mVecLimbs, p1Row, src, Vdec, vc, vr, pvPt, dst, ptRow + dst);
            }
        }
    }

    /**
     * Squeezes the encoded target t and, straight after it, the seed the linear term Lambda is
     * expanded from, then decodes both. Signing and verification derive the pair from exactly the
     * same two inputs - the message digest and the salt - so they share this method and cannot
     * drift into computing different targets for the same message.
     * <p>
     * SHAKE256 is an XOF, so squeezing the extra {@link Utils#LAMBDA_SEED_BYTES} leaves t - the
     * first getMBytes() of the stream - exactly as it was. Lambda depends on the digest and the
     * salt and on nothing else, which is what lets signing derive it once, outside its ctr retry
     * loop.
     *
     * @param shake      a SHAKE256 with nothing absorbed yet
     * @param digestSalt the message digest followed by the salt, in the first
     *                   {@code digestBytes + saltBytes} bytes; the rest of the buffer is not read
     * @param tEnc       scratch of {@code mBytes + LAMBDA_SEED_BYTES}, holding the encoded target
     *                   and the Lambda seed on return
     * @param t          the decoded target, m nibbles
     * @param lambda     Lambda's limbs, {@code n * m_vec_limbs} of them
     */
    private void deriveTargetAndLambda(SHAKEDigest shake, byte[] digestSalt, byte[] tEnc, byte[] t,
                                       long[] lambda)
    {
        shake.update(digestSalt, 0, params.getDigestBytes() + params.getSaltBytes());
        shake.doFinal(tEnc, 0, tEnc.length);
        GF16.decode(tEnc, t, params.getM());
        Utils.deriveLambda(params, tEnc, params.getMBytes(), lambda);
    }

    /**
     * Verifies a MAYO signature against the initialized public key and message.
     * Implements the verification process specified in the MAYO documentation.
     *
     * @param message   The original message
     * @param signature The signature to verify
     * @return {@code true} if the signature is valid, {@code false} otherwise
     * @throws IllegalStateException if the signer was not last initialised for verification
     * @see <a href="https://pqmayo.org/assets/specs/mayo-round3.pdf">MAYO Spec Algorithm 8 and 10</a>
     */
    @Override
    public boolean verifySignature(byte[] message, byte[] signature)
    {
        if (pubKey == null)
        {
            throw new IllegalStateException("MayoSigner not initialised for verification");
        }

        final int sigBytes = params.getSigBytes();

        // exactly getSigBytes(): a shorter one would be read past its end, a longer one make the encoding non-unique
        if (signature.length != sigBytes)
        {
            return false;
        }
        final int m = params.getM();
        final int n = params.getN();
        final int k = params.getK();
        int kn = k * n;
        int p3Limbs = params.getP3Limbs();
        final int mBytes = params.getMBytes();
        final int digestBytes = params.getDigestBytes();
        final int saltBytes = params.getSaltBytes();
        int mVecLimbs = params.getMVecLimbs();
        byte[] tEnc = new byte[mBytes + Utils.LAMBDA_SEED_BYTES];
        byte[] t = new byte[m];
        byte[] y = new byte[m];
        byte[] s = new byte[kn];
        long[] P3 = new long[p3Limbs];
        byte[] tmp = new byte[digestBytes + saltBytes];
        byte[] cpk = pubKey.getEncoded();

        // expand the public key (mayo_expand_pk): P3 from cpk, P1 and P2 streamed below
        Utils.unpackMVecs(cpk, params.getPkSeedBytes(), P3, 0, p3Limbs / mVecLimbs, m);

        // Hash message
        SHAKEDigest shake = new SHAKEDigest(256);
        shake.update(message, 0, message.length);
        shake.doFinal(tmp, 0, digestBytes);

        // Compute t, and the Lambda that goes with it, exactly as signing did.
        long[] lambda = new long[n * mVecLimbs];
        System.arraycopy(signature, sigBytes - saltBytes, tmp, digestBytes, saltBytes);
        deriveTargetAndLambda(shake, tmp, tEnc, t, lambda);

        // Decode signature
        GF16.decode(signature, s, kn);

        // Evaluate public map (mayo.c eval_public_map)
        long[] SPS = new long[k * k * mVecLimbs];
        long[] PS = new long[kn * mVecLimbs];
        // a bin per GF(16) value for each of a row's k entries, shared by both passes, which clear it per row
        long[] bins = new long[(k * mVecLimbs) << 4];
        mayoGenericMCalculatePS(params, cpk, P3, s, lambda, params.getV(), params.getO(), k,
            bins, PS);

        mayoGenericMCalculateSPS(PS, s, mVecLimbs, k, n, bins, SPS);

        computeRHS(SPS, y);

        // Compare results
        return Arrays.constantTimeAreEqual(m, y, 0, t, 0);
    }

    /**
     * y <- the whipped sum of {@code vPv}, which is the right-hand side of the linear system the
     * signer solves and the value the verifier compares against the target (mayo.c compute_rhs).
     * <p>
     * The target is the caller's to add. The signer wants it added, since what it solves against
     * is t + P*(s); the verifier wants the two apart, so that it can compare them the way every
     * other verifier here compares - and it used to hand this an m-byte array of zeroes,
     * allocated for the purpose and never written, to get that.
     *
     * @param vPv the whipped map's k x k m-vectors: VP1V while signing, SPS while verifying.
     *            Entry (i, j) is read only in its sum with entry (j, i), and a diagonal entry
     *            alone, so the transpose of either gives the same sum - which the signer relies
     *            on, its pass filling VP1V transposed; see {@link #reducePvRow}.
     * @param y   the sum, m nibbles a byte apiece
     */
    private void computeRHS(long[] vPv, byte[] y)
    {
        final int m = params.getM();
        final int mVecLimbs = params.getMVecLimbs();
        final int k = params.getK();
        final int[] fTail = params.fTail();

        final int topPos = ((m - 1) & 15) << 2;

        maskMVecTails(vPv, k * k, m, mVecLimbs);

        // small enough to allocate per call
        long[] temp = new long[mVecLimbs];
        byte[] tempBytes = new byte[mVecLimbs << 3];
        final int[] whip = params.whipPos();

        // Horner in z over the whipping schedule, from the highest label down
        for (int l = ((k * (k + 1)) >> 1) - 1; l >= 0; l--)
        {
            final int row = whip[l << 1], col = whip[(l << 1) + 1];

            // multiply by X, reading the coefficient of X^m first: m need not be a multiple of 16
            int top = (int)((temp[mVecLimbs - 1] >>> topPos) & 0xF);
            Nat.shiftUpBits64(mVecLimbs, temp, 0, 4, 0L);
            // reduce mod f(X); the tail reaches only the low nibbles of the first limb
            for (int jj = 0; jj < fTail.length; jj++)
            {
                int ft = fTail[jj];
                if (ft == 0)
                {
                    continue;
                }

                temp[jj >>> 4] ^= (GF16.mul(top, ft) & 0xFL) << ((jj & 15) << 2);
            }

            // Extract from vPv and add
            int matrixIndex = (row * k + col) * mVecLimbs;
            int symmetricIndex = (col * k + row) * mVecLimbs;
            boolean isDiagonal = (row == col);

            for (int limb = 0; limb < mVecLimbs; limb++)
            {
                long value = vPv[matrixIndex + limb];
                if (!isDiagonal)
                {
                    value ^= vPv[symmetricIndex + limb];
                }
                temp[limb] ^= value;
            }
        }
        Pack.longToLittleEndian(temp, tempBytes, 0);
        GF16.decode(tempBytes, 0, y, 0, m);

        // temp derives from the secret VP1V when signing
        Arrays.clear(temp);
        Arrays.fill(tempBytes, (byte)0);
    }

    /**
     * Zeroes the unused high nibbles of the last limb of each of {@code vecs} consecutive
     * m-vectors held in {@code mVecs}.
     * <p>
     * An m-vector occupies ceil(m / 16) limbs of sixteen nibbles, so when m is not a multiple of
     * sixteen the top 16 - (m mod 16) nibbles of its last limb hold nothing; the whipping
     * accumulation reads whole limbs, so they have to be cleared first. Nothing to do when the
     * limbs are exactly full, which is the case for MAYO-1 (m = 80) and MAYO-2 (m = 64) but not
     * for MAYO-3 (108) or MAYO-5 (142).
     */
    private static void maskMVecTails(long[] mVecs, int vecs, int m, int mVecLimbs)
    {
        if ((m & 15) == 0)
        {
            return;
        }

        long mask = (1L << ((m & 15) << 2)) - 1;

        for (int i = 0, index = mVecLimbs - 1; i != vecs; i++, index += mVecLimbs)
        {
            mVecs[index] &= mask;
        }
    }

    private static final long EVEN_BYTES = 0x00FF00FF00FF00FFL;
    private static final long EVEN_2BYTES = 0x0000FFFF0000FFFFL;

    /**
     * Longs per row block of sixteen nibble-rows in the accumulator {@link #computeA} builds.
     */
    private static int aWidth(MayoParameters params)
    {
        return ((params.getO() * params.getK() + 15) >> 4) << 4;
    }

    /**
     * Row blocks in that accumulator: ceil(labels / 16) + ceil(m / 16), for
     * labels = k * (k + 1) / 2 and a parameter set's mVecLimbs being ceil(m / 16).
     * <p>
     * Two things decide how far the array is written, and this is the larger of the two. The
     * accumulation loop in {@link #computeA} writes at block (l / 16) + limb, plus one more for
     * the carry out of a partial nibble shift, over labels l &lt; labels and limbs
     * limb &lt; mVecLimbs, so it reaches ceil(labels / 16) + ceil(m / 16) blocks; the transpose
     * and the f(z) reduction after it run to block (m + labels - 1) / 16, so they reach
     * ceil((m + labels) / 16). The first is at least the second for every m and k, that being
     * ceil(a / n) + ceil(b / n) &gt;= ceil((a + b) / n), so the second never decides the size and
     * is not computed. They are equal for MAYO-1, MAYO-2 and MAYO-5, and differ by one block for
     * MAYO-3, where the accumulation reaches index 1341 and the reduction stops at 1232.
     */
    private static int aBlocks(MayoParameters params)
    {
        final int k = params.getK();
        final int labels = ((k + 1) * k) >> 1;

        return ((labels - 1) >>> 4) + params.getMVecLimbs() + 1;
    }

    /**
     * Builds the linear system whose solution is a signature's oil part, out of the M that
     * {@link #rowsVP1VM} and the linear term left in {@code Mtmp} (mayo.c compute_A).
     *
     * @param Mtmp        the k blocks of M
     * @param AOut        the system, m rows of ACols GF(16) elements one to a byte
     * @param packed      scratch, {@link #aWidth} * {@link #aBlocks} longs: the system in the
     *                    nibble-packed block layout the whipping schedule accumulates in. Zeroed
     *                    on entry, so what it holds on the way in does not matter.
     * @param packedBytes scratch, eight bytes per limb of {@code packed}, which the decode to
     *                    {@code AOut} reads the system out of. Overwritten in full.
     */
    private void computeA(long[] Mtmp, byte[] AOut, long[] packed, byte[] packedBytes)
    {
        final int k = params.getK();
        final int o = params.getO();
        final int m = params.getM();
        final int mVecLimbs = params.getMVecLimbs();
        final int ACols = params.getACols();

        int ok = o * k;
        int omVecLimbs = o * mVecLimbs;
        final int AWidth = aWidth(params);

        // packed is XORed into, so it starts from zero
        Arrays.clear(packed);

        maskMVecTails(Mtmp, ok, m, mVecLimbs);

        final int[] whip = params.whipPos();

        // label l sits at row offset l: l / 16 limb-rows plus 4 * (l % 16) bits
        for (int l = 0, lEnd = (k * (k + 1)) >> 1; l < lEnd; l++)
        {
            final int row = whip[l << 1], col = whip[(l << 1) + 1];

            // A's block at column offset o * row accumulates M_col ...
            addShiftedBlock(Mtmp, col * omVecLimbs, packed, row * o, o, mVecLimbs, AWidth, l);

            if (row != col)
            {
                // ... and the block at o * col accumulates M_row
                addShiftedBlock(Mtmp, row * omVecLimbs, packed, col * o, o, mVecLimbs, AWidth, l);
            }
        }

        // Transpose blocks
        for (int c = 0; c < AWidth * ((m + (((k + 1) * k) >> 1) + 15) >>> 4); c += 16)
        {
            transpose16x16Nibbles(packed, c);
        }

        // the tail of f(z) times the four powers of two, precomputed per parameter set
        final byte[] tab = params.fTailTab();
        final int fTailLen = params.fTail().length;

        // Final processing
        for (int c = 0; c < AWidth; c += 16)
        {
            for (int r = m; r < m + (((k + 1) * k) >>> 1); r++)
            {
                int pos = (r >>> 4) * AWidth + c + (r & 15);
                long t0 = packed[pos] & GF16Utils.MASK_LSB;
                long t1 = (packed[pos] >>> 1) & GF16Utils.MASK_LSB;
                long t2 = (packed[pos] >>> 2) & GF16Utils.MASK_LSB;
                long t3 = (packed[pos] >>> 3) & GF16Utils.MASK_LSB;

                for (int t = 0, t4 = 0; t < fTailLen; t++, t4 += 4)
                {
                    int targetRow = r + t - m;
                    int targetPos = (targetRow >> 4) * AWidth + c + (targetRow & 15);
                    packed[targetPos] ^= (t0 * tab[t4]) ^ (t1 * tab[t4 + 1])
                        ^ (t2 * tab[t4 + 2]) ^ (t3 * tab[t4 + 3]);
                }
            }
        }

        Pack.longToLittleEndian(packed, packedBytes, 0);
        // decode the rows of each 16-row block from that block only
        for (int r = 0; r < m; r += 16)
        {
            for (int c = 0; c < ACols - 1; c += 16)
            {
                for (int i = 0, rows = Math.min(16, m - r); i < rows; i++)
                {
                    GF16.decode(packedBytes, (((r * AWidth) >> 4) + c + i) << 3,
                        AOut, (r + i) * ACols + c, Math.min(16, ACols - 1 - c));
                }
            }
        }
    }

    /**
     * Adds one o-column block of M, shifted up by {@code label} nibbles, into A.
     * <p>
     * A label's term is multiplied by z^label, which in this nibble-packed layout is a shift of
     * label nibbles: label / 16 whole row blocks of AWidth longs, plus 4 * (label mod 16) bits
     * within a limb, whose carry out of the top goes into the following row block. The two calls
     * from computeA differ only in which of M's blocks is read and which of A's is written -
     * the E_{row,col} of a schedule label contributes M_col to A's row block and, off the
     * diagonal, M_row to A's col block.
     * <p>
     * The shift is the one Nat.shiftUpBits64 does, but not in a form it takes: consecutive limbs
     * of the m-vector land AWidth longs apart in A, a row block from one to the next, where Nat's
     * shifts read and write adjacent limbs.
     *
     * @param Mtmp      the M blocks
     * @param mtmpBase  offset in {@code Mtmp} of the block to read
     * @param A         the linear system being built
     * @param aBase     column offset in {@code A} of the block to add into
     * @param o         columns per block, the number of oil variables
     * @param mVecLimbs limbs per m-vector
     * @param AWidth    longs per row block of {@code A}
     * @param label     the whipping schedule label, i.e. the exponent of z
     */
    private static void addShiftedBlock(long[] Mtmp, int mtmpBase, long[] A, int aBase,
                                        int o, int mVecLimbs, int AWidth, int label)
    {
        final int wordsToShift = (label >>> 4) * AWidth;
        final int bitsToShift = (label & 15) << 2;

        for (int c = 0, cmVecLimbs = 0; c < o; c++, cmVecLimbs += mVecLimbs)
        {
            for (int limb = 0, limbAWidth = 0; limb < mVecLimbs; limb++, limbAWidth += AWidth)
            {
                long value = Mtmp[mtmpBase + limb + cmVecLimbs];

                int aIndex = aBase + c + wordsToShift + limbAWidth;
                A[aIndex] ^= value << bitsToShift;

                if (bitsToShift > 0)
                {
                    A[aIndex + AWidth] ^= value >>> (64 - bitsToShift);
                }
            }
        }
    }

    private static void transpose16x16Nibbles(long[] M, int offset)
    {
        for (int i = 0; i < 16; i += 2)
        {
            int idx1 = offset + i;
            int idx2 = idx1 + 1;
            long t = ((M[idx1] >>> 4) ^ M[idx2]) & 0x0F0F0F0F0F0F0F0FL;
            M[idx1] ^= t << 4;
            M[idx2] ^= t;
        }

        for (int i = 0, base = offset; i < 16; i += 4)
        {
            long t0 = ((M[base] >>> 8) ^ M[base + 2]) & EVEN_BYTES;
            long t1 = ((M[base + 1] >>> 8) ^ M[base + 3]) & EVEN_BYTES;
            M[base++] ^= t0 << 8;
            M[base++] ^= t1 << 8;
            M[base++] ^= t0;
            M[base++] ^= t1;
        }

        for (int i = 0; i < 4; i++)
        {
            int base = offset + i;
            long t0 = ((M[base] >>> 16) ^ M[base + 4]) & EVEN_2BYTES;
            long t1 = ((M[base + 8] >>> 16) ^ M[base + 12]) & EVEN_2BYTES;
            M[base] ^= t0 << 16;
            M[base + 8] ^= t1 << 16;
            M[base + 4] ^= t0;
            M[base + 12] ^= t1;
        }

        for (int i = 0; i < 8; i++)
        {
            int base = offset + i;
            long t = ((M[base] >>> 32) ^ M[base + 8]) & 0x00000000FFFFFFFFL;
            M[base] ^= t << 32;
            M[base + 8] ^= t;
        }
    }

    /**
     * Samples a solution for the MAYO signature equation using the provided parameters.
     *
     * @param A       Coefficient matrix
     * @param y       Target vector
     * @param x       on entry, the randomness r in its first k * o entries and zero at index
     *                k * o; on a {@code true} return, the solution, which the back substitution
     *                builds by correcting r in place. A {@code false} return leaves it as it was.
     * @param packedA scratch for {@link #ef(byte[], int, int, long[])}, m * ceil(aCols / 16)
     *                longs, owned by the caller so that the ctr retry loop allocates the one
     *                sizeable array a solve needs once rather than once an attempt
     * @return {@code true} if a valid solution was found, {@code false} otherwise
     * @see <a href="https://pqmayo.org/assets/specs/mayo-round3.pdf">MAYO Spec Algorithm 2</a>
     */
    boolean sampleSolution(byte[] A, byte[] y, byte[] x, long[] packedA)
    {
        final int k = params.getK();
        final int o = params.getO();
        final int m = params.getM();
        final int aCols = params.getACols();
        int ok = k * o;

        // Ar = A * r, x still holding r; A's stale augmented column is weighted by x[ok] = 0
        byte[] Ar = new byte[m];

        GF16Utils.matMul(A, x, 0, Ar, ok + 1, m);

        // Update last column of A with y - Ar
        for (int i = 0, idx = ok; i < m; i++, idx += ok + 1)
        {
            A[idx] = (byte)(y[i] ^ Ar[i]);
        }

        // Ar is secret and no longer needed
        Arrays.fill(Ar, (byte)0);

        // Perform row echelon form transformation
        ef(A, m, aCols, packedA);

        // rank check: OR the last row's entries together and test once, as the reference does
        int lastRow = 0;
        for (int i = 0, idx = (m - 1) * aCols; i < aCols - 1; i++, idx++)
        {
            lastRow |= A[idx];
        }
        if (lastRow == 0)
        {
            return false;
        }

        // Constant-time back substitution
        for (int row = m - 1, rowAcols = row * aCols; row >= 0; row--, rowAcols -= aCols)
        {
            byte finished = 0;
            int colUpperBound = Math.min(row + (32 / (m - row)), ok);

            for (int col = row; col <= colUpperBound; col++)
            {
                byte correctCol = (byte)((-(A[rowAcols + col] & 0xFF)) >> 31);

                // Update x[col] using constant-time mask
                byte u = (byte)(correctCol & ~finished & A[rowAcols + aCols - 1]);
                x[col] ^= u;

                // Update matrix entries
                for (int i = 0, iaCols_col = col, iaCols_aCols1 = aCols - 1; i < row; i += 8,
                    iaCols_col += aCols << 3, iaCols_aCols1 += aCols << 3)
                {
                    long tmp = 0;
                    // Pack 8 GF(16) elements into long
                    for (int j = 0, jaCols = 0; j < 8; j++, jaCols += aCols)
                    {
                        tmp ^= (long)(A[iaCols_col + jaCols] & 0xFF) << (j << 3);
                    }

                    // GF(16) multiplication
                    tmp = GF16.mulFx8(u, tmp);

                    // Unpack and update
                    for (int j = 0, jaCols = 0; j < 8; j++, jaCols += aCols)
                    {
                        A[iaCols_aCols1 + jaCols] ^= (byte)((tmp >> (j << 3)) & 0x0F);
                    }
                }
                finished |= correctCol;
            }
        }
        return true;
    }

    /**
     * Converts a matrix A (given as a flat array of GF(16) elements, one per byte)
     * into row echelon form (with ones on the first nonzero entries) in constant time.
     *
     * The pivot search starts each column at row {@code pivotCol + nrows - ncols}, so the
     * routine is defined for {@code ncols >= nrows}; every MAYO parameter set satisfies that,
     * the system being m by k * o + 1 with k * o + 1 greater than m in all four.
     * <p>
     * Below a pivot the elimination is one m-vector, the normalised pivot row, against a scalar
     * for each row from the one the pivot search starts at, into consecutive rows of packedA: the
     * fan-out shape of {@link #pvRowOf}. So the scalars of the pivot column are gathered first,
     * one byte a row, each masked to zero for the pivot row and the rows above it as before,
     * and the rows then take them eight at a time through {@link GF16Utils#mVecMulAdd4x2},
     * falling through four, a pair and a single, where each row was a single-chain
     * {@link GF16Utils#mVecMulAdd} of its own. A row's update reads nothing but its own entry of
     * the column and the pivot row, a separate array, so every scalar can be taken before any row
     * changes.
     * <p>
     * Against the row at a time, a signature measured faster by 1.1% on MAYO-1, 1.2% on MAYO-2,
     * 1.8% on MAYO-3 and 2.5% on MAYO-5 by the median of nine JVMs a cell, and by 1.3%, 1.1%, 1.3%
     * and 1.9% by the fastest, in cells varying by 0.9% to 2.4% of themselves. Timed within a
     * signature, {@link #sampleSolution} fell by 24% on MAYO-1 and 18% on MAYO-2, and on MAYO-3
     * and MAYO-5 it lost a slow mode: row at a time it took 218 us in six JVMs of nine and 182 in
     * three on MAYO-3, and about 470 in seven and 380 in two on MAYO-5; eight at a time it takes
     * 129 to 131 and 238 to 242 in every JVM.
     * <p>
     * The scalars are secret and reach the arithmetic only as the kernels' masks, as before;
     * they are stored at the row's index, every bound is the column's or the row count's, and the
     * array is cleared with the others before this returns, so nothing secret decides a branch or
     * an address.
     *
     * @param A       the input matrix, stored rowwise; each element is in [0,15]
     * @param nrows   the number of rows
     * @param ncols   the number of columns (GF(16) elements per row), at least {@code nrows}
     * @param packedA one contiguous array of nrows rows, each ceil(ncols / 16) longs long.
     *                What it holds on entry does not matter - the pack below writes every limb
     *                of it - and it is cleared before this returns, so a caller reusing it
     *                across calls has nothing of its own to do.
     * @see <a href="https://pqmayo.org/assets/specs/mayo-round3.pdf">MAYO Spec Algorithm 1</a>
     */
    private static void ef(byte[] A, int nrows, int ncols, long[] packedA)
    {
        // Each 64-bit long can hold 16 nibbles (16 GF(16) elements).
        int rowLen = (ncols + 15) >> 4;

        // small temporaries, allocated per call
        long[] pivotRow = new long[rowLen];
        long[] pivotRow2 = new long[rowLen];
        // one row unpacked to bytes
        byte[] bytes = new byte[rowLen << 3];
        // The scalar each row takes the pivot row with in the elimination below, one a row.
        byte[] elim = new byte[nrows];

        // Pack the matrix rows.
        for (int i = 0, incols = 0, irowLen = 0; i < nrows; i++, incols += ncols, irowLen += rowLen)
        {
            // Process each 64-bit word (each holds 16 nibbles).
            for (int word = 0; word < rowLen; word++)
            {
                long wordVal = 0;
                for (int nibble = 0; nibble < 16; nibble++)
                {
                    int col = (word << 4) + nibble;
                    if (col < ncols)
                    {
                        wordVal |= ((long)A[incols + col] & 0xF) << (nibble << 2);
                    }
                }
                packedA[word + irowLen] = wordVal;
            }
        }

        int pivotRowIndex = 0;
        // Loop over each pivot column (each column corresponds to one GF(16) element)
        for (int pivotCol = 0; pivotCol < ncols; pivotCol++)
        {
            int lowerBound = Math.max(0, pivotCol + nrows - ncols);
            int upperBound = Math.min(nrows - 1, pivotCol);

            // Zero out pivot row buffers.
            Arrays.clear(pivotRow);
            Arrays.clear(pivotRow2);

            // Try to select a pivot row in constant time.
            int pivot = 0;
            long pivotIsZero = -1L; // all bits set (0xFFFFFFFFFFFFFFFF)
            int searchUpper = Math.min(nrows - 1, upperBound + 32);
            for (int row = lowerBound, rowRowLen = lowerBound * rowLen; row <= searchUpper; row++, rowRowLen += rowLen)
            {
                long isPivotRow = Nat.czero64(row ^ pivotRowIndex);
                //ct64IsGreaterThan(a, b): Returns 0xFFFFFFFFFFFFFFFF if a > b, 0 otherwise.
                long belowPivotRow = ((long)pivotRowIndex - (long)row) >> 63;
                for (int j = 0; j < rowLen; j++)
                {
                    // The expression below accumulates (in constant time) the candidate pivot row.
                    pivotRow[j] ^= (isPivotRow | (belowPivotRow & pivotIsZero)) & packedA[rowRowLen + j];
                }
                // Extract candidate pivot element from the packed row.
                pivot = (int)((pivotRow[pivotCol >>> 4] >>> ((pivotCol & 15) << 2)) & 0xF);
                pivotIsZero = ~((-(long)pivot) >> 63);
            }

            // Multiply the pivot row by the inverse of the pivot element.
            GF16Utils.mVecMulAdd(rowLen, pivotRow, 0, GF16.inv(pivot), pivotRow2, 0);

            // Conditionally write the pivot row back into the correct row (if pivot is nonzero).
            for (int row = lowerBound, rowRowLen = lowerBound * rowLen; row <= upperBound; row++, rowRowLen += rowLen)
            {
                long doCopy = Nat.czero64(row ^ pivotRowIndex) & ~pivotIsZero;
                long doNotCopy = ~doCopy;
                for (int col = 0, rowRowLen_col = rowRowLen; col < rowLen; col++, rowRowLen_col++)
                {
                    // Since the masks are disjoint, addition is equivalent to OR.
                    packedA[rowRowLen_col] = (doNotCopy & packedA[rowRowLen_col]) | (doCopy & pivotRow2[col]);
                }
            }

            // eliminate below the pivot: the scalars first, then the rows eight at a time
            for (int row = lowerBound, rowRowLen = lowerBound * rowLen; row < nrows; row++, rowRowLen += rowLen)
            {
                // branch-free: pivotRowIndex depends on the secret system
                int belowPivot = (int)(((long)pivotRowIndex - (long)row) >> 63);
                int eltToElim = (int)((packedA[rowRowLen + (pivotCol >>> 4)] >>> ((pivotCol & 15) << 2)) & 0xF);
                elim[row] = (byte)(belowPivot & eltToElim);
            }
            int row = lowerBound, dst = lowerBound * rowLen;
            for (; row + 7 < nrows; row += 8, dst += 8 * rowLen)
            {
                GF16Utils.mVecMulAdd4x2(rowLen, pivotRow2, 0, elim, row, row + 4, 1,
                                        packedA, dst, dst + 4 * rowLen);
            }
            for (; row + 3 < nrows; row += 4, dst += 4 * rowLen)
            {
                GF16Utils.mVecMulAdd4(rowLen, pivotRow2, 0, elim, row, 1, packedA, dst);
            }
            for (; row + 1 < nrows; row += 2, dst += 2 * rowLen)
            {
                GF16Utils.mVecMulAdd2(rowLen, pivotRow2, 0, elim, row, row + 1,
                                      packedA, dst, dst + rowLen);
            }
            if (row < nrows)
            {
                GF16Utils.mVecMulAdd(rowLen, pivotRow2, 0, elim[row], packedA, dst);
            }

            // branch-free, as the reference echelon_form.h
            pivotRowIndex += (int)(~pivotIsZero) & 1;
        }

        int outIndex = 0;
        // packedA now holds the row-echelon form
        for (int i = 0, irowLen = 0; i < nrows; i++, irowLen += rowLen)
        {
            Pack.longToLittleEndian(packedA, irowLen, rowLen, bytes, 0);
            GF16.decode(bytes, 0, A, outIndex, ncols);
            outIndex += ncols;
        }

        // the echelon form, pivot rows and elim are secret (MAYO-C echelon_form.h)
        Arrays.clear(packedA);
        Arrays.clear(pivotRow);
        Arrays.clear(pivotRow2);
        Arrays.fill(bytes, (byte)0);
        Arrays.fill(elim, (byte)0);
    }

    /**
     * PS = P * S, the public map applied to the signature: P is the n x n upper triangle made of
     * P1, P2 and P3, and PS is n rows of k m-vectors (mayo.c m_calculate_PS).
     * <p>
     * A row of PS is the row of P against every column of S, so it depends on that row of P and on
     * nothing else, and the sixteen bins each of its k entries is accumulated in are reduced into
     * it before the next row begins. That is what keeps the bins to one row, 2560 to 13824 bytes
     * across the parameter sets rather than the 220160 to 2128896 of an array covering all n rows
     * at once. The number of bin writes and of reductions is unchanged; what changes is the
     * working set they touch, now small enough to stay in cache for the whole loop. The caller
     * owns that array and hands the same one to {@link #mayoGenericMCalculateSPS}, which wants a
     * row of bins of exactly the same size once this has finished with it.
     * <p>
     * A row of P is a row of P1 followed by a row of P2, and those are far apart in the keystream:
     * P2 begins only after the whole of P1, v(v+1)/2 m-vectors in. So the two are read by two
     * streams over the same public seed, each advancing strictly forwards, rather than by holding
     * either of them. P3 travels in the compact public key rather than in the keystream and is
     * already an array; it covers the rows P1 and P2 do not, v to n, so no row is visited twice
     * and no reduction is paid twice.
     * <p>
     * The verifier's side of the round-3 linear term goes in on the same rows: Lambda's row r into
     * column 0 of row r of PS as that row is finished, so that the S * PS pass turns it into
     * Lambda(s_row) at SPS[row][0] and {@link #computeRHS} weights it by E_{row,0} along with
     * everything else. One place where the signer needs two, because PS covers the vinegar and oil
     * rows alike; see {@link #rowsVP1VM} and the Lambda_o fold after it in generateSignature,
     * which are where the same term enters signing and which this has to stay in step with.
     * Folded in here or added in a pass over PS of its own it is the same n XORs, and the two
     * measured level on verification, the medians within a third of a per cent of each other on
     * every parameter set over eleven JVMs a cell with the arms interleaved: what goes is the
     * second walk over PS, not any arithmetic.
     */
    private static void mayoGenericMCalculatePS(MayoParameters p, byte[] seedPk, long[] P3,
                                                byte[] S, long[] lambda, int v, int o, int k,
                                                long[] bins, long[] PS)
    {
        int n = o + v;
        int mVecLimbs = p.getMVecLimbs();
        // A row of P1's triangle, v m-vectors in the widest row, and a window of P2's rows.
        long[] p1Row = new long[v * mVecLimbs];
        long[] p2Rows = new long[P2_ROWS_HELD * o * mVecLimbs];

        // two streams over the public keystream sharing one AES key schedule, the second at P2
        MVecKeystream ksP1 = new MVecKeystream(p, seedPk);

        rowsP1P2(mVecLimbs, ksP1, new MVecKeystream(ksP1, p.getP1Limbs() / mVecLimbs), bins,
            p1Row, p2Rows, S, lambda, v, o, n, k, PS);
        rowsP3(mVecLimbs, P3, bins, S, lambda, v, n, k, PS);
    }

    /**
     * Rows 0 to v of PS, each the row of P1 that {@code ksP1} is positioned at followed by the row
     * of P2 that {@code ksP2} is positioned at.
     * <p>
     * A row of P2 is only o m-vectors, eight to thirteen against the up-to-v of a P1 row, so its
     * rows are taken from the keystream as many at a time as {@code p2Rows} holds rather than one
     * by one: asking for one short run per row cost about two and a half percent of a MAYO-2
     * verify in per-run bookkeeping when this was measured on the earlier single-stream shape.
     * <p>
     * This and {@link #rowsP3} are methods of their own rather than blocks of
     * {@link #mayoGenericMCalculatePS}, and the binning inside them is {@link #binPRow} rather than
     * a loop written out twice, for the reason given on MayoKeyPairGenerator's P1 * O: the loops
     * are where the time goes, and an enclosing method this size is compiled worse than a small
     * one.
     */
    private static void rowsP1P2(int mVecLimbs, MVecKeystream ksP1, MVecKeystream ksP2, long[] bins,
                                 long[] p1Row, long[] p2Rows, byte[] S, long[] lambda, int v,
                                 int o, int n, int k, long[] PS)
    {
        int rowLimbs = k * mVecLimbs;
        int oLimbs = o * mVecLimbs;
        int held = 0;

        for (int r = 0, ps = 0, p2Off = 0; r < v; r++, ps += rowLimbs, p2Off += oLimbs)
        {
            if (held == 0)
            {
                held = Math.min(p2Rows.length / oLimbs, v - r);
                ksP2.next(p2Rows, held * o);
                p2Off = 0;
            }
            held--;

            Arrays.fill(bins, 0L);
            ksP1.next(p1Row, v - r);
            binPRow(mVecLimbs, p1Row, 0, v - r, S, r, n, k, bins);
            binPRow(mVecLimbs, p2Rows, p2Off, o, S, v, n, k, bins);
            mVecMultiplyBins(mVecLimbs, k, bins, PS, ps);
            // Lambda's row r, the linear term's share of this row (see mayoGenericMCalculatePS).
            Nat.xorTo64(mVecLimbs, lambda, r * mVecLimbs, PS, ps);
        }
    }

    /**
     * Rows v to n of PS, which P1 and P2 do not reach: P3 is the o x o upper triangle the compact
     * public key carries rather than the keystream, and so is already an array.
     */
    private static void rowsP3(int mVecLimbs, long[] P3, long[] bins, byte[] S, long[] lambda,
                               int v, int n, int k, long[] PS)
    {
        int rowLimbs = k * mVecLimbs;

        for (int r = v, ps = v * rowLimbs, src = 0; r < n; r++, ps += rowLimbs)
        {
            Arrays.fill(bins, 0L);
            binPRow(mVecLimbs, P3, src, n - r, S, r, n, k, bins);
            mVecMultiplyBins(mVecLimbs, k, bins, PS, ps);
            // Lambda's row r, the linear term's share of this row (see mayoGenericMCalculatePS).
            Nat.xorTo64(mVecLimbs, lambda, r * mVecLimbs, PS, ps);
            src += (n - r) * mVecLimbs;
        }
    }

    /**
     * Bins {@code vecs} consecutive m-vectors of one row of P, the first of them column
     * {@code sOff} of that row: each is added to the bin its column selects in S, for each of the
     * k columns of S. Every term reaches its bin by XOR, so P1's and P2's halves of a row may be
     * binned in either order.
     * <p>
     * The k bins one m-vector lands in are distinct, the column contributing the high nibble of
     * the bin index, so the k XORs share their source and nothing else; the columns are therefore
     * taken four at a time, {@link #xorToBins4} reading each limb of the source once for the four
     * against the four reads four calls of {@link Nat#xorTo64} make of the same limb. That is the
     * fan-out shape the m-vector kernels in GF16Utils win on, and it is worth between 1.6 and 3.3
     * per cent of a verify here, least of seven JVMs a cell with arms interleaved, on every
     * parameter set and in two separate runs.
     * <p>
     * Eight at a time was measured as well and is worse: what a fanned-out group shares here is
     * one load rather than the twenty-five operation chain GF16Utils shares, so the saving is
     * bounded by the loads it removes, while eight bins in flight are eight cache lines being read
     * and written in the same iteration. It measured level with four on MAYO-1 and MAYO-2 and
     * behind it on MAYO-3 and MAYO-5, where the m-vectors are longest. {@link #binSPSRow} is not
     * this shape and is left alone: its source moves with the column too, so its k XORs share
     * nothing.
     */
    private static void binPRow(int mVecLimbs, long[] src, int srcOff, int vecs, byte[] S, int sOff,
                                int n, int k, long[] bins)
    {
        int n2 = n + n, n3 = n2 + n, n4 = n3 + n;

        for (int t = 0; t < vecs; t++, srcOff += mVecLimbs)
        {
            int col = 0, sIdx = sOff + t, bin = 0;

            for (; col + 3 < k; col += 4, sIdx += n4, bin += 64)
            {
                xorToBins4(mVecLimbs, src, srcOff, bins,
                    (bin + (S[sIdx] & 0xFF)) * mVecLimbs,
                    (bin + 16 + (S[sIdx + n] & 0xFF)) * mVecLimbs,
                    (bin + 32 + (S[sIdx + n2] & 0xFF)) * mVecLimbs,
                    (bin + 48 + (S[sIdx + n3] & 0xFF)) * mVecLimbs);
            }
            if (col + 1 < k)
            {
                xorToBins2(mVecLimbs, src, srcOff, bins,
                    (bin + (S[sIdx] & 0xFF)) * mVecLimbs,
                    (bin + 16 + (S[sIdx + n] & 0xFF)) * mVecLimbs);
                col += 2;
                sIdx += n2;
                bin += 32;
            }
            if (col < k)
            {
                Nat.xorTo64(mVecLimbs, src, srcOff, bins, (bin + (S[sIdx] & 0xFF)) * mVecLimbs);
            }
        }
    }

    /**
     * Adds one m-vector to four bins, reading each of its limbs once for the four. The four bin
     * offsets are four different columns of S and so are distinct, which is what leaves the four
     * accumulator chains independent as far as their stores.
     */
    private static void xorToBins4(int mVecLimbs, long[] src, int srcOff, long[] bins,
                                   int b0, int b1, int b2, int b3)
    {
        for (int i = 0; i < mVecLimbs; i++)
        {
            long v = src[srcOff + i];
            bins[b0 + i] ^= v;
            bins[b1 + i] ^= v;
            bins[b2 + i] ^= v;
            bins[b3 + i] ^= v;
        }
    }

    /**
     * Adds one m-vector to two bins, the tail of {@link #xorToBins4} for a k that is not a
     * multiple of four. See that method.
     */
    private static void xorToBins2(int mVecLimbs, long[] src, int srcOff, long[] bins, int b0, int b1)
    {
        for (int i = 0; i < mVecLimbs; i++)
        {
            long v = src[srcOff + i];
            bins[b0 + i] ^= v;
            bins[b1 + i] ^= v;
        }
    }

    /**
     * SPS = S * PS, the rest of evaluating the public map: a row of SPS is the matching row of S
     * against every row of PS (mayo.c m_calculate_SPS).
     * <p>
     * The bins are one row of SPS, reduced into it before the next row begins, for the same reason
     * {@link #mayoGenericMCalculatePS}'s are one row of PS - and here the loop was already in that
     * order, so nothing moves but the array, from the 12800 to 165888 bytes of all k rows at once
     * to the 2560 to 13824 of one. Blocking several rows into a larger array was measured and is
     * slower on every parameter set, which is the same finding the other way up: what this buys is
     * a working set that stays in cache, not fewer instructions.
     * <p>
     * That row of bins is the same array the PS pass used, the caller having allocated it: it is
     * the same size, and the PS pass has finished with it before this is called.
     */
    private static void mayoGenericMCalculateSPS(long[] PS, byte[] S, int mVecLimbs, int k, int n,
                                                 long[] bins, long[] SPS)
    {
        int kmVecLimbs = k * mVecLimbs;

        for (int row = 0, nrow = 0, sps = 0; row < k; row++, nrow += n, sps += kmVecLimbs)
        {
            Arrays.fill(bins, 0L);
            binSPSRow(mVecLimbs, PS, S, nrow, n, k, bins);
            mVecMultiplyBins(mVecLimbs, k, bins, SPS, sps);
        }
    }

    /**
     * Bins the whole of PS for one row of SPS: entry j of that row of S selects the bin each of
     * PS's row j goes into, for each of the k columns.
     */
    private static void binSPSRow(int mVecLimbs, long[] PS, byte[] S, int nrow, int n, int k, long[] bins)
    {
        int kmVecLimbs = k * mVecLimbs;

        for (int j = 0, jkmVecLimbs = 0; j < n; j++, jkmVecLimbs += kmVecLimbs)
        {
            final int sValmVecLimbs = (S[nrow + j] & 0xFF) * mVecLimbs; // Unsigned byte value
            for (int col = 0, colmVecLimbs = 0; col < k; col++, colmVecLimbs += mVecLimbs)
            {
                Nat.xorTo64(mVecLimbs, PS, jkmVecLimbs + colmVecLimbs, bins, sValmVecLimbs + (colmVecLimbs << 4));
            }
        }
    }

    private static void mVecMultiplyBins(int mVecLimbs, int len, long[] bins, long[] ps, int psOff)
    {
        long a, b, t;
        int mVecLimbs2 = mVecLimbs + mVecLimbs,
            mVecLimbs3 = mVecLimbs2 + mVecLimbs,
            mVecLimbs4 = mVecLimbs3 + mVecLimbs,
            mVecLimbs5 = mVecLimbs4 + mVecLimbs,
            mVecLimbs6 = mVecLimbs5 + mVecLimbs,
            mVecLimbs7 = mVecLimbs6 + mVecLimbs,
            mVecLimbs8 = mVecLimbs7 + mVecLimbs,
            mVecLimbs9 = mVecLimbs8 + mVecLimbs,
            mVecLimbs10 = mVecLimbs9 + mVecLimbs,
            mVecLimbs11 = mVecLimbs10 + mVecLimbs,
            mVecLimbs12 = mVecLimbs11 + mVecLimbs,
            mVecLimbs13 = mVecLimbs12 + mVecLimbs,
            mVecLimbs14 = mVecLimbs13 + mVecLimbs,
            mVecLimbs15 = mVecLimbs14 + mVecLimbs;
        for (int i = 0, imVecLimbs4 = 0, psi = psOff; i < len; i++, imVecLimbs4 += (mVecLimbs << 4), psi += mVecLimbs)
        {
            for (int j = 0, off = imVecLimbs4; j < mVecLimbs; j++, off++)
            {
                b = bins[off + mVecLimbs5];
                t = b & GF16Utils.MASK_LSB;
                b = bins[off + mVecLimbs10] ^ ((b & GF16Utils.NIBBLE_MASK_LSB) >>> 1) ^ ((t << 3) + t);

                a = bins[off + mVecLimbs11];
                t = (a & GF16Utils.MASK_MSB) >>> 3;
                a = bins[off + mVecLimbs12] ^ ((a & GF16Utils.NIBBLE_MASK_MSB) << 1) ^ ((t << 1) + t);

                t = b & GF16Utils.MASK_LSB;
                b = bins[off + mVecLimbs7] ^ ((b & GF16Utils.NIBBLE_MASK_LSB) >>> 1) ^ ((t << 3) + t);

                t = (a & GF16Utils.MASK_MSB) >>> 3;
                a = bins[off + mVecLimbs6] ^ ((a & GF16Utils.NIBBLE_MASK_MSB) << 1) ^ ((t << 1) + t);

                t = b & GF16Utils.MASK_LSB;
                b = bins[off + mVecLimbs14] ^ ((b & GF16Utils.NIBBLE_MASK_LSB) >>> 1) ^ ((t << 3) + t);

                t = (a & GF16Utils.MASK_MSB) >>> 3;
                a = bins[off + mVecLimbs3] ^ ((a & GF16Utils.NIBBLE_MASK_MSB) << 1) ^ ((t << 1) + t);

                t = b & GF16Utils.MASK_LSB;
                b = bins[off + mVecLimbs15] ^ ((b & GF16Utils.NIBBLE_MASK_LSB) >>> 1) ^ ((t << 3) + t);

                t = (a & GF16Utils.MASK_MSB) >>> 3;
                a = bins[off + mVecLimbs8] ^ ((a & GF16Utils.NIBBLE_MASK_MSB) << 1) ^ ((t << 1) + t);

                t = b & GF16Utils.MASK_LSB;
                b = bins[off + mVecLimbs13] ^ ((b & GF16Utils.NIBBLE_MASK_LSB) >>> 1) ^ ((t << 3) + t);

                t = (a & GF16Utils.MASK_MSB) >>> 3;
                a = bins[off + mVecLimbs4] ^ ((a & GF16Utils.NIBBLE_MASK_MSB) << 1) ^ ((t << 1) + t);

                t = b & GF16Utils.MASK_LSB;
                b = bins[off + mVecLimbs9] ^ ((b & GF16Utils.NIBBLE_MASK_LSB) >>> 1) ^ ((t << 3) + t);

                t = (a & GF16Utils.MASK_MSB) >>> 3;
                a = bins[off + mVecLimbs2] ^ ((a & GF16Utils.NIBBLE_MASK_MSB) << 1) ^ ((t << 1) + t);

                t = b & GF16Utils.MASK_LSB;
                b = bins[off + mVecLimbs] ^ ((b & GF16Utils.NIBBLE_MASK_LSB) >>> 1) ^ ((t << 3) + t);

                t = (a & GF16Utils.MASK_MSB) >>> 3;
                ps[psi + j] = b ^ ((a & GF16Utils.NIBBLE_MASK_MSB) << 1) ^ ((t << 1) + t);
            }
        }
    }
}
