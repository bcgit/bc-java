package org.bouncycastle.pqc.crypto.mayo;

import org.bouncycastle.math.raw.GF16;

class GF16Utils
{
    static final long NIBBLE_MASK_MSB = 0x7777777777777777L;
    static final long MASK_MSB = 0x8888888888888888L;
    static final long MASK_LSB = 0x1111111111111111L;
    static final long NIBBLE_MASK_LSB = ~MASK_LSB;

    /**
     * Bit {@code bit} of a GF(16) scalar broadcast to all sixty-four, 0 or -1, which is the form
     * {@link GF16#mulAddStep16} takes its four multiplier bits in.
     * <p>
     * Every kernel below computes four of these for each scalar it is given and then runs a limb
     * loop over them, so all sixteen sets in this file are loop-invariant and none of this sits on
     * a hot path; what the method is for is saying the shift distance once per mask rather than
     * sixteen times over, the hand-written 0, 1, 2 and 3 of a written-out set being the one thing
     * in it that a typo gets wrong without changing anything's shape.
     * <p>
     * A scalar reaches here as a byte widened to an int and so possibly sign-extended, which does
     * not matter: only bits 0 to 3 are ever asked for, and widening leaves those alone. The
     * masking to thirty-two bits these sets used to open with was a no-op for the same reason.
     */
    private static long mask(int b, int bit)
    {
        return -((b >>> bit) & 1L);
    }

    /**
     * Multiplies each limb of a GF(16) vector (subarray of 'in') by the GF(16) element 'b'
     * and XORs the result into the corresponding subarray of acc.
     * <p>
     * The body is limb-wise and knows nothing of where one m-vector ends and the next begins, so
     * a caller holding a run of consecutive m-vectors hands over the whole run's length rather
     * than calling this once a vector, and gets the scalar's four masks computed once for the
     * run instead of once a vector. {@link #mulAddStridedMatXMMat} and MayoSigner.addRowToM are
     * those callers. So the trip count spans four to ten limbs at the short call sites -
     * {@code mVecLimbs} in the m-vector kernels, and a packed row of the linear system,
     * {@code (k * o + 1 + 15) / 16}, in the solver - and forty to a hundred and eight at those
     * two.
     * <p>
     * That span used to be served by two methods with this same body, this one and an
     * {@code mVecRowMulAdd} for the long callers, on a measurement that put signing 1.0 to 1.6
     * per cent worse on MAYO-3 and 0.7 to 0.9 on MAYO-5 while they were one method. It does not
     * reproduce on this tree, which has gained the {@link #mVecMulAdd2} fan-out family and the
     * flat form of {@link #mulAddStridedMatXMMat} since. Eleven JVMs a cell over all twelve
     * parameter-set and operation cells, arms interleaved, puts the medians from 0.4 per cent
     * below the split form to 1.4 above it, in both directions, on no consistent set, and every
     * one of them inside its own cell's run-to-run spread, those spreads running from 1.8 per
     * cent to 25.9. Fifteen a cell over the four signing cells alone, which is where the earlier
     * loss was, agrees and comes out the other side of zero on the set it was largest for: MAYO-3
     * signing 0.87 per cent the merged way and MAYO-5 0.22 the split way, in cells whose own
     * spreads are 1.9 and 2.5. Two loops with the same body compile to the same code, which is
     * what both sweeps say; this note is what the second copy is kept at, so that the two are not
     * split apart again on a measurement that has now been taken three times.
     *
     * @param mVecLimbs the number of limbs to walk: one m-vector's worth for most callers, a
     *                  whole run of them for a caller that has a run
     * @param in        the input long array containing the vector; the vector starts at index inOffset
     * @param inOffset  the starting index in 'in'
     * @param b         the GF(16) element (0-255) to multiply by
     * @param acc       the accumulator long array; the target vector starts at index accOffset
     * @param accOffset the starting index in 'acc'
     */
    static void mVecMulAdd(int mVecLimbs, long[] in, int inOffset, int b, long[] acc, int accOffset)
    {
        // scalar-bit masks hoisted out of the limb loop; the per-limb step is the constant-time GF16.mulAddStep16
        long m0 = mask(b, 0), m1 = mask(b, 1), m2 = mask(b, 2), m3 = mask(b, 3);
        for (int i = 0; i < mVecLimbs; i++)
        {
            acc[accOffset++] ^= GF16.mulAddStep16(in[inOffset++], m0, m1, m2, m3);
        }
    }

    /**
     * Weights one m-vector by two GF(16) elements at once, into two places in the same
     * accumulator: acc(acc0) += in(inOff) * b0 and acc(acc1) += in(inOff) * b1, with the vector's
     * limbs read once for both rather than once for each.
     * <p>
     * This is {@link #mVecMulAdd} for a caller that has two scalars for one vector, which every
     * kernel a signature spends its time in does: MayoSigner.pvRowOf weights an entry of P1 by
     * each of the vinegar vectors, and {@link #mulAddMVecRowXMat} and MayoSigner.addRowToM weight
     * an m-vector by each column of O. The pair used to be two calls, which read the same limbs
     * once per scalar and ran each multiply-accumulate as a chain of its own. The kernels now
     * take {@link #mVecMulAdd4x2}'s eight at a time and reach this one for what is left over.
     * <p>
     * Sharing the read is worth between 6% and 18% of a whole signature; sharing the arithmetic
     * as well is worth nothing. A form that also takes the three GF(16) doublings of each limb
     * once for both scalars, rather than once per scalar inside {@link GF16#mulAddStep16},
     * measures level with this one on every parameter set over seven JVMs a cell: it saves
     * fifteen operations per limb of the pair and gives back the second independent chain that
     * having two scalars in one loop provides.
     *
     * @param mVecLimbs the number of limbs in the vector
     * @param in        the input long array containing the vector; the vector starts at inOff
     * @param inOff     the starting index in 'in'
     * @param b         the GF(16) scalars
     * @param bOff0     the index in 'b' of the element the first accumulation weights the vector by
     * @param bOff1     the index in 'b' of the element the second accumulation weights it by
     * @param acc       the accumulator long array, holding both target vectors
     * @param accOff0   the starting index in 'acc' of the first target vector
     * @param accOff1   the starting index in 'acc' of the second target vector
     */
    static void mVecMulAdd2(int mVecLimbs, long[] in, int inOff, byte[] b, int bOff0, int bOff1,
                            long[] acc, int accOff0, int accOff1)
    {
        // one mask set per scalar, hoisted as in mVecMulAdd
        int t0 = b[bOff0];
        long a0 = mask(t0, 0), a1 = mask(t0, 1), a2 = mask(t0, 2), a3 = mask(t0, 3);
        int t1 = b[bOff1];
        long c0 = mask(t1, 0), c1 = mask(t1, 1), c2 = mask(t1, 2), c3 = mask(t1, 3);
        for (int i = 0; i < mVecLimbs; i++)
        {
            long x = in[inOff + i];
            acc[accOff0 + i] ^= GF16.mulAddStep16(x, a0, a1, a2, a3);
            acc[accOff1 + i] ^= GF16.mulAddStep16(x, c0, c1, c2, c3);
        }
    }

    /**
     * Weights one m-vector by four GF(16) elements at once, into four consecutive m-vectors of
     * the accumulator, the vector's limbs read once for all four.
     * <p>
     * This is {@link #mVecMulAdd2} with four scalars rather than two, and the reason to go wider
     * is what that method measured: a form of it that shares the three GF(16) doublings between
     * the two scalars as well as the load saves fifteen operations per limb of the pair and
     * measures level with it, so the independent multiply-accumulate chain given up in exchange
     * is worth about that much. Four scalars in one limb loop run four such chains for the same
     * operation count; what they cost is registers, sixteen broadcast masks live across the loop
     * rather than eight.
     *
     * @param mVecLimbs the number of limbs in the vector
     * @param in        the input long array containing the vector; the vector starts at inOff
     * @param inOff     the starting index in 'in'
     * @param b         the GF(16) scalars
     * @param bOff      the index in 'b' of the first scalar
     * @param bStep     the distance in 'b' between consecutive scalars
     * @param acc       the accumulator long array, holding the four target vectors in sequence
     * @param accOff    the starting index in 'acc' of the first target vector
     */
    static void mVecMulAdd4(int mVecLimbs, long[] in, int inOff, byte[] b, int bOff, int bStep,
                            long[] acc, int accOff)
    {
        int t0 = b[bOff];
        long a0 = mask(t0, 0), a1 = mask(t0, 1), a2 = mask(t0, 2), a3 = mask(t0, 3);
        int t1 = b[bOff + bStep];
        long c0 = mask(t1, 0), c1 = mask(t1, 1), c2 = mask(t1, 2), c3 = mask(t1, 3);
        int t2 = b[bOff + 2 * bStep];
        long e0 = mask(t2, 0), e1 = mask(t2, 1), e2 = mask(t2, 2), e3 = mask(t2, 3);
        int t3 = b[bOff + 3 * bStep];
        long g0 = mask(t3, 0), g1 = mask(t3, 1), g2 = mask(t3, 2), g3 = mask(t3, 3);
        for (int i = 0; i < mVecLimbs; i++)
        {
            long x = in[inOff + i];
            acc[accOff + i] ^= GF16.mulAddStep16(x, a0, a1, a2, a3);
            acc[accOff + mVecLimbs + i] ^= GF16.mulAddStep16(x, c0, c1, c2, c3);
            acc[accOff + 2 * mVecLimbs + i] ^= GF16.mulAddStep16(x, e0, e1, e2, e3);
            acc[accOff + 3 * mVecLimbs + i] ^= GF16.mulAddStep16(x, g0, g1, g2, g3);
        }
    }

    /**
     * {@link #mVecMulAdd4} for a caller with two such runs of four for one m-vector, into two
     * places in the accumulator: eight chains in the limb loop rather than four, and the limb
     * read once for all eight. Two, four and eight were each measured against the width below
     * it and each was faster on all four parameter sets, so what sets the width here is what the
     * kernels have to give rather than the machine having stopped paying for chains: pvRowOf has
     * k scalars for a vector, five to twelve, so eight is the last power of two it can fill; the
     * pass MAYO-2 signs with has two runs of five, and fills it with four of each.
     * Sixteen does fit O's eight to thirteen columns, and measured level with eight in the kernel
     * the signer used to build L out of them - within 0.8% either way on all four parameter sets,
     * inside their own run-to-run spreads - so eight is where the chains stop paying as well as
     * where the kernels stop.
     * <p>
     * The width does not rest on the masks fitting in registers, and should not be narrowed on the
     * assumption that it must: eight scalars keep thirty-two mask values live across the limb loop,
     * more than the thirty-one general-purpose registers of the machine this was measured on, so
     * some of them already spill where the width won. They are loop-invariant and each is read once
     * per chain as an operand, so what reloads lands on a leaf of the dependency chain rather than
     * on the chain itself - sixteen chains, whose sixty-four masks fit nowhere, still measured level
     * rather than worse. Deleting a caller's widest loop drops it back to {@link #mVecMulAdd4} with
     * the rest of the cascade unchanged, should a narrower form ever be wanted.
     *
     * @param mVecLimbs the number of limbs in the vector
     * @param in        the input long array containing the vector; the vector starts at inOff
     * @param inOff     the starting index in 'in'
     * @param b         the GF(16) scalars
     * @param bOff0     the index in 'b' of the first run's first scalar
     * @param bOff1     the index in 'b' of the second run's first scalar
     * @param bStep     the distance in 'b' between consecutive scalars of a run
     * @param acc       the accumulator long array, holding both runs of four target vectors
     * @param accOff0   the starting index in 'acc' of the first run's first target vector
     * @param accOff1   the starting index in 'acc' of the second run's first target vector
     */
    static void mVecMulAdd4x2(int mVecLimbs, long[] in, int inOff, byte[] b, int bOff0, int bOff1,
                              int bStep, long[] acc, int accOff0, int accOff1)
    {
        int t0 = b[bOff0];
        long a0 = mask(t0, 0), a1 = mask(t0, 1), a2 = mask(t0, 2), a3 = mask(t0, 3);
        int t1 = b[bOff0 + bStep];
        long c0 = mask(t1, 0), c1 = mask(t1, 1), c2 = mask(t1, 2), c3 = mask(t1, 3);
        int t2 = b[bOff0 + 2 * bStep];
        long e0 = mask(t2, 0), e1 = mask(t2, 1), e2 = mask(t2, 2), e3 = mask(t2, 3);
        int t3 = b[bOff0 + 3 * bStep];
        long g0 = mask(t3, 0), g1 = mask(t3, 1), g2 = mask(t3, 2), g3 = mask(t3, 3);
        int t4 = b[bOff1];
        long p0 = mask(t4, 0), p1 = mask(t4, 1), p2 = mask(t4, 2), p3 = mask(t4, 3);
        int t5 = b[bOff1 + bStep];
        long q0 = mask(t5, 0), q1 = mask(t5, 1), q2 = mask(t5, 2), q3 = mask(t5, 3);
        int t6 = b[bOff1 + 2 * bStep];
        long u0 = mask(t6, 0), u1 = mask(t6, 1), u2 = mask(t6, 2), u3 = mask(t6, 3);
        int t7 = b[bOff1 + 3 * bStep];
        long w0 = mask(t7, 0), w1 = mask(t7, 1), w2 = mask(t7, 2), w3 = mask(t7, 3);
        for (int i = 0; i < mVecLimbs; i++)
        {
            long x = in[inOff + i];
            acc[accOff0 + i] ^= GF16.mulAddStep16(x, a0, a1, a2, a3);
            acc[accOff0 + mVecLimbs + i] ^= GF16.mulAddStep16(x, c0, c1, c2, c3);
            acc[accOff0 + 2 * mVecLimbs + i] ^= GF16.mulAddStep16(x, e0, e1, e2, e3);
            acc[accOff0 + 3 * mVecLimbs + i] ^= GF16.mulAddStep16(x, g0, g1, g2, g3);
            acc[accOff1 + i] ^= GF16.mulAddStep16(x, p0, p1, p2, p3);
            acc[accOff1 + mVecLimbs + i] ^= GF16.mulAddStep16(x, q0, q1, q2, q3);
            acc[accOff1 + 2 * mVecLimbs + i] ^= GF16.mulAddStep16(x, u0, u1, u2, u3);
            acc[accOff1 + 3 * mVecLimbs + i] ^= GF16.mulAddStep16(x, w0, w1, w2, w3);
        }
    }

    /**
     * One row of the upper triangle against the matching rows of a plain GF(16) matrix:
     * acc(row accOff) += sum over c of bsRow[c] * mat(row matOff/matCols + c).
     * <p>
     * An entry of the triangle weights a whole row of {@code mat} into a whole row of the
     * accumulator, so the inner loop has {@code matCols} scalars for the one m-vector it has
     * loaded, and takes eight of them at a time - one {@link #mVecMulAdd4x2} rather than eight of
     * {@link #mVecMulAdd} - falling to four, two and one for what eight does not divide. The
     * caller's {@code matCols} is the oil count: MAYO-1's eight leaves nothing over, MAYO-5's
     * twelve a four, MAYO-3's ten a pair, and MAYO-2's thirteen a four and a single.
     */
    static void mulAddMVecRowXMat(int mVecLimbs, long[] bsRow, int vecs, byte[] mat, int matOff,
                                  int matCols, long[] acc, int accOff)
    {
        int step4 = 4 * mVecLimbs;

        for (int c = 0, src = 0, mOff = matOff; c < vecs; c++, src += mVecLimbs, mOff += matCols)
        {
            int j = 0, dst = accOff;

            for (; j + 7 < matCols; j += 8, dst += 2 * step4)
            {
                mVecMulAdd4x2(mVecLimbs, bsRow, src, mat, mOff + j, mOff + j + 4, 1,
                              acc, dst, dst + step4);
            }
            for (; j + 3 < matCols; j += 4, dst += step4)
            {
                mVecMulAdd4(mVecLimbs, bsRow, src, mat, mOff + j, 1, acc, dst);
            }
            for (; j + 1 < matCols; j += 2, dst += 2 * mVecLimbs)
            {
                mVecMulAdd2(mVecLimbs, bsRow, src, mat, mOff + j, mOff + j + 1,
                            acc, dst, dst + mVecLimbs);
            }
            if (j < matCols)
            {
                mVecMulAdd(mVecLimbs, bsRow, src, mat[mOff + j], acc, dst);
            }
        }
    }

    /**
     * Multiplies a GF(16) matrix by a bit-sliced matrix and accumulates the result:
     * acc(accRows x bsMatCols) += mat(accRows x inner) * bsMat(inner x bsMatCols), each entry of
     * bsMat and of acc being an m-vector of mVecLimbs limbs.
     * <p>
     * The scalar operand is read through a stride pair rather than at a fixed row-major index,
     * which is what lets one routine serve both of the reference implementation's forms:
     * {@code (matCols, 1)} walks {@code mat} as it is stored, which is mul_add_mat_x_m_mat, and
     * {@code (1, matCols)} walks its transpose without materialising one, which is
     * mul_add_mat_trans_x_m_mat. In the transposed form the accumulator's rows are numbered by
     * {@code mat}'s columns and the contraction runs over its rows, so the two dimension arguments
     * exchange roles as well, and the bit-sliced matrix's column count is not free: it shares the
     * accumulator's row stride. Both strides are loop-invariant, and one of the two is the
     * constant 1 at every call site.
     * <p>
     * The bit-sliced operand, by contrast, is not strided at all, and that is what shapes the
     * loop. For one column of {@code mat} the source is a single unbroken run of
     * {@code bsMatCols * mVecLimbs} limbs, and the accumulator it lands in is another, so the
     * reference implementation's innermost loop over {@code bsMatCols} is absent here: one
     * {@link #mVecMulAdd} over the whole run does what {@code bsMatCols} calls of it a
     * column did, and computes the scalar's four masks once rather than once per
     * column. Key generation is half a per cent to two per cent faster for it, signing level.
     * <p>
     * Widening the contracted dimension as well - several columns of {@code mat} weighting
     * several runs into the one accumulator at a time - does not pay, which is worth recording
     * because the direction {@link #mVecMulAdd4x2} widens pays ten to twenty per cent a doubling.
     * Four columns at a time measured within this machine's noise of the form above and eight
     * measured worse, on all four parameter sets and in both callers. The two directions are not
     * symmetric: a fanned-out group's chains end in as many accumulator slots and stay
     * independent as far as the store, whereas a contracted group's chains all end in the same
     * slot and are joined by a reduction the store waits on, so what the group saves in
     * accumulator traffic - which is in the first-level cache either way - it gives back in
     * dependency.
     *
     * @param mVecLimbs  number of limbs per m-vector
     * @param mat        the scalar matrix as a flat byte[] array, stored row-major
     * @param matRowStep the distance between consecutive rows of {@code mat} as read here
     * @param matColStep the distance between consecutive columns of {@code mat} as read here
     * @param bsMat      the bit-sliced matrix as a flat long[] array, each entry mVecLimbs limbs
     * @param bsMatOff   the offset of the bit-sliced matrix within {@code bsMat}
     * @param acc        the accumulator, (accRows x bsMatCols) m-vectors
     * @param accRows    the number of rows of the accumulator, {@code mat}'s row count as read here
     * @param inner      the contracted dimension, {@code mat}'s column count as read here
     * @param bsMatCols  the number of columns of the bit-sliced matrix, and so of the accumulator
     */
    static void mulAddStridedMatXMMat(int mVecLimbs, byte[] mat, int matRowStep, int matColStep,
                                      long[] bsMat, int bsMatOff, long[] acc,
                                      int accRows, int inner, int bsMatCols)
    {
        int multiply = mVecLimbs * bsMatCols;
        for (int r = 0, rmultiply = 0, rmatOff = 0; r < accRows; r++, rmultiply += multiply, rmatOff += matRowStep)
        {
            for (int c = 0, cmultiply = 0, cmatOff = rmatOff; c < inner; c++, cmultiply += multiply, cmatOff += matColStep)
            {
                mVecMulAdd(multiply, bsMat, cmultiply + bsMatOff, mat[cmatOff], acc, rmultiply);
            }
        }
    }

    static void matMul(byte[] a, byte[] b, int bOff, byte[] c, int colrowAB, int rowA)
    {
        for (int i = 0, aRowStart = 0, cOff = 0; i < rowA; i++)
        {
            byte result = 0;
            for (int k = 0; k < colrowAB; k++)
            {
                result ^= GF16.mul(a[aRowStart++], b[bOff + k]);
            }
            c[cOff++] = result;
        }
    }
}

