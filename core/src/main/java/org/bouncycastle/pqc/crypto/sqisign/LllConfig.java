package org.bouncycastle.pqc.crypto.sqisign;

/**
 * The per-parameter-set integer and precision bounds of the lattice reductions: port of
 * {@code src/quaternion/ref/lvlx/lll/lll_config.h}, with 64-bit limbs ({@code LIMB_ALIGN} rounds up to a multiple
 * of 64). The bounds fix the widths and iteration counts of the reductions; the C code's static asserts on them are
 * checked when an instance is built.
 */
final class LllConfig
{
    /** Bits per limb in {@code LIMB_ALIGN}. */
    static final int LIMB_BITS = 64;

    // lll_config.h constants that do not depend on the parameter set
    static final int LG_OUTER_MIN = 4;
    static final int LG_OUTER_HALVE_ROUNDS = 3;
    static final int FP_NR_ROUNDS = 5;
    static final int DIM2_THRESHOLD = 30;
    static final int DIM2_W = 2 * DIM2_THRESHOLD + 3;
    static final int DIM2I_THRESHOLD = 27;
    static final int DIM2I_W = 2 * DIM2I_THRESHOLD + 5;
    static final int DIM2I_UP_SHIFT = 3;
    static final int DIM2I_INNER_ITS = DIM2I_THRESHOLD + 1;

    // the problem shape
    final int fpLambda;
    final int fpPrime;
    final int fpNorm;
    final int fpGapPub;
    // the fixed-point scale
    final int fpUBits;
    final int fpPBits;
    final int fpHead;
    final int fpLBits;
    final int fpDShift;
    final int fpEBits;
    // the 2x2 block transforms
    final int blockUBits;
    final int lgOuterIts;
    final int gramTotBits;
    final int gramWorkBits;
    // LLL
    final int ctLllTours;
    // the ideal-level entry point
    final int quatHnfBits;
    final int quatAinvBits;
    final int quatAinvOutBits;
    final int quatBasisBits;
    final int quatGramBits;
    final int quatGramShift;
    final int quatGramOutBits;
    // dimension 2 over Z[i]
    final int quatSqrtPBits;

    /**
     * @param lambda        {@code SECURITY_BITS}.
     * @param quatPBits     {@code QUAT_P_BITS}, the bit size of p.
     * @param quatSqrtPBits {@code QUAT_SQRT_P_BITS}, the bit size of floor(sqrt(p)).
     * @param ibzMaxBits    {@code IBZ_MAX_BITS}, the width bound of every integer.
     */
    LllConfig(int lambda, int quatPBits, int quatSqrtPBits, int ibzMaxBits)
    {
        fpLambda = lambda;
        fpPrime = quatPBits;
        fpNorm = fpPrime + fpLambda;
        fpGapPub = 2 * fpNorm - fpPrime;

        fpUBits = limbAlign(fpGapPub / 4 + fpLambda / 2);
        fpPBits = limbAlign(2 * fpUBits + fpLambda);
        fpHead = fpUBits;
        fpLBits = limbAlign(fpPBits + fpHead);
        fpDShift = fpPrime - fpLambda - fpLambda / 2;
        fpEBits = limbAlign(2 * fpNorm) - fpDShift;

        blockUBits = limbAlign(fpGapPub / 4 + fpLambda / 2);
        lgOuterIts = blockUBits / 8;
        gramTotBits = limbAlign(Math.max(fpGapPub + fpLambda, 0));
        gramWorkBits = gramTotBits + 32;

        ctLllTours = log2(fpGapPub) + 4;

        quatHnfBits = fpNorm + 2;
        quatAinvBits = fpUBits + 32;
        quatAinvOutBits = quatAinvBits;
        quatBasisBits = limbAlign(quatHnfBits + quatAinvOutBits + 2);
        quatGramBits = fpEBits + 40;
        quatGramShift = fpDShift;
        quatGramOutBits = quatGramBits + quatGramShift;

        this.quatSqrtPBits = quatSqrtPBits;

        // lll_config.h's static asserts
        check(((long)(61 - 2) << FP_NR_ROUNDS) + 2 >= fpPBits + 4, "FP_NR_ROUNDS too small");
        check(gramWorkBits <= ibzMaxBits, "bsum must fit a single ibz_t");
        check(fpGapPub > 0, "(2N)^2 must exceed p");
        check(fpLBits >= fpPBits + fpHead, "FP_L_BITS under-sized");
        check(fpEBits + fpDShift >= 2 * fpNorm, "D must hold (2N)^2");
        check(gramTotBits >= fpGapPub + fpLambda, "GRAM_TOT_BITS: precision");
        check(blockUBits > fpGapPub / 4 + 1, "BLOCK_U_BITS below the proven worst-case |U|");
        check(ibzMaxBits >= fpEBits + blockUBits, "IBZ_MAX_BITS must cover fp_update_block's operands");
        check(ibzMaxBits >= fpLBits + blockUBits, "IBZ_MAX_BITS must cover fp_update_block's L-domain operands");
        check(ibzMaxBits >= quatHnfBits + quatAinvOutBits, "IBZ_MAX_BITS must cover hnf->basis * Ainv_out");
        check(ibzMaxBits >= quatBasisBits, "QUAT_BASIS_BITS must fit one ibz_t");
        check(ibzMaxBits >= quatGramBits, "QUAT_GRAM_BITS must fit one ibz_t");
        check(ibzMaxBits >= quatGramOutBits, "QUAT_GRAM_OUT_BITS must fit one ibz_t");
        check(dim2iOuterIts(quatSqrtPBits + 1) >= 1, "DIM2I_OUTER_ITS must be positive");
    }

    /**
     * {@code lg_outer_its_for_round}: outer passes of block-reduction round {@code round}, a function of the index
     * alone.
     */
    int lgOuterItsForRound(int round)
    {
        int shift = (round > 1 ? round - 1 : 0) / LG_OUTER_HALVE_ROUNDS;
        int its = lgOuterIts >> (shift > 24 ? 24 : shift);
        return its > LG_OUTER_MIN ? its : LG_OUTER_MIN;
    }

    /** {@code DIM2_OUTER_ITS(in)}. */
    static int dim2OuterIts(int in)
    {
        return in / (DIM2_THRESHOLD - 1) + 1;
    }

    /** {@code DIM2_VAL_BITS(in)}. */
    static int dim2ValBits(int in)
    {
        return in + 1;
    }

    /** {@code DIM2_WORK_BITS(in)}. */
    static int dim2WorkBits(int in)
    {
        return dim2ValBits(in) + 32;
    }

    /** {@code DIM2_SHIFT_MAX(in)}. */
    static int dim2ShiftMax(int in)
    {
        return Math.max(dim2ValBits(in) - DIM2_THRESHOLD, 0);
    }

    /** {@code DIM2I_REQ_DROP(in)}. */
    int dim2iReqDrop(int in)
    {
        return (Math.max(in - quatSqrtPBits, 0) + 1) / 2 + 1;
    }

    /** {@code DIM2I_OUTER_ITS(in)}. */
    int dim2iOuterIts(int in)
    {
        return (dim2iReqDrop(in) + DIM2I_THRESHOLD - 2) / (DIM2I_THRESHOLD - 1) + 4;
    }

    /** {@code DIM2I_SHIFT_MAX(in)}. */
    static int dim2iShiftMax(int in)
    {
        return Math.max(dim2ValBits(in) - DIM2I_THRESHOLD, 0);
    }

    /** {@code DIM2I_HERM_BITS(in)}. */
    int dim2iHermBits(int in)
    {
        return 2 * dim2ValBits(in) + fpPrime + 3;
    }

    /** {@code LIMB_ALIGN(bits)}: bits rounded up to a whole 64-bit limb. */
    static int limbAlign(int bits)
    {
        return ((bits + LIMB_BITS - 1) / LIMB_BITS) * LIMB_BITS;
    }

    /** {@code LOG2(x)}: floor(log2(x)) for x > 0. */
    static int log2(int x)
    {
        int r = -1;
        while (x != 0)
        {
            x >>>= 1;
            r++;
        }
        return r;
    }

    private static void check(boolean condition, String message)
    {
        if (!condition)
        {
            throw new IllegalStateException(message);
        }
    }
}
