package org.bouncycastle.pqc.crypto.sqisign;

/**
 * The reduction of the 4-dimensional lattices the response is sampled from: port of
 * {@code src/quaternion/ref/lvlx/lll/lll_dim4.c} and {@code lll/lll_lg2.c}.
 * <p>
 * The input is the inert-HNF basis of a product of two O0-ideals. Its dual has a closed-form LDL decomposition, which
 * is reduced in fixed point (scale 2^{@code FP_P_BITS}) by {@code CT_LLL_TOURS} odd-even tours of BKZ-2 over the three
 * adjacent pairs, each pair reduced by a Lehmer-style Lagrange-Gauss on its 2x2 Gram matrix; then an exact Minkowski
 * selection sorts 27 candidate vectors by norm (a bitonic network, ties included) and keeps the first four independent
 * ones. The result, the transform and the approximate dual Gram diagonal fix the box the response is sampled from,
 * so all of this is ported operation by operation, every truncation to a bound included.
 * </p>
 * <p>
 * As in C the reduction runs in constant time: the integers are {@link IbzCt} cells under {@link MpCt}, whose sizes
 * are fixed by public bounds; shifts and window offsets derived from secret bit sizes go through the masked shifts and
 * extraction of {@link MpCt}; the decisions on secret words in the Lagrange-Gauss kernel, the compare-exchanges of the
 * sorting network, the selection of independent candidates and the sign canonicalisation are masks, not branches.
 * The entry point converts from and to {@link Ibz}, which is not constant time: the conversion takes time that
 * depends on the size of the values.
 * </p>
 */
final class LllDim4
{
    /** lll_lg2.c's {@code THRESHOLD_PARAM} and {@code EXTRACT_W_PARAM}. */
    private static final int THRESHOLD_PARAM = 29;
    private static final int EXTRACT_W_PARAM = 2 * THRESHOLD_PARAM + 3;

    private static final int MK_N_TOTAL = 32;

    /** {@code MK_T_SUB}: one representative of each +-pair of the 26 non-zero points of {-1, 0, 1}^3. */
    private static final int[][] MK_T_SUB = {
        { 0, 0, 1 }, { 0, 1, -1 }, { 0, 1, 0 }, { 0, 1, 1 }, { 1, -1, -1 }, { 1, -1, 0 }, { 1, -1, 1 },
        { 1, 0, -1 }, { 1, 0, 0 }, { 1, 0, 1 }, { 1, 1, -1 }, { 1, 1, 0 }, { 1, 1, 1 } };

    /** {@code QUAT_SIGMA}: the pair swap applied to the output transform. */
    private static final int[] QUAT_SIGMA = { 2, 3, 0, 1 };

    private final MpCt ct;
    private final LllConfig cfg;
    /** {@code ibz_const_zero}. */
    private final IbzCt zero;

    private final int lgLdlWbits;
    private final int lgExtraShiftMax;
    private final int mkWork;
    private final int mkNormBits;
    private final int mkKeyBits;
    private final int mkT0Bits;
    private final int mkAtotalBits;

    LllDim4(int maxBits, LllConfig cfg)
    {
        this.ct = new MpCt(maxBits);
        this.cfg = cfg;
        this.zero = this.ct.newIbz();
        this.lgLdlWbits = cfg.fpEBits + 16;
        this.lgExtraShiftMax = (cfg.gramTotBits - THRESHOLD_PARAM + 2) / 2;
        this.mkWork = cfg.fpLBits;
        this.mkNormBits = cfg.quatGramBits;
        this.mkKeyBits = mkNormBits;
        this.mkT0Bits = cfg.fpLBits - cfg.fpPBits + 16;
        this.mkAtotalBits = cfg.quatAinvBits;
    }

    /** {@code fp_ldl_t}: the dual LDL state, D raw, L at scale 2^P, Ainv the exact inverse transform. */
    private static final class Ldl
    {
        final IbzCt[] D;
        final IbzCt[][] L;
        final IbzCt[][] Ainv;

        Ldl(MpCt ct)
        {
            D = ct.vec(4);
            L = ct.mat(4, 4);
            Ainv = ct.mat(4, 4);
        }
    }

    /**
     * {@code quat_lll_gram2_t}, without the scale exponent e, which nothing reads: the binary form [[a, b], [b, c]].
     */
    private static final class Gram2
    {
        final IbzCt a, b, c;

        Gram2(MpCt ct)
        {
            a = ct.newIbz();
            b = ct.newIbz();
            c = ct.newIbz();
        }
    }

    // ---- machine-word helpers ------------------------------------------------------------------------------------

    /** 1 if x == 0, else 0. */
    private static long isZero(long x)
    {
        return MpCt.nonZero64(x) ^ 1;
    }

    // ---- lll_lg2.c: the block Gram matrix -------------------------------------------------------------------------

    /**
     * {@code quat_lll_materialise_block}: (a, b, c) = (D_k, mu D_k, D_{k+1} + mu^2 D_k), shifted right by the e that
     * makes them fit {@code GRAM_TOT_BITS}.
     */
    private void materialiseBlock(Gram2 out, IbzCt Dk, IbzCt Dkp1, IbzCt mu, int P)
    {
        IbzCt bFull = ct.newIbz();
        ct.ctHighmulP(bFull, mu, Dk, P, lgLdlWbits);

        IbzCt muBfull = ct.newIbz(), cFull = ct.newIbz();
        ct.ctHighmulP(muBfull, mu, bFull, P, lgLdlWbits);
        ct.addAndSetBound(cFull, Dkp1, muBfull, lgLdlWbits);

        IbzCt sumAc = ct.newIbz();
        ct.addAndSetBound(sumAc, Dk, cFull, lgLdlWbits + 1);
        int bs = MpCt.bitsizeCt(sumAc);
        int e = MpCt.max0(bs - (cfg.gramTotBits - 1));

        int maxE = lgLdlWbits + 1;
        ct.ctShift(out.a, Dk, -e, maxE, cfg.gramTotBits);
        ct.ctShift(out.b, bFull, -e, maxE, cfg.gramTotBits);
        ct.ctShift(out.c, cFull, -e, maxE, cfg.gramTotBits);
    }

    /** {@code fast_log2_ratio}: k with |a/b - 2^k| roughly minimal. */
    private static int fastLog2Ratio(long a, long b, int clzB)
    {
        int clzA = MpCt.clz64(a | 1);
        long normA = (a << clzA) >>> 2;
        long normB = (b << clzB) >>> 2;
        long threeB = 3 * normB;
        int inc = (int)(1 - MpCt.ltU64(normA << 1, threeB));
        int dec = (int)MpCt.ltU64(normA << 2, threeB);
        return (clzB - clzA) + inc - dec;
    }

    /** {@code partial_gram_msb}: Lagrange-Gauss steps on the leading words of [[a, b], [b, c]], into M. */
    private static void partialGramMsb(long a, long b, long c, int[] M, long swap)
    {
        int u00 = 1, u01 = 0, u10 = 0, u11 = 1;
        long valid = -1L;
        long globalSwap = MpCt.mask64(swap);
        for (int i = 0; i < THRESHOLD_PARAM / 2 + 2; i++)
        {
            // 1. either is zero
            valid &= ~MpCt.mask64(isZero(a) | isZero(c));

            // 2. b >= 0
            int negate = (int)((b >> 63) & valid);
            long bAbs = MpCt.abs64(b);
            b = bAbs;
            u00 = (u00 ^ negate) - negate;
            u10 = (u10 ^ negate) - negate;

            // 2. a <= c
            long swapMask = -MpCt.ltU64(c, a) & valid;
            valid &= ~swapMask | globalSwap;
            long actualSwap = swapMask & globalSwap;
            long t = (a ^ c) & actualSwap;
            a ^= t;
            c ^= t;
            int am = (int)actualSwap;
            int ti = (u00 ^ u01) & am;
            u00 ^= ti;
            u01 ^= ti;
            ti = (u10 ^ u11) & am;
            u10 ^= ti;
            u11 ^= ti;

            // 3. global stopping condition (2 |b| <= a)
            valid &= -MpCt.ltU64(a, 2 * bAbs);

            // 4. local stopping condition
            int clzA = MpCt.clz64(a | 1);
            int clzC = MpCt.clz64(c | 1);
            int lim = 64 - EXTRACT_W_PARAM + THRESHOLD_PARAM;
            valid &= ~MpCt.mask64((1 - MpCt.ltI32(clzA, lim)) | (1 - MpCt.ltI32(clzC, lim)));

            // 5. shift
            int k = fastLog2Ratio(bAbs, a, clzA);
            k = MpCt.max32(0, k);

            // 6. update
            c -= ((bAbs << (k + 1)) - (a << (2 * k))) & valid;
            b -= (a << k) & valid;
            u01 -= (u00 << k) & (int)valid;
            u11 -= (u10 << k) & (int)valid;
        }
        M[0] = u00;
        M[1] = u01;
        M[2] = u10;
        M[3] = u11;
    }

    /** {@code apply_matrix_2x2_shift}: the form under the transform M, with the extra shift on the off terms. */
    private void applyMatrix2x2Shift(IbzCt a, IbzCt b, IbzCt c, int[] M, int extraShift, int wbits)
    {
        int m00 = M[0], m01 = M[1], m10 = M[2], m11 = M[3];

        int ca0 = m00 * m00;
        int ca1 = 2 * m00 * m10;
        int ca2 = m10 * m10;

        int cb0 = m00 * m01;
        int cb1 = m00 * m11 + m01 * m10;
        int cb2 = m10 * m11;

        int cc0 = m01 * m01;
        int cc1 = 2 * m01 * m11;
        int cc2 = m11 * m11;

        IbzCt na = ct.newIbz(), nb = ct.newIbz(), nc = ct.newIbz(), t = ct.newIbz();
        ct.mulByIntAndSetBound(na, a, ca0, wbits);
        ct.mulByIntAndSetBound(t, b, ca1, wbits);
        ct.addAndSetBound(na, na, t, wbits);
        ct.mulByIntAndSetBound(t, c, ca2, wbits);
        ct.addAndSetBound(na, na, t, wbits);

        IbzCt aShifted = ct.newIbz();
        ct.ctShl(aShifted, a, extraShift, lgExtraShiftMax, wbits);
        IbzCt bShifted = ct.newIbz();
        ct.ctShl(bShifted, b, extraShift, lgExtraShiftMax, wbits);

        ct.mulByIntAndSetBound(nb, aShifted, cb0, wbits);
        ct.mulByIntAndSetBound(t, b, cb1, wbits);
        ct.addAndSetBound(nb, nb, t, wbits);
        ct.mulByIntAndSetBound(t, c, cb2, wbits);
        ct.addAndSetBound(nb, nb, t, wbits);

        ct.ctShl(aShifted, a, 2 * extraShift, 2 * lgExtraShiftMax, wbits);
        ct.mulByIntAndSetBound(nc, aShifted, cc0, wbits);
        ct.mulByIntAndSetBound(t, bShifted, cc1, wbits);
        ct.addAndSetBound(nc, nc, t, wbits);
        ct.mulByIntAndSetBound(t, c, cc2, wbits);
        ct.addAndSetBound(nc, nc, t, wbits);

        MpCt.copy(a, na);
        MpCt.copy(b, nb);
        MpCt.copy(c, nc);
    }

    /** {@code apply_matrix_to_U_shift}: U = U * M, with the extra shift on the second column. */
    private void applyMatrixToUShift(IbzCt[][] U, int[] M, int extraShift)
    {
        int ub = cfg.fpUBits;
        IbzCt nu00 = ct.newIbz(), nu10 = ct.newIbz(), nu01 = ct.newIbz(), nu11 = ct.newIbz(), t = ct.newIbz();
        ct.mulByIntAndSetBound(nu00, U[0][0], M[0], ub);
        ct.mulByIntAndSetBound(t, U[0][1], M[2], ub);
        ct.addAndSetBound(nu00, nu00, t, ub);

        ct.mulByIntAndSetBound(nu10, U[1][0], M[0], ub);
        ct.mulByIntAndSetBound(t, U[1][1], M[2], ub);
        ct.addAndSetBound(nu10, nu10, t, ub);

        IbzCt uShifted = ct.newIbz();
        ct.ctShl(uShifted, U[0][0], extraShift, lgExtraShiftMax, ub);
        ct.mulByIntAndSetBound(nu01, uShifted, M[1], ub);
        ct.mulByIntAndSetBound(t, U[0][1], M[3], ub);
        ct.addAndSetBound(nu01, nu01, t, ub);

        ct.ctShl(uShifted, U[1][0], extraShift, lgExtraShiftMax, ub);
        ct.mulByIntAndSetBound(nu11, uShifted, M[1], ub);
        ct.mulByIntAndSetBound(t, U[1][1], M[3], ub);
        ct.addAndSetBound(nu11, nu11, t, ub);

        MpCt.copy(U[0][0], nu00);
        MpCt.copy(U[1][0], nu10);
        MpCt.copy(U[0][1], nu01);
        MpCt.copy(U[1][1], nu11);
    }

    /** {@code quat_lll_gram_lehmer}: Lagrange-Gauss reduce the form g in place, U the transform (column convention). */
    private void gramLehmer(Gram2 g, IbzCt[][] U, int outerIters)
    {
        int[] M = new int[4];

        ct.set(U[0][0], 1, 2);
        ct.set(U[0][1], 0, 2);
        ct.set(U[1][0], 0, 2);
        ct.set(U[1][1], 1, 2);
        ct.setBoundCt(U[0][0], cfg.fpUBits);
        ct.setBoundCt(U[0][1], cfg.fpUBits);
        ct.setBoundCt(U[1][0], cfg.fpUBits);
        ct.setBoundCt(U[1][1], cfg.fpUBits);

        ct.setBoundCt(g.a, cfg.gramWorkBits);
        ct.setBoundCt(g.b, cfg.gramWorkBits);
        ct.setBoundCt(g.c, cfg.gramWorkBits);

        for (int i = 0; i < outerIters; i++)
        {
            // 1. swap if c < a
            IbzCt diff = ct.newIbz();
            ct.sub(diff, g.c, g.a);
            long borrow = ~MpCt.isPositive(diff);
            ct.cswap(g.a, g.c, borrow);
            ct.cswap(U[0][0], U[0][1], borrow);
            ct.cswap(U[1][0], U[1][1], borrow);

            // 2. shifts
            int bitsA = MpCt.bitsizeCt(g.a);
            int bitsC = MpCt.bitsizeCt(g.c);
            int rho = bitsC - bitsA;
            int largeDiff = 1 - MpCt.ltI32(rho, THRESHOLD_PARAM);
            int bitsFromC = MpCt.max32(bitsC - EXTRACT_W_PARAM, 0);
            int extraShift = MpCt.select32(largeDiff, (rho - THRESHOLD_PARAM + 2) >> 1, 0);
            int bitsFromA = MpCt.select32(largeDiff, bitsFromC - 2 * extraShift, bitsFromC);
            int bitsFromB = MpCt.select32(largeDiff, bitsFromC - extraShift, bitsFromC);

            // 3. leading words
            long pa = MpCt.extractU64(g.a, bitsFromA);
            long pb = MpCt.extractI64(g.b, bitsFromB);
            long pc = MpCt.extractU64(g.c, bitsFromC);

            // 5. reduction on the leading words
            partialGramMsb(pa, pb, pc, M, 1 - largeDiff);

            // 6. apply
            applyMatrix2x2Shift(g.a, g.b, g.c, M, extraShift, cfg.gramWorkBits);
            applyMatrixToUShift(U, M, extraShift);
        }

        ct.setBoundCt(U[0][0], cfg.fpUBits);
        ct.setBoundCt(U[0][1], cfg.fpUBits);
        ct.setBoundCt(U[1][0], cfg.fpUBits);
        ct.setBoundCt(U[1][1], cfg.fpUBits);
    }

    // ---- lll_dim4.c part 1: the LDL state -------------------------------------------------------------------------

    /** {@code set_neg_ratio}: out = -X / (2N) at scale 2^P, through the reciprocal R of 2N. */
    private void setNegRatio(IbzCt out, IbzCt X, IbzCt R, int s2N, int maxShift)
    {
        IbzCt ratio = ct.newIbz(), neg = ct.newIbz();
        ct.ctHighmulS(ratio, X, R, -s2N, maxShift, cfg.fpEBits);
        MpCt.neg(neg, ratio);
        ct.setBoundCt(neg, cfg.fpEBits);
        MpCt.copy(out, neg);
    }

    /** {@code fp_ldl_init_dual}: the closed-form dual LDL of the HNF (2N, B, C, Dq, E, p), size-reduced. */
    private void ldlInitDual(Ldl st, IbzCt twoN, IbzCt B, IbzCt C, IbzCt Dq, IbzCt E, IbzCt p, int P)
    {
        for (int i = 0; i < 4; i++)
        {
            for (int j = 0; j < 4; j++)
            {
                ct.set(st.L[i][j], 0, 2);
                ct.setBoundCt(st.L[i][j], cfg.fpLBits);
            }
        }
        for (int i = 0; i < 4; i++)
        {
            ct.set(st.L[i][i], 1, 2);
            ct.mul2exp(st.L[i][i], st.L[i][i], P);
            ct.setBoundCt(st.L[i][i], cfg.fpLBits);
        }

        IbzCt twoNSq = ct.newIbz();
        ct.mul(twoNSq, twoN, twoN);
        ct.ctShift(twoNSq, twoNSq, -cfg.fpDShift, cfg.fpDShift, cfg.fpEBits);
        MpCt.copy(st.D[0], twoNSq);
        MpCt.copy(st.D[1], twoNSq);
        IbzCt pLocal = ct.newIbz();
        MpCt.copy(pLocal, p);
        ct.ctShift(pLocal, pLocal, -cfg.fpDShift, cfg.fpDShift, cfg.fpEBits);
        MpCt.copy(st.D[2], pLocal);
        MpCt.copy(st.D[3], pLocal);

        IbzCt R = ct.newIbz();
        int s2N = ct.ctFpRecip(R, twoN, P, LllConfig.FP_NR_ROUNDS);
        int maxShift = twoN.bitlen;
        setNegRatio(st.L[2][0], E, R, s2N, maxShift);
        setNegRatio(st.L[2][1], Dq, R, s2N, maxShift);
        setNegRatio(st.L[3][0], C, R, s2N, maxShift);
        setNegRatio(st.L[3][1], B, R, s2N, maxShift);

        for (int i = 0; i < 4; i++)
        {
            for (int j = 0; j < 4; j++)
            {
                ct.set(st.Ainv[i][j], (i == j) ? 1 : 0, 2);
                ct.setBoundCt(st.Ainv[i][j], cfg.fpUBits);
            }
        }

        sizeReduceFrom(st, 0, P);
    }

    /** {@code fp_update_block}: apply the 2x2 transform U to the block (k, k + 1), updating D, L and Ainv. */
    private void updateBlock(Ldl st, int k, IbzCt[][] U, int P)
    {
        int kp1 = k + 1;
        int lb = cfg.fpLBits, eb = cfg.fpEBits, ub = cfg.fpUBits, bub = cfg.blockUBits;

        IbzCt muOld = ct.newIbz();
        MpCt.copy(muOld, st.L[kp1][k]);
        ct.setBoundCt(muOld, lb);

        IbzCt u00 = ct.newIbz(), u01 = ct.newIbz(), u10 = ct.newIbz(), u11 = ct.newIbz();
        MpCt.copy(u00, U[0][0]);
        ct.setBoundCt(u00, bub);
        MpCt.copy(u01, U[0][1]);
        ct.setBoundCt(u01, bub);
        MpCt.copy(u10, U[1][0]);
        ct.setBoundCt(u10, bub);
        MpCt.copy(u11, U[1][1]);
        ct.setBoundCt(u11, bub);

        IbzCt t1 = ct.newIbz(), t2 = ct.newIbz(), det = ct.newIbz();
        ct.mul(t1, u00, u11);
        ct.setBoundCt(t1, 2 * bub);
        ct.mul(t2, u01, u10);
        ct.setBoundCt(t2, 2 * bub);
        ct.sub(det, t1, t2);
        ct.setBoundCt(det, 32);
        long negateDet = MpCt.ctLtMask(det, zero); // det == -1

        // STEP 1: the local 2x2 Gram matrix
        IbzCt s0 = ct.newIbz(), m0 = ct.newIbz(), eta0 = ct.newIbz();
        ct.mul2exp(s0, u00, P);
        ct.mul(m0, muOld, u10);
        ct.add(eta0, s0, m0);
        ct.setBoundCt(eta0, P + 2);

        IbzCt s1 = ct.newIbz(), m1 = ct.newIbz(), eta1 = ct.newIbz();
        ct.mul2exp(s1, u01, P);
        ct.setBoundCt(s1, lb);
        ct.mul(m1, muOld, u11);
        ct.add(eta1, s1, m1);
        ct.setBoundCt(m1, lb);
        ct.setBoundCt(eta1, lb);

        IbzCt eta0Sq = ct.newIbz();
        ct.ctHighmulP(eta0Sq, eta0, eta0, P, P + 2);

        IbzCt g00 = ct.newIbz(), g01 = ct.newIbz();
        {
            IbzCt term1 = ct.newIbz(), term2 = ct.newIbz();
            ct.ctHighmulP(term1, eta0Sq, st.D[k], P, eb);
            ct.mul(term2, st.D[kp1], u10);
            ct.setBoundCt(term2, eb);
            ct.mul(term2, term2, u10);
            ct.setBoundCt(term2, eb);
            ct.add(g00, term1, term2);
            ct.setBoundCt(g00, eb);
        }
        {
            IbzCt eta0Eta1 = ct.newIbz(), term1 = ct.newIbz(), term2 = ct.newIbz();
            ct.ctHighmulP(eta0Eta1, eta0, eta1, P, eb);
            ct.ctHighmulP(term1, eta0Eta1, st.D[k], P, eb);
            ct.mul(term2, st.D[kp1], u10);
            ct.setBoundCt(term2, eb);
            ct.mul(term2, term2, u11);
            ct.setBoundCt(term2, eb);
            ct.add(g01, term1, term2);
            ct.setBoundCt(g01, eb);
        }

        // STEP 2: diagonal norms and the block coefficient
        IbzCt invG00 = ct.newIbz();
        int sG00 = ct.ctFpRecip(invG00, g00, P, LllConfig.FP_NR_ROUNDS);

        IbzCt newMu = ct.newIbz();
        ct.ctHighmulS(newMu, g01, invG00, -sG00, lb, lb);

        IbzCt tempInv = ct.newIbz();
        ct.ctHighmulS(tempInv, st.D[k + 1], invG00, -sG00, eb, eb);
        ct.ctHighmulP(st.D[kp1], tempInv, st.D[k], P, eb);

        MpCt.copy(st.D[k], g00);
        ct.setBoundCt(st.D[k], eb);
        MpCt.copy(st.L[kp1][k], newMu);
        ct.setBoundCt(st.L[kp1][k], lb);

        // STEP 3: left tail (j < k)
        for (int j = 0; j < k; j++)
        {
            IbzCt a1 = ct.newIbz(), a2 = ct.newIbz(), newLk = ct.newIbz();
            ct.mul(a1, st.L[k][j], u00);
            ct.setBoundCt(a1, lb);
            ct.mul(a2, st.L[kp1][j], u10);
            ct.setBoundCt(a2, lb);
            ct.add(newLk, a1, a2);
            ct.setBoundCt(newLk, lb);

            IbzCt b1 = ct.newIbz(), b2 = ct.newIbz(), newLkp1 = ct.newIbz();
            ct.mul(b1, st.L[k][j], u01);
            ct.setBoundCt(b1, lb);
            ct.mul(b2, st.L[kp1][j], u11);
            ct.setBoundCt(b2, lb);
            ct.add(newLkp1, b1, b2);
            ct.setBoundCt(newLkp1, lb);

            MpCt.copy(st.L[k][j], newLk);
            ct.setBoundCt(st.L[k][j], lb);
            MpCt.copy(st.L[kp1][j], newLkp1);
            ct.setBoundCt(st.L[kp1][j], lb);
        }

        // STEP 4: right tail (i > k + 1), with the old mu
        for (int i = kp1 + 1; i < 4; i++)
        {
            IbzCt oldLik = ct.newIbz(), oldLikp1 = ct.newIbz();
            MpCt.copy(oldLik, st.L[i][k]);
            MpCt.copy(oldLikp1, st.L[i][kp1]);

            IbzCt mIkp1 = ct.newIbz();
            ct.ctHighmulP(mIkp1, muOld, oldLikp1, P, lb);

            IbzCt e0a = ct.newIbz(), e0b = ct.newIbz(), eta0L = ct.newIbz();
            ct.mul(e0a, oldLikp1, u00);
            ct.setBoundCt(e0a, lb);
            ct.mul(e0b, mIkp1, u10);
            ct.setBoundCt(e0b, lb);
            ct.add(eta0L, e0a, e0b);
            ct.setBoundCt(eta0L, lb);

            IbzCt e1a = ct.newIbz(), e1b = ct.newIbz(), eta1L = ct.newIbz();
            ct.mul(e1a, oldLikp1, u01);
            ct.setBoundCt(e1a, lb);
            ct.mul(e1b, mIkp1, u11);
            ct.setBoundCt(e1b, lb);
            ct.add(eta1L, e1a, e1b);
            ct.setBoundCt(eta1L, lb);

            IbzCt u10Lik = ct.newIbz(), termKp1 = ct.newIbz();
            ct.mul(u10Lik, oldLik, u10);
            ct.setBoundCt(u10Lik, lb);
            ct.sub(termKp1, eta0L, u10Lik);
            ct.setBoundCt(termKp1, lb);

            IbzCt newLikp1 = ct.newIbz();
            MpCt.cneg(newLikp1, termKp1, negateDet);

            IbzCt u11Lik = ct.newIbz(), termK = ct.newIbz();
            ct.mul(u11Lik, oldLik, u11);
            ct.setBoundCt(u11Lik, lb);
            ct.sub(termK, u11Lik, eta1L);
            ct.setBoundCt(termK, lb);

            IbzCt T0 = ct.newIbz();
            MpCt.cneg(T0, termK, negateDet);

            IbzCt hm = ct.newIbz(), newLik = ct.newIbz();
            ct.ctHighmulP(hm, newMu, newLikp1, P, lb);
            ct.add(newLik, T0, hm);
            ct.setBoundCt(newLik, lb);

            MpCt.copy(st.L[i][k], newLik);
            ct.setBoundCt(st.L[i][k], lb);
            MpCt.copy(st.L[i][kp1], newLikp1);
            ct.setBoundCt(st.L[i][kp1], lb);
        }

        // Ainv columns k, k + 1
        for (int r = 0; r < 4; r++)
        {
            IbzCt x = ct.newIbz(), y = ct.newIbz();
            MpCt.copy(x, st.Ainv[r][k]);
            MpCt.copy(y, st.Ainv[r][kp1]);

            IbzCt p1 = ct.newIbz(), p2 = ct.newIbz(), newk = ct.newIbz();
            ct.mul(p1, u11, x);
            ct.setBoundCt(p1, ub + bub);
            ct.mul(p2, u01, y);
            ct.sub(newk, p1, p2);
            ct.setBoundCt(newk, ub);
            MpCt.cneg(newk, newk, negateDet);

            IbzCt p3 = ct.newIbz(), p4 = ct.newIbz(), newkp1 = ct.newIbz();
            ct.mul(p3, u10, x);
            ct.mul(p4, u00, y);
            ct.sub(newkp1, p4, p3);
            ct.setBoundCt(newkp1, ub);
            MpCt.cneg(newkp1, newkp1, negateDet);

            MpCt.copy(st.Ainv[r][k], newk);
            ct.setBoundCt(st.Ainv[r][k], ub);
            MpCt.copy(st.Ainv[r][kp1], newkp1);
            ct.setBoundCt(st.Ainv[r][kp1], ub);
        }
    }

    /** {@code fp_size_reduce_from}: |L[r][j]| &lt;= 2^(P-1) for rows r &gt;= k, mirrored on the columns of Ainv. */
    private void sizeReduceFrom(Ldl st, int k, int P)
    {
        int lb = cfg.fpLBits;
        for (int r = k; r < 4; r++)
        {
            for (int j = r - 1; j >= 0; j--)
            {
                IbzCt q = ct.newIbz();
                ct.ctRoundShiftLimb(q, st.L[r][j], P, cfg.fpHead);

                for (int m = 0; m < j; m++)
                {
                    IbzCt prod = ct.newIbz(), newv = ct.newIbz();
                    ct.setBoundCt(st.L[j][m], cfg.fpPBits);
                    ct.mul(prod, st.L[j][m], q);
                    ct.setBoundCt(prod, lb);
                    ct.sub(newv, st.L[r][m], prod);
                    ct.setBoundCt(newv, lb);
                    MpCt.copy(st.L[r][m], newv);
                }
                {
                    IbzCt prod = ct.newIbz(), newv = ct.newIbz();
                    ct.mul2exp(prod, q, P);
                    ct.setBoundCt(prod, lb);
                    ct.sub(newv, st.L[r][j], prod);
                    ct.setBoundCt(newv, lb);
                    MpCt.copy(st.L[r][j], newv);
                }

                for (int i = 0; i < 4; i++)
                {
                    IbzCt prod = ct.newIbz(), newv = ct.newIbz();
                    ct.mul(prod, st.Ainv[i][r], q);
                    ct.setBoundCt(prod, cfg.fpUBits + cfg.fpHead);
                    ct.add(newv, st.Ainv[i][j], prod);
                    ct.setBoundCt(newv, cfg.fpUBits);
                    MpCt.copy(st.Ainv[i][j], newv);
                }
            }
        }
    }

    // ---- lll_dim4.c part 2: the LLL tours -------------------------------------------------------------------------

    /** {@code ct_reduce_block}. */
    private void reduceBlock(Ldl st, int k, int P, int round)
    {
        Gram2 g = new Gram2(ct);
        materialiseBlock(g, st.D[k], st.D[k + 1], st.L[k + 1][k], P);

        IbzCt[][] U = ct.mat(2, 2);
        gramLehmer(g, U, cfg.lgOuterItsForRound(round));

        updateBlock(st, k, U, P);
        sizeReduceFrom(st, k, P);
    }

    /** {@code ct_lll_tour4}: CT_LLL_TOURS tours over the blocks 1, 0, 2. */
    private void lllTour4(Ldl st, int P)
    {
        for (int t = 0; t < cfg.ctLllTours; t++)
        {
            reduceBlock(st, 1, P, 3 * t);
            reduceBlock(st, 0, P, 3 * t + 1);
            reduceBlock(st, 2, P, 3 * t + 2);
        }
    }

    // ---- lll_dim4.c part 3: the Minkowski selection -----------------------------------------------------------------

    /** {@code ct_mk_build_gram}: G[i][j] = sum_k D_k L[i][k] L[j][k], lower triangle. */
    private void mkBuildGram(IbzCt[][] G, Ldl st, int P)
    {
        IbzCt[][] DL = ct.mat(4, 4);
        for (int i = 0; i < 4; i++)
        {
            for (int k = 0; k < i; k++)
            {
                ct.ctHighmulP(DL[k][i], st.D[k], st.L[i][k], P, mkNormBits);
            }
            MpCt.copy(DL[i][i], st.D[i]);
            ct.setBoundCt(DL[i][i], mkNormBits);
        }

        for (int i = 0; i < 4; i++)
        {
            for (int j = 0; j <= i; j++)
            {
                IbzCt acc = ct.newIbz();
                MpCt.copy(acc, DL[j][i]);
                ct.setBoundCt(acc, mkNormBits);
                for (int k = 0; k < j; k++)
                {
                    IbzCt p = ct.newIbz();
                    ct.ctHighmulP(p, DL[k][i], st.L[j][k], P, mkNormBits);
                    ct.add(acc, acc, p);
                    ct.setBoundCt(acc, mkNormBits);
                }
                MpCt.copy(G[i][j], acc);
            }
        }
    }

    /** {@code ct_mk_eval_norm}: t^T G t from the lower triangle. */
    private void mkEvalNorm(IbzCt norm, IbzCt[][] G, int[] t)
    {
        IbzCt total = ct.newIbz();
        ct.set(total, 0, 2);
        ct.setBoundCt(total, mkNormBits);
        for (int i = 0; i < 4; i++)
        {
            for (int j = 0; j <= i; j++)
            {
                IbzCt term = ct.newIbz();
                int coeff = t[i] * t[j] * ((i == j) ? 1 : 2);
                ct.mulByIntAndSetBound(term, G[i][j], coeff, mkNormBits);
                ct.add(total, total, term);
                ct.setBoundCt(total, mkNormBits);
            }
        }
        MpCt.copy(norm, total);
    }

    /** {@code ct_mk_eval_inner}: t^T G u from the lower triangle. */
    private void mkEvalInner(IbzCt ip, IbzCt[][] G, int[] t, int[] u)
    {
        IbzCt total = ct.newIbz();
        ct.set(total, 0, 2);
        ct.setBoundCt(total, mkNormBits);
        for (int i = 0; i < 4; i++)
        {
            for (int j = 0; j <= i; j++)
            {
                IbzCt term = ct.newIbz();
                int coeff = (i == j) ? t[i] * u[i] : t[i] * u[j] + t[j] * u[i];
                ct.mulByIntAndSetBound(term, G[i][j], coeff, mkNormBits);
                ct.add(total, total, term);
                ct.setBoundCt(total, mkNormBits);
            }
        }
        MpCt.copy(ip, total);
    }

    /** {@code ct_mk_t0_floor}: floor(-(t1 L[1][0] + t2 L[2][0] + t3 L[3][0]) / 2^P). */
    private int mkT0Floor(Ldl st, int[] t123, int P)
    {
        IbzCt shift = ct.newIbz();
        ct.set(shift, 0, 2);
        ct.setBoundCt(shift, mkWork);
        for (int j = 1; j <= 3; j++)
        {
            IbzCt term = ct.newIbz();
            ct.mulByIntAndSetBound(term, st.L[j][0], t123[j - 1], mkWork);
            ct.add(shift, shift, term);
            ct.setBoundCt(shift, mkWork);
        }
        IbzCt negShift = ct.newIbz(), t0f = ct.newIbz();
        MpCt.neg(negShift, shift);
        ct.setBoundCt(negShift, mkWork);
        ct.ctShift(t0f, negShift, -P, mkWork, mkT0Bits);
        return MpCt.get(t0f);
    }

    /** {@code gen_candidates}: the 27 candidates (b_1 and floor/ceil size-reductions) plus 5 sentinels. */
    private void genCandidates(IbzCt[] key, int[][] tv, IbzCt[][] G, Ldl st, int P)
    {
        int idx = 0;
        mkBuildGram(G, st, P);

        {
            int[] t = { 1, 0, 0, 0 };
            mkEvalNorm(key[idx], G, t);
            System.arraycopy(t, 0, tv[idx], 0, 4);
            idx++;
        }

        for (int s = 0; s < 13; s++)
        {
            int[] t123 = MK_T_SUB[s];
            int t0 = mkT0Floor(st, t123, P);
            for (int which = 0; which < 2; which++)
            {
                int[] t = { (byte)(t0 + which), t123[0], t123[1], t123[2] };
                mkEvalNorm(key[idx], G, t);
                System.arraycopy(t, 0, tv[idx], 0, 4);
                idx++;
            }
        }

        IbzCt sentinel = ct.newIbz();
        ct.set(sentinel, 1, 2);
        ct.setBoundCt(sentinel, mkKeyBits);
        ct.mul2exp(sentinel, sentinel, mkKeyBits - 4);
        ct.setBoundCt(sentinel, mkKeyBits);

        for (; idx < MK_N_TOTAL; idx++)
        {
            for (int c = 0; c < 4; c++)
            {
                tv[idx][c] = 0;
            }
            MpCt.copy(key[idx], sentinel);
        }
    }

    /**
     * {@code cex}: compare-exchange of the bitonic network (a tie swaps in a descending stage). The direction of a
     * stage is public; the comparison and the exchange are masks.
     */
    private void cex(IbzCt[] key, int[][] tv, int i, int l, boolean ascending)
    {
        long lt = MpCt.ctLtMask(key[l], key[i]);
        long swap = ascending ? lt : ~lt;
        ct.cswap(key[i], key[l], swap);
        int m = (int)swap;
        for (int c = 0; c < 4; c++)
        {
            int t = (tv[i][c] ^ tv[l][c]) & m;
            tv[i][c] ^= t;
            tv[l][c] ^= t;
        }
    }

    /** {@code bitonic_sort32}: ascending by key, carrying the t-vectors. */
    private void bitonicSort32(IbzCt[] key, int[][] tv)
    {
        for (int idx = 0; idx < MK_N_TOTAL; idx++)
        {
            ct.setBoundCt(key[idx], mkKeyBits);
        }
        for (int k = 2; k <= MK_N_TOTAL; k <<= 1)
        {
            for (int j = k >> 1; j > 0; j >>= 1)
            {
                for (int i = 0; i < MK_N_TOTAL; i++)
                {
                    int l = i ^ j;
                    if (l > i)
                    {
                        cex(key, tv, i, l, (i & k) == 0);
                    }
                }
            }
        }
    }

    /**
     * {@code select_basis}: the first four sorted candidates that are independent of the ones before. Which test
     * applies, whether a candidate is taken and where it goes are masks on the number of slots filled so far.
     */
    private static void selectBasis(int[][] tOut, int[][] sortedT)
    {
        for (int i = 0; i < 4; i++)
        {
            for (int c = 0; c < 4; c++)
            {
                tOut[i][c] = 0;
            }
        }

        int slotCount = 0;
        for (int idx = 0; idx < MK_N_TOTAL; idx++)
        {
            int v0 = sortedT[idx][0], v1 = sortedT[idx][1], v2 = sortedT[idx][2], v3 = sortedT[idx][3];

            int m10 = tOut[0][0], m11 = tOut[0][1], m12 = tOut[0][2], m13 = tOut[0][3];
            int T01 = m10 * v1 - m11 * v0, T02 = m10 * v2 - m12 * v0, T03 = m10 * v3 - m13 * v0;
            int T12 = m11 * v2 - m12 * v1, T13 = m11 * v3 - m13 * v1, T23 = m12 * v3 - m13 * v2;
            int test1 = (int)MpCt.nonZero64(T01 | T02 | T03 | T12 | T13 | T23);

            int m20 = tOut[1][0], m21 = tOut[1][1], m22 = tOut[1][2], m23 = tOut[1][3];
            int M01 = m10 * m21 - m11 * m20, M02 = m10 * m22 - m12 * m20, M03 = m10 * m23 - m13 * m20;
            int M12 = m11 * m22 - m12 * m21, M13 = m11 * m23 - m13 * m21, M23 = m12 * m23 - m13 * m22;
            int S012 = v0 * M12 - v1 * M02 + v2 * M01;
            int S013 = v0 * M13 - v1 * M03 + v3 * M01;
            int S023 = v0 * M23 - v2 * M03 + v3 * M02;
            int S123 = v1 * M23 - v2 * M13 + v3 * M12;
            int test2 = (int)MpCt.nonZero64(S012 | S013 | S023 | S123);

            int m30 = tOut[2][0], m31 = tOut[2][1], m32 = tOut[2][2], m33 = tOut[2][3];
            int C012 = m30 * M12 - m31 * M02 + m32 * M01;
            int C013 = m30 * M13 - m31 * M03 + m33 * M01;
            int C023 = m30 * M23 - m32 * M03 + m33 * M02;
            int C123 = m31 * M23 - m32 * M13 + m33 * M12;
            int det4 = v3 * C012 - v2 * C013 + v1 * C023 - v0 * C123;
            int test3 = (int)MpCt.nonZero64(det4);

            int eq0 = eq(slotCount, 0), eq1 = eq(slotCount, 1), eq2 = eq(slotCount, 2), eq3 = eq(slotCount, 3);
            int curTest = MpCt.select32(eq0, 1,
                MpCt.select32(eq1, test1, MpCt.select32(eq2, test2, MpCt.select32(eq3, test3, 0))));
            int room = MpCt.ltI32(slotCount, 4);
            int accept = room & curTest;

            for (int dest = 0; dest < 4; dest++)
            {
                int m = -(accept & eq(slotCount, dest));
                for (int c = 0; c < 4; c++)
                {
                    tOut[dest][c] = (sortedT[idx][c] & m) | (tOut[dest][c] & ~m);
                }
            }
            slotCount += accept;
        }
    }

    /** 1 if a == b, else 0. */
    private static int eq(int a, int b)
    {
        return (int)(MpCt.nonZero64(a ^ b) ^ 1);
    }

    /** {@code ct_mk_invert_transpose_int}: V = (T^-1)^T for the small unimodular T. */
    private static void mkInvertTransposeInt(long[][] V, int[][] T)
    {
        long[][] U = new long[4][4];
        for (int i = 0; i < 4; i++)
        {
            for (int j = 0; j < 4; j++)
            {
                U[i][j] = T[i][j];
            }
        }

        long m01 = U[0][0] * U[1][1] - U[0][1] * U[1][0];
        long m02 = U[0][0] * U[1][2] - U[0][2] * U[1][0];
        long m03 = U[0][0] * U[1][3] - U[0][3] * U[1][0];
        long m12 = U[0][1] * U[1][2] - U[0][2] * U[1][1];
        long m13 = U[0][1] * U[1][3] - U[0][3] * U[1][1];
        long m23 = U[0][2] * U[1][3] - U[0][3] * U[1][2];

        long n01 = U[2][0] * U[3][1] - U[2][1] * U[3][0];
        long n02 = U[2][0] * U[3][2] - U[2][2] * U[3][0];
        long n03 = U[2][0] * U[3][3] - U[2][3] * U[3][0];
        long n12 = U[2][1] * U[3][2] - U[2][2] * U[3][1];
        long n13 = U[2][1] * U[3][3] - U[2][3] * U[3][1];
        long n23 = U[2][2] * U[3][3] - U[2][3] * U[3][2];

        long[][] C = new long[4][4];
        C[0][0] = (U[1][1] * n23 - U[1][2] * n13 + U[1][3] * n12);
        C[0][1] = -(U[1][0] * n23 - U[1][2] * n03 + U[1][3] * n02);
        C[0][2] = (U[1][0] * n13 - U[1][1] * n03 + U[1][3] * n01);
        C[0][3] = -(U[1][0] * n12 - U[1][1] * n02 + U[1][2] * n01);

        C[1][0] = -(U[0][1] * n23 - U[0][2] * n13 + U[0][3] * n12);
        C[1][1] = (U[0][0] * n23 - U[0][2] * n03 + U[0][3] * n02);
        C[1][2] = -(U[0][0] * n13 - U[0][1] * n03 + U[0][3] * n01);
        C[1][3] = (U[0][0] * n12 - U[0][1] * n02 + U[0][2] * n01);

        C[2][0] = (U[3][1] * m23 - U[3][2] * m13 + U[3][3] * m12);
        C[2][1] = -(U[3][0] * m23 - U[3][2] * m03 + U[3][3] * m02);
        C[2][2] = (U[3][0] * m13 - U[3][1] * m03 + U[3][3] * m01);
        C[2][3] = -(U[3][0] * m12 - U[3][1] * m02 + U[3][2] * m01);

        C[3][0] = -(U[2][1] * m23 - U[2][2] * m13 + U[2][3] * m12);
        C[3][1] = (U[2][0] * m23 - U[2][2] * m03 + U[2][3] * m02);
        C[3][2] = -(U[2][0] * m13 - U[2][1] * m03 + U[2][3] * m01);
        C[3][3] = (U[2][0] * m12 - U[2][1] * m02 + U[2][2] * m01);

        long detU = 0;
        for (int j = 0; j < 4; j++)
        {
            detU += U[0][j] * C[0][j];
        }

        for (int i = 0; i < 4; i++)
        {
            for (int j = 0; j < 4; j++)
            {
                V[i][j] = C[i][j] * detU;
            }
        }
    }

    /** {@code ct_mk_canonicalize_T}: make &lt;T[0], T[i]&gt; >= 0 for i = 1, 2, 3, negating T[i] by a mask. */
    private void mkCanonicalizeT(int[][] T, IbzCt[][] G)
    {
        for (int i = 1; i < 4; i++)
        {
            IbzCt ip = ct.newIbz();
            mkEvalInner(ip, G, T[0], T[i]);
            int neg = (int)~MpCt.isPositive(ip);
            for (int c = 0; c < 4; c++)
            {
                T[i][c] = ((byte)(-T[i][c]) & neg) | (T[i][c] & ~neg);
            }
        }
    }

    /** {@code ct_minkowski_reduce}: the candidates sorted and selected, and Ainv_total = Ainv * T^-1. */
    private void minkowskiReduce(int[][] T, IbzCt[][] ainvTotal, IbzCt[][] G, Ldl st, int P)
    {
        IbzCt[] key = ct.vec(MK_N_TOTAL);
        int[][] tv = new int[MK_N_TOTAL][4];

        genCandidates(key, tv, G, st, P);
        bitonicSort32(key, tv);
        selectBasis(T, tv);
        mkCanonicalizeT(T, G);

        long[][] V = new long[4][4];
        mkInvertTransposeInt(V, T);

        for (int i = 0; i < 4; i++)
        {
            for (int j = 0; j < 4; j++)
            {
                IbzCt acc = ct.newIbz();
                ct.set(acc, 0, 2);
                ct.setBoundCt(acc, mkAtotalBits);
                for (int c = 0; c < 4; c++)
                {
                    IbzCt term = ct.newIbz();
                    ct.mulByIntAndSetBound(term, st.Ainv[i][c], (int)V[j][c], mkAtotalBits);
                    ct.add(acc, acc, term);
                    ct.setBoundCt(acc, mkAtotalBits);
                }
                MpCt.copy(ainvTotal[i][j], acc);
            }
        }
    }

    // ---- lll_dim4.c part 5: the entry point -------------------------------------------------------------------------

    /**
     * {@code quat_lll_dual_reduce_ideal}: for a product of O0-ideals in inert HNF (not an O0-ideal itself), a basis
     * whose reversed dual is Minkowski-reduced (reduced = hnf * Ainv, det Ainv = +-1) and the approximate dual Gram
     * diagonal in the same reversed order, scaled by (2N)^2 p.
     */
    void dualReduceIdeal(QuatLattice reduced, Ibz[] gramDiag, Ibz[][] Ainv, QuatLattice hnf, Ibz algP)
    {
        Object enclosing = MpCt.openArena();
        try
        {
            dualReduceIdealImpl(reduced, gramDiag, Ainv, hnf, algP);
        }
        finally
        {
            MpCt.closeArena(enclosing);
        }
    }

    private void dualReduceIdealImpl(QuatLattice reduced, Ibz[] gramDiag, Ibz[][] Ainv, QuatLattice hnf, Ibz algP)
    {
        int P = cfg.fpPBits;
        int hb = cfg.quatHnfBits;

        IbzCt[][] hnfBasis = ct.mat(4, 4);
        for (int r = 0; r < 4; r++)
        {
            for (int c = 0; c < 4; c++)
            {
                hnfBasis[r][c].set(hnf.basis[r][c]);
            }
        }

        IbzCt twoN = ct.newIbz(), B = ct.newIbz(), C = ct.newIbz(), Dq = ct.newIbz(), E = ct.newIbz(),
            p = ct.newIbz();
        MpCt.copy(twoN, hnfBasis[0][0]);
        ct.setBoundCt(twoN, hb);
        p.set(algP);
        ct.setBoundCt(p, hb);

        IbzCt[][] aout = ct.mat(4, 4);
        Ldl st = new Ldl(ct);
        int[][] T = new int[4][4];
        IbzCt[][] ainvTotal = ct.mat(4, 4);
        IbzCt[][] G = ct.mat(4, 4);

        MpCt.copy(E, hnfBasis[0][2]);
        ct.setBoundCt(E, hb);
        MpCt.copy(Dq, hnfBasis[0][3]);
        ct.setBoundCt(Dq, hb);
        MpCt.copy(C, hnfBasis[1][2]);
        ct.setBoundCt(C, hb);
        MpCt.copy(B, hnfBasis[1][3]);
        ct.setBoundCt(B, hb);

        // lll_dim4_qlapoty_reduce
        ldlInitDual(st, twoN, B, C, Dq, E, p, P);
        lllTour4(st, P);
        minkowskiReduce(T, ainvTotal, G, st, P);

        for (int i = 0; i < 4; i++)
        {
            for (int c = 0; c < 4; c++)
            {
                MpCt.copy(aout[i][3 - c], ainvTotal[QUAT_SIGMA[i]][c]);
                ct.setBoundCt(aout[i][3 - c], cfg.quatAinvOutBits);
            }
        }

        IbzCt[][] bout = ct.mat(4, 4);
        for (int r = 0; r < 4; r++)
        {
            for (int c = 0; c < 4; c++)
            {
                IbzCt acc = ct.newIbz();
                ct.set(acc, 0, 2);
                ct.setBoundCt(acc, cfg.quatBasisBits);
                for (int m = 0; m < 4; m++)
                {
                    IbzCt hm = ct.newIbz(), term = ct.newIbz();
                    MpCt.copy(hm, hnfBasis[r][m]);
                    ct.setBoundCt(hm, hb);
                    ct.mul(term, hm, aout[m][c]);
                    ct.add(acc, acc, term);
                    ct.setBoundCt(acc, cfg.quatBasisBits);
                }
                MpCt.copy(bout[r][c], acc);
            }
        }

        for (int i = 0; i < 4; i++)
        {
            IbzCt nrm = ct.newIbz();
            mkEvalNorm(nrm, G, T[i]);
            ct.setBoundCt(nrm, cfg.quatGramBits);
            ct.mul2exp(nrm, nrm, cfg.quatGramShift);
            nrm.copyTo(gramDiag[3 - i]);
        }

        reduced.denom.v = hnf.denom.v;
        reduced.denom.bitlen = hnf.denom.bitlen;
        for (int r = 0; r < 4; r++)
        {
            for (int c = 0; c < 4; c++)
            {
                bout[r][c].copyTo(reduced.basis[r][c]);
                aout[r][c].copyTo(Ainv[r][c]);
            }
        }
    }
}
