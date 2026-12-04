package org.bouncycastle.pqc.crypto.sqisign;

/**
 * The rank-2 lattice reductions: port of {@code src/quaternion/ref/lvlx/lll/lehmer_xgcd.c} (over Z: the short basis of
 * qlapoty's 2-dimensional lattice and Cornacchia's sum of two squares) and {@code lll/gaussian_xgcd.c} (over Z[i]:
 * the reduced basis of an O0-ideal).
 * <p>
 * Both are Lehmer-style: a window of the leading bits of the entries is reduced with machine words, and the resulting
 * small unimodular transform is applied to the full-size entries, for a number of rounds fixed by the bounds of
 * {@link LllConfig}. Which reduced basis comes out depends on every detail of the windows and of the word arithmetic,
 * so both are ported operation by operation: 64-bit words are {@code long}, unsigned where the C type is unsigned,
 * and 32-bit words {@code int}, wrapping as in C (shift counts too: Java masks them as the hardware does).
 * </p>
 * <p>
 * As in C the reductions run in constant time: the integers are {@link IbzCt} cells under {@link MpCt}, whose sizes
 * are fixed by public bounds; the window offsets and shifts derived from the bit sizes of secret entries go through
 * the masked extraction and shifts of {@link MpCt}; and every decision on a secret word - a swap, a stop, a choice of
 * shift - is a mask, never a branch. The entry points convert from and to {@link Ibz}, which is not constant time:
 * the conversion takes time that depends on the size of the values.
 * </p>
 */
final class LllDim2
{
    private static final int DIM2_THRESHOLD = LllConfig.DIM2_THRESHOLD;
    private static final int DIM2_W = LllConfig.DIM2_W;
    private static final int DIM2I_THRESHOLD = LllConfig.DIM2I_THRESHOLD;
    private static final int DIM2I_W = LllConfig.DIM2I_W;
    private static final int DIM2I_UP_SHIFT = LllConfig.DIM2I_UP_SHIFT;
    private static final int DIM2I_INNER_ITS = LllConfig.DIM2I_INNER_ITS;

    private final MpCt ct;
    private final LllConfig cfg;
    /** {@code QUATALG_PINFTY.p}. */
    private final IbzCt p;
    /** floor(sqrt(p)) with its table bound, the weight of the second Z[i] coordinate. */
    private final IbzCt sqrtP;

    LllDim2(int maxBits, LllConfig cfg, Ibz p, Ibz sqrtP)
    {
        this.ct = new MpCt(maxBits);
        this.cfg = cfg;
        this.p = IbzCt.from(p, this.ct.nlimbs);
        this.sqrtP = IbzCt.from(sqrtP, this.ct.nlimbs);
    }

    // ---- machine-word helpers (mp_ct.h) ------------------------------------------------------------------------

    /** 1 if x == 0, else 0. */
    private static long isZero(long x)
    {
        return MpCt.nonZero64(x) ^ 1;
    }

    /** ct_swap_u64 / ct_swap_i64 on a two-element array: swaps v[i] and v[j] when mask is all ones. */
    private static void swapWords(long mask, long[] v, int i, int j)
    {
        long t = (v[i] ^ v[j]) & mask;
        v[i] ^= t;
        v[j] ^= t;
    }

    /** ct_swap_i32: swaps v[i] and v[j] when mask is all ones. */
    private static void swapInts(int mask, int[] v, int i, int j)
    {
        int t = (v[i] ^ v[j]) & mask;
        v[i] ^= t;
        v[j] ^= t;
    }

    // ---- lehmer_xgcd.c -----------------------------------------------------------------------------------------

    /** {@code partial_xgcd_msb}: the Euclid steps on the leading words a, b, into M = {m00, m01, m10, m11}. */
    private static void partialXgcdMsb(long a, long b, long sqrta, int[] M, long swap)
    {
        int u00 = 1, u01 = 0, u10 = 0, u11 = 1;
        long valid = -1L;
        long globalSwap = MpCt.mask64(swap);
        for (int i = 0; i < DIM2_THRESHOLD + 1; i++)
        {
            // 1. either is zero
            valid &= ~MpCt.mask64(isZero(a) | isZero(b));

            // 2. conditional swap
            long swapMask = -MpCt.ltU64(a, b) & valid;
            valid &= ~swapMask | globalSwap;
            long actualSwap = swapMask & globalSwap;
            long t = (a ^ b) & actualSwap;
            a ^= t;
            b ^= t;
            int am = (int)actualSwap;
            int ti = (u00 ^ u10) & am;
            u00 ^= ti;
            u10 ^= ti;
            ti = (u01 ^ u11) & am;
            u01 ^= ti;
            u11 ^= ti;

            // 3. global stopping condition
            valid &= ~(-MpCt.ltU64(b, sqrta));

            // 4. local stopping condition
            int lza = MpCt.clz64(a | 1), lzb = MpCt.clz64(b | 1);
            valid &= ~MpCt.mask64(MpCt.ltI32(DIM2_THRESHOLD, lza) | MpCt.ltI32(DIM2_THRESHOLD, lzb));

            // 5. shift
            int k = (lzb - lza) & (int)valid;
            long bShifted = b << k;
            k -= (int)(1 & -MpCt.ltU64(a, bShifted));
            k &= (int)valid;

            // 6. update
            a -= (b << k) & valid;
            u00 -= (u10 << k) & (int)valid;
            u01 -= (u11 << k) & (int)valid;
        }
        M[0] = u00;
        M[1] = u01;
        M[2] = u10;
        M[3] = u11;
    }

    /** {@code lg_window_u64}: x / 2^off as a word, for off of either sign. */
    private static long windowU64(IbzCt x, int off)
    {
        return MpCt.extractU64(x, MpCt.max0(off)) << MpCt.max0(-off);
    }

    /** {@code lg_window_i64}. */
    private static long windowI64(IbzCt x, int off)
    {
        return MpCt.extractI64(x, MpCt.max0(off)) << MpCt.max0(-off);
    }

    /** {@code ct_apply_matrix}: (A, B) = (m00 A + m01 (B &lt;&lt; extra), m11 B + m10 A); extra is secret. */
    private void applyMatrix(IbzCt A, IbzCt B, int[] M, int extraShift, IbzCt T1, IbzCt T2, int detBits)
    {
        int wbits = LllConfig.dim2WorkBits(detBits);
        int vbits = LllConfig.dim2ValBits(detBits);

        ct.mulByIntAndSetBound(T1, A, M[2], wbits);
        ct.ctShl(T2, B, extraShift, LllConfig.dim2ShiftMax(detBits), wbits);
        ct.mulByIntAndSetBound(T2, T2, M[1], wbits);
        ct.mulByIntAndSetBound(A, A, M[0], wbits);
        ct.addAndSetBound(A, A, T2, vbits);
        ct.mulByIntAndSetBound(B, B, M[3], wbits);
        ct.addAndSetBound(B, B, T1, vbits);
    }

    /** {@code ct_size_reduce}: A += mu (B &lt;&lt; extra). */
    private void sizeReduce(IbzCt A, IbzCt B, int mu, int extraShift, IbzCt T1, int detBits)
    {
        ct.ctShl(T1, B, extraShift, LllConfig.dim2ShiftMax(detBits), LllConfig.dim2WorkBits(detBits));
        ct.mulByIntAndSetBound(T1, T1, mu, LllConfig.dim2WorkBits(detBits));
        ct.addAndSetBound(A, A, T1, LllConfig.dim2ValBits(detBits));
    }

    /** A, C negated when A &lt; 0, then B, D when B &lt; 0: back to A &gt;= 0, B &gt;= 0. */
    private static void normaliseSigns(IbzCt AA, IbzCt BB, IbzCt CC, IbzCt DD)
    {
        long negA = ~MpCt.isPositive(AA);
        MpCt.cneg(AA, AA, negA);
        MpCt.cneg(CC, CC, negA);
        long negB = ~MpCt.isPositive(BB);
        MpCt.cneg(BB, BB, negB);
        MpCt.cneg(DD, DD, negB);
    }

    /**
     * {@code partial_xgcd_lehmer}: on [[A, B], [C, D]] in HNF shape, A, B &gt;= 0, C = 0, D &gt; 0, det &lt;=
     * 2^det_bits.
     */
    private void partialXgcdLehmer(IbzCt AA, IbzCt BB, IbzCt CC, IbzCt DD, int outerIters, int detBits)
    {
        int[] M = new int[4];
        IbzCt TT1 = ct.newIbz(), TT2 = ct.newIbz();

        IbzCt det = ct.newIbz();
        ct.mul(det, AA, DD);
        ct.setBoundCt(det, LllConfig.dim2ValBits(detBits));
        int ba = MpCt.bitsizeCt(det);
        int shift2k = (ba - DIM2_THRESHOLD) & ~1;
        int shiftK = shift2k >> 1;
        int aTrunc = (int)windowU64(det, shift2k);
        long sqrtaTrunc = MpCt.isqrt32(aTrunc);

        for (int i = 0; i < outerIters; i++)
        {
            // 1. swap if A < B
            IbzCt diff = ct.newIbz();
            ct.sub(diff, AA, BB);
            long borrow = ~MpCt.isPositive(diff);
            ct.cswap(AA, BB, borrow);
            ct.cswap(CC, DD, borrow);

            // 2. shifts
            int bitsA = MpCt.bitsizeCt(AA);
            int bitsB = MpCt.bitsizeCt(BB);
            int rho = bitsA - bitsB + 1;
            int bitsFromA = bitsA - DIM2_W;
            int largeDiff = 1 - MpCt.ltI32(rho, DIM2_THRESHOLD);
            int bitsFromB = MpCt.select32(largeDiff, bitsB - (DIM2_W - DIM2_THRESHOLD + 1), bitsFromA);
            int extraShift = MpCt.select32(largeDiff, rho - DIM2_THRESHOLD, 0);

            // 3. leading words
            long pa = windowU64(AA, bitsFromA);
            long pb = windowU64(BB, bitsFromB);

            // 4. sqrt(a) >> bits_from_b
            int diffSh = bitsFromB - shiftK;
            int shiftRight = MpCt.min32(16, MpCt.max0(diffSh));
            long psqrta = sqrtaTrunc >> shiftRight;
            int far = MpCt.ltI32(diffSh, -47); // diff_sh <= -48
            int shiftLeft = MpCt.select32(far, 0, MpCt.max0(-diffSh));
            psqrta <<= shiftLeft;
            psqrta |= -(long)far;

            // 5. Euclid on the leading words
            partialXgcdMsb(pa, pb, psqrta, M, 1 - largeDiff);

            // 6. apply
            applyMatrix(AA, BB, M, extraShift, TT1, TT2, detBits);
            applyMatrix(CC, DD, M, extraShift, TT1, TT2, detBits);

            // 7. back to A >= 0, B >= 0
            normaliseSigns(AA, BB, CC, DD);
        }
    }

    /** {@code sizered_msb}: k with v2 - k v1 size-reduced, from the leading words of v2 = (a, c) and v1 = (b, d). */
    private static int sizeredMsb(long a, long b, long c, long d)
    {
        int v1Shift = MpCt.min32(MpCt.clz64(b | 1) - 1, MpCt.clrsb64(d | 1));
        long bShifted = b << v1Shift;
        long dShifted = d << v1Shift;
        long num = (MpCt.mulHigh(a, bShifted) >> 1) + (MpCt.mulHigh(c, dShifted) >> 1);
        long denom = (MpCt.mulHigh(b, bShifted) >> 1) + (MpCt.mulHigh(d, dShifted) >> 1);

        long numSign = (num >> 63) & 1;
        long numAbs = MpCt.abs64(num);
        long kAbs = MpCt.divUnsignedNonzero(2 * numAbs + denom, 2 * denom);
        long m = -numSign;
        long k = (kAbs ^ m) + numSign;
        return -(int)k;
    }

    /** {@code sizered_lehmer}: size-reduce v2 = (A, C) by v1 = (B, D), in outer_iters rounds. */
    private void sizeredLehmer(IbzCt AA, IbzCt BB, IbzCt CC, IbzCt DD, int outerIters, int detBits)
    {
        IbzCt TT1 = ct.newIbz();
        for (int i = 0; i < outerIters; i++)
        {
            int bitsA = MpCt.bitsizeCt(AA), bitsB = MpCt.bitsizeCt(BB);
            int bitsC = MpCt.bitsizeCt(CC), bitsD = MpCt.bitsizeCt(DD);

            int bitsV1 = MpCt.max32(bitsB, bitsD);
            int bitsV2 = MpCt.max32(bitsA, bitsC);
            int bitsMax = MpCt.max32(bitsV1, bitsV2);
            int rho = bitsMax - bitsV1 + 1;

            int bitsFromV2 = bitsMax - DIM2_W;
            int largeDiff = 1 - MpCt.ltI32(rho, DIM2_THRESHOLD);
            int bitsFromV1 = MpCt.select32(largeDiff, bitsV1 - (DIM2_W - DIM2_THRESHOLD + 1), bitsFromV2);
            int extraShift = MpCt.select32(largeDiff, rho - DIM2_THRESHOLD, 0);

            long pa = windowU64(AA, bitsFromV2);
            long pb = windowU64(BB, bitsFromV1);
            long pc = windowI64(CC, bitsFromV2);
            long pd = windowI64(DD, bitsFromV1);

            int mu = sizeredMsb(pa, pb, pc, pd);

            sizeReduce(AA, BB, mu, extraShift, TT1, detBits);
            sizeReduce(CC, DD, mu, extraShift, TT1, detBits);

            normaliseSigns(AA, BB, CC, DD);
        }
    }

    /**
     * {@code quat_lll_dim2_short_basis}: a Lagrange-Gauss reduced basis (columns, the shorter first) of the lattice
     * with basis [[A/g, 0], [B, g]] of determinant at most 2^det_bits. reduced may be basis.
     */
    void shortBasis(Ibz[][] reduced, Ibz[][] basis, int detBits)
    {
        Object enclosing = MpCt.openArena();
        try
        {
            shortBasisImpl(reduced, basis, detBits);
        }
        finally
        {
            MpCt.closeArena(enclosing);
        }
    }

    private void shortBasisImpl(Ibz[][] reduced, Ibz[][] basis, int detBits)
    {
        int outerIters = LllConfig.dim2OuterIts(detBits);
        IbzCt[][] r = ct.mat(2, 2);
        for (int i = 0; i < 2; i++)
        {
            for (int j = 0; j < 2; j++)
            {
                r[i][j].set(basis[i][j]);
                ct.setBoundCt(r[i][j], LllConfig.dim2ValBits(detBits));
            }
        }

        partialXgcdLehmer(r[0][0], r[0][1], r[1][0], r[1][1], outerIters, detBits);
        sizeredLehmer(r[0][0], r[0][1], r[1][0], r[1][1], outerIters, detBits);
        sizeredLehmer(r[0][1], r[0][0], r[1][1], r[1][0], 1, detBits);

        // swap on the norms
        int bitsA = MpCt.bitsizeCt(r[0][0]), bitsB = MpCt.bitsizeCt(r[0][1]);
        int bitsC = MpCt.bitsizeCt(r[1][0]), bitsD = MpCt.bitsizeCt(r[1][1]);
        int bitsV1 = MpCt.max32(bitsB, bitsD);
        int bitsV2 = MpCt.max32(bitsA, bitsC);
        int bitsMax = MpCt.max32(bitsV1, bitsV2);
        int bitsFromVecs = MpCt.select32(1 - MpCt.ltI32(bitsMax, DIM2_W), bitsMax - DIM2_W, 0);
        long pa = MpCt.extractI64(r[0][0], bitsFromVecs);
        long pb = MpCt.extractI64(r[0][1], bitsFromVecs);
        long pc = MpCt.extractI64(r[1][0], bitsFromVecs);
        long pd = MpCt.extractI64(r[1][1], bitsFromVecs);
        int up = MpCt.max0(DIM2_W - 1 - bitsMax);
        pa <<= up;
        pb <<= up;
        pc <<= up;
        pd <<= up;
        long normV1 = MpCt.sqrHigh(pa) + MpCt.sqrHigh(pc);
        long normV2 = MpCt.sqrHigh(pb) + MpCt.sqrHigh(pd);
        long swap = -MpCt.ltU64(normV2, normV1);
        ct.cswap(r[0][0], r[0][1], swap);
        ct.cswap(r[1][0], r[1][1], swap);

        for (int i = 0; i < 2; i++)
        {
            for (int j = 0; j < 2; j++)
            {
                r[i][j].copyTo(reduced[i][j]);
            }
        }
    }

    /**
     * {@code quat_lll_dim2_sumofsquares}: x^2 + y^2 = p for a prime p and r^2 = -1 mod p, 0 &lt; r &lt; p, from the
     * reduction of [[p, r], [0, 1]].
     */
    void sumOfSquares(Ibz x, Ibz y, Ibz pr, Ibz r)
    {
        Object enclosing = MpCt.openArena();
        try
        {
            sumOfSquaresImpl(x, y, pr, r);
        }
        finally
        {
            MpCt.closeArena(enclosing);
        }
    }

    private void sumOfSquaresImpl(Ibz x, Ibz y, Ibz pr, Ibz r)
    {
        int detBits = Math.max(pr.bitlen, r.bitlen);
        int outerIters = LllConfig.dim2OuterIts(detBits);
        int vbits = LllConfig.dim2ValBits(detBits);

        IbzCt[][] basis = ct.mat(2, 2);
        basis[0][0].set(pr);
        basis[0][1].set(r);
        ct.setBoundCt(basis[0][0], vbits);
        ct.setBoundCt(basis[0][1], vbits);
        ct.set(basis[1][0], 0, 2);
        ct.set(basis[1][1], 1, 2);
        ct.setBoundCt(basis[1][0], vbits);
        ct.setBoundCt(basis[1][1], vbits);

        partialXgcdLehmer(basis[0][0], basis[0][1], basis[1][0], basis[1][1], outerIters, detBits);

        IbzCt t = ct.newIbz();
        MpCt.abs(t, basis[0][1]);
        t.copyTo(x);
        MpCt.abs(t, basis[1][1]);
        t.copyTo(y);
    }

    // ---- gaussian_xgcd.c ---------------------------------------------------------------------------------------

    /** {@code ct_complex_mul_si}: res = A * (sre + i sim), each part truncated to wbits. res may be A. */
    private void complexMulSi(IbzCt[] res, IbzCt[] A, int sre, int sim, int wbits)
    {
        IbzCt t1 = ct.newIbz(), t2 = ct.newIbz(), resRe = ct.newIbz();
        ct.mulByIntAndSetBound(t1, A[0], sre, wbits);
        ct.mulByIntAndSetBound(t2, A[1], -sim, wbits);
        ct.addAndSetBound(resRe, t1, t2, wbits);
        ct.mulByIntAndSetBound(t1, A[0], sim, wbits);
        ct.mulByIntAndSetBound(t2, A[1], sre, wbits);
        ct.addAndSetBound(res[1], t1, t2, wbits);
        MpCt.copy(res[0], resRe);
    }

    /** {@code ct_complex_shift_left}: by a secret shift. */
    private void complexShiftLeft(IbzCt[] res, IbzCt[] A, int extraShift, int maxShift, int wbits)
    {
        ct.ctShl(res[0], A[0], extraShift, maxShift, wbits);
        ct.ctShl(res[1], A[1], extraShift, maxShift, wbits);
    }

    /** {@code ct_complex_add}. */
    private void complexAdd(IbzCt[] res, IbzCt[] A, IbzCt[] B, int vbits)
    {
        ct.addAndSetBound(res[0], A[0], B[0], vbits);
        ct.addAndSetBound(res[1], A[1], B[1], vbits);
    }

    /** {@code ct_complex_sizeinbase_2}. */
    private static int complexSizeInBase2(IbzCt[] A)
    {
        return MpCt.max32(MpCt.bitsizeCt(A[0]), MpCt.bitsizeCt(A[1]));
    }

    /** {@code ct_complex_cond_swap}: swaps A and B when mask is all ones. */
    private void complexCondSwap(long mask, IbzCt[] A, IbzCt[] B)
    {
        ct.cswap(A[0], B[0], mask);
        ct.cswap(A[1], B[1], mask);
    }

    /** {@code ct_norm64_approx}: N(a) / 2^64. */
    private static long norm64Approx(long re, long im)
    {
        return MpCt.sqrHigh(re) + MpCt.sqrHigh(im);
    }

    /** {@code ceil_log2_diff_u64}: ceil(log2(a) - log2(b)) for unsigned a, b (0 counts as 1). */
    private static int ceilLog2DiffU64(long a, long b)
    {
        int clzA = MpCt.clz64(a | 1), clzB = MpCt.clz64(b | 1);
        int d = clzB - clzA;
        int maskNeg = -(d >>> 31);
        int shiftB = d & ~maskNeg;
        int shiftA = (-d) & maskNeg;
        long shiftedB = b << shiftB;
        long shiftedA = a << shiftA;
        int cond = (int)((shiftedB - shiftedA) >>> 63);
        return d + cond;
    }

    /** {@code round_ratio_62bit_ct}: round(A / B) for A / B in [-2, 2], halves towards zero. */
    private static int roundRatio62(long A, long B)
    {
        long maxAbs = MpCt.abs64(A);
        long T1 = B >>> 1;
        long T2 = B + T1;
        int is1 = (int)MpCt.ltU64(T1, maxAbs);
        int is2 = (int)MpCt.ltU64(T2, maxAbs);
        int resAbs = is1 + is2;
        int signMask = (int)(A >> 63);
        return (resAbs ^ signMask) - signMask;
    }

    /**
     * {@code LG_gaussian_inner}: Lagrange-Gauss steps over Z[i] on the leading words of v1 = (a, c), v2 = (b, d),
     * into the Z[i] transform M = {m00re, m00im, m01re, m01im, m10re, m10im, m11re, m11im}.
     */
    private static void lgGaussianInner(long[] in, int[] M, long swap, int bitsFromV1In, int bitsFromV2In)
    {
        // a = (w[0], w[1]), b = (w[2], w[3]), c = (w[4], w[5]), d = (w[6], w[7])
        long[] w = new long[8];
        System.arraycopy(in, 0, w, 0, 8);
        // u00 = (u[0], u[1]), u01 = (u[2], u[3]), u10 = (u[4], u[5]), u11 = (u[6], u[7])
        int[] u = { 1, 0, 0, 0, 0, 0, 1, 0 };
        // the shifted words a_base, b_base, c_base, d_base, in the order of w
        long[] base = new long[8];
        long[] norms = new long[2];
        // base_shift_v1, base_shift_v2, bits_from_v1, bits_from_v2
        int[] sh = new int[4];
        sh[2] = bitsFromV1In;
        sh[3] = bitsFromV2In;

        long valid = -1L;
        long globalSwap = MpCt.mask64(swap);
        int stopLimit = DIM2I_THRESHOLD + (64 - DIM2I_UP_SHIFT - DIM2I_W);
        for (int i = 0; i < DIM2I_INNER_ITS; i++)
        {
            // 1. local stopping condition
            int clzA = MpCt.clz64(MpCt.abs64(w[0]) | MpCt.abs64(w[1]) | 1);
            int clzB = MpCt.clz64(MpCt.abs64(w[2]) | MpCt.abs64(w[3]) | 1);
            int clzC = MpCt.clz64(MpCt.abs64(w[4]) | MpCt.abs64(w[5]) | 1);
            int clzD = MpCt.clz64(MpCt.abs64(w[6]) | MpCt.abs64(w[7]) | 1);
            sh[0] = MpCt.max0(MpCt.min32(clzA, clzC) - DIM2I_UP_SHIFT);
            sh[1] = MpCt.max0(MpCt.min32(clzB, clzD) - DIM2I_UP_SHIFT);
            long stopV1 = -(long)MpCt.ltI32(stopLimit, sh[0]) & -(long)MpCt.ltI32(0, sh[2]);
            long stopV2 = -(long)MpCt.ltI32(stopLimit, sh[1]) & -(long)MpCt.ltI32(0, sh[3]);
            valid &= ~(stopV1 | stopV2);

            // 2. base shifts
            base[0] = w[0] << sh[0];
            base[1] = w[1] << sh[0];
            base[2] = w[2] << sh[1];
            base[3] = w[3] << sh[1];
            base[4] = w[4] << sh[0];
            base[5] = w[5] << sh[0];
            base[6] = w[6] << sh[1];
            base[7] = w[7] << sh[1];
            norms[0] = norm64Approx(base[0], base[1]) + norm64Approx(base[4], base[5]);
            norms[1] = norm64Approx(base[2], base[3]) + norm64Approx(base[6], base[7]);

            // 3. conditional swap on the norms
            int baseShiftRel = sh[1] - sh[0];
            int v1Right = MpCt.select32(MpCt.ltI32(baseShiftRel, 0), -2 * baseShiftRel, 0);
            int v2Right = MpCt.select32(MpCt.ltI32(0, baseShiftRel), 2 * baseShiftRel, 0);
            long ltMask = -((MpCt.shrSat64(norms[0], v1Right) - MpCt.shrSat64(norms[1], v2Right)) >>> 63);
            long swapMask = ltMask & valid;
            valid &= ~swapMask | globalSwap;
            long actualSwap = swapMask & globalSwap;
            swapWords(actualSwap, norms, 0, 1);
            swapWords(actualSwap, w, 0, 2);
            swapWords(actualSwap, w, 1, 3);
            swapWords(actualSwap, w, 4, 6);
            swapWords(actualSwap, w, 5, 7);
            swapInts((int)actualSwap, u, 0, 4);
            swapInts((int)actualSwap, u, 1, 5);
            swapInts((int)actualSwap, u, 2, 6);
            swapInts((int)actualSwap, u, 3, 7);
            swapWords(actualSwap, base, 0, 2);
            swapWords(actualSwap, base, 1, 3);
            swapWords(actualSwap, base, 4, 6);
            swapWords(actualSwap, base, 5, 7);
            swapInts((int)actualSwap, sh, 0, 1);
            swapInts((int)actualSwap, sh, 2, 3);

            // 4. X + iY = <v1, v2>, up to scaling
            baseShiftRel = sh[1] - sh[0];
            long X = MpCt.mulHigh(base[0], base[2]) + MpCt.mulHigh(base[1], base[3]) + MpCt.mulHigh(base[4], base[6])
                + MpCt.mulHigh(base[5], base[7]);
            long Y = MpCt.mulHigh(base[1], base[2]) - MpCt.mulHigh(base[0], base[3]) + MpCt.mulHigh(base[5], base[6])
                - MpCt.mulHigh(base[4], base[7]);
            long xAbs = MpCt.abs64(X);
            long yAbs = MpCt.abs64(Y);

            // 5. normalise to [-2, 2] x [-2, 2] i
            int s = ceilLog2DiffU64(MpCt.select64(MpCt.ltU64(yAbs, xAbs), xAbs, yAbs), norms[1]) - 1;
            int k = MpCt.select32(MpCt.ltI32(baseShiftRel + s, 0), 0, baseShiftRel + s);
            long bsRe = w[2] << k, bsIm = w[3] << k;
            long dsRe = w[6] << k, dsIm = w[7] << k;
            int shiftDiff = baseShiftRel - k;
            int shiftLeftX = shiftDiff & ~(shiftDiff >> 31);
            int shiftLeftNb = (-shiftDiff) & ~((-shiftDiff) >> 31);
            long xAdj = X << shiftLeftX;
            long yAdj = Y << shiftLeftX;
            long nbAdj = norms[1] << shiftLeftNb;

            // 6. rounding
            int xRound = roundRatio62(xAdj, nbAdj);
            int yRound = roundRatio62(yAdj, nbAdj);

            // 7. global stopping condition (q = 0)
            valid &= ~(-isZero(xRound | yRound));

            // 8. update
            long bfRe = xRound * bsRe - yRound * bsIm;
            long bfIm = xRound * bsIm + yRound * bsRe;
            long dfRe = xRound * dsRe - yRound * dsIm;
            long dfIm = xRound * dsIm + yRound * dsRe;
            w[0] -= bfRe & valid;
            w[1] -= bfIm & valid;
            w[4] -= dfRe & valid;
            w[5] -= dfIm & valid;
            int u10sRe = u[4] << k, u10sIm = u[5] << k;
            int u11sRe = u[6] << k, u11sIm = u[7] << k;
            int t10Re = xRound * u10sRe - yRound * u10sIm, t10Im = xRound * u10sIm + yRound * u10sRe;
            int t11Re = xRound * u11sRe - yRound * u11sIm, t11Im = xRound * u11sIm + yRound * u11sRe;
            int vm = (int)valid;
            u[0] -= t10Re & vm;
            u[1] -= t10Im & vm;
            u[2] -= t11Re & vm;
            u[3] -= t11Im & vm;
        }

        System.arraycopy(u, 0, M, 0, 8);
    }

    /** {@code ct_apply_matrix_gaussian} with the Z[i] transform of {@link #lgGaussianInner}; extra is secret. */
    private void applyMatrixGaussian(IbzCt[] A, IbzCt[] B, int[] M, int extraShift, IbzCt[] T1, IbzCt[] T2,
        int inBits)
    {
        int wbits = LllConfig.dim2WorkBits(inBits);
        int vbits = LllConfig.dim2ValBits(inBits);

        complexMulSi(T1, A, M[4], M[5], wbits);
        complexShiftLeft(T2, B, extraShift, LllConfig.dim2iShiftMax(inBits), wbits);
        complexMulSi(T2, T2, M[2], M[3], wbits);
        complexMulSi(A, A, M[0], M[1], wbits);
        complexAdd(A, A, T2, vbits);
        complexMulSi(B, B, M[6], M[7], wbits);
        complexAdd(B, B, T1, vbits);
    }

    /**
     * {@code orient_canonical}: multiply key and the optional X, Y, Z by the unit of Z[i] (1, -1, i or -i) that makes
     * Re(key), Im(key) >= 0. Which of X, Y, Z are present is public.
     */
    void orientCanonical(IbzCt[] key, IbzCt[] X, IbzCt[] Y, IbzCt[] Z)
    {
        IbzCt[][] tgt = { key, X, Y, Z };
        long negRe = ~MpCt.isPositive(key[0]);
        long negIm = ~MpCt.isPositive(key[1]);
        long swap = negRe ^ negIm;
        for (int t = 0; t < tgt.length; t++)
        {
            if (tgt[t] == null)
            {
                continue;
            }
            ct.cswap(tgt[t][0], tgt[t][1], swap);
            MpCt.cneg(tgt[t][0], tgt[t][0], swap);
        }
        long neg = ~MpCt.isPositive(key[0]) | ~MpCt.isPositive(key[1]);
        for (int t = 0; t < tgt.length; t++)
        {
            if (tgt[t] == null)
            {
                continue;
            }
            MpCt.cneg(tgt[t][0], tgt[t][0], neg);
            MpCt.cneg(tgt[t][1], tgt[t][1], neg);
        }
    }

    /**
     * {@code lehmer_gaussian}: Lagrange-Gauss reduce ((AA, CC), (BB, DD)) over Z[i] in place, (EE, FF) riding along
     * when present (a public choice); the result is ordered by norm with Re, Im of AA and BB non-negative.
     */
    private void lehmerGaussian(IbzCt[] AA, IbzCt[] BB, IbzCt[] CC, IbzCt[] DD, IbzCt[] EE, IbzCt[] FF,
        int outerIters, int inBits)
    {
        int[] M = new int[8];
        long[] words = new long[8];
        IbzCt[] TT1 = ct.vec(2), TT2 = ct.vec(2);
        int[] bits = new int[2];

        for (int i = 0; i < outerIters; i++)
        {
            // 1. rough swap on the sizes
            int bitsA = complexSizeInBase2(AA), bitsB = complexSizeInBase2(BB);
            int bitsC = complexSizeInBase2(CC), bitsD = complexSizeInBase2(DD);
            bits[0] = MpCt.max32(bitsA, bitsC);
            bits[1] = MpCt.max32(bitsB, bitsD);
            long swap = -(long)MpCt.ltI32(bits[0], bits[1]);
            complexCondSwap(swap, AA, BB);
            complexCondSwap(swap, CC, DD);
            if (EE != null)
            {
                complexCondSwap(swap, EE, FF);
            }
            swapInts((int)swap, bits, 0, 1);
            int bitsV1 = bits[0], bitsV2 = bits[1];

            // 2. leading-word windows
            int rho = bitsV1 - bitsV2 + 1;
            int bitsFromV1 = MpCt.select32(1 - MpCt.ltI32(bitsV1, DIM2I_W), bitsV1 - DIM2I_W, 0);
            int largeDiff = 1 - MpCt.ltI32(rho, DIM2I_THRESHOLD);
            int bfv2Ideal = MpCt.max0(bitsV2 - (DIM2I_W - DIM2I_THRESHOLD + 1));
            int bitsFromV2 = MpCt.select32(largeDiff, bfv2Ideal, bitsFromV1);
            int extraShift = MpCt.select32(largeDiff, rho - DIM2I_THRESHOLD, 0);

            words[0] = MpCt.extractI64(AA[0], bitsFromV1);
            words[1] = MpCt.extractI64(AA[1], bitsFromV1);
            words[2] = MpCt.extractI64(BB[0], bitsFromV2);
            words[3] = MpCt.extractI64(BB[1], bitsFromV2);
            words[4] = MpCt.extractI64(CC[0], bitsFromV1);
            words[5] = MpCt.extractI64(CC[1], bitsFromV1);
            words[6] = MpCt.extractI64(DD[0], bitsFromV2);
            words[7] = MpCt.extractI64(DD[1], bitsFromV2);

            // 3. inner reduction, applied to the full entries
            lgGaussianInner(words, M, 1 - largeDiff, bitsFromV1, bitsFromV2);

            applyMatrixGaussian(AA, BB, M, extraShift, TT1, TT2, inBits);
            applyMatrixGaussian(CC, DD, M, extraShift, TT1, TT2, inBits);
            if (EE != null)
            {
                applyMatrixGaussian(EE, FF, M, extraShift, TT1, TT2, inBits);
            }
        }

        // the kernel's last step leaves the larger vector in v1
        complexCondSwap(-1L, AA, BB);
        complexCondSwap(-1L, CC, DD);
        if (EE != null)
        {
            complexCondSwap(-1L, EE, FF);
        }

        orientCanonical(AA, CC, EE, null);
        orientCanonical(BB, DD, FF, null);
    }

    /** {@code ct_zi_hermitian}: h = conj(v1) w1 + p conj(v2) w2, every intermediate truncated to hbits. */
    private void ziHermitian(IbzCt[] h, IbzCt[] v1, IbzCt[] v2, IbzCt[] w1, IbzCt[] w2, int hbits)
    {
        IbzCt t1 = ct.newIbz(), t2 = ct.newIbz(), t3 = ct.newIbz(), acc = ct.newIbz();

        ct.mul(t1, v2[0], w2[0]);
        ct.setBoundCt(t1, hbits);
        ct.mul(t2, v2[1], w2[1]);
        ct.setBoundCt(t2, hbits);
        ct.addAndSetBound(t3, t1, t2, hbits);
        ct.mul(acc, t3, p);
        ct.setBoundCt(acc, hbits);
        ct.mul(t1, v1[0], w1[0]);
        ct.setBoundCt(t1, hbits);
        ct.mul(t2, v1[1], w1[1]);
        ct.setBoundCt(t2, hbits);
        ct.addAndSetBound(t3, t1, t2, hbits);
        ct.addAndSetBound(h[0], t3, acc, hbits);

        ct.mul(t1, v2[0], w2[1]);
        ct.setBoundCt(t1, hbits);
        ct.mul(t2, v2[1], w2[0]);
        ct.setBoundCt(t2, hbits);
        ct.sub(t3, t1, t2);
        ct.setBoundCt(t3, hbits);
        ct.mul(acc, t3, p);
        ct.setBoundCt(acc, hbits);
        ct.mul(t1, v1[0], w1[1]);
        ct.setBoundCt(t1, hbits);
        ct.mul(t2, v1[1], w1[0]);
        ct.setBoundCt(t2, hbits);
        ct.sub(t3, t1, t2);
        ct.setBoundCt(t3, hbits);
        ct.addAndSetBound(h[1], t3, acc, hbits);
    }

    /** {@code ct_complex_from_rows}. */
    private void complexFromRows(IbzCt[] out, Ibz re, Ibz im, int wbits)
    {
        out[0].set(re);
        ct.setBoundCt(out[0], wbits);
        out[1].set(im);
        ct.setBoundCt(out[1], wbits);
    }

    /** {@code ct_complex_set_bound}. */
    private void complexSetBound(IbzCt[] a, int wbits)
    {
        ct.setBoundCt(a[0], wbits);
        ct.setBoundCt(a[1], wbits);
    }

    /** {@code quat_write_zi_column_pair}: column c = (z1, z2), column c + 1 = i (z1, z2). */
    private void writeZiColumnPair(IbzCt[][] basis, int c, IbzCt[] z1, IbzCt[] z2, int wbits)
    {
        MpCt.copy(basis[0][c], z1[0]);
        MpCt.copy(basis[1][c], z1[1]);
        MpCt.copy(basis[2][c], z2[0]);
        MpCt.copy(basis[3][c], z2[1]);

        MpCt.neg(basis[0][c + 1], z1[1]);
        MpCt.copy(basis[1][c + 1], z1[0]);
        MpCt.neg(basis[2][c + 1], z2[1]);
        MpCt.copy(basis[3][c + 1], z2[0]);

        for (int r = 0; r < 4; r++)
        {
            ct.setBoundCt(basis[r][c], wbits);
            ct.setBoundCt(basis[r][c + 1], wbits);
        }
    }

    /**
     * {@code quat_lll_reduce_O0_ideal}: the reduced basis v1, i v1, v2, i v2 of an O0-ideal in inert HNF (denominator
     * 2) whose entries are below 2^bound, by a Lagrange-Gauss reduction over Z[i] of the norm |z1|^2 + s^2 |z2|^2,
     * s = floor(sqrt(p)), with v2 oriented by its Hermitian product with v1.
     */
    void reduceO0Ideal(QuatLattice reduced, QuatLattice hnf, int bound)
    {
        Object enclosing = MpCt.openArena();
        try
        {
            reduceO0IdealImpl(reduced, hnf, bound);
        }
        finally
        {
            MpCt.closeArena(enclosing);
        }
    }

    private void reduceO0IdealImpl(QuatLattice reduced, QuatLattice hnf, int bound)
    {
        IbzCt s = sqrtP;
        int inBits = Math.max(bound, cfg.quatSqrtPBits + 1);
        int wbits = LllConfig.dim2ValBits(inBits);
        int hbits = cfg.dim2iHermBits(inBits);

        IbzCt[] AA = ct.vec(2), BB = ct.vec(2), CC = ct.vec(2), DD = ct.vec(2), EE = ct.vec(2), FF = ct.vec(2);
        complexFromRows(AA, hnf.basis[0][0], hnf.basis[1][0], wbits);
        complexFromRows(EE, hnf.basis[2][0], hnf.basis[3][0], wbits);
        complexFromRows(BB, hnf.basis[0][2], hnf.basis[1][2], wbits);
        complexFromRows(FF, hnf.basis[2][2], hnf.basis[3][2], wbits);

        ct.mul(CC[0], EE[0], s);
        ct.setBoundCt(CC[0], wbits);
        ct.mul(CC[1], EE[1], s);
        ct.setBoundCt(CC[1], wbits);
        ct.mul(DD[0], FF[0], s);
        ct.setBoundCt(DD[0], wbits);
        ct.mul(DD[1], FF[1], s);
        ct.setBoundCt(DD[1], wbits);

        lehmerGaussian(AA, BB, CC, DD, EE, FF, cfg.dim2iOuterIts(inBits), inBits);

        IbzCt[] H = ct.vec(2);
        ziHermitian(H, AA, EE, BB, FF, hbits);
        orientCanonical(H, BB, DD, FF);

        complexSetBound(AA, wbits);
        complexSetBound(BB, wbits);
        complexSetBound(CC, wbits);
        complexSetBound(DD, wbits);
        complexSetBound(EE, wbits);
        complexSetBound(FF, wbits);

        IbzCt[][] out = ct.mat(4, 4);
        writeZiColumnPair(out, 0, AA, EE, wbits);
        writeZiColumnPair(out, 2, BB, FF, wbits);
        for (int r = 0; r < 4; r++)
        {
            for (int c = 0; c < 4; c++)
            {
                out[r][c].copyTo(reduced.basis[r][c]);
            }
        }
        reduced.denom.v = hnf.denom.v;
        reduced.denom.bitlen = hnf.denom.bitlen;
    }
}
