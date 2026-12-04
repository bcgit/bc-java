package org.bouncycastle.pqc.crypto.sqisign;

import java.math.BigInteger;

import org.bouncycastle.util.BigIntegers;

/**
 * x-only arithmetic on Montgomery curves over the field of one parameter set: port of {@code src/ec/ref/lvlx/ec.c}.
 * <p>
 * Each method follows its C function step for step. That matters beyond the values: the projective coordinates a
 * method returns feed square roots and normalisations further on, so the representative, not only the point, has
 * to agree with C. Outputs may alias inputs exactly where the C function allows it.
 * </p>
 * <p>
 * The C predicates return masks; the ones here return {@code boolean}, because every caller tests them as booleans
 * ({@code ec_is_equal} even returns 1 rather than a mask when both points are finite and equal). They combine the
 * masks as C does, without short-circuiting, and test the result once.
 * </p>
 * <p>
 * As in C, the arithmetic runs in time independent of secret values: the scalars of {@link #mul},
 * {@link #biscalarMul} and {@link #ladder3pt} are read as limb arrays over a number of bits fixed by the caller, and
 * every choice that depends on their bits is a masked selection or swap. The branches that remain test what C treats
 * as public: whether a curve is normalised or has A = 0, and whether the input points let the formulas apply. The
 * exception is the conversion of the {@link BigInteger} scalars of {@link #mul} and {@link #biscalarMul} to limb
 * arrays, which C's callers do before the call and which takes time that depends on their size.
 * {@link #biscalarMulVerif} is variable time, as in C, and only takes public input.
 * </p>
 */
final class EcArith
{
    private final Fp2Field gf;
    /** {@code NWORDS_ORDER * RADIX}: the bits {@link #ladder3pt} runs over, as C's 64-bit build does. */
    private final int orderBits;

    EcArith(Fp2Field gf, int orderBits)
    {
        this.gf = gf;
        this.orderBits = orderBits;
    }

    /**
     * The low {@code bits} bits of k, the two's complement ones for a negative k, as little-endian 32-bit limbs: what
     * the C callers pass after {@code ibz_to_digit_array}. Like that conversion this is not constant time; the ladders
     * that read the limbs are.
     */
    static int[] scalarLimbs(BigInteger k, int bits)
    {
        int[] s = new int[(bits + 31) >>> 5];
        BigInteger t = lowBits(k, bits);
        for (int i = 0; i < s.length; i++)
        {
            s[i] = t.intValue();
            t = t.shiftRight(32);
        }
        return s;
    }

    /** Bit i of the limbs s. */
    private static int bit(int[] s, int i)
    {
        return (s[i >>> 5] >>> (i & 31)) & 1;
    }

    /** a and b swapped when mask is all ones. */
    private static void cswapLimbs(int[] a, int[] b, int mask)
    {
        for (int i = 0; i < a.length; i++)
        {
            int t = mask & (a[i] ^ b[i]);
            a[i] ^= t;
            b[i] ^= t;
        }
    }

    /** s >> 1, in place. */
    private static void shiftRightOne(int[] s)
    {
        for (int i = 0; i < s.length - 1; i++)
        {
            s[i] = (s[i] >>> 1) | (s[i + 1] << 31);
        }
        s[s.length - 1] >>>= 1;
    }

    /** (s - 1) mod 2^bits. */
    private static int[] minusOne(int[] s, int bits)
    {
        int[] r = new int[s.length];
        long borrow = -1;
        for (int i = 0; i < s.length; i++)
        {
            borrow += s[i] & 0xFFFFFFFFL;
            r[i] = (int)borrow;
            borrow >>= 32;
        }
        if ((bits & 31) != 0)
        {
            r[r.length - 1] &= (1 << (bits & 31)) - 1;
        }
        return r;
    }

    /** select_point: Q = P1 if option == 0, Q = P2 if option is all ones. */
    private void selectPoint(EcPoint Q, EcPoint P1, EcPoint P2, int option)
    {
        gf.fp2Select(Q.x, P1.x, P2.x, option);
        gf.fp2Select(Q.z, P1.z, P2.z, option);
    }

    private static void swapPoints(EcPoint P, EcPoint Q)
    {
        EcPoint temp = EcPoint.copyOf(P);
        EcPoint.copy(P, Q);
        EcPoint.copy(Q, temp);
    }

    /** cswap_points: swaps P and Q if option is all ones. */
    private void cswapPoints(EcPoint P, EcPoint Q, int option)
    {
        gf.fp2Cswap(P.x, Q.x, option);
        gf.fp2Cswap(P.z, Q.z, option);
    }

    /** {@code ec_normalize_point}: (X : Z) -> (X/Z : 1). */
    void normalizePoint(EcPoint P)
    {
        gf.fp2Inv(P.z);
        gf.fp2Mul(P.x, P.x, P.z);
        gf.fp2SetOne(P.z);
    }

    /** {@code ec_normalize_curve}: (A : C) -> (A/C : 1). */
    void normalizeCurve(EcCurve E)
    {
        gf.fp2Inv(E.C);
        gf.fp2Mul(E.A, E.A, E.C);
        gf.fp2SetOne(E.C);
    }

    /** {@code ec_curve_normalize_A24}: computes A24 = ((A + 2C) / 4C : 1) unless it is already there. */
    void curveNormalizeA24(EcCurve E)
    {
        if (!E.isA24ComputedAndNormalized)
        {
            // A24 = (A + 2C : 4C)
            gf.fp2Add(E.A24.z, E.C, E.C);
            gf.fp2Add(E.A24.x, E.A, E.A24.z);
            gf.fp2Add(E.A24.z, E.A24.z, E.A24.z);

            normalizePoint(E.A24);
            E.isA24ComputedAndNormalized = true;
        }
    }

    /** {@code ec_normalize_curve_and_A24}: (A : C) -> (A/C : 1), then A24 = ((A + 2) / 4 : 1) unless already there. */
    void normalizeCurveAndA24(EcCurve E)
    {
        if (gf.fp2IsOne(E.C) == 0)
        {
            normalizeCurve(E);
        }

        if (!E.isA24ComputedAndNormalized)
        {
            gf.fp2AddOne(E.A24.x, E.A);
            gf.fp2AddOne(E.A24.x, E.A24.x);
            gf.fpCopy(E.A24.x.im, E.A.im);

            gf.fp2Half(E.A24.x, E.A24.x);
            gf.fp2Half(E.A24.x, E.A24.x);
            gf.fp2SetOne(E.A24.z);

            E.isA24ComputedAndNormalized = true;
        }
    }

    /** {@code ec_is_zero}: whether P is the point at infinity. */
    boolean isZero(EcPoint P)
    {
        return gf.fp2IsZero(P.z) != 0;
    }

    /** {@code ec_has_zero_coordinate}. */
    boolean hasZeroCoordinate(EcPoint P)
    {
        return (gf.fp2IsZero(P.x) | gf.fp2IsZero(P.z)) != 0;
    }

    /** {@code ec_is_equal}: equality of points in (X : Z) coordinates. */
    boolean isEqual(EcPoint P, EcPoint Q)
    {
        int lZero = gf.fp2IsZero(P.z);
        int rZero = gf.fp2IsZero(Q.z);

        Fp2 t0 = new Fp2(), t1 = new Fp2();
        gf.fp2Mul(t0, P.x, Q.z);
        gf.fp2Mul(t1, P.z, Q.x);
        int lrEqual = gf.fp2IsEqual(t0, t1);

        return ((lZero & rZero) | (~lZero & ~rZero & lrEqual)) != 0;
    }

    /** {@code ec_is_two_torsion}: whether P is a point of order exactly 2. */
    boolean isTwoTorsion(EcPoint P, EcCurve E)
    {
        if (isZero(P))
        {
            return false;
        }

        Fp2 t0 = new Fp2(), t1 = new Fp2(), t2 = new Fp2();
        gf.fp2Add(t0, P.x, P.z);
        gf.fp2Sqr(t0, t0);
        gf.fp2Sub(t1, P.x, P.z);
        gf.fp2Sqr(t1, t1);
        gf.fp2Sub(t2, t0, t1);
        gf.fp2Add(t1, t0, t1);
        gf.fp2Mul(t2, t2, E.A);
        gf.fp2Mul(t1, t1, E.C);
        gf.fp2Add(t1, t1, t1);
        gf.fp2Add(t0, t1, t2); // 4 (C X^2 + C Z^2 + A X Z)

        // two torsion if x or x^2 + Ax + 1 is zero
        return (gf.fp2IsZero(P.x) | gf.fp2IsZero(t0)) != 0;
    }

    /** {@code ec_is_four_torsion}: whether [2]P has order exactly 2, using the A24 held by E. */
    boolean isFourTorsion(EcPoint P, EcCurve E)
    {
        EcPoint test = new EcPoint(gf);
        xDBL_A24(test, P, E.A24, E.isA24ComputedAndNormalized);
        return isTwoTorsion(test, E);
    }

    /** {@code ec_curve_verify_A}: whether A != 2 and A != -2, so that y^2 = x^3 + Ax^2 + x is not singular. */
    boolean curveVerifyA(Fp2 A)
    {
        Fp2 t = new Fp2();
        gf.fp2SetOne(t);
        gf.fpAdd(t.re, t.re, t.re); // t = 2
        if (gf.fp2IsEqual(A, t) != 0)
        {
            return false;
        }
        gf.fpNeg(t.re, t.re); // t = -2
        return gf.fp2IsEqual(A, t) == 0;
    }

    /** {@code ec_curve_init_from_A}: E = (A : 1) with A24 not computed; returns {@link #curveVerifyA(Fp2)}. */
    boolean curveInitFromA(EcCurve E, Fp2 A)
    {
        EcCurve.copy(E, new EcCurve(gf));
        gf.fp2Copy(E.A, A);
        return curveVerifyA(A);
    }

    /** {@code ec_xDBL_E0}: Q = [2]P on E0 : y^2 = x^3 + x. */
    void xDBL_E0(EcPoint Q, EcPoint P)
    {
        Fp2 t0 = new Fp2(), t1 = new Fp2(), t2 = new Fp2();

        gf.fp2Add(t0, P.x, P.z);
        gf.fp2Sqr(t0, t0);
        gf.fp2Sub(t1, P.x, P.z);
        gf.fp2Sqr(t1, t1);
        gf.fp2Sub(t2, t0, t1);
        gf.fp2Add(t1, t1, t1);
        gf.fp2Mul(Q.x, t0, t1);
        gf.fp2Add(Q.z, t1, t2);
        gf.fp2Mul(Q.z, Q.z, t2);
    }

    /**
     * {@code ec_xDBL}: Q = [2]P on the curve (A : C), given here as {@code a} and {@code c} (C passes the curve
     * itself cast to a point, so that AC.x = A and AC.z = C).
     */
    void xDBL(EcPoint Q, EcPoint P, Fp2 a, Fp2 c)
    {
        Fp2 t0 = new Fp2(), t1 = new Fp2(), t2 = new Fp2(), t3 = new Fp2();

        gf.fp2Add(t0, P.x, P.z);
        gf.fp2Sqr(t0, t0);
        gf.fp2Sub(t1, P.x, P.z);
        gf.fp2Sqr(t1, t1);
        gf.fp2Sub(t2, t0, t1);
        gf.fp2Add(t3, c, c);
        gf.fp2Mul(t1, t1, t3);
        gf.fp2Add(t1, t1, t1);
        gf.fp2Mul(Q.x, t0, t1);
        gf.fp2Add(t0, t3, a);
        gf.fp2Mul(t0, t0, t2);
        gf.fp2Add(t0, t0, t1);
        gf.fp2Mul(Q.z, t0, t2);
    }

    /**
     * {@code ec_xDBL_A24}: Q = [2]P given A24 = (A + 2C : 4C), or ((A + 2C) / 4C : 1) when {@code a24Normalized}
     * (then A24.z is not read).
     */
    void xDBL_A24(EcPoint Q, EcPoint P, EcPoint A24, boolean a24Normalized)
    {
        Fp2 t0 = new Fp2(), t1 = new Fp2(), t2 = new Fp2();

        gf.fp2Add(t0, P.x, P.z);
        gf.fp2Sqr(t0, t0);
        gf.fp2Sub(t1, P.x, P.z);
        gf.fp2Sqr(t1, t1);
        gf.fp2Sub(t2, t0, t1);
        if (!a24Normalized)
        {
            gf.fp2Mul(t1, t1, A24.z);
        }
        gf.fp2Mul(Q.x, t0, t1);
        gf.fp2Mul(t0, t2, A24.x);
        gf.fp2Add(t0, t0, t1);
        gf.fp2Mul(Q.z, t0, t2);
    }

    /** {@code ec_xADD}: R = P + Q given PQ = P - Q. */
    void xADD(EcPoint R, EcPoint P, EcPoint Q, EcPoint PQ)
    {
        Fp2 t0 = new Fp2(), t1 = new Fp2(), t2 = new Fp2(), t3 = new Fp2();

        gf.fp2Add(t0, P.x, P.z);
        gf.fp2Sub(t1, P.x, P.z);
        gf.fp2Add(t2, Q.x, Q.z);
        gf.fp2Sub(t3, Q.x, Q.z);
        gf.fp2Mul(t0, t0, t3);
        gf.fp2Mul(t1, t1, t2);
        gf.fp2Add(t2, t0, t1);
        gf.fp2Sub(t3, t0, t1);
        gf.fp2Sqr(t2, t2);
        gf.fp2Sqr(t3, t3);
        gf.fp2Mul(t2, PQ.z, t2);
        gf.fp2Mul(R.z, PQ.x, t3);
        gf.fp2Copy(R.x, t2);
    }

    /**
     * {@code ec_xDBLADD}: R = [2]P and S = P + Q given PQ = P - Q. Only A24.x is read: A24 is meant to be
     * ((A + 2C) / 4C : 1).
     */
    void xDBLADD(EcPoint R, EcPoint S, EcPoint P, EcPoint Q, EcPoint PQ, EcPoint A24)
    {
        Fp2 t0 = new Fp2(), t1 = new Fp2(), t2 = new Fp2();

        gf.fp2Add(t0, P.x, P.z);
        gf.fp2Sub(t1, P.x, P.z);
        gf.fp2Sqr(R.x, t0);
        gf.fp2Sub(t2, Q.x, Q.z);
        gf.fp2Add(S.x, Q.x, Q.z);
        gf.fp2Mul(t0, t0, t2);
        gf.fp2Sqr(R.z, t1);
        gf.fp2Mul(t1, t1, S.x);
        gf.fp2Sub(t2, R.x, R.z);
        gf.fp2Mul(R.x, R.x, R.z);
        gf.fp2Mul(S.x, A24.x, t2);
        gf.fp2Sub(S.z, t0, t1);
        gf.fp2Add(R.z, R.z, S.x);
        gf.fp2Add(S.x, t0, t1);
        gf.fp2Mul(R.z, R.z, t2);
        gf.fp2Sqr(S.z, S.z);
        gf.fp2Sqr(S.x, S.x);
        gf.fp2Mul(S.z, S.z, PQ.x);
        gf.fp2Mul(S.x, S.x, PQ.z);
    }

    /**
     * xMUL, the Montgomery ladder: Q = [k]P over the low {@code kbits} bits of k. As in C, when the curve's A24 is
     * not normalised the ladder uses A24 = (A + 2C : 4C) and {@link #xDBLADD} reads only its x-coordinate; every
     * caller normalises the curve first.
     */
    private void xMUL(EcPoint Q, EcPoint P, int[] k, int kbits, EcCurve curve)
    {
        EcPoint R0 = new EcPoint(gf), R1 = new EcPoint(gf), A24 = new EcPoint(gf);

        if (!curve.isA24ComputedAndNormalized)
        {
            // A24 = (A + 2C : 4C)
            gf.fp2Add(A24.x, curve.C, curve.C);
            gf.fp2Add(A24.z, A24.x, A24.x);
            gf.fp2Add(A24.x, A24.x, curve.A);
        }
        else
        {
            gf.fp2Copy(A24.x, curve.A24.x);
            gf.fp2Copy(A24.z, curve.A24.z);
        }

        // R0 = (1 : 0), R1 = P
        gf.fp2Copy(R1.x, P.x);
        gf.fp2Copy(R1.z, P.z);

        int prevbit = 0;
        for (int i = kbits - 1; i >= 0; i--)
        {
            int b = bit(k, i);
            int swap = b ^ prevbit;
            prevbit = b;

            cswapPoints(R0, R1, -swap);
            xDBLADD(R0, R1, R0, R1, P, A24);
        }
        cswapPoints(R0, R1, -prevbit);

        gf.fp2Copy(Q.x, R0.x);
        gf.fp2Copy(Q.z, R0.z);
    }

    /**
     * xDBLMUL, the Montgomery bi-ladder: S = [k]P + [l]Q given PQ = P - Q, for k, l below 2^kbits. Returns false,
     * leaving S unchanged, where the differential addition formulas do not apply.
     */
    private boolean xDBLMUL(EcPoint S, EcPoint P, int[] k, EcPoint Q, int[] l, EcPoint PQ, int kbits, EcCurve curve)
    {
        // differential additions formulas are invalid in this case; C makes this validity bit public
        int invalidInput = gf.fp2IsZero(P.x) | gf.fp2IsZero(P.z) | gf.fp2IsZero(Q.x) | gf.fp2IsZero(Q.z)
            | gf.fp2IsZero(PQ.x) | gf.fp2IsZero(PQ.z);
        if (invalidInput != 0)
        {
            return false;
        }

        // Derive sigma according to parity
        int bitk0 = k[0] & 1;
        int bitl0 = l[0] & 1;
        int maskk = -bitk0; // parity masks: 0 if even, otherwise all ones
        int maskl = -bitl0;
        int[] sigma = new int[2];
        sigma[0] = bitk0 ^ 1;
        sigma[1] = bitl0 ^ 1;
        int evens = sigma[0] + sigma[1]; // count number of even scalars
        int mevens = -(evens & 1); // all ones if exactly one scalar is even

        // If k and l are both even or both odd, pick sigma = (0, 1)
        sigma[0] = sigma[0] & mevens;
        sigma[1] = (sigma[1] & mevens) | (1 & ~mevens);

        // Convert even scalars to odd: k - 1 taken mod 2^kbits, so that k = 0 gives 2^kbits - 1
        int[] kt = minusOne(k, kbits);
        int[] lt = minusOne(l, kbits);
        int[] tmp = (int[])k.clone();
        cswapLimbs(kt, tmp, maskk);
        tmp = (int[])l.clone();
        cswapLimbs(lt, tmp, maskl);

        // Scalar recoding
        int[] r = new int[2 * kbits];
        int preSigma = 0;
        for (int i = 0; i < kbits; i++)
        {
            // If sigma[0] = 1 swap k_t and l_t
            cswapLimbs(kt, lt, -(sigma[0] ^ preSigma));

            int bs1Ip1, bs2Ip1;
            if (i == kbits - 1)
            {
                bs1Ip1 = 0;
                bs2Ip1 = 0;
            }
            else
            {
                bs1Ip1 = kt[0] & 1;
                shiftRightOne(kt);
                bs2Ip1 = lt[0] & 1;
                shiftRightOne(lt);
            }
            int bs1I = kt[0] & 1;
            int bs2I = lt[0] & 1;

            r[2 * i] = bs1I ^ bs1Ip1;
            r[2 * i + 1] = bs2I ^ bs2Ip1;

            // Revert sigma if second bit, r_(2i+1), is 1
            preSigma = sigma[0];
            maskk = -r[2 * i + 1];
            int temp = ((sigma[0] ^ sigma[1]) & maskk) ^ sigma[0];
            sigma[1] = ((sigma[1] ^ sigma[0]) & maskk) ^ sigma[1];
            sigma[0] = temp;
        }

        // Point initialization
        EcPoint[] R = new EcPoint[]{ new EcPoint(gf), new EcPoint(gf), new EcPoint(gf) };
        EcPoint[] T = new EcPoint[]{ new EcPoint(gf), new EcPoint(gf), new EcPoint(gf) };
        maskk = -sigma[0];
        selectPoint(R[1], P, Q, maskk);
        selectPoint(R[2], Q, P, maskk);

        EcPoint diff1a = EcPoint.copyOf(R[1]);
        EcPoint diff1b = EcPoint.copyOf(R[2]);

        // Initialize DIFF2a <- P+Q, DIFF2b <- P-Q
        xADD(R[2], R[1], R[2], PQ);
        if (hasZeroCoordinate(R[2]))
        {
            return false; // non valid formulas; C makes this validity bit public
        }

        EcPoint diff2a = EcPoint.copyOf(R[2]);
        EcPoint diff2b = EcPoint.copyOf(PQ);

        // whether A = 0 is a public property of the curve, as in C
        boolean aIsZero = gf.fp2IsZero(curve.A) != 0;

        // Main loop
        for (int i = kbits - 1; i >= 0; i--)
        {
            int h = r[2 * i] + r[2 * i + 1]; // in {0, 1, 2}
            maskk = -(h & 1);
            selectPoint(T[0], R[0], R[1], maskk);
            maskk = -(h >> 1);
            selectPoint(T[0], T[0], R[2], maskk);
            if (aIsZero)
            {
                xDBL_E0(T[0], T[0]);
            }
            else
            {
                xDBL_A24(T[0], T[0], curve.A24, true);
            }

            maskk = -r[2 * i + 1]; // in {0, 1}
            selectPoint(T[1], R[0], R[1], maskk);
            selectPoint(T[2], R[1], R[2], maskk);

            cswapPoints(diff1a, diff1b, maskk);
            xADD(T[1], T[1], T[2], diff1a);
            xADD(T[2], R[0], R[2], diff2a);

            // If hw (mod 2) = 1 then swap DIFF2a and DIFF2b
            maskk = -(h & 1);
            cswapPoints(diff2a, diff2b, maskk);

            // R <- T
            EcPoint.copy(R[0], T[0]);
            EcPoint.copy(R[1], T[1]);
            EcPoint.copy(R[2], T[2]);
        }

        // Output R[evens]
        selectPoint(S, R[0], R[1], mevens);

        maskk = -(bitk0 & bitl0);
        selectPoint(S, S, R[2], maskk);
        return true;
    }

    /**
     * {@code ec_ladder3pt}: R = P + [m]Q given PQ = P - Q, with the curve's A24 normalised, for 0 &lt;= m &lt;
     * 2^{@code orderBits}. As in C it runs over every bit of its {@code NWORDS_ORDER}-word scalar. Returns false,
     * leaving R unchanged, if A24 is not normalised or PQ has a zero coordinate.
     */
    boolean ladder3pt(EcPoint R, BigInteger m, EcPoint P, EcPoint Q, EcPoint PQ, EcCurve E)
    {
        if (gf.fp2IsOne(E.A24.z) == 0)
        {
            return false;
        }
        // Formulas are not valid in that case
        if (hasZeroCoordinate(PQ))
        {
            return false;
        }

        EcPoint X0 = EcPoint.copyOf(Q);
        EcPoint X1 = EcPoint.copyOf(P);
        EcPoint X2 = EcPoint.copyOf(PQ);

        int[] s = scalarLimbs(m, orderBits);
        for (int i = 0; i < orderBits; i++)
        {
            int swap = bit(s, i) - 1;
            cswapPoints(X1, X2, swap);
            xDBLADD(X0, X1, X0, X1, X2, E.A24);
            cswapPoints(X1, X2, swap);
        }
        EcPoint.copy(R, X1);
        return true;
    }

    /** {@code ec_dbl}: res = [2]P. */
    void dbl(EcPoint res, EcPoint P, EcCurve curve)
    {
        // If A24 = ((A+2)/4 : 1) we save multiplications
        if (curve.isA24ComputedAndNormalized)
        {
            xDBL_A24(res, P, curve.A24, true);
        }
        else
        {
            // Otherwise we compute A24 on the fly for doubling
            xDBL(res, P, curve.A, curve.C);
        }
    }

    /** {@code ec_dbl_iter}: res = [2^n]P; normalises the curve's A24 first when n > 50. */
    void dblIter(EcPoint res, int n, EcPoint P, EcCurve curve)
    {
        if (n == 0)
        {
            EcPoint.copy(res, P);
            return;
        }

        // When the chain is long enough, we should normalise A24
        if (n > 50)
        {
            curveNormalizeA24(curve);
        }

        // When A24 is normalized we can save some multiplications
        if (curve.isA24ComputedAndNormalized)
        {
            xDBL_A24(res, P, curve.A24, true);
            for (int i = 0; i < n - 1; i++)
            {
                xDBL_A24(res, res, curve.A24, true);
            }
        }
        else
        {
            // Otherwise we do normal doubling
            xDBL(res, P, curve.A, curve.C);
            for (int i = 0; i < n - 1; i++)
            {
                xDBL(res, res, curve.A, curve.C);
            }
        }
    }

    /** {@code ec_dbl_iter_basis}: doubles P, Q and P - Q of B n times each. */
    void dblIterBasis(EcBasis res, int n, EcBasis B, EcCurve curve)
    {
        dblIter(res.P, n, B.P, curve);
        dblIter(res.Q, n, B.Q, curve);
        dblIter(res.PmQ, n, B.PmQ, curve);
    }

    /** {@code ec_mul}: res = [scalar]P over the low kbits bits of scalar; normalises A24 first when kbits > 50. */
    void mul(EcPoint res, BigInteger scalar, int kbits, EcPoint P, EcCurve curve)
    {
        // For large scalars it's worth normalising anyway
        if (kbits > 50)
        {
            curveNormalizeA24(curve);
        }

        xMUL(res, P, scalarLimbs(scalar, kbits), kbits, curve);
    }

    /**
     * {@code ec_biscalar_mul}: res = [scalarP]P + [scalarQ]Q for the basis PQ, over the low kbits bits of the
     * scalars. Returns false, leaving res unchanged, if P - Q is the point at infinity or the formulas do not apply.
     */
    boolean biscalarMul(EcPoint res, BigInteger scalarP, BigInteger scalarQ, int kbits, EcBasis PQ, EcCurve curve)
    {
        if (gf.fp2IsZero(PQ.PmQ.z) != 0)
        {
            return false;
        }

        // Differential additions behave badly when PmQ = (0:1), so we need to treat this case specifically. Since we
        // assume P, Q are a basis, this can happen only if kbits == 1
        if (kbits == 1)
        {
            // Sanity check: our basis should be given by 2-torsion points
            if (!isTwoTorsion(PQ.P, curve) || !isTwoTorsion(PQ.Q, curve) || !isTwoTorsion(PQ.PmQ, curve))
            {
                return false;
            }
            // res <- (1:0), P, Q or PmQ according to the scalar parity bits
            int bP = scalarLimbs(scalarP, 1)[0];
            int bQ = scalarLimbs(scalarQ, 1)[0];
            EcPoint T0 = new EcPoint(gf), T1 = new EcPoint(gf);
            selectPoint(T0, T0, PQ.Q, -bQ); // bP = 0: (1:0) or Q
            selectPoint(T1, PQ.P, PQ.PmQ, -bQ); // bP = 1: P or PmQ
            selectPoint(res, T0, T1, -bP);
            return true;
        }
        else
        {
            EcCurve E = EcCurve.copyOf(curve);
            int[] k = scalarLimbs(scalarP, kbits);
            int[] l = scalarLimbs(scalarQ, kbits);

            if (gf.fp2IsZero(curve.A) == 0)
            {
                // If A is not zero normalize
                curveNormalizeA24(E);
            }
            return xDBLMUL(res, PQ.P, k, PQ.Q, l, PQ.PmQ, kbits, E);
        }
    }

    /**
     * {@code ec_biscalar_mul_verif}: res = [scalarP]P + [scalarQ]Q for the basis PQ, over the low kbits bits of the
     * scalars, adapted from Algorithm 9 (EUCLID2D) of eprint 2017/212 - faster than {@link #biscalarMul} and variable
     * time, for verification. Returns false, leaving res unchanged, if both scalars are zero or the differential
     * addition formulas meet a zero coordinate. Normalises the curve's A24 when A != 0.
     */
    boolean biscalarMulVerif(EcPoint res, BigInteger scalarP, BigInteger scalarQ, int kbits, EcBasis PQ,
        EcCurve curve)
    {
        // Differential addition formulas are invalid when P, Q or P-Q have zero coordinates.
        if (hasZeroCoordinate(PQ.P) || hasZeroCoordinate(PQ.Q) || hasZeroCoordinate(PQ.PmQ))
        {
            return false;
        }

        BigInteger s0 = lowBits(scalarP, kbits);
        BigInteger s1 = lowBits(scalarQ, kbits);

        if (s0.signum() == 0 && s1.signum() == 0)
        {
            return false;
        }

        EcPoint x0 = EcPoint.copyOf(PQ.P);
        EcPoint x1 = EcPoint.copyOf(PQ.Q);
        EcPoint xdiff = EcPoint.copyOf(PQ.PmQ);
        EcPoint xtmp = new EcPoint(gf);

        if (gf.fp2IsZero(curve.A) == 0)
        {
            // If A is not zero normalize
            curveNormalizeA24(curve);
        }

        while (s0.signum() != 0)
        {
            if (s1.compareTo(s0) < 0)
            {
                BigInteger t = s0;
                s0 = s1;
                s1 = t;
                swapPoints(x0, x1);
            }
            BigInteger t0 = s0.shiftLeft(2); // t0 = 4*s0
            if (s1.compareTo(t0) < 0)
            {
                s1 = s1.subtract(s0);
                EcPoint.copy(xtmp, x0);
                xADD(x0, x1, x0, xdiff);
                EcPoint.copy(xdiff, xtmp);
                if (hasZeroCoordinate(x0))
                {
                    return false; // non valid formulas
                }
            }
            else if (s1.testBit(0) == s0.testBit(0))
            {
                s1 = s1.subtract(s0).shiftRight(1);
                xADD(x0, x1, x0, xdiff);
                xDBL_A24(x1, x1, curve.A24, curve.isA24ComputedAndNormalized);
                if (hasZeroCoordinate(x0) || hasZeroCoordinate(x1))
                {
                    return false; // non valid formulas
                }
            }
            else if (!s1.testBit(0))
            {
                s1 = s1.shiftRight(1);
                xADD(xdiff, x1, xdiff, x0);
                xDBL_A24(x1, x1, curve.A24, curve.isA24ComputedAndNormalized);
                if (hasZeroCoordinate(xdiff) || hasZeroCoordinate(x1))
                {
                    return false; // non valid formulas
                }
            }
            else
            {
                s0 = s0.shiftRight(1);
                xADD(xdiff, x0, xdiff, x1);
                xDBL_A24(x0, x0, curve.A24, curve.isA24ComputedAndNormalized);
                if (hasZeroCoordinate(xdiff) || hasZeroCoordinate(x0))
                {
                    return false; // non valid formulas
                }
            }
        }

        while (!s1.testBit(0))
        {
            s1 = s1.shiftRight(1);
            xDBL_A24(x1, x1, curve.A24, curve.isA24ComputedAndNormalized);
        }

        if (!s1.equals(BigIntegers.ONE))
        {
            mul(x1, s1, kbits, x1, curve);
        }

        if (hasZeroCoordinate(x1))
        {
            return false; // non valid formulas
        }

        EcPoint.copy(res, x1);
        return true;
    }

    /**
     * {@code ec_points_to_bary_coordinates}: given P, Q and P - Q, returns (u, v, w) with P + Q = (u - v : w) and
     * P - Q = (u + v : w).
     */
    void pointsToBaryCoordinates(EcBaryCoordinates uvw, EcPoint P, EcPoint Q, EcPoint PmQ)
    {
        Fp2 t0 = new Fp2(), t1 = new Fp2(), t2 = new Fp2(), t3 = new Fp2();

        gf.fp2Add(t0, P.x, P.z); // t0 = xP + zP
        gf.fp2Sub(t1, P.x, P.z); // t1 = xP - zP
        gf.fp2Add(t2, Q.x, Q.z); // t2 = xQ + zQ
        gf.fp2Sub(t3, Q.x, Q.z); // t3 = xQ - zQ
        gf.fp2Mul(t0, t0, t3); // t0 = (xP + zP)(xQ - zQ)
        gf.fp2Mul(t1, t1, t2); // t1 = (xP - zP)(xQ + zQ)
        gf.fp2Add(t2, t1, t0); // t2 = lambda
        gf.fp2Sub(t3, t1, t0); // t3 = mu
        gf.fp2Mul(t0, PmQ.z, t2); // t0 = lambda * z_{PmQ}
        gf.fp2Sqr(t0, t0); // t0 = (lambda * z_{PmQ})^2
        gf.fp2Mul(t1, t3, PmQ.x); // t1 = mu * x_{PmQ}
        gf.fp2Mul(t2, t3, PmQ.z); // t2 = mu * z_{PmQ}
        gf.fp2Sqr(t3, t1); // t3 = (mu * x_{PmQ})^2

        gf.fp2Add(uvw.u, t3, t0); // u = (mu * x_{PmQ})^2 + (lambda * z_{PmQ})^2
        gf.fp2Sub(uvw.v, t3, t0); // v = (mu * x_{PmQ})^2 - (lambda * z_{PmQ})^2
        gf.fp2Mul(uvw.w, t1, t2); // w = mu^2 * z_{PmQ} * x_{PmQ}
        gf.fp2Add(uvw.w, uvw.w, uvw.w); // w = 2(mu^2 * z_{PmQ} * x_{PmQ})
    }

    /** {@code ibz_copy_bits}: the low {@code bits} bits of x, the two's complement ones for a negative x. */
    static BigInteger lowBits(BigInteger x, int bits)
    {
        return x.and(BigIntegers.ONE.shiftLeft(bits).subtract(BigIntegers.ONE));
    }
}
