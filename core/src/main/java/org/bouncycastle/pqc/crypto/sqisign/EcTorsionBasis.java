package org.bouncycastle.pqc.crypto.sqisign;

import java.math.BigInteger;

/**
 * Deterministic bases of the 2^f-torsion of a Montgomery curve and the one-byte hints that let the verifier rebuild
 * them quickly: port of {@code src/ec/ref/lvlx/basis.c}.
 * <p>
 * The basis comes from an "entangled" pair (P, Q'). If A is not a square, P = (nA : 1) for the least n &gt;= 1 that
 * puts P on the curve; if it is, P = (-A : 1 + bi) for the least b &gt;= 1 such that 1 + b^2 is not a square in GF(p)
 * and P is on the curve. Either way x(Q') = -(x(P) + A). The hint is n or b shifted left once, the low bit set when
 * A is a square; 0 in the upper seven bits means the search went past 127 and the verifier redoes it from 128. Once
 * the odd cofactor and the surplus powers of 2 are cleared, the basis is (P, P - Q', Q'), where x(P - Q') is the
 * root B_xz - sqrt(...) of a quadratic; P - Q' is the basis point above (0, 0).
 * </p>
 */
final class EcTorsionBasis
{
    /**
     * The most candidates a search for a basis point tries, from where it starts, before it gives up. An honest curve
     * exhausts it with probability below 2^-100; for some curves, which a signature or public key can name, no
     * candidate fits at all.
     */
    private static final int SEARCH_LIMIT = 256;

    private final SQIsignEngine engine;
    private final Fp2Field gf;
    private final EcArith ec;
    private final BigInteger pCofactorFor2f;
    private final int pCofactorFor2fBits;

    EcTorsionBasis(SQIsignEngine engine, EcArith ec)
    {
        this.engine = engine;
        this.gf = engine.gf;
        this.ec = ec;
        this.pCofactorFor2f = BigInteger.valueOf(engine.pCofactorFor2f);
        this.pCofactorFor2fBits = pCofactorFor2f.bitLength();
    }

    /**
     * difference_point: given P and Q, sets PQ and PmQ to the two candidates for x(P +- Q), Bxz + r and Bxz - r over
     * the common denominator Bzz (Proposition 3 of eprint 2017/518); the bases take Bxz - r, unless the correction
     * in {@link #toBasis2fToHint} for a smaller order picks the other. The normalisation by C * conj(C) * conj(Bzz)
     * makes the denominator a fourth power in GF(p).
     */
    private void differencePoint(EcPoint PQ, EcPoint PmQ, EcPoint P, EcPoint Q, EcCurve curve)
    {
        Fp2 bxx = new Fp2(), bxz = new Fp2(), bzz = new Fp2(), t0 = new Fp2(), t1 = new Fp2();

        gf.fp2Mul(t0, P.x, Q.x);
        gf.fp2Mul(t1, P.z, Q.z);
        gf.fp2Sub(bxx, t0, t1);
        gf.fp2Sqr(bxx, bxx);
        gf.fp2Mul(bxx, bxx, curve.C); // C*(P.x*Q.x-P.z*Q.z)^2
        gf.fp2Add(bxz, t0, t1);
        gf.fp2Mul(t0, P.x, Q.z);
        gf.fp2Mul(t1, P.z, Q.x);
        gf.fp2Add(bzz, t0, t1);
        gf.fp2Mul(bxz, bxz, bzz); // (P.x*Q.x+P.z*Q.z)(P.x*Q.z+P.z*Q.x)
        gf.fp2Sub(bzz, t0, t1);
        gf.fp2Sqr(bzz, bzz);
        gf.fp2Mul(bzz, bzz, curve.C); // C*(P.x*Q.z-P.z*Q.x)^2
        gf.fp2Mul(bxz, bxz, curve.C); // C*(P.x*Q.x+P.z*Q.z)(P.x*Q.z+P.z*Q.x)
        gf.fp2Mul(t0, t0, t1);
        gf.fp2Mul(t0, t0, curve.A);
        gf.fp2Add(t0, t0, t0);
        gf.fp2Add(bxz, bxz, t0); // C*(P.x*Q.x+P.z*Q.z)(P.x*Q.z+P.z*Q.x) + 2*A*P.x*Q.z*P.z*Q.x

        // To ensure that the denominator is a fourth power in Fp, we normalize by C*C_bar^2*(P.x*Q.z-P.z*Q.x)bar^2
        gf.fpCopy(t0.re, curve.C.re);
        gf.fpNeg(t0.im, curve.C.im);
        gf.fp2Mul(t0, t0, curve.C); // C * C_bar

        gf.fpCopy(t1.re, bzz.re);
        gf.fpNeg(t1.im, bzz.im);
        gf.fp2Mul(t0, t0, t1); // C*C_bar^2*(P.x*Q.z-P.z*Q.x)bar^2

        gf.fp2Mul(bxx, bxx, t0);
        gf.fp2Mul(bxz, bxz, t0);
        gf.fp2Mul(bzz, bzz, t0);

        // Solving quadratic equation; no need to check t0 is a square, as per the entangled basis algorithm
        gf.fp2Sqr(t0, bxz);
        gf.fp2Mul(t1, bxx, bzz);
        gf.fp2Sub(t0, t0, t1);
        gf.fp2Sqrt(t0);
        gf.fp2Add(PQ.x, bxz, t0);
        gf.fp2Sub(PmQ.x, bxz, t0);
        gf.fp2Copy(PQ.z, bzz);
        gf.fp2Copy(PmQ.z, bzz);
    }

    /** is_on_curve: whether x^3 + Ax^2 + x is a square, for a curve with C = 1. */
    private boolean isOnCurve(Fp2 x, EcCurve curve)
    {
        Fp2 t0 = new Fp2();

        gf.fp2Add(t0, x, curve.A); // x + (A/C)
        gf.fp2Mul(t0, t0, x); // x^2 + (A/C)*x
        gf.fp2AddOne(t0, t0); // x^2 + (A/C)*x + 1
        gf.fp2Mul(t0, t0, x); // x^3 + (A/C)*x^2 + x

        return gf.fp2IsSquare(t0) != 0;
    }

    /** clear_cofactor_for_maximal_even_order: P = [cofactor * 2^(TORSION_EVEN_POWER - f)]P, of order 2^f. */
    private void clearCofactorForMaximalEvenOrder(EcPoint P, EcCurve curve, int f)
    {
        // clear out the odd cofactor to get a point of order 2^n
        ec.mul(P, pCofactorFor2f, pCofactorFor2fBits, P, curve);

        // clear the power of two to get a point of order 2^f
        for (int i = 0; i < engine.f - f; i++)
        {
            ec.xDBL_A24(P, P, curve.A24, curve.isA24ComputedAndNormalized);
        }
    }

    /**
     * find_nqr_factor: P = (-A : 1 + bi) for the first b with 1 + b^2 not a square in GF(p) and the resulting x(P)
     * on the curve, counting from {@code start}. Returns b, or 0 if b exceeds 127; -1 when {@link #SEARCH_LIMIT}
     * values of b find none.
     */
    private int findNqrFactor(EcPoint P, EcCurve curve, int start)
    {
        // n is a uint16_t in C; b = n - 1
        int n = start;
        boolean qrB = true;
        Fp b = new Fp(), tmp = new Fp();
        Fp2 z = new Fp2(), t0 = new Fp2(), t1 = new Fp2();
        boolean found;

        do
        {
            while (qrB)
            {
                if (n - start >= SEARCH_LIMIT)
                {
                    return -1;
                }
                // find b with 1 + b^2 a non-quadratic residue
                gf.fpSetSmall(tmp, n * n + 1);
                qrB = gf.fpIsSquare(tmp) != 0;
                n = (n + 1) & 0xFFFF;
            }

            // for Px := -A/(1 + i*b) to be on the curve is equivalent to A^2*(z-1) - z^2 NQR for z = 1 + i*b
            // t0 = z - 1 = i*b, t1 = z = 1 + i*b
            gf.fpSetSmall(b, n - 1);
            gf.fp2SetZero(t0);
            gf.fp2SetOne(z);
            gf.fpCopy(z.im, b);
            gf.fpCopy(t0.im, b);

            // A^2*(z-1) - z^2
            gf.fp2Sqr(t1, curve.A);
            gf.fp2Mul(t0, t0, t1); // A^2 * (z - 1)
            gf.fp2Sqr(t1, z);
            gf.fp2Sub(t0, t0, t1); // A^2 * (z - 1) - z^2
            found = gf.fp2IsSquare(t0) == 0;

            qrB = true;
        }
        while (!found);

        // set P to -A : (1 + i*b)
        gf.fp2Copy(P.x, curve.A);
        gf.fp2Neg(P.x, P.x);
        gf.fp2Copy(P.z, z);

        // with very low probability n will not fit in 7 bits: hint 0 tells the verifier to search on the fly
        return n <= 128 ? (n - 1) & 0xFF : 0;
    }

    /** PQ_from_nqr: P from {@link #findNqrFactor} and Q = (-(x(P) + A z(P)) : z(P)). */
    private int pqFromNqr(EcPoint P, EcPoint Q, EcCurve curve, int start)
    {
        int hint = findNqrFactor(P, curve, start);

        // Q has x-coordinate -(x(P) + A) which we set projectively as Q = (-(xP + A*zP) : zP)
        gf.fp2Mul(Q.x, curve.A, P.z);
        gf.fp2Add(Q.x, Q.x, P.x);
        gf.fp2Neg(Q.x, Q.x);
        gf.fp2Copy(Q.z, P.z);

        return hint;
    }

    /**
     * {@code find_nA_x_coord}: x = nA for the first n from {@code start} putting x on the curve. Returns n, or 0 if
     * n &gt;= 128; -1 when {@link #SEARCH_LIMIT} values of n find none.
     */
    private int findNAXCoord(Fp2 x, EcCurve curve, int start)
    {
        // n is a uint8_t in C
        int n = start;
        if (n == 1)
        {
            gf.fp2Copy(x, curve.A);
        }
        else
        {
            gf.fp2MulSmall(x, curve.A, n);
        }

        for (int tries = 1; !isOnCurve(x, curve); tries++)
        {
            if (tries >= SEARCH_LIMIT)
            {
                return -1;
            }
            gf.fp2Add(x, x, curve.A);
            n = (n + 1) & 0xFF;
        }

        // with very low probability n will not fit in 7 bits: hint 0 tells the verifier to search on the fly
        return n < 128 ? n : 0;
    }

    /** PQ_from_qr: P = (nA : 1) from {@link #findNAXCoord} and Q = (-(A + x(P)) : 1). */
    private int pqFromQr(EcPoint P, EcPoint Q, EcCurve curve, int start)
    {
        int hint = findNAXCoord(P.x, curve, start);
        gf.fp2SetOne(P.z);

        // Q = (-(A + xP) : 1)
        gf.fp2Add(Q.x, curve.A, P.x);
        gf.fp2Neg(Q.x, Q.x);
        gf.fp2SetOne(Q.z);

        return hint;
    }

    /** ec_basis_E0_2f: the precomputed basis of E0 (A = 0, where the entangled basis does not apply), of order 2^f. */
    private void basisE02f(EcBasis PQ2, EcCurve curve, int f)
    {
        EcPoint P = new EcPoint(gf), Q = new EcPoint(gf);

        // Set P, Q to precomputed (X : 1) values
        gf.fp2Copy(P.x, engine.basisE0Px());
        gf.fp2Copy(Q.x, engine.basisE0Qx());
        gf.fp2SetOne(P.z);
        gf.fp2SetOne(Q.z);

        // clear the power of two to get a point of order 2^f
        for (int i = 0; i < engine.f - f; i++)
        {
            ec.xDBL_E0(P, P);
            ec.xDBL_E0(Q, Q);
        }

        // Set P, Q in the basis and compute x(P - Q)
        EcPoint.copy(PQ2.P, P);
        EcPoint.copy(PQ2.Q, Q);
        differencePoint(P, PQ2.PmQ, PQ2.P, PQ2.Q, curve);
    }

    /**
     * {@code ec_curve_to_basis_2f_to_hint}: PQ2 = the basis (P, Q, P - Q) of E[2^f], Q above (0, 0), returning its
     * hint. The curve is normalised to (A : 1) with A24 computed. When e &gt; 0 (and e &lt; f) the choice of x(P - Q)
     * is made compatible with the order-2^e basis that {@link #toBasis2fFromHint} rebuilds from the hint: the root is
     * taken so that [2^(f - e)](P - Q) is the difference point that call picks. Throws an {@link IllegalStateException}
     * if the search for P gives up, which for the curves key generation and signing produce has negligible
     * probability.
     */
    int toBasis2fToHint(EcBasis PQ2, EcCurve curve, int f, int e)
    {
        // Normalise (A/C : 1) and ((A + 2)/4 : 1)
        ec.normalizeCurveAndA24(curve);

        if (gf.fp2IsZero(curve.A) != 0)
        {
            basisE02f(PQ2, curve, f);
            return 0;
        }

        int hint;
        boolean hintA = gf.fp2IsSquare(curve.A) != 0;

        // Compute the points P, Q
        EcPoint P = new EcPoint(gf), Q = new EcPoint(gf);

        if (!hintA)
        {
            // when A is NQR we allow x(P) to be a multiple n*A of A
            hint = pqFromQr(P, Q, curve, 1);
        }
        else
        {
            // when A is QR we instead have to find (1 + b^2) a NQR such that P = (-A : (1 + i*b))
            hint = pqFromNqr(P, Q, curve, 1);
        }
        if (hint < 0)
        {
            throw new IllegalStateException("SQIsign torsion basis: no point found");
        }

        // clear out the odd cofactor to get a point of order 2^f
        clearCofactorForMaximalEvenOrder(P, curve, f);
        clearCofactorForMaximalEvenOrder(Q, curve, f);

        // compute PmQ, set PmQ to Q to ensure Q above (0,0)
        EcPoint.copy(PQ2.P, P);
        EcPoint.copy(PQ2.PmQ, Q);
        differencePoint(P, PQ2.Q, PQ2.P, PQ2.PmQ, curve);

        if (e > 0)
        {
            // PQ2.Q holds our P - Q candidate and P the other root; Q = 2^(f-e) (P - Q), Q2 = 2^(f-e) (P + Q)
            EcPoint Q2 = new EcPoint(gf);
            ec.dblIter(Q, f - e, PQ2.Q, curve);
            ec.dblIter(Q2, f - e, P, curve);

            Fp2 t0 = new Fp2(), t1 = new Fp2(), t2 = new Fp2();

            // Compute (Q.x Q2.z - Q2.x Q.z) Qbar.z Q2bar.z N(Q.z) N(Q2.z)
            gf.fp2Mul(t0, Q.x, Q2.z);
            gf.fp2Mul(t1, Q2.x, Q.z);
            gf.fp2Sub(t0, t0, t1);

            gf.fp2Mul(t1, Q.z, Q2.z);
            gf.fpCopy(t2.re, t1.re);
            gf.fpNeg(t2.im, t1.im);
            gf.fp2Sqr(t2, t2);
            gf.fp2Mul(t1, t1, t2);
            gf.fp2Mul(t0, t0, t1);

            gf.fp2Sqr(t1, t0);
            gf.fp2Sqrt(t1);
            gf.fp2Select(PQ2.Q.x, PQ2.Q.x, P.x, gf.fp2IsEqual(t0, t1));
        }

        // compress hint_A and hint into a single byte, hint_A in the low bit
        return ((hint << 1) | (hintA ? 1 : 0)) & 0xFF;
    }

    /**
     * {@code ec_curve_to_basis_2f_from_hint}: PQ2 = the basis of E[2^f] that {@link #toBasis2fToHint} produced along
     * with {@code hint}. The curve is normalised to (A : 1) with A24 computed. The hint is not checked here: a bad hint
     * shows up later, as a failed verification. Returns false when the search a hint of 0 calls for gives up.
     */
    boolean toBasis2fFromHint(EcBasis PQ2, EcCurve curve, int f, int hint)
    {
        // Normalise (A/C : 1) and ((A + 2)/4 : 1)
        ec.normalizeCurveAndA24(curve);

        if (gf.fp2IsZero(curve.A) != 0)
        {
            basisE02f(PQ2, curve, f);
            return true;
        }

        // The LSB of hint encodes whether A is a QR, the remaining 7 bits are used to find a valid x(P)
        boolean hintA = (hint & 1) != 0;
        int hintP = (hint & 0xFF) >>> 1;

        // Compute the points P, Q
        EcPoint P = new EcPoint(gf), Q = new EcPoint(gf);

        if (hintP == 0)
        {
            // no point was found in 128 attempts: search again, starting at 128
            int found = !hintA ? pqFromQr(P, Q, curve, 128) : pqFromNqr(P, Q, curve, 128);
            if (found < 0)
            {
                return false;
            }
        }
        else
        {
            if (!hintA)
            {
                // when A is NQR, we have found n such that x(P) = n*A
                gf.fp2MulSmall(P.x, curve.A, hintP);
                gf.fp2SetOne(P.z);

                // set xQ to -(xP + A)
                gf.fp2Add(Q.x, curve.A, P.x);
                gf.fp2Neg(Q.x, Q.x);
                gf.fp2SetOne(Q.z);
            }
            else
            {
                // when A is QR we have found b such that (1 + b^2) is a NQR in Fp, so x(P) = -A / (1 + i*b)
                gf.fpSetOne(P.z.re);
                gf.fpSetSmall(P.z.im, hintP);

                gf.fp2Copy(P.x, curve.A);
                gf.fp2Neg(P.x, P.x);

                gf.fp2Mul(Q.x, curve.A, P.z);
                gf.fp2Add(Q.x, Q.x, P.x);
                gf.fp2Neg(Q.x, Q.x);
                gf.fp2Copy(Q.z, P.z);
            }
        }

        // clear out the odd cofactor to get a point of order 2^f
        clearCofactorForMaximalEvenOrder(P, curve, f);
        clearCofactorForMaximalEvenOrder(Q, curve, f);

        // compute PmQ, set PmQ to Q to ensure Q above (0,0)
        EcPoint.copy(PQ2.P, P);
        EcPoint.copy(PQ2.PmQ, Q);
        differencePoint(P, PQ2.Q, PQ2.P, PQ2.PmQ, curve);

        return true;
    }
}
