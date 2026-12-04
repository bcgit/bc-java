package org.bouncycastle.pqc.crypto.sqisign;

/**
 * The gluing isogeny, the first step of a chain of (2, 2)-isogenies, from a product E1 x E2 to an abelian surface in
 * theta coordinates: port of {@code src/hd/ref/lvlx/gluing.c}.
 * <p>
 * The kernel points are doubled with x-only ladders that keep ([2^k]P, [2^k - 1]P), the change of theta coordinates
 * comes from the "symmetric elements" of the 4-torsion, and the kernel points of higher order are pushed through the
 * gluing from barycentric coordinates. The later steps depend on the projective representatives this produces, so
 * they follow the C code exactly.
 * </p>
 */
final class HdGluing
{
    /** What {@link #startChain} returns when the gluing fails; {@link HdChain} then stops. */
    static final int FAILED = -2;

    private final Fp2Field gf;
    private final EcArith ec;
    private final HdTheta theta;

    HdGluing(Fp2Field gf, EcArith ec, HdTheta theta)
    {
        this.gf = gf;
        this.ec = ec;
        this.theta = theta;
    }

    /** {@code gluing_symmetric_element_t}: the entries 00, 01 and 10 of a 2 x 2 matrix. */
    static final class SymmetricElement
    {
        final Fp2 s00 = new Fp2();
        final Fp2 s01 = new Fp2();
        final Fp2 s10 = new Fp2();
    }

    /** {@code gluing_symmetric_element_basis_t}: three symmetric elements and their common determinant delta. */
    static final class SymmetricElementBasis
    {
        final Fp2 delta = new Fp2();
        final SymmetricElement g1 = new SymmetricElement();
        final SymmetricElement g2 = new SymmetricElement();
        final SymmetricElement g3 = new SymmetricElement();
    }

    /**
     * {@code verify_two_torsion}: whether K1_2 and K2_2 are of order exactly 2 in each component and independent in
     * each component. Only a malformed signature fails it.
     */
    private boolean verifyTwoTorsion(ThetaCouplePoint K1_2, ThetaCouplePoint K2_2, ThetaCoupleCurve E12)
    {
        // First check if all points in K1_2 or K2_2 are exactly two torsion
        // if they are not then the points did not have order 8 when we started gluing
        if (!ec.isTwoTorsion(K1_2.P1, E12.E1) || !ec.isTwoTorsion(K1_2.P2, E12.E2)
            || !ec.isTwoTorsion(K2_2.P1, E12.E1) || !ec.isTwoTorsion(K2_2.P2, E12.E2))
        {
            return false;
        }

        // Now ensure that P1, Q1 and P2, Q2 are independent. For points of order two this means that they're not the
        // same
        if (ec.isEqual(K1_2.P1, K2_2.P1) || ec.isEqual(K1_2.P2, K2_2.P2))
        {
            return false;
        }

        return true;
    }

    /**
     * {@code gluing_special_xDBLADD}: R = [2]P and S = P + Q for PQ = P - Q = (XPQ : 1) and the normalised A24 =
     * ((A + 2C) / 4C : 1); only the x-coordinates of PQ and A24 are read.
     */
    private void specialXDBLADD(EcPoint R, EcPoint S, EcPoint P, EcPoint Q, EcPoint PQ, EcPoint A24)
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
    }

    /**
     * {@code batch_ec_normalise_points}: (X : Z) -> (X/Z : 1) for pts[0..len) with one inversion. As in C, a point
     * with Z = 0 makes every point (0 : 1).
     */
    private void batchEcNormalisePoints(EcPoint[] pts, int len)
    {
        Fp2[] mem = new Fp2[len];
        for (int i = 0; i < len; i++)
        {
            mem[i] = new Fp2();
            gf.fp2Copy(mem[i], pts[i].z);
        }
        gf.fp2BatchedInv(mem, len);
        for (int i = 0; i < len; i++)
        {
            gf.fp2Mul(pts[i].x, pts[i].x, mem[i]);
            gf.fp2SetOne(pts[i].z);
        }
    }

    /**
     * {@code gluing_ladder}: for P = [2^k]D, Q = [2^k - 1]D and PmQ = D = (X : 1), sets Reven = [2^(k + pow2)]D and
     * Rodd = [2^(k + pow2) - 1]D, by pow2 doublings each combined with a differential addition. The curve's A24 must
     * be normalised.
     */
    void ladder(EcPoint Reven, EcPoint Rodd, EcPoint P, EcPoint Q, EcPoint PmQ, int pow2, EcCurve curve)
    {
        EcPoint R0 = new EcPoint(gf), R1 = new EcPoint(gf);

        // R1 <- P, R0 <- Q
        gf.fp2Copy(R1.x, P.x);
        gf.fp2Copy(R1.z, P.z);
        gf.fp2Copy(R0.x, Q.x);
        gf.fp2Copy(R0.z, Q.z);

        // Main loop
        for (int i = pow2; i > 0; i--)
        {
            specialXDBLADD(R1, R0, R1, R0, PmQ, curve.A24);
        }

        gf.fp2Copy(Reven.x, R1.x);
        gf.fp2Copy(Reven.z, R1.z);
        gf.fp2Copy(Rodd.x, R0.x);
        gf.fp2Copy(Rodd.z, R0.z);
    }

    /**
     * {@code gluing_double_kernel_couple_points}: for in = ([2^k]P, [2^k - 1]P) and diff = P,
     * out = ([2^(k + pow2)]P, [2^(k + pow2) - 1]P).
     */
    private void doubleKernelCouplePoints(ThetaCouplePoint out, ThetaCouplePoint in, EcPoint diff, int pow2,
        EcCurve E)
    {
        ladder(out.P1, out.P2, in.P1, in.P2, diff, pow2, E);
    }

    /**
     * {@code gluing_apply_change_coord}: res = M P; the last column is skipped when ptNotZero is false (P.t is known
     * to be zero). res may alias P.
     */
    private void applyChangeCoord(ThetaPoint res, Fp2[][] M, ThetaPoint P, boolean ptNotZero)
    {
        Fp2 x1 = new Fp2();
        ThetaPoint temp = new ThetaPoint();

        gf.fp2Mul(temp.x, P.x, M[0][0]);
        gf.fp2Mul(x1, P.y, M[0][1]);
        gf.fp2Add(temp.x, temp.x, x1);
        gf.fp2Mul(x1, P.z, M[0][2]);
        gf.fp2Add(temp.x, temp.x, x1);

        gf.fp2Mul(temp.y, P.x, M[1][0]);
        gf.fp2Mul(x1, P.y, M[1][1]);
        gf.fp2Add(temp.y, temp.y, x1);
        gf.fp2Mul(x1, P.z, M[1][2]);
        gf.fp2Add(temp.y, temp.y, x1);

        gf.fp2Mul(temp.z, P.x, M[2][0]);
        gf.fp2Mul(x1, P.y, M[2][1]);
        gf.fp2Add(temp.z, temp.z, x1);
        gf.fp2Mul(x1, P.z, M[2][2]);
        gf.fp2Add(temp.z, temp.z, x1);

        gf.fp2Mul(temp.t, P.x, M[3][0]);
        gf.fp2Mul(x1, P.y, M[3][1]);
        gf.fp2Add(temp.t, temp.t, x1);
        gf.fp2Mul(x1, P.z, M[3][2]);
        gf.fp2Add(temp.t, temp.t, x1);

        if (ptNotZero)
        {
            gf.fp2Mul(x1, P.t, M[0][3]);
            gf.fp2Add(temp.x, temp.x, x1);

            gf.fp2Mul(x1, P.t, M[1][3]);
            gf.fp2Add(temp.y, temp.y, x1);

            gf.fp2Mul(x1, P.t, M[2][3]);
            gf.fp2Add(temp.z, temp.z, x1);

            gf.fp2Mul(x1, P.t, M[3][3]);
            gf.fp2Add(temp.t, temp.t, x1);
        }

        ThetaPoint.copy(res, temp);
    }

    /**
     * {@code gluing_couple_point_to_theta}: the theta point of the couple T = ((x1 : z1), (x2 : z2)), the product
     * theta point (x1 x2 : x1 z2 : z1 x2 : z1 z2) moved by M.
     */
    void couplePointToTheta(ThetaPoint out, Fp2[][] M, ThetaCouplePoint T)
    {
        ThetaPoint nullPoint = new ThetaPoint();

        // null_point = (a : b : c : d)
        // a = P1.x P2.x, b = P1.x P2.z, c = P1.z P2.x, d = P1.z P2.z
        gf.fp2Mul(nullPoint.x, T.P1.x, T.P2.x);
        gf.fp2Mul(nullPoint.y, T.P1.x, T.P2.z);
        gf.fp2Mul(nullPoint.z, T.P2.x, T.P1.z);
        gf.fp2Mul(nullPoint.t, T.P1.z, T.P2.z);

        // Apply the basis change
        applyChangeCoord(out, M, nullPoint, true);
    }

    /** {@code ct_eq_mask}: all ones if a == b, else 0, by bit arithmetic as in C. */
    private static int ctEqMask(int a, int b)
    {
        int d = a ^ b;
        return ((d | -d) >>> 31) - 1;
    }

    /**
     * {@code compute_symmetric_element}: for a basis T1_4, T2_4 of E[4], the symmetric elements above T1_4, T2_4 and
     * their sum, from which the theta structure induced by them is built.
     * <p>
     * Exactly one of T1_4, T2_4 and T1_4 + T2_4 lies above (0, 0), with x = 1 or x = -1; the case is recorded in pos
     * (0/1: T1_4 with x = 1/-1, 2/3: T2_4, 4/5: the sum, 255 if none) and selects how the three elements are laid
     * out. The method returns pos, which C keeps local, so that the tests can check every case is reached.
     * </p>
     */
    int computeSymmetricElement(SymmetricElementBasis basis, EcPoint T1_4, EcPoint T2_4)
    {
        Fp2 r1 = new Fp2(), r2 = new Fp2(), s1 = new Fp2(), s2 = new Fp2(), tmp1 = new Fp2(), tmp2 = new Fp2();
        int pos = 255;

        // Test if T1_4 or T2_4 is canonical one
        gf.fp2Add(r1, T1_4.x, T1_4.z);
        gf.fp2Sub(s1, T1_4.x, T1_4.z);
        gf.fp2Add(r2, T2_4.x, T2_4.z);
        gf.fp2Sub(s2, T2_4.x, T2_4.z);

        pos ^= (pos ^ 0) & gf.fp2IsZero(s1);
        pos ^= (pos ^ 1) & gf.fp2IsZero(r1);
        pos ^= (pos ^ 2) & gf.fp2IsZero(s2);
        pos ^= (pos ^ 3) & gf.fp2IsZero(r2);

        // Test if T1_4 + T2_4 is canonical point
        gf.fp2Mul(s2, r1, s2); // s2 =  (x1 + z1)(x2 - z2)
        gf.fp2MulByI(r1, s2, 1); // r1 = i(x1 + z1)(x2 - z2)
        gf.fp2Mul(r2, r2, s1); // r2 =  (x1 - z1)(x2 + z2)

        gf.fp2Add(s1, r1, r2);
        gf.fp2Sub(s2, r1, r2);
        pos ^= (pos ^ 4) & gf.fp2IsZero(s1);
        pos ^= (pos ^ 5) & gf.fp2IsZero(s2);

        gf.fp2Copy(tmp1, T1_4.x);
        gf.fp2Copy(tmp2, T1_4.z);
        gf.fp2Select(tmp1, tmp1, T2_4.x, ctEqMask(pos >>> 1, 0)); // pos == 0 or 1
        gf.fp2Select(tmp2, tmp2, T2_4.z, ctEqMask(pos >>> 1, 0));
        gf.fp2Sqr(s1, tmp1);
        gf.fp2Sqr(s2, tmp2);
        gf.fp2Sub(basis.delta, s1, s2); // delta = x2^2 - z2^2
        gf.fp2Add(r1, s1, s2); // r1 = x2^2 +z2^2
        gf.fp2Mul(r2, tmp1, tmp2);
        gf.fp2Add(r2, r2, r2); // r2 = 2x2z2

        // g1 = (-r1,-r2),(r2,r1)
        gf.fp2Neg(basis.g1.s00, r1);
        gf.fp2Copy(basis.g1.s01, r2);
        gf.fp2Neg(basis.g1.s10, r2);

        // g2 = (0,-d),(-d,0)
        gf.fp2SetZero(basis.g2.s00);
        gf.fp2Neg(basis.g2.s01, basis.delta);
        // g2 = (0,d),(d,0)
        gf.fp2Select(basis.g2.s01, basis.g2.s01, basis.delta, -(pos & 1));
        gf.fp2Copy(basis.g2.s10, basis.g2.s01);

        // g1 = (-r1,-r2), (r2,r1); g2 = (0,-d),(-d,0)
        gf.fp2Cswap(basis.g1.s00, basis.g2.s00, ctEqMask(pos >>> 1, 0)); // pos == 0 or 1
        gf.fp2Cswap(basis.g1.s01, basis.g2.s01, ctEqMask(pos >>> 1, 0));
        gf.fp2Cswap(basis.g1.s10, basis.g2.s10, ctEqMask(pos >>> 1, 0));

        // g3 = (ir2,ir1),(-ir1,-ir2)
        int flg1 = (ctEqMask(pos, 0) | ctEqMask(pos, 3) | ctEqMask(pos, 4)) & 1;
        // g3 = (-ir2,-ir1),(ir1,ir2)
        int flg2 = (ctEqMask(pos, 1) | ctEqMask(pos, 2) | ctEqMask(pos, 5)) & 1;
        gf.fp2MulByI(basis.g3.s00, r2, flg1);
        gf.fp2MulByI(basis.g3.s01, r1, flg2);
        gf.fp2MulByI(basis.g3.s10, r1, flg1);

        // g2 = (-ir2,-ir1),(ir1,ir2); g3 = (0,-d),(-d,0)
        gf.fp2Cswap(basis.g2.s00, basis.g3.s00, ctEqMask(pos >>> 1, 2)); // pos == 4 or 5
        gf.fp2Cswap(basis.g2.s01, basis.g3.s01, ctEqMask(pos >>> 1, 2));
        gf.fp2Cswap(basis.g2.s10, basis.g3.s10, ctEqMask(pos >>> 1, 2));

        return pos;
    }

    /**
     * {@code gluing_basis_compute}: the change of theta coordinates M for the gluing whose kernel lies above the
     * 4-torsion K1_4, K2_4 of E1 x E2.
     */
    void basisCompute(Fp2[][] M, ThetaCouplePoint K1_4, ThetaCouplePoint K2_4)
    {
        // Compute the four 2x2 matrices for the action by translation on the four points:
        SymmetricElementBasis basis1 = new SymmetricElementBasis(), basis2 = new SymmetricElementBasis();
        Fp2 delta12 = new Fp2(), tmp1 = new Fp2();

        computeSymmetricElement(basis1, K1_4.P1, K2_4.P1);
        computeSymmetricElement(basis2, K1_4.P2, K2_4.P2);

        gf.fp2Mul(delta12, basis1.delta, basis2.delta);

        // Compute the first row
        gf.fp2Copy(M[0][0], delta12);
        gf.fp2Mul(tmp1, basis1.g1.s00, basis2.g1.s00);
        gf.fp2Add(M[0][0], M[0][0], tmp1);
        gf.fp2Mul(tmp1, basis1.g2.s00, basis2.g2.s00);
        gf.fp2Add(M[0][0], M[0][0], tmp1);
        gf.fp2Mul(tmp1, basis1.g3.s00, basis2.g3.s00);
        gf.fp2Sub(M[0][0], M[0][0], tmp1);

        gf.fp2Mul(M[0][1], basis1.g1.s00, basis2.g1.s01);
        gf.fp2Mul(tmp1, basis1.g2.s00, basis2.g2.s01);
        gf.fp2Add(M[0][1], M[0][1], tmp1);
        gf.fp2Mul(tmp1, basis1.g3.s00, basis2.g3.s01);
        gf.fp2Sub(M[0][1], M[0][1], tmp1);

        gf.fp2Mul(M[0][2], basis1.g1.s01, basis2.g1.s00);
        gf.fp2Mul(tmp1, basis1.g2.s01, basis2.g2.s00);
        gf.fp2Add(M[0][2], M[0][2], tmp1);
        gf.fp2Mul(tmp1, basis1.g3.s01, basis2.g3.s00);
        gf.fp2Sub(M[0][2], M[0][2], tmp1);

        gf.fp2Mul(M[0][3], basis1.g1.s01, basis2.g1.s01);
        gf.fp2Mul(tmp1, basis1.g2.s01, basis2.g2.s01);
        gf.fp2Add(M[0][3], M[0][3], tmp1);
        gf.fp2Mul(tmp1, basis1.g3.s01, basis2.g3.s01);
        gf.fp2Sub(M[0][3], M[0][3], tmp1);

        // Compute the second row
        gf.fp2Mul(M[1][0], basis2.g2.s00, M[0][0]);
        gf.fp2Mul(tmp1, basis2.g2.s10, M[0][1]);
        gf.fp2Add(M[1][0], M[1][0], tmp1);

        gf.fp2Mul(M[1][1], basis2.g2.s01, M[0][0]);
        gf.fp2Mul(tmp1, basis2.g2.s00, M[0][1]);
        gf.fp2Sub(M[1][1], M[1][1], tmp1);

        gf.fp2Mul(M[1][2], basis2.g2.s00, M[0][2]);
        gf.fp2Mul(tmp1, basis2.g2.s10, M[0][3]);
        gf.fp2Add(M[1][2], M[1][2], tmp1);

        gf.fp2Mul(M[1][3], basis2.g2.s01, M[0][2]);
        gf.fp2Mul(tmp1, basis2.g2.s00, M[0][3]);
        gf.fp2Sub(M[1][3], M[1][3], tmp1);

        // Compute the third row
        gf.fp2Mul(M[2][0], basis1.g1.s00, M[0][0]);
        gf.fp2Mul(tmp1, basis1.g1.s10, M[0][2]);
        gf.fp2Add(M[2][0], M[2][0], tmp1);

        gf.fp2Mul(M[2][1], basis1.g1.s00, M[0][1]);
        gf.fp2Mul(tmp1, basis1.g1.s10, M[0][3]);
        gf.fp2Add(M[2][1], M[2][1], tmp1);

        gf.fp2Mul(M[2][2], basis1.g1.s01, M[0][0]);
        gf.fp2Mul(tmp1, basis1.g1.s00, M[0][2]);
        gf.fp2Sub(M[2][2], M[2][2], tmp1);

        gf.fp2Mul(M[2][3], basis1.g1.s01, M[0][1]);
        gf.fp2Mul(tmp1, basis1.g1.s00, M[0][3]);
        gf.fp2Sub(M[2][3], M[2][3], tmp1);

        // Compute the last row
        gf.fp2Mul(M[3][0], basis1.g1.s00, M[1][0]);
        gf.fp2Mul(tmp1, basis1.g1.s10, M[1][2]);
        gf.fp2Add(M[3][0], M[3][0], tmp1);

        gf.fp2Mul(M[3][1], basis1.g1.s00, M[1][1]);
        gf.fp2Mul(tmp1, basis1.g1.s10, M[1][3]);
        gf.fp2Add(M[3][1], M[3][1], tmp1);

        gf.fp2Mul(M[3][2], basis1.g1.s01, M[1][0]);
        gf.fp2Mul(tmp1, basis1.g1.s00, M[1][2]);
        gf.fp2Sub(M[3][2], M[3][2], tmp1);

        gf.fp2Mul(M[3][3], basis1.g1.s01, M[1][1]);
        gf.fp2Mul(tmp1, basis1.g1.s00, M[1][3]);
        gf.fp2Sub(M[3][3], M[3][3], tmp1);

        // scalar realignment:
        for (int i = 0; i < 4; i++)
        {
            gf.fp2Mul(M[0][i], M[0][i], delta12);
            gf.fp2Mul(M[1][i], M[1][i], basis1.delta);
            gf.fp2Mul(M[2][i], M[2][i], basis2.delta);
        }
    }

    /**
     * {@code gluing_compute}: the gluing out : E1 x E2 -> A of kernel [4]&lt;K1_8, K2_8&gt; for couples of points of
     * order 8. With verify set it first checks that [4]K1_8 and [4]K2_8 are independent points of order 2. Returns
     * false when a check fails, or when the theta coordinates show the kernel is not one a gluing can have.
     */
    boolean compute(ThetaGluing out, ThetaCoupleCurve E12, ThetaCouplePoint K1_8, ThetaCouplePoint K2_8,
        boolean dualCodomain, boolean verify)
    {
        // Given points in E[8] x E[8] we need the four torsion below
        ThetaCouplePoint K1_4 = new ThetaCouplePoint(gf), K2_4 = new ThetaCouplePoint(gf);
        ThetaCouplePoint K1_2 = new ThetaCouplePoint(gf), K2_2 = new ThetaCouplePoint(gf);

        theta.dblCouplePoint(K1_4, K1_8, E12);
        theta.dblCouplePoint(K2_4, K2_8, E12);
        theta.dblCouplePoint(K1_2, K1_4, E12);
        theta.dblCouplePoint(K2_2, K2_4, E12);

        if (verify)
        {
            if (!verifyTwoTorsion(K1_2, K2_2, E12))
            {
                return false;
            }
        }
        basisCompute(out.M, K1_4, K2_4);

        // apply the base change to the kernel
        ThetaPoint TT1 = new ThetaPoint(), TT2 = new ThetaPoint();

        couplePointToTheta(TT1, out.M, K1_8);
        couplePointToTheta(TT2, out.M, K2_8);

        // compute the codomain
        theta.toSquaredTheta(TT1, TT1);
        theta.toSquaredTheta(TT2, TT2);

        // If the kernel is well formed then TT1.t and TT2.t are zero
        // if they are not, we exit early as the signature we are validating is probably malformed
        int tCoordsZero = gf.fp2IsZero(TT1.t) & gf.fp2IsZero(TT2.t);
        if (tCoordsZero == 0)
        {
            return false;
        }
        // Test our projective factors are non zero
        int projFactorZero = gf.fp2IsZero(TT1.x) | gf.fp2IsZero(TT2.x) | gf.fp2IsZero(TT1.y) | gf.fp2IsZero(TT2.z)
            | gf.fp2IsZero(TT1.z);
        if (projFactorZero != 0)
        {
            return false; // invalid input
        }

        // Projective factor: Ax
        gf.fp2Mul(out.codomain.x, TT1.x, TT2.x);
        gf.fp2Mul(out.codomain.y, TT1.y, TT2.x);
        gf.fp2Mul(out.codomain.z, TT1.x, TT2.z);
        gf.fp2SetZero(out.codomain.t);
        // Projective factor: ABCxz
        gf.fp2Mul(out.invDualThetaNull.x, TT1.y, TT2.z);
        gf.fp2Copy(out.invDualThetaNull.y, out.codomain.z);
        gf.fp2Copy(out.invDualThetaNull.z, out.codomain.y);
        gf.fp2SetZero(out.invDualThetaNull.t);

        // Compute the two components of phi(K1_8) = (x:x:y:y), so inv is (y:y:x:x).
        gf.fp2Mul(out.invImageK1_8.x, TT1.z, out.invDualThetaNull.z);
        gf.fp2Mul(out.invImageK1_8.z, TT1.x, out.invDualThetaNull.x);
        gf.fp2Copy(out.invImageK1_8.y, out.invImageK1_8.x);
        gf.fp2Copy(out.invImageK1_8.t, out.invImageK1_8.z);

        // Compute the two components of phi(K2_8) = (z:w:z:w), so inv is (w:z:w:z)
        gf.fp2Mul(out.invImageK2_8.x, TT2.y, out.invDualThetaNull.y);
        gf.fp2Mul(out.invImageK2_8.y, TT2.x, out.invDualThetaNull.x);
        gf.fp2Copy(out.invImageK2_8.z, out.invImageK2_8.x);
        gf.fp2Copy(out.invImageK2_8.t, out.invImageK2_8.y);

        // compute the final codomain
        if (!dualCodomain)
        {
            theta.hadamard(out.codomain, out.codomain);
        }
        return true;
    }

    /**
     * {@code gluing_eval_point_bary}: the image under phi of the couple (P1, P2) given by the barycentric coordinates
     * addComp1 of (P1, Q1) and addComp2 of (P2, Q2), where auxPointInv is the inverse of the image of (Q1, Q2).
     */
    void evalPointBary(ThetaPoint image, EcBaryCoordinates addComp1, EcBaryCoordinates addComp2, ThetaGluing phi,
        ThetaPoint auxPointInv, boolean dualCodomain)
    {
        ThetaPoint T1 = new ThetaPoint(), T2 = new ThetaPoint();

        // Compute T1 and T2 derived from the cross addition components.
        gf.fp2Mul(T1.x, addComp1.u, addComp2.u); // T1x = u1u2
        gf.fp2Mul(T2.t, addComp1.v, addComp2.v); // T2t = v1v2
        gf.fp2Add(T1.x, T1.x, T2.t); // T1x = u1u2 + v1v2
        gf.fp2Mul(T1.y, addComp1.u, addComp2.w); // T1y = u1w2
        gf.fp2Mul(T1.z, addComp1.w, addComp2.u); // T1z = w1u2
        gf.fp2Mul(T1.t, addComp1.w, addComp2.w); // T1t = w1w2
        gf.fp2Add(T2.x, addComp1.u, addComp1.v); // T2x = (u1+v1)
        gf.fp2Add(T2.y, addComp2.u, addComp2.v); // T2y = (u2+v2)
        gf.fp2Mul(T2.x, T2.x, T2.y); // T2x = (u1+v1)(u2+v2)
        gf.fp2Sub(T2.x, T2.x, T1.x); // T2x = v1u2 + u1v2
        gf.fp2Mul(T2.y, addComp1.v, addComp2.w); // T2y = v1w2
        gf.fp2Mul(T2.z, addComp1.w, addComp2.v); // T2z = w1v2
        gf.fp2SetZero(T2.t); // T2t = 0

        // Apply the basis change and compute their respective square
        // theta(P+Q) = M.T1 - M.T2 and theta(P-Q) = M.T1 + M.T2
        applyChangeCoord(T1, phi.M, T1, true);
        applyChangeCoord(T2, phi.M, T2, false);
        theta.pointwiseSquare(T1, T1);
        theta.pointwiseSquare(T2, T2);

        // the difference between the two is therefore theta(P+Q)theta(P-Q) whose theta_hadamard transform is then the
        // product of the dual theta_points of phi(P) and phi(Q).
        gf.fp2Sub(T1.x, T1.x, T2.x);
        gf.fp2Sub(T1.y, T1.y, T2.y);
        gf.fp2Sub(T1.z, T1.z, T2.z);
        gf.fp2Sub(T1.t, T1.t, T2.t);
        theta.hadamard(T1, T1);

        // Compute (x, y, z, t)
        // As imageK1_8 = (x:x:y:y), its inverse is (y:y:x:x).
        gf.fp2Mul(image.x, T1.x, auxPointInv.x);
        gf.fp2Mul(image.y, T1.y, auxPointInv.y);
        gf.fp2Mul(image.z, T1.z, auxPointInv.z);
        gf.fp2Mul(image.t, T1.t, auxPointInv.t);

        if (!dualCodomain)
        {
            theta.hadamard(image, image);
        }
    }

    /**
     * {@code gluing_eval_point_special_case}: the image under phi of a couple P with one component zero, where the
     * zero coordinate of the dual theta null point does not get in the way. Returns false if the image does not have
     * the zero coordinate it must have.
     */
    boolean evalPointSpecialCase(ThetaPoint image, ThetaCouplePoint P, ThetaGluing phi, boolean dualCodomain)
    {
        ThetaPoint T = new ThetaPoint();

        // Apply the basis change
        couplePointToTheta(T, phi.M, P);

        // Apply the to_squared_theta transform
        theta.toSquaredTheta(T, T);

        // This coordinate should always be 0 in a gluing because D=0. If this is not the case, something went very
        // wrong, so reject
        if (gf.fp2IsZero(T.t) == 0)
        {
            return false;
        }
        // Compute (x, y, z, t)
        gf.fp2Mul(image.x, T.x, phi.invDualThetaNull.x);
        gf.fp2Mul(image.y, T.y, phi.invDualThetaNull.y);
        gf.fp2Mul(image.z, T.z, phi.invDualThetaNull.z);
        gf.fp2SetZero(image.t);

        if (!dualCodomain)
        {
            theta.hadamard(image, image);
        }
        return true;
    }

    /**
     * {@code gluing_start_chain}: computes the gluing firstStep from the kernel ker of order 2^(todo[0] + 2) on E12
     * (whose A24 must be normalised), the images pts of the couples P12[0..numP) (each with a zero component), and
     * the images thetaQ1, thetaQ2 of the multiples of the kernel generators the strategy keeps for the later steps,
     * updating the strategy counts todo. Returns the index of the last kept multiple, -1 if none, or {@link #FAILED}.
     */
    int startChain(ThetaGluing firstStep, ThetaPoint[] thetaQ1, ThetaPoint[] thetaQ2, ThetaPoint[] pts, int[] todo,
        int space, int numP, ThetaCoupleCurve E12, ThetaCouplePoint[] P12, ThetaKernelCouplePoints ker, int mode)
    {
        int current = 0;

        // T_11, T_21 are both over E1, T_12, T_22 are over E2
        ThetaCouplePoint[] T11 = ThetaCouplePoint.newArray(gf, space), T12 = ThetaCouplePoint.newArray(gf, space);
        ThetaCouplePoint[] T21 = ThetaCouplePoint.newArray(gf, space), T22 = ThetaCouplePoint.newArray(gf, space);

        // normalise points
        {
            EcPoint[] kerPts = new EcPoint[4];
            kerPts[0] = EcPoint.copyOf(ker.T1.P1);
            kerPts[1] = EcPoint.copyOf(ker.T1.P2);
            kerPts[2] = EcPoint.copyOf(ker.T2.P1);
            kerPts[3] = EcPoint.copyOf(ker.T2.P2);
            batchEcNormalisePoints(kerPts, 4);

            // init couple point to (P,0); P2 of a new couple point is already (1 : 0)
            EcPoint.copy(T11[0].P1, kerPts[0]);
            EcPoint.copy(T12[0].P1, kerPts[1]);
            EcPoint.copy(T21[0].P1, kerPts[2]);
            EcPoint.copy(T22[0].P1, kerPts[3]);
        }

        while (todo[current] != 1)
        {
            ++current;
            // the gluing isogeny is quite a bit more expensive than the others, so we adjust the usual splitting rule
            // here a little bit: towards the end of the doubling chain it will be cheaper to recompute the doublings
            // after evaluation than to push the intermediate points.
            int numDbls = todo[current - 1] >= 16 ? todo[current - 1] / 2 : todo[current - 1] - 1;
            doubleKernelCouplePoints(T11[current], T11[current - 1], T11[0].P1, numDbls, E12.E1);
            doubleKernelCouplePoints(T12[current], T12[current - 1], T12[0].P1, numDbls, E12.E2);
            doubleKernelCouplePoints(T21[current], T21[current - 1], T21[0].P1, numDbls, E12.E1);
            doubleKernelCouplePoints(T22[current], T22[current - 1], T22[0].P1, numDbls, E12.E2);

            todo[current] = todo[current - 1] - numDbls;
        }

        // kernel points for the remaining isogeny steps

        // compute the gluing isogeny
        ThetaCouplePoint K1_8 = new ThetaCouplePoint(gf), K2_8 = new ThetaCouplePoint(gf);
        EcPoint.copy(K1_8.P1, T11[current].P1);
        EcPoint.copy(K1_8.P2, T12[current].P1);
        EcPoint.copy(K2_8.P1, T21[current].P1);
        EcPoint.copy(K2_8.P2, T22[current].P1);

        if (!compute(firstStep, E12, K1_8, K2_8, false, mode == HdChain.MODE_VERIFY))
        {
            return FAILED;
        }

        // evaluate special points
        for (int j = 0; j < numP; ++j)
        {
            if (!evalPointSpecialCase(pts[j], P12[j], firstStep, false))
            {
                return FAILED;
            }
        }

        // push kernel points through gluing isogeny
        EcBaryCoordinates addComp1 = new EcBaryCoordinates(), addComp2 = new EcBaryCoordinates();

        // compute the first point
        ec.pointsToBaryCoordinates(addComp1, K1_8.P1, T11[0].P1, T11[current].P2); // [2^{f-3}]P, P, [2^{f-3}-1]P
        ec.pointsToBaryCoordinates(addComp2, K1_8.P2, T12[0].P1, T12[current].P2); // [2^{f-3}]Q, Q, [2^{f-3}-1]Q
        evalPointBary(thetaQ1[0], addComp1, addComp2, firstStep, firstStep.invImageK1_8, true);
        ec.pointsToBaryCoordinates(addComp1, K2_8.P1, T21[0].P1, T21[current].P2); // [2^{f-3}]P, P, [2^{f-3}-1]P
        ec.pointsToBaryCoordinates(addComp2, K2_8.P2, T22[0].P1, T22[current].P2); // [2^{f-3}]Q, Q, [2^{f-3}-1]Q
        evalPointBary(thetaQ2[0], addComp1, addComp2, firstStep, firstStep.invImageK2_8, true);
        --todo[0];
        // compute the inverse of both points

        ThetaPoint invPhiK1 = new ThetaPoint(), invPhiK2 = new ThetaPoint();
        theta.invertPoint(invPhiK1, thetaQ1[0]);
        theta.invertPoint(invPhiK2, thetaQ2[0]);
        theta.hadamard(thetaQ1[0], thetaQ1[0]);
        theta.hadamard(thetaQ2[0], thetaQ2[0]);

        for (int j = 1; j < current; ++j)
        {
            ec.pointsToBaryCoordinates(addComp1, T11[j].P1, T11[0].P1, T11[j].P2); //[2^x]P, P, [2^x-1]P
            ec.pointsToBaryCoordinates(addComp2, T12[j].P1, T12[0].P1, T12[j].P2); //[2^x]Q, Q, [2^x-1]Q
            evalPointBary(thetaQ1[j], addComp1, addComp2, firstStep, invPhiK1, false);
            ec.pointsToBaryCoordinates(addComp1, T21[j].P1, T21[0].P1, T21[j].P2); //[2^x]P, P, [2^x-1]P
            ec.pointsToBaryCoordinates(addComp2, T22[j].P1, T22[0].P1, T22[j].P2); //[2^x]Q, Q, [2^x-1]Q
            evalPointBary(thetaQ2[j], addComp1, addComp2, firstStep, invPhiK2, false);
            --todo[j];
        }

        --current;
        return current;
    }
}
