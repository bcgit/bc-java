package org.bouncycastle.pqc.crypto.sqisign;

import java.math.BigInteger;

/**
 * Between ideals of the maximal order O0 and isogenies from E0: port of {@code src/id2iso/ref/lvlx/id2iso.c} and
 * {@code dim2id2iso.c}.
 * <p>
 * An ideal I of O0 becomes its isogeny (the codomain and the images of the basis of E0[2^f]) through qlapoty and one
 * chain of (2, 2)-isogenies: qlapoty finds beta1 in I and an endomorphism theta with d1 + d2 = 2^(f - 2), d1 =
 * norm(beta1) / norm(I), and the kernel ([theta / d1] B0, B0) on E0 x E0, B0 the basis of E0[2^f], defines a chain of
 * length f - 2 whose second codomain curve is the codomain of I; the images of [beta1 / d1] B0 on it are the images
 * of B0. The other functions move between bases and matrices: the action of an endomorphism of E0 on B0, a kernel
 * given by its coordinates on B0 to its ideal of norm 2^f, and change-of-basis matrices from Tate-pairing discrete
 * logarithms.
 * </p>
 */
final class Id2Iso
{
    private final Fp2Field gf;
    private final Mp mp;
    private final QuatArith arith;
    private final QuatLattices lat;
    private final QuatIdeals ideals;
    private final QuatQlapoty qlapoty;
    private final EcArith ec;
    private final EcPairing pairing;
    private final HdChain hd;
    private final SQIsignEngine engine;

    /** {@code TORSION_EVEN_POWER}. */
    private final int f;
    /** {@code CHALLENGE_POWER}. */
    private final int lambda;
    /** {@code QUAT_qlapoty_used_power_of_two}. */
    private final int usedTorsion;
    /** {@code NWORDS_ORDER} words of 64 bits: the width of the discrete logarithms. */
    private final int orderBits;
    /** {@code TWO_TO_CHALLENGE_BITS}. */
    private final Ibz twoToChallengeBits;
    /** {@code ACTION_I}, {@code ACTION_J}, {@code ACTION_GEN2}, {@code ACTION_GEN3}, {@code ACTION_GEN4}: read only. */
    private final Ibz[][] actionI;
    private final Ibz[][] actionJ;
    private final Ibz[][] actionGen2;
    private final Ibz[][] actionGen3;
    private final Ibz[][] actionGen4;

    Id2Iso(SQIsignEngine engine)
    {
        this.engine = engine;
        this.gf = engine.gf;
        this.mp = engine.mp;
        this.arith = engine.quatArith;
        this.lat = engine.quatLattices;
        this.ideals = engine.quatIdeals;
        this.qlapoty = engine.qlapoty;
        this.ec = engine.ec;
        this.pairing = engine.ecPairing;
        this.hd = engine.hd;
        this.f = engine.f;
        this.lambda = engine.lambda;
        this.usedTorsion = engine.qlapotyUsedPowerOfTwo;
        this.orderBits = engine.orderBits;
        this.twoToChallengeBits = Ibz.constant(engine.twoToChallengeBits);
        this.actionI = action(engine, SQIsignEngine.ACTION_I);
        this.actionJ = action(engine, SQIsignEngine.ACTION_J);
        this.actionGen2 = action(engine, SQIsignEngine.ACTION_GEN2);
        this.actionGen3 = action(engine, SQIsignEngine.ACTION_GEN3);
        this.actionGen4 = action(engine, SQIsignEngine.ACTION_GEN4);
    }

    /** An action matrix as C stores it: every entry with bound bitsize + 1. */
    private static Ibz[][] action(SQIsignEngine engine, int which)
    {
        Ibz[][] m = new Ibz[2][2];
        for (int i = 0; i < 2; i++)
        {
            for (int j = 0; j < 2; j++)
            {
                m[i][j] = Ibz.constant(engine.action(which, i, j));
            }
        }
        return m;
    }

    /** {@code CURVE_E0}: y^2 = x^3 + x, (A : C) = (0 : 1), with A24 = (1/2 : 1) computed as in the C table. */
    EcCurve curveE0()
    {
        EcCurve E0 = new EcCurve(gf);
        ec.curveNormalizeA24(E0);
        return E0;
    }

    /** {@code BASIS_EVEN}: the basis (P, Q, P - Q) of E0[2^f], each point (x : 1). */
    EcBasis basisEven()
    {
        EcBasis B = new EcBasis(gf);
        gf.fp2Copy(B.P.x, engine.basisE0Px());
        gf.fp2SetOne(B.P.z);
        gf.fp2Copy(B.Q.x, engine.basisE0Qx());
        gf.fp2SetOne(B.Q.z);
        gf.fp2Copy(B.PmQ.x, engine.basisE0PmQx());
        gf.fp2SetOne(B.PmQ.z);
        return B;
    }

    // ---- id2iso.c ----------------------------------------------------------------------------------------------

    /**
     * {@code id2iso_matrix_application_even_basis}: bas = (P, Q) of E[2^f] replaced by ([a]P + [b]Q, [c]P + [d]Q)
     * for mat = [[a, c], [b, d]], and P - Q by its image too when lastPoint is set (otherwise left as it was). The
     * entries of mat are reduced modulo 2^f in place, as in C. A scalar multiplication the formulas cannot do leaves
     * its point unchanged.
     */
    void matrixApplicationEvenBasis(EcBasis bas, EcCurve E, Ibz[][] mat, int f, boolean lastPoint)
    {
        Ibz tmp = new Ibz(), powTwo = new Ibz();
        mp.mul2exp(powTwo, Mp.CONST_ONE, f);

        EcBasis tmpBas = EcBasis.copyOf(bas);

        // reduction mod 2^f
        mp.mod(mat[0][0], mat[0][0], powTwo);
        mp.mod(mat[0][1], mat[0][1], powTwo);
        mp.mod(mat[1][0], mat[1][0], powTwo);
        mp.mod(mat[1][1], mat[1][1], powTwo);

        // For a matrix [[a, c], [b, d]] we compute:
        //
        // first basis element R = [a]P + [b]Q
        ec.biscalarMul(bas.P, mat[0][0].v, mat[1][0].v, f, tmpBas, E);

        // second basis element S = [c]P + [d]Q
        ec.biscalarMul(bas.Q, mat[0][1].v, mat[1][1].v, f, tmpBas, E);

        if (lastPoint)
        {
            // Their difference R - S = [a - c]P + [b - d]Q
            mp.sub(tmp, mat[0][0], mat[0][1]);
            mp.mod(tmp, tmp, powTwo);
            BigInteger s0 = tmp.v;
            mp.sub(tmp, mat[1][0], mat[1][1]);
            mp.mod(tmp, tmp, powTwo);
            ec.biscalarMul(bas.PmQ, s0, tmp.v, f, tmpBas, E);
        }
    }

    /**
     * {@code id2iso_endomorphism_application_even_basis}: bas, a basis of E0[2^f] such as {@link #basisEven}, replaced
     * by its image under theta, an element of O0 whose content is odd: theta = content * (c0 + c1 gen2 + c2 gen3 +
     * c3 gen4) on the basis (1, i, (i + j)/2, (1 + ij)/2) of O0 acts on B0 by the matrix content * (c0 + c1 ACTION_GEN2
     * + c2 ACTION_GEN3 + c3 ACTION_GEN4) modulo 2^f. E only serves the scalar multiplications.
     */
    void endomorphismApplicationEvenBasis(EcBasis bas, EcCurve E, QuatAlgElem theta, int f, boolean lastPoint)
    {
        Ibz tmp = new Ibz(), twoE = new Ibz(), content = new Ibz();
        Ibz[] coeffs = Ibz.vec(4);
        Ibz[][] mat = Ibz.mat(2, 2);

        // decomposing theta on the basis
        mp.mul2exp(twoE, Mp.CONST_ONE, f);
        arith.makePrimitive(coeffs, content, theta, lat.maxordO0);
        for (int i = 0; i < 4; i++)
        {
            mp.mod(coeffs[i], coeffs[i], twoE);
        }
        mp.mod(content, content, twoE);

        mp.set(mat[0][0], 0, 0);
        mp.set(mat[0][1], 0, 0);
        mp.set(mat[1][0], 0, 0);
        mp.set(mat[1][1], 0, 0);

        // computing the matrix
        for (int i = 0; i < 2; ++i)
        {
            mp.add(mat[i][i], mat[i][i], coeffs[0]);
            for (int j = 0; j < 2; ++j)
            {
                mp.mul(tmp, actionGen2[i][j], coeffs[1]);
                mp.add(mat[i][j], mat[i][j], tmp);
                mp.mod(mat[i][j], mat[i][j], twoE);
                mp.mul(tmp, actionGen3[i][j], coeffs[2]);
                mp.add(mat[i][j], mat[i][j], tmp);
                mp.mod(mat[i][j], mat[i][j], twoE);
                mp.mul(tmp, actionGen4[i][j], coeffs[3]);
                mp.add(mat[i][j], mat[i][j], tmp);
                mp.mod(mat[i][j], mat[i][j], twoE);
                mp.mul(mat[i][j], mat[i][j], content);
                mp.mod(mat[i][j], mat[i][j], twoE);
            }
        }

        // and now we apply it
        matrixApplicationEvenBasis(bas, E, mat, f, lastPoint);
    }

    /**
     * {@code id2iso_kernel_dlogs_to_ideal_even}: the O0-ideal of norm 2^f of the isogeny from E0 of kernel
     * &lt;[v0]P + [v1]Q&gt; for the basis (P, Q) of E0[2^f] and vec2 = (v0, v1), as the inert ideal times split.
     * The endomorphisms 1 and j + (1 + k)/2 take the kernel point to a basis of the torsion subgroup; decomposing the
     * image under i on it, a P + b (j + (1 + k)/2) P = i P, gives a - i + b (j + (1 + k)/2), which kills the kernel.
     * When that generator is divisible by 1 + i, it is multiplied by 1 + i and divided by its content, the norm
     * becomes 2^(f - 1) and split = 1 - i (C's comment says i - 1); otherwise split = 1.
     */
    void kernelDlogsToIdealEven(QuatIdeal ideal, QuatAlgElem split, Ibz[] vec2, int f)
    {
        // algorithm: apply endomorphisms 1 and j+(1+k)/2 to the kernel point,
        // the result should form a basis of the respective torsion subgroup.
        // then apply i to the kernel point and decompose over said basis.
        // hence we have an equation a*P + b*[j+(1+k)/2]P == [i]P,
        // which will easily reveal an endomorphism that kills P.

        Ibz twoPow = new Ibz();
        Ibz[] vec = Ibz.vec(2);

        if (f == lambda)
        {
            mp.copy(twoPow, twoToChallengeBits);
        }
        else
        {
            mp.mul2exp(twoPow, Mp.CONST_ONE, f);
        }

        Ibz[][] mat = Ibz.mat(2, 2);

        mp.copy(mat[0][0], vec2[0]);
        mp.copy(mat[1][0], vec2[1]);

        arith.mat2x2Eval(vec, actionJ, vec2);
        mp.copy(mat[0][1], vec[0]);
        mp.copy(mat[1][1], vec[1]);

        arith.mat2x2Eval(vec, actionGen4, vec2);
        mp.add(mat[0][1], mat[0][1], vec[0]);
        mp.add(mat[1][1], mat[1][1], vec[1]);

        mp.mod(mat[0][1], mat[0][1], twoPow);
        mp.mod(mat[1][1], mat[1][1], twoPow);

        // the inverse exists: the two images form a basis
        Ibz[][] inv = Ibz.mat(2, 2);
        arith.mat2x2InvMod(inv, mat, twoPow);

        arith.mat2x2Eval(vec, actionI, vec2);
        arith.mat2x2Eval(vec, inv, vec);
        // reducing mod two_pow to avoid blowing-up the size for nothing
        mp.mod(vec[0], vec[0], twoPow);
        mp.mod(vec[1], vec[1], twoPow);

        // final result: a - i + b*(j+(1+k)/2)
        Ibz n = new Ibz();
        Ibz[] content = Ibz.vec(4);
        QuatAlgElem gen = new QuatAlgElem(), splitTest = new QuatAlgElem();
        mp.set(gen.denom, 2, 3);
        mp.add(gen.coord[0], vec[0], vec[0]);
        mp.set(gen.coord[1], -2, 3);
        mp.add(gen.coord[2], vec[1], vec[1]);
        mp.copy(gen.coord[3], vec[1]);
        mp.add(gen.coord[0], gen.coord[0], vec[1]);

        // adjusting the bound on the coefficient of gen
        mp.setBound(gen.coord[0], f + 10);
        mp.setBound(gen.coord[1], f + 10);
        mp.setBound(gen.coord[2], f + 10);
        mp.setBound(gen.coord[3], f + 10);

        // we check if a - i + b* (j+(1+k) /2) is divisible by (1+i)
        arith.elemSet(splitTest, 1, 1, 1, 0, 0);

        arith.mul(splitTest, gen, splitTest);
        arith.makePrimitive(content, n, splitTest, lat.maxordO0);
        // if it is, multiply it by 1 + i, divide by the content and record 1 - i as the split part of the challenge
        if (!Mp.isOdd(n))
        {
            arith.vec4ScalarDiv(splitTest.coord, n, splitTest.coord);
            arith.elemCopy(gen, splitTest);
            arith.elemSet(split, 1, 1, -1, 0, 0);
            mp.mul2exp(twoPow, Mp.CONST_ONE, f - 1);
        }
        else
        {
            arith.elemSet(split, 1, 1, 0, 0, 0);
        }

        // this succeeds here, with an ideal of norm two_pow
        ideals.createO0PowTwo(ideal, gen, twoPow);
    }

    /**
     * {@code id2iso_internal_change_of_basis_matrix_tate_impl}: from the discrete logarithms of one basis on the other,
     * B2 (or B1 when inverting) being a basis of E[2^f] with f = {@code TORSION_EVEN_POWER}: without invert, mat =
     * [[x1, x3], [x2, x4]] with [2^(TORSION_EVEN_POWER - f)] B1.P = [x1] B2.P + [x2] B2.Q and B1.Q likewise; with
     * invert, the logarithms of B2 on B1, inverted modulo 2^f.
     */
    private void changeOfBasisMatrixTateImpl(Ibz[][] mat, EcBasis B1, EcBasis B2, EcCurve E, int f, boolean invert)
    {
        BigInteger[] x;
        if (invert)
        {
            x = pairing.dlog2Tate(B1, B2, E, f);
        }
        else
        {
            x = pairing.dlog2Tate(B2, B1, E, f);
        }
        mp.copyBits(mat[0][0], x[0], orderBits);
        mp.copyBits(mat[1][0], x[1], orderBits);
        mp.copyBits(mat[0][1], x[2], orderBits);
        mp.copyBits(mat[1][1], x[3], orderBits);
        if (invert)
        {
            mp.invmat(mat[0][0], mat[1][0], mat[0][1], mat[1][1], f);
        }
    }

    /**
     * {@code id2iso_change_of_basis_matrix_tate}: mat with (mat v) . B2 = v . B1 (up to the factor
     * 2^(TORSION_EVEN_POWER - f)), for B2 a basis of E[2^TORSION_EVEN_POWER] and B1 one of E[2^f]. Normalises E.
     */
    void changeOfBasisMatrixTate(Ibz[][] mat, EcBasis B1, EcBasis B2, EcCurve E, int f)
    {
        changeOfBasisMatrixTateImpl(mat, B1, B2, E, f, false);
    }

    /**
     * {@code id2iso_change_of_basis_matrix_tate_invert}: mat with (mat v) . B1 = [2^(TORSION_EVEN_POWER - f)] v . B2,
     * for B1 a basis of E[2^TORSION_EVEN_POWER] and B2 one of E[2^f]. Normalises E.
     */
    void changeOfBasisMatrixTateInvert(Ibz[][] mat, EcBasis B1, EcBasis B2, EcCurve E, int f)
    {
        changeOfBasisMatrixTateImpl(mat, B1, B2, E, f, true);
    }

    // ---- dim2id2iso.c ------------------------------------------------------------------------------------------

    /**
     * {@code dim2id2iso_ideal_to_isogeny_qlapoty}: the codomain of the isogeny of ideal and the images of
     * {@link #basisEven} on it, through qlapoty (beta1 and d1 are its outputs) and the chain of length
     * {@code QUAT_qlapoty_used_power_of_two} from E0 x E0. Returns false when the chain fails. C aborts the process
     * when qlapoty fails (it does only for ideals with a very short equivalent); this throws instead.
     */
    boolean idealToIsogenyQlapoty(QuatAlgElem beta1, Ibz d1, EcCurve codomain, EcBasis basis, QuatIdeal ideal,
        SQIsignPrng.Domain def)
    {
        QuatAlgElem theta = new QuatAlgElem(), applyToBasis = new QuatAlgElem();
        Ibz d1Inv = new Ibz(), twoE = new Ibz();
        ThetaKernelCouplePoints ker = new ThetaKernelCouplePoints(gf);
        ThetaCoupleCurve E0E0 = new ThetaCoupleCurve(gf);
        ThetaCoupleCurve thetaCodomain = new ThetaCoupleCurve(gf);

        // Compute norm equation of Qlapoty
        if (!qlapoty.qlapoty(beta1, d1, theta, ideal, def))
        {
            throw new IllegalStateException("SQIsign qlapoty failed");
        }

        // Evaluate theta over the basis of E0
        mp.mul2exp(twoE, Mp.CONST_ONE, f);

        mp.invmod(d1Inv, d1, twoE);

        arith.elemScalarMul(applyToBasis, d1Inv, theta);

        EcCurve curveE0 = curveE0();
        EcBasis basisEven = basisEven();
        EcBasis basisTemp = EcBasis.copyOf(basisEven);
        endomorphismApplicationEvenBasis(basisTemp, curveE0, applyToBasis, f, false);

        // Both are normalized to avoid extra scalar mults
        // B2 = E0_basis
        // basis_temp = norm(I1) * basis_temp

        HdTheta.copyBasesToKernel(ker, basisTemp, basisEven);
        EcCurve.copy(E0E0.E1, curveE0);
        EcCurve.copy(E0E0.E2, curveE0);

        EcBasis.copy(basisTemp, basisEven);
        // compute to be pushed: apply elem * d1^-1
        arith.elemScalarMul(applyToBasis, d1Inv, beta1);
        endomorphismApplicationEvenBasis(basisTemp, curveE0, applyToBasis, f, true);

        // the P2 components stay the point at infinity, which C sets with ec_point_init
        ThetaCouplePoint[] push = ThetaCouplePoint.newArray(gf, 3);
        EcPoint.copy(push[0].P1, basisTemp.P);
        EcPoint.copy(push[1].P1, basisTemp.Q);
        EcPoint.copy(push[2].P1, basisTemp.PmQ);

        if (!hd.computeAndEvalE2(usedTorsion, E0E0, ker, thetaCodomain, push, push.length))
        {
            return false;
        }

        // Because we fixed our theta structure, It is always E2
        EcPoint.copy(basis.P, push[0].P2);
        EcPoint.copy(basis.Q, push[1].P2);
        EcPoint.copy(basis.PmQ, push[2].P2);
        EcCurve.copy(codomain, thetaCodomain.E2);
        return true;
    }

    /**
     * {@code dim2id2iso_arbitrary_isogeny_evaluation}: {@link #idealToIsogenyQlapoty} without its quaternion outputs.
     */
    boolean arbitraryIsogenyEvaluation(EcBasis basis, EcCurve codomain, QuatIdeal ideal, SQIsignPrng.Domain def)
    {
        return idealToIsogenyQlapoty(new QuatAlgElem(), new Ibz(), codomain, basis, ideal, def);
    }
}
