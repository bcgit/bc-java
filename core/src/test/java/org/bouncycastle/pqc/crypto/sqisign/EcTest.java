package org.bouncycastle.pqc.crypto.sqisign;

import java.math.BigInteger;
import java.util.Random;

import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Strings;
import org.bouncycastle.util.encoders.Hex;
import org.bouncycastle.util.test.SimpleTest;

/**
 * Checks the elliptic-curve layer ({@link EcArith}, {@link EcTorsionBasis}, {@link EcPairing}, {@link EcIsogeny})
 * against the C reference and against the properties its results must have.
 * <p>
 * The battery walks from E0 by three chains of 2-isogenies like the verifier's challenge isogeny and, on E0 and the
 * three curves reached, runs every ported function: the bases and hints at the three orders the protocol uses (and
 * the hint fallback), doubling, addition, the ladders and both bi-scalar multiplications with each scalar parity, the
 * predicates, barycentric coordinates, discrete logarithms of a random basis, the normal form, the isogenies of
 * degree 4 and chains of 2-isogenies of several lengths together with kernels they must refuse; then the normal form
 * of 48 random theta null points with the change of coordinates. The inputs come from one SHAKE256 stream. The
 * results, in a fixed order, are hashed with SHAKE256, and the digest must equal the one the C reference produces from
 * the same battery (a program linked against the v3 reference's {@code ec} library, radix 64).
 * </p>
 * <p>
 * Independently of C, the test checks that every curve the normal form produced is in normal form (A is the largest
 * of the six Montgomery coefficients of its class, found here from the roots of x^2 + Ax + 1), that the basis
 * rebuilt from a hint is the basis the hint was made with, that [2^(f - e)] of the full-order basis made for order
 * 2^e is the basis rebuilt at order 2^e, that each discrete logarithm recombines to its point, and that the 48 theta
 * points reach all six candidates of the normal form.
 * </p>
 */
public class EcTest
    extends SimpleTest
{
    // SHAKE256 of the battery's results as the C reference computes them, per parameter set
    private static final String[] C_DIGESTS = {
        "7462a0873b5bf236ef5d782ca5208d5ef022e0fa3f14700a9d37205183fcdbd2",
        "eeb4e2ff2cda6e289acce74a18e5be869231ca98726c9243591478f4834e148c",
        "3fa93f16e68543688dbb1956227343942ac704d904267c9f25e1a9a8b020d4b3"
    };

    private static final int NWALK = 3;
    private static final int NTHETA = 48;

    public String getName()
    {
        return "Ec";
    }

    public void performTest()
    {
        SQIsignEngine[] engines = SQIsignEngineTest.engines();
        for (int s = 0; s < engines.length; s++)
        {
            SQIsignEngine e = engines[s];
            StringBuffer problems = new StringBuffer();
            byte[] digest = battery(e, null, problems);
            if (problems.length() != 0)
            {
                fail(e.name + ": " + problems);
            }
            if (!Arrays.areEqual(Hex.decode(C_DIGESTS[s]), digest))
            {
                fail(e.name + " battery digest " + Hex.toHexString(digest) + " differs from the C reference");
            }
            checkDlog(e);
        }
    }

    /**
     * The discrete logarithm in the group of order 2^n of GF(p^2)*, for n from 1 to f + 1: s for g^s, and for
     * g^s h with h of order 3, which is not a power of g, 0 when n &gt; 1 and the single digit 1 when n = 1.
     */
    private void checkDlog(SQIsignEngine e)
    {
        Fp2Field gf = e.gf;
        Random r = new Random(e.f);
        BigInteger order = e.p.multiply(e.p).subtract(BigInteger.ONE);
        Fp2 z = randomFp2(e, r), h = new Fp2();
        while (gf.fp2IsSquare(z) != 0)
        {
            z = randomFp2(e, r);
        }
        while (gf.fp2IsOne(h) != 0 || gf.fp2IsZero(h) != 0)
        {
            gf.fp2PowVartime(h, randomFp2(e, r), order.divide(BigInteger.valueOf(3)));
        }
        int[] ns = { 1, 2, 3, 32, 33, e.f + 1 };
        for (int i = 0; i < ns.length; i++)
        {
            int n = ns[i];
            Fp2 g = new Fp2(), gInverse = new Fp2(), f = new Fp2();
            gf.fp2PowVartime(g, z, order.shiftRight(n));
            gf.fp2Copy(gInverse, g);
            gf.fp2Inv(gInverse);
            BigInteger s = new BigInteger(n, r);
            gf.fp2PowVartime(f, g, s);
            isTrue(e.name + ": dlog at 2^" + n, s.equals(e.ecPairing.fp2Dlog2e(f, gInverse, n)));
            gf.fp2Mul(f, f, h);
            BigInteger expected = BigInteger.valueOf(n == 1 ? 1 : 0);
            isTrue(e.name + ": dlog at 2^" + n + " of a non-power",
                expected.equals(e.ecPairing.fp2Dlog2e(f, gInverse, n)));
        }
    }

    private static Fp2 randomFp2(SQIsignEngine e, Random r)
    {
        return new Fp2(e.gf.fpFromBigInteger(new BigInteger(e.p.bitLength() + 64, r).mod(e.p)),
            e.gf.fpFromBigInteger(new BigInteger(e.p.bitLength() + 64, r).mod(e.p)));
    }

    /**
     * Runs the battery and returns the SHAKE256 digest of its results. When {@code lines} is not null it also
     * receives one line {@code "<label> <hex>"} per result, in the format the C program prints; when
     * {@code problems} is not null the C-independent checks run and append what they find to it.
     */
    static byte[] battery(SQIsignEngine e, StringBuffer lines, StringBuffer problems)
    {
        Battery b = new Battery(e, lines, problems);
        b.run();
        return b.out.digest();
    }

    private static final class Battery
    {
        private final SQIsignEngine e;
        private final Fp2Field gf;
        private final EcArith ec;
        private final Sink out;
        private final StringBuffer problems;
        private final SHAKEDigest rng = new SHAKEDigest(256);
        private final int f;
        private final int lam2;
        private final int eRsp;
        private int thetaSeen;

        Battery(SQIsignEngine e, StringBuffer lines, StringBuffer problems)
        {
            this.e = e;
            this.gf = e.gf;
            this.ec = e.ec;
            this.out = new Sink(e, lines);
            this.problems = problems;
            this.f = e.f;
            this.lam2 = e.lambda + SQIsignEngine.EC_EXTRA_TORSION;
            this.eRsp = e.responseBits + SQIsignEngine.HD_EXTRA_TORSION;
            byte[] tag = Strings.toByteArray("SQIsign v3 EC test vectors" + e.name);
            rng.update(tag, 0, tag.length);
        }

        // ---- inputs ----------------------------------------------------------------------------------------------

        private Fp2 rndFp2()
        {
            int width = e.fpEncodedBytes + 16;
            byte[] buf = new byte[2 * width];
            rng.doOutput(buf, 0, buf.length);
            return new Fp2(e.gf.fpFromBigInteger(le(buf, 0, width).mod(e.p)),
                e.gf.fpFromBigInteger(le(buf, width, width).mod(e.p)));
        }

        private BigInteger rndScalar(int bits)
        {
            byte[] buf = new byte[(bits + 7) / 8];
            rng.doOutput(buf, 0, buf.length);
            return EcArith.lowBits(le(buf, 0, buf.length), bits);
        }

        // ---- the battery -----------------------------------------------------------------------------------------

        void run()
        {
            // curve validity
            Fp2 A = new Fp2();
            gf.fp2SetSmall(A, 2);
            out.bool("verify_A_2", ec.curveVerifyA(A));
            gf.fpNeg(A.re, A.re);
            out.bool("verify_A_m2", ec.curveVerifyA(A));
            gf.fp2SetZero(A);
            out.bool("verify_A_0", ec.curveVerifyA(A));
            A = rndFp2();
            EcCurve Er = new EcCurve(e.gf);
            out.bool("init_from_A", ec.curveInitFromA(Er, A));
            out.curve("init_from_A_curve", Er);

            // a walk from E0 by chains like the verifier's challenge isogeny
            EcCurve[] curves = new EcCurve[NWALK + 1];
            int ncurves = 1;
            curves[0] = new EcCurve(e.gf);
            for (int i = 0; i < NWALK; i++)
            {
                for (int attempt = 0; attempt < 16; attempt++)
                {
                    EcCurve E = EcCurve.copyOf(curves[ncurves - 1]);
                    EcBasis B = new EcBasis(e.gf);
                    out.u32("walk_hint", e.ecBasis.toBasis2fToHint(B, E, lam2, 0));
                    out.basis("walk_basis", B);
                    BigInteger s = rndScalar(e.lambda);
                    EcCurve phiCurve = EcCurve.copyOf(E);
                    EcPoint kernel = new EcPoint(e.gf);
                    boolean ok = ec.ladder3pt(kernel, s, B.P, B.Q, B.PmQ, phiCurve);
                    out.bool("walk_ladder_ok", ok);
                    out.pt("walk_kernel", kernel);
                    EcCurve En = new EcCurve(e.gf);
                    boolean chained = e.ecIsog.isogeny2Chain(En, phiCurve, kernel, lam2);
                    out.u32("walk_chain", chained ? 0 : 0xFFFFFFFF);
                    out.curve("walk_codomain", En);
                    if (ok && chained)
                    {
                        checkNormalForm("walk codomain " + i, En);
                        curves[ncurves++] = En;
                        break;
                    }
                }
            }
            out.u32("walk_curves", ncurves);

            for (int i = 0; i < ncurves; i++)
            {
                batteryCurve(i, curves[i]);
            }

            // theta null points to Montgomery normal form with the change of coordinates, then an invalid one
            for (int i = 0; i < NTHETA; i++)
            {
                EcPoint th = new EcPoint(e.gf);
                gf.fp2Copy(th.x, rndFp2());
                gf.fp2Copy(th.z, rndFp2());
                EcCurve E = new EcCurve(e.gf);
                EcChangeMatrix M = new EcChangeMatrix();
                boolean ok = e.ecIsog.thetaToMontgomery(E, M, th);
                out.bool("theta_ok", ok);
                out.curve("theta_curve", E);
                out.fp2("theta_Ma", M.a);
                out.fp2("theta_Mb", M.b);
                out.fp2("theta_Mc", M.c);
                out.fp2("theta_Md", M.d);
                EcPoint R = new EcPoint(e.gf);
                gf.fp2Copy(R.x, rndFp2());
                gf.fp2Copy(R.z, rndFp2());
                e.ecIsog.applyIsomorphism(R, M);
                out.pt("apply_isomorphism", R);
                if (ok)
                {
                    checkNormalForm("theta curve " + i, E);
                    recordThetaCandidate(th, E);
                }
            }
            EcPoint th = new EcPoint(e.gf);
            gf.fp2SetOne(th.x);
            gf.fp2SetOne(th.z);
            EcCurve E = new EcCurve(e.gf);
            out.bool("theta_bad_ok", e.ecIsog.thetaToMontgomery(E, new EcChangeMatrix(), th));
            out.curve("theta_bad_curve", E);

            if (problems != null && thetaSeen != 0x3F)
            {
                problems.append("the theta points reached normal-form candidates ")
                    .append(Integer.toBinaryString(thetaSeen)).append(" only; ");
            }
        }

        private void bases(int ci, EcCurve E, EcBasis Bf, EcBasis Bl)
        {
            EcCurve T = EcCurve.copyOf(E);
            int hf = e.ecBasis.toBasis2fToHint(Bf, T, f, 0);
            out.u32("hint_f", hf);
            out.basis("basis_f", Bf);
            out.curve("basis_f_curve", T);
            EcBasis B = new EcBasis(e.gf);
            T = EcCurve.copyOf(E);
            out.bool("basis_f_from_hint_ok", e.ecBasis.toBasis2fFromHint(B, T, f, hf));
            out.basis("basis_f_from_hint", B);
            out.curve("basis_f_from_hint_curve", T);
            checkSameBasis("curve " + ci + " order 2^f", Bf, B);

            EcBasis Bfe = new EcBasis(e.gf);
            T = EcCurve.copyOf(E);
            int hfe = e.ecBasis.toBasis2fToHint(Bfe, T, f, eRsp);
            out.u32("hint_fe", hfe);
            out.basis("basis_fe", Bfe);
            EcBasis Be = new EcBasis(e.gf);
            T = EcCurve.copyOf(E);
            out.bool("basis_e_from_hint_ok", e.ecBasis.toBasis2fFromHint(Be, T, eRsp, hfe));
            out.basis("basis_e_from_hint", Be);
            checkReducedBasis("curve " + ci, E, Bfe, Be);

            T = EcCurve.copyOf(E);
            int hl = e.ecBasis.toBasis2fToHint(Bl, T, lam2, 0);
            out.u32("hint_l", hl);
            out.basis("basis_l", Bl);
            B = new EcBasis(e.gf);
            T = EcCurve.copyOf(E);
            out.bool("basis_l_from_hint_ok", e.ecBasis.toBasis2fFromHint(B, T, lam2, hl));
            out.basis("basis_l_from_hint", B);
            checkSameBasis("curve " + ci + " order 2^(lambda + 2)", Bl, B);

            // a hint with no point index: the verifier searches again from 128
            B = new EcBasis(e.gf);
            T = EcCurve.copyOf(E);
            out.bool("basis_l_fallback_ok", e.ecBasis.toBasis2fFromHint(B, T, lam2, hl & 1));
            out.basis("basis_l_fallback", B);
        }

        private void batteryCurve(int ci, EcCurve Ein)
        {
            EcBasis Bf = new EcBasis(e.gf), Bl = new EcBasis(e.gf), B1 = new EcBasis(e.gf);
            EcPoint R = new EcPoint(e.gf), S = new EcPoint(e.gf);

            out.curve("curve", Ein);
            bases(ci, Ein, Bf, Bl);
            EcPoint P = EcPoint.copyOf(Bf.P);
            EcPoint Q = EcPoint.copyOf(Bf.Q);
            EcPoint PmQ = EcPoint.copyOf(Bf.PmQ);

            // the curve normalised (A/C : 1) with A24, and a projective twin (cA : c) with A24 not computed
            EcCurve En = EcCurve.copyOf(Ein);
            ec.normalizeCurveAndA24(En);
            out.curve("En", En);
            Fp2 cc = rndFp2();
            EcCurve Ep = new EcCurve(e.gf);
            gf.fp2Mul(Ep.A, En.A, cc);
            gf.fp2Copy(Ep.C, cc);
            out.curve("Ep", Ep);
            EcCurve T = EcCurve.copyOf(Ep);
            ec.curveNormalizeA24(T);
            out.curve("Ep_normalize_A24", T);
            T = EcCurve.copyOf(Ep);
            ec.normalizeCurve(T);
            out.curve("Ep_normalize_curve", T);
            T = EcCurve.copyOf(Ep);
            ec.normalizeCurveAndA24(T);
            out.curve("Ep_normalize_both", T);

            // doubling and addition
            ec.xDBL(R, P, Ep.A, Ep.C);
            out.pt("xDBL", R);
            EcPoint A24p = new EcPoint(e.gf);
            gf.fp2Add(A24p.z, Ep.C, Ep.C);
            gf.fp2Add(A24p.x, Ep.A, A24p.z);
            gf.fp2Add(A24p.z, A24p.z, A24p.z);
            ec.xDBL_A24(R, P, A24p, false);
            out.pt("xDBL_A24_proj", R);
            ec.xDBL_A24(R, P, En.A24, true);
            out.pt("xDBL_A24_norm", R);
            ec.xDBL_E0(R, P);
            out.pt("xDBL_E0", R);
            ec.xADD(R, P, Q, PmQ);
            out.pt("xADD", R);
            ec.xDBLADD(R, S, P, Q, PmQ, En.A24);
            out.pt("xDBLADD_R", R);
            out.pt("xDBLADD_S", S);
            ec.dbl(R, P, Ep);
            out.pt("dbl_proj", R);
            ec.dbl(R, P, En);
            out.pt("dbl_norm", R);
            T = EcCurve.copyOf(Ep);
            ec.dblIter(R, 0, P, T);
            out.pt("dbl_iter0", R);
            ec.dblIter(R, 7, P, T);
            out.pt("dbl_iter7", R);
            out.curve("dbl_iter7_curve", T);
            ec.dblIter(R, 60, P, T);
            out.pt("dbl_iter60", R);
            out.curve("dbl_iter60_curve", T);
            T = EcCurve.copyOf(En);
            ec.dblIterBasis(B1, 3, Bf, T);
            out.basis("dbl_iter_basis3", B1);

            // scalar multiplications
            BigInteger k = rndScalar(37);
            T = EcCurve.copyOf(Ep);
            ec.mul(R, k, 37, P, T);
            out.pt("mul37_proj", R);
            out.curve("mul37_proj_curve", T);
            k = rndScalar(37);
            T = EcCurve.copyOf(En);
            ec.mul(R, k, 37, P, T);
            out.pt("mul37_norm", R);
            k = rndScalar(f);
            T = EcCurve.copyOf(Ep);
            ec.mul(R, k, f, P, T);
            out.pt("mulf", R);
            out.curve("mulf_curve", T);
            k = rndScalar(e.lambda);
            out.bool("ladder3pt_ok", ec.ladder3pt(R, k, P, Q, PmQ, En));
            out.pt("ladder3pt", R);
            out.bool("ladder3pt_proj_ok", ec.ladder3pt(S, k, P, Q, PmQ, Ep));

            // bi-scalar multiplications: random scalars, then each parity pattern and a zero scalar
            BigInteger a = BigInteger.ZERO, b = BigInteger.ZERO;
            for (int t = 0; t < 6; t++)
            {
                a = rndScalar(f);
                b = rndScalar(f);
                if (t == 1)
                {
                    a = a.clearBit(0);
                    b = b.clearBit(0);
                }
                else if (t == 2)
                {
                    a = a.clearBit(0);
                    b = b.setBit(0);
                }
                else if (t == 3)
                {
                    a = a.setBit(0);
                    b = b.clearBit(0);
                }
                else if (t == 4)
                {
                    a = BigInteger.ZERO;
                }
                else if (t == 5)
                {
                    b = BigInteger.ZERO;
                }
                out.bool("biscalar_ok", ec.biscalarMul(R, a, b, f, Bf, En));
                out.pt("biscalar", R);
                out.bool("biscalar_proj_ok", ec.biscalarMul(R, a, b, f, Bf, Ep));
                out.pt("biscalar_proj", R);
                T = EcCurve.copyOf(Ep);
                out.bool("biscalar_verif_ok", ec.biscalarMulVerif(R, a, b, f, Bf, T));
                out.pt("biscalar_verif", R);
                out.curve("biscalar_verif_curve", T);
            }
            T = EcCurve.copyOf(En);
            out.bool("biscalar_verif_zero_ok", ec.biscalarMulVerif(R, BigInteger.ZERO, BigInteger.ZERO, f, Bf, T));

            // kbits = 1 on the 2-torsion basis, and on a basis that is not 2-torsion
            T = EcCurve.copyOf(En);
            ec.dblIterBasis(B1, f - 1, Bf, T);
            out.basis("basis_2", B1);
            for (int t = 0; t < 4; t++)
            {
                a = BigInteger.valueOf(t >> 1);
                b = BigInteger.valueOf(t & 1);
                out.bool("biscalar1_ok", ec.biscalarMul(R, a, b, 1, B1, En));
                out.pt("biscalar1", R);
            }
            out.bool("biscalar1_bad_ok", ec.biscalarMul(R, a, b, 1, Bf, En));

            // predicates
            EcPoint O = new EcPoint(e.gf);
            out.bool("is_zero_P", ec.isZero(P));
            out.bool("is_zero_O", ec.isZero(O));
            out.bool("is_equal_PP", ec.isEqual(P, P));
            out.bool("is_equal_PQ", ec.isEqual(P, Q));
            out.bool("is_equal_OO", ec.isEqual(O, O));
            out.bool("is_equal_PO", ec.isEqual(P, O));
            EcPoint Z = new EcPoint(e.gf);
            gf.fp2SetZero(Z.x);
            if (ec.isEqual(P, Z) || ec.isEqual(Z, P) || !ec.isEqual(O, Z))
            {
                problem("is_equal: (0 : 0) is a point at infinity");
            }
            gf.fp2Mul(R.x, P.x, cc);
            gf.fp2Mul(R.z, P.z, cc);
            out.bool("is_equal_P_scaled", ec.isEqual(P, R));
            out.bool("is_two_torsion_B1P", ec.isTwoTorsion(B1.P, En));
            out.bool("is_two_torsion_B1Q", ec.isTwoTorsion(B1.Q, En));
            out.bool("is_two_torsion_P", ec.isTwoTorsion(P, En));
            out.bool("is_two_torsion_O", ec.isTwoTorsion(O, En));
            EcPoint T4 = new EcPoint(e.gf);
            T = EcCurve.copyOf(En);
            ec.dblIter(T4, f - 2, P, T);
            out.pt("T4", T4);
            out.bool("is_four_torsion_T4", ec.isFourTorsion(T4, En));
            out.bool("is_four_torsion_P", ec.isFourTorsion(P, En));
            out.bool("is_four_torsion_B1P", ec.isFourTorsion(B1.P, En));

            // barycentric coordinates, point normalisation
            EcBaryCoordinates uvw = new EcBaryCoordinates();
            ec.pointsToBaryCoordinates(uvw, P, Q, PmQ);
            out.fp2("bary_u", uvw.u);
            out.fp2("bary_v", uvw.v);
            out.fp2("bary_w", uvw.w);
            EcPoint.copy(R, P);
            ec.normalizePoint(R);
            out.pt("normalize_point", R);

            // discrete logarithms of a basis RS of E[2^ee] in the full basis Bf, on the curve with C = 1
            int[] ees = { eRsp, lam2 };
            for (int t = 0; t < 2; t++)
            {
                int ee = ees[t];
                EcBasis RS = new EcBasis(e.gf);
                a = rndScalar(f);
                b = rndScalar(f);
                BigInteger c = rndScalar(f);
                BigInteger d = rndScalar(f);
                ec.biscalarMul(RS.P, a, b, f, Bf, En);
                ec.biscalarMul(RS.Q, c, d, f, Bf, En);
                ec.biscalarMul(RS.PmQ, EcArith.lowBits(a.subtract(c), f), EcArith.lowBits(b.subtract(d), f), f, Bf,
                    En);
                T = EcCurve.copyOf(En);
                ec.dblIterBasis(RS, f - ee, RS, T);
                out.basis("dlog_RS", RS);
                T = EcCurve.copyOf(En);
                BigInteger[] r = e.ecPairing.dlog2Tate(Bf, RS, T, ee);
                out.scalar("dlog_r1", r[0]);
                out.scalar("dlog_r2", r[1]);
                out.scalar("dlog_s1", r[2]);
                out.scalar("dlog_s2", r[3]);
                out.curve("dlog_curve", T);
                checkDlog("curve " + ci + " dlog at 2^" + ee, En, Bf, ee, r[0], r[1], RS.P);
                checkDlog("curve " + ci + " dlog at 2^" + ee, En, Bf, ee, r[2], r[3], RS.Q);
            }

            // normal form from a point of order 4 not above (0, 0), with and without a basis to move
            T = EcCurve.copyOf(En);
            EcBasis Bn = EcBasis.copyOf(Bf);
            boolean ok = e.ecIsog.normalizeMontgomery(T, T4, Bn);
            out.bool("normalize_montgomery_ok", ok);
            out.curve("normalize_montgomery_curve", T);
            out.basis("normalize_montgomery_basis", Bn);
            if (ok)
            {
                checkNormalForm("curve " + ci + " normalize_montgomery", T);
            }
            T = EcCurve.copyOf(Ep);
            out.bool("normalize_montgomery_nob_ok", e.ecIsog.normalizeMontgomery(T, T4, null));
            out.curve("normalize_montgomery_nob_curve", T);

            // isogeny of degree 4
            Fp2[] kps = new Fp2[]{ new Fp2(), new Fp2(), new Fp2() };
            EcPoint B24 = new EcPoint(e.gf);
            e.ecIsog.xisog4(kps, B24, T4);
            out.fp2("xisog4_K0", kps[0]);
            out.fp2("xisog4_K1", kps[1]);
            out.fp2("xisog4_K2", kps[2]);
            out.pt("xisog4_B", B24);
            EcPoint[] ev = new EcPoint[]{ EcPoint.copyOf(P), EcPoint.copyOf(Q), EcPoint.copyOf(PmQ) };
            e.ecIsog.xeval4(ev, ev, 3, kps);
            out.pt("xeval4_P", ev[0]);
            out.pt("xeval4_Q", ev[1]);
            out.pt("xeval4_PmQ", ev[2]);

            // chains of 2-isogenies of several even lengths, kernels [2^(lam2 - len)](P + [s]Q) of the
            // order-2^lam2 basis
            int[] lens = { 2, 4, 6, 8, lam2 };
            for (int t = 0; t < lens.length; t++)
            {
                k = rndScalar(e.lambda);
                EcCurve phiCurve = EcCurve.copyOf(En);
                ec.ladder3pt(R, k, Bl.P, Bl.Q, Bl.PmQ, En);
                T = EcCurve.copyOf(En);
                EcPoint kernel = new EcPoint(e.gf);
                ec.dblIter(kernel, lam2 - lens[t], R, T);
                out.pt("chain_kernel", kernel);
                EcCurve Eo = new EcCurve(e.gf);
                boolean chained = e.ecIsog.isogeny2Chain(Eo, phiCurve, kernel, lens[t]);
                out.u32("chain_ret", chained ? 0 : 0xFFFFFFFF);
                out.curve("chain_codomain", Eo);
                if (chained)
                {
                    checkNormalForm("curve " + ci + " chain of length " + lens[t], Eo);
                }
            }
            // kernels the chain must refuse: Q and P - Q of the order-2^lam2 basis, one of them above (0, 0), and
            // a point of order 2^(lam2 - 1)
            for (int t = 0; t < 3; t++)
            {
                EcCurve phiCurve = EcCurve.copyOf(En);
                EcPoint kernel = new EcPoint(e.gf);
                if (t == 0)
                {
                    EcPoint.copy(kernel, Bl.Q);
                }
                else if (t == 1)
                {
                    EcPoint.copy(kernel, Bl.PmQ);
                }
                else
                {
                    T = EcCurve.copyOf(En);
                    ec.dbl(kernel, Bl.P, T);
                }
                EcCurve Eo = new EcCurve(e.gf);
                boolean chained = e.ecIsog.isogeny2Chain(Eo, phiCurve, kernel, lam2);
                out.u32("chain_bad_ret", chained ? 0 : 0xFFFFFFFF);
                out.curve("chain_bad_codomain", Eo);
            }
        }

        // ---- C-independent checks --------------------------------------------------------------------------------

        private void problem(String msg)
        {
            if (problems != null)
            {
                problems.append(msg).append("; ");
            }
        }

        private void checkNormalForm(String what, EcCurve E)
        {
            if (problems == null)
            {
                return;
            }
            String problem = normalFormProblem(gf, E);
            if (problem != null)
            {
                problem(what + ": " + problem);
            }
        }

        private void checkSameBasis(String what, EcBasis B1, EcBasis B2)
        {
            if (!sameCoordinates(B1.P, B2.P) || !sameCoordinates(B1.Q, B2.Q) || !sameCoordinates(B1.PmQ, B2.PmQ))
            {
                problem(what + ": the basis rebuilt from the hint is not the basis the hint was made with");
            }
        }

        private boolean sameCoordinates(EcPoint P, EcPoint Q)
        {
            return gf.fp2IsEqual(P.x, Q.x) != 0 && gf.fp2IsEqual(P.z, Q.z) != 0;
        }

        /**
         * [2^(f - e)] of the order-2^f basis made for order 2^e must be the basis rebuilt at order 2^e. Not for E0:
         * there both calls return the precomputed basis without the correction, and no curve in normal form, where
         * the protocol uses the correction, has A = 0 (0 is the smallest coefficient under fp2_less_than).
         */
        private void checkReducedBasis(String what, EcCurve E, EcBasis Bfe, EcBasis Be)
        {
            if (problems == null || gf.fp2IsZero(E.A) != 0)
            {
                return;
            }
            EcCurve T = EcCurve.copyOf(E);
            ec.normalizeCurveAndA24(T);
            EcBasis R = new EcBasis(e.gf);
            ec.dblIterBasis(R, f - eRsp, Bfe, T);
            if (!ec.isEqual(R.P, Be.P) || !ec.isEqual(R.Q, Be.Q) || !ec.isEqual(R.PmQ, Be.PmQ))
            {
                problem(what + ": [2^(f - e)] of the basis for order 2^e is not the basis rebuilt at order 2^e");
            }
        }

        /** [2^(f - ee)]([x]P + [y]Q) must be the point the logarithms were taken of. */
        private void checkDlog(String what, EcCurve En, EcBasis Bf, int ee, BigInteger x, BigInteger y, EcPoint R)
        {
            if (problems == null)
            {
                return;
            }
            EcPoint test = new EcPoint(e.gf);
            EcCurve T = EcCurve.copyOf(En);
            if (!ec.biscalarMul(test, x, y, ee, Bf, T))
            {
                problem(what + ": the recombination failed");
                return;
            }
            ec.dblIter(test, f - ee, test, T);
            if (!ec.isEqual(test, R))
            {
                problem(what + ": the logarithms do not recombine to their point");
            }
        }

        /** Notes which of the six candidates (A1, A2, A3 and their negatives, in C's order) the normal form took. */
        private void recordThetaCandidate(EcPoint th, EcCurve E)
        {
            if (problems == null)
            {
                return;
            }
            Fp2 ia = new Fp2(), ib = new Fp2();
            gf.fp2MulByI(ia, th.x, 0);
            gf.fp2MulByI(ib, th.z, 0);
            Fp2 x2 = new Fp2(), z2 = new Fp2(), x3 = new Fp2(), z3 = new Fp2();
            gf.fp2Add(x2, th.x, th.z);
            gf.fp2Sub(z2, th.x, th.z);
            gf.fp2Add(x3, ia, th.z);
            gf.fp2Add(z3, th.x, ib);
            Fp2[] c = new Fp2[6];
            c[0] = thetaCoefficient(th.x, th.z);
            c[1] = thetaCoefficient(x2, z2);
            c[2] = thetaCoefficient(x3, z3);
            for (int i = 0; i < 3; i++)
            {
                c[i + 3] = new Fp2();
                gf.fp2Neg(c[i + 3], c[i]);
            }
            for (int i = 0; i < 6; i++)
            {
                if (gf.fp2IsEqual(c[i], E.A) != 0)
                {
                    thetaSeen |= 1 << i;
                    return;
                }
            }
            problem("theta curve: A is none of the six candidates");
        }

        /** 2(x^4 + z^4) / (x^4 - z^4). */
        private Fp2 thetaCoefficient(Fp2 x, Fp2 z)
        {
            Fp2 xx = new Fp2(), zz = new Fp2(), n = new Fp2(), d = new Fp2();
            gf.fp2Sqr(xx, x);
            gf.fp2Sqr(xx, xx);
            gf.fp2Sqr(zz, z);
            gf.fp2Sqr(zz, zz);
            gf.fp2Add(n, xx, zz);
            gf.fp2Add(n, n, n);
            gf.fp2Sub(d, xx, zz);
            gf.fp2Inv(d);
            gf.fp2Mul(n, n, d);
            return n;
        }
    }

    /**
     * Null if E is in Montgomery normal form, otherwise what is wrong: C must be 1 and A the largest, under
     * fp2_less_than, of the six Montgomery coefficients of its class, +-A and +-(2 alpha - beta) / sqrt(alpha^2 - 1)
     * for (alpha, beta) the two orders of the roots of x^2 + Ax + 1 (moving the 2-torsion point (alpha, 0) to (0, 0)
     * and rescaling).
     */
    static String normalFormProblem(Fp2Field gf, EcCurve E)
    {
        if (gf.fp2IsOne(E.C) == 0)
        {
            return "C is not 1";
        }
        Fp2 A = E.A;
        Fp2 four = new Fp2(), disc = new Fp2();
        gf.fp2SetSmall(four, 4);
        gf.fp2Sqr(disc, A);
        gf.fp2Sub(disc, disc, four);
        if (gf.fp2SqrtVerify(disc) == 0)
        {
            return "A^2 - 4 is not a square";
        }
        Fp2 alpha = new Fp2(), beta = new Fp2();
        gf.fp2Sub(alpha, disc, A);
        gf.fp2Half(alpha, alpha);
        gf.fp2Neg(beta, disc);
        gf.fp2Sub(beta, beta, A);
        gf.fp2Half(beta, beta);
        Fp2 ca = montgomeryAfterMoving(gf, alpha, beta);
        Fp2 cb = montgomeryAfterMoving(gf, beta, alpha);
        if (ca == null || cb == null)
        {
            return "a rescaling is not in GF(p^2)";
        }
        Fp2[] candidates = new Fp2[]{ A, new Fp2(), ca, new Fp2(), cb, new Fp2() };
        gf.fp2Neg(candidates[1], A);
        gf.fp2Neg(candidates[3], ca);
        gf.fp2Neg(candidates[5], cb);
        for (int i = 0; i < candidates.length; i++)
        {
            if (gf.fp2LessThan(A, candidates[i]) != 0)
            {
                return "A is not the largest Montgomery coefficient of its class";
            }
        }
        return null;
    }

    /** (2 alpha - beta) / sqrt(alpha^2 - 1), or null if alpha^2 - 1 is not a square. */
    private static Fp2 montgomeryAfterMoving(Fp2Field gf, Fp2 alpha, Fp2 beta)
    {
        Fp2 one = new Fp2(), lambda = new Fp2(), c = new Fp2();
        gf.fp2SetOne(one);
        gf.fp2Sqr(lambda, alpha);
        gf.fp2Sub(lambda, lambda, one);
        if (gf.fp2SqrtVerify(lambda) == 0)
        {
            return null;
        }
        gf.fp2Inv(lambda);
        gf.fp2Add(c, alpha, alpha);
        gf.fp2Sub(c, c, beta);
        gf.fp2Mul(c, c, lambda);
        return c;
    }

    private static BigInteger le(byte[] buf, int off, int len)
    {
        byte[] be = new byte[len];
        for (int i = 0; i < len; i++)
        {
            be[len - 1 - i] = buf[off + i];
        }
        return new BigInteger(1, be);
    }

    private static final class Sink
    {
        private final SQIsignEngine e;
        private final SHAKEDigest digest = new SHAKEDigest(256);
        private final StringBuffer lines;

        Sink(SQIsignEngine e, StringBuffer lines)
        {
            this.e = e;
            this.lines = lines;
        }

        void emit(String label, byte[] buf)
        {
            digest.update(buf, 0, buf.length);
            if (lines != null)
            {
                lines.append(label).append(' ').append(Hex.toHexString(buf)).append('\n');
            }
        }

        void u32(String label, int m)
        {
            emit(label, new byte[]{ (byte)m, (byte)(m >>> 8), (byte)(m >>> 16), (byte)(m >>> 24) });
        }

        void bool(String label, boolean b)
        {
            u32(label, b ? 1 : 0);
        }

        void fp2(String label, Fp2 a)
        {
            byte[] buf = new byte[e.fp2EncodedBytes];
            e.gf.fp2Encode(buf, 0, a);
            emit(label, buf);
        }

        void pt(String label, EcPoint P)
        {
            emit(label, encode(new Fp2[]{ P.x, P.z }));
        }

        void curve(String label, EcCurve E)
        {
            byte[] buf = encode(new Fp2[]{ E.A, E.C, E.A24.x, E.A24.z });
            emit(label, Arrays.append(buf, (byte)(E.isA24ComputedAndNormalized ? 1 : 0)));
        }

        void basis(String label, EcBasis B)
        {
            emit(label, encode(new Fp2[]{ B.P.x, B.P.z, B.Q.x, B.Q.z, B.PmQ.x, B.PmQ.z }));
        }

        void scalar(String label, BigInteger s)
        {
            byte[] buf = new byte[e.orderBits / 8];
            for (int i = 0; i < buf.length; i++)
            {
                buf[i] = (byte)s.shiftRight(8 * i).intValue();
            }
            emit(label, buf);
        }

        private byte[] encode(Fp2[] values)
        {
            int w = e.fp2EncodedBytes;
            byte[] buf = new byte[values.length * w];
            for (int i = 0; i < values.length; i++)
            {
                e.gf.fp2Encode(buf, i * w, values[i]);
            }
            return buf;
        }

        byte[] digest()
        {
            byte[] out = new byte[32];
            digest.doFinal(out, 0, out.length);
            return out;
        }
    }

    public static void main(String[] args)
    {
        runTest(new EcTest());
    }
}
