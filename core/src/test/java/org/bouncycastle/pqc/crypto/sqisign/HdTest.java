package org.bouncycastle.pqc.crypto.sqisign;

import java.math.BigInteger;

import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Strings;
import org.bouncycastle.util.encoders.Hex;
import org.bouncycastle.util.test.SimpleTest;

/**
 * Checks the layer of chains of (2, 2)-isogenies ({@link HdTheta}, {@link HdGluing}, {@link HdSplitting},
 * {@link HdChain}) against the C reference and against the properties its results must have.
 * <p>
 * The battery runs the theta transforms, the doubling of a theta structure and single generic steps (with each
 * flag, and with inputs only the test for zero coordinates rejects) on random points, the symmetric elements of
 * 4-torsion bases on three curves, and, on the product E_chl x E_aux and kernel of the verifier's chain for KAT
 * count 0 (embedded below, taken from the C trace) and on ten variants of that kernel, the gluing with each of its
 * flags and the evaluation of couples through it, the start of the chain (the gluing's strategy and the images of
 * the kernel multiples it keeps), and whole chains in the modes the protocol uses, pushing points through them. The
 * variants are the same subgroup with other generators, a kernel whose codomain is not a product, and kernels a
 * malformed signature could give (not isotropic past some level, dependent generators, a generator of lower order
 * on either curve, a zero component, generators agreeing on E2). Last come the splitting of products built from
 * random theta null points, valid and not, and its helpers. The random inputs come
 * from one SHAKE256 stream; the results, in a fixed order, are hashed with SHAKE256, and the digest must equal the
 * one the C reference produces from the same battery (a program that includes the v3 reference's {@code src/hd}
 * sources and links its {@code ec} library, radix 64).
 * </p>
 * <p>
 * Independently of C the test checks the transforms against their definitions, that the doubling of a theta
 * structure and the gluing's ladder agree with their meaning, that each case of the symmetric elements is reached,
 * that the gluing's flags only change what they should, that the verifier's kernel splits in every mode with the
 * curves and images each mode shares agreeing and in normal form, that other generators of the same subgroup reach
 * the same codomain, that the verification mode rejects the kernels {@code verify_two_torsion} exists for, and that
 * the splitting of a product of theta null points gives the curves and images {@link EcIsogeny#thetaToMontgomery}
 * gives for each factor.
 * </p>
 */
public class HdTest
    extends SimpleTest
{
    // SHAKE256 of the battery's results as the C reference computes them, per parameter set
    private static final String[] C_DIGESTS = {
        "901c77bf46138cebbfa72b5d224c4d01e47c62d83e70a397e35476aef12fbdce",
        "e76040c5cc97e9b73fef34c40ada4ebc882efa3f64a930a91bb42984540d78d2",
        "0837ac2d64b34bf01381cb0714742833ba3a4922a63d394ac4f55e236414c05c"
    };

    // The inputs of the verifier's chain for KAT count 0 of each set (signatures of the v3 KAT files), affine, from
    // the C trace: A(E_chl), A(E_aux), x(T1.P1), x(T1.P2), x(T2.P1), x(T2.P2), each re then im.
    private static final String[][] KERNELS = {
        {
            "2ecb2b55acf0574b6a4b580d4d62352910ed18ff5989d4191cfd6ffa0e167a973607f31a101bb3e3f4",
            "2d5eded6ff3cb0426d5fb2d6b9ec35906798782ed8b93710d4b16d1ef0f74f0c35f469e980f7d87195",
            "2edbee989ad0e6bf52a3f1cf624224341a9e2dc04fed7ee51660e7dff29137c74ffe6627d6c11991af",
            "29c76c9f0d51145a6db3a21d158d91ca185265b29d9bcb050b41ee655513129f5c6f6973b919e4040c",
            "2995fbe1b7f328091bf358651ead9fc5e2974544b97ee8b5f6328ccb7d5d6d90880a370c8c1e405fd1",
            "595068d1c3e3c27984cead9c8873727e9c9437df71a9455e6934d75556e2f99c6536992fd01112c7",
            "2185a7a9e2b765710e237539155961d125a89faef670d01caf6f8599b69dec171a6bc6712509e8f2ca",
            "20525f082ee9a6d0e673e0f6ac9e15a8d102149601533dee4cfa4e88231d5f240f7cd89e83d68bca6e",
            "497b0b0f0722c81c36e247ddabeea19f8eff3f6c4f1e57338ceda1dfd64f024111a6658dad65befec",
            "2ea685c1654d0d82e64ca297fb0b4124c27d012f0bd2fc18b177bf984a3e8c6b68cb7ce474ba12aa03",
            "d3652633ef7a9d25148a1a0418d1ba860b12081c0a86c4d68f4d2a26e0e860cb4366569ae177cee70",
            "2be9e718dd7202a6bc9f756427926f55d7ddde1d077be5a36b4155bbe86faaec5cc9dd36f1e381d898",
        },
        {
            "10afe68d7867570aa6cbf94dcb450553c5c3dde80b8c34a86fe023d29cf426be30b1f5323c1e7870ebcc9c914a121b27"
                + "fc852d271fb8923776a806c9823ccef",
            "185e3e9d6d70b991151b6d92d3070b7175d37dd3a0ad704a83ab9e50c38570d45d0d8a43d71afaf35a286c85a621bf4a"
                + "fe50c42dfbd3c97d92638fb61088fa3",
            "989cd206cbdca5635247541d099d231bf4323af36d12db26f99aa3863c01e9f3d86069a85ec9c3c24dcbb19d2abad7cb"
                + "c18649e8779bcf21c5d5b2669cd20d",
            "18560241e629b8479774d0fbb23635f8045a54378610336a90734e866d3f4d33fadb4dfce5525b431482bde9c49d2c78"
                + "71b7c2225ab520f1d5fc687bd29ef14",
            "128b3fb0f25ed41ffff90949627ade0e3c4d43d530e715d6d10b7964398db9457bfa5107263710cba29f53a78b7924ed"
                + "61ebcc523404e4d8457b61fa9297d75",
            "1564b2e7fa69b5d138dee27a524ff6627657681d8bfb4db4650b2972da77534243c545851fc0de3002dbf6688fa37baf"
                + "1d799395eac0c7aef587a935744272a",
            "6d459ee5167c3058a6da7ec9bb93aa962f95b3dad5f32fcf3c7db1945ea78a1f01434bcb88866c38fc19916313e70587"
                + "faee143fedd3368c476b7a45d19b8e",
            "1116492e17f41de4b1003e4365c55f4beffacaa3dee8901860d654bc61713e0ecb930bc2e6a446b7f6aad78ad7d17f4e"
                + "5200a862139837f5858efbc45ede3f2",
            "8efde2bc0f64f5d5afb1a989f76999cecf4f4f3af21acb47eb73f1785d435ff1f218df01393f2cb6630162a722c991f5"
                + "073d9359aeacd51a7039d01d1cd69",
            "74d43da45b4a454ac2771ecfe82d86d4a734598ee3d9a164bcae3aae363b1340e947a22cb9a8d7004fb9dffbc1e349e1"
                + "b487f7ae2c8895804cfa4e4c0540d2",
            "afc034f71d181bb5a9d2b1d762e42ab294068a2f924157415dc092346880d26bc68a8a732065bbc0d5cc6faf2c481cf5"
                + "10ef3de9c3292ad266eb055519bde9",
            "1687627a214facc54d281f559a0c066bdb666cb9d9f390588d7a15c1c5f9cf8b303d36ecdc6e0a1ea0ef0d9cef8f8eaa"
                + "c3efca8a6d891daebd1e65496e95058",
        },
        {
            "209822c762adb19168227bda31f59803e5c8996b5a91ee558c1edf1a44d1acb0afa979e241f8c3f69d52c45fdec4eb14"
                + "540b82e79c9b9d991996893604ec02cd068f573f4cd613128bd74b55ea8326a43a82040",
            "d81086438af035e15d5b4b5c56cca6d11a7ac9a36ee8d81c102acc67555f5295aebb6678d14275da44be2b7ac51c4096"
                + "3e67ae0b08421e5d1678fb06c5d78658870c5e7bc6666b62d6cd4a707720f7c28db6296",
            "60b718568e4f5bb211ec13d9a2758c966da2ffa2189796c90750bf39026cdfdf02e824fbeb7101e17438815368522ba2"
                + "33f20589ec9cebde4f350dcc5f1981d1186906c4d2ad0a4073aa2be59fd7f477b12188c",
            "108356ffd493e0282b97138d4b6f727fcf79c7a9d775a42b2c7b1e943aaf685a5a0174e4b9b35e5d379023c53627d884"
                + "8d2935a6748dc566b8d5665ce3ea6afd488f39304be8911fd6014bec123bdfe7896e1f62",
            "54dbe1ee92af6e756f96bb3b47a9fdc3f1f454c57a5fbd290c1fb1a910302be2f00c4d972b1e3ee429cde9b3f08aa37f"
                + "6d1321dd5c15508777466141243a14558160c138eb8ffd532e3e5dd3ee980394dd2e482",
            "95110ea61bc98bafce538669d4db4ce20535b5236975de49551dac743cf3897a572020c80f98693caa4836fa6a17b5ca"
                + "7e8fdc6654b659f05574fa89cd2b71456e50780d13a27f8605693eb9f7fad478e204cb3",
            "7e52a41fb14e3fdb4ac481b364a1e5449298e79989424c3b0357a42ebdaa1184dca564a331c46710d1c2983057b43edb"
                + "da788f50cf768912bbc261ef22b41455fe99eef5d531f66b3185f430530c8b01f67b678",
            "65c05934fa7a790edecfdae0a394680c1abb7b5fbf3e3f46bf1ad672fb5121cebddc6a3c88595a7d4a88142fd9d09583"
                + "3b3bbc754057410943e40ebb116a11c459b7a35a316d0d2460ace691db56b3a65622df5",
            "8f5dee4eda4e497fb79641e4bdee15764b78d9d3bfe5da7584f7fa04a18f45b80d70c03833dfc4b055a8118e0f8d85d2"
                + "03db01c5be28244abec204e5f5ab4e8c13e764d49879db68a51485da4e2b6764f3d4120",
            "d5df538d1105740f3918e6a8d3167c585c0ba92d462ed3fb1694bd0dbf11f48c45f117ca0f8b65a72d1b7e7e5743ddfe"
                + "37bc16e03df51d787c0be83ab14d914c24856ad02cc7ebb21f3e98e3d9b6dbd765df9bd",
            "ea23e839c9e9985557fb943259827bd81870387ab17cdcaa4f683f48cb6704b83033aa1a197a37710274185253fb764e"
                + "a6518aea26ae77c5e9093efd186790f4c942ec310a69a0a6b52aacda9fcfad37229aaa",
            "c425da84aa95d7702d7ff825618102b9e9fad87ddf40fa7387ae385b4fb7cde5cd6c58f5b45b56fdbcd6a06c31d12e54"
                + "fa9c63c3298b9f1bb45371a0611efcfabf5bc4e405beaa6ec20d9e5e681c440c33aa02",
        },
    };

    private static final int NVARIANTS = 11;

    // the chains each variant runs, as (mode, number of pushed points)
    private static final int[][][] RUNS = {
        { { 0, 3 }, { 1, 3 }, { 2, 3 }, { -1, 0 }, { -1, 3 } },
        { { 0, 3 } },
        { { 0, 3 } },
        { { 0, 3 }, { -1, 0 } },
        { { 0, 3 }, { -1, 0 } },
        { { 0, 3 }, { -1, 0 } },
        { { 0, 3 }, { -1, 0 } },
        { { 0, 3 }, { -1, 0 } },
        { { 0, 3 }, { -1, 0 } },
        { { 0, 3 }, { -1, 0 } },
        { { 0, 3 }, { -1, 0 } }
    };

    public String getName()
    {
        return "Hd";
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
        }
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

    private static String[] kernel(SQIsignEngine e)
    {
        SQIsignEngine[] engines = SQIsignEngineTest.engines();
        for (int s = 0; s < engines.length; s++)
        {
            if (engines[s].name.equals(e.name))
            {
                return KERNELS[s];
            }
        }
        throw new IllegalArgumentException(e.name);
    }

    private static final class Battery
    {
        private final SQIsignEngine e;
        private final Fp2Field gf;
        private final EcArith ec;
        private final HdTheta th;
        private final HdGluing gluing;
        private final HdSplitting splitting;
        private final Sink out;
        private final StringBuffer problems;
        private final SHAKEDigest rng = new SHAKEDigest(256);
        private final int f;
        private final int n;
        private int posSeen;

        Battery(SQIsignEngine e, StringBuffer lines, StringBuffer problems)
        {
            this.e = e;
            this.gf = e.gf;
            this.ec = e.ec;
            this.th = e.hdTheta;
            this.gluing = e.hdGluing;
            this.splitting = e.hdSplitting;
            this.out = new Sink(e, lines);
            this.problems = problems;
            this.f = e.f;
            this.n = e.responseBits;
            byte[] tag = Strings.toByteArray("SQIsign v3 HD test vectors" + e.name);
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

        private ThetaPoint rndTheta()
        {
            ThetaPoint T = new ThetaPoint();
            gf.fp2Copy(T.x, rndFp2());
            gf.fp2Copy(T.y, rndFp2());
            gf.fp2Copy(T.z, rndFp2());
            gf.fp2Copy(T.t, rndFp2());
            return T;
        }

        private EcPoint rndPoint()
        {
            EcPoint P = new EcPoint(e.gf);
            gf.fp2Copy(P.x, rndFp2());
            gf.fp2Copy(P.z, rndFp2());
            return P;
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
            thetaTransforms();
            thetaStructures();
            genericSteps();

            // the verifier's product and kernel for KAT count 0
            String[] hx = kernel(e);
            ThetaCoupleCurve E12 = new ThetaCoupleCurve(e.gf);
            setHex(E12.E1.A, hx[0], hx[1]);
            setHex(E12.E2.A, hx[2], hx[3]);
            ThetaKernelCouplePoints ker = new ThetaKernelCouplePoints(e.gf);
            setAffine(ker.T1.P1, hx[4], hx[5]);
            setAffine(ker.T1.P2, hx[6], hx[7]);
            setAffine(ker.T2.P1, hx[8], hx[9]);
            setAffine(ker.T2.P2, hx[10], hx[11]);
            out.curve2("E12", E12);
            out.pt2("T1", ker.T1);
            out.pt2("T2", ker.T2);
            ThetaCoupleCurve E12n = copyOf(E12);
            ec.curveNormalizeA24(E12n.E1);
            ec.curveNormalizeA24(E12n.E2);
            out.curve2("E12n", E12n);

            couplePoints(E12, E12n, ker);

            // canonical bases of order 2^f of E1 and E2, the points pushed through the chains
            EcBasis B1 = new EcBasis(e.gf), B2 = new EcBasis(e.gf);
            out.u32("hint_B1", e.ecBasis.toBasis2fToHint(B1, EcCurve.copyOf(E12.E1), f, 0));
            out.basis("B1", B1);
            out.u32("hint_B2", e.ecBasis.toBasis2fToHint(B2, EcCurve.copyOf(E12.E2), f, 0));
            out.basis("B2", B2);
            ThetaKernelCouplePoints kb = new ThetaKernelCouplePoints(e.gf);
            HdTheta.copyBasesToKernel(kb, B1, B2);
            out.pt2("kb_T1", kb.T1);
            out.pt2("kb_T2", kb.T2);
            if (problems != null && (!sameCoordinates(kb.T1.P1, B1.P) || !sameCoordinates(kb.T1.P2, B2.P)
                || !sameCoordinates(kb.T2.P1, B1.Q) || !sameCoordinates(kb.T2.P2, B2.Q)))
            {
                problem("copy_bases_to_kernel is not T1 = (B1.P, B2.P), T2 = (B1.Q, B2.Q)");
            }

            ladder(E12n, ker);
            symmetricElements(E12);
            variants(E12, E12n, ker, B1, B2);
            splittings();
            splittingHelpers();

            if (problems != null && posSeen != 0x7F)
            {
                problem("the symmetric elements did not reach every case: " + Integer.toBinaryString(posSeen));
            }
        }

        private void thetaTransforms()
        {
            for (int i = 0; i < 8; i++)
            {
                ThetaPoint P = rndTheta(), Q = rndTheta(), R = new ThetaPoint();
                out.theta("theta_P", P);
                th.hadamard(R, P);
                out.theta("hadamard", R);
                ThetaPoint H = ThetaPoint.copyOf(R);
                ThetaPoint.copy(R, P);
                th.hadamard(R, R);
                out.theta("hadamard_inplace", R);
                checkSame("hadamard in place", R, H);
                th.toSquaredTheta(R, P);
                out.theta("to_squared", R);
                th.invertPoint(R, P);
                out.theta("invert", R);
                ThetaPoint I = ThetaPoint.copyOf(R);
                ThetaPoint.copy(R, P);
                th.invertPoint(R, R);
                out.theta("invert_inplace", R);
                checkSame("invert in place", R, I);
                th.pointwiseSquare(R, P);
                out.theta("square", R);
                th.pointwiseProduct(R, P, Q);
                out.theta("product", R);
                boolean isProduct = th.isProductThetaPoint(P);
                out.bool("is_product_rnd", isProduct);
                Fp2 a = rndFp2(), b = rndFp2(), c = rndFp2(), d = rndFp2();
                gf.fp2Mul(R.x, a, c);
                gf.fp2Mul(R.y, a, d);
                gf.fp2Mul(R.z, b, c);
                gf.fp2Mul(R.t, b, d);
                boolean isTensor = th.isProductThetaPoint(R);
                out.bool("is_product_tensor", isTensor);

                if (problems != null)
                {
                    // H(H(P)) = 4P, P * invert(P) has four equal coordinates (xyzt)
                    ThetaPoint HH = new ThetaPoint();
                    th.hadamard(HH, H);
                    ThetaPoint four = new ThetaPoint();
                    gf.fp2MulSmall(four.x, P.x, 4);
                    gf.fp2MulSmall(four.y, P.y, 4);
                    gf.fp2MulSmall(four.z, P.z, 4);
                    gf.fp2MulSmall(four.t, P.t, 4);
                    checkSame("hadamard twice", HH, four);
                    ThetaPoint PI = new ThetaPoint();
                    th.pointwiseProduct(PI, P, I);
                    if (gf.fp2IsEqual(PI.x, PI.y) == 0 || gf.fp2IsEqual(PI.x, PI.z) == 0
                        || gf.fp2IsEqual(PI.x, PI.t) == 0)
                    {
                        problem("invert: P * invert(P) is not (xyzt : xyzt : xyzt : xyzt)");
                    }
                    if (isProduct || !isTensor)
                    {
                        problem("is_product: random " + isProduct + ", tensor " + isTensor);
                    }
                }
            }
        }

        private void thetaStructures()
        {
            for (int i = 0; i < 4; i++)
            {
                ThetaStructure A = new ThetaStructure();
                ThetaPoint R = new ThetaPoint();
                ThetaPoint.copy(A.invDualNullPoint, rndTheta());
                ThetaPoint.copy(A.dblData, rndTheta());
                A.precomputation = false;
                th.extractDualNullPoint(R, A);
                out.theta("extract_dual", R);
                th.precomputation(A);
                out.theta("inv_sqr_null", A.invSqrNullPoint);
                ThetaPoint invSqr = ThetaPoint.copyOf(A.invSqrNullPoint);
                ThetaPoint P = rndTheta();
                th.dbl(R, A, P);
                out.theta("dbl", R);
                ThetaPoint D = ThetaPoint.copyOf(R);
                th.dblIter(R, A, P, 0);
                out.theta("dbl_iter0", R);
                checkSame("dbl_iter 0", R, P);
                th.dblIter(R, A, P, 1);
                out.theta("dbl_iter1", R);
                checkSame("dbl_iter 1", R, D);
                th.dblIter(R, A, P, 7);
                out.theta("dbl_iter7", R);
                ThetaPoint.copy(A.dblData, rndTheta());
                th.precomputation(A);
                out.theta("inv_sqr_null_again", A.invSqrNullPoint);
                checkSame("precomputation done once", A.invSqrNullPoint, invSqr);
            }
        }

        /**
         * Generic steps on random points of order 8, and on T2 = (a : b : a : b), whose squared theta point has
         * z = t = 0: the isotropy test then passes as 0 = 0 and only the test for zero coordinates rejects.
         */
        private void genericSteps()
        {
            for (int i = 0; i < 6; i++)
            {
                ThetaPoint T1 = rndTheta(), T2 = rndTheta(), P = rndTheta(), R = new ThetaPoint();
                if (i >= 4)
                {
                    gf.fp2Copy(T2.z, T2.x);
                    gf.fp2Copy(T2.t, T2.y);
                }
                for (int cfg = 0; cfg < 4; cfg++)
                {
                    boolean dual = (cfg & 1) != 0, verify = (cfg & 2) != 0;
                    ThetaStructure step = new ThetaStructure();
                    step.precomputation = true;
                    boolean ok = e.hd.isogenyCompute(step, T1, T2, dual, verify);
                    out.bool("step_ok", ok);
                    out.theta("step_inv_dual", step.invDualNullPoint);
                    out.theta("step_dbl_data", step.dblData);
                    out.bool("step_precomputation", step.precomputation);
                    e.hd.isogenyEval(R, step, P, dual);
                    out.theta("step_eval", R);
                    if (problems != null && (verify ? i >= 4 && !dual && ok : !ok))
                    {
                        problem("generic step " + i + "/" + cfg + ": " + ok);
                    }
                }
            }
        }

        private void couplePoints(ThetaCoupleCurve E12, ThetaCoupleCurve E12n, ThetaKernelCouplePoints ker)
        {
            ThetaCouplePoint R = new ThetaCouplePoint(e.gf);
            th.dblCouplePoint(R, ker.T1, E12);
            out.pt2("dbl_couple", R);
            th.dblCouplePointIter(R, 0, ker.T1, E12);
            out.pt2("dbl_couple_iter0", R);
            th.dblCouplePointIter(R, 3, ker.T1, E12);
            out.pt2("dbl_couple_iter3", R);
            th.dblCouplePointIter(R, n + 1, ker.T2, E12n);
            out.pt2("dbl_couple_iter_n1", R);
            if (problems != null && (!ec.isTwoTorsion(R.P1, E12n.E1) || !ec.isTwoTorsion(R.P2, E12n.E2)))
            {
                problem("[2^(n + 1)]T2 of the verifier's kernel is not of order 2");
            }
        }

        private void ladder(ThetaCoupleCurve E12n, ThetaKernelCouplePoints ker)
        {
            int[] pows = { 1, 5, n / 2 };
            EcPoint O = new EcPoint(e.gf), Re = new EcPoint(e.gf), Ro = new EcPoint(e.gf);
            for (int t = 0; t < 3; t++)
            {
                gluing.ladder(Re, Ro, ker.T1.P1, O, ker.T1.P1, pows[t], E12n.E1);
                out.pt("ladder_even", Re);
                out.pt("ladder_odd", Ro);
                if (problems != null)
                {
                    // [2^k]P and [2^k - 1]P
                    EcPoint expect = new EcPoint(e.gf);
                    EcCurve T = EcCurve.copyOf(E12n.E1);
                    ec.dblIter(expect, pows[t], ker.T1.P1, T);
                    if (!ec.isEqual(Re, expect))
                    {
                        problem("ladder: Reven is not [2^" + pows[t] + "]P");
                    }
                    BigInteger k = BigInteger.ONE.shiftLeft(pows[t]).subtract(BigInteger.ONE);
                    ec.mul(expect, k, pows[t], ker.T1.P1, T);
                    if (!ec.isEqual(Ro, expect))
                    {
                        problem("ladder: Rodd is not [2^" + pows[t] + " - 1]P");
                    }
                }
            }
        }

        private void symmetricElements(ThetaCoupleCurve E12)
        {
            EcCurve[] curves = { EcCurve.copyOf(E12.E1), EcCurve.copyOf(E12.E2), new EcCurve(e.gf) };
            for (int c = 0; c < 3; c++)
            {
                EcCurve T = EcCurve.copyOf(curves[c]);
                EcBasis B = new EcBasis(e.gf), B4 = new EcBasis(e.gf);
                out.u32("sym_hint", e.ecBasis.toBasis2fToHint(B, T, f, 0));
                ec.dblIterBasis(B4, f - 2, B, T);
                out.basis("sym_B4", B4);
                EcPoint[][] pairs = { { B4.P, B4.Q }, { B4.Q, B4.P }, { B4.P, B4.PmQ }, { B4.PmQ, B4.P },
                    { B4.Q, B4.PmQ }, { B4.PmQ, B4.Q }, { B4.P, B4.P } };
                for (int t = 0; t < pairs.length; t++)
                {
                    symmetric(pairs[t][0], pairs[t][1]);
                }
                for (int t = 0; t < 12; t++)
                {
                    BigInteger a = rndScalar(2), b = rndScalar(2), cc = rndScalar(2), d = rndScalar(2);
                    EcPoint R = new EcPoint(e.gf), S = new EcPoint(e.gf);
                    out.bool("sym_R_ok", ec.biscalarMul(R, a, b, 2, B4, T));
                    out.bool("sym_S_ok", ec.biscalarMul(S, cc, d, 2, B4, T));
                    out.pt("sym_R", R);
                    out.pt("sym_S", S);
                    symmetric(R, S);
                }
            }
        }

        private void symmetric(EcPoint T1_4, EcPoint T2_4)
        {
            HdGluing.SymmetricElementBasis basis = new HdGluing.SymmetricElementBasis();
            int pos = gluing.computeSymmetricElement(basis, T1_4, T2_4);
            out.u32("sym_pos", pos);
            out.symbasis("sym_basis", basis);
            posSeen |= pos == 255 ? 1 << 6 : 1 << pos;
        }

        private void variants(ThetaCoupleCurve E12, ThetaCoupleCurve E12n, ThetaKernelCouplePoints ker, EcBasis B1,
            EcBasis B2)
        {
            ThetaKernelCouplePoints[] vk = new ThetaKernelCouplePoints[NVARIANTS];
            int[] vn = new int[NVARIANTS];
            for (int v = 0; v < NVARIANTS; v++)
            {
                vk[v] = copyOf(ker);
                vn[v] = n;
            }
            // v1: ([3]T1, [5]T2), the same subgroup (on the curves with A24 normalised, as the protocol has them)
            mulSmall(vk[1].T1.P1, 3, 2, ker.T1.P1, E12n.E1);
            mulSmall(vk[1].T1.P2, 3, 2, ker.T1.P2, E12n.E2);
            mulSmall(vk[1].T2.P1, 5, 3, ker.T2.P1, E12n.E1);
            mulSmall(vk[1].T2.P2, 5, 3, ker.T2.P2, E12n.E2);
            // v2: (T2, T1), the same subgroup
            ThetaCouplePoint.copy(vk[2].T1, ker.T2);
            ThetaCouplePoint.copy(vk[2].T2, ker.T1);
            // v3: ([2]T1, [2]T2) for a chain one step shorter: a valid kernel, its codomain not a product
            th.dblCouplePoint(vk[3].T1, ker.T1, E12);
            th.dblCouplePoint(vk[3].T2, ker.T2, E12);
            vn[3] = n - 1;
            // v4: T1 = ([1 + 2^(n/2)]P1, P2): isotropic only up to about half the chain
            BigInteger k = BigInteger.ONE.add(BigInteger.ONE.shiftLeft(n / 2));
            ec.mul(vk[4].T1.P1, k, n / 2 + 1, ker.T1.P1, EcCurve.copyOf(E12n.E1));
            // v5: T1 = ([3]P1, P2): not isotropic at the 4-torsion
            mulSmall(vk[5].T1.P1, 3, 2, ker.T1.P1, E12n.E1);
            // v6: (T1, T1)
            ThetaCouplePoint.copy(vk[6].T2, ker.T1);
            // v7: T2 = ([2]Q1, Q2)
            mulSmall(vk[7].T2.P1, 2, 2, ker.T2.P1, E12n.E1);
            // v8: T1 = (P1, O)
            EcPoint.copy(vk[8].T1.P2, new EcPoint(e.gf));
            // v9: T2 = (Q1, [2]Q2): [4]K2_8 has a component of order 1 on E2
            mulSmall(vk[9].T2.P2, 2, 2, ker.T2.P2, E12n.E2);
            // v10: T2 = (Q1, P2): [4]K1_8 and [4]K2_8 agree on E2
            EcPoint.copy(vk[10].T2.P2, ker.T1.P2);

            ThetaCoupleCurve[] E34s = new ThetaCoupleCurve[NVARIANTS * 5];
            ThetaCouplePoint[][] P12s = new ThetaCouplePoint[NVARIANTS * 5][];
            boolean[] oks = new boolean[NVARIANTS * 5];
            for (int v = 0; v < NVARIANTS; v++)
            {
                ThetaKernelCouplePoints kv = vk[v];
                int nv = vn[v];
                out.u32("variant", v);
                out.pt2("v_T1", kv.T1);
                out.pt2("v_T2", kv.T2);

                // the gluing at the first step, with each flag
                ThetaCouplePoint K1_8 = new ThetaCouplePoint(e.gf), K2_8 = new ThetaCouplePoint(e.gf);
                th.dblCouplePointIter(K1_8, nv - 1, kv.T1, E12n);
                th.dblCouplePointIter(K2_8, nv - 1, kv.T2, E12n);
                out.pt2("K1_8", K1_8);
                out.pt2("K2_8", K2_8);
                ThetaGluing[] G = new ThetaGluing[3];
                boolean[] gok = new boolean[3];
                for (int cfg = 0; cfg < 3; cfg++)
                {
                    G[cfg] = new ThetaGluing();
                    gok[cfg] = gluing.compute(G[cfg], E12n, K1_8, K2_8, cfg == 1, cfg == 2);
                    out.bool("glue_ok", gok[cfg]);
                    out.gluing("glue", G[cfg]);
                    // (when the gluing failed, M may not fit the null point and the special case's test of t can fire)
                    if (cfg == 0)
                    {
                        ThetaCouplePoint Pc = new ThetaCouplePoint(e.gf);
                        ThetaPoint img = new ThetaPoint();
                        EcPoint.copy(Pc.P1, B1.P);
                        out.bool("special_ok", gluing.evalPointSpecialCase(img, Pc, G[cfg], false));
                        out.theta("special", img);
                        EcPoint.copy(Pc.P1, new EcPoint(e.gf));
                        EcPoint.copy(Pc.P2, B2.Q);
                        img = new ThetaPoint();
                        out.bool("special_dual_ok", gluing.evalPointSpecialCase(img, Pc, G[cfg], true));
                        out.theta("special_dual", img);
                        EcPoint.copy(Pc.P1, B1.P);
                        img = new ThetaPoint();
                        boolean both = gluing.evalPointSpecialCase(img, Pc, G[cfg], false);
                        out.bool("special_both_ok", both);
                        out.theta("special_both", img);
                        // the image of any couple has t = 0 when the gluing is consistent: the dual theta null point
                        // of its codomain has t = 0
                        if (problems != null && gok[cfg] && !both)
                        {
                            problem("variant " + v + ": a couple with no zero component has t != 0");
                        }
                    }
                }
                checkGluingFlags(v, G, gok);

                startChain(kv, nv, E12n, B1, B2);

                // whole chains
                for (int r = 0; r < RUNS[v].length; r++)
                {
                    int mode = RUNS[v][r][0], numP = RUNS[v][r][1];
                    ThetaCoupleCurve Ec = copyOf(E12), E34 = new ThetaCoupleCurve(e.gf);
                    ThetaCouplePoint[] P12 = ThetaCouplePoint.newArray(e.gf, 3);
                    EcPoint.copy(P12[0].P1, B1.P);
                    EcPoint.copy(P12[1].P1, B1.Q);
                    EcPoint.copy(P12[2].P2, B2.P);
                    out.u32("chain_mode", mode);
                    boolean ok = runChain(mode, nv, Ec, kv, E34, numP != 0 ? P12 : null, numP);
                    out.bool("chain_ok", ok);
                    out.curve2("chain_E12", Ec);
                    out.curve2("chain_E34", E34);
                    for (int j = 0; j < 3; j++)
                    {
                        out.pt2("chain_P12", P12[j]);
                    }
                    E34s[5 * v + r] = E34;
                    P12s[5 * v + r] = P12;
                    oks[5 * v + r] = ok;
                }
            }
            checkChains(E34s, P12s, oks);
        }

        private void startChain(ThetaKernelCouplePoints kv, int nv, ThetaCoupleCurve E12n, EcBasis B1, EcBasis B2)
        {
            for (int m = 0; m < 2; m++)
            {
                int mode = m == 0 ? 0 : -1;
                int space = 1;
                for (int i = 1; i < nv; i *= 2)
                {
                    ++space;
                }
                int[] todo = new int[32];
                ThetaPoint[] Q1 = ThetaPoint.newArray(32), Q2 = ThetaPoint.newArray(32);
                ThetaPoint[] pts = ThetaPoint.newArray(2);
                ThetaCouplePoint[] P12 = ThetaCouplePoint.newArray(e.gf, 2);
                ThetaGluing G = new ThetaGluing();
                todo[0] = nv;
                EcPoint.copy(P12[0].P1, B1.P);
                EcPoint.copy(P12[1].P2, B2.Q);
                int cur = gluing.startChain(G, Q1, Q2, pts, todo, space, 2, copyOf(E12n), P12, kv, mode);
                // C returns 0 when the gluing fails
                out.u32("start_current", cur == HdGluing.FAILED ? 0 : cur);
                out.gluing("start_glue", G);
                for (int i = 0; i < space; i++)
                {
                    out.u32("start_todo", todo[i]);
                    out.theta("start_Q1", Q1[i]);
                    out.theta("start_Q2", Q2[i]);
                }
                out.theta("start_pts0", pts[0]);
                out.theta("start_pts1", pts[1]);
            }
        }

        private boolean runChain(int mode, int nv, ThetaCoupleCurve E12, ThetaKernelCouplePoints ker,
            ThetaCoupleCurve E34, ThetaCouplePoint[] P12, int numP)
        {
            switch (mode)
            {
            case 0:
                return e.hd.computeAndEval(nv, E12, ker, E34, P12, numP);
            case 1:
                return e.hd.computeAndEvalE1(nv, E12, ker, E34, P12, numP);
            case 2:
                return e.hd.computeAndEvalE2(nv, E12, ker, E34, P12, numP);
            default:
                return e.hd.computeAndEvalVerify(nv, E12, ker, E34, P12, numP);
            }
        }

        private void splittings()
        {
            for (int i = 0; i < 4; i++)
            {
                EcPoint th1 = rndPoint(), th2 = rndPoint(), p1 = rndPoint(), p2 = rndPoint();
                EcPoint q1 = rndPoint(), q2 = rndPoint();
                // i = 1: E2's null point (1 : 1) is not valid; i = 2: E1's (1 : i) is not; i = 3: E1's (0 : z) has a
                // zero
                if (i == 1)
                {
                    gf.fp2SetOne(th2.x);
                    gf.fp2SetOne(th2.z);
                }
                else if (i == 2)
                {
                    gf.fp2SetOne(th1.x);
                    gf.fp2SetZero(th1.z);
                    gf.fpSetOne(th1.z.im);
                }
                else if (i == 3)
                {
                    gf.fp2SetZero(th1.x);
                }
                ThetaPoint nul = untensor(th1, th2);
                ThetaPoint[] pts = { untensor(p1, p2), untensor(q1, q2) };
                out.theta("split_null", nul);
                for (int t = 0; t < 6; t++)
                {
                    // t = 0..3: modes 0, 1, 2, -1; t = 4: mode 0, a point not a product; t = 5: mode 0, the null point
                    // not a product
                    int index = t < 4 ? (t == 3 ? -1 : t) : 0;
                    ThetaCoupleCurve Es = new ThetaCoupleCurve(e.gf);
                    ThetaCouplePoint[] P12 = ThetaCouplePoint.newArray(e.gf, 2);
                    ThetaPoint nc = ThetaPoint.copyOf(nul);
                    ThetaPoint[] pc = { ThetaPoint.copyOf(pts[0]), ThetaPoint.copyOf(pts[1]) };
                    if (t == 4)
                    {
                        ThetaPoint.copy(pc[1], rndTheta());
                    }
                    else if (t == 5)
                    {
                        ThetaPoint.copy(nc, rndTheta());
                    }
                    boolean ok = splitting.toEllipticProduct(Es, P12, nc, pc, 2, index);
                    out.bool("split_ok", ok);
                    out.curve2("split_E", Es);
                    out.pt2("split_P0", P12[0]);
                    out.pt2("split_P1", P12[1]);
                    out.theta("split_null_after", nc);
                    out.theta("split_pt0_after", pc[0]);
                    checkSplitting(i, t, index, ok, Es, P12, th1, th2, new EcPoint[]{ p1, q1 },
                        new EcPoint[]{ p2, q2 });
                }
            }
        }

        private void splittingHelpers()
        {
            for (int t = 0; t < 6; t++)
            {
                EcPoint tp = rndPoint();
                if (t == 1)
                {
                    gf.fp2SetZero(tp.z);
                }
                else if (t == 2)
                {
                    gf.fp2SetZero(tp.x);
                }
                else if (t == 3)
                {
                    gf.fp2Copy(tp.z, tp.x);
                }
                else if (t == 4)
                {
                    gf.fp2Neg(tp.z, tp.x);
                }
                else if (t == 5)
                {
                    gf.fp2MulByI(tp.z, tp.x, 1);
                }
                boolean valid = splitting.checkValidThetaNullPoint(tp);
                out.bool("check_valid", valid);
                if (problems != null && valid != (t == 0))
                {
                    problem("check_valid_theta_null_point case " + t + ": " + valid);
                }
            }
            ThetaPoint T = rndTheta();
            splitting.changeCoordToProductThetaStruct(T);
            out.theta("change_coord", T);
            ThetaCouplePoint C = new ThetaCouplePoint(e.gf);
            out.bool("tensor_rnd", splitting.tensorProductToCouplePoint(C, T));
            out.pt2("tensor_rnd_C", C);
            EcPoint a = rndPoint(), b = rndPoint();
            gf.fp2Mul(T.x, a.x, b.x);
            gf.fp2Mul(T.y, a.x, b.z);
            gf.fp2Mul(T.z, a.z, b.x);
            gf.fp2Mul(T.t, a.z, b.z);
            boolean product = splitting.tensorProductToCouplePoint(C, T);
            out.bool("tensor_product", product);
            out.pt2("tensor_product_C", C);
            if (problems != null && (!product || !ec.isEqual(C.P1, a) || !ec.isEqual(C.P2, b)))
            {
                problem("tensor_product_to_couple_point does not give back the factors of (ac : ad : bc : bd)");
            }
        }

        // ---- C-independent checks --------------------------------------------------------------------------------

        /** The dual flag only leaves the last Hadamard transform out; the verify flag only adds checks. */
        private void checkGluingFlags(int v, ThetaGluing[] G, boolean[] ok)
        {
            if (problems == null)
            {
                return;
            }
            if (ok[0] && ok[1])
            {
                ThetaPoint H = new ThetaPoint();
                th.hadamard(H, G[1].codomain);
                checkSame("variant " + v + ": hadamard of the dual gluing codomain", H, G[0].codomain);
            }
            if (ok[2])
            {
                if (!ok[0])
                {
                    problem("variant " + v + ": the gluing passes with verify but not without");
                    return;
                }
                checkSame("variant " + v + ": verified gluing codomain", G[2].codomain, G[0].codomain);
                checkSame("variant " + v + ": verified gluing K1_8 image", G[2].invImageK1_8, G[0].invImageK1_8);
                checkSame("variant " + v + ": verified gluing K2_8 image", G[2].invImageK2_8, G[0].invImageK2_8);
            }
            // dependent, of lower order, with a zero component, agreeing on E2: [4]K1_8 and [4]K2_8 are not
            // independent points of order 2 in each component
            if (v >= 6 && ok[2])
            {
                problem("variant " + v + ": the gluing with verify accepts a kernel verify_two_torsion must refuse");
            }
        }

        private void checkChains(ThetaCoupleCurve[] E34, ThetaCouplePoint[][] P12, boolean[] ok)
        {
            if (problems == null)
            {
                return;
            }
            // the verifier's kernel splits in every mode; modes 1 and -1 compute what mode 0 computes for E3, mode 2
            // what it computes for E4, step for step
            for (int r = 0; r < 5; r++)
            {
                if (!ok[r])
                {
                    problem("the verifier's kernel does not split in run " + r);
                    return;
                }
            }
            checkNormalForm("mode 0 E3", E34[0].E1);
            checkNormalForm("mode 0 E4", E34[0].E2);
            checkSameCurve("mode 1 E3", E34[1].E1, E34[0].E1);
            checkSameCurve("mode 2 E4", E34[2].E2, E34[0].E2);
            checkSameCurve("mode -1 E3", E34[3].E1, E34[0].E1);
            checkSameCurve("mode -1 with points E3", E34[4].E1, E34[0].E1);
            for (int j = 0; j < 3; j++)
            {
                checkSamePoint("mode 1 image " + j, P12[1][j].P1, P12[0][j].P1);
                checkSamePoint("mode 2 image " + j, P12[2][j].P2, P12[0][j].P2);
                checkSamePoint("mode -1 image " + j, P12[4][j].P1, P12[0][j].P1);
            }
            // other generators of the same subgroup: the same isogeny, and the theta structure the chain ends in comes
            // from the image of <T1, T2>, so they split into the same product with the same images
            for (int v = 1; v <= 2; v++)
            {
                if (!ok[5 * v])
                {
                    problem("variant " + v + " (the same subgroup) does not split");
                    continue;
                }
                checkSameCurve("variant " + v + " E3", E34[5 * v].E1, E34[0].E1);
                checkSameCurve("variant " + v + " E4", E34[5 * v].E2, E34[0].E2);
                for (int j = 0; j < 3; j++)
                {
                    checkSamePoint("variant " + v + " image " + j + " on E3", P12[5 * v][j].P1, P12[0][j].P1);
                    checkSamePoint("variant " + v + " image " + j + " on E4", P12[5 * v][j].P2, P12[0][j].P2);
                }
            }
            // the verification mode rejects the kernels verify_two_torsion is there for
            for (int v = 6; v < NVARIANTS; v++)
            {
                if (ok[5 * v + 1])
                {
                    problem("variant " + v + " passes the verification mode");
                }
            }
        }

        /**
         * A product (th1 x th2) of theta null points splits, in the modes that compute a factor whose null point is
         * valid, into the curves thetaToMontgomery gives for th1 and th2, the points into the images of their
         * factors under the same changes of coordinates.
         */
        private void checkSplitting(int i, int t, int index, boolean ok, ThetaCoupleCurve Es, ThetaCouplePoint[] P12,
            EcPoint th1, EcPoint th2, EcPoint[] first, EcPoint[] second)
        {
            if (problems == null)
            {
                return;
            }
            boolean e1 = index == 0 || index == 1 || index == -1, e2 = index == 0 || index == 2;
            boolean valid1 = i != 2 && i != 3, valid2 = i != 1 && i != 3;
            boolean expect = t < 4 && (!e1 || valid1) && (!e2 || valid2) && (index != -1 || valid2) && i != 3;
            if (ok != expect)
            {
                problem("splitting " + i + "/" + t + ": " + ok + ", expected " + expect);
                return;
            }
            if (!ok)
            {
                return;
            }
            EcCurve E = new EcCurve(e.gf);
            EcChangeMatrix M = new EcChangeMatrix();
            if (e1)
            {
                e.ecIsog.thetaToMontgomery(E, M, th1);
                checkSameCurve("splitting " + i + "/" + t + " E1", Es.E1, E);
                for (int j = 0; j < 2; j++)
                {
                    EcPoint R = EcPoint.copyOf(first[j]);
                    e.ecIsog.applyIsomorphism(R, M);
                    checkSamePoint("splitting " + i + "/" + t + " P1 of point " + j, P12[j].P1, R);
                }
            }
            if (e2)
            {
                e.ecIsog.thetaToMontgomery(E, M, th2);
                checkSameCurve("splitting " + i + "/" + t + " E2", Es.E2, E);
                for (int j = 0; j < 2; j++)
                {
                    EcPoint R = EcPoint.copyOf(second[j]);
                    e.ecIsog.applyIsomorphism(R, M);
                    checkSamePoint("splitting " + i + "/" + t + " P2 of point " + j, P12[j].P2, R);
                }
            }
        }

        private void checkNormalForm(String what, EcCurve E)
        {
            String p = EcTest.normalFormProblem(gf, E);
            if (p != null)
            {
                problem(what + ": " + p);
            }
        }

        private void checkSameCurve(String what, EcCurve E, EcCurve F)
        {
            if (gf.fp2IsEqual(E.A, F.A) == 0 || gf.fp2IsEqual(E.C, F.C) == 0)
            {
                problem(what + " differs");
            }
        }

        private void checkSamePoint(String what, EcPoint P, EcPoint Q)
        {
            if (!ec.isEqual(P, Q))
            {
                problem(what + " differs");
            }
        }

        private boolean sameCoordinates(EcPoint P, EcPoint Q)
        {
            return gf.fp2IsEqual(P.x, Q.x) != 0 && gf.fp2IsEqual(P.z, Q.z) != 0;
        }

        private void checkSame(String what, ThetaPoint P, ThetaPoint Q)
        {
            if (problems != null && (gf.fp2IsEqual(P.x, Q.x) == 0 || gf.fp2IsEqual(P.y, Q.y) == 0
                || gf.fp2IsEqual(P.z, Q.z) == 0 || gf.fp2IsEqual(P.t, Q.t) == 0))
            {
                problem(what + " differs");
            }
        }

        private void problem(String what)
        {
            problems.append(what).append("; ");
        }

        // ---- helpers ---------------------------------------------------------------------------------------------

        private void setHex(Fp2 a, String re, String im)
        {
            gf.fpCopy(a.re, gf.fpFromBigInteger(new BigInteger(re, 16)));
            gf.fpCopy(a.im, gf.fpFromBigInteger(new BigInteger(im, 16)));
        }

        private void setAffine(EcPoint P, String re, String im)
        {
            setHex(P.x, re, im);
            gf.fp2SetOne(P.z);
        }

        /** R = [v]P on a copy of E, over kbits bits. */
        private void mulSmall(EcPoint R, int v, int kbits, EcPoint P, EcCurve E)
        {
            ec.mul(R, BigInteger.valueOf(v), kbits, P, EcCurve.copyOf(E));
        }

        /**
         * The tensor product (ac : ad : bc : bd) of th1 = (a : b) and th2 = (c : d), moved back by the inverse of the
         * splitting's change of coordinates (x + z, y + t, y - t, x - z), up to a factor 2.
         */
        private ThetaPoint untensor(EcPoint th1, EcPoint th2)
        {
            ThetaPoint T = new ThetaPoint(), out = new ThetaPoint();
            gf.fp2Mul(T.x, th1.x, th2.x);
            gf.fp2Mul(T.y, th1.x, th2.z);
            gf.fp2Mul(T.z, th1.z, th2.x);
            gf.fp2Mul(T.t, th1.z, th2.z);
            gf.fp2Add(out.x, T.x, T.t);
            gf.fp2Add(out.y, T.y, T.z);
            gf.fp2Sub(out.z, T.x, T.t);
            gf.fp2Sub(out.t, T.y, T.z);
            return out;
        }

        private ThetaCoupleCurve copyOf(ThetaCoupleCurve E)
        {
            ThetaCoupleCurve c = new ThetaCoupleCurve(e.gf);
            EcCurve.copy(c.E1, E.E1);
            EcCurve.copy(c.E2, E.E2);
            return c;
        }

        private ThetaKernelCouplePoints copyOf(ThetaKernelCouplePoints ker)
        {
            ThetaKernelCouplePoints k = new ThetaKernelCouplePoints(e.gf);
            ThetaCouplePoint.copy(k.T1, ker.T1);
            ThetaCouplePoint.copy(k.T2, ker.T2);
            return k;
        }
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

        void pt(String label, EcPoint P)
        {
            emit(label, encode(new Fp2[]{ P.x, P.z }));
        }

        void basis(String label, EcBasis B)
        {
            emit(label, encode(new Fp2[]{ B.P.x, B.P.z, B.Q.x, B.Q.z, B.PmQ.x, B.PmQ.z }));
        }

        void curve2(String label, ThetaCoupleCurve E)
        {
            emit(label, Arrays.concatenate(curve(E.E1), curve(E.E2)));
        }

        void theta(String label, ThetaPoint T)
        {
            emit(label, encode(new Fp2[]{ T.x, T.y, T.z, T.t }));
        }

        void pt2(String label, ThetaCouplePoint P)
        {
            emit(label, encode(new Fp2[]{ P.P1.x, P.P1.z, P.P2.x, P.P2.z }));
        }

        void gluing(String label, ThetaGluing G)
        {
            Fp2[] a = new Fp2[32];
            int k = 0;
            for (int i = 0; i < 4; i++)
            {
                for (int j = 0; j < 4; j++)
                {
                    a[k++] = G.M[i][j];
                }
            }
            ThetaPoint[] t = { G.codomain, G.invDualThetaNull, G.invImageK1_8, G.invImageK2_8 };
            for (int i = 0; i < 4; i++)
            {
                a[k++] = t[i].x;
                a[k++] = t[i].y;
                a[k++] = t[i].z;
                a[k++] = t[i].t;
            }
            emit(label, encode(a));
        }

        void symbasis(String label, HdGluing.SymmetricElementBasis B)
        {
            emit(label, encode(new Fp2[]{ B.delta, B.g1.s00, B.g1.s01, B.g1.s10, B.g2.s00, B.g2.s01, B.g2.s10,
                B.g3.s00, B.g3.s01, B.g3.s10 }));
        }

        private byte[] curve(EcCurve E)
        {
            byte[] buf = encode(new Fp2[]{ E.A, E.C, E.A24.x, E.A24.z });
            return Arrays.append(buf, (byte)(E.isA24ComputedAndNormalized ? 1 : 0));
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
        runTest(new HdTest());
    }
}
