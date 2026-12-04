package org.bouncycastle.pqc.crypto.sqisign;

import java.math.BigInteger;

import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Strings;
import org.bouncycastle.util.encoders.Hex;
import org.bouncycastle.util.test.SimpleTest;

/**
 * Checks the per-parameter-set constants of {@link SQIsignEngine} and {@link LllConfig}.
 * <p>
 * Every scalar is compared with the value the C reference compiles to (radix 64): the expected tables below are
 * the output of a program that prints the encoded sizes, the {@code ec_params.h} and {@code quaternion_constants.h}
 * values and every {@code lll_config.h} bound, built against the reference headers.
 * </p>
 * <p>
 * The precomputed tables are pinned to SHAKE256 digests of their values as decoded from the reference's C tables,
 * and checked by what they mean: p = c * 2^f - 1, the degrees are the next primes after their bases,
 * floor(sqrt(p)) is right, the basis of E0[2^f] lies on E0 with x(P - Q) consistent with x(P) and x(Q), and the six
 * action matrices satisfy i^2 = -1, j^2 = -p, k = ij, gen2 = i, 2 gen3 = i + j and 2 gen4 = 1 + k modulo 2^f.
 * </p>
 */
public class SQIsignEngineTest
    extends SimpleTest
{
    private static final String[] NAMES = { "p324_3", "p500_27", "p664_17" };

    private static final String[] KEYS = {
        "SECURITY_BITS", "CHALLENGE_BITS", "RESPONSE_BITS", "RESPONSE_BYTES", "FP_ENCODED_BYTES",
        "FP2_ENCODED_BYTES", "CHALLENGE_BYTES", "PUBLICKEY_BYTES", "SECRETKEY_BYTES", "SIGNATURE_BYTES",
        "IBZ_NLIMBS", "IBZ_MAX_BITS", "NWORDS_ORDER", "TORSION_EVEN_POWER", "CHALLENGE_POWER",
        "P_COFACTOR_FOR_2F_BITLENGTH", "EC_EXTRA_TORSION", "HD_EXTRA_TORSION", "QUAT_primality_num_iter",
        "QUAT_equiv_bound_coeff", "QUAT_qlapoty_used_power_of_two", "QUAT_P_BITS", "QUAT_SQRT_P_BITS", "FP_LAMBDA",
        "FP_PRIME", "FP_NORM", "FP_GAP_PUB", "FP_U_BITS", "FP_P_BITS", "FP_HEAD", "FP_L_BITS", "FP_D_SHIFT",
        "FP_E_BITS", "BLOCK_U_BITS", "LG_OUTER_ITS", "LG_OUTER_MIN", "LG_OUTER_HALVE_ROUNDS", "GRAM_TOT_BITS",
        "GRAM_WORK_BITS", "FP_NR_ROUNDS", "CT_LLL_TOURS", "QUAT_HNF_BITS", "QUAT_AINV_BITS", "QUAT_AINVOUT_BITS",
        "QUAT_BASIS_BITS", "QUAT_GRAM_BITS", "QUAT_GRAM_SHIFT", "QUAT_GRAM_OUT_BITS", "DIM2_THRESHOLD", "DIM2_W",
        "DIM2I_THRESHOLD", "DIM2I_W", "DIM2I_UP_SHIFT", "DIM2I_INNER_ITS"
    };

    // SHAKE256 of name|p,Px.re,Px.im,Qx.re,Qx.im,PmQx.re,PmQx.im,the 24 action entries (i, j, k, gen2, gen3, gen4,
    // each m00 m01 m10 m11),sqrt(p),SEC_DEGREE,COM_DEGREE,QUAT_prime_cofactor, as lowercase hex without leading
    // zeros; computed from the values decoded from the reference's C tables
    private static final String[] TABLE_DIGESTS = {
        "38918d901e8071ecb4ced0f9c3fc7b7641dd5e4f0bab477f2b837097687dc99f",
        "9edbbcfb7fb6093b9be4394fb13a8e4a3f240989333659c5dffa01e99ebb8834",
        "883978ccc514e411354b4e8f1afbe18cf8ed3d9e90a582c99e4d0291e1d40086"
    };

    /** {@code lg_outer_its_for_round(r)} is compared for r = 0 .. LG_ROUNDS. */
    private static final int LG_ROUNDS = 40;

    // the C build's values of KEYS, then lg_outer_its_for_round(0 .. 40)
    private static final int[][] EXPECTED = {
        // p324_3
        { 128, 128, 196, 25, 41, 82, 16, 83, 270, 200, 30, 1920, 6, 324, 128, 2, 2, 2, 64, 15, 322, 326, 163, 128,
          326, 454, 582, 256, 640, 256, 896, 134, 826, 256, 32, 4, 3, 768, 800, 5, 13, 456, 288, 288, 768, 866, 134,
          1000, 30, 63, 27, 59, 3, 28, 32, 32, 32, 32, 16, 16, 16, 8, 8, 8, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
          4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4 },
        // p500_27
        { 192, 192, 302, 38, 64, 128, 24, 129, 417, 306, 40, 2560, 8, 500, 192, 5, 2, 2, 96, 19, 498, 505, 253, 192,
          505, 697, 889, 320, 832, 320, 1152, 217, 1191, 320, 40, 4, 3, 1088, 1120, 5, 13, 699, 352, 352, 1088, 1231,
          217, 1448, 30, 63, 27, 59, 3, 28, 40, 40, 40, 40, 20, 20, 20, 10, 10, 10, 5, 5, 5, 4, 4, 4, 4, 4, 4, 4, 4,
          4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4 },
        // p664_17
        { 256, 256, 400, 51, 84, 168, 32, 169, 549, 406, 55, 3520, 11, 664, 256, 5, 2, 2, 128, 22, 662, 669, 335,
          256, 669, 925, 1181, 448, 1152, 448, 1600, 285, 1571, 448, 56, 4, 3, 1472, 1504, 5, 14, 927, 480, 480,
          1472, 1611, 285, 1896, 30, 63, 27, 59, 3, 28, 56, 56, 56, 56, 28, 28, 28, 14, 14, 14, 7, 7, 7, 4, 4, 4, 4,
          4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4 },
    };

    public String getName()
    {
        return "SQIsignEngine";
    }

    static SQIsignEngine[] engines()
    {
        return new SQIsignEngine[]{ SQIsignEngine.p324(), SQIsignEngine.p500(), SQIsignEngine.p664() };
    }

    public void performTest()
    {
        SQIsignEngine[] engines = engines();
        for (int s = 0; s < engines.length; s++)
        {
            SQIsignEngine e = engines[s];
            isEquals("name", NAMES[s], e.name);
            checkScalars(e, EXPECTED[s]);
            checkTables(e, TABLE_DIGESTS[s]);
            checkPrimes(e);
            checkE0(e);
            checkActions(e);
        }
    }

    private static int[] scalars(SQIsignEngine e)
    {
        LllConfig l = e.lll;
        int[] named = {
            e.lambda, e.lambda, e.responseBits, e.responseBytes, e.fpEncodedBytes,
            e.fp2EncodedBytes, e.challengeBytes, e.publicKeyBytes, e.secretKeyBytes, e.signatureBytes,
            e.ibzMaxBits / 64, e.ibzMaxBits, e.orderBits / 64, e.f, e.lambda,
            BigInteger.valueOf(e.pCofactorFor2f).bitLength(), SQIsignEngine.EC_EXTRA_TORSION,
            SQIsignEngine.HD_EXTRA_TORSION, e.primalityNumIter,
            e.equivBoundCoeff, e.qlapotyUsedPowerOfTwo, e.quatPBits, e.quatSqrtPBits, l.fpLambda,
            l.fpPrime, l.fpNorm, l.fpGapPub, l.fpUBits, l.fpPBits, l.fpHead, l.fpLBits, l.fpDShift,
            l.fpEBits, l.blockUBits, l.lgOuterIts, LllConfig.LG_OUTER_MIN, LllConfig.LG_OUTER_HALVE_ROUNDS,
            l.gramTotBits, l.gramWorkBits, LllConfig.FP_NR_ROUNDS, l.ctLllTours, l.quatHnfBits, l.quatAinvBits,
            l.quatAinvOutBits, l.quatBasisBits, l.quatGramBits, l.quatGramShift, l.quatGramOutBits,
            LllConfig.DIM2_THRESHOLD, LllConfig.DIM2_W, LllConfig.DIM2I_THRESHOLD, LllConfig.DIM2I_W,
            LllConfig.DIM2I_UP_SHIFT, LllConfig.DIM2I_INNER_ITS
        };
        int[] all = new int[named.length + LG_ROUNDS + 1];
        System.arraycopy(named, 0, all, 0, named.length);
        for (int r = 0; r <= LG_ROUNDS; r++)
        {
            all[named.length + r] = l.lgOuterItsForRound(r);
        }
        return all;
    }

    private void checkScalars(SQIsignEngine e, int[] expected)
    {
        int[] actual = scalars(e);
        check(e.name + " constant count", expected.length, actual.length);
        for (int i = 0; i < expected.length; i++)
        {
            String key = i < KEYS.length ? KEYS[i] : "lg_outer_its_for_round(" + (i - KEYS.length) + ")";
            check(e.name + " " + key, expected[i], actual[i]);
        }
        check(e.name + " field encoding", e.fpEncodedBytes, e.gf.encodedBytes);
        check(e.name + " field encoding of p", (e.p.bitLength() + 7) / 8, e.fpEncodedBytes);
    }

    private void check(String what, int expected, int actual)
    {
        if (expected != actual)
        {
            fail(what + " is " + actual + ", expected " + expected);
        }
    }

    private void checkTables(SQIsignEngine e, String expected)
    {
        StringBuffer text = new StringBuffer(e.name).append('|').append(e.p.toString(16));
        Fp2[] basis = { e.basisE0Px(), e.basisE0Qx(), e.basisE0PmQx() };
        for (int i = 0; i < basis.length; i++)
        {
            text.append(',').append(e.gf.fpToBigInteger(basis[i].re).toString(16));
            text.append(',').append(e.gf.fpToBigInteger(basis[i].im).toString(16));
        }
        for (int w = SQIsignEngine.ACTION_I; w <= SQIsignEngine.ACTION_GEN4; w++)
        {
            for (int k = 0; k < 4; k++)
            {
                text.append(',').append(e.action(w, k / 2, k % 2).toString(16));
            }
        }
        text.append(',').append(e.quatSqrtP.toString(16)).append(',').append(e.secDegree.toString(16));
        text.append(',').append(e.comDegree.toString(16)).append(',').append(e.quatPrimeCofactor.toString(16));

        byte[] in = Strings.toByteArray(text.toString());
        byte[] digest = new byte[32];
        SHAKEDigest shake = new SHAKEDigest(256);
        shake.update(in, 0, in.length);
        shake.doFinal(digest, 0, digest.length);
        if (!Arrays.areEqual(Hex.decode(expected), digest))
        {
            fail(e.name + " table digest " + Hex.toHexString(digest) + " differs from the C tables'");
        }
    }

    private void checkPrimes(SQIsignEngine e)
    {
        BigInteger p = e.p;
        isTrue(e.name + " p = c 2^f - 1",
            p.equals(BigInteger.valueOf(e.pCofactorFor2f).shiftLeft(e.f).subtract(BigInteger.ONE)));
        isTrue(e.name + " p prime", p.isProbablePrime(80));
        check(e.name + " p mod 4", 3, p.intValue() & 3);
        check(e.name + " QUAT_P_BITS", p.bitLength(), e.quatPBits);

        BigInteger s = e.quatSqrtP;
        isTrue(e.name + " floor(sqrt(p))", s.multiply(s).compareTo(p) <= 0
            && s.add(BigInteger.ONE).multiply(s.add(BigInteger.ONE)).compareTo(p) > 0);
        check(e.name + " QUAT_SQRT_P_BITS", s.bitLength(), e.quatSqrtPBits);

        // SEC_DEGREE = COM_DEGREE = next_prime(p * 2^(2 lambda)); the gap below it is short
        BigInteger base = p.shiftLeft(2 * e.lambda);
        isTrue(e.name + " SEC_DEGREE prime", e.secDegree.isProbablePrime(80));
        isTrue(e.name + " COM_DEGREE", e.comDegree.equals(e.secDegree));
        checkNextPrime(e.name + " SEC_DEGREE", base, e.secDegree);
        BigInteger c = e.quatPrimeCofactor;
        checkNextPrime(e.name + " QUAT_prime_cofactor", BigInteger.ONE.shiftLeft(c.bitLength() - 1), c);

        isTrue(e.name + " 2^lambda", e.twoToChallengeBits.equals(BigInteger.ONE.shiftLeft(e.lambda)));
        isTrue(e.name + " 2^f", BigInteger.ONE.shiftLeft(e.f).multiply(BigInteger.valueOf(e.pCofactorFor2f))
            .equals(p.add(BigInteger.ONE)));
    }

    private void checkNextPrime(String what, BigInteger after, BigInteger n)
    {
        isTrue(what + " above its base", n.compareTo(after) > 0 && n.subtract(after).bitLength() < 16);
        isTrue(what + " prime", n.isProbablePrime(80));
        for (BigInteger m = after.add(BigInteger.ONE); m.compareTo(n) < 0; m = m.add(BigInteger.ONE))
        {
            isTrue(what + " not the next prime", !m.isProbablePrime(80));
        }
    }

    private void checkE0(SQIsignEngine e)
    {
        Fp2Field gf = e.gf;
        Fp2 px = e.basisE0Px(), qx = e.basisE0Qx(), dx = e.basisE0PmQx();
        Fp2[] xs = { px, qx, dx };
        for (int i = 0; i < xs.length; i++)
        {
            // E0 : y^2 = x^3 + x
            Fp2 rhs = new Fp2();
            gf.fp2Sqr(rhs, xs[i]);
            gf.fp2AddOne(rhs, rhs);
            gf.fp2Mul(rhs, rhs, xs[i]);
            isTrue(e.name + " basis point " + i + " on E0", gf.fp2IsSquare(rhs) != 0);
        }

        // with A = 0, x(P + Q) and x(P - Q) are the roots of X^2 - S X + T where
        // S = 2 (xP xQ + 1)(xP + xQ) / (xP - xQ)^2 and T = (xP xQ - 1)^2 / (xP - xQ)^2
        Fp2 d = new Fp2(), m = new Fp2(), sum = new Fp2(), t = new Fp2(), u = new Fp2();
        gf.fp2Sub(d, px, qx);
        gf.fp2Sqr(d, d);
        gf.fp2Inv(d);
        gf.fp2Mul(m, px, qx);
        gf.fp2Add(sum, px, qx);
        gf.fp2AddOne(u, m);
        gf.fp2Mul(u, u, sum);
        gf.fp2Add(u, u, u);
        gf.fp2Mul(u, u, d);                 // S
        Fp2 one = new Fp2();
        gf.fp2SetOne(one);
        gf.fp2Sub(t, m, one);
        gf.fp2Sqr(t, t);
        gf.fp2Mul(t, t, d);                 // T
        Fp2 r = new Fp2();
        gf.fp2Sqr(r, dx);
        gf.fp2Mul(u, u, dx);
        gf.fp2Sub(r, r, u);
        gf.fp2Add(r, r, t);
        isTrue(e.name + " x(P - Q)", gf.fp2IsZero(r) != 0);
    }

    private void checkActions(SQIsignEngine e)
    {
        BigInteger mod = BigInteger.ONE.shiftLeft(e.f);
        BigInteger[][] id = { { BigInteger.ONE, BigInteger.ZERO }, { BigInteger.ZERO, BigInteger.ONE } };
        BigInteger[][] mi = action(e, SQIsignEngine.ACTION_I);
        BigInteger[][] mj = action(e, SQIsignEngine.ACTION_J);
        BigInteger[][] mk = action(e, SQIsignEngine.ACTION_K);
        for (int w = SQIsignEngine.ACTION_I; w <= SQIsignEngine.ACTION_GEN4; w++)
        {
            BigInteger[][] a = action(e, w);
            for (int i = 0; i < 2; i++)
            {
                for (int j = 0; j < 2; j++)
                {
                    isTrue(e.name + " action entry range", a[i][j].signum() >= 0 && a[i][j].compareTo(mod) < 0);
                }
            }
        }
        isTrue(e.name + " i^2 = -1", eq(mul(mi, mi, mod), scale(id, BigInteger.ONE.negate(), mod)));
        isTrue(e.name + " j^2 = -p", eq(mul(mj, mj, mod), scale(id, e.p.negate(), mod)));
        isTrue(e.name + " k = ij", eq(mul(mi, mj, mod), mk));
        isTrue(e.name + " gen2 = i", eq(action(e, SQIsignEngine.ACTION_GEN2), mi));
        isTrue(e.name + " 2 gen3 = i + j",
            eq(scale(action(e, SQIsignEngine.ACTION_GEN3), BigInteger.valueOf(2), mod), add(mi, mj, mod)));
        isTrue(e.name + " 2 gen4 = 1 + k",
            eq(scale(action(e, SQIsignEngine.ACTION_GEN4), BigInteger.valueOf(2), mod), add(id, mk, mod)));
    }

    private static BigInteger[][] action(SQIsignEngine e, int which)
    {
        return new BigInteger[][]{ { e.action(which, 0, 0), e.action(which, 0, 1) },
            { e.action(which, 1, 0), e.action(which, 1, 1) } };
    }

    private static BigInteger[][] mul(BigInteger[][] a, BigInteger[][] b, BigInteger mod)
    {
        BigInteger[][] c = new BigInteger[2][2];
        for (int i = 0; i < 2; i++)
        {
            for (int j = 0; j < 2; j++)
            {
                c[i][j] = a[i][0].multiply(b[0][j]).add(a[i][1].multiply(b[1][j])).mod(mod);
            }
        }
        return c;
    }

    private static BigInteger[][] add(BigInteger[][] a, BigInteger[][] b, BigInteger mod)
    {
        BigInteger[][] c = new BigInteger[2][2];
        for (int i = 0; i < 2; i++)
        {
            for (int j = 0; j < 2; j++)
            {
                c[i][j] = a[i][j].add(b[i][j]).mod(mod);
            }
        }
        return c;
    }

    private static BigInteger[][] scale(BigInteger[][] a, BigInteger s, BigInteger mod)
    {
        BigInteger[][] c = new BigInteger[2][2];
        for (int i = 0; i < 2; i++)
        {
            for (int j = 0; j < 2; j++)
            {
                c[i][j] = a[i][j].multiply(s).mod(mod);
            }
        }
        return c;
    }

    private static boolean eq(BigInteger[][] a, BigInteger[][] b)
    {
        return a[0][0].equals(b[0][0]) && a[0][1].equals(b[0][1]) && a[1][0].equals(b[1][0])
            && a[1][1].equals(b[1][1]);
    }

    public static void main(String[] args)
    {
        runTest(new SQIsignEngineTest());
    }
}
