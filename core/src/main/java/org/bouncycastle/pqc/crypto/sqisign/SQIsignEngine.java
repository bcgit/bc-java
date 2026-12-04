package org.bouncycastle.pqc.crypto.sqisign;

import java.math.BigInteger;

import org.bouncycastle.util.BigIntegers;

/**
 * The constants of one SQIsign v3.0 parameter set and its field: what the reference implementation's generic
 * ({@code lvlx}) code reads from the per-set headers and precomputed tables. One instance per parameter set, built
 * on first use from {@link PrecompP324}, {@link PrecompP500} or {@link PrecompP664}; instances are immutable and
 * shared.
 * <p>
 * The parameter sets are named by their prime, as upstream names them: p324_3 = 3 * 2^324 - 1 (NIST level I),
 * p500_27 = 27 * 2^500 - 1 (level III) and p664_17 = 17 * 2^664 - 1 (level V).
 * </p>
 */
final class SQIsignEngine
{
    /** {@code EC_EXTRA_TORSION}: the public-key and challenge torsion bases have order 2^(lambda + 2). */
    static final int EC_EXTRA_TORSION = 2;
    /** {@code HD_EXTRA_TORSION}: a 2-dimensional chain of length n takes kernel points of order 2^(n + 2). */
    static final int HD_EXTRA_TORSION = 2;

    final String name;
    final Fp2Field gf;
    final BigInteger p;

    /** {@code SECURITY_BITS} = {@code CHALLENGE_BITS} = {@code CHALLENGE_POWER}. */
    final int lambda;
    /** {@code TORSION_EVEN_POWER}: p + 1 = cofactor * 2^f. */
    final int f;
    /** {@code p_cofactor_for_2f}: (p + 1) / 2^f. */
    final int pCofactorFor2f;

    // encoded_sizes.h
    final int fpEncodedBytes;
    final int fp2EncodedBytes;
    final int challengeBytes;
    final int responseBits;
    final int responseBytes;
    final int publicKeyBytes;
    final int secretKeyBytes;
    final int signatureBytes;
    /** {@code IBZ_MAX_BITS} = 64 * {@code IBZ_NLIMBS}: the width every C integer is bounded by. */
    final int ibzMaxBits;
    /** {@code NWORDS_ORDER * NUM_BITS_LIMB} with 64-bit words. */
    final int orderBits;

    // quaternion_constants.h
    final int primalityNumIter;
    final int equivBoundCoeff;
    final int qlapotyUsedPowerOfTwo;
    final int quatPBits;
    final int quatSqrtPBits;
    /** floor(sqrt(p)). */
    final BigInteger quatSqrtP;

    // torsion_constants.c, quaternion_data.c
    final BigInteger twoToChallengeBits;
    final BigInteger secDegree;
    final BigInteger comDegree;
    final BigInteger quatPrimeCofactor;

    // e0_basis.c, endomorphism_action.c
    /** Affine x-coordinates of {@code BASIS_EVEN} = (P, Q, P - Q) on E0 : y^2 = x^3 + x, as (re, im). */
    private final BigInteger[] basisE0Px;
    private final BigInteger[] basisE0Qx;
    private final BigInteger[] basisE0PmQx;
    /** {@code ACTION_I}, ..., {@code ACTION_GEN4}, each 2x2 matrix row-major with entries in [0, 2^f). */
    private final BigInteger[][] actions;

    static final int ACTION_I = 0;
    static final int ACTION_J = 1;
    static final int ACTION_K = 2;
    static final int ACTION_GEN2 = 3;
    static final int ACTION_GEN3 = 4;
    static final int ACTION_GEN4 = 5;

    /** The bounds of the lattice reductions, {@code lll_config.h}. */
    final LllConfig lll;

    // the elliptic-curve layer over this set's field, src/ec
    final EcArith ec;
    final EcIsogeny ecIsog;
    final EcTorsionBasis ecBasis;
    final EcPairing ecPairing;

    // chains of (2, 2)-isogenies between products of curves, src/hd
    final HdTheta hdTheta;
    final HdGluing hdGluing;
    final HdSplitting hdSplitting;
    final HdChain hd;

    // the encodings and verification, src/verification
    final SQIsignEncode encode;
    final SQIsignVerify verify;

    // integers and quaternions, src/mp and src/quaternion; the Ibz constants are read only
    final Mp mp;
    /** {@code QUATALG_PINFTY.p}. */
    final Ibz quatP;
    /** {@code SEC_DEGREE}, {@code COM_DEGREE}, {@code QUAT_prime_cofactor}. */
    final Ibz secDegreeIbz;
    final Ibz comDegreeIbz;
    final Ibz quatPrimeCofactorIbz;
    final LllDim2 lllDim2;
    final LllDim4 lllDim4;
    final QuatArith quatArith;
    final QuatLattices quatLattices;
    final QuatIdeals quatIdeals;
    final QuatQlapoty qlapoty;

    // between ideals and isogenies, src/id2iso; key generation and signing, src/signature
    final Id2Iso id2iso;
    final SQIsignKeyGen keyGen;
    final SQIsignSign sign;

    SQIsignEngine(String name, String p, int securityBits, int responseBits, int responseBytes,
        int fpEncodedBytes, int challengeBytes, int publicKeyBytes, int secretKeyBytes, int signatureBytes,
        int ibzNLimbs, int torsionEvenPower, int pCofactorFor2f, int nwordsOrder, int primalityNumIter,
        int equivBoundCoeff, int qlapotyUsedPowerOfTwo, int quatPBits, int quatSqrtPBits, String quatSqrtP,
        String secDegree, String quatPrimeCofactor, String[] basisE0Px, String[] basisE0Qx, String[] basisE0PmQx,
        String[][] actions)
    {
        this.name = name;
        this.p = new BigInteger(p, 16);
        this.gf = new Fp2Field(this.p);
        this.lambda = securityBits;
        this.f = torsionEvenPower;
        this.pCofactorFor2f = pCofactorFor2f;

        this.fpEncodedBytes = fpEncodedBytes;
        this.fp2EncodedBytes = 2 * fpEncodedBytes;
        this.challengeBytes = challengeBytes;
        this.responseBits = responseBits;
        this.responseBytes = responseBytes;
        this.publicKeyBytes = publicKeyBytes;
        this.secretKeyBytes = secretKeyBytes;
        this.signatureBytes = signatureBytes;
        this.ibzMaxBits = 64 * ibzNLimbs;
        this.orderBits = 64 * nwordsOrder;

        this.primalityNumIter = primalityNumIter;
        this.equivBoundCoeff = equivBoundCoeff;
        this.qlapotyUsedPowerOfTwo = qlapotyUsedPowerOfTwo;
        this.quatPBits = quatPBits;
        this.quatSqrtPBits = quatSqrtPBits;
        this.quatSqrtP = new BigInteger(quatSqrtP, 16);

        this.twoToChallengeBits = BigIntegers.ONE.shiftLeft(securityBits);
        this.secDegree = new BigInteger(secDegree, 16);
        this.comDegree = this.secDegree;
        this.quatPrimeCofactor = new BigInteger(quatPrimeCofactor, 16);

        this.basisE0Px = hex(basisE0Px);
        this.basisE0Qx = hex(basisE0Qx);
        this.basisE0PmQx = hex(basisE0PmQx);
        this.actions = new BigInteger[actions.length][];
        for (int i = 0; i < actions.length; i++)
        {
            this.actions[i] = hex(actions[i]);
        }

        this.lll = new LllConfig(securityBits, quatPBits, quatSqrtPBits, ibzMaxBits);

        // last: these read the fields above
        this.ec = new EcArith(gf, orderBits);
        this.ecIsog = new EcIsogeny(gf, ec);
        this.ecBasis = new EcTorsionBasis(this, ec);
        this.ecPairing = new EcPairing(this, ec);
        this.hdTheta = new HdTheta(gf, ec);
        this.hdGluing = new HdGluing(gf, ec, hdTheta);
        this.hdSplitting = new HdSplitting(gf, ecIsog, hdTheta);
        this.hd = new HdChain(gf, ec, hdTheta, hdGluing, hdSplitting);
        this.encode = new SQIsignEncode(this);
        this.verify = new SQIsignVerify(this);

        this.mp = new Mp(ibzMaxBits);
        this.quatP = Ibz.constant(this.p);
        this.secDegreeIbz = Ibz.constant(this.secDegree);
        this.comDegreeIbz = Ibz.constant(this.comDegree);
        this.quatPrimeCofactorIbz = Ibz.constant(this.quatPrimeCofactor);
        this.lllDim2 = new LllDim2(mp.maxBits, lll, quatP, Ibz.constant(this.quatSqrtP));
        this.lllDim4 = new LllDim4(mp.maxBits, lll);
        this.quatArith = new QuatArith(mp, quatP, lllDim2);
        this.quatLattices = new QuatLattices(mp, quatArith, lllDim2, lllDim4, quatP, primalityNumIter);
        this.quatIdeals = new QuatIdeals(mp, quatArith, quatLattices, quatP, quatPrimeCofactorIbz, equivBoundCoeff,
            primalityNumIter);
        this.qlapoty = new QuatQlapoty(mp, quatArith, quatIdeals, lllDim2, quatP, qlapotyUsedPowerOfTwo,
            primalityNumIter);

        this.id2iso = new Id2Iso(this);
        this.keyGen = new SQIsignKeyGen(this);
        this.sign = new SQIsignSign(this);
    }

    private static BigInteger[] hex(String[] values)
    {
        BigInteger[] out = new BigInteger[values.length];
        for (int i = 0; i < values.length; i++)
        {
            out[i] = new BigInteger(values[i], 16);
        }
        return out;
    }

    /** A fresh cell holding the x-coordinate of P of {@code BASIS_EVEN}. */
    Fp2 basisE0Px()
    {
        return new Fp2(gf.fpFromBigInteger(basisE0Px[0]), gf.fpFromBigInteger(basisE0Px[1]));
    }

    /** A fresh cell holding the x-coordinate of Q of {@code BASIS_EVEN}. */
    Fp2 basisE0Qx()
    {
        return new Fp2(gf.fpFromBigInteger(basisE0Qx[0]), gf.fpFromBigInteger(basisE0Qx[1]));
    }

    /** A fresh cell holding the x-coordinate of P - Q of {@code BASIS_EVEN}. */
    Fp2 basisE0PmQx()
    {
        return new Fp2(gf.fpFromBigInteger(basisE0PmQx[0]), gf.fpFromBigInteger(basisE0PmQx[1]));
    }

    /** Entry (row, col) of the 2x2 action matrix {@code which} ({@link #ACTION_I} ... {@link #ACTION_GEN4}). */
    BigInteger action(int which, int row, int col)
    {
        return actions[which][2 * row + col];
    }

    static SQIsignEngine p324()
    {
        return P324.INSTANCE;
    }

    static SQIsignEngine p500()
    {
        return P500.INSTANCE;
    }

    static SQIsignEngine p664()
    {
        return P664.INSTANCE;
    }

    // one holder per set, so a set's constants are built the first time that set is used
    private static final class P324
    {
        static final SQIsignEngine INSTANCE = new SQIsignEngine(PrecompP324.NAME, PrecompP324.P,
            PrecompP324.SECURITY_BITS, PrecompP324.RESPONSE_BITS, PrecompP324.RESPONSE_BYTES,
            PrecompP324.FP_ENCODED_BYTES, PrecompP324.CHALLENGE_BYTES, PrecompP324.PUBLICKEY_BYTES,
            PrecompP324.SECRETKEY_BYTES, PrecompP324.SIGNATURE_BYTES, PrecompP324.IBZ_NLIMBS,
            PrecompP324.TORSION_EVEN_POWER, PrecompP324.P_COFACTOR_FOR_2F, PrecompP324.NWORDS_ORDER,
            PrecompP324.QUAT_PRIMALITY_NUM_ITER, PrecompP324.QUAT_EQUIV_BOUND_COEFF,
            PrecompP324.QUAT_QLAPOTY_USED_POWER_OF_TWO, PrecompP324.QUAT_P_BITS, PrecompP324.QUAT_SQRT_P_BITS,
            PrecompP324.QUAT_SQRT_P, PrecompP324.SEC_DEGREE, PrecompP324.QUAT_PRIME_COFACTOR,
            PrecompP324.BASIS_E0_PX, PrecompP324.BASIS_E0_QX, PrecompP324.BASIS_E0_PMQX,
            new String[][]{ PrecompP324.ACTION_I, PrecompP324.ACTION_J, PrecompP324.ACTION_K,
                PrecompP324.ACTION_GEN2, PrecompP324.ACTION_GEN3, PrecompP324.ACTION_GEN4 });
    }

    private static final class P500
    {
        static final SQIsignEngine INSTANCE = new SQIsignEngine(PrecompP500.NAME, PrecompP500.P,
            PrecompP500.SECURITY_BITS, PrecompP500.RESPONSE_BITS, PrecompP500.RESPONSE_BYTES,
            PrecompP500.FP_ENCODED_BYTES, PrecompP500.CHALLENGE_BYTES, PrecompP500.PUBLICKEY_BYTES,
            PrecompP500.SECRETKEY_BYTES, PrecompP500.SIGNATURE_BYTES, PrecompP500.IBZ_NLIMBS,
            PrecompP500.TORSION_EVEN_POWER, PrecompP500.P_COFACTOR_FOR_2F, PrecompP500.NWORDS_ORDER,
            PrecompP500.QUAT_PRIMALITY_NUM_ITER, PrecompP500.QUAT_EQUIV_BOUND_COEFF,
            PrecompP500.QUAT_QLAPOTY_USED_POWER_OF_TWO, PrecompP500.QUAT_P_BITS, PrecompP500.QUAT_SQRT_P_BITS,
            PrecompP500.QUAT_SQRT_P, PrecompP500.SEC_DEGREE, PrecompP500.QUAT_PRIME_COFACTOR,
            PrecompP500.BASIS_E0_PX, PrecompP500.BASIS_E0_QX, PrecompP500.BASIS_E0_PMQX,
            new String[][]{ PrecompP500.ACTION_I, PrecompP500.ACTION_J, PrecompP500.ACTION_K,
                PrecompP500.ACTION_GEN2, PrecompP500.ACTION_GEN3, PrecompP500.ACTION_GEN4 });
    }

    private static final class P664
    {
        static final SQIsignEngine INSTANCE = new SQIsignEngine(PrecompP664.NAME, PrecompP664.P,
            PrecompP664.SECURITY_BITS, PrecompP664.RESPONSE_BITS, PrecompP664.RESPONSE_BYTES,
            PrecompP664.FP_ENCODED_BYTES, PrecompP664.CHALLENGE_BYTES, PrecompP664.PUBLICKEY_BYTES,
            PrecompP664.SECRETKEY_BYTES, PrecompP664.SIGNATURE_BYTES, PrecompP664.IBZ_NLIMBS,
            PrecompP664.TORSION_EVEN_POWER, PrecompP664.P_COFACTOR_FOR_2F, PrecompP664.NWORDS_ORDER,
            PrecompP664.QUAT_PRIMALITY_NUM_ITER, PrecompP664.QUAT_EQUIV_BOUND_COEFF,
            PrecompP664.QUAT_QLAPOTY_USED_POWER_OF_TWO, PrecompP664.QUAT_P_BITS, PrecompP664.QUAT_SQRT_P_BITS,
            PrecompP664.QUAT_SQRT_P, PrecompP664.SEC_DEGREE, PrecompP664.QUAT_PRIME_COFACTOR,
            PrecompP664.BASIS_E0_PX, PrecompP664.BASIS_E0_QX, PrecompP664.BASIS_E0_PMQX,
            new String[][]{ PrecompP664.ACTION_I, PrecompP664.ACTION_J, PrecompP664.ACTION_K,
                PrecompP664.ACTION_GEN2, PrecompP664.ACTION_GEN3, PrecompP664.ACTION_GEN4 });
    }
}
