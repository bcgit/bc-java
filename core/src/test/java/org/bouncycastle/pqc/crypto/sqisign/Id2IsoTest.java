package org.bouncycastle.pqc.crypto.sqisign;

import java.math.BigInteger;

import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.pqc.crypto.test.NISTSecureRandom;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Strings;
import org.bouncycastle.util.encoders.Hex;
import org.bouncycastle.util.test.SimpleTest;

/**
 * Checks the translation between ideals and isogenies ({@link Id2Iso}) against the C reference and against the
 * properties its results must have.
 * <p>
 * The battery applies random matrices and endomorphisms of O0 (over 1 and over 2) to multiples of the basis of
 * E0[2^f], turns random kernels of E0 into their ideals of norm 2^f (both with and without a split part), computes
 * change-of-basis matrices both ways on E0, and turns ideals of norm SEC_DEGREE from the "key" stream and their short
 * equivalents into their isogenies, doing on each codomain what key generation and signing do there: the canonical
 * bases and hints, the change-of-basis matrices (normalised as in the secret key and the signature) and a matrix
 * applied to the image of the basis of E0. The random inputs come from one SHAKE256 stream and the protocol streams
 * ("key" and "def") from a CTR-DRBG seed; each result is a line (integers as value/bound, points as the encodings of
 * their projective coordinates), the lines are hashed with SHAKE256, and the digest must equal the one the C reference
 * produces from the same battery (a program linking the v3 reference's id2iso, hd, ec and quaternion libraries, radix
 * 64).
 * </p>
 * <p>
 * Independently of C the test checks that every point a matrix application computes is the combination a second
 * scalar-multiplication algorithm gives, that the image of the basis under an endomorphism and the change-of-basis
 * matrices between bases built from a known matrix have (up to the sign x-only points leave open) the discrete
 * logarithms the action matrices of E0 predict, that an ideal of a kernel of order 2^f has norm 2^f (2^(f - 1) with
 * the split part) and kills the kernel, that the bases of the codomains have order 2^f and rebuild from their hints,
 * and that the change-of-basis matrices satisfy the identities C's debug build asserts.
 * </p>
 */
public class Id2IsoTest
    extends SimpleTest
{
    // SHAKE256 of the battery's lines as the C reference computes them, per parameter set
    private static final String[] C_DIGESTS = {
        "8d3d827a450a7c0e6c6e189850e45421e456a1809b5bb959adb2ddfac6ff2e2a",
        "8160f9918933222535c25778a50b9cf9f5a875c8807318ad25f7b77cba4cd72d",
        "b19ff97fa294bc4f29e796d5770b5b55aabd9c9030e64700e9a14f6475cce590"
    };

    private static final int NMAT = 12;
    private static final int NENDO = 12;
    private static final int NKER = 40;
    private static final int NCOB = 8;
    private static final int NI2I = 3;

    public String getName()
    {
        return "SQIsign id2iso";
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

    /** The battery for one parameter set: its digest; its lines into lines and failed checks into problems. */
    static byte[] battery(SQIsignEngine e, StringBuffer lines, StringBuffer problems)
    {
        Battery b = new Battery(e, lines, problems);
        b.run();
        return b.digest();
    }

    private static final class Battery
    {
        private final SQIsignEngine e;
        private final Fp2Field gf;
        private final Mp mp;
        private final QuatArith arith;
        private final EcArith ec;
        private final Id2Iso id2iso;
        private final int max;
        private final SHAKEDigest rng = new SHAKEDigest(256);
        private final SHAKEDigest digest = new SHAKEDigest(256);
        private final StringBuffer lines;
        private final StringBuffer problems;
        private final StringBuffer line = new StringBuffer();

        Battery(SQIsignEngine e, StringBuffer lines, StringBuffer problems)
        {
            this.e = e;
            this.gf = e.gf;
            this.mp = e.mp;
            this.arith = e.quatArith;
            this.ec = e.ec;
            this.id2iso = e.id2iso;
            this.max = e.ibzMaxBits;
            this.lines = lines;
            this.problems = problems;
            byte[] tag = Strings.toByteArray("SQIsign v3 id2iso test vectors" + e.name);
            rng.update(tag, 0, tag.length);
        }

        // ---- output ----------------------------------------------------------------------------------------------

        private void ap(String s)
        {
            line.append(s);
        }

        private void api(Ibz x)
        {
            line.append(' ').append(x.toString());
        }

        private void apd(int x)
        {
            line.append(' ').append(x);
        }

        private void apd(boolean x)
        {
            apd(x ? 1 : 0);
        }

        private void ape(QuatAlgElem x)
        {
            api(x.denom);
            for (int i = 0; i < 4; i++)
            {
                api(x.coord[i]);
            }
        }

        private void apv(Ibz[] x)
        {
            for (int i = 0; i < x.length; i++)
            {
                api(x[i]);
            }
        }

        private void apm(Ibz[][] x)
        {
            for (int i = 0; i < x.length; i++)
            {
                apv(x[i]);
            }
        }

        private void apid(QuatIdeal x)
        {
            api(x.norm);
            api(x.x);
            api(x.y);
        }

        private void aphex(byte[] b)
        {
            line.append(' ').append(Hex.toHexString(b));
        }

        private void appt(EcPoint P)
        {
            int n = e.fp2EncodedBytes;
            byte[] b = new byte[2 * n];
            gf.fp2Encode(b, 0, P.x);
            gf.fp2Encode(b, n, P.z);
            aphex(b);
        }

        private void apbasis(EcBasis B)
        {
            appt(B.P);
            appt(B.Q);
            appt(B.PmQ);
        }

        private void apcurve(EcCurve E)
        {
            int n = e.fp2EncodedBytes;
            byte[] b = new byte[4 * n + 1];
            gf.fp2Encode(b, 0, E.A);
            gf.fp2Encode(b, n, E.C);
            gf.fp2Encode(b, 2 * n, E.A24.x);
            gf.fp2Encode(b, 3 * n, E.A24.z);
            b[4 * n] = (byte)(E.isA24ComputedAndNormalized ? 1 : 0);
            aphex(b);
        }

        private void flush()
        {
            line.append('\n');
            byte[] b = Strings.toByteArray(line.toString());
            digest.update(b, 0, b.length);
            if (lines != null)
            {
                lines.append(line);
            }
            line.setLength(0);
        }

        private void check(boolean ok, String what)
        {
            if (!ok)
            {
                problems.append(what).append('\n');
            }
        }

        byte[] digest()
        {
            byte[] out = new byte[32];
            digest.doFinal(out, 0, out.length);
            return out;
        }

        // ---- inputs (as QuatTest) --------------------------------------------------------------------------------

        private byte[] rbytes(int n)
        {
            byte[] b = new byte[n];
            rng.doOutput(b, 0, n);
            return b;
        }

        private int ru32()
        {
            byte[] b = rbytes(4);
            return (b[0] & 0xff) | (b[1] & 0xff) << 8 | (b[2] & 0xff) << 16 | (b[3] & 0xff) << 24;
        }

        /** ru32() % m, m > 0, as the C code's unsigned remainder. */
        private int rmod(int m)
        {
            return (int)((ru32() & 0xFFFFFFFFL) % m);
        }

        private void rndMag(Ibz x, int nbits)
        {
            byte[] b = rbytes((nbits + 7) / 8);
            byte[] be = new byte[b.length + 1];
            for (int i = 0; i < b.length; i++)
            {
                be[b.length - i] = b[i];
            }
            mp.copyBits(x, new BigInteger(be), nbits);
        }

        private void rndIbz(Ibz x, int m)
        {
            int nbits = rmod(m + 1);
            rndMag(x, nbits);
            if ((ru32() & 1) != 0)
            {
                mp.neg(x, x);
            }
            int b = nbits + 1 + rmod(70);
            if (b > max)
            {
                b = max;
            }
            mp.setBound(x, b);
        }

        private void rndO0(QuatAlgElem x, int m)
        {
            for (int i = 0; i < 4; i++)
            {
                rndIbz(x.coord[i], m);
            }
            if ((ru32() & 1) != 0)
            {
                mp.set(x.denom, 2, 3);
                if (Mp.isOdd(x.coord[0]) != Mp.isOdd(x.coord[3]))
                {
                    mp.add(x.coord[3], x.coord[3], Mp.CONST_ONE);
                }
                if (Mp.isOdd(x.coord[1]) != Mp.isOdd(x.coord[2]))
                {
                    mp.add(x.coord[2], x.coord[2], Mp.CONST_ONE);
                }
            }
            else
            {
                mp.set(x.denom, 1, 2);
            }
        }

        private void rndMatOddDet(Ibz[][] x, int m)
        {
            Ibz d = new Ibz(), t = new Ibz();
            for (;;)
            {
                for (int i = 0; i < 2; i++)
                {
                    for (int j = 0; j < 2; j++)
                    {
                        rndIbz(x[i][j], m);
                    }
                }
                mp.mul(d, x[0][0], x[1][1]);
                mp.mul(t, x[0][1], x[1][0]);
                mp.sub(d, d, t);
                if (Mp.isOdd(d))
                {
                    return;
                }
            }
        }

        // ---- the battery -----------------------------------------------------------------------------------------

        void run()
        {
            final int F = e.f;
            final int R = e.responseBits + SQIsignEngine.HD_EXTRA_TORSION;
            final int L = e.lambda + SQIsignEngine.EC_EXTRA_TORSION;
            QuatAlgElem a = new QuatAlgElem();
            Ibz s = new Ibz();
            Ibz[] v2a = Ibz.vec(2);
            Ibz[][] m2a = Ibz.mat(2, 2), m2b = Ibz.mat(2, 2), m2c = Ibz.mat(2, 2);
            QuatIdeal ia = new QuatIdeal();
            EcCurve E0 = id2iso.curveE0();
            EcBasis B0 = id2iso.basisEven();

            byte[] ent = rbytes(48);
            byte[] seed = new byte[48];
            new NISTSecureRandom(ent, null).nextBytes(seed);
            SQIsignPrng prng = new SQIsignPrng(seed);
            SQIsignPrng.Domain key = prng.domain(SQIsignPrng.KEYGEN);

            // E0 itself
            ap("e0");
            apcurve(E0);
            apbasis(B0);
            flush();
            checkE0(E0, B0);

            // matrices applied to the basis of E0[2^f], f = F every third time
            for (int i = 0; i < NMAT; i++)
            {
                int f = F;
                if (i % 3 != 0)
                {
                    f = 2 + rmod(F - 1);
                }
                EcBasis B = new EcBasis(e.gf);
                ec.dblIterBasis(B, F - f, B0, E0);
                for (int j = 0; j < 2; j++)
                {
                    for (int k = 0; k < 2; k++)
                    {
                        rndIbz(m2a[j][k], f + 20);
                    }
                }
                boolean last = (ru32() & 1) != 0;
                ap("mat0");
                apd(f);
                apd(last);
                apm(m2a);
                EcBasis before = EcBasis.copyOf(B);
                id2iso.matrixApplicationEvenBasis(B, E0, m2a, f, last);
                apm(m2a);
                apbasis(B);
                flush();
                checkMatrixApplication(before, B, E0, m2a, f, last, "mat0 " + i);
            }

            // endomorphisms of odd content applied to the basis of E0[2^f]
            for (int i = 0; i < NENDO; i++)
            {
                int f = F;
                if (i % 3 != 0)
                {
                    f = 2 + rmod(F - 1);
                }
                int m = rmod(F + 40);
                for (;;)
                {
                    rndO0(a, m);
                    Ibz[] c = Ibz.vec(4);
                    arith.makePrimitive(c, s, a, e.quatLattices.maxordO0);
                    if (Mp.isOdd(s))
                    {
                        break;
                    }
                }
                boolean last = (ru32() & 1) != 0;
                EcBasis B = new EcBasis(e.gf);
                ec.dblIterBasis(B, F - f, B0, E0);
                ap("endo0");
                apd(f);
                apd(last);
                ape(a);
                id2iso.endomorphismApplicationEvenBasis(B, E0, a, f, last);
                apbasis(B);
                flush();
                checkEndomorphism(B, B0, a, f, last, "endo0 " + i);
            }

            // kernels <[v0]P + [v1]Q> of E0, P, Q the basis of E0[2^f], to their ideals; f = lambda every other time
            for (int i = 0; i < NKER; i++)
            {
                int f = e.lambda;
                if (i % 2 != 0)
                {
                    f = 3 + rmod(F - 2);
                }
                rndIbz(v2a[0], 2 * f + 2);
                rndIbz(v2a[1], 2 * f + 2);
                if (Mp.isEven(v2a[0]) && Mp.isEven(v2a[1]))
                {
                    int k = ru32() & 1;
                    mp.add(v2a[k], v2a[k], Mp.CONST_ONE);
                }
                arith.elemSet(a, 1, 0, 0, 0, 0);
                id2iso.kernelDlogsToIdealEven(ia, a, v2a, f);
                ap("kerid");
                apd(f);
                apv(v2a);
                apid(ia);
                ape(a);
                flush();
                checkKernelIdeal(ia, a, v2a, f, "kerid " + i);
            }

            // change-of-basis matrices on E0: B1 = M B0 (full order) and its multiple [2^(F - f)] B1 against B0 and
            // [2^(F - f)] B0; f = lambda + 2 every other time
            for (int i = 0; i < NCOB; i++)
            {
                int f = L;
                if (i % 2 != 0)
                {
                    f = 2 + rmod(F - 1);
                }
                rndMatOddDet(m2a, F + 20);
                ap("cob0");
                apd(f);
                apm(m2a);
                EcBasis B = EcBasis.copyOf(B0), Bf = new EcBasis(e.gf);
                id2iso.matrixApplicationEvenBasis(B, E0, m2a, F, true);
                ec.dblIterBasis(Bf, F - f, B, E0);
                EcCurve Ec = EcCurve.copyOf(E0);
                id2iso.changeOfBasisMatrixTate(m2b, Bf, B0, Ec, f);
                apm(m2b);
                ec.dblIterBasis(Bf, F - f, B0, E0);
                id2iso.changeOfBasisMatrixTateInvert(m2c, B, Bf, Ec, f);
                apm(m2c);
                apcurve(Ec);
                flush();
                check(sameUpToSign(big(m2b), big(m2a), f), "cob0 " + i + ": matrix of M B0 on B0 is not +-M");
                check(sameUpToSign(big(m2c), big(m2a), f), "cob0 " + i + ": inverted matrix is not +-M");
            }

            // ideals of norm SEC_DEGREE to their isogenies, and what keygen and sign do on the codomains
            for (int i = 0; i < NI2I; i++)
            {
                e.quatIdeals.randomIdealO0GivenPrimeNorm(ia, e.secDegreeIbz, key);
                ap("ideal");
                apd(true);
                apid(ia);
                boolean ok = e.quatIdeals.smallEquivalentCoprime(null, ia, ia,
                    (i & 1) != 0 ? Mp.CONST_TWO : Mp.CONST_ZERO, key);
                apd(ok);
                apid(ia);
                flush();
                if (!ok)
                {
                    continue;
                }

                arith.elemSet(a, 1, 0, 0, 0, 0);
                mp.set(s, 0, 0);
                EcCurve E = new EcCurve(e.gf);
                EcBasis B = new EcBasis(e.gf);
                ok = id2iso.idealToIsogenyQlapoty(a, s, E, B, ia, prng.def);
                ap("i2i");
                apd(ok);
                ape(a);
                api(s);
                apcurve(E);
                apbasis(B);
                flush();
                check(ok, "i2i " + i + ": the chain failed");
                if (!ok)
                {
                    continue;
                }
                checkIdealToIsogeny(ia, a, s, E, B, "i2i " + i);

                // key generation: the canonical basis of E[2^(lambda + 2)], its hint and the normalised matrix
                EcBasis Bc = new EcBasis(e.gf);
                int hint = e.ecBasis.toBasis2fToHint(Bc, E, L, 0);
                id2iso.changeOfBasisMatrixTate(m2a, Bc, B, E, L);
                ap("keymat");
                apd(hint);
                apcurve(E);
                apbasis(Bc);
                apm(m2a);
                checkHint(E, Bc, L, L, hint, "keymat " + i);
                checkChangeOfBasis(m2a, Bc, B, E, L, false, "keymat " + i);
                for (int j = 0; j < 2; j++)
                {
                    for (int k = 0; k < 2; k++)
                    {
                        mp.mod2exp(m2a[j][k], m2a[j][k], e.lambda);
                    }
                }
                arith.mat2x2Normalize(m2a, e.lambda);
                apm(m2a);
                flush();

                // signing: the canonical basis of E[2^F] for a hint of order 2^R, the inverted matrix against the
                // image of the basis of E0 brought to order 2^R, that matrix applied to the image, and the normalised
                // matrix of the canonical basis on the result
                hint = e.ecBasis.toBasis2fToHint(Bc, E, F, R);
                EcBasis Br = new EcBasis(e.gf);
                ec.dblIterBasis(Br, F - R, B, E);
                id2iso.changeOfBasisMatrixTateInvert(m2b, Bc, Br, E, R);
                ap("signmat");
                apd(hint);
                apbasis(Bc);
                apbasis(Br);
                apm(m2b);
                checkHint(E, Bc, F, R, hint, "signmat " + i);
                checkChangeOfBasis(m2b, Bc, Br, E, R, true, "signmat " + i);
                EcBasis before = EcBasis.copyOf(Br);
                id2iso.matrixApplicationEvenBasis(Br, E, m2b, R, true);
                apm(m2b);
                apbasis(Br);
                checkMatrixApplication(before, Br, E, m2b, R, true, "signmat " + i);
                id2iso.changeOfBasisMatrixTate(m2c, Br, Bc, E, R);
                apm(m2c);
                checkChangeOfBasis(m2c, Br, Bc, E, R, false, "signmat " + i);
                arith.mat2x2Normalize(m2c, R);
                apm(m2c);
                flush();
            }
            prng.clear();
        }

        // ---- independent checks ----------------------------------------------------------------------------------

        /** E0 is (0 : 1) with A24 = (1/2 : 1), and its basis points have order 2^f. */
        private void checkE0(EcCurve E0, EcBasis B0)
        {
            Fp2 two = new Fp2();
            gf.fp2Add(two, E0.A24.x, E0.A24.x);
            check(gf.fp2IsZero(E0.A) != 0 && gf.fp2IsOne(E0.C) != 0 && gf.fp2IsOne(two) != 0
                && gf.fp2IsOne(E0.A24.z) != 0 && E0.isA24ComputedAndNormalized, "E0 is not (0 : 1)");
            check(hasOrder(B0.P, E0, e.f) && hasOrder(B0.Q, E0, e.f) && hasOrder(B0.PmQ, E0, e.f),
                "basis of E0 not of order 2^f");
        }

        /** Whether P has order exactly 2^n. */
        private boolean hasOrder(EcPoint P, EcCurve E, int n)
        {
            EcPoint T = new EcPoint(e.gf);
            ec.dblIter(T, n - 1, P, E);
            if (ec.isZero(T))
            {
                return false;
            }
            ec.dbl(T, T, E);
            return ec.isZero(T);
        }

        /**
         * The points of after are the combinations of before's that the matrix (reduced by the call) gives, computed
         * by the variable-time ladder of verification; P - Q is left alone without lastPoint.
         */
        private void checkMatrixApplication(EcBasis before, EcBasis after, EcCurve E, Ibz[][] m, int f, boolean last,
            String what)
        {
            BigInteger two = BigInteger.ONE.shiftLeft(f);
            BigInteger[][] mm = big(m);
            for (int i = 0; i < 2; i++)
            {
                for (int j = 0; j < 2; j++)
                {
                    check(mm[i][j].signum() >= 0 && mm[i][j].compareTo(two) < 0, what + ": matrix not reduced");
                }
            }
            checkCombination(after.P, mm[0][0], mm[1][0], f, before, E, what + ": P");
            checkCombination(after.Q, mm[0][1], mm[1][1], f, before, E, what + ": Q");
            if (last)
            {
                checkCombination(after.PmQ, mm[0][0].subtract(mm[0][1]).mod(two), mm[1][0].subtract(mm[1][1]).mod(two),
                    f, before, E, what + ": P - Q");
            }
            else
            {
                check(ec.isEqual(after.PmQ, before.PmQ), what + ": P - Q changed");
            }
        }

        private void checkCombination(EcPoint R, BigInteger k, BigInteger l, int f, EcBasis B, EcCurve E, String what)
        {
            EcPoint T = new EcPoint(e.gf);
            if (ec.biscalarMulVerif(T, k, l, f, B, EcCurve.copyOf(E)))
            {
                check(ec.isEqual(T, R), what + " is not the combination");
            }
        }

        /**
         * With lastPoint and theta invertible modulo 2, the discrete logarithms of the image on B0 are +-(x0 + x1 I
         * + x2 J + x3 K) / d modulo 2^f, for theta = (x0 + x1 i + x2 j + x3 k) / d and the action matrices of E0.
         */
        private void checkEndomorphism(EcBasis image, EcBasis B0, QuatAlgElem theta, int f, boolean last, String what)
        {
            BigInteger[] t = new BigInteger[]{ theta.coord[0].v, theta.coord[1].v, theta.coord[2].v,
                theta.coord[3].v };
            BigInteger nrd = t[0].pow(2).add(t[1].pow(2)).add(e.p.multiply(t[2].pow(2).add(t[3].pow(2))));
            BigInteger d = theta.denom.v;
            if (!last || !nrd.divide(d.multiply(d)).testBit(0))
            {
                return;
            }
            Ibz[][] dl = Ibz.mat(2, 2);
            id2iso.changeOfBasisMatrixTate(dl, image, B0, id2iso.curveE0(), f);
            BigInteger[][] s = new BigInteger[2][2];
            for (int i = 0; i < 2; i++)
            {
                for (int j = 0; j < 2; j++)
                {
                    BigInteger v = (i == j) ? t[0] : BigInteger.ZERO;
                    v = v.add(t[1].multiply(e.action(SQIsignEngine.ACTION_I, i, j)));
                    v = v.add(t[2].multiply(e.action(SQIsignEngine.ACTION_J, i, j)));
                    v = v.add(t[3].multiply(e.action(SQIsignEngine.ACTION_K, i, j)));
                    s[i][j] = v;
                }
            }
            BigInteger[][] got = big(dl);
            int bits = f;
            if (d.equals(BigInteger.valueOf(2)))
            {
                // the actions are known modulo 2^F only, so 2 M is known modulo 2^min(f + 1, F)
                for (int i = 0; i < 2; i++)
                {
                    for (int j = 0; j < 2; j++)
                    {
                        got[i][j] = got[i][j].shiftLeft(1);
                    }
                }
                bits = Math.min(f + 1, e.f);
            }
            check(sameUpToSign(got, s, bits), what + ": image is not the action of theta");
        }

        /**
         * The ideal has norm 2^f, or 2^(f - 1) with the split part 1 - i; without a split part its element
         * (2x + (2y + 1) i + j) / 2 kills the kernel: (2x + (2y + 1) I + J) v = 0 modulo 2^(f + 1).
         */
        private void checkKernelIdeal(QuatIdeal ideal, QuatAlgElem split, Ibz[] v, int f, String what)
        {
            boolean splitOne = split.coord[1].v.signum() == 0;
            BigInteger expect = BigInteger.ONE.shiftLeft(splitOne ? f : f - 1);
            check(ideal.norm.v.equals(expect), what + ": norm " + ideal.norm + " for split " + split);
            check(split.denom.v.equals(BigInteger.ONE) && split.coord[0].v.equals(BigInteger.ONE)
                && (splitOne || split.coord[1].v.equals(BigInteger.ONE.negate())) && split.coord[2].v.signum() == 0
                && split.coord[3].v.signum() == 0, what + ": split part " + split);
            if (!splitOne || f + 1 > e.f)
            {
                return;
            }
            BigInteger mod = BigInteger.ONE.shiftLeft(f + 1);
            BigInteger x2 = ideal.x.v.shiftLeft(1), y21 = ideal.y.v.shiftLeft(1).add(BigInteger.ONE);
            for (int i = 0; i < 2; i++)
            {
                BigInteger sum = BigInteger.ZERO;
                for (int j = 0; j < 2; j++)
                {
                    BigInteger mij = (i == j) ? x2 : BigInteger.ZERO;
                    mij = mij.add(y21.multiply(e.action(SQIsignEngine.ACTION_I, i, j)));
                    mij = mij.add(e.action(SQIsignEngine.ACTION_J, i, j));
                    sum = sum.add(mij.multiply(v[j].v));
                }
                check(sum.mod(mod).signum() == 0, what + ": the ideal does not kill the kernel");
            }
        }

        /** nrd(beta1) = d1 N(ideal), and the image of the basis of E0 has order 2^f. */
        private void checkIdealToIsogeny(QuatIdeal ideal, QuatAlgElem beta1, Ibz d1, EcCurve E, EcBasis B,
            String what)
        {
            BigInteger[] c = new BigInteger[]{ beta1.coord[0].v, beta1.coord[1].v, beta1.coord[2].v,
                beta1.coord[3].v };
            BigInteger num = c[0].pow(2).add(c[1].pow(2)).add(e.p.multiply(c[2].pow(2).add(c[3].pow(2))));
            BigInteger den = beta1.denom.v.pow(2);
            check(num.equals(d1.v.multiply(ideal.norm.v).multiply(den)), what + ": nrd(beta1) != d1 N");
            check(d1.v.testBit(0), what + ": d1 even");
            EcCurve Ec = EcCurve.copyOf(E);
            check(hasOrder(B.P, Ec, e.f) && hasOrder(B.Q, Ec, e.f) && hasOrder(B.PmQ, Ec, e.f),
                what + ": image basis not of order 2^f");
        }

        /** The basis rebuilt from the hint at order 2^e is [2^(f - e)] of the basis of order 2^f. */
        private void checkHint(EcCurve E, EcBasis Bc, int f, int eBits, int hint, String what)
        {
            EcCurve Ec = EcCurve.copyOf(E);
            EcBasis rebuilt = new EcBasis(e.gf), expect = new EcBasis(e.gf);
            e.ecBasis.toBasis2fFromHint(rebuilt, Ec, eBits, hint);
            ec.dblIterBasis(expect, f - eBits, Bc, Ec);
            check(ec.isEqual(rebuilt.P, expect.P) && ec.isEqual(rebuilt.Q, expect.Q)
                && ec.isEqual(rebuilt.PmQ, expect.PmQ), what + ": the hint does not rebuild the basis");
        }

        /**
         * C's debug assertions: without invert, [2^(F - f)]([m00] B2.P + [m10] B2.Q) = B1.P and likewise for Q
         * (B2 of order 2^F); with invert, [m00] B2.P + [m10] B2.Q = [2^(F - f)] B1.P (B1 of order 2^F).
         */
        private void checkChangeOfBasis(Ibz[][] m, EcBasis B1, EcBasis B2, EcCurve E, int f, boolean invert,
            String what)
        {
            int diff = e.f - f;
            EcCurve Ec = EcCurve.copyOf(E);
            for (int col = 0; col < 2; col++)
            {
                EcPoint T = new EcPoint(e.gf), U = new EcPoint(e.gf);
                EcPoint target = col == 0 ? B1.P : B1.Q;
                ec.biscalarMul(T, m[0][col].v, m[1][col].v, f, B2, Ec);
                if (invert)
                {
                    ec.dblIter(U, diff, target, Ec);
                    check(ec.isEqual(T, U), what + ": inverted change of basis, column " + col);
                }
                else
                {
                    ec.dblIter(T, diff, T, Ec);
                    check(ec.isEqual(T, target), what + ": change of basis, column " + col);
                }
            }
        }

        /** a = s or a = -s modulo 2^bits, entrywise. */
        private static boolean sameUpToSign(BigInteger[][] a, BigInteger[][] s, int bits)
        {
            BigInteger mod = BigInteger.ONE.shiftLeft(bits);
            boolean plus = true, minus = true;
            for (int i = 0; i < 2; i++)
            {
                for (int j = 0; j < 2; j++)
                {
                    plus &= a[i][j].subtract(s[i][j]).mod(mod).signum() == 0;
                    minus &= a[i][j].add(s[i][j]).mod(mod).signum() == 0;
                }
            }
            return plus || minus;
        }

        private static BigInteger[][] big(Ibz[][] m)
        {
            BigInteger[][] r = new BigInteger[m.length][];
            for (int i = 0; i < m.length; i++)
            {
                r[i] = new BigInteger[m[i].length];
                for (int j = 0; j < m[i].length; j++)
                {
                    r[i][j] = m[i][j].v;
                }
            }
            return r;
        }
    }

    public static void main(String[] args)
    {
        runTest(new Id2IsoTest());
    }
}
