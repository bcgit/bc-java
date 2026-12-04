package org.bouncycastle.pqc.crypto.sqisign;

import java.math.BigInteger;

import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.pqc.crypto.test.NISTSecureRandom;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Strings;
import org.bouncycastle.util.encoders.Hex;
import org.bouncycastle.util.test.SimpleTest;

/**
 * Checks the quaternion layer (algebra, 2- and 4-dimensional integer linear algebra, Gaussian integers, Cornacchia,
 * the rank-2 and dual rank-4 lattice reductions, the standard order O0, ideals and their equivalents, the response
 * element and qlapoty) against the C reference and against the properties its results must have.
 * <p>
 * The battery runs every quaternion function the port implements over random valid inputs: elements of the algebra and
 * of O0 (over 1 and over 2), 2x2 and 4x4 matrices, Gaussian integers (with a divisor whose components have unequal
 * bounds), integers with rounding ties, primes of either residue mod 4 for Cornacchia and the sum of two squares,
 * rank-2 bases in Hermite form, integers for the norm form of O0 (some too small to be represented), ideals of prime
 * norm with their lattices, generators, reduced bases, shortest and small equivalents of prime, odd and coprime norm,
 * ideals of arbitrary odd norm with their split parts, intersections, products with their Gram matrices, dual
 * reductions, bounding parallelograms and samples from a ball, ideals from generators of odd, power-of-two and mixed
 * norm, the response to a challenge ideal, and qlapoty with its norm equation on keygen-like ideals and on the four KAT
 * ideals (taken from the C trace) whose loop_one samples k at random. The random inputs come from one SHAKE256 stream
 * and the protocol streams ("key" and "def") from a CTR-DRBG seed; each result is a line with every integer as
 * value/bound, the lines are hashed with SHAKE256, and the digest must equal the one the C reference produces from the
 * same battery (a program linking the v3 reference's quaternion library, radix 64).
 * </p>
 * <p>
 * Independently of C the test checks the results' meaning: products, norms, conjugates and normal forms of elements,
 * coordinates in O0 and reductions modulo it, inverses, adjugates and determinants, Gaussian division and gcd,
 * rounding, sums of two squares, unimodularity of the reductions, the norms of ideals, intersections, equivalents and
 * responses, and the norm equation qlapoty solves.
 * </p>
 */
public class QuatTest
    extends SimpleTest
{
    // SHAKE256 of the battery's lines as the C reference computes them, per parameter set
    private static final String[] C_DIGESTS = {
        "3ca33a05827b6d3db8b37ace103e5477a28d3b84d2ba0b229e665a4740f8e985",
        "473dca1ef35493e388b526415820388acfadb7466974c27b9c2f71efde95b32b",
        "121ca1f87c0e5b0f151bf977894b862ee574fdd723b379ac2da8f4726550fb76"
    };

    private static final int NPRIMES = 40;
    private static final int NIDEALS = 24;
    // ideals[0 .. NSMALL - 1] have norms of |p|/2 - 10 to |p|/2 + 15 bits, as the protocol's small equivalents, and
    // only those enter products and responses: the dual reduction is sized for products of about that size (2 N(a) N(b)
    // at most 2^(|p| + SECURITY_BITS), (2N)^2 well above its downscaling); the others have tiny and large norms
    private static final int NSMALL = 16;

    // the input ideals (norm, x, y) of the KAT vectors whose qlapoty samples k at random in loop_one: p324_3 counts 42
    // and 77 (keygen), p664_17 counts 7 and 38 (sign); none for p500_27
    private static final String[][] KAT_IDEALS = {
        { "p324_3", // p324_3 count 42
            "958f1979e676f166a2a588b2c2ea0f5cd9c4e4907e5/336",
            "8e29b69be29a2ecc85b0ee30be77387a75e8644c1b4/336",
            "17faad97b65d381bf9eee4f12a4a487269a1e024bbb/336"
        },
        { "p324_3", // p324_3 count 77
            "366408843ec47f9b3efbcf9d79f7fc2e34a0a063f09/336",
            "9192e2465a538d2071450aa737929a79396bf65418/336",
            "b71e01bd25f62b846a86649835aa745ec631d79f8d/336"
        },
        { "p664_17", // p664_17 count 7
            "2fc8efc3566cb8cefe987da01b5fea8601943993f403ffbd1fcf5eb91d0b2c2ecd6f312918e00fa026bc44746d7c10e84a7d"
                + "183377a819fa5dbb8be8797f1feeb594a25911fe91ac49583c3aaf154fce0d6d36567b52765c49aafdfec5/1081",
            "ecec6a614f84bfa26f95e4eaf9bc38564b9bf42ec752653fc7a7d4777aeb7dd0c189850812c05e64cb9e559e2e3a9302c5e4"
                + "5e1de9788cb5ecf67fd1e5f3eccb59dd9328eb99c80a48de52c6f81629fa9e48f3ab3591f686108055f03/1081",
            "228b3bcba8f936f03db2b640d426e24bf6c8eae38213befc0847917a031df2e62fede7596101495d85d504404418deccceec"
                + "ea69bc21ed15f83d4f1b0656eb1e601494a5a9b243756f173a64c9c84c351973b337a0e0bf69ed6ccc6687/1081"
        },
        { "p664_17", // p664_17 count 38
            "11db750e32f0fe82b8daf3b1d50db728ec6c29d60c4a31d87badd771fd7c5f21f85a0cd9b751cbedc28ddbb/681",
            "fe150653a64aad84d8cfe8f328bac27ee05f238c0cff4a4b9014befdc7bfe3ef73fed640e297707e250551/681",
            "c6a6ea6f2f57ad257946457bf8847b0c32c53500d567e88ff74fc1d9d34d1f1276634c4e779b56dbc18b20/681"
        }
    };

    public String getName()
    {
        return "SQIsign quaternions";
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
            checkOrientCanonical(e);
        }
    }

    /**
     * {@link LllDim2#orientCanonical} on the keys the reductions rarely produce, those with a zero coordinate: key and
     * X are multiplied by the unit of Z[i] that the C code picks to make Re(key), Im(key) &gt;= 0.
     */
    private void checkOrientCanonical(SQIsignEngine e)
    {
        // key, X, then the expected key and X
        int[][] cases = {
            { -5, 0, 1, 2, 0, 5, 2, -1 },    // times -i
            { 0, -7, 1, 2, 7, 0, -2, 1 },    // times i
            { 3, 0, 1, 2, 3, 0, 1, 2 },
            { 0, 4, 1, 2, 0, 4, 1, 2 },
            { -3, -4, 1, 2, 3, 4, -1, -2 },  // times -1
            { -3, 4, 1, 2, 4, 3, 2, -1 }     // times -i
        };
        MpCt ct = new MpCt(e.ibzMaxBits);
        for (int i = 0; i < cases.length; i++)
        {
            int[] c = cases[i];
            IbzCt[] key = { ibzCt(ct, c[0]), ibzCt(ct, c[1]) };
            IbzCt[] x = { ibzCt(ct, c[2]), ibzCt(ct, c[3]) };
            e.lllDim2.orientCanonical(key, x, null, null);
            isTrue(e.name + ": orient_canonical of (" + c[0] + ", " + c[1] + ")",
                MpCt.get(key[0]) == c[4] && MpCt.get(key[1]) == c[5] && MpCt.get(x[0]) == c[6]
                    && MpCt.get(x[1]) == c[7]);
        }
    }

    private static IbzCt ibzCt(MpCt ct, int v)
    {
        return IbzCt.from(new Ibz(BigInteger.valueOf(v), 8), ct.nlimbs);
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
        private final Mp mp;
        private final QuatArith arith;
        private final QuatLattices lat;
        private final QuatIdeals ids;
        private final QuatQlapoty ql;
        private final LllDim2 l2;
        private final LllDim4 l4;
        private final BigInteger p;
        private final int max;
        private final SHAKEDigest rng = new SHAKEDigest(256);
        private final SHAKEDigest digest = new SHAKEDigest(256);
        private final StringBuffer lines;
        private final StringBuffer problems;
        private final StringBuffer line = new StringBuffer();
        private SQIsignPrng prng;
        private SQIsignPrng.Domain key;

        Battery(SQIsignEngine e, StringBuffer lines, StringBuffer problems)
        {
            this.e = e;
            this.mp = e.mp;
            this.arith = e.quatArith;
            this.lat = e.quatLattices;
            this.ids = e.quatIdeals;
            this.ql = e.qlapoty;
            this.l2 = e.lllDim2;
            this.l4 = e.lllDim4;
            this.p = e.quatP.v;
            this.max = e.ibzMaxBits;
            this.lines = lines;
            this.problems = problems;
            byte[] tag = Strings.toByteArray("SQIsign v3 quaternion test vectors" + e.name);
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
            apv(x.coord);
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

        private void apl(QuatLattice x)
        {
            api(x.denom);
            apm(x.basis);
        }

        private void apid(QuatIdeal x)
        {
            api(x.norm);
            api(x.x);
            api(x.y);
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

        // ---- inputs ----------------------------------------------------------------------------------------------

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

        private void rndPos(Ibz x, int nbits)
        {
            rndMag(x, nbits);
            Ibz t = new Ibz();
            mp.set(t, 1, 2);
            mp.mul2exp(t, t, nbits - 1);
            if (Mp.cmp(x, t) < 0)
            {
                mp.add(x, x, t);
            }
            mp.setBound(x, nbits + 1);
        }

        private void makeOdd(Ibz x)
        {
            if (Mp.isEven(x))
            {
                mp.add(x, x, Mp.CONST_ONE);
            }
        }

        private void nextPrime(Ibz pr, Ibz x)
        {
            mp.copy(pr, x);
            makeOdd(pr);
            while (!mp.probabPrime(pr, 32, prng.def))
            {
                mp.add(pr, pr, Mp.CONST_TWO);
            }
        }

        private void rndElem(QuatAlgElem x, int m)
        {
            rndPos(x.denom, 1 + rmod(8));
            for (int i = 0; i < 4; i++)
            {
                rndIbz(x.coord[i], m);
            }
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

        private void rndO0Coprime(QuatAlgElem x, int m, Ibz n)
        {
            Ibz num = new Ibz(), den = new Ibz(), g = new Ibz();
            for (;;)
            {
                rndO0(x, m);
                arith.norm(num, den, x);
                mp.gcd(g, num, n);
                if (!QuatArith.elemIsZero(x) && Mp.isOne(g))
                {
                    return;
                }
            }
        }

        // ---- battery ---------------------------------------------------------------------------------------------

        void run()
        {
            final int pbits = Mp.bitsize(e.quatP);
            QuatAlgElem a = new QuatAlgElem(), b = new QuatAlgElem(), c = new QuatAlgElem(), d = new QuatAlgElem();
            QuatAlgElem f = new QuatAlgElem(), g = new QuatAlgElem(), h = new QuatAlgElem(), k = new QuatAlgElem();
            QuatAlgElem ra = new QuatAlgElem(), rb = new QuatAlgElem();
            Ibz n = new Ibz(), dn = new Ibz(), s = new Ibz(), t = new Ibz(), u = new Ibz(), w = new Ibz();
            Ibz x = new Ibz(), y = new Ibz(), z = new Ibz();
            Ibz[] v2a = Ibz.vec(2), v2b = Ibz.vec(2), v2c = Ibz.vec(2), v2d = Ibz.vec(2), v2e = Ibz.vec(2);
            Ibz[] v4a = Ibz.vec(4), v4b = Ibz.vec(4), v4c = Ibz.vec(4), v4d = Ibz.vec(4), v4e = Ibz.vec(4);
            Ibz[] v4f = Ibz.vec(4);
            Ibz[][] m2a = Ibz.mat(2, 2), m2b = Ibz.mat(2, 2), m2c = Ibz.mat(2, 2), m2d = Ibz.mat(2, 2);
            Ibz[][] m4a = Ibz.mat(4, 4), m4b = Ibz.mat(4, 4), m4c = Ibz.mat(4, 4);
            QuatLattice o0 = new QuatLattice(), la = new QuatLattice(), lb = new QuatLattice();
            QuatIdeal ia = new QuatIdeal(), ib = new QuatIdeal(), ic = new QuatIdeal(), id = new QuatIdeal();
            Ibz[] gd = Ibz.vec(4);
            Ibz[] primes = Ibz.vec(NPRIMES);
            QuatIdeal[] ideals = new QuatIdeal[NIDEALS];
            for (int i = 0; i < NIDEALS; i++)
            {
                ideals[i] = new QuatIdeal();
            }
            int np = 0, ni = 0;
            lat.o0Set(o0);

            byte[] ent = rbytes(48);
            byte[] seed = new byte[48];
            new NISTSecureRandom(ent, null).nextBytes(seed);
            prng = new SQIsignPrng(seed);
            key = prng.domain(SQIsignPrng.KEYGEN);

            // algebra
            for (int i = 0; i < 150; i++)
            {
                int m = rmod(300);
                rndElem(a, m);
                rndElem(b, m);
                rndIbz(s, rmod(200));
                arith.coordMul(v4a, a.coord, b.coord);
                arith.equalDenom(ra, rb, a, b);
                arith.add(c, a, b);
                arith.mul(d, a, b);
                arith.norm(n, dn, a);
                arith.conj(f, a);
                arith.elemCopy(g, d);
                arith.normalize(g);
                arith.elemScalarMul(h, s, a);
                ap("alg");
                ape(a);
                ape(b);
                api(s);
                apv(v4a);
                ape(ra);
                ape(rb);
                ape(c);
                ape(d);
                api(n);
                api(dn);
                ape(f);
                ape(g);
                ape(h);
                apd(QuatArith.elemIsZero(a));
                apd(QuatArith.elemIsZero(h));
                flush();
                checkAlgebra(a, b, s, v4a, ra, rb, c, d, n, dn, f, g, h);
            }
            for (int i = 0; i < 20; i++)
            {
                int[] es = new int[5];
                for (int j = 0; j < 5; j++)
                {
                    es[j] = ru32();
                    es[j] >>= rmod(31);
                }
                arith.elemSet(a, es[0], es[1], es[2], es[3], es[4]);
                ap("set " + es[0] + " " + es[1] + " " + es[2] + " " + es[3] + " " + es[4]);
                ape(a);
                flush();
                check(a.denom.v.intValue() == es[0] && a.coord[3].v.intValue() == es[4], "elem set");
            }

            // O0: coordinates, content, reduction, membership
            for (int i = 0; i < 100; i++)
            {
                rndO0(a, rmod(300));
                rndPos(s, 2 + rmod(200));
                lat.changeToO0Basis(v4a, a);
                arith.makePrimitive(v4b, n, a, o0);
                lat.modO0(b, a, s);
                arith.vec4Set(v4c, 0, 0, 0, 0);
                boolean in1 = arith.latticeContains(v4c, o0, a);
                arith.elemCopy(c, a);
                mp.add(c.denom, c.denom, c.denom);
                arith.vec4Set(v4d, 0, 0, 0, 0);
                boolean in2 = arith.latticeContains(v4d, o0, c);
                ap("o0");
                ape(a);
                api(s);
                apv(v4a);
                apv(v4b);
                api(n);
                ape(b);
                apd(in1);
                apv(v4c);
                apd(in2);
                apv(v4d);
                flush();
                checkO0(a, s, v4a, v4b, n, b, in1, v4c, in2, v4d);
            }

            // 2x2 matrices and vectors
            for (int i = 0; i < 150; i++)
            {
                int m = rmod(200);
                for (int j = 0; j < 4; j++)
                {
                    rndIbz(m2a[j / 2][j % 2], m);
                }
                for (int j = 0; j < 4; j++)
                {
                    rndIbz(m2b[j / 2][j % 2], m);
                }
                rndIbz(v2a[0], m);
                rndIbz(v2a[1], m);
                rndPos(s, 2 + rmod(200));
                BigInteger[][] prod = mul2(big(m2a), big(m2b));
                arith.mat2x2Eval(v2b, m2a, v2a);
                arith.mat2x2Mul(m2c, m2a, m2b);
                boolean ok1 = arith.mat2x2InvWithDetAsDenom(m2d, n, m2a);
                boolean ok2 = arith.mat2x2InvMod(m2b, m2a, s);
                arith.vec2Sub(v2c, v2a, v2b);
                ap("dim2");
                apm(m2a);
                apv(v2a);
                api(s);
                apv(v2b);
                apm(m2c);
                apd(ok1);
                apm(m2d);
                api(n);
                apd(ok2);
                apm(m2b);
                apv(v2c);
                apd(QuatArith.vec2IsZero(v2c));
                flush();
                checkDim2(m2a, v2a, s, v2b, m2c, prod, ok1, m2d, n, ok2, m2b, v2c);
            }
            for (int i = 0; i < 100; i++)
            {
                int ex = 1 + rmod(200);
                for (int j = 0; j < 4; j++)
                {
                    rndMag(m2a[j / 2][j % 2], ex);
                    if (rmod(4) == 0)
                    {
                        mp.set(m2a[j / 2][j % 2], 0, 0);
                    }
                }
                ap("norm2 " + ex);
                apm(m2a);
                BigInteger[][] before = big(m2a);
                arith.mat2x2Normalize(m2a, ex);
                apm(m2a);
                flush();
                checkNormalize2(before, m2a, ex);
            }

            // Gaussian integers; i % 4 == 3 divides by a divisor whose components have unequal bounds
            for (int i = 0; i < 150; i++)
            {
                int m = rmod(300);
                rndIbz(v2a[0], m);
                rndIbz(v2a[1], m);
                rndIbz(v2b[0], m);
                rndIbz(v2b[1], m);
                if (i % 4 == 3)
                {
                    rndIbz(v2b[0], rmod(40));
                }
                else
                {
                    int bb = Math.max(Math.max(v2a[0].bitlen, v2a[1].bitlen), Math.max(v2b[0].bitlen, v2b[1].bitlen));
                    mp.setBound(v2a[0], bb + 2);
                    mp.setBound(v2a[1], bb + 2);
                    mp.setBound(v2b[0], bb + 2);
                    mp.setBound(v2b[1], bb + 2);
                }
                if (QuatArith.vec2IsZero(v2b))
                {
                    mp.set(v2b[0], 1, 2);
                }
                arith.gaussianMul(v2c, v2a, v2b);
                arith.gaussianEuclideanDivision(v2d, v2e, v2a, v2b);
                ap("gauss");
                apv(v2a);
                apv(v2b);
                apv(v2c);
                apv(v2d);
                apv(v2e);
                checkGaussian(v2a, v2b, v2c, v2d, v2e, i % 4 != 3);
                if (i % 4 != 3)
                {
                    arith.gaussianGcd(v2c, v2a, v2b);
                    apv(v2c);
                    checkGaussianGcd(v2a, v2b, v2c);
                }
                flush();
            }

            // 4-vectors and 4x4 matrices
            for (int i = 0; i < 100; i++)
            {
                int m = rmod(200);
                for (int j = 0; j < 4; j++)
                {
                    rndIbz(v4a[j], m);
                }
                for (int j = 0; j < 4; j++)
                {
                    rndIbz(v4b[j], m);
                }
                for (int j = 0; j < 16; j++)
                {
                    rndIbz(m4a[j / 4][j % 4], m);
                }
                rndIbz(s, rmod(100));
                rndPos(t, 1 + rmod(40));
                int e0 = ru32();
                int e1 = ru32();
                int e2 = ru32();
                int e3 = ru32();
                arith.vec4Content(n, v4a);
                mp.copy(u, n);
                if (Mp.isZero(u))
                {
                    mp.set(u, 1, 2);
                }
                arith.vec4Add(v4c, v4a, v4b);
                arith.vec4Sub(v4d, v4a, v4b);
                arith.vec4ScalarMul(v4e, s, v4a);
                boolean ok1 = arith.vec4ScalarDiv(v4f, u, v4a);
                ap("dim4");
                apv(v4a);
                apv(v4b);
                apm(m4a);
                api(s);
                api(t);
                api(n);
                apv(v4c);
                apv(v4d);
                apv(v4e);
                apd(ok1);
                apv(v4f);
                checkDim4Vectors(v4a, v4b, s, u, n, v4c, v4d, v4e, ok1, v4f);
                boolean ok2 = arith.vec4ScalarDiv(v4f, t, v4b);
                apd(ok2);
                apv(v4f);
                check(ok2 == divides(t.v, big(v4b)) && (!ok2 || eq(scale(big(v4f), t.v), big(v4b))),
                    "4-vector division");
                arith.mat4x4ScalarMul(m4b, s, m4a);
                apm(m4b);
                arith.mat4x4Eval(v4c, m4a, v4a);
                arith.mat4x4EvalT(v4d, v4a, m4a);
                arith.qfEval(w, m4a, v4a);
                apv(v4c);
                apv(v4d);
                api(w);
                apd(QuatArith.vec4IsZero(v4a));
                checkDim4Matrices(v4a, m4a, s, m4b, v4c, v4d, w);
                arith.vec4Set(v4e, e0, e1, e2, e3);
                apv(v4e);
                arith.vec4CopyIbz(v4e, s, t, n, w);
                apv(v4e);
                arith.mat4x4Identity(m4c);
                apm(m4c);
                arith.mat4x4Zero(m4c);
                apm(m4c);
                flush();
            }

            // integers
            for (int i = 0; i < 150; i++)
            {
                rndIbz(x, rmod(400));
                rndIbz(y, rmod(400));
                rndIbz(z, rmod(300));
                if (Mp.isZero(z))
                {
                    mp.set(z, (i & 1) != 0 ? 7 : -7, 4);
                }
                if (i % 10 == 0)
                {
                    // a tie: x = y z + |z| / 2 for an even z
                    mp.add(z, z, z);
                    mp.abs(w, z);
                    mp.div2exp(w, w, 1);
                    mp.mul(x, y, z);
                    mp.add(x, x, w);
                }
                arith.sumTwoSquares(s, x, y);
                arith.roundedDiv(t, x, z);
                ap("int");
                api(x);
                api(y);
                api(z);
                api(s);
                api(t);
                flush();
                check(s.v.equals(x.v.multiply(x.v).add(y.v.multiply(y.v))), "sum of two squares");
                checkRoundedDiv(x.v, z.v, t.v);
            }

            // primes: p (3 mod 4), 1, 2, SEC_DEGREE, COM_DEGREE, and searched ones of either residue
            mp.copy(primes[np++], e.quatP);
            mp.set(primes[np++], 1, 2);
            mp.set(primes[np++], 2, 3);
            mp.copy(primes[np++], e.secDegreeIbz);
            mp.copy(primes[np++], e.comDegreeIbz);
            while (np < NPRIMES)
            {
                rndPos(x, 3 + rmod(400));
                nextPrime(primes[np], x);
                ap("prime");
                api(x);
                api(primes[np]);
                flush();
                np++;
            }
            for (int i = 0; i < np; i++)
            {
                mp.set(x, 0, 0);
                mp.set(y, 0, 0);
                boolean ok = arith.cornacchiaPrime(x, y, primes[i]);
                ap("corn");
                api(primes[i]);
                apd(ok);
                api(x);
                api(y);
                flush();
                checkCornacchia(primes[i].v, ok, x.v, y.v);
                if (i > 2 && (Mp.get(primes[i]) & 3) == 1)
                {
                    mp.set(s, 0, 0);
                    Mp.sqrtM1ModVerified(s, primes[i]);
                    l2.sumOfSquares(x, y, primes[i], s);
                    mp.sub(t, primes[i], s);
                    l2.sumOfSquares(z, w, primes[i], t);
                    ap("sos");
                    api(primes[i]);
                    api(s);
                    api(x);
                    api(y);
                    api(z);
                    api(w);
                    flush();
                    BigInteger pr = primes[i].v;
                    if (s.v.multiply(s.v).add(BigInteger.ONE).mod(pr).signum() == 0)
                    {
                        check(x.v.multiply(x.v).add(y.v.multiply(y.v)).equals(pr)
                            && z.v.multiply(z.v).add(w.v.multiply(w.v)).equals(pr), "sum of squares " + pr);
                    }
                }
            }

            // rank-2 reduction of the columns (A/g, 0) and (B, g), 0 <= B < A/g, det A <= 2^det_bits, as in qlapoty
            for (int i = 0; i < 100; i++)
            {
                int nb = 2 + rmod(900);
                if (rmod(4) == 0)
                {
                    rndPos(u, 1 + rmod(64));
                }
                else
                {
                    mp.set(u, 1, 2);
                }
                rndPos(s, nb);
                mp.mul(t, s, u);
                rndIbz(w, Mp.bitsize(s) + 8);
                mp.mod(w, w, s);
                int detBits = Mp.bitsize(t) + rmod(3);
                mp.copy(m2a[0][0], s);
                mp.set(m2a[1][0], 0, 0);
                mp.copy(m2a[0][1], w);
                mp.copy(m2a[1][1], u);
                l2.shortBasis(m2b, m2a, detBits);
                ap("short2");
                apm(m2a);
                apd(detBits);
                apm(m2b);
                flush();
                checkShortBasis(big(m2a), big(m2b));
            }

            // representing integers by the norm form of O0
            for (int i = 0; i < 30; i++)
            {
                // n < p (no attempt) or n >= 2p
                int nb = rmod(200);
                nb = nb < 3 ? pbits - 4 + nb : pbits + nb;
                rndPos(n, nb);
                makeOdd(n);
                SQIsignPrng.Domain dom = (i & 1) != 0 ? key : prng.def;
                arith.elemSet(a, 1, 0, 0, 0, 0);
                boolean ok = lat.representInteger(a, n, dom);
                ap("rep");
                api(n);
                apd(ok);
                ape(a);
                flush();
                if (ok)
                {
                    BigInteger[] nr = nrd(val(a));
                    check(o0Coords(val(a)) != null && nr[0].equals(n.v.multiply(nr[1])), "represent " + n);
                }
            }

            // ideals of prime norm: lattice, generator, reduced basis, equivalents
            for (int i = 0; i < NIDEALS; i++)
            {
                int nb;
                if (i < NSMALL)
                {
                    nb = pbits / 2 - 10 + rmod(26);
                }
                else if (i < NSMALL + 4)
                {
                    nb = 3 + rmod(60);
                }
                else
                {
                    nb = pbits / 2 + 16 + rmod(pbits / 2 + 14);
                }
                rndPos(x, nb);
                nextPrime(n, x);
                SQIsignPrng.Domain dom = (i & 1) != 0 ? key : prng.def;
                ia = new QuatIdeal();
                ids.randomIdealO0GivenPrimeNorm(ia, n, dom);
                copyIdeal(ideals[ni++], ia);
                lat.toLattice(la, ia);
                ids.oddInertGen(a, ia);
                ids.xynToInertIdeal(ib, ia.x, ia.y, ia.norm);
                arith.vec4Set(v4a, 0, 0, 0, 0);
                boolean in = arith.latticeContains(v4a, la, a);
                lat.idealReduceBasis(lb, ia);
                ap("ideal");
                api(x);
                apid(ia);
                apl(la);
                ape(a);
                apid(ib);
                apd(in);
                apv(v4a);
                apl(lb);
                flush();
                checkIdeal(n, ia, la, a, ib, in, lb);
                ids.shortestEquivalent(b, c, ic, ia, prng.def);
                ap("shortest");
                ape(b);
                ape(c);
                apid(ic);
                flush();
                checkEquivalent(ia, la, c, ic, "shortest");
                switch (i % 3)
                {
                case 0:
                    mp.set(s, 0, 0);
                    break;
                case 1:
                    mp.set(s, 2, 3);
                    break;
                default:
                    rndPos(s, 2 + rmod(100));
                    break;
                }
                arith.elemSet(d, 1, 0, 0, 0, 0);
                id = new QuatIdeal();
                boolean ok = ids.smallEquivalentCoprime(d, id, ia, s, dom);
                ap("equiv");
                api(s);
                apd(ok);
                ape(d);
                apid(id);
                flush();
                if (ok)
                {
                    checkEquivalent(ia, la, d, id, "equivalent");
                    check(s.v.signum() == 0 ? id.norm.v.isProbablePrime(80) : id.norm.v.gcd(s.v).equals(BigInteger.ONE),
                        "equivalent norm " + id.norm + " for " + s);
                }
            }

            // ideals of arbitrary odd norm, intersected with prime ideals
            for (int i = 0; i < 12; i++)
            {
                // as the protocol's aux norms, or with cofactor * n < p (no attempt)
                int nb = e.responseBits;
                if (i % 4 == 3)
                {
                    nb -= 20 + rmod(10);
                }
                rndPos(n, nb);
                makeOdd(n);
                rndO0Coprime(b, 1 + rmod(100), n);
                SQIsignPrng.Domain dom = (i & 1) != 0 ? key : prng.def;
                ia = new QuatIdeal();
                arith.elemSet(a, 1, 0, 0, 0, 0);
                boolean ok = ids.randomIdealO0GivenArbitraryOddNorm(ia, a, n, b, dom);
                ap("arb");
                api(n);
                ape(b);
                apd(ok);
                apid(ia);
                ape(a);
                flush();
                if (!ok)
                {
                    continue;
                }
                check(ia.norm.v.multiply(gnorm(a.coord[0].v, a.coord[1].v)).equals(n.v), "arbitrary norm " + n);
                QuatIdeal pi = ideals[rmod(ni)];
                mp.gcd(s, pi.norm, n);
                if (!Mp.isOne(s))
                {
                    continue;
                }
                ids.intersectO0(ib, ia, pi, a);
                ap("isect2");
                apid(pi);
                apid(ib);
                flush();
                check(ib.norm.v.equals(ia.norm.v.multiply(pi.norm.v)), "split intersection norm");
            }

            // intersections and products of prime ideals; the product's Gram matrix, dual reduction, ball sampling
            for (int i = 0; i < 12; i++)
            {
                QuatIdeal pa = ideals[rmod(NSMALL)];
                QuatIdeal pb = ideals[rmod(NSMALL)];
                mp.gcd(s, pa.norm, pb.norm);
                if (!Mp.isOne(s))
                {
                    continue;
                }
                ids.intersectO0(ia, pa, pb, null);
                ap("isect");
                apid(pa);
                apid(pb);
                apid(ia);
                flush();
                check(ia.norm.v.equals(pa.norm.v.multiply(pb.norm.v)), "intersection norm");
                ids.mulO0(la, pa, pb);
                lat.productGramMatrix(m4a, la);
                l4.dualReduceIdeal(lb, gd, m4b, la, e.quatP);
                int ex = pbits / 2 + 20 + rmod(e.responseBits - pbits / 2 - 19);
                mp.set(t, 1, 2);
                mp.mul2exp(t, t, ex);
                mp.sub(t, t, Mp.CONST_ONE);
                mp.setBound(t, ex + 1);
                boolean ok1 = lat.boundParallelogram(v4a, m4c, la, t);
                SQIsignPrng.Domain dom = (i & 1) != 0 ? key : prng.def;
                arith.elemSet(a, 1, 0, 0, 0, 0);
                mp.set(n, 0, 0);
                boolean ok2 = lat.sampleFromBall(a, n, la, t, dom);
                ap("mul");
                apl(la);
                apm(m4a);
                apl(lb);
                apv(gd);
                apm(m4b);
                apd(ex);
                apd(ok1);
                apv(v4a);
                apm(m4c);
                apd(ok2);
                ape(a);
                api(n);
                flush();
                checkProduct(pa, pb, la, m4a, lb, m4b, t, ok2, a, n);
            }

            // ideals from generators: odd norm (inert and split parts), power-of-two norm, mixed; then the response
            for (int i = 0; i < 12; i++)
            {
                int m = 8 + rmod(150);
                for (;;)
                {
                    rndO0(a, m);
                    arith.norm(n, dn, a);
                    if (Mp.isOdd(n) && !Mp.isOne(n))
                    {
                        break;
                    }
                }
                rndO0(b, m);
                arith.mul(c, a, b);
                arith.makePrimitive(v4a, s, c, o0);
                mp.gcd(s, s, n);
                ap("gen");
                ape(a);
                ape(b);
                ape(c);
                api(n);
                api(s);
                if (!QuatArith.elemIsZero(c) && Mp.isOne(s))
                {
                    ia = new QuatIdeal();
                    ids.createO0InertOdd(ia, c, n);
                    apd(true); // the C function's return value, 1 on these inputs
                    apid(ia);
                    ib = new QuatIdeal();
                    arith.elemSet(d, 1, 0, 0, 0, 0);
                    ids.createO0Odd(ib, d, c, n);
                    apid(ib);
                    ape(d);
                    check(ib.norm.v.multiply(gnorm(d.coord[0].v, d.coord[1].v)).equals(n.v), "odd ideal norm " + n);
                }
                flush();
            }
            for (int i = 0; i < 8; i++)
            {
                int ex = (i < 4) ? e.lambda : 3 + rmod(e.lambda + 20);
                rndPos(s, 1 + rmod(100));
                makeOdd(s);
                rndPos(t, 1 + rmod(100));
                makeOdd(t);
                mp.mul2exp(u, t, ex - 2);
                arith.elemSet(a, 1, 0, 0, 0, 0);
                mp.add(a.coord[0], u, s);
                mp.sub(a.coord[2], s, u);
                boolean ok = false;
                int tries = 0;
                mp.set(n, 1, 2);
                mp.mul2exp(n, n, ex);
                ia = new QuatIdeal();
                while (!ok && tries < 8)
                {
                    tries++;
                    rndO0Coprime(b, 8 + rmod(100), Mp.CONST_TWO);
                    arith.mul(c, a, b);
                    ok = ids.createO0PowTwo(ia, c, n);
                }
                ap("pow2 " + ex + " " + tries + " " + (ok ? 1 : 0));
                ape(a);
                ape(c);
                apid(ia);
                flush();
                if (!ok)
                {
                    continue;
                }
                check(ia.norm.v.equals(n.v), "power-of-two ideal norm");
                rndO0Coprime(d, 8 + rmod(60), Mp.CONST_TWO);
                arith.mul(f, c, d);
                arith.norm(w, dn, d);
                arith.makePrimitive(v4a, x, f, o0);
                mp.gcd(x, x, w);
                ap("inert");
                ape(d);
                api(w);
                api(x);
                if (Mp.isOne(x) && !Mp.isOne(w))
                {
                    mp.mul(y, w, n);
                    ib = new QuatIdeal();
                    boolean ok2 = ids.createO0Inert(ib, f, y);
                    apd(ok2);
                    apid(ib);
                    if (ok2)
                    {
                        check(ib.norm.v.equals(y.v), "inert ideal norm");
                    }
                }
                flush();
                if (ex != e.lambda)
                {
                    continue;
                }
                QuatIdeal sk = ideals[rmod(NSMALL)];
                QuatIdeal com = ideals[rmod(NSMALL)];
                mp.gcd(x, sk.norm, com.norm);
                ap("resp");
                apid(sk);
                apid(com);
                if (Mp.isOne(x))
                {
                    arith.elemSet(g, 1, 1, 0, 0, 0);
                    SQIsignPrng.Domain dom = (i & 1) != 0 ? key : prng.def;
                    ic = new QuatIdeal();
                    check(ids.responseElement(ic, h, z, k, sk, ia, g, com, dom, e.responseBits - 1), "response found");
                    apid(ic);
                    ape(h);
                    api(z);
                    ape(k);
                    BigInteger[] nr = nrd(val(h));
                    check(Mp.bitsize(z) <= e.responseBits - 1
                        && nr[0].equals(z.v.multiply(ic.norm.v).multiply(com.norm.v).multiply(nr[1])), "response norm");
                }
                flush();
            }

            // qlapoty on small prime equivalents of random ideals, as keygen computes them; normeq on some
            for (int i = 0; i < 8; i++)
            {
                rndPos(x, Mp.bitsize(e.secDegreeIbz));
                nextPrime(n, x);
                ia = new QuatIdeal();
                ids.randomIdealO0GivenPrimeNorm(ia, n, key);
                ib = new QuatIdeal();
                boolean ok1 = ids.smallEquivalentCoprime(null, ib, ia, Mp.CONST_ZERO, key);
                arith.elemSet(a, 1, 0, 0, 0, 0);
                arith.elemSet(b, 1, 0, 0, 0, 0);
                mp.set(s, 0, 0);
                boolean ok2 = ql.qlapoty(a, s, b, ib, prng.def);
                ap("qlap");
                apid(ia);
                apd(ok1);
                apid(ib);
                apd(ok2);
                ape(a);
                api(s);
                ape(b);
                flush();
                if (ok2)
                {
                    checkQlapoty(ib, a, s, b);
                }
                if (i % 3 == 0)
                {
                    arith.elemSet(c, 1, 0, 0, 0, 0);
                    arith.elemSet(d, 1, 0, 0, 0, 0);
                    arith.elemSet(f, 1, 0, 0, 0, 0);
                    arith.elemSet(g, 1, 0, 0, 0, 0);
                    boolean ok3 = ql.normeq(c, d, f, g, ib, prng.def);
                    ap("normeq");
                    apd(ok3);
                    ape(c);
                    ape(d);
                    ape(f);
                    ape(g);
                    flush();
                }
            }

            // qlapoty on the KAT ideals whose loop_one samples k at random
            for (int i = 0; i < KAT_IDEALS.length; i++)
            {
                if (!KAT_IDEALS[i][0].equals(e.name))
                {
                    continue;
                }
                hexIbz(n, KAT_IDEALS[i][1]);
                hexIbz(x, KAT_IDEALS[i][2]);
                hexIbz(y, KAT_IDEALS[i][3]);
                ia = new QuatIdeal();
                ids.xynToInertIdeal(ia, x, y, n);
                arith.elemSet(a, 1, 0, 0, 0, 0);
                arith.elemSet(b, 1, 0, 0, 0, 0);
                mp.set(s, 0, 0);
                boolean ok = ql.qlapoty(a, s, b, ia, prng.def);
                ap("qlapkat");
                apid(ia);
                apd(ok);
                ape(a);
                api(s);
                ape(b);
                flush();
                check(ok, "qlapoty on KAT ideal " + i);
                checkQlapoty(ia, a, s, b);
            }
        }

        /** an integer from "hex/bitlen" (the trace format): its bits, then the bound */
        private void hexIbz(Ibz x, String s)
        {
            int slash = s.indexOf('/');
            BigInteger v = new BigInteger(s.substring(0, slash), 16);
            mp.copyBits(x, v, v.bitLength());
            mp.setBound(x, Integer.parseInt(s.substring(slash + 1)));
        }

        private void checkQlapoty(QuatIdeal ideal, QuatAlgElem beta1, Ibz d1, QuatAlgElem theta)
        {
            BigInteger[] n1 = nrd(val(beta1));
            BigInteger[] n2 = nrd(val(theta));
            BigInteger two = BigInteger.ONE.shiftLeft(e.qlapotyUsedPowerOfTwo);
            check(n1[0].equals(d1.v.multiply(ideal.norm.v).multiply(n1[1]))
                && n2[0].equals(d1.v.multiply(two.subtract(d1.v)).multiply(n2[1])), "qlapoty norms");
        }

        private void copyIdeal(QuatIdeal to, QuatIdeal from)
        {
            mp.copy(to.x, from.x);
            mp.copy(to.y, from.y);
            mp.copy(to.norm, from.norm);
        }

        // ---- independent checks ----------------------------------------------------------------------------------

        private void checkAlgebra(QuatAlgElem a, QuatAlgElem b, Ibz s, Ibz[] v4a, QuatAlgElem ra, QuatAlgElem rb,
            QuatAlgElem c, QuatAlgElem d, Ibz n, Ibz dn, QuatAlgElem f, QuatAlgElem g, QuatAlgElem h)
        {
            BigInteger[] va = val(a), vb = val(b);
            BigInteger[] prodNum = qmulNum(va, vb);
            check(eq(big(v4a), prodNum), "coordinate product");
            BigInteger[] prod = new BigInteger[]{ va[0].multiply(vb[0]), prodNum[0], prodNum[1], prodNum[2],
                prodNum[3] };
            check(sameElem(val(d), prod), "product");
            check(sameElem(val(ra), va) && sameElem(val(rb), vb) && ra.denom.v.equals(rb.denom.v),
                "equal denominators");
            BigInteger[] sum = new BigInteger[5];
            sum[0] = va[0].multiply(vb[0]);
            for (int i = 1; i < 5; i++)
            {
                sum[i] = va[i].multiply(vb[0]).add(vb[i].multiply(va[0]));
            }
            check(sameElem(val(c), sum), "sum");
            BigInteger[] nr = nrd(va);
            check(n.v.multiply(nr[1]).equals(nr[0].multiply(dn.v)) && dn.v.signum() > 0
                && n.v.gcd(dn.v).equals(BigInteger.ONE), "norm");
            BigInteger[] conj = new BigInteger[]{ va[0], va[1], va[2].negate(), va[3].negate(), va[4].negate() };
            check(sameElem(val(f), conj), "conjugate");
            BigInteger content = g.denom.v;
            for (int i = 0; i < 4; i++)
            {
                content = content.gcd(g.coord[i].v);
            }
            check(sameElem(val(g), prod) && g.denom.v.signum() > 0 && content.equals(BigInteger.ONE), "normal form");
            BigInteger[] sc = new BigInteger[]{ va[0], va[1].multiply(s.v), va[2].multiply(s.v), va[3].multiply(s.v),
                va[4].multiply(s.v) };
            check(sameElem(val(h), sc), "scalar product");
        }

        private void checkO0(QuatAlgElem a, Ibz s, Ibz[] v4a, Ibz[] v4b, Ibz n, QuatAlgElem b, boolean in1,
            Ibz[] v4c, boolean in2, Ibz[] v4d)
        {
            BigInteger[] co = o0Coords(val(a));
            check(co != null && eq(big(v4a), co), "O0 coordinates");
            check(eq(scale(big(v4b), n.v), co) && (n.v.signum() == 0 || gcd(big(v4b)).equals(BigInteger.ONE)),
                "primitive part");
            BigInteger[] cb = o0Coords(val(b));
            boolean reduced = cb != null;
            for (int i = 0; reduced && i < 4; i++)
            {
                reduced = cb[i].signum() >= 0 && cb[i].compareTo(s.v) < 0
                    && cb[i].subtract(co[i]).mod(s.v).signum() == 0;
            }
            check(reduced, "reduction modulo O0");
            check(in1 && eq(big(v4c), co), "O0 membership");
            boolean even = true;
            for (int i = 0; i < 4; i++)
            {
                even &= !co[i].testBit(0);
            }
            check(in2 == even, "half membership");
        }

        private void checkDim2(Ibz[][] m2a, Ibz[] v2a, Ibz s, Ibz[] v2b, Ibz[][] m2c, BigInteger[][] prod, boolean ok1,
            Ibz[][] m2d, Ibz n, boolean ok2, Ibz[][] inv, Ibz[] v2c)
        {
            BigInteger[][] A = big(m2a);
            BigInteger[] v = big(v2a);
            check(eq(big(v2b), new BigInteger[]{ A[0][0].multiply(v[0]).add(A[0][1].multiply(v[1])),
                A[1][0].multiply(v[0]).add(A[1][1].multiply(v[1])) }), "2x2 evaluation");
            check(eq(big(m2c), prod), "2x2 product");
            BigInteger det = A[0][0].multiply(A[1][1]).subtract(A[0][1].multiply(A[1][0]));
            check(n.v.equals(det) && ok1 == (det.signum() != 0) && (!ok1 || eq(big(m2d), new BigInteger[][]{
                { A[1][1], A[0][1].negate() }, { A[1][0].negate(), A[0][0] } })), "2x2 adjugate");
            check(ok2 == det.gcd(s.v).equals(BigInteger.ONE), "2x2 invertibility");
            if (ok2)
            {
                BigInteger[][] id = mul2(A, big(inv));
                check(id[0][0].mod(s.v).equals(BigInteger.ONE.mod(s.v)) && id[0][1].mod(s.v).signum() == 0
                    && id[1][0].mod(s.v).signum() == 0 && id[1][1].mod(s.v).equals(BigInteger.ONE.mod(s.v)),
                    "2x2 inverse");
            }
            check(eq(big(v2c), new BigInteger[]{ v[0].subtract(v2b[0].v), v[1].subtract(v2b[1].v) }),
                "2-vector difference");
        }

        private void checkNormalize2(BigInteger[][] before, Ibz[][] after, int ex)
        {
            BigInteger mod = BigInteger.ONE.shiftLeft(ex);
            boolean same = true, negated = true;
            for (int i = 0; i < 2; i++)
            {
                for (int j = 0; j < 2; j++)
                {
                    same &= after[i][j].v.equals(before[i][j]);
                    negated &= after[i][j].v.equals(mod.subtract(before[i][j]));
                }
            }
            check(same || negated, "2x2 normalisation");
        }

        private void checkGaussian(Ibz[] a, Ibz[] b, Ibz[] c, Ibz[] q, Ibz[] r, boolean balanced)
        {
            BigInteger[] pr = gmul(a[0].v, a[1].v, b[0].v, b[1].v);
            check(c[0].v.equals(pr[0]) && c[1].v.equals(pr[1]), "Gaussian product");
            if (balanced)
            {
                BigInteger[] qb = gmul(q[0].v, q[1].v, b[0].v, b[1].v);
                check(qb[0].add(r[0].v).equals(a[0].v) && qb[1].add(r[1].v).equals(a[1].v)
                    && gnorm(r[0].v, r[1].v).compareTo(gnorm(b[0].v, b[1].v)) < 0, "Gaussian division");
            }
        }

        private void checkGaussianGcd(Ibz[] a, Ibz[] b, Ibz[] g)
        {
            BigInteger ng = gnorm(g[0].v, g[1].v);
            check(gdivides(g, a) && gdivides(g, b) && ng.equals(ggcdNorm(a[0].v, a[1].v, b[0].v, b[1].v)),
                "Gaussian gcd");
        }

        private void checkDim4Vectors(Ibz[] v4a, Ibz[] v4b, Ibz s, Ibz u, Ibz n, Ibz[] add, Ibz[] sub, Ibz[] smul,
            boolean ok1, Ibz[] quot)
        {
            BigInteger[] va = big(v4a), vb = big(v4b);
            check(n.v.equals(gcd(va)), "4-vector content");
            boolean ok = true;
            for (int i = 0; i < 4; i++)
            {
                ok &= add[i].v.equals(va[i].add(vb[i])) && sub[i].v.equals(va[i].subtract(vb[i]))
                    && smul[i].v.equals(va[i].multiply(s.v));
            }
            check(ok, "4-vector arithmetic");
            check(ok1 && eq(scale(big(quot), u.v), va), "4-vector division by the content");
        }

        private void checkDim4Matrices(Ibz[] v4a, Ibz[][] m4a, Ibz s, Ibz[][] m4b, Ibz[] ev, Ibz[] evt, Ibz qf)
        {
            BigInteger[] v = big(v4a);
            BigInteger[][] M = big(m4a);
            boolean ok = true;
            BigInteger q = BigInteger.ZERO;
            for (int i = 0; i < 4; i++)
            {
                BigInteger r = BigInteger.ZERO, rt = BigInteger.ZERO;
                for (int j = 0; j < 4; j++)
                {
                    ok &= m4b[i][j].v.equals(M[i][j].multiply(s.v));
                    r = r.add(M[i][j].multiply(v[j]));
                    rt = rt.add(v[j].multiply(M[j][i]));
                }
                ok &= ev[i].v.equals(r) && evt[i].v.equals(rt);
                q = q.add(v[i].multiply(r));
            }
            check(ok && qf.v.equals(q), "4x4 arithmetic");
        }

        private void checkRoundedDiv(BigInteger a, BigInteger b, BigInteger q)
        {
            BigInteger r = a.subtract(q.multiply(b)).abs().shiftLeft(1);
            int c = r.compareTo(b.abs());
            check(c < 0 || (c == 0 && q.equals(a.divide(b))), "rounded division " + a + " / " + b);
        }

        private void checkCornacchia(BigInteger pr, boolean ok, BigInteger x, BigInteger y)
        {
            if (ok)
            {
                check(x.multiply(x).add(y.multiply(y)).equals(pr) && x.signum() >= 0 && x.compareTo(y) <= 0,
                    "Cornacchia " + pr);
            }
            // a sum of two squares exists for 1, 2 and the primes = 1 mod 4 (and for some composites, not checked)
            if (pr.compareTo(BigInteger.valueOf(2)) <= 0 || pr.isProbablePrime(80))
            {
                boolean expected = pr.compareTo(BigInteger.valueOf(2)) <= 0 || (pr.testBit(0) && !pr.testBit(1));
                check(ok == expected, "Cornacchia exists " + pr);
            }
        }

        private void checkShortBasis(BigInteger[][] in, BigInteger[][] out)
        {
            BigInteger d1 = in[0][0].multiply(in[1][1]).subtract(in[0][1].multiply(in[1][0]));
            BigInteger d2 = out[0][0].multiply(out[1][1]).subtract(out[0][1].multiply(out[1][0]));
            // the columns span the same lattice: in^-1 out = adj(in) out / det is integral
            BigInteger[][] adj = { { in[1][1], in[0][1].negate() }, { in[1][0].negate(), in[0][0] } };
            BigInteger[][] uu = mul2(adj, out);
            boolean same = d1.abs().equals(d2.abs());
            for (int i = 0; i < 2; i++)
            {
                for (int j = 0; j < 2; j++)
                {
                    same &= uu[i][j].mod(d1.abs()).signum() == 0;
                }
            }
            // the first column is a shortest vector and the second is within a factor 1 + 2^-40 of the second minimum
            BigInteger n1 = out[0][0].pow(2).add(out[1][0].pow(2));
            BigInteger n2 = out[0][1].pow(2).add(out[1][1].pow(2));
            BigInteger[] minima = gaussMinima(out[0][0], out[1][0], out[0][1], out[1][1]);
            check(same && n1.equals(minima[0]) && n1.compareTo(n2) <= 0
                && n2.subtract(minima[1]).compareTo(minima[1].shiftRight(40)) <= 0, "rank-2 reduction");
        }

        /** the squared minima of the lattice spanned by (u0, u1) and (v0, v1), by exact Lagrange-Gauss reduction */
        private static BigInteger[] gaussMinima(BigInteger u0, BigInteger u1, BigInteger v0, BigInteger v1)
        {
            if (gnorm(u0, u1).compareTo(gnorm(v0, v1)) > 0)
            {
                BigInteger t0 = u0, t1 = u1;
                u0 = v0;
                u1 = v1;
                v0 = t0;
                v1 = t1;
            }
            for (;;)
            {
                BigInteger q = roundDiv(u0.multiply(v0).add(u1.multiply(v1)), gnorm(u0, u1));
                v0 = v0.subtract(q.multiply(u0));
                v1 = v1.subtract(q.multiply(u1));
                if (gnorm(v0, v1).compareTo(gnorm(u0, u1)) >= 0)
                {
                    return new BigInteger[]{ gnorm(u0, u1), gnorm(v0, v1) };
                }
                BigInteger t0 = u0, t1 = u1;
                u0 = v0;
                u1 = v1;
                v0 = t0;
                v1 = t1;
            }
        }

        private void checkIdeal(Ibz n, QuatIdeal ia, QuatLattice la, QuatAlgElem gen, QuatIdeal ib, boolean in,
            QuatLattice lb)
        {
            BigInteger nn = n.v;
            check(ia.norm.v.equals(nn) && ib.norm.v.equals(nn) && ib.x.v.equals(ia.x.v) && ib.y.v.equals(ia.y.v),
                "ideal norm");
            // [O0 : I] = N^2, O0 has covolume 1/4 in the basis (1, i, j, ij): det(basis) / denom^4 = N^2 / 4
            BigInteger det = det4(big(la.basis)).abs().shiftLeft(2);
            check(det.equals(nn.pow(2).multiply(la.denom.v.pow(4))), "ideal lattice determinant");
            BigInteger[] nr = nrd(val(gen));
            check(in && nr[0].mod(nn.multiply(nr[1])).signum() == 0, "ideal generator");
            BigInteger detr = det4(big(lb.basis)).abs().shiftLeft(2);
            check(detr.equals(nn.pow(2).multiply(lb.denom.v.pow(4))), "reduced basis determinant");
            boolean ok = true;
            QuatAlgElem col = new QuatAlgElem();
            Ibz[] coords = Ibz.vec(4);
            for (int j = 0; j < 4; j++)
            {
                mp.copy(col.denom, lb.denom);
                for (int i = 0; i < 4; i++)
                {
                    mp.copy(col.coord[i], lb.basis[i][j]);
                }
                ok &= arith.latticeContains(coords, la, col);
            }
            check(ok, "reduced basis in the ideal");
        }

        private void checkEquivalent(QuatIdeal ia, QuatLattice la, QuatAlgElem gen, QuatIdeal eq, String what)
        {
            Ibz[] coords = Ibz.vec(4);
            BigInteger[] nr = nrd(val(gen));
            check(arith.latticeContains(coords, la, gen)
                && nr[0].equals(eq.norm.v.multiply(ia.norm.v).multiply(nr[1])), what + " norm");
        }

        private void checkProduct(QuatIdeal pa, QuatIdeal pb, QuatLattice la, Ibz[][] gram, QuatLattice lb,
            Ibz[][] ainv, Ibz radius, boolean ok2, QuatAlgElem sample, Ibz sampleNorm)
        {
            boolean sym = true;
            for (int i = 0; i < 4; i++)
            {
                for (int j = 0; j < 4; j++)
                {
                    sym &= gram[i][j].v.equals(gram[j][i].v);
                }
            }
            check(sym, "Gram matrix symmetry");
            BigInteger[][] tr = mul4(big(la.basis), big(ainv));
            check(eq4(big(lb.basis), tr) && det4(big(ainv)).abs().equals(BigInteger.ONE), "dual reduction transform");
            if (ok2)
            {
                BigInteger[] nr = nrd(val(sample));
                BigInteger nn = pa.norm.v.multiply(pb.norm.v);
                check(nr[0].equals(sampleNorm.v.multiply(nn).multiply(nr[1])) && sampleNorm.v.testBit(0)
                    && sampleNorm.v.compareTo(radius.v) <= 0, "ball sample");
            }
        }

        // ---- arithmetic for the checks ---------------------------------------------------------------------------

        /** {denom, c0, c1, c2, c3} */
        private static BigInteger[] val(QuatAlgElem x)
        {
            return new BigInteger[]{ x.denom.v, x.coord[0].v, x.coord[1].v, x.coord[2].v, x.coord[3].v };
        }

        private static boolean sameElem(BigInteger[] a, BigInteger[] b)
        {
            for (int i = 1; i < 5; i++)
            {
                if (!a[i].multiply(b[0]).equals(b[i].multiply(a[0])))
                {
                    return false;
                }
            }
            return true;
        }

        /** the numerators of a b in the basis (1, i, j, ij) with i^2 = -1, j^2 = -p */
        private BigInteger[] qmulNum(BigInteger[] a, BigInteger[] b)
        {
            BigInteger a0 = a[1], a1 = a[2], a2 = a[3], a3 = a[4];
            BigInteger b0 = b[1], b1 = b[2], b2 = b[3], b3 = b[4];
            BigInteger r0 = a0.multiply(b0).subtract(a1.multiply(b1))
                .subtract(p.multiply(a2.multiply(b2).add(a3.multiply(b3))));
            BigInteger r1 = a0.multiply(b1).add(a1.multiply(b0))
                .add(p.multiply(a2.multiply(b3).subtract(a3.multiply(b2))));
            BigInteger r2 = a0.multiply(b2).add(a2.multiply(b0)).subtract(a1.multiply(b3)).add(a3.multiply(b1));
            BigInteger r3 = a0.multiply(b3).add(a3.multiply(b0)).add(a1.multiply(b2)).subtract(a2.multiply(b1));
            return new BigInteger[]{ r0, r1, r2, r3 };
        }

        /** {numerator, denominator} of the reduced norm, unreduced */
        private BigInteger[] nrd(BigInteger[] a)
        {
            BigInteger num = a[1].pow(2).add(a[2].pow(2)).add(p.multiply(a[3].pow(2).add(a[4].pow(2))));
            return new BigInteger[]{ num, a[0].pow(2) };
        }

        /** coordinates in (1, i, (i + j)/2, (1 + ij)/2), or null when the element is not in O0 */
        private static BigInteger[] o0Coords(BigInteger[] a)
        {
            BigInteger[] y = new BigInteger[4];
            for (int i = 0; i < 4; i++)
            {
                BigInteger[] qr = a[i + 1].shiftLeft(1).divideAndRemainder(a[0]);
                if (qr[1].signum() != 0)
                {
                    return null;
                }
                y[i] = qr[0];
            }
            BigInteger c0 = y[0].subtract(y[3]), c1 = y[1].subtract(y[2]);
            if (c0.testBit(0) || c1.testBit(0))
            {
                return null;
            }
            return new BigInteger[]{ c0.shiftRight(1), c1.shiftRight(1), y[2], y[3] };
        }

        private static BigInteger gnorm(BigInteger x, BigInteger y)
        {
            return x.multiply(x).add(y.multiply(y));
        }

        private static BigInteger[] gmul(BigInteger a0, BigInteger a1, BigInteger b0, BigInteger b1)
        {
            return new BigInteger[]{ a0.multiply(b0).subtract(a1.multiply(b1)), a0.multiply(b1).add(a1.multiply(b0)) };
        }

        /** g | a in Z[i]: a conj(g) is divisible by N(g) */
        private static boolean gdivides(Ibz[] g, Ibz[] a)
        {
            BigInteger ng = gnorm(g[0].v, g[1].v);
            if (ng.signum() == 0)
            {
                return a[0].v.signum() == 0 && a[1].v.signum() == 0;
            }
            BigInteger[] r = gmul(a[0].v, a[1].v, g[0].v, g[1].v.negate());
            return r[0].mod(ng).signum() == 0 && r[1].mod(ng).signum() == 0;
        }

        /** the norm of a gcd of a and b in Z[i], by the Euclidean algorithm with rounded quotients */
        private static BigInteger ggcdNorm(BigInteger a0, BigInteger a1, BigInteger b0, BigInteger b1)
        {
            while (b0.signum() != 0 || b1.signum() != 0)
            {
                BigInteger nb = gnorm(b0, b1);
                BigInteger[] num = gmul(a0, a1, b0, b1.negate());
                BigInteger q0 = roundDiv(num[0], nb), q1 = roundDiv(num[1], nb);
                BigInteger[] qb = gmul(q0, q1, b0, b1);
                BigInteger r0 = a0.subtract(qb[0]), r1 = a1.subtract(qb[1]);
                a0 = b0;
                a1 = b1;
                b0 = r0;
                b1 = r1;
            }
            return gnorm(a0, a1);
        }

        /** floor(x / d + 1/2) for d > 0 */
        private static BigInteger roundDiv(BigInteger x, BigInteger d)
        {
            BigInteger[] qr = x.shiftLeft(1).add(d).divideAndRemainder(d.shiftLeft(1));
            return qr[1].signum() < 0 ? qr[0].subtract(BigInteger.ONE) : qr[0];
        }

        private static BigInteger gcd(BigInteger[] v)
        {
            BigInteger g = BigInteger.ZERO;
            for (int i = 0; i < v.length; i++)
            {
                g = g.gcd(v[i]);
            }
            return g;
        }

        private static boolean divides(BigInteger d, BigInteger[] v)
        {
            for (int i = 0; i < v.length; i++)
            {
                if (v[i].mod(d.abs()).signum() != 0)
                {
                    return false;
                }
            }
            return true;
        }

        private static BigInteger[] scale(BigInteger[] v, BigInteger s)
        {
            BigInteger[] r = new BigInteger[v.length];
            for (int i = 0; i < v.length; i++)
            {
                r[i] = v[i].multiply(s);
            }
            return r;
        }

        private static BigInteger[] big(Ibz[] v)
        {
            BigInteger[] r = new BigInteger[v.length];
            for (int i = 0; i < v.length; i++)
            {
                r[i] = v[i].v;
            }
            return r;
        }

        private static BigInteger[][] big(Ibz[][] m)
        {
            BigInteger[][] r = new BigInteger[m.length][];
            for (int i = 0; i < m.length; i++)
            {
                r[i] = big(m[i]);
            }
            return r;
        }

        private static boolean eq(BigInteger[] a, BigInteger[] b)
        {
            if (a == null || b == null || a.length != b.length)
            {
                return false;
            }
            for (int i = 0; i < a.length; i++)
            {
                if (!a[i].equals(b[i]))
                {
                    return false;
                }
            }
            return true;
        }

        private static boolean eq(BigInteger[][] a, BigInteger[][] b)
        {
            for (int i = 0; i < a.length; i++)
            {
                if (!eq(a[i], b[i]))
                {
                    return false;
                }
            }
            return true;
        }

        private static boolean eq4(BigInteger[][] a, BigInteger[][] b)
        {
            return eq(a, b);
        }

        private static BigInteger[][] mul2(BigInteger[][] a, BigInteger[][] b)
        {
            return mulN(a, b, 2);
        }

        private static BigInteger[][] mul4(BigInteger[][] a, BigInteger[][] b)
        {
            return mulN(a, b, 4);
        }

        private static BigInteger[][] mulN(BigInteger[][] a, BigInteger[][] b, int dim)
        {
            BigInteger[][] r = new BigInteger[dim][dim];
            for (int i = 0; i < dim; i++)
            {
                for (int j = 0; j < dim; j++)
                {
                    BigInteger acc = BigInteger.ZERO;
                    for (int l = 0; l < dim; l++)
                    {
                        acc = acc.add(a[i][l].multiply(b[l][j]));
                    }
                    r[i][j] = acc;
                }
            }
            return r;
        }

        /** the determinant of [[a, b], [c, d]] */
        private static BigInteger det2(BigInteger a, BigInteger b, BigInteger c, BigInteger d)
        {
            return a.multiply(d).subtract(b.multiply(c));
        }

        /** the determinant of a 4x4 matrix, by expansion along the first row */
        private static BigInteger det4(BigInteger[][] m)
        {
            BigInteger d = BigInteger.ZERO;
            for (int j = 0; j < 4; j++)
            {
                BigInteger[][] minor = new BigInteger[3][3];
                for (int r = 1; r < 4; r++)
                {
                    for (int cc = 0, mc = 0; cc < 4; cc++)
                    {
                        if (cc != j)
                        {
                            minor[r - 1][mc++] = m[r][cc];
                        }
                    }
                }
                BigInteger d3 = minor[0][0].multiply(det2(minor[1][1], minor[1][2], minor[2][1], minor[2][2]))
                    .subtract(minor[0][1].multiply(det2(minor[1][0], minor[1][2], minor[2][0], minor[2][2])))
                    .add(minor[0][2].multiply(det2(minor[1][0], minor[1][1], minor[2][0], minor[2][1])));
                BigInteger term = m[0][j].multiply(d3);
                d = (j & 1) == 0 ? d.add(term) : d.subtract(term);
            }
            return d;
        }
    }

    public static void main(String[] args)
    {
        runTest(new QuatTest());
    }
}
