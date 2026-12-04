package org.bouncycastle.pqc.crypto.sqisign;

import java.math.BigInteger;

import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.pqc.crypto.test.NISTSecureRandom;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.BigIntegers;
import org.bouncycastle.util.Strings;
import org.bouncycastle.util.encoders.Hex;
import org.bouncycastle.util.test.SimpleTest;

/**
 * Checks the integers with bounds ({@link Mp}, and {@link MpCt} for the constant-time functions of the lattice
 * reductions) against the C reference and against the properties their results must have.
 * <p>
 * The battery runs every function {@link Mp} and {@link MpCt} port over integers of random sizes and signs whose bounds
 * are looser than their sizes by random amounts: setting and narrowing bounds (and the most negative value of a bound
 * with its negation, which wraps), sums, differences and products (also with bounds at {@code IBZ_MAX_BITS}, where they
 * wrap), division, remainders and shifts, the predicates, gcd, extended gcd and modular inverses (with zero, equal,
 * opposite and dependent inputs), CRT, the inverse of a 2x2 matrix modulo 2^e, integer square roots, square roots
 * modulo primes of either residue mod 4 (Tonelli-Shanks drawing from the "def" stream), the verified square root of -1,
 * the probable-prime test (random values, primes, products, small values, Carmichael numbers, any repetition count),
 * the sampler on both streams (a negative lower end near its limit makes it draw again), the bounded products and sums,
 * the extraction of 64-bit windows, and the constant-time fixed point (shifts within and beyond their maximum, high
 * products, the Newton reciprocal, rounding shifts), these last on {@link MpCt}. The random inputs come from one
 * SHAKE256 stream; each result is a line with every integer as value/bound, the lines are hashed with SHAKE256, and the
 * digest must equal the one the C reference produces from the same battery (a program linking the v3 reference's
 * {@code mp} library, radix 64).
 * </p>
 * <p>
 * Independently of C the test checks the results' meaning: the division identity, Bezout identities, inverses, CRT, the
 * 2x2 inverse, square roots, the primality test against {@link BigInteger#isProbablePrime}, the sampler's range and
 * bound, the accuracy of the reciprocal.
 * </p>
 */
public class MpTest
    extends SimpleTest
{
    // SHAKE256 of the battery's lines as the C reference computes them, per parameter set
    private static final String[] C_DIGESTS = {
        "aea80e9d4730e134ee4ed36fe08f31570e5f47f1d9a429e8f93b3297cbf5cf81",
        "dbbe591f0a60677fbdb898cda12e18887396691be214522455d2d312213ba6eb",
        "5160fcf909b19ced8c8f4e8e5d7b05d6d67b3d01de2c6835dc06da0306ac8576"
    };

    private static final int[] SPECIAL = { 0, 1, 2, 3, 4, 5, 9, 25, 509, 511, 521, 561, 1105, 1729, 2465, 2821, 6601,
        8911, 1021, 1023, 1031, 2047, 3277, 4033, 4681, 8321, 15841, 29341, 42799, 49141, 52633, 65281, 74665, 80581,
        85489, 88357, 90751 };

    public String getName()
    {
        return "SQIsign Mp";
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
        private final Mp mp;
        private final MpCt ct;
        private final int max;
        private final SHAKEDigest rng = new SHAKEDigest(256);
        private final SHAKEDigest digest = new SHAKEDigest(256);
        private final StringBuffer lines;
        private final StringBuffer problems;
        private SQIsignPrng prng;
        private SQIsignPrng.Domain key;

        /** x as the constant-time integer cell the lattice reductions use. */
        private IbzCt c(Ibz x)
        {
            return IbzCt.from(x, ct.nlimbs);
        }

        Battery(SQIsignEngine e, StringBuffer lines, StringBuffer problems)
        {
            this.e = e;
            this.mp = e.mp;
            this.ct = new MpCt(e.ibzMaxBits);
            this.max = e.ibzMaxBits;
            this.lines = lines;
            this.problems = problems;
            byte[] tag = Strings.toByteArray("SQIsign v3 MP test vectors" + e.name);
            rng.update(tag, 0, tag.length);
        }

        // ---- output ----------------------------------------------------------------------------------------------

        private void out(String line)
        {
            byte[] b = Strings.toByteArray(line + "\n");
            digest.update(b, 0, b.length);
            if (lines != null)
            {
                lines.append(line).append('\n');
            }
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
        private int ru32Mod(int m)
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
            int nbits = ru32Mod(m + 1);
            rndMag(x, nbits);
            if ((ru32() & 1) != 0)
            {
                mp.neg(x, x);
            }
            int b = nbits + 1 + ru32Mod(70);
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

        private void nextPrime(Ibz p, Ibz x)
        {
            mp.copy(p, x);
            if (Mp.isEven(p))
            {
                mp.add(p, p, Mp.CONST_ONE);
            }
            while (!mp.probabPrime(p, 32, prng.def))
            {
                mp.add(p, p, Mp.CONST_TWO);
            }
        }

        private static int b(boolean x)
        {
            return x ? 1 : 0;
        }

        // ---- battery ---------------------------------------------------------------------------------------------

        void run()
        {
            Ibz a = new Ibz(), b = new Ibz(), c = new Ibz(), d = new Ibz(), r = new Ibz(), q = new Ibz();
            Ibz u = new Ibz(), v = new Ibz(), g = new Ibz();

            byte[] ent = rbytes(48);
            byte[] seed = new byte[48];
            new NISTSecureRandom(ent, null).nextBytes(seed);
            prng = new SQIsignPrng(seed);
            key = prng.domain(SQIsignPrng.KEYGEN);

            // ibz_set
            for (int i = 0; i < 200; i++)
            {
                int x = ru32();
                int bl = ru32Mod(33);
                mp.set(r, x, bl);
                out("set " + x + " " + bl + " " + r);
            }

            // bounds
            for (int i = 0; i < 300; i++)
            {
                rndIbz(a, max - 1);
                int nb = ru32Mod(max + 1);
                mp.copy(r, a);
                mp.setBound(r, nb);
                mp.copy(q, a);
                mp.setBoundCt(q, nb);
                out("bound " + a + " " + nb + " " + r + " " + q);
                if (nb >= a.bitlen)
                {
                    check(r.v.equals(a.v), "bound kept " + a + " " + nb);
                }
            }
            int[] bls = { 3, 64, 65, 128 };
            for (int i = 0; i < 4; i++)
            {
                mp.set(a, 1, 2);
                mp.mul2exp(a, a, bls[i] - 1);
                mp.neg(a, a);
                mp.setBound(a, bls[i]);
                mp.neg(r, a);
                mp.abs(q, a);
                mp.add(u, a, a);
                mp.mul(v, r, r);
                out("mostneg " + a + " " + r + " " + q + " " + u + " " + v + " " + Mp.bitsize(a) + " " + Mp.cmp(r, a));
            }

            // ring operations
            for (int i = 0; i < 400; i++)
            {
                int m = (i % 4 == 3) ? max - 1 : ru32Mod(700);
                rndIbz(a, m);
                rndIbz(b, m);
                mp.add(r, a, b);
                mp.sub(q, a, b);
                mp.mul(u, a, b);
                mp.neg(v, a);
                mp.abs(g, b);
                out("ring " + a + " " + b + " " + r + " " + q + " " + u + " " + v + " " + g);
                if (r.bitlen < max)
                {
                    check(r.v.equals(a.v.add(b.v)) && q.v.equals(a.v.subtract(b.v)), "sum " + a + " " + b);
                }
                if (u.bitlen < max)
                {
                    check(u.v.equals(a.v.multiply(b.v)), "product " + a + " " + b);
                }
            }
            for (int i = 0; i < 60; i++)
            {
                rndIbz(a, max - 1);
                rndIbz(b, max - 1);
                mp.setBound(a, max - ru32Mod(8));
                mp.setBound(b, max - ru32Mod(8));
                mp.add(r, a, b);
                mp.sub(q, a, b);
                mp.mul(u, a, b);
                int ex = ru32Mod(130);
                mp.mul2exp(v, a, ex);
                out("cap " + a + " " + b + " " + r + " " + q + " " + u + " " + ex + " " + v);
                BigInteger mod = BigIntegers.ONE.shiftLeft(max);
                check(r.v.subtract(a.v.add(b.v)).mod(mod).signum() == 0
                    && u.v.subtract(a.v.multiply(b.v)).mod(mod).signum() == 0, "wrap " + a + " " + b);
            }

            // division
            for (int i = 0; i < 400; i++)
            {
                int m = ru32Mod(900);
                rndIbz(a, m);
                rndIbz(b, ru32Mod(500) + 1);
                if (Mp.isZero(b))
                {
                    mp.set(b, (i & 1) != 0 ? 3 : -5, 4);
                }
                mp.div(q, r, a, b);
                mp.mod(u, a, b);
                int e1 = ru32Mod(400);
                mp.mod2exp(v, a, e1);
                mp.abs(c, a);
                int e2 = ru32Mod(300);
                mp.div2exp(d, c, e2);
                int e3 = ru32Mod(300);
                mp.mul2exp(g, a, e3);
                boolean div = mp.divides(a, b);
                out("div " + a + " " + b + " " + q + " " + r + " " + u + " " + e1 + " " + v + " " + e2 + " " + d + " "
                    + e3 + " " + g + " " + b(div));
                check(q.v.multiply(b.v).add(r.v).equals(a.v) && r.v.abs().compareTo(b.v.abs()) < 0,
                    "division " + a + " " + b);
                check(u.v.equals(a.v.mod(b.v.abs())), "mod " + a + " " + b);
                check(v.v.equals(a.v.mod(BigIntegers.ONE.shiftLeft(e1))), "mod2exp " + a + " " + e1);
                check(d.v.equals(c.v.shiftRight(e2)), "div2exp " + c + " " + e2);
                check(div == (u.v.signum() == 0), "divides " + a + " " + b);
            }

            // predicates
            for (int i = 0; i < 200; i++)
            {
                rndIbz(a, ru32Mod(300));
                rndIbz(b, ru32Mod(300));
                if (i % 5 == 0)
                {
                    mp.copy(b, a);
                }
                int y = ru32() >> 8;
                out("pred " + a + " " + b + " " + Mp.cmp(a, b) + " " + b(Mp.isZero(a)) + " " + b(Mp.isOne(a)) + " "
                    + b(Mp.isPositive(a)) + " " + b(Mp.isEven(a)) + " " + b(Mp.isOdd(a)) + " " + Mp.bitsize(a) + " "
                    + Mp.twoAdic(a) + " " + Mp.get(a) + " " + Mp.cmpInt32(a, y));
            }

            // gcd, xgcd, invmod, crt
            for (int i = 0; i < 300; i++)
            {
                int m = ru32Mod(600);
                rndIbz(a, m);
                rndIbz(b, (i % 3 == 0) ? ru32Mod(64) : m);
                switch (i % 10)
                {
                case 1:
                    mp.copy(b, a);
                    break;
                case 2:
                    mp.neg(b, a);
                    break;
                case 3:
                    mp.set(b, 0, 0);
                    break;
                case 4:
                    mp.set(a, 0, 0);
                    break;
                case 5:
                    mp.add(b, a, a);
                    break;
                case 6:
                    mp.mul(b, a, Mp.CONST_THREE);
                    break;
                default:
                    break;
                }
                mp.gcd(g, a, b);
                mp.xgcd(d, u, v, a, b);
                out("gcd " + a + " " + b + " " + g + " " + d + " " + u + " " + v);
                check(g.v.equals(a.v.gcd(b.v)) && d.v.equals(g.v), "gcd " + a + " " + b);
                if (a.v.signum() != 0 || b.v.signum() != 0)
                {
                    check(u.v.multiply(a.v).add(v.v.multiply(b.v)).equals(d.v), "bezout " + a + " " + b);
                }
            }
            for (int i = 0; i < 300; i++)
            {
                rndIbz(a, ru32Mod(500));
                rndPos(b, ru32Mod(400) + 2);
                if (i % 7 == 0)
                {
                    mp.mul(a, b, Mp.CONST_THREE);
                }
                boolean ok = mp.invmod(r, a, b);
                out("invmod " + a + " " + b + " " + b(ok) + " " + r);
                check(ok == a.v.gcd(b.v).equals(BigIntegers.ONE), "invmod exists " + a + " " + b);
                if (ok)
                {
                    check(r.v.equals(a.v.modInverse(b.v)), "invmod " + a + " " + b);
                }
            }
            for (int i = 0; i < 100; i++)
            {
                rndPos(c, ru32Mod(300) + 2);
                rndPos(d, ru32Mod(300) + 2);
                mp.gcd(g, c, d);
                if (!Mp.isOne(g))
                {
                    mp.add(d, d, Mp.CONST_ONE);
                }
                mp.gcd(g, c, d);
                if (!Mp.isOne(g))
                {
                    continue;
                }
                rndIbz(a, ru32Mod(300));
                rndIbz(b, ru32Mod(300));
                mp.crt(r, a, b, c, d);
                out("crt " + a + " " + b + " " + c + " " + d + " " + r);
                check(r.v.subtract(a.v).mod(c.v).signum() == 0 && r.v.subtract(b.v).mod(d.v).signum() == 0
                    && r.v.signum() >= 0 && r.v.compareTo(c.v.multiply(d.v)) < 0, "crt " + a + " " + b);
            }

            // 2x2 inverse modulo 2^e, square roots, Jacobi symbols
            for (int i = 0; i < 200; i++)
            {
                rndIbz(a, 260);
                rndIbz(b, 260);
                rndIbz(c, 260);
                rndIbz(d, 260);
                int ex = ru32Mod(260);
                mp.copy(r, a);
                mp.copy(q, b);
                mp.copy(u, c);
                mp.copy(v, d);
                boolean ok = mp.invmat(r, q, u, v, ex);
                out("invmat " + a + " " + b + " " + c + " " + d + " " + ex + " " + b(ok) + " " + r + " " + q + " " + u
                    + " " + v);
                if (ok)
                {
                    BigInteger m2e = BigIntegers.ONE.shiftLeft(ex);
                    BigInteger i00 = a.v.multiply(r.v).add(b.v.multiply(u.v)).mod(m2e);
                    BigInteger i01 = a.v.multiply(q.v).add(b.v.multiply(v.v)).mod(m2e);
                    BigInteger i10 = c.v.multiply(r.v).add(d.v.multiply(u.v)).mod(m2e);
                    BigInteger i11 = c.v.multiply(q.v).add(d.v.multiply(v.v)).mod(m2e);
                    check(i00.equals(BigIntegers.ONE.mod(m2e)) && i01.signum() == 0 && i10.signum() == 0
                        && i11.equals(BigIntegers.ONE.mod(m2e)), "invmat " + ex);
                }
            }
            for (int i = 0; i < 200; i++)
            {
                rndIbz(a, ru32Mod(1000));
                mp.abs(a, a);
                mp.sqrtFloor(r, a);
                out("sqrtfloor " + a + " " + r);
                check(r.v.multiply(r.v).compareTo(a.v) <= 0
                    && r.v.add(BigIntegers.ONE).multiply(r.v.add(BigIntegers.ONE)).compareTo(a.v) > 0,
                    "sqrt floor " + a);
            }

            Ibz[] primes = new Ibz[12];
            int np = 0;
            primes[np++] = e.quatP.dup();
            primes[np++] = e.secDegreeIbz.dup();
            for (int i = 0; i < 10; i++)
            {
                rndPos(a, 8 + ru32Mod(500));
                primes[np] = new Ibz();
                nextPrime(primes[np], a);
                out("prime " + a + " " + primes[np]);
                check(primes[np].v.isProbablePrime(64), "next prime " + a);
                np++;
            }
            for (int i = 0; i < np; i++)
            {
                Ibz pp = primes[i];
                for (int j = 0; j < 12; j++)
                {
                    rndIbz(a, Mp.bitsize(pp) + 8);
                    mp.mod(a, a, pp);
                    if (j == 0)
                    {
                        mp.set(a, 0, 0);
                    }
                    int lg = Mp.legendre(a, pp);
                    mp.set(r, 0, 0);
                    boolean ok = mp.sqrtModP(r, a, pp, prng.def);
                    out("sqrtmodp " + pp + " " + a + " " + lg + " " + b(ok) + " " + r);
                    if (ok)
                    {
                        check(r.v.multiply(r.v).subtract(a.v).mod(pp.v).signum() == 0, "sqrt mod p " + a);
                    }
                    if (a.v.signum() != 0)
                    {
                        boolean square = a.v.modPow(pp.v.subtract(BigIntegers.ONE).shiftRight(1), pp.v)
                            .equals(BigIntegers.ONE);
                        check(lg == (square ? 1 : -1) && ok == square, "legendre " + a + " " + pp);
                    }
                }
                if ((Mp.get(pp) & 3) == 1)
                {
                    mp.set(r, 0, 0);
                    boolean ok = Mp.sqrtM1ModVerified(r, pp);
                    out("sqrtm1 " + pp + " " + b(ok) + " " + r);
                }
            }
            for (int i = 0; i < 40; i++)
            {
                rndPos(a, 8 + ru32Mod(300));
                mp.mul2exp(a, a, 2);
                mp.add(a, a, Mp.CONST_ONE);
                mp.set(r, 0, 0);
                boolean ok = Mp.sqrtM1ModVerified(r, a);
                out("sqrtm1 " + a + " " + b(ok) + " " + r);
                if (ok)
                {
                    check(r.v.multiply(r.v).add(BigIntegers.ONE).mod(a.v).signum() == 0, "sqrt -1 " + a);
                }
            }

            // primality
            for (int i = 0; i < 300; i++)
            {
                rndPos(a, 2 + ru32Mod(700));
                if ((i % 4) == 1)
                {
                    mp.copy(a, primes[ru32Mod(np)]);
                }
                if ((i % 4) == 2)
                {
                    int i1 = ru32Mod(np);
                    int i2 = ru32Mod(np);
                    mp.mul(a, primes[i1], primes[i2]);
                }
                if ((i % 8) == 3)
                {
                    mp.set(a, ru32Mod(2100), 13);
                }
                int reps = ru32Mod(140);
                if (reps == 0)
                {
                    reps = 1;
                }
                boolean pr = mp.probabPrime(a, reps, prng.def);
                out("prime? " + a + " " + reps + " " + b(pr));
                check(pr == a.v.isProbablePrime(80), "primality " + a);
            }
            for (int i = 0; i < SPECIAL.length; i++)
            {
                mp.set(a, SPECIAL[i], 32);
                boolean pr = mp.probabPrime(a, 64, prng.def);
                out("prime? " + a + " 64 " + b(pr));
                check(pr == a.v.isProbablePrime(80), "primality " + a);
            }

            // sampling
            for (int i = 0; i < 300; i++)
            {
                rndIbz(b, ru32Mod(600));
                mp.abs(b, b);
                switch (i % 4)
                {
                case 0:
                    rndIbz(a, Mp.bitsize(b));
                    mp.abs(a, a);
                    if (Mp.cmp(a, b) > 0)
                    {
                        mp.swap(a, b);
                    }
                    break;
                case 1:
                    mp.copy(a, b);
                    break;
                case 2:
                    mp.set(a, ru32Mod(3), 3);
                    if (Mp.cmp(a, b) > 0)
                    {
                        mp.copy(b, a);
                    }
                    break;
                default:
                    mp.set(a, -1, 2);
                    mp.mul2exp(a, a, b.bitlen + 60 + ru32Mod(3));
                    break;
                }
                SQIsignPrng.Domain dom = (i & 1) != 0 ? key : prng.def;
                mp.randInterval(r, a, b, dom);
                out("rand " + (i & 1) + " " + a + " " + b + " " + r);
                // with a far below -2^bitlen(b) the result, truncated to b's bound as in C, leaves [a, b]
                check(r.bitlen == b.bitlen && (i % 4 == 3 || (Mp.cmp(a, r) <= 0 && Mp.cmp(r, b) <= 0)),
                    "sample " + a + " " + b);
            }
            for (int i = 0; i < 100; i++)
            {
                int m = ru32Mod(1000) + 1;
                mp.randIntervalMinmM(r, m, key);
                out("randm " + m + " " + r);
                check(r.v.abs().compareTo(BigInteger.valueOf(m)) <= 0 && r.bitlen == 32, "sample m " + m);
            }

            // bounded products and sums, windows
            for (int i = 0; i < 300; i++)
            {
                rndIbz(a, ru32Mod(900));
                rndIbz(b, ru32Mod(900));
                int k = ru32();
                k >>= ru32Mod(31);
                int bound = 1 + ru32Mod(1000);
                IbzCt cr = ct.newIbz(), cq = ct.newIbz();
                ct.mulByIntAndSetBound(cr, c(a), k, bound);
                cr.copyTo(r);
                ct.addAndSetBound(cq, c(a), c(b), bound);
                cq.copyTo(q);
                int off = ru32Mod(1100) - 100;
                out("bounded " + a + " " + b + " " + k + " " + bound + " " + r + " " + q + " " + off + " "
                    + Long.toHexString(MpCt.extractU64(c(a), off)) + " "
                    + Long.toHexString(MpCt.extractI64(c(a), off)));
            }

            // constant-time fixed point
            for (int i = 0; i < 300; i++)
            {
                rndIbz(a, ru32Mod(800));
                rndIbz(b, ru32Mod(800));
                int maxs = ru32Mod(900);
                int sh = ru32Mod(2 * maxs + 1) - maxs;
                if (i % 10 == 0)
                {
                    sh = sh * 3;
                }
                int outb = 1 + ru32Mod(900);
                IbzCt cr = ct.newIbz(), cq = ct.newIbz(), cu = ct.newIbz(), cv = ct.newIbz();
                ct.ctShift(cr, c(a), sh, maxs, outb);
                cr.copyTo(r);
                int shl = sh < 0 ? -sh : sh;
                ct.ctShl(cq, c(a), shl, maxs, outb);
                cq.copyTo(q);
                int P = ru32Mod(900);
                int outp = 1 + ru32Mod(64 * (Mp.limbWidth(a.bitlen) / 64 + Mp.limbWidth(b.bitlen) / 64 + 1));
                if (Mp.limbWidth(outp) > max)
                {
                    outp = max;
                }
                ct.ctHighmulP(cu, c(a), c(b), P, outp);
                cu.copyTo(u);
                ct.ctHighmulS(cv, c(a), c(b), sh, maxs, outp);
                cv.copyTo(v);
                out("ct " + a + " " + b + " " + maxs + " " + sh + " " + outb + " " + r + " " + q + " " + P + " " + outp
                    + " " + u + " " + v + " " + b(MpCt.ctLtMask(c(a), c(b)) != 0));
                if (shl <= maxs)
                {
                    BigInteger exp = sh >= 0 ? a.v.shiftLeft(sh) : a.v.shiftRight(-sh);
                    check(r.v.subtract(exp).mod(BigIntegers.ONE.shiftLeft(outb)).signum() == 0,
                        "ct shift " + a + " " + sh);
                }
            }
            for (int i = 0; i < 100; i++)
            {
                rndPos(a, 1 + ru32Mod(900));
                int P = 64 + ru32Mod(900);
                int rounds = 1 + ru32Mod(6);
                IbzCt cr = ct.newIbz();
                int sh = ct.ctFpRecip(cr, c(a), P, rounds);
                cr.copyTo(r);
                out("recip " + a + " " + P + " " + rounds + " " + sh + " " + r);
                if (rounds >= 5)
                {
                    BigInteger exact = BigIntegers.ONE.shiftLeft(P + sh).divide(a.v);
                    check(r.v.subtract(exact).abs().compareTo(BigInteger.valueOf(16)) <= 0, "recip " + a + " " + P);
                }
            }
            for (int i = 0; i < 200; i++)
            {
                rndIbz(a, ru32Mod(1200));
                int P = 64 * ru32Mod(10);
                int outb = 64 * (1 + ru32Mod(10));
                IbzCt cr = ct.newIbz();
                ct.ctRoundShiftLimb(cr, c(a), P, outb);
                cr.copyTo(r);
                out("round " + a + " " + P + " " + outb + " " + r);
            }
        }
    }

    public static void main(String[] args)
    {
        runTest(new MpTest());
    }
}
