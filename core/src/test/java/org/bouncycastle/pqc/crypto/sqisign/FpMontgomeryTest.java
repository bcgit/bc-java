package org.bouncycastle.pqc.crypto.sqisign;

import java.math.BigInteger;
import java.util.Random;

import org.bouncycastle.util.Properties;
import org.bouncycastle.util.test.SimpleTest;

/**
 * Checks the GF(p) layer of {@link Fp2Field} against BigInteger for each prime: the generated kernels behind
 * multiplication, squaring, addition and subtraction, and every operation at the edge of the Montgomery form.
 * <p>
 * Inputs are representatives v in [0, 2p) written straight into the limbs, random ones (a quarter of them built limb
 * by limb from 0, 1, 2^r - 2 and 2^r - 1, so the carries hit their extremes) and the edge values 0, 1, 2, p - 2,
 * p - 1, p, p + 1, 2p - 2, 2p - 1, R mod p, R mod p + p, and the largest values below 2^(r (nl - 1)) and below 2p
 * whose low limbs are all 2^r - 1. Every v in [0, 2p) represents the element v / R mod p, so this covers more than
 * the operations can be handed. For each result the test checks the element against BigInteger, that the value is
 * below 2p with every low limb in [0, 2^r), and that the operation wrote limbs 0 to nl - 1 and nothing above: output
 * cells start out filled with 0x5A5A5A5A, which is no valid limb, and input cells carry another pattern above nl,
 * which must neither be read nor change. Outputs are also checked when they are the same cell as an input.
 * </p>
 * <p>
 * The operations that read the element rather than the representative - zero, equality, the order, the encoding, the
 * inversion and the square tests - must give the same answer for the two representatives v and v + p of an element.
 * By default 10000 groups of inputs run per prime, and one million with {@code -Dtest.full=true}; the inversion and
 * the exponentiations run on one group in 16, and one in 256 under {@code test.full}.
 * </p>
 */
public class FpMontgomeryTest
    extends SimpleTest
{
    private static final BigInteger ZERO = BigInteger.valueOf(0);
    private static final BigInteger ONE = BigInteger.valueOf(1);
    private static final int OUT_FILL = 0x5A5A5A5A;
    private static final int IN_FILL = 0x3C3C3C3C;

    public String getName()
    {
        return "FpMontgomery";
    }

    public void performTest()
    {
        boolean full = Properties.isOverrideSet("test.full");
        SQIsignEngine[] engines = SQIsignEngineTest.engines();
        for (int s = 0; s < engines.length; s++)
        {
            new Prime(engines[s]).run(full ? 1000000 : 10000, full ? 256 : 16);
        }
    }

    private final class Prime
    {
        private final SQIsignEngine e;
        private final Fp2Field gf;
        private final BigInteger p;
        private final BigInteger twoP;
        private final BigInteger rInv;
        private final BigInteger rModP;
        private final int r;
        private final int nl;
        private final BigInteger[] edges;
        private final Random rnd;

        Prime(SQIsignEngine e)
        {
            this.e = e;
            this.gf = e.gf;
            this.p = e.p;
            this.twoP = p.shiftLeft(1);
            this.r = e.f == 500 ? 29 : 28;
            this.nl = e.f == 324 ? 12 : (e.f == 500 ? 18 : 24);
            BigInteger R = ONE.shiftLeft(r * nl);
            this.rInv = R.modInverse(p);
            this.rModP = R.mod(p);
            BigInteger low = ONE.shiftLeft(r * (nl - 1));
            BigInteger lowOnes = low.subtract(ONE);
            // the largest t 2^(r (nl - 1)) + 2^(r (nl - 1)) - 1 below 2p
            BigInteger topOnes = twoP.subtract(ONE).subtract(lowOnes).divide(low).multiply(low).add(lowOnes);
            this.edges = new BigInteger[]{ ZERO, ONE, BigInteger.valueOf(2), p.subtract(BigInteger.valueOf(2)),
                p.subtract(ONE), p, p.add(ONE), twoP.subtract(BigInteger.valueOf(2)), twoP.subtract(ONE), rModP,
                rModP.add(p), lowOnes, topOnes };
            isTrue(e.name + ": edge values below 2p", topOnes.compareTo(twoP) < 0 && topOnes.add(low).compareTo(twoP) >= 0);
            this.rnd = new Random(0x46504D4F4E54L + e.f);
        }

        // ---- the representation, independently of Fp2Field ----------------------------------------------------

        /** A cell holding the representative v in [0, 2p), with {@code fill} in the limbs from nl on. */
        Fp cell(BigInteger v, int fill)
        {
            // v as little-endian bytes, with room for a five-byte window at every limb
            byte[] be = v.toByteArray();
            byte[] b = new byte[(r * nl + 7) / 8 + 8];
            for (int i = 0; i < be.length && i < b.length; i++)
            {
                b[i] = be[be.length - 1 - i];
            }
            Fp x = new Fp();
            for (int i = 0; i < nl; i++)
            {
                int bit = r * i, k = bit >>> 3;
                long w = (b[k] & 0xFFL) | (b[k + 1] & 0xFFL) << 8 | (b[k + 2] & 0xFFL) << 16 | (b[k + 3] & 0xFFL) << 24
                    | (b[k + 4] & 0xFFL) << 32;
                w >>>= bit & 7;
                x.v[i] = (int)(i < nl - 1 ? w & ((1L << r) - 1) : w);
            }
            for (int i = nl; i < Fp.LIMBS; i++)
            {
                x.v[i] = fill;
            }
            return x;
        }

        Fp dup(Fp x)
        {
            Fp y = new Fp();
            System.arraycopy(x.v, 0, y.v, 0, Fp.LIMBS);
            return y;
        }

        Fp outCell()
        {
            Fp x = new Fp();
            for (int i = 0; i < Fp.LIMBS; i++)
            {
                x.v[i] = OUT_FILL;
            }
            return x;
        }

        /** The value of the limbs 0 to nl - 1, as written (the low limbs taken as r bits, the top limb whole). */
        BigInteger value(Fp x)
        {
            byte[] be = new byte[(r * nl + 32 + 7) / 8 + 1];
            long acc = 0;
            int bits = 0, k = be.length - 1;
            for (int i = 0; i < nl; i++)
            {
                long limb = i < nl - 1 ? x.v[i] & ((1L << r) - 1) : x.v[i] & 0xFFFFFFFFL;
                acc |= limb << bits;
                bits += i < nl - 1 ? r : 32;
                while (bits >= 8)
                {
                    be[k--] = (byte)acc;
                    acc >>>= 8;
                    bits -= 8;
                }
            }
            be[k] = (byte)acc;
            return new BigInteger(1, be);
        }

        BigInteger element(BigInteger v)
        {
            return v.multiply(rInv).mod(p);
        }

        /** The representative of x R mod p in [0, p). */
        BigInteger mont(BigInteger x)
        {
            return x.mod(p).multiply(rModP).mod(p);
        }

        /** Checks the result cell: the element, the form, and the limbs above nl still holding {@code fill}. */
        void result(String what, Fp z, BigInteger expected, int fill)
        {
            for (int i = 0; i < nl - 1; i++)
            {
                if (z.v[i] < 0 || z.v[i] >= (1 << r))
                {
                    fail(e.name + " " + what + ": limb " + i + " is 0x" + Integer.toHexString(z.v[i]));
                }
            }
            if (z.v[nl - 1] < 0)
            {
                fail(e.name + " " + what + ": negative top limb");
            }
            for (int i = nl; i < Fp.LIMBS; i++)
            {
                if (z.v[i] != fill)
                {
                    fail(e.name + " " + what + ": limb " + i + " above the representation was written");
                }
            }
            BigInteger v = value(z);
            if (v.compareTo(twoP) >= 0)
            {
                fail(e.name + " " + what + ": result 0x" + v.toString(16) + " is not below 2p");
            }
            if (!element(v).equals(expected.mod(p)))
            {
                fail(e.name + " " + what + ": element 0x" + element(v).toString(16) + ", expected 0x"
                    + expected.mod(p).toString(16));
            }
        }

        /** A random representative: uniform in [0, 2p), or, one time in four, built limb by limb from extremes. */
        BigInteger randomRep()
        {
            if ((rnd.nextInt() & 3) != 0)
            {
                return new BigInteger(p.bitLength() + 9, rnd).mod(twoP);
            }
            int mask = (1 << r) - 1;
            int topMax = twoP.subtract(ONE).shiftRight(r * (nl - 1)).intValue();
            while (true)
            {
                BigInteger v = ZERO;
                int top;
                switch (rnd.nextInt(4))
                {
                case 0:
                    top = 0;
                    break;
                case 1:
                    top = topMax;
                    break;
                case 2:
                    top = topMax - 1;
                    break;
                default:
                    top = rnd.nextInt(topMax + 1);
                    break;
                }
                v = BigInteger.valueOf(top);
                for (int i = nl - 2; i >= 0; i--)
                {
                    int limb;
                    switch (rnd.nextInt(5))
                    {
                    case 0:
                        limb = 0;
                        break;
                    case 1:
                        limb = 1;
                        break;
                    case 2:
                        limb = mask - 1;
                        break;
                    case 3:
                        limb = mask;
                        break;
                    default:
                        limb = rnd.nextInt() & mask;
                        break;
                    }
                    v = v.shiftLeft(r).add(BigInteger.valueOf(limb));
                }
                if (v.compareTo(twoP) < 0)
                {
                    return v;
                }
            }
        }

        // ---- the checks --------------------------------------------------------------------------------------------

        void run(int groups, int slowEvery)
        {
            int ne = edges.length;
            for (int i = 0; i < ne; i++)
            {
                for (int j = 0; j < ne; j++)
                {
                    group(edges[i], edges[j], "edges " + i + "," + j, true);
                }
            }
            for (int g = 0; g < groups; g++)
            {
                group(randomRep(), randomRep(), "group " + g, g % slowEvery == 0);
            }
            smallEdges();
            decodeEdges();
        }

        void group(BigInteger va, BigInteger vb, String where, boolean slow)
        {
            BigInteger xa = element(va), xb = element(vb);
            String at = " (" + where + ", a 0x" + va.toString(16) + ", b 0x" + vb.toString(16) + ")";

            // multiplication and squaring, also into the input cells
            Fp a = cell(va, IN_FILL), b = cell(vb, IN_FILL), z = outCell();
            Fp a0 = dup(a), b0 = dup(b);
            gf.fpMul(z, a, b);
            result("mul" + at, z, xa.multiply(xb), OUT_FILL);
            z = dup(a0);
            gf.fpMul(z, z, b);
            result("mul z = a" + at, z, xa.multiply(xb), IN_FILL);
            z = dup(b0);
            gf.fpMul(z, a, z);
            result("mul z = b" + at, z, xa.multiply(xb), IN_FILL);
            z = dup(a0);
            gf.fpMul(z, z, z);
            result("mul z = a = b" + at, z, xa.multiply(xa), IN_FILL);
            z = outCell();
            gf.fpSqr(z, a);
            result("sqr" + at, z, xa.multiply(xa), OUT_FILL);
            z = dup(a0);
            gf.fpSqr(z, z);
            result("sqr z = a" + at, z, xa.multiply(xa), IN_FILL);

            // addition, subtraction, negation and halving
            z = outCell();
            gf.fpAdd(z, a, b);
            result("add" + at, z, xa.add(xb), OUT_FILL);
            z = dup(a0);
            gf.fpAdd(z, z, b);
            result("add z = a" + at, z, xa.add(xb), IN_FILL);
            z = dup(b0);
            gf.fpAdd(z, a, z);
            result("add z = b" + at, z, xa.add(xb), IN_FILL);
            z = dup(a0);
            gf.fpAdd(z, z, z);
            result("add z = a = b" + at, z, xa.add(xa), IN_FILL);
            z = outCell();
            gf.fpSub(z, a, b);
            result("sub" + at, z, xa.subtract(xb), OUT_FILL);
            z = dup(a0);
            gf.fpSub(z, z, b);
            result("sub z = a" + at, z, xa.subtract(xb), IN_FILL);
            z = dup(b0);
            gf.fpSub(z, a, z);
            result("sub z = b" + at, z, xa.subtract(xb), IN_FILL);
            z = dup(a0);
            gf.fpSub(z, z, z);
            result("sub z = a = b" + at, z, ZERO, IN_FILL);
            z = outCell();
            gf.fpNeg(z, a);
            result("neg" + at, z, xa.negate(), OUT_FILL);
            z = dup(a0);
            gf.fpNeg(z, z);
            result("neg z = a" + at, z, xa.negate(), IN_FILL);
            BigInteger half = p.add(ONE).shiftRight(1);
            z = outCell();
            gf.fpHalf(z, a);
            result("half" + at, z, xa.multiply(half), OUT_FILL);
            z = dup(a0);
            gf.fpHalf(z, z);
            result("half z = a" + at, z, xa.multiply(half), IN_FILL);

            // small integers
            int val = vb.intValue();
            BigInteger valU = BigInteger.valueOf(val & 0xFFFFFFFFL);
            z = outCell();
            gf.fpMulSmall(z, a, val);
            result("mul_small" + at, z, xa.multiply(valU), OUT_FILL);
            z = dup(a0);
            gf.fpMulSmall(z, z, val);
            result("mul_small z = a" + at, z, xa.multiply(valU), IN_FILL);
            z = outCell();
            gf.fpSetSmall(z, val);
            result("set_small" + at, z, valU, OUT_FILL);
            z = outCell();
            gf.fpSetOne(z);
            result("set_one", z, ONE, OUT_FILL);
            z = outCell();
            gf.fpSetZero(z);
            result("set_zero", z, ZERO, OUT_FILL);

            // copies and selections are exact on the limbs
            z = outCell();
            gf.fpCopy(z, a);
            isTrue(e.name + " copy" + at, value(z).equals(va) && z.v[Fp.LIMBS - 1] == (nl < Fp.LIMBS ? OUT_FILL : a.v[nl - 1]));
            z = outCell();
            gf.fpSelect(z, a, b, 0);
            isTrue(e.name + " select 0" + at, value(z).equals(va));
            z = outCell();
            gf.fpSelect(z, a, b, 0xFFFFFFFF);
            isTrue(e.name + " select -1" + at, value(z).equals(vb));
            Fp c = dup(a0), d = dup(b0);
            gf.fpCswap(c, d, 2);
            isTrue(e.name + " cswap 2" + at, value(c).equals(va) && value(d).equals(vb));
            gf.fpCswap(c, d, 3);
            isTrue(e.name + " cswap 3" + at, value(c).equals(vb) && value(d).equals(va));

            // what reads the element: the same for v and v + p
            BigInteger[] repsA = reps(xa), repsB = reps(xb);
            int zeroA = xa.signum() == 0 ? -1 : 0, eqAB = xa.equals(xb) ? -1 : 0;
            isTrue(e.name + " is_zero" + at, gf.fpIsZero(a) == zeroA);
            isTrue(e.name + " is_equal" + at, gf.fpIsEqual(a, b) == eqAB && gf.fpIsEqual(a, a) == -1);
            byte[] expectedEnc = le(xa);
            for (int i = 0; i < 2; i++)
            {
                Fp ai = cell(repsA[i], IN_FILL);
                isTrue(e.name + " is_zero rep " + i + at, gf.fpIsZero(ai) == zeroA);
                for (int j = 0; j < 2; j++)
                {
                    isTrue(e.name + " is_equal reps " + i + "," + j + at,
                        gf.fpIsEqual(ai, cell(repsB[j], IN_FILL)) == eqAB);
                }
                byte[] enc = new byte[gf.encodedBytes];
                gf.fpEncode(enc, 0, ai);
                isTrue(e.name + " encode rep " + i + at, org.bouncycastle.util.Arrays.areEqual(enc, expectedEnc));
                z = outCell();
                isTrue(e.name + " decode mask" + at, gf.fpDecode(z, enc, 0) == -1);
                result("decode rep " + i + at, z, xa, OUT_FILL);
            }
            byte[] enc = new byte[gf.encodedBytes];
            gf.fpEncode(enc, 0, a);
            isTrue(e.name + " encode" + at, org.bouncycastle.util.Arrays.areEqual(enc, expectedEnc));
            lessThan(xa, xb, element(vb.add(va).mod(twoP)), at);

            if (slow)
            {
                slow(xa, repsA, at);
            }
            isTrue(e.name + " inputs unchanged" + at, org.bouncycastle.util.Arrays.areEqual(a.v, a0.v)
                && org.bouncycastle.util.Arrays.areEqual(b.v, b0.v));
        }

        /** fp_mul_small and fp_set_small on the edge values with the extreme unsigned 32-bit factors. */
        void smallEdges()
        {
            int[] vals = { 0, 1, 2, 3, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFE, 0xFFFFFFFF };
            for (int i = 0; i < edges.length; i++)
            {
                for (int j = 0; j < vals.length; j++)
                {
                    BigInteger x = element(edges[i]), valU = BigInteger.valueOf(vals[j] & 0xFFFFFFFFL);
                    String at = " (edge " + i + ", val 0x" + Integer.toHexString(vals[j]) + ")";
                    Fp z = outCell();
                    gf.fpMulSmall(z, cell(edges[i], IN_FILL), vals[j]);
                    result("mul_small" + at, z, x.multiply(valU), OUT_FILL);
                    z = outCell();
                    gf.fpSetSmall(z, vals[j]);
                    result("set_small" + at, z, valU, OUT_FILL);
                }
            }
        }

        /** The two representatives x R mod p and x R mod p + p of the element x. */
        BigInteger[] reps(BigInteger x)
        {
            BigInteger v = mont(x);
            return new BigInteger[]{ v, v.add(p) };
        }

        byte[] le(BigInteger x)
        {
            byte[] out = new byte[gf.encodedBytes];
            for (int i = 0; i < out.length; i++)
            {
                out[i] = (byte)x.shiftRight(8 * i).intValue();
            }
            return out;
        }

        /**
         * fp2_less_than on (re, im) pairs built from the elements x, y and w, with a random choice of representative
         * for each of the four components.
         */
        void lessThan(BigInteger x, BigInteger y, BigInteger w, String at)
        {
            BigInteger[] el = { x, y, w };
            Fp[][] rc = new Fp[3][2];
            for (int i = 0; i < 3; i++)
            {
                BigInteger[] rs = reps(el[i]);
                rc[i][0] = cell(rs[0], IN_FILL);
                rc[i][1] = cell(rs[1], IN_FILL);
            }
            int[][] pairs = { { 0, 1 }, { 1, 0 }, { 0, 2 }, { 2, 0 }, { 0, 0 } };
            for (int k = 0; k < pairs.length; k++)
            {
                for (int m = 0; m < pairs.length; m++)
                {
                    int re1 = pairs[k][0], im1 = pairs[k][1], re2 = pairs[m][0], im2 = pairs[m][1];
                    int cmp = el[im1].compareTo(el[im2]) != 0 ? el[im1].compareTo(el[im2]) : el[re1].compareTo(el[re2]);
                    int expected = cmp < 0 ? -1 : 0;
                    int sel = rnd.nextInt(16);
                    Fp2 a = new Fp2(rc[re1][sel & 1], rc[im1][(sel >> 1) & 1]);
                    Fp2 b = new Fp2(rc[re2][(sel >> 2) & 1], rc[im2][(sel >> 3) & 1]);
                    isTrue(e.name + " less_than " + k + "," + m + " reps " + sel + at, gf.fp2LessThan(a, b) == expected);
                }
            }
        }

        /** The inversion and the exponentiations, on both representatives. */
        void slow(BigInteger x, BigInteger[] repsX, String at)
        {
            BigInteger pm1h = p.subtract(ONE).shiftRight(1);
            boolean square = x.signum() == 0 || x.modPow(pm1h, p).equals(ONE);
            BigInteger inv = x.signum() == 0 ? ZERO : x.modInverse(p);
            BigInteger e34 = x.modPow(p.subtract(BigInteger.valueOf(3)).shiftRight(2), p);
            Fp[] inverses = new Fp[2];
            for (int i = 0; i < 2; i++)
            {
                Fp z = cell(repsX[i], IN_FILL);
                gf.fpInv(z);
                result("inv rep " + i + at, z, inv, IN_FILL);
                inverses[i] = z;
                isTrue(e.name + " is_square rep " + i + at, gf.fpIsSquare(cell(repsX[i], IN_FILL)) == (square ? -1 : 0));
                z = outCell();
                gf.fpExp3Div4(z, cell(repsX[i], IN_FILL));
                result("exp3div4 rep " + i + at, z, e34, OUT_FILL);
                z = cell(repsX[i], IN_FILL);
                gf.fpSqrt(z);
                result("sqrt rep " + i + at, z, x.multiply(e34), IN_FILL);
                if (square)
                {
                    BigInteger root = element(value(z));
                    isTrue(e.name + " sqrt squares back" + at, root.multiply(root).mod(p).equals(x));
                }
            }
            isTrue(e.name + " inv of both representatives" + at, value(inverses[0]).equals(value(inverses[1])));
        }

        /** Decoding: canonical encodings decode, out-of-range ones give zero and mask 0. */
        void decodeEdges()
        {
            int len = gf.encodedBytes;
            BigInteger all = ONE.shiftLeft(8 * len).subtract(ONE);
            BigInteger[] bad = { p, p.add(ONE), twoP, all, all.subtract(ONE) };
            for (int i = 0; i < bad.length; i++)
            {
                Fp z = outCell();
                isTrue(e.name + " decode out of range " + i, gf.fpDecode(z, le(bad[i]), 0) == 0);
                isTrue(e.name + " decode out of range " + i + " is zero", value(z).signum() == 0);
                for (int k = nl; k < Fp.LIMBS; k++)
                {
                    isTrue(e.name + " decode out of range " + i + " limb " + k, z.v[k] == OUT_FILL);
                }
            }
            for (int t = 0; t < 2000; t++)
            {
                BigInteger v = new BigInteger(8 * len, rnd);
                Fp z = outCell();
                int mask = gf.fpDecode(z, le(v), 0);
                if (v.compareTo(p) < 0)
                {
                    isTrue(e.name + " decode mask " + t, mask == -1);
                    result("decode " + t, z, v, OUT_FILL);
                }
                else
                {
                    isTrue(e.name + " decode mask " + t, mask == 0 && value(z).signum() == 0);
                }
            }
        }
    }

    public static void main(String[] args)
    {
        runTest(new FpMontgomeryTest());
    }
}
