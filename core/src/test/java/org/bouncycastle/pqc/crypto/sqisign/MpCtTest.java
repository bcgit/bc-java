package org.bouncycastle.pqc.crypto.sqisign;

import java.math.BigInteger;
import java.util.Random;

import org.bouncycastle.util.test.SimpleTest;

/**
 * Checks the constant-time integers of the lattice reductions ({@link MpCt} on {@link IbzCt}) against a
 * {@link BigInteger} model of the same C functions and against the integers with bounds ({@link Mp}), which
 * {@link MpTest} pins to the C reference, as it pins {@link MpCt}: every operation the reductions use, on random
 * values that fill the limbs of random bounds (both signs, the extremes of each bound included), with secret shifts
 * and window offsets within and beyond their maxima (negative offsets included), at the {@code IBZ_MAX_BITS} of each
 * parameter set. Value and bound of every result must agree.
 */
public class MpCtTest
    extends SimpleTest
{
    private static final int TRIALS = 400;

    public String getName()
    {
        return "SQIsign MpCt";
    }

    public void performTest()
    {
        int[] nlimbs = { PrecompP324.IBZ_NLIMBS, PrecompP500.IBZ_NLIMBS, PrecompP664.IBZ_NLIMBS };
        for (int s = 0; s < nlimbs.length; s++)
        {
            check(64 * nlimbs[s], new Random(0x5a5a0000L + s));
        }
    }

    private void check(int maxBits, Random rnd)
    {
        Mp mp = new Mp(maxBits);
        Ref ref = new Ref(mp);
        MpCt ct = new MpCt(maxBits);
        int n = ct.nlimbs;

        for (int t = 0; t < TRIALS; t++)
        {
            Ibz a = random(rnd, maxBits / 2), b = random(rnd, maxBits / 2);
            IbzCt ca = IbzCt.from(a, n), cb = IbzCt.from(b, n);
            String where = maxBits + "/" + t + " a=" + a + " b=" + b;

            // set, copy, get, predicates, bit size
            int x = rnd.nextInt(), xbits = rnd.nextInt(33);
            Ibz r = new Ibz();
            IbzCt cr = ct.newIbz();
            mp.set(r, x, xbits);
            ct.set(cr, x, xbits);
            same(where + " set", r, cr);
            MpCt.copy(cr, ca);
            same(where + " copy", a, cr);
            isTrue(where + " get", Mp.get(a) == MpCt.get(ca));
            isTrue(where + " isPositive", Mp.isPositive(a) == (MpCt.isPositive(ca) == -1L));
            isTrue(where + " bitsizeCt", Ref.bitsizeCt(a) == MpCt.bitsizeCt(ca));
            isTrue(where + " ctLt", Ref.ctLt(a, b) == (MpCt.ctLtMask(ca, cb) == -1L));
            isTrue(where + " ctLt self", MpCt.ctLtMask(ca, ca) == 0);

            // bounds
            int bound = 1 + rnd.nextInt(maxBits);
            r = a.dup();
            cr = IbzCt.from(a, n);
            mp.setBoundCt(r, bound);
            ct.setBoundCt(cr, bound);
            same(where + " setBoundCt " + bound, r, cr);

            // swaps and negations
            Ibz a2 = a.dup(), b2 = b.dup();
            IbzCt ca2 = IbzCt.from(a, n), cb2 = IbzCt.from(b, n);
            boolean cond = rnd.nextBoolean();
            ref.cswap(a2, b2, cond);
            ct.cswap(ca2, cb2, cond ? -1L : 0L);
            same(where + " cswap a", a2, ca2);
            same(where + " cswap b", b2, cb2);
            r = new Ibz();
            cr = ct.newIbz();
            mp.cneg(r, a, cond);
            MpCt.cneg(cr, ca, cond ? -1L : 0L);
            same(where + " cneg", r, cr);
            mp.neg(r, a);
            MpCt.neg(cr, ca);
            same(where + " neg", r, cr);
            mp.abs(r, a);
            MpCt.abs(cr, ca);
            same(where + " abs", r, cr);

            // sums and products, also with bounds at IBZ_MAX_BITS
            mp.add(r, a, b);
            ct.add(cr, ca, cb);
            same(where + " add", r, cr);
            mp.sub(r, a, b);
            ct.sub(cr, ca, cb);
            same(where + " sub", r, cr);
            mp.mul(r, a, b);
            ct.mul(cr, ca, cb);
            same(where + " mul", r, cr);
            Ibz big = random(rnd, maxBits);
            IbzCt cbig = IbzCt.from(big, n);
            mp.mul(r, big, a);
            ct.mul(cr, cbig, ca);
            same(where + " mul wide", r, cr);
            mp.add(r, big, big);
            ct.add(cr, cbig, cbig);
            same(where + " add wide", r, cr);
            int e = rnd.nextInt(maxBits / 2);
            mp.mul2exp(r, a, e);
            ct.mul2exp(cr, ca, e);
            same(where + " mul2exp " + e, r, cr);
            int m = rnd.nextInt() >> rnd.nextInt(32);
            ref.mulByIntAndSetBound(r, a, m, bound);
            ct.mulByIntAndSetBound(cr, ca, m, bound);
            same(where + " mulByIntAndSetBound " + m + " " + bound, r, cr);
            ref.addAndSetBound(r, a, b, bound);
            ct.addAndSetBound(cr, ca, cb, bound);
            same(where + " addAndSetBound " + bound, r, cr);

            // windows
            // a negative offset shifts |a| up, as gram_lehmer's bits_from_a can ask for
            int off = rnd.nextInt(64 * MpCt.numLimbs(a.bitlen) + 64 + 80) - 80;
            isTrue(where + " extractU64 " + off, Ref.extractU64(a, off) == MpCt.extractU64(ca, off));
            isTrue(where + " extractI64 " + off, Ref.extractI64(a, off) == MpCt.extractI64(ca, off));

            // secret shifts, within and beyond their maxima
            int maxShift = rnd.nextInt(maxBits / 2);
            int out = 1 + rnd.nextInt(maxBits / 2);
            int sh = rnd.nextInt(2 * maxShift + 129) - maxShift - 64;
            ref.ctShift(r, a, sh, maxShift, out);
            ct.ctShift(cr, ca, sh, maxShift, out);
            same(where + " ctShift " + sh + " " + maxShift + " " + out, r, cr);
            int shl = rnd.nextInt(maxShift + 65);
            ref.ctShl(r, a, shl, maxShift, out);
            ct.ctShl(cr, ca, shl, maxShift, out);
            same(where + " ctShl " + shl + " " + maxShift + " " + out, r, cr);
            Ibz a3 = a.dup();
            IbzCt ca3 = IbzCt.from(a, n);
            ref.ctShl(a3, a3, shl, maxShift, out);
            ct.ctShl(ca3, ca3, shl, maxShift, out);
            same(where + " ctShl in place", a3, ca3);

            // high products, into at most the na + nb + 1 words of the wide product (asserted in C)
            int P = rnd.nextInt(a.bitlen + b.bitlen + 64);
            int wide = 64 * (MpCt.numLimbs(a.bitlen) + MpCt.numLimbs(b.bitlen) + 1);
            int outW = 1 + rnd.nextInt(Math.min(wide, maxBits));
            ref.ctHighmulP(r, a, b, P, outW);
            ct.ctHighmulP(cr, ca, cb, P, outW);
            same(where + " ctHighmulP " + P + " " + outW, r, cr);
            ref.ctHighmulS(r, a, b, sh, maxShift, outW);
            ct.ctHighmulS(cr, ca, cb, sh, maxShift, outW);
            same(where + " ctHighmulS " + sh + " " + maxShift + " " + outW, r, cr);

            // the Newton reciprocal of a positive D
            int fpP = 64 + rnd.nextInt(maxBits / 4);
            int dSize = 1 + rnd.nextInt(fpP + 64);
            Ibz d = new Ibz(new BigInteger(dSize, rnd).setBit(rnd.nextInt(dSize)), dSize + 1 + rnd.nextInt(64));
            if (fpP + 6 <= maxBits && d.bitlen <= maxBits)
            {
                Ibz w = new Ibz();
                IbzCt cw = ct.newIbz();
                int s1 = ref.ctFpRecip(w, d, fpP, LllConfig.FP_NR_ROUNDS);
                int s2 = ct.ctFpRecip(cw, IbzCt.from(d, n), fpP, LllConfig.FP_NR_ROUNDS);
                isTrue(where + " ctFpRecip s " + d, s1 == s2);
                same(where + " ctFpRecip " + d + " " + fpP, w, cw);
            }

            // rounding shift by whole limbs
            int pLimb = rnd.nextInt(4), nq = 1 + rnd.nextInt(MpCt.numLimbs(maxBits / 2));
            if (pLimb + nq <= n)
            {
                ref.ctRoundShiftLimb(r, big, 64 * pLimb, 64 * nq);
                ct.ctRoundShiftLimb(cr, cbig, 64 * pLimb, 64 * nq);
                same(where + " ctRoundShiftLimb " + pLimb + " " + nq, r, cr);
            }
        }

        // the extremes of a bound: -2^(64k - 1), 2^(64k - 1) - 1, 0, -1
        for (int k = 1; k <= 3; k++)
        {
            BigInteger top = BigInteger.valueOf(1).shiftLeft(64 * k - 1);
            BigInteger[] vals = { top.negate(), top.subtract(BigInteger.valueOf(1)), BigInteger.valueOf(0),
                BigInteger.valueOf(-1) };
            for (int i = 0; i < vals.length; i++)
            {
                Ibz a = new Ibz(vals[i], 64 * k - rnd.nextInt(63));
                IbzCt ca = IbzCt.from(a, n);
                Ibz r = new Ibz();
                IbzCt cr = ct.newIbz();
                String where = maxBits + " extreme " + a;
                isTrue(where + " bitsizeCt", Ref.bitsizeCt(a) == MpCt.bitsizeCt(ca));
                mp.neg(r, a);
                MpCt.neg(cr, ca);
                same(where + " neg", r, cr);
                mp.abs(r, a);
                MpCt.abs(cr, ca);
                same(where + " abs", r, cr);
                mp.mul(r, a, a);
                ct.mul(cr, ca, ca);
                same(where + " mul", r, cr);
                ref.mulByIntAndSetBound(r, a, Integer.MIN_VALUE, 64 * k + 40);
                ct.mulByIntAndSetBound(cr, ca, Integer.MIN_VALUE, 64 * k + 40);
                same(where + " mulByInt min", r, cr);
                isTrue(where + " extractU64", Ref.extractU64(a, 64 * k - 64) == MpCt.extractU64(ca, 64 * k - 64));
                isTrue(where + " extractI64", Ref.extractI64(a, 64 * k - 64) == MpCt.extractI64(ca, 64 * k - 64));
            }
        }

        // the machine words
        for (int t = 0; t < 2000; t++)
        {
            long u = rnd.nextLong() >> rnd.nextInt(64), v = rnd.nextLong() >> rnd.nextInt(64);
            isTrue("clz64", MpCt.clz64(u) == numberOfLeadingZeros(u));
            isTrue("ltU64", MpCt.ltU64(u, v) == (((u ^ Long.MIN_VALUE) < (v ^ Long.MIN_VALUE)) ? 1 : 0));
            int i1 = rnd.nextInt() >> rnd.nextInt(32), i2 = rnd.nextInt() >> rnd.nextInt(32);
            isTrue("ltI32", MpCt.ltI32(i1, i2) == (i1 < i2 ? 1 : 0));
            isTrue("max32", MpCt.max32(i1, i2) == Math.max(i1, i2));
            isTrue("min32", MpCt.min32(i1, i2) == Math.min(i1, i2));
            isTrue("max0", MpCt.max0(i1) == Math.max(i1, 0));
            BigInteger prod = BigInteger.valueOf(u).multiply(BigInteger.valueOf(v));
            isTrue("mulHigh", MpCt.mulHigh(u, v) == prod.shiftRight(64).longValue());
            isTrue("isqrt32", MpCt.isqrt32(i1) == isqrt(i1 & 0xFFFFFFFFL));
            if (v != 0)
            {
                isTrue("divUnsignedNonzero",
                    MpCt.divUnsignedNonzero(u, v) == unsigned(u).divide(unsigned(v)).longValue());
            }
            int sh = rnd.nextInt(80);
            isTrue("shrSat64", MpCt.shrSat64(u, sh) == (sh >= 64 ? 0 : u >>> sh));
        }
        isTrue("clz64 0", MpCt.clz64(0) == 64);
    }

    /** A value with a random bound below maxBits, filling the limbs of its bound (both signs, any size). */
    private static Ibz random(Random rnd, int maxBits)
    {
        int bitlen = 1 + rnd.nextInt(maxBits);
        int width = 64 * MpCt.numLimbs(bitlen);
        int size = rnd.nextInt(4) == 0 ? width : rnd.nextInt(width + 1);
        BigInteger v = new BigInteger(size, rnd);
        if (size > 0 && v.bitLength() == width)
        {
            v = v.clearBit(width - 1);
        }
        if (rnd.nextBoolean())
        {
            v = v.negate();
        }
        return new Ibz(v, bitlen);
    }

    private void same(String what, Ibz expected, IbzCt actual)
    {
        Ibz got = actual.toIbz();
        if (!got.v.equals(expected.v) || got.bitlen != expected.bitlen)
        {
            fail(what + ": expected " + expected + ", got " + got);
        }
    }

    private static int numberOfLeadingZeros(long x)
    {
        if (x == 0)
        {
            return 64;
        }
        int n = 0;
        while (x > 0)
        {
            x <<= 1;
            n++;
        }
        return n;
    }

    private static long isqrt(long n)
    {
        long r = (long)Math.sqrt((double)n);
        while (r * r > n)
        {
            r--;
        }
        while ((r + 1) * (r + 1) <= n)
        {
            r++;
        }
        return r;
    }

    private static BigInteger unsigned(long x)
    {
        BigInteger r = BigInteger.valueOf(x & 0x7FFFFFFFFFFFFFFFL);
        return x < 0 ? r.setBit(63) : r;
    }

    /**
     * The values C's constant-time functions compute, on {@link BigInteger}s: the independent model {@link MpCt} is
     * checked against. Shifts go through the word stages of max_shift as {@code mp_shift_ct} does.
     */
    private static final class Ref
    {
        private final Mp mp;

        Ref(Mp mp)
        {
            this.mp = mp;
        }

        /** The shift {@code mp_shift_ct} / {@code mp_shl_ct} perform for |shift|: only the word stages of max_shift. */
        private static int stagedShift(int shift, int maxShift)
        {
            int mag = shift < 0 ? -shift : shift;
            int maxWs = maxShift >> 6;
            int nw = 0;
            while ((maxWs >> nw) != 0)
            {
                nw++;
            }
            int ws = (mag >> 6) & ((1 << nw) - 1);
            return (ws << 6) + (mag & 63);
        }

        private static BigInteger shift(BigInteger x, int shift)
        {
            return shift >= 0 ? x.shiftLeft(shift) : x.shiftRight(-shift);
        }

        static int bitsizeCt(Ibz a)
        {
            return Mp.bitsize(a);
        }

        static boolean ctLt(Ibz a, Ibz b)
        {
            return a.v.compareTo(b.v) < 0;
        }

        void cswap(Ibz a, Ibz b, boolean cond)
        {
            if (cond)
            {
                mp.swap(a, b);
            }
        }

        void mulByIntAndSetBound(Ibz prod, Ibz a, int b, int bound)
        {
            prod.v = Mp.wrap(a.v.multiply(BigInteger.valueOf(b)), bound);
            prod.bitlen = bound;
        }

        void addAndSetBound(Ibz sum, Ibz a, Ibz b, int bound)
        {
            mp.add(sum, a, b);
            mp.setBoundCt(sum, bound);
        }

        static long extractU64(Ibz a, int offset)
        {
            return shift(a.v.abs(), -offset).longValue();
        }

        static long extractI64(Ibz a, int offset)
        {
            long u = extractU64(a, offset) & 0x7FFFFFFFFFFFFFFFL;
            return a.v.signum() < 0 ? -u : u;
        }

        void ctShift(Ibz res, Ibz a, int shift, int maxShift, int outBitlen)
        {
            int eff = stagedShift(shift, maxShift);
            res.v = Mp.wrap(shift(a.v, shift < 0 ? -eff : eff), outBitlen);
            res.bitlen = outBitlen;
        }

        void ctShl(Ibz res, Ibz a, int shift, int maxShift, int outBitlen)
        {
            ctShift(res, a, shift, maxShift, outBitlen);
        }

        void ctHighmulP(Ibz res, Ibz a, Ibz b, int P, int outBitlen)
        {
            res.v = Mp.wrap(a.v.multiply(b.v).shiftRight(P), outBitlen);
            res.bitlen = outBitlen;
        }

        void ctHighmulS(Ibz res, Ibz a, Ibz b, int shift, int maxShift, int outBitlen)
        {
            int eff = stagedShift(shift, maxShift);
            res.v = Mp.wrap(shift(a.v.multiply(b.v), shift < 0 ? -eff : eff), outBitlen);
            res.bitlen = outBitlen;
        }

        int ctFpRecip(Ibz W, Ibz D, int P, int nrounds)
        {
            int s = bitsizeCt(D);
            int maxShift = Math.max(P, D.bitlen);
            int wbits = P + 4;

            Ibz Dn = new Ibz();
            ctShift(Dn, D, P - s, maxShift, wbits);

            long top64 = extractU64(Dn, P - 64);
            BigInteger q64 = BigInteger.valueOf(1).shiftLeft(127).subtract(BigInteger.valueOf(1))
                .divide(unsigned(top64));

            Ibz w = new Ibz();
            mp.copyBits(w, q64, 64);
            ctShl(w, w, P - 63, P - 63, wbits);

            Ibz twoScaled = new Ibz();
            mp.set(twoScaled, 1, 2);
            mp.mul2exp(twoScaled, twoScaled, P + 1);
            mp.setBoundCt(twoScaled, wbits + 2);

            for (int i = 0; i < nrounds; i++)
            {
                Ibz t = new Ibz(), u = new Ibz();
                ctHighmulP(t, Dn, w, P, wbits);
                mp.setBoundCt(t, wbits + 2);
                mp.sub(u, twoScaled, t);
                ctHighmulP(w, w, u, P, wbits);
            }

            mp.copy(W, w);
            mp.setBoundCt(W, wbits);
            return s;
        }

        void ctRoundShiftLimb(Ibz q, Ibz x, int P, int outBitlen)
        {
            int pLimb = P / 64, nq = outBitlen / 64;
            BigInteger xw = Mp.wrap(x.v, (pLimb + nq) * 64);
            BigInteger r = xw.shiftRight(P);
            if (P > 0 && xw.testBit(P - 1))
            {
                r = r.add(BigInteger.valueOf(1));
            }
            q.v = Mp.wrap(r, outBitlen);
            q.bitlen = outBitlen;
        }
    }

    public static void main(String[] args)
    {
        runTest(new MpCtTest());
    }
}
