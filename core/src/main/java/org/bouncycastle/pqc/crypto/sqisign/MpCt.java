package org.bouncycastle.pqc.crypto.sqisign;

import java.util.ArrayList;
import java.util.List;

import org.bouncycastle.util.Arrays;

/**
 * The integer operations of the constant-time lattice reductions on {@link IbzCt}: port of the {@code ibz_*} functions
 * of {@code src/mp/ref/lvlx/mp.c} that {@code src/quaternion/ref/lvlx/lll/} calls, and of the machine-word helpers of
 * {@code src/mp/ref/include/mp_ct.h}.
 * <p>
 * As in C, each operation works on a number of limbs fixed by the bounds of its operands, which the reductions keep
 * public, and computes on the values without branching on them: carries and comparisons are formed by bit
 * arithmetic, selections and swaps by masks, and a secret shift goes through the staged, masked shifts of
 * {@code mp_shift_ct} / {@code mp_shl_ct}. Limbs are 64-bit, as in the C build whose bounds the reductions use, so
 * every truncation and wrap-around falls where it does in C. Branches test only bounds, limb indices and other
 * public values.
 * </p>
 */
final class MpCt
{
    private static final long M32 = 0xFFFFFFFFL;

    /** {@code IBZ_NLIMBS}. */
    final int nlimbs;
    /** {@code IBZ_MAX_BITS}. */
    final int maxBits;

    MpCt(int maxBits)
    {
        this.maxBits = maxBits;
        this.nlimbs = maxBits >>> 6;
    }

    // the cells newIbz has made on this thread since the innermost open arena, or null when none is open
    private static final ThreadLocal ARENA = new ThreadLocal();

    IbzCt newIbz()
    {
        IbzCt r = new IbzCt(nlimbs);
        List arena = (List)ARENA.get();
        if (arena != null)
        {
            arena.add(r);
        }
        return r;
    }

    /**
     * Starts recording the cells {@link #newIbz} makes on this thread, which hold lattice values derived from the
     * secret ideal while a reduction runs; returns the enclosing arena, to be passed to {@link #closeArena}.
     */
    static Object openArena()
    {
        Object enclosing = ARENA.get();
        ARENA.set(new ArrayList());
        return enclosing;
    }

    /** Zeroes every cell recorded since the matching {@link #openArena} and restores the enclosing arena. */
    static void closeArena(Object enclosing)
    {
        List arena = (List)ARENA.get();
        if (arena != null)
        {
            for (int i = 0; i < arena.size(); i++)
            {
                Arrays.fill(((IbzCt)arena.get(i)).limbs, 0L);
            }
        }
        ARENA.set(enclosing);
    }

    IbzCt[] vec(int n)
    {
        IbzCt[] r = new IbzCt[n];
        for (int i = 0; i < n; i++)
        {
            r[i] = newIbz();
        }
        return r;
    }

    IbzCt[][] mat(int rows, int cols)
    {
        IbzCt[][] r = new IbzCt[rows][];
        for (int i = 0; i < rows; i++)
        {
            r[i] = vec(cols);
        }
        return r;
    }

    /** {@code NUM_LIMBS(bits)}. */
    static int numLimbs(int bits)
    {
        return (bits + 63) >>> 6;
    }

    // ---- machine words (mp_ct.h) ------------------------------------------------------------------------------------

    /** 1 if x != 0, else 0. */
    static long nonZero64(long x)
    {
        return (x | -x) >>> 63;
    }

    /** {@code ct_is_digit_lessthan} / {@code ct_is_u64_lessthan}: 1 if x &lt; y as unsigned 64-bit words, else 0. */
    static long ltU64(long x, long y)
    {
        return (x ^ ((x ^ y) | ((x - y) ^ y))) >>> 63;
    }

    /** 1 if a &lt; b as signed 32-bit integers, else 0. */
    static int ltI32(int a, int b)
    {
        return (int)(((long)a - (long)b) >>> 63);
    }

    /** {@code ct_mask}: all ones if c != 0, else 0. */
    static long mask64(long c)
    {
        return -nonZero64(c);
    }

    /** {@code ct_select32}: a if cond is 1, b if cond is 0. */
    static int select32(int cond, int a, int b)
    {
        int m = -cond;
        return (a & m) | (b & ~m);
    }

    /** {@code ct_select_u64}: a if cond is 1, b if cond is 0. */
    static long select64(long cond, long a, long b)
    {
        long m = -cond;
        return (a & m) | (b & ~m);
    }

    /** {@code ct_max}. */
    static int max32(int a, int b)
    {
        return select32(ltI32(b, a), a, b);
    }

    /** {@code ct_min}. */
    static int min32(int a, int b)
    {
        return select32(ltI32(a, b), a, b);
    }

    /** {@code ct_max0}: max(e, 0). */
    static int max0(int e)
    {
        return e & ~(e >> 31);
    }

    /** {@code ct_abs64}. */
    static long abs64(long x)
    {
        long m = x >> 63;
        return (x ^ m) - m;
    }

    /** {@code ct_shr_sat64}: x >>> s, 0 for s >= 64 (s read as unsigned). */
    static long shrSat64(long x, int s)
    {
        long inRange = -ltU64(s & M32, 64);
        return (x >>> (s & 63)) & inRange;
    }

    /** The number of leading zero bits of x, 64 for 0, by a fixed sequence of masked steps. */
    static int clz64(long x)
    {
        int n = 0;
        for (int s = 32; s > 0; s >>= 1)
        {
            int z = (int)(nonZero64(x >>> (64 - s)) ^ 1);
            int step = s & -z;
            n += step;
            x <<= step;
        }
        return n + (int)((x >>> 63) ^ 1);
    }

    /** {@code __builtin_clrsbll}: the number of bits after the sign bit equal to it. */
    static int clrsb64(long x)
    {
        return clz64(x ^ (x >> 63)) - 1;
    }

    /** The high 64 bits of the unsigned 128-bit product a * b. */
    static long mulHighU(long a, long b)
    {
        long al = a & M32, ah = a >>> 32, bl = b & M32, bh = b >>> 32;
        long p00 = al * bl, p01 = al * bh, p10 = ah * bl, p11 = ah * bh;
        long mid = (p00 >>> 32) + (p01 & M32) + (p10 & M32);
        return p11 + (p01 >>> 32) + (p10 >>> 32) + (mid >>> 32);
    }

    /** {@code ct_mul_high}: the high 64 bits of the signed 128-bit product a * b. */
    static long mulHigh(long a, long b)
    {
        long hi = mulHighU(a, b);
        hi -= (a >> 63) & b;
        hi -= (b >> 63) & a;
        return hi;
    }

    /** {@code ct_sqr_high}: the high 64 bits of a^2. */
    static long sqrHigh(long a)
    {
        return mulHigh(a, a);
    }

    /** {@code ct_isqrt_32}: floor(sqrt(n)) for an unsigned 32-bit n, by a fixed masked binary search. */
    static long isqrt32(int n)
    {
        long nn = n & M32;
        long res = 0;
        for (int bit = 15; bit >= 0; bit--)
        {
            long temp = res | (1L << bit);
            long le = ((nn - temp * temp) >>> 63) ^ 1; // temp^2 <= n, both below 2^32
            long m = -le;
            res = (m & temp) | (~m & res);
        }
        return res;
    }

    /** {@code ct_div_unsigned_nonzero}: floor(x / y) for y != 0, by restoring division. */
    static long divUnsignedNonzero(long x, long y)
    {
        long q = 0, r = 0;
        for (int i = 63; i >= 0; i--)
        {
            r = (r << 1) | ((x >>> i) & 1);
            long diff = r - y;
            long borrow = ((~r & y) | ((~r | y) & diff)) >>> 63;
            long m = -(1 - borrow);
            r = (diff & m) | (r & ~m);
            q = (q << 1) | (1 & m);
        }
        return q;
    }

    /** {@code ct_div128_by64}: floor((xhi:xlo) / y) for xhi &lt; y, y != 0. */
    private static long div128By64(long xhi, long xlo, long y)
    {
        long rlo = xhi, q = 0;
        for (int i = 63; i >= 0; i--)
        {
            long rhi = rlo >>> 63;
            rlo = (rlo << 1) | ((xlo >>> i) & 1);
            long ge = rhi | (1 - ltU64(rlo, y));
            rlo = rlo - (y & -ge);
            q = (q << 1) | ge;
        }
        return q;
    }

    // ---- limb arithmetic --------------------------------------------------------------------------------------------

    /** z = x + y + c over 64 bits for c in {0, 1}; returns the carry out. */
    private static long addCarry(long x, long y, long c, long[] z, int zOff)
    {
        long s = x + y;
        long c1 = ((x & y) | ((x | y) & ~s)) >>> 63;
        long s2 = s + c;
        long c2 = (s & ~s2) >>> 63;
        z[zOff] = s2;
        return c1 | c2;
    }

    /** z = x - y - b over 64 bits for b in {0, 1}; returns the borrow out. */
    private static long subBorrow(long x, long y, long b, long[] z, int zOff)
    {
        long d = x - y;
        long b1 = ((~x & y) | ((~x | y) & d)) >>> 63;
        long d2 = d - b;
        long b2 = (~d & d2) >>> 63;
        z[zOff] = d2;
        return b1 | b2;
    }

    // ---- ibz_t ------------------------------------------------------------------------------------------------------

    /** {@code ibz_set}: a = x truncated to bitlen bits as a signed integer, bitlen in [0, 32], 0 meaning 1. */
    void set(IbzCt a, int x, int bitlen)
    {
        bitlen += (bitlen == 0) ? 1 : 0;
        a.bitlen = bitlen <= 32 ? bitlen : 32;
        long v = x;
        long keep = -1L >>> (64 - a.bitlen);
        v &= keep;
        long top = 1L << (a.bitlen - 1);
        a.limbs[0] = (v & (top - 1)) - (v & top);
    }

    /** {@code ibz_copy}. */
    static void copy(IbzCt target, IbzCt source)
    {
        System.arraycopy(source.limbs, 0, target.limbs, 0, numLimbs(source.bitlen));
        target.bitlen = source.bitlen;
    }

    /** {@code ibz_cswap}: swaps a and b, bounds included, when mask is all ones. */
    void cswap(IbzCt a, IbzCt b, long mask)
    {
        for (int i = 0; i < nlimbs; i++)
        {
            long t = mask & (a.limbs[i] ^ b.limbs[i]);
            a.limbs[i] ^= t;
            b.limbs[i] ^= t;
        }
        int t1 = (int)mask & (a.bitlen ^ b.bitlen);
        a.bitlen ^= t1;
        b.bitlen ^= t1;
    }

    /** {@code ibz_is_positive}: all ones if a >= 0, else 0. */
    static long isPositive(IbzCt a)
    {
        return (a.limbs[numLimbs(a.bitlen) - 1] >>> 63) - 1;
    }

    /**
     * {@code ibz_set_bound_ct}: a larger bound sign-extends the value, a smaller one truncates it to that many bits as
     * a signed integer; 0 means 1. The bound is public, the value not.
     */
    void setBoundCt(IbzCt a, int bitlen)
    {
        bitlen = bitlen < 0 ? 0 : bitlen;
        bitlen = bitlen > maxBits ? maxBits : bitlen;
        if (bitlen >= a.bitlen)
        {
            int n0 = numLimbs(a.bitlen);
            int n1 = numLimbs(bitlen);
            long bit = (n0 > 0) ? (a.limbs[n0 - 1] >>> 63) : 0;
            for (int i = n0; i < n1; i++)
            {
                a.limbs[i] = -bit;
            }
            a.bitlen = bitlen;
        }
        else
        {
            a.bitlen = bitlen + (bitlen == 0 ? 1 : 0);
            int n = numLimbs(a.bitlen);
            int b = a.bitlen - 64 * (n - 1);
            long maskP = (b >= 64) ? -1L : ((1L << b) - 1);
            long signmask = -((a.limbs[n - 1] >>> (b - 1)) & 1);
            a.limbs[n - 1] = (a.limbs[n - 1] & maskP) | (signmask & ~maskP);
        }
    }

    /** {@code ibz_add}: the sum over the limbs of the bound max + 1, capped at {@code IBZ_MAX_BITS}. */
    void add(IbzCt sum, IbzCt a, IbzCt b)
    {
        int la = numLimbs(a.bitlen), lb = numLimbs(b.bitlen);
        long aHi = ~isPositive(a), bHi = ~isPositive(b);
        int n = Math.min(Math.max(a.bitlen, b.bitlen) + 1, maxBits);
        sum.bitlen = n;
        long carry = 0;
        for (int i = 0; i < numLimbs(n); i++)
        {
            long x = i < la ? a.limbs[i] : aHi;
            long y = i < lb ? b.limbs[i] : bHi;
            carry = addCarry(x, y, carry, sum.limbs, i);
        }
    }

    /** {@code ibz_sub}. */
    void sub(IbzCt diff, IbzCt a, IbzCt b)
    {
        int la = numLimbs(a.bitlen), lb = numLimbs(b.bitlen);
        long aHi = ~isPositive(a), bHi = ~isPositive(b);
        int n = Math.min(Math.max(a.bitlen, b.bitlen) + 1, maxBits);
        diff.bitlen = n;
        long borrow = 0;
        for (int i = 0; i < numLimbs(n); i++)
        {
            long x = i < la ? a.limbs[i] : aHi;
            long y = i < lb ? b.limbs[i] : bHi;
            borrow = subBorrow(x, y, borrow, diff.limbs, i);
        }
    }

    /** {@code ibz_neg}. */
    static void neg(IbzCt neg, IbzCt a)
    {
        cneg(neg, a, -1L);
    }

    /** {@code ibz_cneg}: out = -a when mask is all ones, a when it is 0, over the limbs of a's bound. */
    static void cneg(IbzCt out, IbzCt a, long mask)
    {
        int n = numLimbs(a.bitlen);
        long carry = mask & 1;
        for (int i = 0; i < n; i++)
        {
            long x = a.limbs[i] ^ mask;
            long t = x + carry;
            carry = (x & ~t) >>> 63 & carry;
            out.limbs[i] = t;
        }
        out.bitlen = a.bitlen;
    }

    /** {@code ibz_abs}. */
    static void abs(IbzCt abs, IbzCt a)
    {
        cneg(abs, a, ~isPositive(a));
    }

    /** {@code ibz_mul}: the product over the limbs of the bound a + b - 1, capped at {@code IBZ_MAX_BITS}. */
    void mul(IbzCt prod, IbzCt a, IbzCt b)
    {
        long m1Neg = ~isPositive(a), m2Neg = ~isPositive(b);
        IbzCt m1 = newIbz(), m2 = newIbz();
        cneg(m1, a, m1Neg);
        cneg(m2, b, m2Neg);

        IbzCt res = newIbz();
        res.bitlen = Math.min(a.bitlen + b.bitlen - 1, maxBits);
        int n1 = numLimbs(m1.bitlen), n2 = numLimbs(m2.bitlen);
        for (int i = 0; i < n1; i++)
        {
            long carry = 0;
            int n3 = Math.min(n2, nlimbs - i);
            for (int j = 0; j < n3; j++)
            {
                carry = mulAcc(m1.limbs[i], m2.limbs[j], res.limbs, i + j, carry);
            }
            if (i + n2 < nlimbs)
            {
                res.limbs[i + n2] = carry;
            }
        }
        cneg(prod, res, m1Neg ^ m2Neg);
    }

    /** z[off] = low(x * y + z[off] + carry); returns the high word. */
    private static long mulAcc(long x, long y, long[] z, int off, long carry)
    {
        long lo = x * y;
        long hi = mulHighU(x, y);
        long acc = z[off];
        long s = lo + acc;
        hi += ((lo & acc) | ((lo | acc) & ~s)) >>> 63;
        long s2 = s + carry;
        hi += ((s & carry) | ((s | carry) & ~s2)) >>> 63;
        z[off] = s2;
        return hi;
    }

    /** {@code ibz_bitsize_ct}: the bit length of |a|, found without branching on the limbs. */
    static int bitsizeCt(IbzCt a)
    {
        int nwords = numLimbs(a.bitlen);
        IbzCt absA = new IbzCt(a.limbs.length);
        cneg(absA, a, ~isPositive(a));
        long topWord = 0;
        long topIdx = 0;
        long found = 0;
        for (int i = nwords - 1; i >= 0; i--)
        {
            long w = absA.limbs[i];
            long nz = nonZero64(w);
            long take = -(nz & (1 - found));
            topWord = (topWord & ~take) | (w & take);
            topIdx = (topIdx & ~take) | ((long)i & take);
            found |= nz;
        }
        return (int)topIdx * 64 + (64 - clz64(topWord));
    }

    /** {@code ibz_mul_2exp}: a * 2^exp for a public exp, the bound growing by exp. */
    void mul2exp(IbzCt product, IbzCt a, int exp)
    {
        copy(product, a);
        if (exp == 0)
        {
            return;
        }
        int bitlenOut = Math.min(a.bitlen + exp, maxBits);
        setBoundCt(product, bitlenOut);
        shiftLeftPublic(product.limbs, exp, numLimbs(bitlenOut));
    }

    /** x = x &lt;&lt; shift over nwords limbs, for a public shift (multiple_mp_shiftl). */
    private static void shiftLeftPublic(long[] x, int shift, int nwords)
    {
        int ws = shift >>> 6, bs = shift & 63;
        for (int i = nwords - 1; i >= 0; i--)
        {
            int src = i - ws;
            long lo = src >= 0 ? x[src] : 0;
            long hi = src - 1 >= 0 ? x[src - 1] : 0;
            x[i] = bs == 0 ? lo : (lo << bs) | (hi >>> (64 - bs));
        }
    }

    /** {@code ibz_mul_by_int_and_set_bound}: a * b truncated to result_bound bits. */
    void mulByIntAndSetBound(IbzCt prod, IbzCt a, int b, int resultBound)
    {
        long xs = -(long)(b >>> 31);
        long xmag = ((long)b ^ xs) - xs;
        int la = numLimbs(a.bitlen);
        long as = -(a.limbs[la - 1] >>> 63);
        cneg(prod, a, as);

        int n = numLimbs(resultBound);
        long carry = 0;
        for (int i = 0; i < n; i++)
        {
            long ai = i < la ? prod.limbs[i] : 0;
            long lo = ai * xmag;
            long hi = mulHighU(ai, xmag);
            long s = lo + carry;
            hi += ((lo & carry) | ((lo | carry) & ~s)) >>> 63;
            prod.limbs[i] = s;
            carry = hi;
        }
        prod.bitlen = n * 64;
        cneg(prod, prod, as ^ xs);
        setBoundCt(prod, resultBound);
    }

    /** {@code ibz_add_and_set_bound}. */
    void addAndSetBound(IbzCt sum, IbzCt a, IbzCt b, int resultBound)
    {
        add(sum, a, b);
        setBoundCt(sum, resultBound);
    }

    /**
     * {@code ibz_extract_u64}: bits [offset, offset + 64) of |a|, read without branching on offset; offset may be
     * negative, the bits below 0 reading as 0.
     */
    static long extractU64(IbzCt a, int offset)
    {
        IbzCt absA = new IbzCt(a.limbs.length);
        cneg(absA, a, ~isPositive(a));
        int n = numLimbs(absA.bitlen);
        int wordOff = offset >> 6;
        int bitOff = offset & 63;
        long w0 = 0, w1 = 0;
        for (int idx = 0; idx < n; idx++)
        {
            long hit0 = -(nonZero64(idx ^ wordOff) ^ 1);
            long hit1 = -(nonZero64(idx ^ (wordOff + 1)) ^ 1);
            w0 |= absA.limbs[idx] & hit0;
            w1 |= absA.limbs[idx] & hit1;
        }
        return (w0 >>> bitOff) | ((w1 << 1) << (63 - bitOff));
    }

    /** {@code ibz_extract_i64}: the low 63 bits of {@link #extractU64}, with the sign of a. */
    static long extractI64(IbzCt a, int offset)
    {
        long u = extractU64(a, offset) & 0x7FFFFFFFFFFFFFFFL;
        long s = 1 - 2 * (isPositive(a) + 1);
        return s * u;
    }

    /** {@code ibz_get}: the low 32 bits of the value, as a signed integer. */
    static int get(IbzCt a)
    {
        return (int)a.limbs[0];
    }

    // ---- secret shifts (mp_shl_ct, mp_shift_ct) ---------------------------------------------------------------------

    /** {@code mp_shift_word_stages}: how many word stages cover any |shift| &lt;= max_shift. Public. */
    private static int wordStages(int maxShift)
    {
        int maxWs = maxShift >> 6;
        int nw = 0;
        while ((maxWs >> nw) != 0)
        {
            nw++;
        }
        return nw;
    }

    /** {@code mp_shl_ct}: t &lt;&lt;= shift over nwords limbs, for a secret shift &gt;= 0 and a public max_shift. */
    private static void shlCt(long[] t, int nwords, int shift, int maxShift)
    {
        int nw = wordStages(maxShift);
        int ws = shift >> 6;
        int bs = shift & 63;
        for (int b = 0; b < nw; b++)
        {
            int off = 1 << b;
            long m = -(long)((ws >> b) & 1);
            for (int i = nwords - 1; i >= 0; i--)
            {
                int src = i - off;
                long cand = src >= 0 ? t[src] : 0;
                t[i] ^= (t[i] ^ cand) & m;
            }
        }
        for (int i = nwords - 1; i >= 0; i--)
        {
            long lo = t[i];
            long hi = i - 1 >= 0 ? t[i - 1] : 0;
            t[i] = (lo << bs) | ((hi >>> 1) >>> (63 - bs));
        }
    }

    /**
     * {@code mp_shift_ct}: t = t &lt;&lt; shift for shift &gt;= 0, the arithmetic right shift of t by -shift otherwise,
     * over nwords limbs; shift, its sign included, is secret, max_shift public.
     */
    private static void shiftCt(long[] t, int nwords, int shift, int maxShift)
    {
        int nw = wordStages(maxShift);
        int sgn = shift >> 31;
        int mag = (shift ^ sgn) - sgn;
        long dir = sgn;
        int ws = mag >> 6;
        int bs = mag & 63;

        long[] cur = t, nxt = new long[nwords];
        long sign = -(t[nwords - 1] >>> 63);
        for (int b = 0; b < nw; b++)
        {
            int off = 1 << b;
            long m = -(long)((ws >> b) & 1);
            for (int i = 0; i < nwords; i++)
            {
                int sl = i - off, sr = i + off;
                long cl = sl >= 0 ? cur[sl] : 0;
                long cr = sr < nwords ? cur[sr] : sign;
                long cand = cl ^ ((cl ^ cr) & dir);
                nxt[i] = cur[i] ^ ((cur[i] ^ cand) & m);
            }
            long[] tmp = cur;
            cur = nxt;
            nxt = tmp;
        }
        for (int i = 0; i < nwords; i++)
        {
            long lo = cur[i];
            long hl = i - 1 >= 0 ? cur[i - 1] : 0;
            long hr = i + 1 < nwords ? cur[i + 1] : sign;
            long vl = (lo << bs) | ((hl >>> 1) >>> (63 - bs));
            long vr = (lo >>> bs) | ((hr << 1) << (63 - bs));
            nxt[i] = vl ^ ((vl ^ vr) & dir);
        }
        if (nxt != t)
        {
            System.arraycopy(nxt, 0, t, 0, nwords);
        }
    }

    /** {@code ibz_ct_shift}: a * 2^shift, or floor(a / 2^-shift) for shift &lt; 0, truncated to out_bitlen bits. */
    void ctShift(IbzCt res, IbzCt a, int shift, int maxShift, int outBitlen)
    {
        int workBitlen = a.bitlen > outBitlen ? a.bitlen : outBitlen;
        int nwords = numLimbs(workBitlen);
        IbzCt t = newIbz();
        copy(t, a);
        setBoundCt(t, workBitlen);
        shiftCt(t.limbs, nwords, shift, maxShift);
        t.bitlen = numLimbs(outBitlen) * 64;
        setBoundCt(t, outBitlen);
        copy(res, t);
    }

    /** {@code ibz_ct_shl}: a * 2^shift for a secret shift >= 0, truncated to out_bitlen bits. */
    void ctShl(IbzCt res, IbzCt a, int shift, int maxShift, int outBitlen)
    {
        int workBitlen = a.bitlen > outBitlen ? a.bitlen : outBitlen;
        int nwords = numLimbs(workBitlen);
        copy(res, a);
        setBoundCt(res, workBitlen);
        shlCt(res.limbs, nwords, shift, maxShift);
        res.bitlen = numLimbs(outBitlen) * 64;
        setBoundCt(res, outBitlen);
    }

    // ---- wide products ----------------------------------------------------------------------------------------------

    /**
     * {@code mp_wide_signed_mul}: out = a * b, with sign +1 when a or b is zero, over na + nb + 1 words, returned.
     * Wider than {@code IBZ_MAX_BITS} allows, as in C.
     */
    private static int wideSignedMul(long[] out, IbzCt a, IbzCt b)
    {
        long signA = ~isPositive(a), signB = ~isPositive(b);
        long signProd = (signA ^ signB) & ctNonzeroMask(a) & ctNonzeroMask(b);
        IbzCt absA = new IbzCt(a.limbs.length), absB = new IbzCt(b.limbs.length);
        cneg(absA, a, signA);
        cneg(absB, b, signB);

        int na = numLimbs(a.bitlen), nb = numLimbs(b.bitlen);
        int nwords = na + nb + 1;
        long[] prod = new long[nwords];
        for (int i = 0; i < na; i++)
        {
            long carry = 0;
            for (int j = 0; j < nb; j++)
            {
                carry = mulAcc(absA.limbs[i], absB.limbs[j], prod, i + j, carry);
            }
            prod[i + nb] = carry;
        }
        signedFinishMasked(out, prod, nwords, signProd);
        return nwords;
    }

    /** {@code mp_signed_finish}: out = -mag when sign is all ones, mag when it is 0, over nwords words. */
    private static void signedFinishMasked(long[] out, long[] mag, int nwords, long sign)
    {
        long carry = 1;
        for (int i = 0; i < nwords; i++)
        {
            long x = ~mag[i];
            long t = x + carry;
            carry = (x & ~t) >>> 63 & carry;
            out[i] = mag[i] ^ ((mag[i] ^ t) & sign);
        }
    }

    /** {@code mp_ashr_bits}: out = x >> k, arithmetic, over nwords words, for a public k. */
    private static void ashrBits(long[] out, long[] x, int nwords, int k)
    {
        long sign = -(x[nwords - 1] >>> 63);
        int wordShift = k >>> 6, bitShift = k & 63;
        for (int i = 0; i < nwords; i++)
        {
            int src = i + wordShift;
            long lo = src < nwords ? x[src] : sign;
            long hi = src + 1 < nwords ? x[src + 1] : sign;
            out[i] = bitShift == 0 ? lo : (lo >>> bitShift) | (hi << (64 - bitShift));
        }
    }

    /** {@code mp_wide_to_ibz_bound}: res = the low words of buf, bounded to out_bitlen. */
    private void wideToIbzBound(IbzCt res, long[] buf, int outBitlen)
    {
        int nout = numLimbs(outBitlen);
        IbzCt out = newIbz();
        System.arraycopy(buf, 0, out.limbs, 0, nout);
        out.bitlen = nout * 64;
        setBoundCt(out, outBitlen);
        copy(res, out);
    }

    /** {@code ibz_ct_highmul_p}: floor(a * b / 2^P) truncated to out_bitlen, for a public P. */
    void ctHighmulP(IbzCt res, IbzCt a, IbzCt b, int P, int outBitlen)
    {
        long[] signed = new long[2 * nlimbs + 1];
        int nwords = wideSignedMul(signed, a, b);
        long[] shifted = new long[2 * nlimbs + 1];
        ashrBits(shifted, signed, nwords, P);
        wideToIbzBound(res, shifted, outBitlen);
    }

    /** {@code ibz_ct_highmul_s}: a * b shifted by a secret shift as in {@link #ctShift}, truncated to out_bitlen. */
    void ctHighmulS(IbzCt res, IbzCt a, IbzCt b, int shift, int maxShift, int outBitlen)
    {
        long[] t = new long[2 * nlimbs + 1];
        int nwords = wideSignedMul(t, a, b);
        shiftCt(t, nwords, shift, maxShift);
        wideToIbzBound(res, t, outBitlen);
    }

    // ---- masks ------------------------------------------------------------------------------------------------------

    /** {@code ibz_ct_lt_mask}: all ones if a &lt; b, else 0. */
    static long ctLtMask(IbzCt a, IbzCt b)
    {
        int la = numLimbs(a.bitlen), lb = numLimbs(b.bitlen);
        int n = la > lb ? la : lb;
        long sa = -(a.limbs[la - 1] >>> 63);
        long sb = -(b.limbs[lb - 1] >>> 63);
        long[] top = new long[1];
        long borrow = 0;
        for (int i = 0; i <= n; i++)
        {
            long x = i < la ? a.limbs[i] : sa;
            long y = i < lb ? b.limbs[i] : sb;
            borrow = subBorrow(x, y, borrow, top, 0);
        }
        return -(top[0] >>> 63);
    }

    /** {@code ibz_ct_nonzero_mask}: all ones if a != 0, else 0. */
    static long ctNonzeroMask(IbzCt a)
    {
        long acc = 0;
        for (int i = 0; i < numLimbs(a.bitlen); i++)
        {
            acc |= a.limbs[i];
        }
        return -nonZero64(acc);
    }

    // ---- fixed point ------------------------------------------------------------------------------------------------

    /**
     * {@code ibz_ct_fp_recip}: W ~ 2^(P + s) / D for s = bitsize(D), returned, by nrounds Newton steps from a 64-bit
     * seed, at scale 2^P and width P + 4. D > 0 and P > 63.
     */
    int ctFpRecip(IbzCt W, IbzCt D, int P, int nrounds)
    {
        int s = bitsizeCt(D);
        int shift = P - s;
        int maxShift = P > D.bitlen ? P : D.bitlen;
        int wbits = P + 4;

        IbzCt Dn = newIbz();
        ctShift(Dn, D, shift, maxShift, wbits);

        long top64 = extractU64(Dn, P - 64);
        long q64 = div128By64(0x7FFFFFFFFFFFFFFFL, 0xFFFFFFFFFFFFFFFFL, top64);

        // w = q64 << (P - 63), copied in as ibz_copy_digits does (bound 65) and shifted by the masked shift
        IbzCt w = newIbz();
        w.limbs[0] = q64;
        w.limbs[1] = 0;
        w.bitlen = 65;
        ctShl(w, w, P - 63, P - 63, wbits);

        IbzCt twoScaled = newIbz();
        set(twoScaled, 1, 2);
        mul2exp(twoScaled, twoScaled, P + 1);
        setBoundCt(twoScaled, wbits + 2);

        for (int i = 0; i < nrounds; i++)
        {
            IbzCt t = newIbz(), u = newIbz();
            ctHighmulP(t, Dn, w, P, wbits);
            setBoundCt(t, wbits + 2);
            sub(u, twoScaled, t);
            ctHighmulP(w, w, u, P, wbits);
        }

        copy(W, w);
        setBoundCt(W, wbits);
        return s;
    }

    /** {@code ibz_ct_round_shift_limb}: round(x / 2^P), ties up, for P and out_bitlen multiples of 64. */
    void ctRoundShiftLimb(IbzCt q, IbzCt x, int P, int outBitlen)
    {
        int pLimb = P / 64, nq = outBitlen / 64;
        IbzCt xw = newIbz();
        copy(xw, x);
        setBoundCt(xw, (pLimb + nq) * 64);

        long roundBit = 0;
        if (pLimb > 0)
        {
            roundBit = (xw.limbs[pLimb - 1] >>> 63) & 1;
        }
        IbzCt res = newIbz();
        long carry = roundBit;
        for (int i = 0; i < nq; i++)
        {
            carry = addCarry(xw.limbs[pLimb + i], 0, carry, res.limbs, i);
        }
        res.bitlen = outBitlen;
        copy(q, res);
    }
}
