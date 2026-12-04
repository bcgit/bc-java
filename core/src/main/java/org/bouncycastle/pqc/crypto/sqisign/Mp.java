package org.bouncycastle.pqc.crypto.sqisign;

import java.math.BigInteger;

import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.BigIntegers;

/**
 * Integer arithmetic with the reference implementation's bounds: port of {@code src/mp/ref/lvlx/mp.c} and of the
 * probable-prime test in {@code src/mp/ref/include/primality_test.h}.
 * <p>
 * The values are {@link BigInteger}s; what is ported is the {@code bitlen} bound every C operation attaches to its
 * result, and the fixed-width wrap-around where there is one, because the integer sampler draws
 * {@code ceil((bitlen(b) + 64) / 8)} bytes for an upper end b: one bit of bound too many or too few and every later
 * random choice shifts. The rules, each from the C function of the same name:
 * </p>
 * <ul>
 * <li>a sum or difference has bound max + 1, a product the sum of the bounds minus 1, both capped at
 * {@code IBZ_MAX_BITS}, where the value wraps modulo 2^{@code IBZ_MAX_BITS} as the limb array does;</li>
 * <li>a quotient keeps the dividend's bound, a remainder the divisor's, a shift adds or subtracts its amount;</li>
 * <li>{@code ibz_set_bound} and {@code ibz_set_bound_ct} truncate to the new bound as a signed integer,
 * -2^(bitlen - 1) included;</li>
 * <li>results the C code builds directly (a gcd, a modular inverse, a square root) get the bound it gives them.</li>
 * </ul>
 * <p>
 * Where the result is not unique the C algorithm is followed: the Bezout coefficients of {@link #xgcd} are those of
 * the classical extended Euclidean algorithm (the C Lehmer variant takes the same quotients), the square root modulo
 * a prime p = 1 mod 4 is Tonelli-Shanks with a random non-residue from the "def" stream, and the probable-prime test
 * draws its extra Miller-Rabin witnesses from that stream. {@link #div2exp} rounds towards minus infinity, as the
 * documentation of {@code ibz_div_2exp} specifies.
 * </p>
 * <p>
 * This is the arithmetic of the parts that are not constant time. The constant-time functions the lattice reductions
 * use ({@code ibz_*_ct}, the bounded products and sums, the window extraction) are in {@link MpCt}.
 * </p>
 */
final class Mp
{
    /** {@code ibz_const_zero} .. {@code ibz_const_three}: read only. */
    static final Ibz CONST_ZERO = new Ibz(BigIntegers.ZERO, 1);
    static final Ibz CONST_ONE = new Ibz(BigIntegers.ONE, 2);
    static final Ibz CONST_TWO = new Ibz(BigIntegers.TWO, 3);
    static final Ibz CONST_THREE = new Ibz(BigInteger.valueOf(3), 3);

    /** The odd primes of the small-prime sieve of the probable-prime test, up to its bound. */
    private static final int[] SIEVE_PRIMES = { 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67,
        71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181,
        191, 193, 197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307, 311,
        313, 317, 331, 337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419, 421, 431, 433, 439, 443,
        449, 457, 461, 463, 467, 479, 487, 491, 499, 503, 509 };
    /** The sieve bound: 509 at every level, as {@code MODQBITS} = 64 * {@code IBZ_NLIMBS} - 1 is at least 1800. */
    private static final int SIEVE_BOUND = 509;

    /** {@code qlapoty_jacobi_bases}. */
    private static final int[] JACOBI_BASES = { 2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67,
        71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139 };

    /** {@code IBZ_MAX_BITS}. */
    final int maxBits;

    Mp(int maxBits)
    {
        this.maxBits = maxBits;
    }

    // ---- helpers ------------------------------------------------------------------------------------------------

    /** {@code NUM_LIMBS(bitlen) * 64}: the width of the limbs a value of this bound occupies. */
    static int limbWidth(int bitlen)
    {
        return ((bitlen + 63) >>> 6) << 6;
    }

    /** x reduced to a two's complement integer of the given width. */
    static BigInteger wrap(BigInteger x, int bits)
    {
        if (x.bitLength() < bits)
        {
            return x;
        }
        BigInteger m = x.and(BigIntegers.ONE.shiftLeft(bits).subtract(BigIntegers.ONE));
        if (m.testBit(bits - 1))
        {
            m = m.subtract(BigIntegers.ONE.shiftLeft(bits));
        }
        return m;
    }

    // ---- initialisation and bounds --------------------------------------------------------------------------------

    /** {@code ibz_set}: a = x truncated to bitlen (at most 32) bits; bitlen 0 means 1. */
    void set(Ibz a, int x, int bitlen)
    {
        bitlen += (bitlen == 0) ? 1 : 0;
        a.bitlen = Math.min(bitlen, 32);
        a.v = wrap(BigInteger.valueOf(x), a.bitlen);
    }

    /** {@code ibz_copy}. */
    void copy(Ibz target, Ibz source)
    {
        target.v = source.v;
        target.bitlen = source.bitlen;
    }

    /** {@code ibz_swap}. */
    void swap(Ibz a, Ibz b)
    {
        BigInteger t = a.v;
        int tb = a.bitlen;
        a.v = b.v;
        a.bitlen = b.bitlen;
        b.v = t;
        b.bitlen = tb;
    }

    /**
     * {@code ibz_set_bound}: a larger bound keeps the value, a smaller one truncates it to that many bits as a signed
     * integer; a bound of 0 means 1.
     */
    void setBound(Ibz a, int bitlen)
    {
        bitlen = Math.min(Math.max(bitlen, 0), maxBits);
        if (bitlen == a.bitlen)
        {
            return;
        }
        if (bitlen > a.bitlen)
        {
            a.bitlen = bitlen;
        }
        else
        {
            a.bitlen = bitlen + (bitlen == 0 ? 1 : 0);
            a.v = wrap(a.v, a.bitlen);
        }
    }

    /**
     * {@code ibz_set_bound_ct}: the same result as {@link #setBound}, and not constant time here; the constant-time
     * version is {@link MpCt#setBoundCt}.
     */
    void setBoundCt(Ibz a, int bitlen)
    {
        setBound(a, bitlen);
    }

    /** {@code ibz_copy_bits}: target = the low bits bits of the non-negative x, with bound bits + 1. */
    void copyBits(Ibz target, BigInteger x, int bits)
    {
        target.v = x.and(BigIntegers.ONE.shiftLeft(bits).subtract(BigIntegers.ONE));
        target.bitlen = bits + 1;
    }

    /** {@code ibz_get}: the value modulo 2^32, as a signed 32-bit integer. */
    static int get(Ibz i)
    {
        return i.v.intValue();
    }

    // ---- arithmetic -------------------------------------------------------------------------------------------------

    /** {@code ibz_add}. */
    void add(Ibz sum, Ibz a, Ibz b)
    {
        int n = Math.min(Math.max(a.bitlen, b.bitlen) + 1, maxBits);
        sum.v = wrap(a.v.add(b.v), limbWidth(n));
        sum.bitlen = n;
    }

    /** {@code ibz_sub}. */
    void sub(Ibz diff, Ibz a, Ibz b)
    {
        int n = Math.min(Math.max(a.bitlen, b.bitlen) + 1, maxBits);
        diff.v = wrap(a.v.subtract(b.v), limbWidth(n));
        diff.bitlen = n;
    }

    /** {@code ibz_mul}. */
    void mul(Ibz prod, Ibz a, Ibz b)
    {
        int n = Math.min(a.bitlen + b.bitlen - 1, maxBits);
        prod.v = wrap(a.v.multiply(b.v), limbWidth(n));
        prod.bitlen = n;
    }

    /** {@code ibz_neg}. */
    void neg(Ibz neg, Ibz a)
    {
        neg.v = wrap(a.v.negate(), limbWidth(a.bitlen));
        neg.bitlen = a.bitlen;
    }

    /** {@code ibz_cneg}: out = -a if cond, else a. */
    void cneg(Ibz out, Ibz a, boolean cond)
    {
        if (cond)
        {
            neg(out, a);
        }
        else
        {
            copy(out, a);
        }
    }

    /** {@code ibz_abs}. */
    void abs(Ibz abs, Ibz a)
    {
        cneg(abs, a, a.v.signum() < 0);
    }

    /**
     * {@code ibz_div}: the quotient rounded towards zero, with the dividend's bound, and the remainder, with the sign
     * of the dividend and the divisor's bound. q and r must differ; either may alias an input.
     */
    void div(Ibz q, Ibz r, Ibz a, Ibz b)
    {
        BigInteger[] qr = a.v.abs().divideAndRemainder(b.v.abs());
        boolean aNeg = a.v.signum() < 0, bNeg = b.v.signum() < 0;
        int qBits = a.bitlen, rBits = b.bitlen;
        BigInteger qv = (aNeg != bNeg) ? qr[0].negate() : qr[0];
        BigInteger rv = aNeg ? qr[1].negate() : qr[1];
        q.v = wrap(qv, limbWidth(qBits));
        q.bitlen = qBits;
        r.v = wrap(rv, limbWidth(rBits));
        r.bitlen = rBits;
    }

    /**
     * {@code ibz_div_2exp}: floor(a / 2^e), bound a's minus e (at least 1).
     */
    void div2exp(Ibz quotient, Ibz a, int e)
    {
        int bits = a.bitlen;
        quotient.v = a.v.shiftRight(e);
        quotient.bitlen = (e == 0) ? bits : (e < bits ? bits - e : 1);
    }

    /** {@code ibz_mul_2exp}: a * 2^e, bound a's plus e (capped, wrapping). */
    void mul2exp(Ibz product, Ibz a, int e)
    {
        if (e == 0)
        {
            copy(product, a);
            return;
        }
        int out = Math.min(a.bitlen + e, maxBits);
        product.v = wrap(a.v.shiftLeft(e), limbWidth(out));
        product.bitlen = out;
    }

    /** {@code ibz_two_adic}: the index of the lowest set bit, 0 for 0. */
    static int twoAdic(Ibz pow)
    {
        int l = pow.v.getLowestSetBit();
        return l < 0 ? 0 : l;
    }

    /**
     * {@code ibz_mod}: a mod |b| in [0, |b|), bound b's, or b's plus 1 when a is negative and not divisible by b (the
     * C code adds |b| to a negative remainder). r may alias a, not b.
     */
    void mod(Ibz r, Ibz a, Ibz b)
    {
        BigInteger rem = a.v.abs().mod(b.v.abs());
        boolean aNeg = a.v.signum() < 0, bNeg = b.v.signum() < 0;
        r.bitlen = b.bitlen;
        r.v = aNeg ? rem.negate() : rem;
        if (r.v.signum() < 0)
        {
            if (bNeg)
            {
                sub(r, r, b);
            }
            else
            {
                add(r, r, b);
            }
        }
    }

    /** {@code ibz_mod2exp}: a mod 2^e in [0, 2^e), bound e + 1. */
    void mod2exp(Ibz r, Ibz a, int e)
    {
        r.v = a.v.and(BigIntegers.ONE.shiftLeft(e).subtract(BigIntegers.ONE));
        r.bitlen = e + 1;
    }

    /** {@code ibz_divides}: whether b divides a. */
    boolean divides(Ibz a, Ibz b)
    {
        return a.v.mod(b.v.abs()).signum() == 0;
    }

    // ---- comparisons ------------------------------------------------------------------------------------------------

    /** {@code ibz_cmp}: -1, 0 or 1. */
    static int cmp(Ibz a, Ibz b)
    {
        return a.v.compareTo(b.v);
    }

    /** {@code ibz_cmp_int32}. */
    static int cmpInt32(Ibz x, int y)
    {
        return x.v.compareTo(BigInteger.valueOf(y));
    }

    /** {@code ibz_is_zero}. */
    static boolean isZero(Ibz x)
    {
        return x.v.signum() == 0;
    }

    /** {@code ibz_is_one}. */
    static boolean isOne(Ibz x)
    {
        return x.v.equals(BigIntegers.ONE);
    }

    /** {@code ibz_is_positive}: x >= 0. */
    static boolean isPositive(Ibz x)
    {
        return x.v.signum() >= 0;
    }

    /** {@code ibz_is_even}. */
    static boolean isEven(Ibz x)
    {
        return !x.v.testBit(0);
    }

    /** {@code ibz_is_odd}. */
    static boolean isOdd(Ibz x)
    {
        return x.v.testBit(0);
    }

    /** {@code ibz_bitsize}: ceil(log2(|a| + 1)). */
    static int bitsize(Ibz a)
    {
        return a.v.abs().bitLength();
    }

    // ---- sampling ---------------------------------------------------------------------------------------------------

    /**
     * {@code ibz_rand_interval_with_domain}: a uniform-ish value in [a, b] from the stream, with b's bound. It reads
     * ceil((bitlen(b) + 64) / 8) bytes, keeps the low bitlen(b) + 64 bits t of their little-endian value and returns
     * a + (t mod (b - a + 1)); the C code draws again in the negligible case that t + b - a + 1 overflows those bits.
     */
    void randInterval(Ibz rand, Ibz a, Ibz b, SQIsignPrng.Domain domain)
    {
        Ibz bma = new Ibz();
        sub(bma, b, a);
        add(bma, bma, CONST_ONE);
        int numbits = b.bitlen + 64;
        int numbytes = (numbits + 7) / 8;
        byte[] buf = new byte[numbytes];
        BigInteger t;
        while (true)
        {
            domain.randomBytes(buf, 0, numbytes);
            t = SQIsignEncode.decodeDigits(buf, 0, numbytes).and(BigIntegers.ONE.shiftLeft(numbits).subtract(BigIntegers.ONE));
            if (t.add(bma.v).bitLength() <= numbits)
            {
                break;
            }
        }
        Arrays.fill(buf, (byte)0);
        Ibz tt = new Ibz(t.mod(bma.v), bma.bitlen);
        add(rand, a, tt);
        setBound(rand, b.bitlen);
    }

    /** {@code ibz_rand_interval_minm_m_with_domain}: a value in [-m, m] with bound 32 (13 bytes per draw). */
    void randIntervalMinmM(Ibz rand, int m, SQIsignPrng.Domain domain)
    {
        Ibz mm = new Ibz();
        set(mm, m, 32);
        add(mm, mm, mm);
        randInterval(rand, CONST_ZERO, mm, domain);
        set(mm, m, 32);
        sub(rand, rand, mm);
        setBound(rand, 32);
    }

    // ---- number theory ----------------------------------------------------------------------------------------------

    /** {@code ibz_gcd}: the non-negative gcd, bound the larger input bound (gcd(0, 0) = 0 with bound 1). */
    void gcd(Ibz gcd, Ibz a, Ibz b)
    {
        if (a.v.signum() == 0 && b.v.signum() == 0)
        {
            set(gcd, 0, 0);
            return;
        }
        int n = Math.max(a.bitlen, b.bitlen);
        gcd.v = a.v.gcd(b.v);
        gcd.bitlen = n;
    }

    /**
     * {@code ibz_xgcd}: gcd = u a + v b with the coefficients of the classical extended Euclidean algorithm on |a|,
     * |b| (the larger first, |a| on a tie), signed by a and b. The gcd has the larger input bound, the coefficients
     * the tight bound bitsize + 1. Outputs may alias inputs.
     */
    void xgcd(Ibz gcd, Ibz u, Ibz v, Ibz a, Ibz b)
    {
        int n = Math.max(a.bitlen, b.bitlen);
        boolean aNeg = a.v.signum() < 0, bNeg = b.v.signum() < 0;
        BigInteger absA = a.v.abs(), absB = b.v.abs();
        BigInteger ru, rv, cuA, cuB, cvA, cvB;
        if (absA.compareTo(absB) >= 0)
        {
            ru = absA;
            rv = absB;
            cuA = BigIntegers.ONE;
            cuB = BigIntegers.ZERO;
            cvA = BigIntegers.ZERO;
            cvB = BigIntegers.ONE;
        }
        else
        {
            ru = absB;
            rv = absA;
            cuA = BigIntegers.ZERO;
            cuB = BigIntegers.ONE;
            cvA = BigIntegers.ONE;
            cvB = BigIntegers.ZERO;
        }
        while (rv.signum() != 0)
        {
            BigInteger[] qr = ru.divideAndRemainder(rv);
            BigInteger nA = cuA.subtract(qr[0].multiply(cvA));
            BigInteger nB = cuB.subtract(qr[0].multiply(cvB));
            cuA = cvA;
            cuB = cvB;
            cvA = nA;
            cvB = nB;
            ru = rv;
            rv = qr[1];
        }
        gcd.v = ru;
        gcd.bitlen = n;
        u.v = aNeg ? cuA.negate() : cuA;
        u.bitlen = cuA.abs().bitLength() + 1;
        v.v = bNeg ? cuB.negate() : cuB;
        v.bitlen = cuB.abs().bitLength() + 1;
    }

    /**
     * {@code ibz_invmod}: inv = the extended-Euclid coefficient of a, reduced into [0, mod) by {@link #mod}; returns
     * whether gcd(a, mod) = 1 (when it is not, inv is that coefficient reduced, as in C). inv may alias a.
     */
    boolean invmod(Ibz inv, Ibz a, Ibz mod)
    {
        boolean aNeg = a.v.signum() < 0;
        BigInteger absA = a.v.abs(), m = mod.v;
        BigInteger u, v, cu, cv;
        if (absA.compareTo(m) >= 0)
        {
            u = absA;
            v = m;
            cu = BigIntegers.ONE;
            cv = BigIntegers.ZERO;
        }
        else
        {
            u = m;
            v = absA;
            cu = BigIntegers.ZERO;
            cv = BigIntegers.ONE;
        }
        while (v.signum() != 0)
        {
            BigInteger[] qr = u.divideAndRemainder(v);
            BigInteger ncv = cu.subtract(qr[0].multiply(cv));
            cu = cv;
            cv = ncv;
            u = v;
            v = qr[1];
        }
        BigInteger c = aNeg ? cu.negate() : cu;
        Ibz coeff = new Ibz(c, c.abs().bitLength() + 1);
        mod(inv, coeff, mod);
        return u.equals(BigIntegers.ONE);
    }

    /** {@code ibz_crt}: x in [0, m1 m2) with x = a1 mod m1, x = a2 mod m2, step by step as in C. x may alias m1. */
    void crt(Ibz x, Ibz a1, Ibz a2, Ibz m1, Ibz m2)
    {
        Ibz u = new Ibz();
        invmod(u, m1, m2);
        Ibz diff = new Ibz(), prod = new Ibz(), r = new Ibz();
        sub(diff, a2, a1);
        mul(prod, diff, u);
        mod(r, prod, m2);
        Ibz x0 = new Ibz();
        mul(prod, m1, r);
        add(x0, a1, prod);
        mul(prod, m1, m2);
        mod(x, x0, prod);
    }

    /**
     * {@code ibz_legendre}: the Jacobi symbol (a/p) for odd p &gt; 0 and 0 &lt;= a, by the binary algorithm of the C
     * code. Where the C loop would not end (a common factor), this returns 0.
     */
    static int legendre(Ibz a, Ibz p)
    {
        if (a.v.signum() == 0)
        {
            return 0;
        }
        BigInteger u = a.v, v = p.v;
        boolean sym = true;
        while (!u.equals(BigIntegers.ONE))
        {
            if (u.signum() == 0)
            {
                return 0;
            }
            int u4 = u.intValue() & 3;
            if (u4 == 0)
            {
                u = u.shiftRight(2);
                continue;
            }
            if (u4 == 2)
            {
                u = u.shiftRight(1);
                int v8 = v.intValue() & 7;
                if (v8 == 3 || v8 == 5)
                {
                    sym = !sym;
                }
                continue;
            }
            if (u.compareTo(v) >= 0)
            {
                u = u.subtract(v);
                continue;
            }
            if (u4 == 3 && (v.intValue() & 3) == 3)
            {
                sym = !sym;
            }
            BigInteger w = u;
            u = v;
            v = w;
        }
        return sym ? 1 : -1;
    }

    /**
     * {@code ibz_invmat}: the 2x2 matrix [[r1, r2], [s1, s2]] replaced by its inverse modulo 2^e, entries in [0, 2^e)
     * with bound e + 1; returns whether the determinant is odd (the entries are computed either way, as in C).
     */
    boolean invmat(Ibz r1, Ibz r2, Ibz s1, Ibz s2, int e)
    {
        BigInteger a = r1.v, b = r2.v, c = s1.v, d = s2.v;
        BigInteger det = a.multiply(d).subtract(b.multiply(c));
        boolean exists = det.testBit(0);
        BigInteger inv = invmod2e(det, e);
        BigInteger mask = BigIntegers.ONE.shiftLeft(e).subtract(BigIntegers.ONE);
        r1.v = d.multiply(inv).and(mask);
        r2.v = b.negate().multiply(inv).and(mask);
        s1.v = c.negate().multiply(inv).and(mask);
        s2.v = a.multiply(inv).and(mask);
        r1.bitlen = e + 1;
        r2.bitlen = e + 1;
        s1.bitlen = e + 1;
        s2.bitlen = e + 1;
        return exists;
    }

    /** {@code ibz_invmod_2e}: the Newton-Hensel iteration x = x (2 - a x) mod 2^next, run even for even a. */
    private static BigInteger invmod2e(BigInteger a, int e)
    {
        if (e == 0)
        {
            return BigIntegers.ZERO;
        }
        BigInteger x = BigIntegers.ONE;
        int prec = 1;
        while (prec < e)
        {
            int next = Math.min(2 * prec, e);
            BigInteger t = BigIntegers.TWO.subtract(a.multiply(x));
            x = x.multiply(t).and(BigIntegers.ONE.shiftLeft(next).subtract(BigIntegers.ONE));
            prec = next;
        }
        return x.and(BigIntegers.ONE.shiftLeft(e).subtract(BigIntegers.ONE));
    }

    /**
     * {@code ibz_sqrt_floor}: floor(sqrt(a)) for a >= 0, with bound ceil(bitsize(a) / 2) + 1 (1 for a = 0). sqrt may
     * alias a.
     */
    void sqrtFloor(Ibz sqrt, Ibz a)
    {
        int b = a.v.bitLength();
        if (b == 0)
        {
            set(sqrt, 0, 1);
            return;
        }
        sqrt.v = isqrt(a.v);
        sqrt.bitlen = (b + 1) / 2 + 1;
    }

    /** floor(sqrt(n)) for n > 0 by Newton's iteration from above. */
    static BigInteger isqrt(BigInteger n)
    {
        BigInteger x = BigIntegers.ONE.shiftLeft((n.bitLength() + 1) / 2);
        while (true)
        {
            BigInteger y = x.add(n.divide(x)).shiftRight(1);
            if (y.compareTo(x) >= 0)
            {
                return x;
            }
            x = y;
        }
    }

    /**
     * {@code ibz_sqrt_mod_p}: a square root of a modulo the odd prime p, in [0, p), with p's bound; returns whether a
     * is a square. For p = 3 mod 4 the root is a^((p+1)/4), written even when a is not a square. For p = 1 mod 4 it is
     * Tonelli-Shanks with a non-residue drawn from def, nothing is written on failure, and a = 0 fails, as in C.
     * sqrt may alias a.
     */
    boolean sqrtModP(Ibz sqrt, Ibz a, Ibz p, SQIsignPrng.Domain def)
    {
        int low = get(p) & 3;
        int pBits = p.bitlen;
        if (low == 3)
        {
            BigInteger e = p.v.add(BigIntegers.ONE).shiftRight(2);
            BigInteger s = a.v.modPow(e, p.v);
            boolean ok = s.multiply(s).mod(p.v).equals(a.v.mod(p.v));
            sqrt.v = s;
            sqrt.bitlen = pBits;
            return ok;
        }
        if (low != 1)
        {
            return false;
        }

        Ibz pm1 = new Ibz(), q = new Ibz(), qp1o2 = new Ibz(), z = new Ibz();
        sub(pm1, p, CONST_ONE);
        int s = twoAdic(pm1);
        div2exp(q, pm1, s);
        add(qp1o2, q, CONST_ONE);
        div2exp(qp1o2, qp1o2, 1);
        do
        {
            randInterval(z, CONST_ONE, pm1, def);
        }
        while (legendre(z, p) != -1);

        BigInteger P = p.v;
        BigInteger c = z.v.modPow(q.v, P);
        BigInteger t = a.v.modPow(q.v, P);
        BigInteger R = a.v.modPow(qp1o2.v, P);
        int M = s;
        while (!t.equals(BigIntegers.ONE))
        {
            BigInteger tmp = t;
            int i = 0;
            while (!tmp.equals(BigIntegers.ONE))
            {
                tmp = tmp.multiply(tmp).mod(P);
                i++;
                if (i >= M)
                {
                    return false;
                }
            }
            BigInteger b = c;
            for (int k = 0; k < M - i - 1; k++)
            {
                b = b.multiply(b).mod(P);
            }
            R = R.multiply(b).mod(P);
            BigInteger bsq = b.multiply(b).mod(P);
            t = t.multiply(bsq).mod(P);
            c = bsq;
            M = i;
        }
        sqrt.v = R;
        sqrt.bitlen = pBits;
        return true;
    }

    /**
     * {@code ibz_sqrt_m1_mod_verified}: for n = 1 mod 4, res = a^((n-1)/4) mod n with a the first of 34 small bases
     * with (n/a) = -1; returns whether res^2 = -1 mod n (res, with n's bound, is written only then).
     */
    static boolean sqrtM1ModVerified(Ibz res, Ibz n)
    {
        int a = findJacobiMinusOne(n.v);
        if (a == 0)
        {
            return false;
        }
        BigInteger N = n.v;
        BigInteger x = BigInteger.valueOf(a).modPow(N.shiftRight(2), N);
        if (!x.multiply(x).add(BigIntegers.ONE).mod(N).equals(BigIntegers.ZERO))
        {
            return false;
        }
        res.v = x;
        res.bitlen = n.bitlen;
        return true;
    }

    /** {@code qlapoty_find_jacobi_minus_one}: the first base a with (n/a) = -1, or 0. */
    private static int findJacobiMinusOne(BigInteger n)
    {
        for (int i = 0; i < JACOBI_BASES.length; i++)
        {
            int a = JACOBI_BASES[i];
            if (a == 2)
            {
                if ((n.intValue() & 7) == 5)
                {
                    return 2;
                }
                continue;
            }
            // a is an odd prime here, so the Jacobi symbol (n mod a / a) is the Legendre symbol (n/a), 0 if a | n
            if (jacobiSmall(n.mod(BigInteger.valueOf(a)).longValue(), a) == -1)
            {
                return a;
            }
        }
        return 0;
    }

    // ---- the probable-prime test (primality_test.h) -------------------------------------------------------------

    /**
     * {@code ibz_probab_prime}: sieve, strong Miller-Rabin to base 2, strong Lucas-Selfridge, then max(reps - 24, 0)
     * strong Miller-Rabin rounds with witnesses drawn from def in [2, n - 2]. A positive n's bound is first tightened
     * to bitsize + 1, which sets the size of those draws.
     */
    boolean probabPrime(Ibz n, int reps, SQIsignPrng.Domain def)
    {
        Ibz arg = n;
        if (isPositive(n))
        {
            int actual = bitsize(n);
            if (actual + 1 < n.bitlen)
            {
                arg = new Ibz();
                copyBits(arg, n.v, actual);
            }
        }
        return bpsw(arg, reps, def);
    }

    private boolean bpsw(Ibz n, int reps, SQIsignPrng.Domain def)
    {
        BigInteger N = n.v;
        if (N.compareTo(BigIntegers.TWO) < 0)
        {
            return false;
        }
        if (N.compareTo(BigInteger.valueOf(3)) <= 0)
        {
            return true;
        }
        if (!N.testBit(0))
        {
            return false;
        }
        boolean small = N.bitLength() <= 32;
        for (int i = 0; i < SIEVE_PRIMES.length; i++)
        {
            int q = SIEVE_PRIMES[i];
            if (N.mod(BigInteger.valueOf(q)).signum() == 0)
            {
                if (small && N.intValue() == q)
                {
                    continue;
                }
                return false;
            }
        }
        if (small && N.longValue() <= SIEVE_BOUND)
        {
            return true;
        }

        if (!millerRabin(N, BigIntegers.TWO))
        {
            return false;
        }
        if (!strongLucas(N))
        {
            return false;
        }
        int extra = reps > 24 ? reps - 24 : 0;
        if (extra == 0)
        {
            return true;
        }
        Ibz nm2 = new Ibz();
        sub(nm2, n, CONST_TWO);
        for (int r = 0; r < extra; r++)
        {
            Ibz a = new Ibz();
            randInterval(a, CONST_TWO, nm2, def);
            if (!millerRabin(N, a.v))
            {
                return false;
            }
        }
        return true;
    }

    /** {@code probprime_mr_round_internal}: one strong Miller-Rabin round to the base x. */
    private static boolean millerRabin(BigInteger n, BigInteger x)
    {
        BigInteger nm1 = n.subtract(BigIntegers.ONE);
        int s = nm1.getLowestSetBit();
        BigInteger d = nm1.shiftRight(s);
        BigInteger y = x.modPow(d, n);
        if (y.equals(BigIntegers.ONE) || y.equals(nm1))
        {
            return true;
        }
        for (int r = 1; r < s; r++)
        {
            y = y.multiply(y).mod(n);
            if (y.equals(nm1))
            {
                return true;
            }
            if (y.equals(BigIntegers.ONE))
            {
                return false;
            }
        }
        return false;
    }

    /** {@code probprime_strong_lucas_internal}: the strong Lucas-Selfridge test (P = 1, D = 5, -7, 9, ...). */
    private static boolean strongLucas(BigInteger n)
    {
        BigInteger root = isqrt(n);
        if (root.multiply(root).equals(n))
        {
            return false;
        }

        long dAbs = 5;
        long Q;
        while (true)
        {
            long r = n.mod(BigInteger.valueOf(dAbs)).longValue();
            if (r == 0)
            {
                return false;
            }
            int j = jacobiSmall(r, dAbs);
            if (j == 0)
            {
                return false;
            }
            if (j == -1)
            {
                Q = ((dAbs & 2) != 0) ? (dAbs >> 2) + 1 : -(dAbs >> 2);
                break;
            }
            dAbs += 2;
            if (dAbs > 1000001)
            {
                return false;
            }
        }

        BigInteger np1 = n.add(BigIntegers.ONE);
        int s = np1.getLowestSetBit();
        BigInteger d = np1.shiftRight(s);

        BigInteger qMod = BigInteger.valueOf(Q).mod(n);
        BigInteger m2q = BigInteger.valueOf(-2 * Q).mod(n);
        BigInteger U = BigIntegers.ONE, V = BigIntegers.ONE, Qk = qMod;
        for (int pos = d.bitLength() - 2; pos >= 0; pos--)
        {
            U = U.multiply(V).mod(n);
            V = V.multiply(V).subtract(Qk.shiftLeft(1)).mod(n);
            Qk = Qk.multiply(Qk).mod(n);
            if (d.testBit(pos))
            {
                BigInteger oldU = U;
                U = half(U.add(V).mod(n), n);
                V = U.add(oldU.multiply(m2q)).mod(n);
                Qk = Qk.multiply(qMod).mod(n);
            }
        }
        if (U.signum() == 0)
        {
            return true;
        }
        for (int r = 0; r < s; r++)
        {
            if (V.signum() == 0)
            {
                return true;
            }
            if (r + 1 < s)
            {
                V = V.multiply(V).subtract(Qk.shiftLeft(1)).mod(n);
                Qk = Qk.multiply(Qk).mod(n);
            }
        }
        return false;
    }

    /** x / 2 modulo the odd n, for x in [0, n). */
    private static BigInteger half(BigInteger x, BigInteger n)
    {
        return (x.testBit(0) ? x.add(n) : x).shiftRight(1);
    }

    /** {@code probprime_jacobi_u64_internal}: the Jacobi symbol (a/n) for odd n. */
    private static int jacobiSmall(long a, long n)
    {
        if (n == 0 || (n & 1) == 0)
        {
            return 0;
        }
        a %= n;
        int sign = 1;
        while (a != 0)
        {
            while ((a & 1) == 0)
            {
                a >>= 1;
                long r = n & 7;
                if (r == 3 || r == 5)
                {
                    sign = -sign;
                }
            }
            long t = a;
            a = n;
            n = t;
            if ((a & 3) == 3 && (n & 3) == 3)
            {
                sign = -sign;
            }
            a %= n;
        }
        return n == 1 ? sign : 0;
    }
}
