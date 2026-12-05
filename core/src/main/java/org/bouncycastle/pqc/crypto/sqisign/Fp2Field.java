package org.bouncycastle.pqc.crypto.sqisign;

import java.math.BigInteger;

import org.bouncycastle.math.raw.Mod;
import org.bouncycastle.util.BigIntegers;
import org.bouncycastle.util.Integers;

/**
 * Arithmetic in GF(p) and in GF(p^2) = GF(p)[i]/(i^2 + 1) for the SQIsign v3 primes p = c * 2^f - 1 (so p = 3 mod 4),
 * p324_3, p500_27 and p664_17. Port of {@code src/gf/ref/lvlx/fp2.c} and of the {@code fp_*} API over the per-prime
 * modular arithmetic in {@code src/gf/ref/<set>/fp_<set>_64.inc}; one instance serves each parameter set.
 * <p>
 * Elements live in {@link Fp} / {@link Fp2} cells in Montgomery form, as in C: a cell holds a representative v of
 * x R mod p with 0 &lt;= v &lt; 2p, in nl limbs of radix 2^r (r = 28, 29, 28 and nl = 12, 18, 24, so R = 2^336, 2^522
 * and 2^672), the low nl - 1 limbs in [0, 2^r) and the top limb holding v &gt;&gt; r (nl - 1); the limbs above nl stay
 * zero. Multiplication, addition and subtraction are the generated kernels {@link FpP324}, {@link FpP500} and
 * {@link FpP664}, which take and return this form, and every other operation is built on them. C uses another R and
 * other limbs, which no output can see.
 * </p>
 * <p>
 * The canonical value in [0, p), the element itself, is computed only where an output depends on it: in
 * {@link #fpEncode}, in the order {@link #fp2LessThan}, in the tests for zero, one and equality (zero has the
 * representatives 0 and p, one has R mod p and R mod p + p) and in the inversion. So every output agrees with C's.
 * Where an operation's result is not fixed by the mathematics alone - which square root {@link #fp2Sqrt(Fp2)}
 * returns, and what the square roots return for a non-square - the C formula is followed step for step.
 * </p>
 * <p>
 * As in C, every operation except {@link #fp2PowVartime} runs in time independent of the values of its operands: the
 * kernels and the limb loops have bounds fixed by p, products are reduced without division, canonicalisation,
 * comparisons and selections are computed with masks, and inversion uses the constant-time safegcd of
 * {@link Mod#modOddInverse}. The one other branch, on which kernel class serves p, depends on p alone. The
 * exponentiations behind the square roots and the quadratic residue test follow a fixed chain that depends only on p.
 * </p>
 * <p>
 * Names and argument order follow the C functions: {@code fp2_mul(x, y, z)} is {@link #fp2Mul(Fp2, Fp2, Fp2)}, the
 * output first; outputs may alias inputs except where a method says otherwise. Predicates return masks, 0xFFFFFFFF
 * for true and 0 for false, and {@code ctl} arguments take the values the C functions take.
 * </p>
 * <p>
 * {@link #fp2Inv}, {@link #fp2Sqrt}, {@link #fp2SqrtVerify}, {@link #fp2BatchedInv} and {@link #fp2PowVartime} zero
 * the cells they allocate before they return, since {@link EcPairing} calls them on values derived from the secret
 * torsion basis. The other operations, the multiplication and squaring among them, do not zero their working cells.
 * </p>
 */
final class Fp2Field
{
    private static final long M = 0xFFFFFFFFL;

    /** The prime p. */
    final BigInteger p;
    /** {@code FP_ENCODED_BYTES}: bytes of the little-endian encoding of an element of GF(p). */
    final int encodedBytes;
    /** {@code FP2_ENCODED_BYTES}. */
    final int fp2EncodedBytes;

    /** p = c * 2^f - 1. */
    private final int c;
    private final int f;
    /** Which kernel class serves p: 0 for {@link FpP324}, 1 for {@link FpP500}, 2 for {@link FpP664}. */
    private final int kSel;
    /** The representation's radix 2^r and number of limbs nl, and 2^r - 1. */
    private final int r;
    private final int nl;
    private final int rMask;
    /** p in the radix limbs. */
    private final int[] pR;
    /** The integer 0, which {@link #fpNeg} subtracts from. */
    private final int[] zero;
    /** The integer 1: multiplying by it takes an element out of Montgomery form, to a value in [0, p]. */
    private final int[] intOne;
    /** R mod p, one in Montgomery form. */
    private final int[] montOne;
    /** R^2 mod p: multiplying an integer below 2p by it puts the integer into Montgomery form. */
    private final int[] montR2;
    /** R^3 mod p: multiplying (x R)^-1 by it gives x^-1 in Montgomery form. */
    private final int[] montR3;
    /** p in 32-bit limbs, for {@link Mod#modOddInverse}, and their number. */
    private final int[] p32;
    private final int n32;
    /** R^-1 mod p, for {@link #fpToBigInteger}. */
    private final BigInteger rInv;

    Fp2Field(BigInteger p)
    {
        BigInteger pPlus1 = p.add(BigIntegers.ONE);
        int f = pPlus1.getLowestSetBit();
        BigInteger c = pPlus1.shiftRight(f);
        // the primes the kernels are generated for
        if (f == 324 && c.equals(BigInteger.valueOf(3)))
        {
            this.kSel = 0;
        }
        else if (f == 500 && c.equals(BigInteger.valueOf(27)))
        {
            this.kSel = 1;
        }
        else if (f == 664 && c.equals(BigInteger.valueOf(17)))
        {
            this.kSel = 2;
        }
        else
        {
            throw new IllegalArgumentException("unsupported prime");
        }
        this.p = p;
        this.encodedBytes = (p.bitLength() + 7) / 8;
        this.fp2EncodedBytes = 2 * encodedBytes;
        this.c = c.intValue();
        this.f = f;
        this.r = kSel == 1 ? 29 : 28;
        this.nl = kSel == 0 ? 12 : (kSel == 1 ? 18 : 24);
        this.rMask = (1 << r) - 1;

        BigInteger R = BigIntegers.ONE.shiftLeft(r * nl);
        this.pR = radix(p);
        this.zero = new int[nl];
        this.intOne = radix(BigIntegers.ONE);
        this.montOne = radix(R.mod(p));
        this.montR2 = radix(R.multiply(R).mod(p));
        this.montR3 = radix(R.multiply(R).multiply(R).mod(p));
        this.n32 = (p.bitLength() + 31) >>> 5;
        this.p32 = new int[n32];
        for (int i = 0; i < n32; i++)
        {
            p32[i] = p.shiftRight(32 * i).intValue();
        }
        this.rInv = R.modInverse(p);
    }

    /** v, which must lie in [0, 2^(r nl)), in the radix limbs; not constant time, for constants. */
    private int[] radix(BigInteger v)
    {
        int[] out = new int[nl];
        for (int i = 0; i < nl - 1; i++)
        {
            out[i] = v.intValue() & rMask;
            v = v.shiftRight(r);
        }
        out[nl - 1] = v.intValue();
        return out;
    }

    // ---- limb arithmetic ---------------------------------------------------------------------------------------

    /** 0xFFFFFFFF when z == 0, else 0. */
    private static int isZeroMask(int z)
    {
        return ((z | -z) >> 31) ^ -1;
    }

    /** z = x y / R mod p. */
    private void mul(int[] z, int[] x, int[] y)
    {
        if (kSel == 0)
        {
            FpP324.mul(x, y, z);
        }
        else if (kSel == 1)
        {
            FpP500.mul(x, y, z);
        }
        else
        {
            FpP664.mul(x, y, z);
        }
    }

    private void sqr(int[] z, int[] x)
    {
        mul(z, x, x);
    }

    /** z = x + y mod p. */
    private void add(int[] z, int[] x, int[] y)
    {
        if (kSel == 0)
        {
            FpP324.add(x, y, z);
        }
        else if (kSel == 1)
        {
            FpP500.add(x, y, z);
        }
        else
        {
            FpP664.add(x, y, z);
        }
    }

    /** z = x - y mod p. */
    private void sub(int[] z, int[] x, int[] y)
    {
        if (kSel == 0)
        {
            FpP324.sub(x, y, z);
        }
        else if (kSel == 1)
        {
            FpP500.sub(x, y, z);
        }
        else
        {
            FpP664.sub(x, y, z);
        }
    }

    /** 0xFFFFFFFF when the value of the radix limbs t, normalised, is below p, else 0. */
    private int belowP(int[] t)
    {
        long b = 0;
        for (int i = 0; i < nl - 1; i++)
        {
            b += (long)t[i] - pR[i];
            b >>= r;
        }
        b += (long)t[nl - 1] - pR[nl - 1];
        return (int)(b >> 63);
    }

    /** dst = src mod p for normalised radix limbs src below 2p: src - p when src &gt;= p, else src. */
    private void canon(int[] dst, int[] src)
    {
        int s = ~belowP(src);
        long b = 0;
        for (int i = 0; i < nl - 1; i++)
        {
            b += (long)src[i] - (pR[i] & s);
            dst[i] = (int)b & rMask;
            b >>= r;
        }
        dst[nl - 1] = (int)(b + src[nl - 1] - (pR[nl - 1] & s));
    }

    /** dst = the canonical value of the element a, in [0, p): out of Montgomery form into [0, p], then mod p. */
    private void value(int[] dst, int[] a)
    {
        mul(dst, a, intOne);
        canon(dst, dst);
    }

    /**
     * w[0..n32) = the radix limbs t as 32-bit words, for t &lt; 2^(32 n32). Word k gathers the bits of limbs j to
     * j + 2, j = 32k / r: as r &gt;= 28, three limbs always cover 32 bits. The indices depend only on p.
     */
    private void toWords(int[] t, int[] w)
    {
        int[] u = new int[nl + 2];
        System.arraycopy(t, 0, u, 0, nl);
        for (int k = 0; k < n32; k++)
        {
            int bit = 32 * k, j = bit / r, s = bit - j * r;
            long x = ((u[j] & M) >>> s) | ((u[j + 1] & M) << (r - s)) | ((u[j + 2] & M) << (2 * r - s));
            w[k] = (int)x;
        }
    }

    /** t[0..nl) = the 32-bit words w[0..n32), w &lt; 2^(r nl), as normalised radix limbs; w has a zero word n32. */
    private void fromWords(int[] w, int[] t)
    {
        for (int j = 0; j < nl; j++)
        {
            int bit = r * j, k = bit >>> 5, s = bit & 31;
            long x = ((w[k] & M) >>> s) | ((w[k + 1] & M) << (32 - s));
            t[j] = (int)x & rMask;
        }
    }

    /** z = x^e for a public exponent e >= 1. */
    private void powSmall(int[] z, int[] x, int e)
    {
        int[] t = new int[nl];
        System.arraycopy(x, 0, t, 0, nl);
        for (int bit = 30 - Integers.numberOfLeadingZeros(e); bit >= 0; bit--)
        {
            sqr(t, t);
            if (((e >>> bit) & 1) != 0)
            {
                mul(t, t, x);
            }
        }
        System.arraycopy(t, 0, z, 0, nl);
    }

    /**
     * z = x^((p - 3) / 4), the progenitor from which C derives the inverse, the square root and the quadratic residue
     * test. As (p - 3) / 4 = c 2^(f - 2) - 1 = c (2^(f - 2) - 1) + (c - 1), it is y^c x^(c - 1) for
     * y = x^(2^(f - 2) - 1), and y comes from the usual chain for 2^k - 1. The sequence of operations depends only on
     * p.
     */
    private void progenitor(int[] z, int[] x)
    {
        int k = f - 2;
        int[] y = new int[nl], u = new int[nl];
        System.arraycopy(x, 0, y, 0, nl);
        int j = 1;
        for (int bit = 30 - Integers.numberOfLeadingZeros(k); bit >= 0; bit--)
        {
            // y = x^(2^j - 1) -> x^(2^(2j) - 1)
            System.arraycopy(y, 0, u, 0, nl);
            for (int i = 0; i < j; i++)
            {
                sqr(u, u);
            }
            mul(y, u, y);
            j <<= 1;
            if (((k >>> bit) & 1) != 0)
            {
                // -> x^(2^(j + 1) - 1)
                sqr(y, y);
                mul(y, y, x);
                j++;
            }
        }
        powSmall(u, y, c);
        powSmall(y, x, c - 1);
        mul(z, u, y);
    }

    /** 0xFFFFFFFF when the element is zero, that is when the representative a is 0 or p. */
    private int isZero(int[] a)
    {
        int d0 = 0, dp = 0;
        for (int i = 0; i < nl; i++)
        {
            d0 |= a[i];
            dp |= a[i] ^ pR[i];
        }
        return isZeroMask(d0) | isZeroMask(dp);
    }

    /** 0xFFFFFFFF when the element is one, that is when the representative a is R mod p or R mod p + p. */
    private int isOne(int[] a)
    {
        int[] t = new int[nl];
        canon(t, a);
        int d = 0;
        for (int i = 0; i < nl; i++)
        {
            d |= t[i] ^ montOne[i];
        }
        return isZeroMask(d);
    }

    // ---- GF(p): fp.h ---------------------------------------------------------------------------------------------

    void fpSetZero(Fp x)
    {
        int[] v = x.v;
        for (int i = 0; i < nl; i++)
        {
            v[i] = 0;
        }
    }

    void fpSetOne(Fp x)
    {
        System.arraycopy(montOne, 0, x.v, 0, nl);
    }

    /** val as normalised radix limbs, an integer below 2^32 &lt; 2p; {@code val} is read as unsigned. */
    private int[] small(int val)
    {
        int[] t = new int[nl];
        t[0] = val & rMask;
        t[1] = val >>> r;
        return t;
    }

    /** {@code fp_set_small}; {@code val} is read as an unsigned 32-bit integer. */
    void fpSetSmall(Fp x, int val)
    {
        mul(x.v, small(val), montR2);
    }

    /** {@code fp_mul_small}; {@code val} is read as an unsigned 32-bit integer. */
    void fpMulSmall(Fp x, Fp a, int val)
    {
        int[] t = small(val);
        mul(t, t, montR2);
        mul(x.v, a.v, t);
    }

    int fpIsEqual(Fp a, Fp b)
    {
        int[] t = new int[nl];
        sub(t, a.v, b.v);
        return isZero(t);
    }

    int fpIsZero(Fp a)
    {
        return isZero(a.v);
    }

    void fpCopy(Fp out, Fp a)
    {
        System.arraycopy(a.v, 0, out.v, 0, nl);
    }

    /** {@code fp_encode}: {@link #encodedBytes} bytes of the canonical value, little endian. */
    void fpEncode(byte[] dst, int off, Fp a)
    {
        int[] t = new int[nl];
        value(t, a.v);
        int[] w = new int[n32];
        toWords(t, w);
        for (int i = 0; i < encodedBytes; i++)
        {
            dst[off + i] = (byte)(w[i >>> 2] >>> ((i & 3) << 3));
        }
    }

    /**
     * {@code fp_decode}: reads {@link #encodedBytes} little-endian bytes. Returns 0xFFFFFFFF when the value is below
     * p; otherwise sets {@code d} to zero and returns 0. The value is cleared before it is brought into Montgomery
     * form, so the multiplication only ever sees an integer below p.
     */
    int fpDecode(Fp d, byte[] src, int off)
    {
        int[] w = new int[n32 + 1];
        for (int i = 0; i < encodedBytes; i++)
        {
            w[i >>> 2] |= (src[off + i] & 0xFF) << ((i & 3) << 3);
        }
        int[] t = new int[nl];
        fromWords(w, t);
        int below = belowP(t);
        for (int i = 0; i < nl; i++)
        {
            t[i] &= below;
        }
        mul(d.v, t, montR2);
        return below;
    }

    /** {@code fp_select}: d = a0 if ctl == 0, d = a1 if ctl == 0xFFFFFFFF (the only values C allows). */
    void fpSelect(Fp d, Fp a0, Fp a1, int ctl)
    {
        int[] x = a0.v, y = a1.v, z = d.v;
        for (int i = 0; i < nl; i++)
        {
            z[i] = x[i] ^ (ctl & (x[i] ^ y[i]));
        }
    }

    /** {@code fp_cswap}: swaps a and b when the low bit of ctl is set. */
    void fpCswap(Fp a, Fp b, int ctl)
    {
        int mask = -(ctl & 1);
        int[] x = a.v, y = b.v;
        for (int i = 0; i < nl; i++)
        {
            int t = mask & (x[i] ^ y[i]);
            x[i] ^= t;
            y[i] ^= t;
        }
    }

    void fpAdd(Fp out, Fp a, Fp b)
    {
        add(out.v, a.v, b.v);
    }

    void fpSub(Fp out, Fp a, Fp b)
    {
        sub(out.v, a.v, b.v);
    }

    void fpNeg(Fp out, Fp a)
    {
        sub(out.v, zero, a.v);
    }

    void fpSqr(Fp out, Fp a)
    {
        sqr(out.v, a.v);
    }

    void fpMul(Fp out, Fp a, Fp b)
    {
        mul(out.v, a.v, b.v);
    }

    /**
     * {@code fp_inv}: x = 1/x in place, and 0 for 0 (the C code computes x^(p-2)). The inverse of the canonical
     * x R mod p is x^-1 R^-1, and the multiplication by R^3 mod p brings that to x^-1 R.
     */
    void fpInv(Fp x)
    {
        int[] t = new int[nl];
        canon(t, x.v);
        int d = 0;
        for (int i = 0; i < nl; i++)
        {
            d |= t[i];
        }
        int keep = ~isZeroMask(d);
        int[] w = new int[n32 + 1], z = new int[n32 + 1];
        toWords(t, w);
        Mod.modOddInverse(p32, w, z);
        fromWordsMasked(z, t, keep);
        mul(x.v, t, montR3);
    }

    /**
     * t[0..nl) = {@link #fromWords}(w) with every limb ANDed with keep. fpInv applies its zero mask here, during the
     * conversion, rather than in a second pass over the words. Keep the mask inside this loop.
     */
    private void fromWordsMasked(int[] w, int[] t, int keep)
    {
        for (int j = 0; j < nl; j++)
        {
            int bit = r * j, k = bit >>> 5, s = bit & 31;
            long x = ((w[k] & M) >>> s) | ((w[k + 1] & M) << (32 - s));
            t[j] = (int)x & rMask & keep;
        }
    }

    /** {@code fp_is_square}: 0xFFFFFFFF when a is a square in GF(p), zero included (a^((p-1)/2) is 1 or a is 0). */
    int fpIsSquare(Fp a)
    {
        int[] t = new int[nl];
        progenitor(t, a.v);
        sqr(t, t);
        mul(t, t, a.v);
        return isOne(t) | isZero(a.v);
    }

    /** {@code fp_sqrt}: a = a^((p+1)/4) in place, a square root when a is a square. */
    void fpSqrt(Fp a)
    {
        int[] t = new int[nl];
        progenitor(t, a.v);
        mul(a.v, t, a.v);
    }

    /**
     * {@code fp_half}: v / 2 for the representative v, plus p first when v is odd. Halving the representative halves
     * the element, Montgomery form or not, and (v + p) / 2 &lt; 3p / 2 keeps the result below 2p.
     */
    void fpHalf(Fp out, Fp a)
    {
        int[] x = a.v, z = out.v;
        int odd = -(x[0] & 1);
        int[] t = new int[nl];
        long carry = 0;
        for (int i = 0; i < nl - 1; i++)
        {
            carry += (long)x[i] + (pR[i] & odd);
            t[i] = (int)carry & rMask;
            carry >>= r;
        }
        t[nl - 1] = (int)(carry + x[nl - 1] + (pR[nl - 1] & odd));
        for (int i = 0; i < nl - 1; i++)
        {
            z[i] = (t[i] >>> 1) | ((t[i + 1] & 1) << (r - 1));
        }
        z[nl - 1] = t[nl - 1] >>> 1;
    }

    /** {@code fp_exp3div4}: out = a^((p-3)/4). */
    void fpExp3Div4(Fp out, Fp a)
    {
        progenitor(out.v, a.v);
    }

    /** A new cell holding x mod p; not constant time, for constants and tests. */
    Fp fpFromBigInteger(BigInteger x)
    {
        Fp out = new Fp();
        System.arraycopy(radix(x.mod(p).shiftLeft(r * nl).mod(p)), 0, out.v, 0, nl);
        return out;
    }

    /** The value of {@code a}, in [0, p); not constant time, for constants and tests. */
    BigInteger fpToBigInteger(Fp a)
    {
        BigInteger v = BigIntegers.ZERO;
        for (int i = nl - 1; i >= 0; i--)
        {
            v = v.shiftLeft(r).add(BigInteger.valueOf(a.v[i] & M));
        }
        return v.multiply(rInv).mod(p);
    }

    // ---- GF(p^2): fp2.h ------------------------------------------------------------------------------------------

    /** {@code fp2_set_small}; {@code val} is read as an unsigned 32-bit integer. */
    void fp2SetSmall(Fp2 x, int val)
    {
        fpSetSmall(x.re, val);
        fpSetZero(x.im);
    }

    /** {@code fp2_mul_small}; {@code m} is read as an unsigned 32-bit integer. */
    void fp2MulSmall(Fp2 x, Fp2 y, int m)
    {
        fpMulSmall(x.re, y.re, m);
        fpMulSmall(x.im, y.im, m);
    }

    void fp2SetOne(Fp2 x)
    {
        fpSetOne(x.re);
        fpSetZero(x.im);
    }

    void fp2SetZero(Fp2 x)
    {
        fpSetZero(x.re);
        fpSetZero(x.im);
    }

    int fp2IsZero(Fp2 a)
    {
        return fpIsZero(a.re) & fpIsZero(a.im);
    }

    int fp2IsEqual(Fp2 a, Fp2 b)
    {
        return fpIsEqual(a.re, b.re) & fpIsEqual(a.im, b.im);
    }

    int fp2IsOne(Fp2 a)
    {
        return isOne(a.re.v) & fpIsZero(a.im);
    }

    void fp2Copy(Fp2 x, Fp2 y)
    {
        fpCopy(x.re, y.re);
        fpCopy(x.im, y.im);
    }

    void fp2Add(Fp2 x, Fp2 y, Fp2 z)
    {
        fpAdd(x.re, y.re, z.re);
        fpAdd(x.im, y.im, z.im);
    }

    void fp2AddOne(Fp2 x, Fp2 y)
    {
        Fp one = new Fp();
        fpSetOne(one);
        fpAdd(x.re, y.re, one);
        fpCopy(x.im, y.im);
    }

    void fp2Sub(Fp2 x, Fp2 y, Fp2 z)
    {
        fpSub(x.re, y.re, z.re);
        fpSub(x.im, y.im, z.im);
    }

    void fp2Neg(Fp2 x, Fp2 y)
    {
        fpNeg(x.re, y.re);
        fpNeg(x.im, y.im);
    }

    /** {@code fp2_mul}: (a + bi)(c + di) = (ac - bd) + ((a + b)(c + d) - ac - bd)i. */
    void fp2Mul(Fp2 x, Fp2 y, Fp2 z)
    {
        Fp t0 = new Fp(), t1 = new Fp(), ac = new Fp();
        fpAdd(t0, y.re, y.im);
        fpAdd(t1, z.re, z.im);
        fpMul(t0, t0, t1);
        fpMul(t1, y.im, z.im);
        fpMul(ac, y.re, z.re);
        fpSub(x.im, t0, t1);
        fpSub(x.im, x.im, ac);
        fpSub(x.re, ac, t1);
    }

    /** {@code fp2_sqr}: (a + bi)^2 = (a + b)(a - b) + 2ab i. */
    void fp2Sqr(Fp2 x, Fp2 y)
    {
        Fp sum = new Fp(), diff = new Fp();
        fpAdd(sum, y.re, y.im);
        fpSub(diff, y.re, y.im);
        fpMul(x.im, y.re, y.im);
        fpAdd(x.im, x.im, x.im);
        fpMul(x.re, sum, diff);
    }

    /**
     * {@code fp2_mul_by_i}: x = -i * y when ctl == 0 and x = i * y when ctl == 1. As in C, x must not alias y when
     * ctl == 1 (the real part is written before the imaginary part reads y).
     */
    void fp2MulByI(Fp2 x, Fp2 y, int ctl)
    {
        Fp t0 = new Fp(), t1 = new Fp();
        fpNeg(t0, y.re);
        fpNeg(t1, y.im);
        fpSelect(x.re, y.im, t1, -ctl);
        fpSelect(x.im, t0, y.re, -ctl);
    }

    /** {@code fp2_frob}: the Frobenius a + bi -> a - bi. */
    void fp2Frob(Fp2 out, Fp2 in)
    {
        fpCopy(out.re, in.re);
        fpNeg(out.im, in.im);
    }

    /** {@code fp2_inv}: x = 1/x in place, and 0 for 0. */
    void fp2Inv(Fp2 x)
    {
        Fp t0 = new Fp(), t1 = new Fp();
        fpSqr(t0, x.re);
        fpSqr(t1, x.im);
        fpAdd(t0, t0, t1);
        fpInv(t0);
        fpMul(x.re, x.re, t0);
        fpMul(x.im, x.im, t0);
        fpNeg(x.im, x.im);

        t0.clear();
        t1.clear();
    }

    /** {@code fp2_is_square}: whether the norm re^2 + im^2 is a square in GF(p). */
    int fp2IsSquare(Fp2 x)
    {
        Fp t0 = new Fp(), t1 = new Fp();
        fpSqr(t0, x.re);
        fpSqr(t1, x.im);
        fpAdd(t0, t0, t1);
        return fpIsSquare(t0);
    }

    /**
     * {@code fp2_sqrt}: a square root of a, in place, by the method of Aardal et al. (eprint 2024/1563) exactly as the
     * C code computes it, without normalising the sign of the root. The result for a non-square is whatever the same
     * steps produce.
     */
    void fp2Sqrt(Fp2 a)
    {
        Fp x0 = new Fp(), x1 = new Fp(), t0 = new Fp(), t1 = new Fp();

        // x0 = delta = sqrt(a0^2 + a1^2)
        fpSqr(x0, a.re);
        fpSqr(x1, a.im);
        fpAdd(x0, x0, x1);
        fpSqrt(x0);
        // if a1 = 0, delta may be -a0, which would make x0 = 0 below: restore delta = a0
        fpSelect(x0, x0, a.re, fpIsZero(a.im));
        // x0 = delta + a0, t0 = 2 * x0
        fpAdd(x0, x0, a.re);
        fpAdd(t0, x0, x0);

        // x1 = t0^((p-3)/4)
        fpExp3Div4(x1, t0);

        // x0 = x0 * x1, x1 = x1 * a1, t1 = (2 x0)^2
        fpMul(x0, x0, x1);
        fpMul(x1, x1, a.im);
        fpAdd(t1, x0, x0);
        fpSqr(t1, t1);
        // if t1 = t0 the root is x0 + x1 i, otherwise x1 - x0 i
        fpSub(t0, t0, t1);
        int eq = fpIsZero(t0);
        fpNeg(t1, x0);
        fpCopy(t0, x1);
        fpSelect(a.re, t0, x0, eq);
        fpSelect(a.im, t1, x1, eq);

        x0.clear();
        x1.clear();
        t0.clear();
        t1.clear();
    }

    /** {@code fp2_sqrt_verify}: a = sqrt(a) in place; returns 0xFFFFFFFF when the result squares to the input. */
    int fp2SqrtVerify(Fp2 a)
    {
        Fp2 t0 = new Fp2(), t1 = new Fp2();
        fp2Copy(t0, a);
        fp2Sqrt(a);
        fp2Sqr(t1, a);
        int eq = fp2IsEqual(t0, t1);

        t0.clear();
        t1.clear();
        return eq;
    }

    void fp2Half(Fp2 x, Fp2 y)
    {
        fpHalf(x.re, y.re);
        fpHalf(x.im, y.im);
    }

    /**
     * {@code fp2_batched_inv}: inverts x[0..len) in place with one field inversion (Montgomery's trick). As in C, a
     * zero element makes every output zero.
     */
    void fp2BatchedInv(Fp2[] x, int len)
    {
        Fp2[] t1 = new Fp2[len];
        Fp2[] t2 = new Fp2[len];
        for (int i = 0; i < len; i++)
        {
            t1[i] = new Fp2();
            t2[i] = new Fp2();
        }
        Fp2 inverse = new Fp2();

        // t1 = x0, x0 x1, ..., x0 x1 ... x(n-1)
        fp2Copy(t1[0], x[0]);
        for (int i = 1; i < len; i++)
        {
            fp2Mul(t1[i], t1[i - 1], x[i]);
        }

        // inverse = 1 / (x0 x1 ... x(n-1))
        fp2Copy(inverse, t1[len - 1]);
        fp2Inv(inverse);

        // t2 = 1 / (x0 ... x(n-1)), 1 / (x0 ... x(n-2)), ..., 1 / x0
        fp2Copy(t2[0], inverse);
        for (int i = 1; i < len; i++)
        {
            fp2Mul(t2[i], t2[i - 1], x[len - i]);
        }

        fp2Copy(x[0], t2[len - 1]);
        for (int i = 1; i < len; i++)
        {
            fp2Mul(x[i], t1[i - 1], t2[len - i - 1]);
        }

        for (int i = 0; i < len; i++)
        {
            t1[i].clear();
            t2[i].clear();
        }
        inverse.clear();
    }

    /**
     * {@code fp2_pow_vartime}: out = x^exp for exp >= 0, by square and multiply over the bits of exp. As in C this is
     * not constant time and takes only public exponents. The C function also squares over the leading zero bits of
     * its digit array, which does not change the result.
     */
    void fp2PowVartime(Fp2 out, Fp2 x, BigInteger exp)
    {
        Fp2 acc = new Fp2();
        fp2Copy(acc, x);
        fp2SetOne(out);
        int bits = exp.bitLength();
        for (int i = 0; i < bits; i++)
        {
            if (exp.testBit(i))
            {
                fp2Mul(out, out, acc);
            }
            fp2Sqr(acc, acc);
        }

        acc.clear();
    }

    /** {@code fp2_encode}: re then im, {@link #encodedBytes} little-endian bytes each. */
    void fp2Encode(byte[] dst, int off, Fp2 a)
    {
        fpEncode(dst, off, a.re);
        fpEncode(dst, off + encodedBytes, a.im);
    }

    /** {@code fp2_decode}: decodes each half as {@link #fpDecode} does and returns the AND of the two masks. */
    int fp2Decode(Fp2 d, byte[] src, int off)
    {
        int re = fpDecode(d.re, src, off);
        int im = fpDecode(d.im, src, off + encodedBytes);
        return re & im;
    }

    void fp2Select(Fp2 d, Fp2 a0, Fp2 a1, int ctl)
    {
        fpSelect(d.re, a0.re, a1.re, ctl);
        fpSelect(d.im, a0.im, a1.im, ctl);
    }

    void fp2Cswap(Fp2 a, Fp2 b, int ctl)
    {
        fpCswap(a.re, b.re, ctl);
        fpCswap(a.im, b.im, ctl);
    }

    /**
     * {@code fp2_less_than}: 0xFFFFFFFF when x1 &lt; x2 as little-endian integers of their encodings re || im, that is
     * when im(x1) &lt; im(x2), or the imaginary parts are equal and re(x1) &lt; re(x2). Every radix limb of a
     * canonical value is below 2^r, so the borrow of x1 - x2 over the limbs of the canonical values, re then im, gives
     * what C's byte loop gives.
     */
    int fp2LessThan(Fp2 x1, Fp2 x2)
    {
        int[] a = new int[nl], b = new int[nl];
        long borrow = 0;
        value(a, x1.re.v);
        value(b, x2.re.v);
        for (int i = 0; i < nl; i++)
        {
            borrow += (long)a[i] - b[i];
            borrow >>= r;
        }
        value(a, x1.im.v);
        value(b, x2.im.v);
        for (int i = 0; i < nl; i++)
        {
            borrow += (long)a[i] - b[i];
            borrow >>= r;
        }
        return (int)borrow;
    }
}
