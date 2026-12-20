package org.bouncycastle.pqc.crypto.mike;

import org.bouncycastle.math.raw.Mod;
import org.bouncycastle.math.raw.Nat;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Integers;
import org.bouncycastle.util.Pack;

/** Fp in Montgomery form and Fp[i] with i^2 = -1. All six primes have p = c * 2^f - 1. */
final class MIKEField
{
    private static final long M = 0xFFFFFFFFL;
    final int c, f, bytes, n;
    private final int[] p, r2, unit;
    private final long lo, hi;
    private final Fp r3;
    final Fp zero, one;
    final Fp2 zero2, one2;

    // The parameter field and cached public points are immutable. Secret operations
    // each have their own field, sharing only read-only constants with that field.
    final int[] product;
    private Fp[] scratch;
    private int used;

    MIKEField(int c, int f)
    {
        this.c = c;
        this.f = f;
        bytes = (f + Integers.bitLength(c) + 7) >>> 3;
        n = (bytes + 3) >>> 2;
        p = new int[n];
        long high = (long)c << (f - 32 * (n - 2));
        lo = high & M;
        hi = high >>> 32;
        p[n - 2] = (int)lo;
        p[n - 1] = (int)hi;
        Nat.dec(n, p);
        unit = new int[n];
        product = null;
        unit[0] = 1;
        r2 = unit.clone();
        for (int i = 0; i < 64 * n; ++i)
        {
            add(r2, r2, r2);
        }
        r3 = new Fp(r2).mul(new Fp(r2));
        zero = new Fp(new int[n]);
        one = small(1);
        zero2 = new Fp2(zero, zero);
        one2 = new Fp2(one, zero);
    }

    MIKEField(MIKEField base)
    {
        c = base.c;
        f = base.f;
        bytes = base.bytes;
        n = base.n;
        p = base.p;
        lo = base.lo;
        hi = base.hi;
        unit = base.unit;
        r2 = base.r2;
        r3 = new Fp(base.r3.x);
        zero = new Fp(base.zero.x);
        one = new Fp(base.one.x);
        zero2 = new Fp2(zero, zero);
        one2 = new Fp2(one, zero);
        product = new int[2 * n];
        scratch = new Fp[256];
    }

    // Every caller overwrites all n limbs. Allocation order depends only on
    // the public operation schedule. No scratch value may escape its operation.
    Fp temporary()
    {
        if (scratch == null)
        {
            return new Fp(new int[n]);
        }
        if (used == scratch.length)
        {
            Fp[] expanded = new Fp[2 * used];
            System.arraycopy(scratch, 0, expanded, 0, used);
            scratch = expanded;
        }
        if (scratch[used] == null)
        {
            scratch[used] = new Fp(new int[n]);
        }
        return scratch[used++];
    }

    int mark()
    {
        return used;
    }

    void rewind(int mark)
    {
        if (scratch != null)
        {
            used = mark;
        }
    }

    void clear()
    {
        // Include slots released by rewind, not just the current live range.
        for (int i = 0; i < scratch.length && scratch[i] != null; ++i)
        {
            Arrays.clear(scratch[i].x);
        }
        Arrays.clear(product);
    }

    Fp2 copy(Fp2 src)
    {
        Fp2 dst = new Fp2(temporary(), temporary());
        dst.set(src);
        return dst;
    }

    Fp small(int x)
    {
        int[] z = new int[n];
        z[0] = x;
        return new Fp(z).mul(new Fp(r2));
    }

    Fp decode(byte[] enc, int off)
    {
        int[] z = new int[n];
        Pack.littleEndianToInt(enc, off, z, 0, n - 1);
        z[n - 1] = Pack.littleEndianToInt_Low(enc, off + 4 * (n - 1), bytes - 4 * (n - 1));
        if (Nat.gte(n, z, p))
        {
            throw new IllegalArgumentException("non-canonical MIKE field element");
        }
        return new Fp(z).mul(new Fp(r2));
    }

    Fp2 decode2(byte[] enc, int off)
    {
        return new Fp2(decode(enc, off), decode(enc, off + bytes));
    }

    void add(int[] x, int[] y, int[] z)
    {
        // 2p < R for every parameter set.
        Nat.add(n, x, y, z);
        Nat.csub(n, ~Nat.lessThan(n, z, p), z, p, z);
    }

    void sub(int[] x, int[] y, int[] z)
    {
        int borrow = Nat.sub(n, x, y, z);
        Nat.caddTo(n, borrow, p, z);
    }

    // Cancel t[i] by adding t[i]*p at word i. Only two words of p+1 can be nonzero.
    // lo + hi < 2^32 - 1, so both products and the incoming carry fit in 64 bits.
    void reduce(int[] t, int[] z)
    {
        long carry = 0, prev = 0;
        int j = n - 2;
        for (int i = 0; i < n; ++i)
        {
            long x = t[i] & M;
            carry += (t[j] & M) + lo * x + hi * prev;
            t[j++] = (int)carry;
            carry >>>= 32;
            prev = x;
        }
        carry += (t[j] & M) + hi * prev;
        t[j++] = (int)carry;
        t[j] += (int)(carry >>> 32);

        // REDC is below 2p. Subtract once and restore on borrow.
        int borrow = Nat.sub(n, t, n, p, 0, z, 0);
        Nat.caddTo(n, borrow, p, z);
    }

    final class Fp
    {
        final int[] x;

        Fp(int[] x)
        {
            this.x = x;
        }

        Fp add(Fp b)
        {
            Fp z = temporary();
            MIKEField.this.add(x, b.x, z.x);
            return z;
        }

        Fp sub(Fp b)
        {
            Fp z = temporary();
            MIKEField.this.sub(x, b.x, z.x);
            return z;
        }

        Fp twice()
        {
            return add(this);
        }

        Fp half()
        {
            Fp z = temporary();
            Nat.cadd(n, x[0], x, p, z.x);
            Nat.shiftDownBit(n, z.x, 0);
            return z;
        }

        Fp mul(Fp b)
        {
            Fp z = temporary();
            int[] t = product == null ? new int[2 * n] : product;
            Nat.mul(n, x, b.x, t);
            reduce(t, z.x);
            return z;
        }

        Fp sqr()
        {
            Fp z = temporary();
            int[] t = product == null ? new int[2 * n] : product;
            Nat.square(n, x, t);
            reduce(t, z.x);
            return z;
        }

        Fp inv()
        {
            // Mod.modOddInverse uses a fixed count of branchless hddivsteps30.
            // x stores aR, so its inverse is a^-1 R^-1. Montgomery-multiplying
            // by R^3 returns the stored form a^-1 R.
            Fp z = temporary();
            Mod.modOddInverse(p, x, z.x);
            return z.mul(r3);
        }

        // Only used on independent, writable ladder registers. bit is 0 or 1.
        void cswap(Fp b, int bit)
        {
            int mask = -bit;
            for (int i = 0; i < n; ++i)
            {
                int d = (x[i] ^ b.x[i]) & mask;
                x[i] ^= d;
                b.x[i] ^= d;
            }
        }

        void encode(byte[] out, int off)
        {
            int[] z = mul(new Fp(unit)).x;
            Pack.intToLittleEndian(z, 0, n - 1, out, off);
            Pack.intToLittleEndian_Low(z[n - 1], out, off + 4 * (n - 1), bytes - 4 * (n - 1));
        }

        boolean isZero()
        {
            return Nat.equalToZero(n, x) != 0;
        }

        // Public basis sampling only. Since p = 3 mod 4, try x^((p+1)/4).
        Fp sqrt()
        {
            Fp r = this;
            for (int i = Integers.bitLength(c) - 2; i >= 0; --i)
            {
                r = r.sqr();
                if (((c >>> i) & 1) != 0)
                {
                    r = r.mul(this);
                }
            }
            for (int i = 0; i < f - 2; ++i)
            {
                r = r.sqr();
            }
            return r.sqr().sub(this).isZero() ? r : null;
        }
    }

    final class Fp2
    {
        final Fp re, im;

        Fp2(Fp re, Fp im)
        {
            this.re = re;
            this.im = im;
        }

        void set(Fp2 src)
        {
            System.arraycopy(src.re.x, 0, re.x, 0, n);
            System.arraycopy(src.im.x, 0, im.x, 0, n);
        }

        Fp2 add(Fp2 b)
        {
            return new Fp2(re.add(b.re), im.add(b.im));
        }

        Fp2 sub(Fp2 b)
        {
            return new Fp2(re.sub(b.re), im.sub(b.im));
        }

        Fp2 twice()
        {
            return add(this);
        }

        Fp2 half()
        {
            return new Fp2(re.half(), im.half());
        }

        Fp2 neg()
        {
            return new Fp2(zero.sub(re), zero.sub(im));
        }

        Fp2 conj()
        {
            return new Fp2(re, zero.sub(im));
        }

        Fp2 mulI()
        {
            return new Fp2(zero.sub(im), re);
        }

        Fp2 mul(Fp2 b)
        {
            Fp u = re.mul(b.re), v = im.mul(b.im);
            return new Fp2(u.sub(v), re.add(im).mul(b.re.add(b.im)).sub(u).sub(v));
        }

        Fp2 sqr()
        {
            return new Fp2(re.add(im).mul(re.sub(im)), re.mul(im).twice());
        }

        Fp norm()
        {
            return re.sqr().add(im.sqr());
        }

        Fp2 inv()
        {
            Fp t = norm().inv();
            return new Fp2(re.mul(t), zero.sub(im.mul(t)));
        }

        void cswap(Fp2 b, int bit)
        {
            re.cswap(b.re, bit);
            im.cswap(b.im, bit);
        }

        boolean isZero()
        {
            return re.isZero() && im.isZero();
        }

        // Public data only. Try both signs of the norm's square root.
        Fp2 sqrt()
        {
            if (im.isZero())
            {
                Fp x = re.sqrt();
                return x != null ? new Fp2(x, zero) : new Fp2(zero, zero.sub(re).sqrt());
            }
            Fp t = norm().sqrt();
            if (t == null)
            {
                return null;
            }
            Fp x = re.add(t).half().sqrt();
            if (x == null)
            {
                x = re.sub(t).half().sqrt();
            }
            return new Fp2(x, im.mul(x.twice().inv()));
        }
    }
}
