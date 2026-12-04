package org.bouncycastle.pqc.crypto.sqisign;

import java.math.BigInteger;

import org.bouncycastle.util.BigIntegers;

/**
 * A mutable integer cell standing for the reference implementation's {@code ibz_t}: a value and its {@code bitlen}
 * bound.
 * <p>
 * The C type is a fixed array of 64-bit limbs in two's complement plus {@code bitlen}, a bound on the size of the
 * value that every operation propagates (an addition adds one bit, a product adds the two bounds, an explicit
 * {@code ibz_set_bound} truncates). The bound is not the size of the value: the integer sampler draws according to
 * the bound, so the port has to carry it exactly (see {@link Mp}). {@link #v} is the value the C limbs hold, read as a
 * signed integer over the {@code NUM_LIMBS(bitlen)} limbs in use; {@link Mp} reproduces the wrap-around of the
 * fixed-width arithmetic where the C code has one.
 * </p>
 */
final class Ibz
{
    BigInteger v;
    int bitlen;

    /** {@code ibz_init}: 0 with bound 1. */
    Ibz()
    {
        this.v = BigIntegers.ZERO;
        this.bitlen = 1;
    }

    Ibz(BigInteger v, int bitlen)
    {
        this.v = v;
        this.bitlen = bitlen;
    }

    /** A constant of the C tables: they are all non-negative with bound bitsize + 1. */
    static Ibz constant(BigInteger v)
    {
        return new Ibz(v, v.bitLength() + 1);
    }

    /** A fresh copy of this cell. */
    Ibz dup()
    {
        return new Ibz(v, bitlen);
    }

    /** n fresh cells, each {@code ibz_init}. */
    static Ibz[] vec(int n)
    {
        Ibz[] r = new Ibz[n];
        for (int i = 0; i < n; i++)
        {
            r[i] = new Ibz();
        }
        return r;
    }

    /** A rows x cols matrix of fresh cells, each {@code ibz_init}. */
    static Ibz[][] mat(int rows, int cols)
    {
        Ibz[][] r = new Ibz[rows][];
        for (int i = 0; i < rows; i++)
        {
            r[i] = vec(cols);
        }
        return r;
    }

    public String toString()
    {
        return v.toString(16) + "/" + bitlen;
    }
}
