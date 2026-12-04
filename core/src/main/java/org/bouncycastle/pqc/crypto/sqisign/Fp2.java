package org.bouncycastle.pqc.crypto.sqisign;

/**
 * A cell holding an element re + im * i of GF(p^2) = GF(p)[i]/(i^2 + 1). The operations belong to the
 * {@link Fp2Field} of the parameter set.
 */
final class Fp2
{
    final Fp re;
    final Fp im;

    /** Zero. */
    Fp2()
    {
        this.re = new Fp();
        this.im = new Fp();
    }

    /** A new cell with the values of {@code re} and {@code im}. */
    Fp2(Fp re, Fp im)
    {
        this.re = new Fp();
        this.im = new Fp();
        System.arraycopy(re.v, 0, this.re.v, 0, Fp.LIMBS);
        System.arraycopy(im.v, 0, this.im.v, 0, Fp.LIMBS);
    }

    /** dst = src, as {@link Fp2Field#fp2Copy} ({@code fp2_copy}) does. */
    static void copy(Fp2 dst, Fp2 src)
    {
        System.arraycopy(src.re.v, 0, dst.re.v, 0, Fp.LIMBS);
        System.arraycopy(src.im.v, 0, dst.im.v, 0, Fp.LIMBS);
    }

    /** Sets this element to zero, to clear a secret value. */
    void clear()
    {
        re.clear();
        im.clear();
    }
}
