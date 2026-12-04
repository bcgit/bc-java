package org.bouncycastle.pqc.crypto.sqisign;

/**
 * {@code ec_point_t}: a point (X : Z) of the Kummer line of a Montgomery curve, that is a point up to sign given by
 * its projective x-coordinate.
 */
final class EcPoint
{
    final Fp2 x;
    final Fp2 z;

    /** {@code ec_point_init}: the point at infinity (1 : 0), over the field {@code gf}. */
    EcPoint(Fp2Field gf)
    {
        this.x = new Fp2();
        this.z = new Fp2();
        gf.fp2SetOne(this.x);
    }

    /** A new point with the coordinates of {@code src}. */
    private EcPoint(EcPoint src)
    {
        this.x = new Fp2(src.x.re, src.x.im);
        this.z = new Fp2(src.z.re, src.z.im);
    }

    /** {@code ec_copy_point}. */
    static void copy(EcPoint dst, EcPoint src)
    {
        Fp2.copy(dst.x, src.x);
        Fp2.copy(dst.z, src.z);
    }

    /** A new point with the coordinates of {@code src}. */
    static EcPoint copyOf(EcPoint src)
    {
        return new EcPoint(src);
    }

    /** Zeroes both coordinates, to clear a secret point; the result is not a point. */
    void clear()
    {
        x.clear();
        z.clear();
    }
}
