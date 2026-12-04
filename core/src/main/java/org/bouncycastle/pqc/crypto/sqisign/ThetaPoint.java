package org.bouncycastle.pqc.crypto.sqisign;

/**
 * {@code theta_point_t}: a point (x : y : z : t) in level-2 theta coordinates of an abelian surface, or, read as its
 * theta null point, the surface itself.
 */
final class ThetaPoint
{
    final Fp2 x = new Fp2();
    final Fp2 y = new Fp2();
    final Fp2 z = new Fp2();
    final Fp2 t = new Fp2();

    /** {@code theta_copy}, and C's assignment of a {@code theta_point_t}. */
    static void copy(ThetaPoint dst, ThetaPoint src)
    {
        Fp2.copy(dst.x, src.x);
        Fp2.copy(dst.y, src.y);
        Fp2.copy(dst.z, src.z);
        Fp2.copy(dst.t, src.t);
    }

    /** A new point with the coordinates of {@code src}. */
    static ThetaPoint copyOf(ThetaPoint src)
    {
        ThetaPoint p = new ThetaPoint();
        copy(p, src);
        return p;
    }

    /** {@code len} new points, all coordinates zero. */
    static ThetaPoint[] newArray(int len)
    {
        ThetaPoint[] points = new ThetaPoint[len];
        for (int i = 0; i < len; i++)
        {
            points[i] = new ThetaPoint();
        }
        return points;
    }
}
