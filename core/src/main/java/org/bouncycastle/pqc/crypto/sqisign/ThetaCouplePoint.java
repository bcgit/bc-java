package org.bouncycastle.pqc.crypto.sqisign;

/**
 * {@code theta_couple_point_t}: a point (P1, P2) of a product E1 x E2 of Montgomery curves, each coordinate x-only.
 */
final class ThetaCouplePoint
{
    final EcPoint P1;
    final EcPoint P2;

    /** Both points the point at infinity (1 : 0), over the field {@code gf}. */
    ThetaCouplePoint(Fp2Field gf)
    {
        this.P1 = new EcPoint(gf);
        this.P2 = new EcPoint(gf);
    }

    /** C's assignment of a {@code theta_couple_point_t}. */
    static void copy(ThetaCouplePoint dst, ThetaCouplePoint src)
    {
        EcPoint.copy(dst.P1, src.P1);
        EcPoint.copy(dst.P2, src.P2);
    }

    /** {@code len} new couples over the field {@code gf}, both points the point at infinity (1 : 0). */
    static ThetaCouplePoint[] newArray(Fp2Field gf, int len)
    {
        ThetaCouplePoint[] points = new ThetaCouplePoint[len];
        for (int i = 0; i < len; i++)
        {
            points[i] = new ThetaCouplePoint(gf);
        }
        return points;
    }
}
