package org.bouncycastle.pqc.crypto.sqisign;

/**
 * {@code theta_couple_curve_t}: a product E1 x E2 of Montgomery curves.
 */
final class ThetaCoupleCurve
{
    final EcCurve E1;
    final EcCurve E2;

    /** Both curves as {@link EcCurve#EcCurve(Fp2Field)} initialises them. */
    ThetaCoupleCurve(Fp2Field gf)
    {
        this.E1 = new EcCurve(gf);
        this.E2 = new EcCurve(gf);
    }
}
