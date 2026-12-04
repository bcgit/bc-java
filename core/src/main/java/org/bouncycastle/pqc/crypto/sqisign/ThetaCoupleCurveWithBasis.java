package org.bouncycastle.pqc.crypto.sqisign;

/**
 * {@code theta_couple_curve_with_basis_t}: a product E1 x E2 of Montgomery curves with a basis B1 of a 2-power
 * torsion subgroup of E1 and B2 of E2.
 */
final class ThetaCoupleCurveWithBasis
{
    final EcCurve E1;
    final EcCurve E2;
    final EcBasis B1;
    final EcBasis B2;

    /** The curves and bases as {@link EcCurve#EcCurve(Fp2Field)} and {@link EcBasis#EcBasis(Fp2Field)} set them. */
    ThetaCoupleCurveWithBasis(Fp2Field gf)
    {
        this.E1 = new EcCurve(gf);
        this.E2 = new EcCurve(gf);
        this.B1 = new EcBasis(gf);
        this.B2 = new EcBasis(gf);
    }
}
