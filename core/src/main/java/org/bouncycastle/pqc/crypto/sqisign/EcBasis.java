package org.bouncycastle.pqc.crypto.sqisign;

/**
 * {@code ec_basis_t}: a basis (P, Q) of a torsion subgroup together with P - Q, all x-only.
 */
final class EcBasis
{
    final EcPoint P;
    final EcPoint Q;
    final EcPoint PmQ;

    /** Three points at infinity (1 : 0), over the field {@code gf}. */
    EcBasis(Fp2Field gf)
    {
        this.P = new EcPoint(gf);
        this.Q = new EcPoint(gf);
        this.PmQ = new EcPoint(gf);
    }

    /** A new basis with the points of {@code src}. */
    private EcBasis(EcBasis src)
    {
        this.P = EcPoint.copyOf(src.P);
        this.Q = EcPoint.copyOf(src.Q);
        this.PmQ = EcPoint.copyOf(src.PmQ);
    }

    /** {@code ec_copy_basis}. */
    static void copy(EcBasis dst, EcBasis src)
    {
        EcPoint.copy(dst.P, src.P);
        EcPoint.copy(dst.Q, src.Q);
        EcPoint.copy(dst.PmQ, src.PmQ);
    }

    /** A new basis with the points of {@code src}. */
    static EcBasis copyOf(EcBasis src)
    {
        return new EcBasis(src);
    }

    /** Zeroes the three points, to clear a secret basis. */
    void clear()
    {
        P.clear();
        Q.clear();
        PmQ.clear();
    }
}
