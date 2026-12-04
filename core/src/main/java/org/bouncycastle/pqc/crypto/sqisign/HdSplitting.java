package org.bouncycastle.pqc.crypto.sqisign;

/**
 * The splitting, the last stage of a chain of (2, 2)-isogenies, from the codomain in theta coordinates back to a
 * product of Montgomery curves: port of {@code src/hd/ref/lvlx/splitting.c}.
 * <p>
 * It applies one fixed change of coordinates (x + z, y + t, y - t, x - z), checks that the result is a product theta
 * point, and puts each factor into the Montgomery normal form ({@link EcIsogeny#thetaToMontgomery}), which is
 * deterministic.
 * </p>
 */
final class HdSplitting
{
    private final Fp2Field gf;
    private final EcIsogeny ecIsog;
    private final HdTheta theta;

    HdSplitting(Fp2Field gf, EcIsogeny ecIsog, HdTheta theta)
    {
        this.gf = gf;
        this.ecIsog = ecIsog;
        this.theta = theta;
    }

    /** {@code splitting_change_coord_to_product_theta_struct}: P = (x + z, y + t, y - t, x - z). */
    void changeCoordToProductThetaStruct(ThetaPoint P)
    {
        Fp2 t1 = new Fp2(), t2 = new Fp2(), t3 = new Fp2(), t4 = new Fp2();

        // t1 = x + z
        gf.fp2Add(t1, P.x, P.z);
        // t2 = y + t
        gf.fp2Add(t2, P.y, P.t);
        // t3 = y - t
        gf.fp2Sub(t3, P.y, P.t);
        // t4 = x - z
        gf.fp2Sub(t4, P.x, P.z);

        gf.fp2Copy(P.x, t1);
        gf.fp2Copy(P.y, t2);
        gf.fp2Copy(P.z, t3);
        gf.fp2Copy(P.t, t4);
    }

    /**
     * {@code splitting_tensor_product_to_couple_point}: for a product theta point P = (x : y : z : t), the couple
     * res = ((x : z), (x : y)); returns false, leaving res alone, if P is not a product.
     */
    boolean tensorProductToCouplePoint(ThetaCouplePoint res, ThetaPoint P)
    {
        // Sanity check
        if (!theta.isProductThetaPoint(P))
        {
            return false;
        }
        gf.fp2Copy(res.P2.x, P.x);
        gf.fp2Copy(res.P2.z, P.y);

        gf.fp2Copy(res.P1.x, P.x);
        gf.fp2Copy(res.P1.z, P.z);

        return true;
    }

    /** {@code splitting_check_valid_theta_null_point}: whether x != 0, z != 0 and x^4 != z^4 for th = (x : z). */
    boolean checkValidThetaNullPoint(EcPoint th)
    {
        Fp2 xx = new Fp2(), zz = new Fp2();

        // xx = x^2, zz = z^2
        gf.fp2Sqr(xx, th.x);
        gf.fp2Sqr(zz, th.z);
        // xx = x^4, zz = z^4
        gf.fp2Sqr(xx, xx);
        gf.fp2Sqr(zz, zz);

        return gf.fp2IsZero(th.x) == 0 && gf.fp2IsZero(th.z) == 0 && gf.fp2IsEqual(xx, zz) == 0;
    }

    /**
     * {@code splitting_to_elliptic_product}: splits the codomain of dual theta null point dualNullPoint into
     * E12 = E1 x E2 and the theta points pts[0..numP) into couples P12[0..numP), each curve in normal form and its
     * points moved by the same isomorphism. index is the chain's mode: {@link HdChain#MODE_BOTH} computes both curves,
     * {@link HdChain#MODE_FIRST} only E1, {@link HdChain#MODE_SECOND} only E2 and {@link HdChain#MODE_VERIFY} E1 after
     * checking that the null point of E2 is valid too. dualNullPoint and pts are overwritten. Returns false if the
     * codomain or a point is not a product, or a null point is not valid.
     */
    boolean toEllipticProduct(ThetaCoupleCurve E12, ThetaCouplePoint[] P12, ThetaPoint dualNullPoint, ThetaPoint[] pts,
        int numP, int index)
    {
        changeCoordToProductThetaStruct(dualNullPoint);

        // A valid elliptic theta null point has no zero coordinate
        int coordIsZero = gf.fp2IsZero(dualNullPoint.x) | gf.fp2IsZero(dualNullPoint.y)
            | gf.fp2IsZero(dualNullPoint.z) | gf.fp2IsZero(dualNullPoint.t);
        if (coordIsZero != 0)
        {
            return false;
        }
        ThetaCouplePoint th1th2 = new ThetaCouplePoint(gf);
        if (!tensorProductToCouplePoint(th1th2, dualNullPoint))
        {
            return false;
        }

        for (int j = 0; j < numP; ++j)
        {
            changeCoordToProductThetaStruct(pts[j]);
            if (!tensorProductToCouplePoint(P12[j], pts[j]))
            {
                return false;
            }
        }

        EcChangeMatrix M = new EcChangeMatrix();

        // For the verification, the curve is given by th1th2->P1
        // Checking that P1 is valid is done in ec_theta_to_montgomery
        // We still need to check that th1th2->P2 is valid as a sanity verification
        if (index == HdChain.MODE_VERIFY && !checkValidThetaNullPoint(th1th2.P2))
        {
            return false;
        }

        if (index == HdChain.MODE_BOTH || index == HdChain.MODE_FIRST || index == HdChain.MODE_VERIFY)
        {
            if (!ecIsog.thetaToMontgomery(E12.E1, M, th1th2.P1))
            {
                return false;
            }

            for (int j = 0; j < numP; ++j)
            {
                ecIsog.applyIsomorphism(P12[j].P1, M);
            }
        }

        if (index == HdChain.MODE_BOTH || index == HdChain.MODE_SECOND)
        {
            if (!ecIsog.thetaToMontgomery(E12.E2, M, th1th2.P2))
            {
                return false;
            }

            for (int j = 0; j < numP; ++j)
            {
                ecIsog.applyIsomorphism(P12[j].P2, M);
            }
        }

        return true;
    }
}
