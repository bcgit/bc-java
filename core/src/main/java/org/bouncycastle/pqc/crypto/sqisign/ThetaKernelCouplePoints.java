package org.bouncycastle.pqc.crypto.sqisign;

/**
 * {@code theta_kernel_couple_points_t}: the generators T1 and T2 of the kernel of a chain of (2, 2)-isogenies from
 * a product E1 x E2. A chain of length n wants them of order 2^(n + 2) and computes the isogeny of kernel
 * [4]&lt;T1, T2&gt;; the remaining factor of 4 is what the gluing and the steps after it interpolate from.
 */
final class ThetaKernelCouplePoints
{
    final ThetaCouplePoint T1;
    final ThetaCouplePoint T2;

    /** All four points the point at infinity (1 : 0), over the field {@code gf}. */
    ThetaKernelCouplePoints(Fp2Field gf)
    {
        this.T1 = new ThetaCouplePoint(gf);
        this.T2 = new ThetaCouplePoint(gf);
    }
}
