package org.bouncycastle.pqc.crypto.sqisign;

/**
 * {@code theta_structure_t}: an abelian surface in theta coordinates as the doubling formula of
 * {@link HdTheta#dbl} needs it: the inverse of its dual theta null point, the inverse of the squared theta null point
 * once {@link HdTheta#precomputation} has run ({@link #precomputation} says whether it has), and in
 * {@link #dblData} the products a step of the chain keeps to rebuild the dual theta null point
 * ({@link HdTheta#extractDualNullPoint}).
 */
final class ThetaStructure
{
    final ThetaPoint invDualNullPoint = new ThetaPoint();
    final ThetaPoint dblData = new ThetaPoint();
    final ThetaPoint invSqrNullPoint = new ThetaPoint();
    boolean precomputation;
}
