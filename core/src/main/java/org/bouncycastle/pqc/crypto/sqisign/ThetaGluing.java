package org.bouncycastle.pqc.crypto.sqisign;

/**
 * {@code theta_gluing_t}: the first step of a chain, the (2, 2)-isogeny from E1 x E2 to an abelian surface that is
 * not a product. It holds the 4 x 4 change of coordinates {@link #M} ({@code gluing_change_coord_matrix_t}) from the
 * product theta structure to the one adapted to the kernel, the codomain theta null point and the inverse of its dual
 * (both with t = 0, which is what sets the gluing apart from the later steps), and the inverses of the images of the
 * two kernel points of order 8.
 */
final class ThetaGluing
{
    final ThetaPoint invImageK1_8 = new ThetaPoint();
    final ThetaPoint invImageK2_8 = new ThetaPoint();
    final Fp2[][] M = new Fp2[4][4];
    final ThetaPoint invDualThetaNull = new ThetaPoint();
    final ThetaPoint codomain = new ThetaPoint();

    ThetaGluing()
    {
        for (int i = 0; i < 4; i++)
        {
            for (int j = 0; j < 4; j++)
            {
                M[i][j] = new Fp2();
            }
        }
    }
}
