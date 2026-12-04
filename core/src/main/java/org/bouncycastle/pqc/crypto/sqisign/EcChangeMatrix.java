package org.bouncycastle.pqc.crypto.sqisign;

/**
 * {@code ec_change_coord_matrix_t}: the matrix [a, b; c, d] of an x-only change of coordinates
 * (X : Z) -> (aX + bZ : cX + dZ), see {@link EcIsogeny#applyIsomorphism}.
 */
final class EcChangeMatrix
{
    final Fp2 a = new Fp2();
    final Fp2 b = new Fp2();
    final Fp2 c = new Fp2();
    final Fp2 d = new Fp2();
}
