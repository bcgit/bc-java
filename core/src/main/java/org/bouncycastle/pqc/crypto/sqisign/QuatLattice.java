package org.bouncycastle.pqc.crypto.sqisign;

import org.bouncycastle.util.BigIntegers;

/**
 * A full-rank lattice of the quaternion algebra: {@code quat_lattice_t}, the columns of {@link #basis} divided by
 * {@link #denom}, in the coordinates (1, i, j, ij).
 */
final class QuatLattice
{
    final Ibz denom;
    final Ibz[][] basis;

    /** {@code quat_lattice_init}: the zero basis over the denominator 1. */
    QuatLattice()
    {
        this.denom = new Ibz(BigIntegers.ONE, 2);
        this.basis = Ibz.mat(4, 4);
    }
}
