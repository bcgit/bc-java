package org.bouncycastle.pqc.crypto.sqisign;

import org.bouncycastle.util.BigIntegers;

/**
 * An element of the quaternion algebra B(-1, -p): {@code quat_alg_elem_t}, coordinates on the basis (1, i, j, ij)
 * over a common denominator, not necessarily reduced.
 */
final class QuatAlgElem
{
    final Ibz denom;
    final Ibz[] coord;

    /** {@code quat_alg_elem_init}: 0 over the denominator 1. */
    QuatAlgElem()
    {
        this.denom = new Ibz(BigIntegers.ONE, 2);
        this.coord = Ibz.vec(4);
    }

    public String toString()
    {
        return denom + " " + coord[0] + " " + coord[1] + " " + coord[2] + " " + coord[3];
    }
}
