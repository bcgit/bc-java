package org.bouncycastle.pqc.crypto.sqisign;

import org.bouncycastle.util.Arrays;

/**
 * A cell holding an element of GF(p): a representative of the element in the Montgomery form of the parameter set's
 * {@link Fp2Field}, in int limbs of radix 2^28 or 2^29 (12, 18 or 24 of them; the field describes the form). The
 * array has room for the largest prime; the limbs above the parameter set's stay zero, so the all-zero cell is zero.
 * Every operation belongs to the field, including the conversions from and to {@link java.math.BigInteger}
 * ({@link Fp2Field#fpFromBigInteger}, {@link Fp2Field#fpToBigInteger}).
 */
final class Fp
{
    /** Limbs for the largest prime, p664_17 = 17 * 2^664 - 1: 24 limbs of radix 2^28. */
    static final int LIMBS = 24;

    final int[] v = new int[LIMBS];

    /** Zero. */
    Fp()
    {
    }

    /** Sets this element to zero, to clear a secret value. */
    void clear()
    {
        Arrays.fill(v, 0);
    }
}
