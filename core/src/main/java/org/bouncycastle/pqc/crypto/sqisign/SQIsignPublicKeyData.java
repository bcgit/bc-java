package org.bouncycastle.pqc.crypto.sqisign;

/**
 * {@code public_key_t}: the public curve E_pk, as (A : 1) once decoded, and the hint of its canonical basis of the
 * 2^(lambda + 2)-torsion.
 */
final class SQIsignPublicKeyData
{
    final EcCurve curve;
    /** {@code hint_pk}, a byte value. */
    int hintPk;

    /** The curve as {@link EcCurve#EcCurve(Fp2Field)} initialises it, and hint 0. */
    SQIsignPublicKeyData(Fp2Field gf)
    {
        this.curve = new EcCurve(gf);
    }
}
