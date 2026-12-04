package org.bouncycastle.pqc.crypto.sqisign;

/**
 * {@code secret_key_t}: the public curve E_pk, the secret ideal, the change-of-basis matrix between the canonical
 * basis of E_pk[2^(lambda + 2)] and the image of the basis of E0 under the secret isogeny, and the canonical basis
 * itself (set by key generation, neither encoded nor decoded).
 */
final class SQIsignSecretKeyData
{
    /** {@code curve}: E_pk, as (A : 1). */
    final EcCurve curve;
    /** {@code secret_ideal}. */
    final QuatIdeal secretIdeal = new QuatIdeal();
    /**
     * {@code mat_BAcan_to_BA0_two}, entry [i][j] in row i and column j: a point with coordinates v on the canonical
     * basis has coordinates mat v on the image of the basis of E0[2^f], modulo 2^lambda; normalised against its
     * negative, entries in [0, 2^lambda] (2^lambda only where the normalisation negates a zero entry, as in C).
     */
    final Ibz[][] matBAcanToBA0Two = Ibz.mat(2, 2);
    /** {@code canonical_basis}: the canonical basis of E_pk[2^(lambda + 2)]. */
    final EcBasis canonicalBasis;

    /** The curve and basis as {@link EcCurve#EcCurve(Fp2Field)} and {@link EcBasis#EcBasis(Fp2Field)} set them. */
    SQIsignSecretKeyData(Fp2Field gf)
    {
        this.curve = new EcCurve(gf);
        this.canonicalBasis = new EcBasis(gf);
    }
}
