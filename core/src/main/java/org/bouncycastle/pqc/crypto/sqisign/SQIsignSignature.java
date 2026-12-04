package org.bouncycastle.pqc.crypto.sqisign;

import java.math.BigInteger;

import org.bouncycastle.util.BigIntegers;

/**
 * {@code signature_t}: the Montgomery coefficient of the auxiliary curve E_aux, the matrix taking the canonical
 * basis of the 2^(RESPONSE_BITS + 2)-torsion of the challenge curve E_chl to the basis the response isogeny needs,
 * the challenge, and the hints of the canonical bases of E_aux and E_chl.
 */
final class SQIsignSignature
{
    /** {@code E_aux_A}. */
    final Fp2 eAuxA = new Fp2();
    /**
     * {@code mat_Bchall_can_to_B_chall}, entry [i][j] in row i and column j: the first new basis point is
     * [m00]P + [m10]Q, the second [m01]P + [m11]Q. Non-negative; the verifier wants them below 2^(RESPONSE_BITS + 2).
     */
    final BigInteger[][] matBchallCanToBChall = new BigInteger[][]{ { BigIntegers.ZERO, BigIntegers.ZERO },
        { BigIntegers.ZERO, BigIntegers.ZERO } };
    /** {@code chall_coeff}: the challenge, a non-negative integer of CHALLENGE_BYTES bytes. */
    BigInteger challCoeff = BigIntegers.ZERO;
    /** {@code hint_aux}, a byte value. */
    int hintAux;
    /** {@code hint_chall}, a byte value. */
    int hintChall;
}
