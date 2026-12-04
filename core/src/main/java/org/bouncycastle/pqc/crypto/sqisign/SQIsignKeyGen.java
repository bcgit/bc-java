package org.bouncycastle.pqc.crypto.sqisign;

/**
 * Key generation: port of {@code src/signature/ref/lvlx/keygen.c}.
 * <p>
 * The secret is a random O0-ideal of the prime norm {@code SEC_DEGREE}, drawn from the "key" stream and replaced by
 * a short equivalent ideal of prime norm. The public key is the codomain E_pk of its isogeny (in Montgomery normal
 * form, from the splitting of the chain) with the hint of the canonical basis of E_pk[2^(lambda + 2)]; the secret key
 * keeps the ideal and the change of basis between that canonical basis and the image of the basis of E0. When the
 * short equivalent is not found or the chain does not split, the loop starts over with a new ideal from the same
 * stream, as C's does.
 * </p>
 */
final class SQIsignKeyGen
{
    private final SQIsignEngine engine;
    private final Mp mp;

    SQIsignKeyGen(SQIsignEngine engine)
    {
        this.engine = engine;
        this.mp = engine.mp;
    }

    /**
     * {@code protocols_keygen}, the 48-byte seed standing for its {@code prng_seed}: fills pk and sk. The randomness
     * derived from the seed is cleared before this returns; the caller clears the seed.
     */
    void keygen(SQIsignPublicKeyData pk, SQIsignSecretKeyData sk, byte[] seed)
    {
        SQIsignPrng prng = new SQIsignPrng(seed);
        // the image of the E0 basis under the secret isogeny
        EcBasis B0Two = new EcBasis(engine.gf);
        try
        {
            keygen(pk, sk, prng, B0Two);
        }
        finally
        {
            prng.clear();
            B0Two.clear();
        }
    }

    private void keygen(SQIsignPublicKeyData pk, SQIsignSecretKeyData sk, SQIsignPrng prng, EcBasis B0Two)
    {
        QuatIdeals ideals = engine.quatIdeals;
        Id2Iso id2iso = engine.id2iso;

        SQIsignPrng.Domain keygenDomain = prng.domain(SQIsignPrng.KEYGEN);
        // iterating until a solution has been found
        boolean found = false;
        while (!found)
        {
            ideals.randomIdealO0GivenPrimeNorm(sk.secretIdeal, engine.secDegreeIbz, keygenDomain);

            // replacing the secret key ideal by a shorter equivalent one for efficiency
            found = ideals.smallEquivalentCoprime(null, sk.secretIdeal, sk.secretIdeal, Mp.CONST_ZERO, keygenDomain);
            found = found && id2iso.arbitraryIsogenyEvaluation(B0Two, sk.curve, sk.secretIdeal, prng.def);
        }
        keygenDomain.clear();

        int e = engine.lambda + SQIsignEngine.EC_EXTRA_TORSION;

        // Compute a deterministic basis with a hint to speed up verification
        pk.hintPk = engine.ecBasis.toBasis2fToHint(sk.canonicalBasis, sk.curve, e, 0);

        // Compute the 2x2 matrix basis change from the canonical basis to the evaluation of our secret isogeny
        Ibz[][] mat = sk.matBAcanToBA0Two;
        id2iso.changeOfBasisMatrixTate(mat, sk.canonicalBasis, B0Two, sk.curve, e);

        // adjusting the size
        mp.mod2exp(mat[0][0], mat[0][0], engine.lambda);
        mp.mod2exp(mat[0][1], mat[0][1], engine.lambda);
        mp.mod2exp(mat[1][0], mat[1][0], engine.lambda);
        mp.mod2exp(mat[1][1], mat[1][1], engine.lambda);

        // normalize the matrix (modulo sign)
        engine.quatArith.mat2x2Normalize(mat, engine.lambda);

        // Set the public key from the codomain curve
        EcCurve.copy(pk.curve, sk.curve);
        pk.curve.isA24ComputedAndNormalized = false; // We don't send any precomputation

        // Apply known bounds
        int fpBits = 8 * engine.fpEncodedBytes + 1;
        int chlBits = 8 * engine.challengeBytes + 1;
        mp.setBound(sk.secretIdeal.norm, fpBits);
        mp.setBound(sk.secretIdeal.x, fpBits);
        mp.setBound(sk.secretIdeal.y, fpBits);
        mp.setBound(mat[0][0], chlBits);
        mp.setBound(mat[0][1], chlBits);
        mp.setBound(mat[1][0], chlBits);
        mp.setBound(mat[1][1], chlBits);
    }
}
