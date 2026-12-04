package org.bouncycastle.pqc.crypto.sqisign;

/**
 * Precomputed constants of the SQIsign v3.0 parameter set p500_27, p = 27 * 2^500 - 1 (NIST security level III).
 * <p>
 * Generated from the parameter-set headers and the tables in {@code src/precomp/ref/p500_27/} of the reference
 * implementation (the-sqisign, tag {@code nist-v3}, commit {@code 6d017708db}); do not edit by hand. The C tables
 * hold field elements in Montgomery form for several limb layouts; every layout decodes to the same values,
 * which are given here as canonical integers in [0, p), in hexadecimal.
 * </p>
 * <p>
 * Constants the generic code derives instead are not repeated: 2^lambda, 2^(lambda + 2) and 2^f, the curve E0
 * itself (A = 0, C = 1), the maximal order O0 and {@code QUATALG_PINFTY} (which is p); the C tables agreed with
 * each of them when this file was generated. {@link #SEC_DEGREE} is the next prime after p * 2^(2 lambda) and
 * {@link #QUAT_PRIME_COFACTOR} the next prime after a power of two, as the package tests check.
 * </p>
 */
final class PrecompP500
{
    private PrecompP500()
    {
    }

    static final String NAME = "p500_27";

    /** The prime p (sqisign_parameters.txt). */
    static final String P = "1afffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

    // encoded_sizes.h
    static final int SECURITY_BITS = 192;
    static final int RESPONSE_BITS = 302;
    static final int RESPONSE_BYTES = 38;
    static final int FP_ENCODED_BYTES = 64;
    static final int CHALLENGE_BYTES = 24;
    static final int PUBLICKEY_BYTES = 129;
    static final int SECRETKEY_BYTES = 417;
    static final int SIGNATURE_BYTES = 306;
    /** Limbs of an {@code ibz_t} with 64-bit limbs; {@code 64 * IBZ_NLIMBS} bits bound every integer. */
    static final int IBZ_NLIMBS = 40;

    // ec_params.h, ec_params.c, fp_constants.h
    static final int TORSION_EVEN_POWER = 500;
    /** (p + 1) / 2^f, {@code p_cofactor_for_2f}. */
    static final int P_COFACTOR_FOR_2F = 27;
    /** Words of a scalar modulo the group order with 64-bit words. */
    static final int NWORDS_ORDER = 8;

    // quaternion_constants.h
    static final int QUAT_PRIMALITY_NUM_ITER = 96;
    static final int QUAT_EQUIV_BOUND_COEFF = 19;
    static final int QUAT_QLAPOTY_USED_POWER_OF_TWO = 498;
    static final int QUAT_P_BITS = 505;
    static final int QUAT_SQRT_P_BITS = 253;
    /** floor(sqrt(p)), {@code QUAT_SQRT_P_HEX}. */
    static final String QUAT_SQRT_P = "14c8dc2e42397fd6c5c1722145a8a2ca6dc6227993ee3b5b295587cb652b43d2";

    // torsion_constants.c, quaternion_data.c
    /** {@code SEC_DEGREE}, also {@code COM_DEGREE}: the next prime after p * 2^384. */
    static final String SEC_DEGREE = "1afffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000050f";
    /** {@code QUAT_prime_cofactor}: the next prime after 2^220, 2^220 + 217. */
    static final String QUAT_PRIME_COFACTOR = "100000000000000000000000000000000000000000000000000000d9";

    // e0_basis.c, endomorphism_action.c: affine x-coordinates (re, im) of the basis of E0[2^f]
    static final String[] BASIS_E0_PX = { "9fafe5085fcb1f13d5e487f010c8026abe233871b01f4a3587f06737f9bc686ba009922e2d459ec8f149c4c4083604e7842a612b6fdf8180025cdeb187b4c0", "c42a516ef3cf80d3e2e7a2d88faba1e46785ddce14f150ff4d204a43d47ad8d01940b2eba9aaac28b7198e48ed9281128f5782cdd197f48cddfbffe867063d" };
    static final String[] BASIS_E0_QX = { "bce91be61859cd3ddcd3f8408657d1d43c6f2764437e66e96371e74bc4b725f0cb99b58b09a91e872afcebb4608219f68aa3572c70ef5e6e654099bfc8aa09", "a48c9987de3810adbf0813505a561e134f31d64466875f90e21dd7c6b44eb81bed0e58d70ebd39fd9443a7523049993bd75145d72ec8f52be58b7086fffbe8" };
    static final String[] BASIS_E0_PMQX = { "2a3165c5061348beca06a8b4316633e6fb8f64fc96a2354b8fa271a9f539a4d336ee88c0e0a5a22de6eb125da3ddc872cc0a91a5277c7aaf98ffc3d75e2d34", "b27e86c1eff34ce8995a3b707f152e907a662ffec7e5df6ff23b36ef3329fb1ebd12f2b2bf3459806f7905d73a8287e41c04b3936734761950daca2d3b3b4f" };

    // endomorphism_action.c: the actions of i, j, k and of the O0 generators gen2, gen3, gen4 on that basis,
    // each 2x2 matrix as m[0][0], m[0][1], m[1][0], m[1][1], entries in [0, 2^f)
    static final String[] ACTION_I = {
        "19df28f2d7c316d855ea0387774de81d709d04122bb6b5af370731324d939a71e8de3d5c3f3dcd5435decd5b34fd7df75c4974c8e9f38892f96a886b93337",
        "89c9cf0b50897b57bf5123c0373656bc39bab67872b0b2aa634d9ffe5b079a8fe17de4982bb45ebb9c041d980d025716c40df3b18e4122061e1c20cfd028e",
        "7b5cb2bffd3cdad392e812fddb0ad3069068975a3bbad3a9d2d541657a4135bb87a7d28fb0a4bfbe40058ee7e771e81ba39cb86cd2f81d85637b2429e45b1",
        "e620d70d283ce927aa15fc7888b217e28f62fbedd4494a50c8f8cecdb26c658e1721c2a3c0c232abca2132a4cb028208a3b68b37160c776d069577946ccc9"
    };
    static final String[] ACTION_J = {
        "58d841e5112e16dc4af3a4d7c67b81519fa83900d2cb575591be3670f9ea080a093925f3722e7f4eb9e8743c15015a6e3ecb4ff68b334eb4fc9a677e020f3",
        "d7bb8c542dac47a7a5e15defc65f3a2a762d65d385e06471c59e52c25335f1ef4e7a6720cbbc547bf7d2f7711365830ece5ebf0cf524f2fa66d21e4308e98",
        "bdc284c10659797687eb53fb50eda14a4faad640119faecac9c4e481ab32798ac5706e9a9afe2608ebd6959fc4fdf08116ef6c4955b5f49e0ec61e4fe3249",
        "a727be1aeed1e923b50c5b2839847eae6057c6ff2d34a8aa6e41c98f0615f7f5f6c6da0c8dd180b146178bc3eafea591c134b00974ccb14b03659881fdf0d"
    };
    static final String[] ACTION_K = {
        "7c99fc05e406e30f333393c9a875303e199a77fb35dce78ce54f366aa60c3c097c98a639555a88d12d51ff1e2e6aee7a297c48cbe10dd75f1d05088dbf3b3",
        "7d51f18e1261123d267a05bd0e1f9328058d061690f5458eadce94789abbf730d2e8a347366f84881fcf23d98ccd9bcb84b1a58a88d2ecae77bc01bf3bdde",
        "c857345e8202c981b33e5a4bffe0dc552bdfcfd43d1aeff9a30f48b68692dbecd0d9a7fc09a76ae5ea9abf5947f028bb39f39a7aee6dbea02939de36fee54",
        "836603fa1bf91cf0cccc6c36578acfc1e6658804ca2318731ab0c99559f3c3f6836759c6aaa5772ed2ae00e1d1951185d683b7341ef228a0e2faf77240c4d"
    };
    static final String[] ACTION_GEN2 = {
        "19df28f2d7c316d855ea0387774de81d709d04122bb6b5af370731324d939a71e8de3d5c3f3dcd5435decd5b34fd7df75c4974c8e9f38892f96a886b93337",
        "89c9cf0b50897b57bf5123c0373656bc39bab67872b0b2aa634d9ffe5b079a8fe17de4982bb45ebb9c041d980d025716c40df3b18e4122061e1c20cfd028e",
        "7b5cb2bffd3cdad392e812fddb0ad3069068975a3bbad3a9d2d541657a4135bb87a7d28fb0a4bfbe40058ee7e771e81ba39cb86cd2f81d85637b2429e45b1",
        "e620d70d283ce927aa15fc7888b217e28f62fbedd4494a50c8f8cecdb26c658e1721c2a3c0c232abca2132a4cb028208a3b68b37160c776d069577946ccc9"
    };
    static final String[] ACTION_GEN3 = {
        "b95bb56bf47896da506ed42f9ee4b4b788229e897f4106826462b3d1a3bed13df90bb1a7d8b6265177e3a0cba4ff6c32cd8a625fba936ba3fb0277f4caa15",
        "30c2adafbf1ae17fb29940d7fecac87357f40e25fc488b8e1475f960571ec63f97fc25dc7bb8599bc9eb8a849033ed12c936595f41b30a8042771f896c893",
        "1c8f9bc081cb2a250d69b37c95fc3a287009b6cd26ad413a4e4d12f392b9d7a3268c209525d172e395ee1243d637ec4e5d46125b14570911b920a13ce3bfd",
        "46a44a940b876925af912bd0611b4b4877dd617680bef97d9b9d4c2e5c412ec206f44e582749d9ae881c5f345b0093cd32759da0456c945c04fd880b355eb"
    };
    static final String[] ACTION_GEN4 = {
        "be4cfe02f20371879999c9e4d43a981f0ccd3bfd9aee73c672a79b3553061e04be4c531caaad446896a8ff8f1735773d14be2465f086ebaf8e828446df9da",
        "bea8f8c70930891e933d02de870fc99402c6830b487aa2c756e74a3c4d5dfb98697451a39b37c2440fe791ecc666cde5c258d2c5446976573bde00df9deef",
        "e42b9a2f410164c0d99f2d25fff06e2a95efe7ea1e8d77fcd187a45b43496df6686cd3fe04d3b572f54d5faca3f8145d9cf9cd3d7736df50149cef1b7f72a",
        "41b301fd0dfc8e786666361b2bc567e0f332c40265118c398d5864caacf9e1fb41b3ace35552bb9769570070e8ca88c2eb41db9a0f791450717d7bb920627"
    };
}
