package org.bouncycastle.pqc.crypto.sqisign;

/**
 * Precomputed constants of the SQIsign v3.0 parameter set p664_17, p = 17 * 2^664 - 1 (NIST security level V).
 * <p>
 * Generated from the parameter-set headers and the tables in {@code src/precomp/ref/p664_17/} of the reference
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
final class PrecompP664
{
    private PrecompP664()
    {
    }

    static final String NAME = "p664_17";

    /** The prime p (sqisign_parameters.txt). */
    static final String P = "10ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

    // encoded_sizes.h
    static final int SECURITY_BITS = 256;
    static final int RESPONSE_BITS = 400;
    static final int RESPONSE_BYTES = 51;
    static final int FP_ENCODED_BYTES = 84;
    static final int CHALLENGE_BYTES = 32;
    static final int PUBLICKEY_BYTES = 169;
    static final int SECRETKEY_BYTES = 549;
    static final int SIGNATURE_BYTES = 406;
    /** Limbs of an {@code ibz_t} with 64-bit limbs; {@code 64 * IBZ_NLIMBS} bits bound every integer. */
    static final int IBZ_NLIMBS = 55;

    // ec_params.h, ec_params.c, fp_constants.h
    static final int TORSION_EVEN_POWER = 664;
    /** (p + 1) / 2^f, {@code p_cofactor_for_2f}. */
    static final int P_COFACTOR_FOR_2F = 17;
    /** Words of a scalar modulo the group order with 64-bit words. */
    static final int NWORDS_ORDER = 11;

    // quaternion_constants.h
    static final int QUAT_PRIMALITY_NUM_ITER = 128;
    static final int QUAT_EQUIV_BOUND_COEFF = 22;
    static final int QUAT_QLAPOTY_USED_POWER_OF_TWO = 662;
    static final int QUAT_P_BITS = 669;
    static final int QUAT_SQRT_P_BITS = 335;
    /** floor(sqrt(p)), {@code QUAT_SQRT_P_HEX}. */
    static final String QUAT_SQRT_P = "41f83d9abfb41bd6b23c4654c2a2175832842012131573f2aa59916aca3991fcaec1b7c06fd19d2561ec";

    // torsion_constants.c, quaternion_data.c
    /** {@code SEC_DEGREE}, also {@code COM_DEGREE}: the next prime after p * 2^512. */
    static final String SEC_DEGREE = "10ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000051";
    /** {@code QUAT_prime_cofactor}: the next prime after 2^286, 2^286 + 43. */
    static final String QUAT_PRIME_COFACTOR = "40000000000000000000000000000000000000000000000000000000000000000000002b";

    // e0_basis.c, endomorphism_action.c: affine x-coordinates (re, im) of the basis of E0[2^f]
    static final String[] BASIS_E0_PX = { "b66b93a890673a0d7e33340c53b6b986c1bbb905054419c400e5458a8655c166345abc1e4d70516e0dfcd03f7cbca2a87da6ef003f9301aa1e3a662f2db25e00f57345faa348b8c78d403891c85677b4b8d62ce", "900d04c251411f3be86fc8bc618b7d4caefb2a31c23b1cd9f86fcfb8cb114bf6fe9e19bca9fdd6e150b8fcca7eb7c7b71dceea11abff9da7dbab00e5d6e1dbe6b449796c96b4f2f5a5bf4e3cb04973bc3fdb8c9" };
    static final String[] BASIS_E0_QX = { "f4f3311a4df85d112f2ec580f3f677f1d80c2105cf9e7dea9f8b06d3b412aa14a0e1d1ae2dbf8b5d8fca950f0d355fa25cd98e4e14d58df00ada18c8453d45702ad7b8188d55a8df97c0dc87782f17e9e99452c", "2b3e8126b1983e58e41e2ed4ef551b7f4617364b1c3f04f072d50e9d77e5ae2ecedf5d924fe21e881a085764064bc175daa0308f13d6a1b760378c23aa4c912fe365ce0d5673b4edf297440304f2c1415d2b502" };
    static final String[] BASIS_E0_PMQX = { "b7a63f245737a562b92dffd7dfbb01b2b26578a58c10599d2a038a3c1368d621a7a5a5114c1336c36fae4544fcc60c309f3aa7bd5ba91243c2867d9cc148d149cc30875f7135401845fdf094f0c56fbcaa884df", "8ea5a35b9423ca6607d04834431cb960256b15f473eacd2d1e116c8df428f29de9fbdb889dfbf41b4c8b8c88c5b79e2fa036ef0cc6ace710007ad97ea49709550e421ce5e15173570f007d672b77b1d4f027568" };

    // endomorphism_action.c: the actions of i, j, k and of the O0 generators gen2, gen3, gen4 on that basis,
    // each 2x2 matrix as m[0][0], m[0][1], m[1][0], m[1][1], entries in [0, 2^f)
    static final String[] ACTION_I = {
        "5769e03941e3989403b9d6ad109a35c31a5a335d3957ad7bc3ca79ef308fc6eb7efa724a347ad3a37fb4a028cf17188c7a9b180f19d0db447cd0a61bb6007ad70e3931281d58f27b207c4173fe74599f4867ed",
        "92695c791320436b2dcc1165406ff9075e1aa388472b861b19eb864f692dc5f5d323747965a4972659f612d6588f31b2bf857b7f9677a33cf50fe64632fa69d33caf9013d86c994909f501a4c2fac05399d40a",
        "2667f5883cc14096fbb5a4fd2581e2709f1f2b0c28e3758884e3d634c8fc74e1bb303a7ada0ed30be50ea61c28493978ddd7e3fa9c73b24e1729721541b48dd21c283968883e5013c8c0924846f7e4a6f8cd0f",
        "a8961fc6be1c676bfc462952ef65ca3ce5a5cca2c6a852843c358610cf70391481058db5cb852c5c804b5fd730e8e7738564e7f0e62f24bb832f59e449ff8528f1c6ced7e2a70d84df83be8c018ba660b79813"
    };
    static final String[] ACTION_J = {
        "93c871382657204b206306bbd2acafcb324f51262175f22f9875cd29012b34a3b63c06786c739668764b4f8cc838a7903783c39d36a0f28d8b3c122c79dc5d01ca9fd5be993e6722130de6890f1cb99666c609",
        "2cac1987de4e397780bd65f989498f7136b9d5c22975cca7156287628645aae1e82e5127d5a7fa4b67e702a508ee0c4de1e148760f6c65989eea2a3e7fec7a204ea01fff66f986fb9d85356aea996a837631d0",
        "9fad34c078c72ea2c9fa19b153239957a8daa2a8faa3430eb292e621b44e207ea8eb6ffec368cc8df3e0a219e8107750014f3254edf9167242dac4ed1081345b8c800b73c4413fecb05358824e9160f4554e37",
        "6c378ec7d9a8dfb4df9cf9442d535034cdb0aed9de8a0dd0678a32d6fed4cb5c49c3f987938c699789b4b07337c7586fc87c3c62c95f0d7274c3edd38623a2fe35602a4166c198ddecf21976f0e346699939f7"
    };
    static final String[] ACTION_K = {
        "4124d62beb9a5986d38443c2929519e7a7febb8b69552892fcf84d5dcf6d386f815ada476f3bd913c818f8582e2fb784851afcc7eceb0a1d1cbf2d7eae1ad97aeff8cea992c76942620b4c3d375913a4548f7b",
        "1e1bf622f832d15c9e07ed13e814821263d5cc603ee26fc59d7fe577b650959910353de86bd4ceb659e1cf36a92d21613bb718931604a02aeb0e6935077f8901ff1c07afa54b1f71b5de1795347fd032929d36",
        "bd65c3dd906d0a8a2175fa62ecc4d0552fe74915a740b115b399c6b130c5cc2397627a8abd2d62b28626bd225ba6643f64b4eac643bdf307467f535b69c4d962860d86931ccaf968ae6df1d559498c1d69459c",
        "bedb29d41465a6792c7bbc3d6d6ae6185801447496aad76d0307b2a23092c7907ea525b890c426ec37e707a7d1d0487b7ae503381314f5e2e340d28151e52685100731566d3896bd9df4b3c2c8a6ec5bab7085"
    };
    static final String[] ACTION_GEN2 = {
        "5769e03941e3989403b9d6ad109a35c31a5a335d3957ad7bc3ca79ef308fc6eb7efa724a347ad3a37fb4a028cf17188c7a9b180f19d0db447cd0a61bb6007ad70e3931281d58f27b207c4173fe74599f4867ed",
        "92695c791320436b2dcc1165406ff9075e1aa388472b861b19eb864f692dc5f5d323747965a4972659f612d6588f31b2bf857b7f9677a33cf50fe64632fa69d33caf9013d86c994909f501a4c2fac05399d40a",
        "2667f5883cc14096fbb5a4fd2581e2709f1f2b0c28e3758884e3d634c8fc74e1bb303a7ada0ed30be50ea61c28493978ddd7e3fa9c73b24e1729721541b48dd21c283968883e5013c8c0924846f7e4a6f8cd0f",
        "a8961fc6be1c676bfc462952ef65ca3ce5a5cca2c6a852843c358610cf70391481058db5cb852c5c804b5fd730e8e7738564e7f0e62f24bb832f59e449ff8528f1c6ced7e2a70d84df83be8c018ba660b79813"
    };
    static final String[] ACTION_GEN3 = {
        "759928b8b41d5c6f920e6eb471a372c72654c241ad66cfd5ae20238c18dd7dc79a9b3c6150773505fafff7dacba7e00e590f6dd62838e6e904065c2417ee6bec6c6c83735b4bacce99c513fe86c8899ad796fb",
        "df8abb0078b73e715744bbaf64dcc43c4a6a3ca53850a96117a706d8f7b9b86bdda8e2d09da648b8e0ee8abdb0be9f0050b361fad2f2046ac9fd0842597371f9c5a7d8099fb3102253bd1b87d6ca156b8802ed",
        "630a95245ac4379ce2d7df573c52bde423fce6da91c35c4b9bbb5e2b3ea54ab0320dd53ccebbcfccec77a41b082cd8646f938b27c53664602d021b81291ae116d454226e263fc8003c89f5654ac4a2cda70da3",
        "8a66d7474be2a3906df1914b8e5c8d38d9ab3dbe5299302a51dfdc73e72282386564c39eaf88cafa0500082534581ff1a6f09229d7c71916fbf9a3dbe811941393937c8ca4b45331663aec0179377665286905"
    };
    static final String[] ACTION_GEN4 = {
        "20926b15f5cd2cc369c221e1494a8cf3d3ff5dc5b4aa94497e7c26aee7b69c37c0ad6d23b79dec89e40c7c2c1717dbc2428d7e63f675850e8e5f96bf570d6cbd77fc6754c963b4a13105a61e9bac89d22a47be",
        "f0dfb117c1968ae4f03f689f40a410931eae6301f7137e2cebff2bbdb284acc881a9ef435ea675b2cf0e79b549690b09ddb8c498b0250157587349a83bfc480ff8e03d7d2a58fb8daef0bca9a3fe819494e9b",
        "deb2e1eec836854510bafd317662682a97f3a48ad3a0588ad9cce3589862e611cbb13d455e96b15943135e912dd3321fb25a756321def983a33fa9adb4e26cb14306c3498e657cb45736f8eaaca4c60eb4a2ce",
        "df6d94ea0a32d33c963dde1eb6b5730c2c00a23a4b556bb68183d951184963c83f5292dc486213761bf383d3e8e8243dbd72819c098a7af171a06940a8f29342880398ab369c4b5ecefa59e16453762dd5b843"
    };
}
