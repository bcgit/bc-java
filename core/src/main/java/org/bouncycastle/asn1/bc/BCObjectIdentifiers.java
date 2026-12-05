package org.bouncycastle.asn1.bc;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;

/**
 * Object Identifiers belonging to iso.org.dod.internet.private.enterprise.legion-of-the-bouncy-castle (1.3.6.1.4.1.22554)
 */
public interface BCObjectIdentifiers
{
    /**
     * iso.org.dod.internet.private.enterprise.legion-of-the-bouncy-castle
     * <p>
     * 1.3.6.1.4.1.22554
     */
    ASN1ObjectIdentifier bc = new ASN1ObjectIdentifier("1.3.6.1.4.1.22554");

    /**
     * pbe(1) algorithms
     * <p>
     * 1.3.6.1.4.1.22554.1
     */
    ASN1ObjectIdentifier bc_pbe = bc.branch("1");

    /**
     * SHA-1(1)
     * <p>
     * 1.3.6.1.4.1.22554.1.1
     */
    ASN1ObjectIdentifier bc_pbe_sha1 = bc_pbe.branch("1");

    /**
     * SHA-2.SHA-256; 1.3.6.1.4.1.22554.1.2.1
     */
    ASN1ObjectIdentifier bc_pbe_sha256 = bc_pbe.branch("2.1");
    /**
     * SHA-2.SHA-384; 1.3.6.1.4.1.22554.1.2.2
     */
    ASN1ObjectIdentifier bc_pbe_sha384 = bc_pbe.branch("2.2");
    /**
     * SHA-2.SHA-512; 1.3.6.1.4.1.22554.1.2.3
     */
    ASN1ObjectIdentifier bc_pbe_sha512 = bc_pbe.branch("2.3");
    /**
     * SHA-2.SHA-224; 1.3.6.1.4.1.22554.1.2.4
     */
    ASN1ObjectIdentifier bc_pbe_sha224 = bc_pbe.branch("2.4");

    /*
     * PKCS-5(1)|PKCS-12(2)
     */
    /**
     * SHA-1.PKCS5;  1.3.6.1.4.1.22554.1.1.1
     */
    ASN1ObjectIdentifier bc_pbe_sha1_pkcs5 = bc_pbe_sha1.branch("1");
    /**
     * SHA-1.PKCS12; 1.3.6.1.4.1.22554.1.1.2
     */
    ASN1ObjectIdentifier bc_pbe_sha1_pkcs12 = bc_pbe_sha1.branch("2");

    /**
     * SHA-256.PKCS5; 1.3.6.1.4.1.22554.1.2.1.1
     */
    ASN1ObjectIdentifier bc_pbe_sha256_pkcs5 = bc_pbe_sha256.branch("1");
    /**
     * SHA-256.PKCS12; 1.3.6.1.4.1.22554.1.2.1.2
     */
    ASN1ObjectIdentifier bc_pbe_sha256_pkcs12 = bc_pbe_sha256.branch("2");

    /*
     * AES(1) . (CBC-128(2)|CBC-192(22)|CBC-256(42))
     */
    /**
     * 1.3.6.1.4.1.22554.1.1.2.1.2
     */
    ASN1ObjectIdentifier bc_pbe_sha1_pkcs12_aes128_cbc = bc_pbe_sha1_pkcs12.branch("1.2");
    /**
     * 1.3.6.1.4.1.22554.1.1.2.1.22
     */
    ASN1ObjectIdentifier bc_pbe_sha1_pkcs12_aes192_cbc = bc_pbe_sha1_pkcs12.branch("1.22");
    /**
     * 1.3.6.1.4.1.22554.1.1.2.1.42
     */
    ASN1ObjectIdentifier bc_pbe_sha1_pkcs12_aes256_cbc = bc_pbe_sha1_pkcs12.branch("1.42");

    /**
     * 1.3.6.1.4.1.22554.1.1.2.2.2
     */
    ASN1ObjectIdentifier bc_pbe_sha256_pkcs12_aes128_cbc = bc_pbe_sha256_pkcs12.branch("1.2");
    /**
     * 1.3.6.1.4.1.22554.1.1.2.2.22
     */
    ASN1ObjectIdentifier bc_pbe_sha256_pkcs12_aes192_cbc = bc_pbe_sha256_pkcs12.branch("1.22");
    /**
     * 1.3.6.1.4.1.22554.1.1.2.2.42
     */
    ASN1ObjectIdentifier bc_pbe_sha256_pkcs12_aes256_cbc = bc_pbe_sha256_pkcs12.branch("1.42");

    /**
     * signature(2) algorithms
     */
    ASN1ObjectIdentifier bc_sig = bc.branch("2");

    /**
     * Sphincs-256
     */
    ASN1ObjectIdentifier sphincs256 = bc_sig.branch("1");
    ASN1ObjectIdentifier sphincs256_with_BLAKE512 = sphincs256.branch("1");
    ASN1ObjectIdentifier sphincs256_with_SHA512 = sphincs256.branch("2");
    ASN1ObjectIdentifier sphincs256_with_SHA3_512 = sphincs256.branch("3");

    /**
     * XMSS
     */
    ASN1ObjectIdentifier xmss = bc_sig.branch("2");
    ASN1ObjectIdentifier xmss_SHA256ph = xmss.branch("1");
    ASN1ObjectIdentifier xmss_SHA512ph = xmss.branch("2");
    ASN1ObjectIdentifier xmss_SHAKE128_512ph = xmss.branch("3");
    ASN1ObjectIdentifier xmss_SHAKE256_1024ph = xmss.branch("4");
    ASN1ObjectIdentifier xmss_SHA256 = xmss.branch("5");
    ASN1ObjectIdentifier xmss_SHA512 = xmss.branch("6");
    ASN1ObjectIdentifier xmss_SHAKE128 = xmss.branch("7");
    ASN1ObjectIdentifier xmss_SHAKE256 = xmss.branch("8");
    ASN1ObjectIdentifier xmss_SHAKE128ph = xmss.branch("9");
    ASN1ObjectIdentifier xmss_SHAKE256ph = xmss.branch("10");

    /**
     * XMSS^MT
     */
    ASN1ObjectIdentifier xmss_mt = bc_sig.branch("3");
    ASN1ObjectIdentifier xmss_mt_SHA256ph = xmss_mt.branch("1");
    ASN1ObjectIdentifier xmss_mt_SHA512ph = xmss_mt.branch("2");
    ASN1ObjectIdentifier xmss_mt_SHAKE128_512ph = xmss_mt.branch("3");
    ASN1ObjectIdentifier xmss_mt_SHAKE256_1024ph = xmss_mt.branch("4");
    ASN1ObjectIdentifier xmss_mt_SHA256 = xmss_mt.branch("5");
    ASN1ObjectIdentifier xmss_mt_SHA512 = xmss_mt.branch("6");
    ASN1ObjectIdentifier xmss_mt_SHAKE128 = xmss_mt.branch("7");
    ASN1ObjectIdentifier xmss_mt_SHAKE256 = xmss_mt.branch("8");
    ASN1ObjectIdentifier xmss_mt_SHAKE128ph = xmss_mt.branch("9");
    ASN1ObjectIdentifier xmss_mt_SHAKE256ph = xmss_mt.branch("10");

    /**
     * qTESLA
     */
    ASN1ObjectIdentifier qTESLA = bc_sig.branch("4");

    ASN1ObjectIdentifier qTESLA_Rnd1_I = qTESLA.branch("1");
    ASN1ObjectIdentifier qTESLA_Rnd1_III_size = qTESLA.branch("2");
    ASN1ObjectIdentifier qTESLA_Rnd1_III_speed = qTESLA.branch("3");
    ASN1ObjectIdentifier qTESLA_Rnd1_p_I = qTESLA.branch("4");
    ASN1ObjectIdentifier qTESLA_Rnd1_p_III = qTESLA.branch("5");


    ASN1ObjectIdentifier qTESLA_p_I = qTESLA.branch("11");
    ASN1ObjectIdentifier qTESLA_p_III = qTESLA.branch("12");

    /**
     * SPHINCS+
     */
    ASN1ObjectIdentifier sphincsPlus = bc_sig.branch("5");
    ASN1ObjectIdentifier sphincsPlus_sha2_128s_r3 = sphincsPlus.branch("1");
    ASN1ObjectIdentifier sphincsPlus_sha2_128f_r3 = sphincsPlus.branch("2");
    ASN1ObjectIdentifier sphincsPlus_shake_128s_r3 = sphincsPlus.branch("3");
    ASN1ObjectIdentifier sphincsPlus_shake_128f_r3 = sphincsPlus.branch("4");
    ASN1ObjectIdentifier sphincsPlus_haraka_128s_r3 = sphincsPlus.branch("5");
    ASN1ObjectIdentifier sphincsPlus_haraka_128f_r3 = sphincsPlus.branch("6");

    ASN1ObjectIdentifier sphincsPlus_sha2_192s_r3 = sphincsPlus.branch("7");
    ASN1ObjectIdentifier sphincsPlus_sha2_192f_r3 = sphincsPlus.branch("8");
    ASN1ObjectIdentifier sphincsPlus_shake_192s_r3 = sphincsPlus.branch("9");
    ASN1ObjectIdentifier sphincsPlus_shake_192f_r3 = sphincsPlus.branch("10");
    ASN1ObjectIdentifier sphincsPlus_haraka_192s_r3 = sphincsPlus.branch("11");
    ASN1ObjectIdentifier sphincsPlus_haraka_192f_r3 = sphincsPlus.branch("12");

    ASN1ObjectIdentifier sphincsPlus_sha2_256s_r3 = sphincsPlus.branch("13");
    ASN1ObjectIdentifier sphincsPlus_sha2_256f_r3 = sphincsPlus.branch("14");
    ASN1ObjectIdentifier sphincsPlus_shake_256s_r3 = sphincsPlus.branch("15");
    ASN1ObjectIdentifier sphincsPlus_shake_256f_r3 = sphincsPlus.branch("16");
    ASN1ObjectIdentifier sphincsPlus_haraka_256s_r3 = sphincsPlus.branch("17");
    ASN1ObjectIdentifier sphincsPlus_haraka_256f_r3 = sphincsPlus.branch("18");

    ASN1ObjectIdentifier sphincsPlus_sha2_128s_r3_simple = sphincsPlus.branch("19");
    ASN1ObjectIdentifier sphincsPlus_sha2_128f_r3_simple = sphincsPlus.branch("20");
    ASN1ObjectIdentifier sphincsPlus_shake_128s_r3_simple = sphincsPlus.branch("21");
    ASN1ObjectIdentifier sphincsPlus_shake_128f_r3_simple = sphincsPlus.branch("22");
    ASN1ObjectIdentifier sphincsPlus_haraka_128s_r3_simple = sphincsPlus.branch("23");
    ASN1ObjectIdentifier sphincsPlus_haraka_128f_r3_simple = sphincsPlus.branch("24");

    ASN1ObjectIdentifier sphincsPlus_sha2_192s_r3_simple = sphincsPlus.branch("25");
    ASN1ObjectIdentifier sphincsPlus_sha2_192f_r3_simple = sphincsPlus.branch("26");
    ASN1ObjectIdentifier sphincsPlus_shake_192s_r3_simple = sphincsPlus.branch("27");
    ASN1ObjectIdentifier sphincsPlus_shake_192f_r3_simple = sphincsPlus.branch("28");
    ASN1ObjectIdentifier sphincsPlus_haraka_192s_r3_simple = sphincsPlus.branch("29");
    ASN1ObjectIdentifier sphincsPlus_haraka_192f_r3_simple = sphincsPlus.branch("30");

    ASN1ObjectIdentifier sphincsPlus_sha2_256s_r3_simple = sphincsPlus.branch("31");
    ASN1ObjectIdentifier sphincsPlus_sha2_256f_r3_simple = sphincsPlus.branch("32");
    ASN1ObjectIdentifier sphincsPlus_shake_256s_r3_simple = sphincsPlus.branch("33");
    ASN1ObjectIdentifier sphincsPlus_shake_256f_r3_simple = sphincsPlus.branch("34");
    ASN1ObjectIdentifier sphincsPlus_haraka_256s_r3_simple = sphincsPlus.branch("35");
    ASN1ObjectIdentifier sphincsPlus_haraka_256f_r3_simple = sphincsPlus.branch("36");


    ASN1ObjectIdentifier sphincsPlus_interop = new ASN1ObjectIdentifier("1.3.9999.6");

    /** 1.3.9999.6.4.13 OQS_OID_SPHINCSSHA2128FSIMPLE */
    ASN1ObjectIdentifier sphincsPlus_sha2_128f = new ASN1ObjectIdentifier("1.3.9999.6.4.13");
    /** 1.3.9999.6.4.16 OQS_OID_SPHINCSSHA2128SSIMPLE */
    ASN1ObjectIdentifier sphincsPlus_sha2_128s = new ASN1ObjectIdentifier("1.3.9999.6.4.16");
    /** 1.3.9999.6.5.10 OQS_OID_SPHINCSSHA2192FSIMPLE */
    ASN1ObjectIdentifier sphincsPlus_sha2_192f = new ASN1ObjectIdentifier("1.3.9999.6.5.10");
    /** 1.3.9999.6.5.12 OQS_OID_SPHINCSSHA2192SSIMPLE */
    ASN1ObjectIdentifier sphincsPlus_sha2_192s = new ASN1ObjectIdentifier("1.3.9999.6.5.12");
    /** 1.3.9999.6.6.10 OQS_OID_SPHINCSSHA2256FSIMPLE */
    ASN1ObjectIdentifier sphincsPlus_sha2_256f = new ASN1ObjectIdentifier("1.3.9999.6.6.10");
    /** 1.3.9999.6.6.12 OQS_OID_SPHINCSSHA2256SSIMPLE */
    ASN1ObjectIdentifier sphincsPlus_sha2_256s = new ASN1ObjectIdentifier("1.3.9999.6.6.12");

    /** 1.3.9999.6.7.13 OQS_OID_SPHINCSSHAKE128FSIMPLE */
    ASN1ObjectIdentifier sphincsPlus_shake_128f = new ASN1ObjectIdentifier("1.3.9999.6.7.13");
    /** 1.3.9999.6.7.16 OQS_OID_SPHINCSSHAKE128SSIMPLE */
    ASN1ObjectIdentifier sphincsPlus_shake_128s = new ASN1ObjectIdentifier("1.3.9999.6.7.16");
    /** 1.3.9999.6.8.10 OQS_OID_SPHINCSSHAKE192FSIMPLE */
    ASN1ObjectIdentifier sphincsPlus_shake_192f = new ASN1ObjectIdentifier("1.3.9999.6.8.10");
    /** 1.3.9999.6.8.12 OQS_OID_SPHINCSSHAKE192SSIMPLE */
    ASN1ObjectIdentifier sphincsPlus_shake_192s = new ASN1ObjectIdentifier("1.3.9999.6.8.12");
    /** 1.3.9999.6.9.10 OQS_OID_SPHINCSSHAKE256FSIMPLE */
    ASN1ObjectIdentifier sphincsPlus_shake_256f = new ASN1ObjectIdentifier("1.3.9999.6.9.10");
    /** 1.3.9999.6.9.12 OQS_OID_SPHINCSSHAKE256SSIMPLE */
    ASN1ObjectIdentifier sphincsPlus_shake_256s = new ASN1ObjectIdentifier("1.3.9999.6.9.12");
    /** 1.3.9999.6.4.14 OQS_OID_P256_SPHINCSSHA2128FSIMPLE */
    ASN1ObjectIdentifier p256_sphincs_sha2_128f_simple = new ASN1ObjectIdentifier("1.3.9999.6.4.14");
    /** 1.3.9999.6.4.15 OQS_OID_RSA3072_SPHINCSSHA2128FSIMPLE */
    ASN1ObjectIdentifier rsa_3072_sphincs_sha2_128f_simple = new ASN1ObjectIdentifier("1.3.9999.6.4.15");
    /** 1.3.9999.6.4.17 OQS_OID_P256_SPHINCSSHA2128SSIMPLE */
    ASN1ObjectIdentifier p256_sphincs_sha2_128s_simple = new ASN1ObjectIdentifier("1.3.9999.6.4.17");
    /** 1.3.9999.6.4.18 OQS_OID_RSA3072_SPHINCSSHA2128SSIMPLE */
    ASN1ObjectIdentifier rsa_3072_sphincs_sha2_128s_simple = new ASN1ObjectIdentifier("1.3.9999.6.4.18");
    /** 1.3.9999.6.5.11 OQS_OID_P384_SPHINCSSHA2192FSIMPLE */
    ASN1ObjectIdentifier p384_sphincs_sha2_192f_simple = new ASN1ObjectIdentifier("1.3.9999.6.5.11");
    /** 1.3.9999.6.5.13 OQS_OID_P384_SPHINCSSHA2192SSIMPLE */
    ASN1ObjectIdentifier p384_sphincs_sha2192s_simple = new ASN1ObjectIdentifier("1.3.9999.6.5.13");
    /** 1.3.9999.6.6.11 OQS_OID_P521_SPHINCSSHA2256FSIMPLE */
    ASN1ObjectIdentifier p521_sphincs_sha2_256f_simple = new ASN1ObjectIdentifier("1.3.9999.6.6.11");
    /** 1.3.9999.6.6.13 OQS_OID_P521_SPHINCSSHA2256SSIMPLE */
    ASN1ObjectIdentifier p521_sphincs_sha2_256s_simple = new ASN1ObjectIdentifier("1.3.9999.6.6.13");
    /** 1.3.9999.6.7.14 OQS_OID_P256_SPHINCSSHAKE128FSIMPLE */
    ASN1ObjectIdentifier p256_sphincs_shake_128f_simple = new ASN1ObjectIdentifier("1.3.9999.6.7.14");
    /** 1.3.9999.6.7.15 OQS_OID_RSA3072_SPHINCSSHAKE128FSIMPLE */
    ASN1ObjectIdentifier rsa_3072_sphincs_shake_128f_simple = new ASN1ObjectIdentifier("1.3.9999.6.7.15");
    /** 1.3.9999.6.7.17 OQS_OID_P256_SPHINCSSHAKE128SSIMPLE */
    ASN1ObjectIdentifier p256_sphincs_shake_128s_simple = new ASN1ObjectIdentifier("1.3.9999.6.7.17");
    /** 1.3.9999.6.7.18 OQS_OID_RSA3072_SPHINCSSHAKE128SSIMPLE */
    ASN1ObjectIdentifier rsa_3072_sphincs_shake_128s_simple = new ASN1ObjectIdentifier("1.3.9999.6.7.18");
    /** 1.3.9999.6.8.11 OQS_OID_P384_SPHINCSSHAKE192FSIMPLE */
    ASN1ObjectIdentifier p384_sphincs_shake_192f_simple = new ASN1ObjectIdentifier("1.3.9999.6.8.11");
    /** 1.3.9999.6.8.13 OQS_OID_P384_SPHINCSSHAKE192SSIMPLE */
    ASN1ObjectIdentifier p384_sphincs_shake_192s_simple = new ASN1ObjectIdentifier("1.3.9999.6.8.13");
    /** 1.3.9999.6.9.11 OQS_OID_P521_SPHINCSSHAKE256FSIMPLE */
    ASN1ObjectIdentifier p521_sphincs_shake256f_simple = new ASN1ObjectIdentifier("1.3.9999.6.9.11");
    /** 1.3.9999.6.9.13 OQS_OID_P521_SPHINCSSHAKE256SSIMPLE */
    ASN1ObjectIdentifier p521_sphincs_shake256s_simple = new ASN1ObjectIdentifier("1.3.9999.6.9.13");

    /**
     * Picnic
     */
    ASN1ObjectIdentifier picnic = bc_sig.branch("6");

    ASN1ObjectIdentifier picnic_key = picnic.branch("1");

    ASN1ObjectIdentifier picnicl1fs = picnic_key.branch("1");
    ASN1ObjectIdentifier picnicl1ur = picnic_key.branch("2");
    ASN1ObjectIdentifier picnicl3fs = picnic_key.branch("3");
    ASN1ObjectIdentifier picnicl3ur = picnic_key.branch("4");
    ASN1ObjectIdentifier picnicl5fs = picnic_key.branch("5");
    ASN1ObjectIdentifier picnicl5ur = picnic_key.branch("6");
    ASN1ObjectIdentifier picnic3l1 = picnic_key.branch("7");
    ASN1ObjectIdentifier picnic3l3 = picnic_key.branch("8");
    ASN1ObjectIdentifier picnic3l5 = picnic_key.branch("9");
    ASN1ObjectIdentifier picnicl1full = picnic_key.branch("10");
    ASN1ObjectIdentifier picnicl3full = picnic_key.branch("11");
    ASN1ObjectIdentifier picnicl5full = picnic_key.branch("12");

    ASN1ObjectIdentifier picnic_signature = picnic.branch("2");

    ASN1ObjectIdentifier picnic_with_sha512 = picnic_signature.branch("1");
    ASN1ObjectIdentifier picnic_with_shake256 = picnic_signature.branch("2");
    ASN1ObjectIdentifier picnic_with_sha3_512 = picnic_signature.branch("3");

    /*
     * Falcon
     */
    ASN1ObjectIdentifier falcon = bc_sig.branch("7");

    ASN1ObjectIdentifier old_falcon_512 = new ASN1ObjectIdentifier("1.3.9999.3.6");  // falcon.branch("1");
    ASN1ObjectIdentifier old_falcon_1024 = new ASN1ObjectIdentifier("1.3.9999.3.9"); // falcon.branch("2");

    /** 1.3.9999.3.11 OQS_OID_FALCON512 */
    ASN1ObjectIdentifier falcon_512 = new ASN1ObjectIdentifier("1.3.9999.3.11");
    /** 1.3.9999.3.12 OQS_OID_P256_FALCON512 */
    ASN1ObjectIdentifier p256_falcon_512 = new ASN1ObjectIdentifier("1.3.9999.3.12");
    /** 1.3.9999.3.13 OQS_OID_RSA3072_FALCON512 */
    ASN1ObjectIdentifier rsa_3072_falcon_512 = new ASN1ObjectIdentifier("1.3.9999.3.13");
    /** 1.3.9999.3.14 OQS_OID_FALCON1024 */
    ASN1ObjectIdentifier falcon_1024 = new ASN1ObjectIdentifier("1.3.9999.3.14");
    /** 1.3.9999.3.15 OQS_OID_P521_FALCON1024 */
    ASN1ObjectIdentifier p521_falcon1024 = new ASN1ObjectIdentifier("1.3.9999.3.15");
    /** 1.3.9999.3.16 OQS_OID_FALCONPADDED512 */
    ASN1ObjectIdentifier falcon_padded_512 = new ASN1ObjectIdentifier("1.3.9999.3.16");
    /** 1.3.9999.3.17 OQS_OID_P256_FALCONPADDED512 */
    ASN1ObjectIdentifier p256_falcon_padded512 = new ASN1ObjectIdentifier("1.3.9999.3.17");
    /** 1.3.9999.3.18 OQS_OID_RSA3072_FALCONPADDED512 */
    ASN1ObjectIdentifier rsa_3072_falconpadded512 = new ASN1ObjectIdentifier("1.3.9999.3.18");
    /** 1.3.9999.3.19 OQS_OID_FALCONPADDED1024 */
    ASN1ObjectIdentifier falcon_padded_1024 = new ASN1ObjectIdentifier("1.3.9999.3.19");
    /** 1.3.9999.3.20 OQS_OID_P521_FALCONPADDED1024 */
    ASN1ObjectIdentifier p521_falcon_padded_1024 = new ASN1ObjectIdentifier("1.3.9999.3.20");

    /*
     * Dilithium
     */
    ASN1ObjectIdentifier dilithium = bc_sig.branch("8");

    // OpenSSL OIDs
    ASN1ObjectIdentifier dilithium2 = new ASN1ObjectIdentifier("1.3.6.1.4.1.2.267.12.4.4"); // dilithium.branch("1");
    ASN1ObjectIdentifier dilithium3 = new ASN1ObjectIdentifier("1.3.6.1.4.1.2.267.12.6.5"); // dilithium.branch("2");
    ASN1ObjectIdentifier dilithium5 = new ASN1ObjectIdentifier("1.3.6.1.4.1.2.267.12.8.7"); // dilithium.branch("3");
    ASN1ObjectIdentifier dilithium2_aes = new ASN1ObjectIdentifier("1.3.6.1.4.1.2.267.11.4.4"); // dilithium.branch("4");
    ASN1ObjectIdentifier dilithium3_aes = new ASN1ObjectIdentifier("1.3.6.1.4.1.2.267.11.6.5"); // dilithium.branch("5");
    ASN1ObjectIdentifier dilithium5_aes = new ASN1ObjectIdentifier("1.3.6.1.4.1.2.267.11.8.7"); // dilithium.branch("6");

    /*
     * ML-DSA
     */
    // /** 2.16.840.1.101.3.4.3.17 OQS_OID_MLDSA44 */
    /** 1.3.9999.7.5 OQS_OID_P256_MLDSA44 */
    ASN1ObjectIdentifier p256_mldsa44 = new ASN1ObjectIdentifier("1.3.9999.7.5");
    /** 1.3.9999.7.6 OQS_OID_RSA3072_MLDSA44 */
    ASN1ObjectIdentifier rsa3072_mldsa44 = new ASN1ObjectIdentifier("1.3.9999.7.6");
    /** 2.16.840.1.114027.80.8.1.1 OQS_OID_MLDSA44_pss2048 */
    ASN1ObjectIdentifier mldsa44_pss2048 = new ASN1ObjectIdentifier("2.16.840.1.114027.80.8.1.1");
    /** 2.16.840.1.114027.80.8.1.2 OQS_OID_MLDSA44_rsa2048 */
    ASN1ObjectIdentifier mldsa44_rsa2048 = new ASN1ObjectIdentifier("2.16.840.1.114027.80.8.1.2");
    /** 2.16.840.1.114027.80.8.1.3 OQS_OID_MLDSA44_ed25519 */
    ASN1ObjectIdentifier mldsa44_ed25519 = new ASN1ObjectIdentifier("2.16.840.1.114027.80.8.1.3");
    /** 2.16.840.1.114027.80.8.1.4 OQS_OID_MLDSA44_p256 */
    ASN1ObjectIdentifier mldsa44_p256 = new ASN1ObjectIdentifier("2.16.840.1.114027.80.8.1.4");
    /** 2.16.840.1.114027.80.8.1.5 OQS_OID_MLDSA44_bp256 */
    ASN1ObjectIdentifier mldsa44_bp256 = new ASN1ObjectIdentifier("2.16.840.1.114027.80.8.1.5");
    // /** 2.16.840.1.101.3.4.3.18 OQS_OID_MLDSA65 */
    /** 1.3.9999.7.7 OQS_OID_P384_MLDSA65 */
    ASN1ObjectIdentifier p384_mldsa65 = new ASN1ObjectIdentifier("1.3.9999.7.7");
    /** 2.16.840.1.114027.80.8.1.6 OQS_OID_MLDSA65_pss3072 */
    ASN1ObjectIdentifier mldsa65_pss3072 = new ASN1ObjectIdentifier("2.16.840.1.114027.80.8.1.6");
    /** 2.16.840.1.114027.80.8.1.7 OQS_OID_MLDSA65_rsa3072 */
    ASN1ObjectIdentifier mldsa65_rsa3072 = new ASN1ObjectIdentifier("2.16.840.1.114027.80.8.1.7");
    /** 2.16.840.1.114027.80.8.1.8 OQS_OID_MLDSA65_p256 */
    ASN1ObjectIdentifier mldsa65_p256 = new ASN1ObjectIdentifier("2.16.840.1.114027.80.8.1.8");
    /** 2.16.840.1.114027.80.8.1.9 OQS_OID_MLDSA65_bp256 */
    ASN1ObjectIdentifier mldsa65_bp256 = new ASN1ObjectIdentifier("2.16.840.1.114027.80.8.1.9");
    /** 2.16.840.1.114027.80.8.1.10 OQS_OID_MLDSA65_ed25519 */
    ASN1ObjectIdentifier mldsa65_ed25519 = new ASN1ObjectIdentifier("2.16.840.1.114027.80.8.1.10");
    // /** 2.16.840.1.101.3.4.3.19 OQS_OID_MLDSA87 */
    /** 1.3.9999.7.8 OQS_OID_P521_MLDSA87 */
    ASN1ObjectIdentifier p521_mldsa87 = new ASN1ObjectIdentifier("1.3.9999.7.8");
    /** 2.16.840.1.114027.80.8.1.11 OQS_OID_MLDSA87_p384 */
    ASN1ObjectIdentifier mldsa87_p384 = new ASN1ObjectIdentifier("2.16.840.1.114027.80.8.1.11");
    /** 2.16.840.1.114027.80.8.1.12 OQS_OID_MLDSA87_bp384 */
    ASN1ObjectIdentifier mldsa87_bp384 = new ASN1ObjectIdentifier("2.16.840.1.114027.80.8.1.12");
    /** 2.16.840.1.114027.80.8.1.13 OQS_OID_MLDSA87_ed448 */
    ASN1ObjectIdentifier mldsa87_ed448 = new ASN1ObjectIdentifier("2.16.840.1.114027.80.8.1.13");

    /** 2.16.840.1.114027.80.9.1.0 id-MLDSA44-RSA2048-PSS-SHA256 */
    ASN1ObjectIdentifier id_MLDSA44_RSA2048_PSS_SHA256 = new ASN1ObjectIdentifier("2.16.840.1.114027.80.9.1.0");
    /** 2.16.840.1.114027.80.9.1.1 id-MLDSA44-RSA2048-PKCS15-SHA256 */
    ASN1ObjectIdentifier id_MLDSA44_RSA2048_PKCS15_SHA256 = new ASN1ObjectIdentifier("2.16.840.1.114027.80.9.1.1");
    /** 2.16.840.1.114027.80.9.1.2 id-MLDSA44-Ed25519-SHA512 */
    ASN1ObjectIdentifier id_MLDSA44_Ed25519_SHA512 = new ASN1ObjectIdentifier("2.16.840.1.114027.80.9.1.2");
    /** 2.16.840.1.114027.80.9.1.3 id-MLDSA44-ECDSA-P256-SHA256 */
    ASN1ObjectIdentifier id_MLDSA44_ECDSA_P256_SHA256 = new ASN1ObjectIdentifier("2.16.840.1.114027.80.9.1.3");
    /** 2.16.840.1.114027.80.9.1.4 id-MLDSA65-RSA3072-PSS-SHA512 */
    ASN1ObjectIdentifier id_MLDSA65_RSA3072_PSS_SHA512 = new ASN1ObjectIdentifier("2.16.840.1.114027.80.9.1.4");
    /** 2.16.840.1.114027.80.9.1.5 id-MLDSA65-RSA3072-PKCS15-SHA512 */
    ASN1ObjectIdentifier id_MLDSA65_RSA3072_PKCS15_SHA512 = new ASN1ObjectIdentifier("2.16.840.1.114027.80.9.1.5");
    /** 2.16.840.1.114027.80.9.1.6 id-MLDSA65-RSA4096-PSS-SHA512 */
    ASN1ObjectIdentifier id_MLDSA65_RSA4096_PSS_SHA512 = new ASN1ObjectIdentifier("2.16.840.1.114027.80.9.1.6");
    /** 2.16.840.1.114027.80.9.1.7 id-MLDSA65-RSA4096-PKCS15-SHA512 */
    ASN1ObjectIdentifier id_MLDSA65_RSA4096_PKCS15_SHA512 = new ASN1ObjectIdentifier("2.16.840.1.114027.80.9.1.7");
    /** 2.16.840.1.114027.80.9.1.8 id-MLDSA65-ECDSA-P256-SHA512 */
    ASN1ObjectIdentifier id_MLDSA65_ECDSA_P256_SHA512 = new ASN1ObjectIdentifier("2.16.840.1.114027.80.9.1.8");
    /** 2.16.840.1.114027.80.9.1.9 id-MLDSA65-ECDSA-P384-SHA512 */
    ASN1ObjectIdentifier id_MLDSA65_ECDSA_P384_SHA512 = new ASN1ObjectIdentifier("2.16.840.1.114027.80.9.1.9");
    /** 2.16.840.1.114027.80.9.1.10 id-MLDSA65-ECDSA-brainpoolP256r1-SHA512 */
    ASN1ObjectIdentifier id_MLDSA65_ECDSA_brainpoolP256r1_SHA512 = new ASN1ObjectIdentifier("2.16.840.1.114027.80.9.1.10");
    /** 2.16.840.1.114027.80.9.1.11 id-MLDSA65-Ed25519-SHA512 */
    ASN1ObjectIdentifier id_MLDSA65_Ed25519_SHA512 = new ASN1ObjectIdentifier("2.16.840.1.114027.80.9.1.11");
    /** 2.16.840.1.114027.80.9.1.12 id-MLDSA87-ECDSA-P384-SHA512 */
    ASN1ObjectIdentifier id_MLDSA87_ECDSA_P384_SHA512 = new ASN1ObjectIdentifier("2.16.840.1.114027.80.9.1.12");
    /** 2.16.840.1.114027.80.9.1.13 id-MLDSA87-ECDSA-brainpoolP384r1-SHA512 */
    ASN1ObjectIdentifier id_MLDSA87_ECDSA_brainpoolP384r1_SHA512 = new ASN1ObjectIdentifier("2.16.840.1.114027.80.9.1.13");
    /** 2.16.840.1.114027.80.9.1.14 id-MLDSA87-Ed448-SHAKE256 */
    ASN1ObjectIdentifier id_MLDSA87_Ed448_SHAKE256 = new ASN1ObjectIdentifier("2.16.840.1.114027.80.9.1.14");
    /** 2.16.840.1.114027.80.9.1.15 id-MLDSA87-RSA3072-PSS-SHA512 */
    ASN1ObjectIdentifier id_MLDSA87_RSA3072_PSS_SHA512 = new ASN1ObjectIdentifier("2.16.840.1.114027.80.9.1.15");
    /** 2.16.840.1.114027.80.9.1.16 id-MLDSA87-RSA4096-PSS-SHA512 */
    ASN1ObjectIdentifier id_MLDSA87_RSA4096_PSS_SHA512 = new ASN1ObjectIdentifier("2.16.840.1.114027.80.9.1.16");
    /** 2.16.840.1.114027.80.9.1.17 id-MLDSA87-ECDSA-P521-SHA512 */
    ASN1ObjectIdentifier id_MLDSA87_ECDSA_P521_SHA512 = new ASN1ObjectIdentifier("2.16.840.1.114027.80.9.1.17");

    /*
     * Rainbow
     */
    ASN1ObjectIdentifier rainbow = bc_sig.branch("9");

    ASN1ObjectIdentifier rainbow_III_classic = rainbow.branch("1");
    ASN1ObjectIdentifier rainbow_III_circumzenithal = rainbow.branch("2");
    ASN1ObjectIdentifier rainbow_III_compressed = rainbow.branch("3");
    ASN1ObjectIdentifier rainbow_V_classic = rainbow.branch("4");
    ASN1ObjectIdentifier rainbow_V_circumzenithal = rainbow.branch("5");
    ASN1ObjectIdentifier rainbow_V_compressed = rainbow.branch("6");

    /**
     * key_exchange(3) algorithms
     */
    ASN1ObjectIdentifier bc_exch = bc.branch("3");

    /**
     * NewHope
     */
    ASN1ObjectIdentifier newHope = bc_exch.branch("1");

    /**
     * X.509 extension/certificate types
     * <p>
     * 1.3.6.1.4.1.22554.4
     */
    ASN1ObjectIdentifier bc_ext = bc.branch("4");

    ASN1ObjectIdentifier linkedCertificate = bc_ext.branch("1");
    ASN1ObjectIdentifier external_value = bc_ext.branch("2");

    /**
     * Placeholder for the id-ad-certDiscovery access method defined by
     * draft-ietf-lamps-certdiscovery-03 (registered as TBD2 against the SMI
     * Security for PKIX Access Descriptor registry). Used as the
     * AccessDescription.accessMethod inside a SubjectInfoAccess extension to
     * advertise that the accessLocation points at a related certificate.
     * <p>
     * 1.3.6.1.4.1.22554.4.3 (BC private placeholder; replace with the
     * IANA-assigned id-ad.N once the draft progresses to RFC)
     */
    ASN1ObjectIdentifier id_ad_certDiscovery = bc_ext.branch("3");

    /**
     * Placeholder for the id-on-relatedCertificateDescriptor otherName type
     * defined by draft-ietf-lamps-certdiscovery-03 (registered as TBD3
     * against the SMI Security for PKIX Other Name Forms registry). Used as
     * the OtherName.type-id wrapping the RelatedCertificateDescriptor
     * carried inside the SIA extension's accessLocation GeneralName.
     * <p>
     * 1.3.6.1.4.1.22554.4.4 (BC private placeholder; replace with the
     * IANA-assigned id-on.N once the draft progresses to RFC)
     */
    ASN1ObjectIdentifier id_on_relatedCertificateDescriptor = bc_ext.branch("4");

    /**
     * Placeholder for the id-rcd discovery-intent arc defined by
     * draft-ietf-lamps-certdiscovery-03. Parent of the five DiscoveryIntentId
     * values below. 1.3.6.1.4.1.22554.4.5 (BC private placeholder).
     *
     * @deprecated draft-ietf-lamps-certdiscovery-04 removed the intent field from
     * RelatedCertificateDescriptor and with it the id-rcd arc; nothing in BC uses
     * these values and they will be removed.
     */
    @Deprecated
    ASN1ObjectIdentifier id_rcd = bc_ext.branch("5");

    /**
     * id-rcd-agility: secondary certificate provides cryptographic agility.
     *
     * @deprecated removed with the intent field in draft-ietf-lamps-certdiscovery-04, see {@link #id_rcd}.
     */
    @Deprecated
    ASN1ObjectIdentifier id_rcd_agility = id_rcd.branch("1");
    /**
     * id-rcd-redundancy: secondary certificate is a backup (different CA / validity).
     *
     * @deprecated removed with the intent field in draft-ietf-lamps-certdiscovery-04, see {@link #id_rcd}.
     */
    @Deprecated
    ASN1ObjectIdentifier id_rcd_redundancy = id_rcd.branch("2");
    /**
     * id-rcd-dual: secondary certificate provides the complementary key usage (sign/encrypt split).
     *
     * @deprecated removed with the intent field in draft-ietf-lamps-certdiscovery-04, see {@link #id_rcd}.
     */
    @Deprecated
    ASN1ObjectIdentifier id_rcd_dual = id_rcd.branch("3");
    /**
     * id-rcd-priv-key-stmt: secondary certificate carries a proof-of-possession statement signed for the primary.
     *
     * @deprecated removed with the intent field in draft-ietf-lamps-certdiscovery-04, see {@link #id_rcd}.
     */
    @Deprecated
    ASN1ObjectIdentifier id_rcd_priv_key_stmt = id_rcd.branch("4");
    /**
     * id-rcd-self: descriptor points at the location of the current certificate itself.
     *
     * @deprecated removed with the intent field in draft-ietf-lamps-certdiscovery-04, see {@link #id_rcd}.
     */
    @Deprecated
    ASN1ObjectIdentifier id_rcd_self = id_rcd.branch("5");

    /**
     * KEM(5) algorithms
     */
    ASN1ObjectIdentifier bc_kem = bc.branch("5");

    /**
     * Classic McEliece
     */
    ASN1ObjectIdentifier pqc_kem_mceliece = bc_kem.branch("1");

    ASN1ObjectIdentifier mceliece348864_r3 = pqc_kem_mceliece.branch("1");
    ASN1ObjectIdentifier mceliece348864f_r3 = pqc_kem_mceliece.branch("2");
    ASN1ObjectIdentifier mceliece460896_r3 = pqc_kem_mceliece.branch("3");
    ASN1ObjectIdentifier mceliece460896f_r3 = pqc_kem_mceliece.branch("4");
    ASN1ObjectIdentifier mceliece6688128_r3 = pqc_kem_mceliece.branch("5");
    ASN1ObjectIdentifier mceliece6688128f_r3 = pqc_kem_mceliece.branch("6");
    ASN1ObjectIdentifier mceliece6960119_r3 = pqc_kem_mceliece.branch("7");
    ASN1ObjectIdentifier mceliece6960119f_r3 = pqc_kem_mceliece.branch("8");
    ASN1ObjectIdentifier mceliece8192128_r3 = pqc_kem_mceliece.branch("9");
    ASN1ObjectIdentifier mceliece8192128f_r3 = pqc_kem_mceliece.branch("10");

    /**
     * Frodo
     */
    ASN1ObjectIdentifier pqc_kem_frodo = bc_kem.branch("2");

    ASN1ObjectIdentifier frodokem640aes = pqc_kem_frodo.branch("1");
    ASN1ObjectIdentifier frodokem640shake = pqc_kem_frodo.branch("2");
    ASN1ObjectIdentifier frodokem976aes = pqc_kem_frodo.branch("3");
    ASN1ObjectIdentifier frodokem976shake = pqc_kem_frodo.branch("4");
    ASN1ObjectIdentifier frodokem1344aes = pqc_kem_frodo.branch("5");
    ASN1ObjectIdentifier frodokem1344shake = pqc_kem_frodo.branch("6");

    /**
     * SABER
     */
    ASN1ObjectIdentifier pqc_kem_saber = bc_kem.branch("3");

    ASN1ObjectIdentifier lightsaberkem128r3 = pqc_kem_saber.branch("1");
    ASN1ObjectIdentifier saberkem128r3 = pqc_kem_saber.branch("2");
    ASN1ObjectIdentifier firesaberkem128r3 = pqc_kem_saber.branch("3");
    ASN1ObjectIdentifier lightsaberkem192r3 = pqc_kem_saber.branch("4");
    ASN1ObjectIdentifier saberkem192r3 = pqc_kem_saber.branch("5");
    ASN1ObjectIdentifier firesaberkem192r3 = pqc_kem_saber.branch("6");
    ASN1ObjectIdentifier lightsaberkem256r3 = pqc_kem_saber.branch("7");
    ASN1ObjectIdentifier saberkem256r3 = pqc_kem_saber.branch("8");
    ASN1ObjectIdentifier firesaberkem256r3 = pqc_kem_saber.branch("9");
    ASN1ObjectIdentifier ulightsaberkemr3 = pqc_kem_saber.branch("10");
    ASN1ObjectIdentifier usaberkemr3 = pqc_kem_saber.branch("11");
    ASN1ObjectIdentifier ufiresaberkemr3 = pqc_kem_saber.branch("12");
    ASN1ObjectIdentifier lightsaberkem90sr3 = pqc_kem_saber.branch("13");
    ASN1ObjectIdentifier saberkem90sr3 = pqc_kem_saber.branch("14");
    ASN1ObjectIdentifier firesaberkem90sr3 = pqc_kem_saber.branch("15");
    ASN1ObjectIdentifier ulightsaberkem90sr3 = pqc_kem_saber.branch("16");
    ASN1ObjectIdentifier usaberkem90sr3 = pqc_kem_saber.branch("17");
    ASN1ObjectIdentifier ufiresaberkem90sr3 = pqc_kem_saber.branch("18");

    /**
     * SIKE
     */
    ASN1ObjectIdentifier pqc_kem_sike = bc_kem.branch("4");

    ASN1ObjectIdentifier sikep434 = pqc_kem_sike.branch("1");
    ASN1ObjectIdentifier sikep503 = pqc_kem_sike.branch("2");
    ASN1ObjectIdentifier sikep610 = pqc_kem_sike.branch("3");
    ASN1ObjectIdentifier sikep751 = pqc_kem_sike.branch("4");
    ASN1ObjectIdentifier sikep434_compressed = pqc_kem_sike.branch("5");
    ASN1ObjectIdentifier sikep503_compressed = pqc_kem_sike.branch("6");
    ASN1ObjectIdentifier sikep610_compressed = pqc_kem_sike.branch("7");
    ASN1ObjectIdentifier sikep751_compressed = pqc_kem_sike.branch("8");

    /**
     * NTRU
     */
    ASN1ObjectIdentifier pqc_kem_ntru = bc_kem.branch("5");

    ASN1ObjectIdentifier ntruhps2048509 = pqc_kem_ntru.branch("1");
    ASN1ObjectIdentifier ntruhps2048677 = pqc_kem_ntru.branch("2");
    ASN1ObjectIdentifier ntruhps4096821 = pqc_kem_ntru.branch("3");
    ASN1ObjectIdentifier ntruhrss701 = pqc_kem_ntru.branch("4");
    ASN1ObjectIdentifier ntruhps40961229 = pqc_kem_ntru.branch("5");
    ASN1ObjectIdentifier ntruhrss1373 = pqc_kem_ntru.branch("6");

    /**
     * Kyber
     */
    ASN1ObjectIdentifier pqc_kem_kyber = bc_kem.branch("6");

    ASN1ObjectIdentifier kyber512 = pqc_kem_kyber.branch("1");
    ASN1ObjectIdentifier kyber768 = pqc_kem_kyber.branch("2");
    ASN1ObjectIdentifier kyber1024 = pqc_kem_kyber.branch("3");
    ASN1ObjectIdentifier kyber512_aes = pqc_kem_kyber.branch("4");
    ASN1ObjectIdentifier kyber768_aes = pqc_kem_kyber.branch("5");
    ASN1ObjectIdentifier kyber1024_aes = pqc_kem_kyber.branch("6");

    /**
     * NTRUPrime
     */
    ASN1ObjectIdentifier pqc_kem_ntruprime = bc_kem.branch("7");

    ASN1ObjectIdentifier pqc_kem_ntrulprime = pqc_kem_ntruprime.branch("1");
    ASN1ObjectIdentifier ntrulpr653 = pqc_kem_ntrulprime.branch("1");
    ASN1ObjectIdentifier ntrulpr761 = pqc_kem_ntrulprime.branch("2");
    ASN1ObjectIdentifier ntrulpr857 = pqc_kem_ntrulprime.branch("3");
    ASN1ObjectIdentifier ntrulpr953 = pqc_kem_ntrulprime.branch("4");
    ASN1ObjectIdentifier ntrulpr1013 = pqc_kem_ntrulprime.branch("5");
    ASN1ObjectIdentifier ntrulpr1277 = pqc_kem_ntrulprime.branch("6");

    ASN1ObjectIdentifier pqc_kem_sntruprime = pqc_kem_ntruprime.branch("2");
    ASN1ObjectIdentifier sntrup653 = pqc_kem_sntruprime.branch("1");
    ASN1ObjectIdentifier sntrup761 = pqc_kem_sntruprime.branch("2");
    ASN1ObjectIdentifier sntrup857 = pqc_kem_sntruprime.branch("3");
    ASN1ObjectIdentifier sntrup953 = pqc_kem_sntruprime.branch("4");
    ASN1ObjectIdentifier sntrup1013 = pqc_kem_sntruprime.branch("5");
    ASN1ObjectIdentifier sntrup1277 = pqc_kem_sntruprime.branch("6");

    /**
     * BIKE
     **/
    ASN1ObjectIdentifier pqc_kem_bike = bc_kem.branch("8");

    ASN1ObjectIdentifier bike128 = pqc_kem_bike.branch("1");
    ASN1ObjectIdentifier bike192 = pqc_kem_bike.branch("2");
    ASN1ObjectIdentifier bike256 = pqc_kem_bike.branch("3");

    /**
     * HQC
     **/
    ASN1ObjectIdentifier pqc_kem_hqc = bc_kem.branch("9");

    ASN1ObjectIdentifier hqc128 = pqc_kem_hqc.branch("1");
    ASN1ObjectIdentifier hqc192 = pqc_kem_hqc.branch("2");
    ASN1ObjectIdentifier hqc256 = pqc_kem_hqc.branch("3");
    
    /**
     * Mayo
     */
    ASN1ObjectIdentifier mayo = bc_sig.branch("10");

    /**
     * 1.3.9999.8.1.3 OQS_OID_MAYO1, round 2.
     *
     * @deprecated round 2, which BC no longer recognises; MAYO-1 is now {@link #mayo_1_r3}.
     */
    @Deprecated
    ASN1ObjectIdentifier mayo_1 = new ASN1ObjectIdentifier("1.3.9999.8.1.3");
    /**
     * 1.3.9999.8.1.4 OQS_OID_P256_MAYO1, round 2.
     *
     * @deprecated round 2; the round-3 identifier is {@link #p256_mayo1_r3}.
     */
    @Deprecated
    ASN1ObjectIdentifier p256_mayo1 = new ASN1ObjectIdentifier("1.3.9999.8.1.4");
    /**
     * 1.3.9999.8.2.3 OQS_OID_MAYO2, round 2.
     *
     * @deprecated round 2, which BC no longer recognises; MAYO-2 is now {@link #mayo_2_r3}.
     */
    @Deprecated
    ASN1ObjectIdentifier mayo_2 = new ASN1ObjectIdentifier("1.3.9999.8.2.3");
    /**
     * 1.3.9999.8.2.4 OQS_OID_P256_MAYO2, round 2.
     *
     * @deprecated round 2; the round-3 identifier is {@link #p256_mayo2_r3}.
     */
    @Deprecated
    ASN1ObjectIdentifier p256_mayo2 = new ASN1ObjectIdentifier("1.3.9999.8.2.4");
    /**
     * 1.3.9999.8.3.3 OQS_OID_MAYO3, round 2.
     *
     * @deprecated round 2, which BC no longer recognises; MAYO-3 is now {@link #mayo_3_r3}.
     */
    @Deprecated
    ASN1ObjectIdentifier mayo_3 = new ASN1ObjectIdentifier("1.3.9999.8.3.3");
    /**
     * 1.3.9999.8.3.4 OQS_OID_P384_MAYO3, round 2.
     *
     * @deprecated round 2; the round-3 identifier is {@link #p384_mayo3_r3}.
     */
    @Deprecated
    ASN1ObjectIdentifier p384_mayo3 = new ASN1ObjectIdentifier("1.3.9999.8.3.4");
    /**
     * 1.3.9999.8.5.3 OQS_OID_MAYO5, round 2.
     *
     * @deprecated round 2, which BC no longer recognises; MAYO-5 is now {@link #mayo_5_r3}.
     */
    @Deprecated
    ASN1ObjectIdentifier mayo_5 = new ASN1ObjectIdentifier("1.3.9999.8.5.3");
    /**
     * 1.3.9999.8.5.4 OQS_OID_P521_MAYO5, round 2.
     *
     * @deprecated round 2; the round-3 identifier is {@link #p521_mayo5_r3}.
     */
    @Deprecated
    ASN1ObjectIdentifier p521_mayo5 = new ASN1ObjectIdentifier("1.3.9999.8.5.4");

    /**
     * @deprecated the round-2 {@link #mayo_1}, which BC no longer recognises; MAYO-1 is now {@link #mayo_1_r3}.
     */
    @Deprecated
    ASN1ObjectIdentifier mayo1 = mayo_1;
    /**
     * @deprecated the round-2 {@link #mayo_2}, which BC no longer recognises; MAYO-2 is now {@link #mayo_2_r3}.
     */
    @Deprecated
    ASN1ObjectIdentifier mayo2 = mayo_2;
    /**
     * @deprecated the round-2 {@link #mayo_3}, which BC no longer recognises; MAYO-3 is now {@link #mayo_3_r3}.
     */
    @Deprecated
    ASN1ObjectIdentifier mayo3 = mayo_3;
    /**
     * @deprecated the round-2 {@link #mayo_5}, which BC no longer recognises; MAYO-5 is now {@link #mayo_5_r3}.
     */
    @Deprecated
    ASN1ObjectIdentifier mayo5 = mayo_5;

    /*
     * Mayo, NIST round 3 - the Open Quantum Safe identifiers oqs-provider assigns to the round-3
     * parameter sets. Round 3 changed n and m of MAYO-1, n, o and k of MAYO-2, and the whipping
     * schedule of all four sets, so no set is compatible with round 2. The round-3 implementation is
     * registered under these; the round-2 identifiers above are no longer recognised.
     */
    /** 1.3.9999.8.1.5 OQS_OID_MAYO1 */
    ASN1ObjectIdentifier mayo_1_r3 = new ASN1ObjectIdentifier("1.3.9999.8.1.5");
    /** 1.3.9999.8.1.6 OQS_OID_P256_MAYO1 */
    ASN1ObjectIdentifier p256_mayo1_r3 = new ASN1ObjectIdentifier("1.3.9999.8.1.6");
    /** 1.3.9999.8.2.5 OQS_OID_MAYO2 */
    ASN1ObjectIdentifier mayo_2_r3 = new ASN1ObjectIdentifier("1.3.9999.8.2.5");
    /** 1.3.9999.8.2.6 OQS_OID_P256_MAYO2 */
    ASN1ObjectIdentifier p256_mayo2_r3 = new ASN1ObjectIdentifier("1.3.9999.8.2.6");
    /** 1.3.9999.8.3.5 OQS_OID_MAYO3 */
    ASN1ObjectIdentifier mayo_3_r3 = new ASN1ObjectIdentifier("1.3.9999.8.3.5");
    /** 1.3.9999.8.3.6 OQS_OID_P384_MAYO3 */
    ASN1ObjectIdentifier p384_mayo3_r3 = new ASN1ObjectIdentifier("1.3.9999.8.3.6");
    /** 1.3.9999.8.5.5 OQS_OID_MAYO5 */
    ASN1ObjectIdentifier mayo_5_r3 = new ASN1ObjectIdentifier("1.3.9999.8.5.5");
    /** 1.3.9999.8.5.6 OQS_OID_P521_MAYO5 */
    ASN1ObjectIdentifier p521_mayo5_r3 = new ASN1ObjectIdentifier("1.3.9999.8.5.6");

    /*
     * cross
     */
//    /** 1.3.6.1.4.1.62245.2.1.1.2 OQS_OID_CROSSRSDP128BALANCED */
//    ASN1ObjectIdentifier crossrsdp_128balanced = new ASN1ObjectIdentifier("1.3.6.1.4.1.62245.2.1.1.2");
//    /** 1.3.6.1.4.1.62245.2.1.2.2 OQS_OID_CROSSRSDP128FAST */
//    ASN1ObjectIdentifier crossrsdp_128fast = new ASN1ObjectIdentifier("1.3.6.1.4.1.62245.2.1.2.2");
//    /** 1.3.6.1.4.1.62245.2.1.3.2 OQS_OID_CROSSRSDP128SMALL */
//    ASN1ObjectIdentifier crossrsdp_128small = new ASN1ObjectIdentifier("1.3.6.1.4.1.62245.2.1.3.2");
//    /** 1.3.6.1.4.1.62245.2.1.4.2 OQS_OID_CROSSRSDP192BALANCED */
//    ASN1ObjectIdentifier crossrsdp_192balanced = new ASN1ObjectIdentifier("1.3.6.1.4.1.62245.2.1.4.2");
//    /** 1.3.6.1.4.1.62245.2.1.5.2 OQS_OID_CROSSRSDP192FAST */
//    ASN1ObjectIdentifier crossrsdp_192fast = new ASN1ObjectIdentifier("1.3.6.1.4.1.62245.2.1.5.2");
//    /** 1.3.6.1.4.1.62245.2.1.6.2 OQS_OID_CROSSRSDP192SMALL */
//    ASN1ObjectIdentifier crossrsdp_192small = new ASN1ObjectIdentifier("1.3.6.1.4.1.62245.2.1.6.2");
//    /** 1.3.6.1.4.1.62245.2.1.9.2 OQS_OID_CROSSRSDP256SMALL */
//    ASN1ObjectIdentifier crossrsdp256small = new ASN1ObjectIdentifier("1.3.6.1.4.1.62245.2.1.9.2");
//    /** 1.3.6.1.4.1.62245.2.1.10.2 OQS_OID_CROSSRSDPG128BALANCED */
//    ASN1ObjectIdentifier crossrsdpg_128balanced = new ASN1ObjectIdentifier("1.3.6.1.4.1.62245.2.1.10.2");
//    /** 1.3.6.1.4.1.62245.2.1.11.2 OQS_OID_CROSSRSDPG128FAST */
//    ASN1ObjectIdentifier crossrsdpg_128fast = new ASN1ObjectIdentifier("1.3.6.1.4.1.62245.2.1.11.2");
//    /** 1.3.6.1.4.1.62245.2.1.12.2 OQS_OID_CROSSRSDPG128SMALL */
//    ASN1ObjectIdentifier crossrsdpg_128small = new ASN1ObjectIdentifier("1.3.6.1.4.1.62245.2.1.12.2");
//    /** 1.3.6.1.4.1.62245.2.1.13.2 OQS_OID_CROSSRSDPG192BALANCED */
//    ASN1ObjectIdentifier crossrsdpg_192balanced = new ASN1ObjectIdentifier("1.3.6.1.4.1.62245.2.1.13.2");
//    /** 1.3.6.1.4.1.62245.2.1.14.2 OQS_OID_CROSSRSDPG192FAST */
//    ASN1ObjectIdentifier crossrsdpg_192fast = new ASN1ObjectIdentifier("1.3.6.1.4.1.62245.2.1.14.2");
//    /** 1.3.6.1.4.1.62245.2.1.15.2 OQS_OID_CROSSRSDPG192SMALL */
//    ASN1ObjectIdentifier crossrsdpg_192small = new ASN1ObjectIdentifier("1.3.6.1.4.1.62245.2.1.15.2");
//    /** 1.3.6.1.4.1.62245.2.1.16.2 OQS_OID_CROSSRSDPG256BALANCED */
//    ASN1ObjectIdentifier crossrsdpg_256balanced = new ASN1ObjectIdentifier("1.3.6.1.4.1.62245.2.1.16.2");
//    /** 1.3.6.1.4.1.62245.2.1.17.2 OQS_OID_CROSSRSDPG256FAST */
//    ASN1ObjectIdentifier crossrsdpg_256fast = new ASN1ObjectIdentifier("1.3.6.1.4.1.62245.2.1.17.2");
//    /** 1.3.6.1.4.1.62245.2.1.18.2 OQS_OID_CROSSRSDPG256SMALL */
//    ASN1ObjectIdentifier crossrsdpg_256small = new ASN1ObjectIdentifier("1.3.6.1.4.1.62245.2.1.18.2");

    /*
     * OV
     */
//    /** 1.3.9999.9.1.1 OQS_OID_OV_IS */
//    ASN1ObjectIdentifier ov_is = new ASN1ObjectIdentifier("1.3.9999.9.1.1");
//    /** 1.3.9999.9.1.2 OQS_OID_P256_OV_IS */
//    ASN1ObjectIdentifier p256_ov_is = new ASN1ObjectIdentifier("1.3.9999.9.1.2");
//    /** 1.3.9999.9.2.1 OQS_OID_OV_IP */
//    ASN1ObjectIdentifier ov_ip = new ASN1ObjectIdentifier("1.3.9999.9.2.1");
//    /** 1.3.9999.9.2.2 OQS_OID_P256_OV_IP */
//    ASN1ObjectIdentifier p256_ov_ip = new ASN1ObjectIdentifier("1.3.9999.9.2.2");
//    /** 1.3.9999.9.3.1 OQS_OID_OV_III */
//    ASN1ObjectIdentifier ov_iii = new ASN1ObjectIdentifier("1.3.9999.9.3.1");
//    /** 1.3.9999.9.3.2 OQS_OID_P384_OV_III */
//    ASN1ObjectIdentifier p384_ov_iii = new ASN1ObjectIdentifier("1.3.9999.9.3.2");
//    /** 1.3.9999.9.4.1 OQS_OID_OV_V */
//    ASN1ObjectIdentifier ov_v = new ASN1ObjectIdentifier("1.3.9999.9.4.1");
//    /** 1.3.9999.9.4.2 OQS_OID_P521_OV_V */
//    ASN1ObjectIdentifier p521_ov_v = new ASN1ObjectIdentifier("1.3.9999.9.4.2");
//    /** 1.3.9999.9.5.1 OQS_OID_OV_IS_PKC */
//    ASN1ObjectIdentifier ov_is_pkc = new ASN1ObjectIdentifier("1.3.9999.9.5.1");
//    /** 1.3.9999.9.5.2 OQS_OID_P256_OV_IS_PKC */
//    ASN1ObjectIdentifier p256_ov_is_pkc = new ASN1ObjectIdentifier("1.3.9999.9.5.2");
//    /** 1.3.9999.9.6.1 OQS_OID_OV_IP_PKC */
//    ASN1ObjectIdentifier ov_ip_pkc = new ASN1ObjectIdentifier("1.3.9999.9.6.1");
//    /** 1.3.9999.9.6.2 OQS_OID_P256_OV_IP_PKC */
//    ASN1ObjectIdentifier p256_ov_ip_pkc = new ASN1ObjectIdentifier("1.3.9999.9.6.2");
//    /** 1.3.9999.9.7.1 OQS_OID_OV_III_PKC */
//    ASN1ObjectIdentifier ov_iii_pkc = new ASN1ObjectIdentifier("1.3.9999.9.7.1");
//    /** 1.3.9999.9.7.2 OQS_OID_P384_OV_III_PKC */
//    ASN1ObjectIdentifier p384_ov_iii_pkc = new ASN1ObjectIdentifier("1.3.9999.9.7.2");
//    /** 1.3.9999.9.8.1 OQS_OID_OV_V_PKC */
//    ASN1ObjectIdentifier ov_v_pkc = new ASN1ObjectIdentifier("1.3.9999.9.8.1");
//    /** 1.3.9999.9.8.2 OQS_OID_P521_OV_V_PKC */
//    ASN1ObjectIdentifier p521_ov_v_pkc = new ASN1ObjectIdentifier("1.3.9999.9.8.2");
//    /** 1.3.9999.9.9.1 OQS_OID_OV_IS_PKC_SKC */
//    ASN1ObjectIdentifier ov_is_pkc_skc = new ASN1ObjectIdentifier("1.3.9999.9.9.1");
//    /** 1.3.9999.9.9.2 OQS_OID_P256_OV_IS_PKC_SKC */
//    ASN1ObjectIdentifier p256_ov_is_pkc_skc = new ASN1ObjectIdentifier("1.3.9999.9.9.2");
//    /** 1.3.9999.9.10.1 OQS_OID_OV_IP_PKC_SKC */
//    ASN1ObjectIdentifier ov_ip_pkc_skc = new ASN1ObjectIdentifier("1.3.9999.9.10.1");
//    /** 1.3.9999.9.10.2 OQS_OID_P256_OV_IP_PKC_SKC */
//    ASN1ObjectIdentifier p256_ov_ip_pkc_skc = new ASN1ObjectIdentifier("1.3.9999.9.10.2");
//    /** 1.3.9999.9.11.1 OQS_OID_OV_III_PKC_SKC */
//    ASN1ObjectIdentifier ov_iii_pkc_skc = new ASN1ObjectIdentifier("1.3.9999.9.11.1");
//    /** 1.3.9999.9.11.2 OQS_OID_P384_OV_III_PKC_SKC */
//    ASN1ObjectIdentifier p384_ov_iii_pkc_skc = new ASN1ObjectIdentifier("1.3.9999.9.11.2");
//    /** 1.3.9999.9.12.1 OQS_OID_OV_V_PKC_SKC */
//    ASN1ObjectIdentifier ov_v_pkc_skc = new ASN1ObjectIdentifier("1.3.9999.9.12.1");
//    /** 1.3.9999.9.12.2 OQS_OID_P521_OV_V_PKC_SKC */
//    ASN1ObjectIdentifier p521_ov_v_pkc_skc = new ASN1ObjectIdentifier("1.3.9999.9.12.2");

    /**
     * Snova. Each identifier is a parameter-set leaf with .2 appended for the NIST round-2 version
     * of the scheme; the implementation now follows round 3, whose identifiers are below. Bouncy
     * Castle 1.81 to 1.87 implemented round 2 under the bare leaves. No round-2 key or signature is a
     * round-3 one, yet two round-2 sets encode their public keys at the same length as a round-3 set,
     * so neither the bare leaves nor the round-2 identifiers are recognised: a round-2 key is refused
     * rather than taken for a round-3 one.
     */
    ASN1ObjectIdentifier snova = bc_sig.branch("11");
    ASN1ObjectIdentifier snova_24_5_4_ssk = snova.branch("1").branch("2");
    ASN1ObjectIdentifier snova_24_5_4_esk = snova.branch("2").branch("2");
    ASN1ObjectIdentifier snova_24_5_4_shake_ssk = snova.branch("3").branch("2");
    ASN1ObjectIdentifier snova_24_5_4_shake_esk = snova.branch("4").branch("2");
    ASN1ObjectIdentifier snova_24_5_5_ssk = snova.branch("5").branch("2");
    ASN1ObjectIdentifier snova_24_5_5_esk = snova.branch("6").branch("2");
    ASN1ObjectIdentifier snova_24_5_5_shake_ssk = snova.branch("7").branch("2");
    ASN1ObjectIdentifier snova_24_5_5_shake_esk = snova.branch("8").branch("2");
    ASN1ObjectIdentifier snova_25_8_3_ssk = snova.branch("9").branch("2");
    ASN1ObjectIdentifier snova_25_8_3_esk = snova.branch("10").branch("2");
    ASN1ObjectIdentifier snova_25_8_3_shake_ssk = snova.branch("11").branch("2");
    ASN1ObjectIdentifier snova_25_8_3_shake_esk = snova.branch("12").branch("2");
    ASN1ObjectIdentifier snova_29_6_5_ssk = snova.branch("13").branch("2");
    ASN1ObjectIdentifier snova_29_6_5_esk = snova.branch("14").branch("2");
    ASN1ObjectIdentifier snova_29_6_5_shake_ssk = snova.branch("15").branch("2");
    ASN1ObjectIdentifier snova_29_6_5_shake_esk = snova.branch("16").branch("2");
    ASN1ObjectIdentifier snova_37_8_4_ssk = snova.branch("17").branch("2");
    ASN1ObjectIdentifier snova_37_8_4_esk = snova.branch("18").branch("2");
    ASN1ObjectIdentifier snova_37_8_4_shake_ssk = snova.branch("19").branch("2");
    ASN1ObjectIdentifier snova_37_8_4_shake_esk = snova.branch("20").branch("2");
    ASN1ObjectIdentifier snova_37_17_2_ssk = snova.branch("21").branch("2");
    ASN1ObjectIdentifier snova_37_17_2_esk = snova.branch("22").branch("2");
    ASN1ObjectIdentifier snova_37_17_2_shake_ssk = snova.branch("23").branch("2");
    ASN1ObjectIdentifier snova_37_17_2_shake_esk = snova.branch("24").branch("2");
    ASN1ObjectIdentifier snova_49_11_3_ssk = snova.branch("25").branch("2");
    ASN1ObjectIdentifier snova_49_11_3_esk = snova.branch("26").branch("2");
    ASN1ObjectIdentifier snova_49_11_3_shake_ssk = snova.branch("27").branch("2");
    ASN1ObjectIdentifier snova_49_11_3_shake_esk = snova.branch("28").branch("2");
    ASN1ObjectIdentifier snova_56_25_2_ssk = snova.branch("29").branch("2");
    ASN1ObjectIdentifier snova_56_25_2_esk = snova.branch("30").branch("2");
    ASN1ObjectIdentifier snova_56_25_2_shake_ssk = snova.branch("31").branch("2");
    ASN1ObjectIdentifier snova_56_25_2_shake_esk = snova.branch("32").branch("2");
    ASN1ObjectIdentifier snova_60_10_4_ssk = snova.branch("33").branch("2");
    ASN1ObjectIdentifier snova_60_10_4_esk = snova.branch("34").branch("2");
    ASN1ObjectIdentifier snova_60_10_4_shake_ssk = snova.branch("35").branch("2");
    ASN1ObjectIdentifier snova_60_10_4_shake_esk = snova.branch("36").branch("2");
    ASN1ObjectIdentifier snova_66_15_3_ssk = snova.branch("37").branch("2");
    ASN1ObjectIdentifier snova_66_15_3_esk = snova.branch("38").branch("2");
    ASN1ObjectIdentifier snova_66_15_3_shake_ssk = snova.branch("39").branch("2");
    ASN1ObjectIdentifier snova_66_15_3_shake_esk = snova.branch("40").branch("2");
    ASN1ObjectIdentifier snova_75_33_2_ssk = snova.branch("41").branch("2");
    ASN1ObjectIdentifier snova_75_33_2_esk = snova.branch("42").branch("2");
    ASN1ObjectIdentifier snova_75_33_2_shake_ssk = snova.branch("43").branch("2");
    ASN1ObjectIdentifier snova_75_33_2_shake_esk = snova.branch("44").branch("2");

    /*
     * Snova, NIST round 3 (SNOVA v3.0). Round 3 replaced every round-2 parameter set with nine sets
     * (v, o, q, l, r, m1, m2), dropped the expanded secret key and hashes the public key into the
     * signature. The nine sets with the default SHAKE128 public XOF take the Open Quantum Safe
     * identifiers; the nine sets with the AES128CTR public XOF take the BC leaves 45 to 53 with .3
     * appended, which oqs-provider also gives them. These are the identifiers in use.
     */
    /** 1.3.9999.10.1.3 OQS_OID_SNOVA1K */
    ASN1ObjectIdentifier snova_I_K = new ASN1ObjectIdentifier("1.3.9999.10.1.3");
    /** 1.3.9999.10.2.3 OQS_OID_SNOVA1B */
    ASN1ObjectIdentifier snova_I_B = new ASN1ObjectIdentifier("1.3.9999.10.2.3");
    /** 1.3.9999.10.3.3 OQS_OID_SNOVA1S */
    ASN1ObjectIdentifier snova_I_S = new ASN1ObjectIdentifier("1.3.9999.10.3.3");
    /** 1.3.9999.10.4.3 OQS_OID_SNOVA3K */
    ASN1ObjectIdentifier snova_III_K = new ASN1ObjectIdentifier("1.3.9999.10.4.3");
    /** 1.3.9999.10.5.3 OQS_OID_SNOVA3B */
    ASN1ObjectIdentifier snova_III_B = new ASN1ObjectIdentifier("1.3.9999.10.5.3");
    /** 1.3.9999.10.6.3 OQS_OID_SNOVA3S */
    ASN1ObjectIdentifier snova_III_S = new ASN1ObjectIdentifier("1.3.9999.10.6.3");
    /** 1.3.9999.10.7.3 OQS_OID_SNOVA5K */
    ASN1ObjectIdentifier snova_V_K = new ASN1ObjectIdentifier("1.3.9999.10.7.3");
    /** 1.3.9999.10.8.3 OQS_OID_SNOVA5B */
    ASN1ObjectIdentifier snova_V_B = new ASN1ObjectIdentifier("1.3.9999.10.8.3");
    /** 1.3.9999.10.9.3 OQS_OID_SNOVA5S */
    ASN1ObjectIdentifier snova_V_S = new ASN1ObjectIdentifier("1.3.9999.10.9.3");

    ASN1ObjectIdentifier snova_I_K_aes = snova.branch("45").branch("3");
    ASN1ObjectIdentifier snova_I_B_aes = snova.branch("46").branch("3");
    ASN1ObjectIdentifier snova_I_S_aes = snova.branch("47").branch("3");
    ASN1ObjectIdentifier snova_III_K_aes = snova.branch("48").branch("3");
    ASN1ObjectIdentifier snova_III_B_aes = snova.branch("49").branch("3");
    ASN1ObjectIdentifier snova_III_S_aes = snova.branch("50").branch("3");
    ASN1ObjectIdentifier snova_V_K_aes = snova.branch("51").branch("3");
    ASN1ObjectIdentifier snova_V_B_aes = snova.branch("52").branch("3");
    ASN1ObjectIdentifier snova_V_S_aes = snova.branch("53").branch("3");

    /**
     * FAEST &mdash; symmetric-primitive signature scheme based on AES and the
     * VOLE-in-the-Head proof system. See
     * <a href="https://csrc.nist.gov/projects/pqc-dig-sig/round-3-additional-signatures">
     * NIST PQC additional signatures Round 3</a> and the FAEST team's specification
     * (<a href="https://faest.info/faest-spec-v2.0.pdf">FAEST v2.0</a>).
     * <p>
     * Twelve parameter sets per the v2.0 spec: six base FAEST variants ({128,192,256}-bit
     * security in "small signature" (s) and "fast signing" (f) trade-offs) and six
     * FAEST-EM (Even-Mansour) variants over the same security/trade-off matrix.
     * <p>
     * No OQS-tracked OIDs are defined here because the upstream
     * <a href="https://github.com/open-quantum-safe/liboqs">liboqs</a> /
     * <a href="https://github.com/open-quantum-safe/oqs-provider">oqs-provider</a> did
     * not have FAEST integrated as of the bcjava 1.85 cycle. If OQS publishes
     * 1.3.9999.* identifiers for FAEST, add them as additional commented constants
     * alongside the BC-arc identifiers below (cf. the {@link #mayo_1} / {@link #mayo1}
     * dual-arc precedent in the Mayo block).
     * <p>
     * Each identifier is a parameter-set leaf with .2 appended for FAEST v2.0, the NIST round-2
     * version, which the implementation follows; the round-3 identifiers below append .3 to the same
     * leaves. Bouncy Castle 1.85 to 1.87 used the bare leaves, which are still read but no longer written.
     */
    ASN1ObjectIdentifier faest = bc_sig.branch("12");

    ASN1ObjectIdentifier faest_128s = faest.branch("1").branch("2");
    ASN1ObjectIdentifier faest_128f = faest.branch("2").branch("2");
    ASN1ObjectIdentifier faest_192s = faest.branch("3").branch("2");
    ASN1ObjectIdentifier faest_192f = faest.branch("4").branch("2");
    ASN1ObjectIdentifier faest_256s = faest.branch("5").branch("2");
    ASN1ObjectIdentifier faest_256f = faest.branch("6").branch("2");

    ASN1ObjectIdentifier faest_em_128s = faest.branch("7").branch("2");
    ASN1ObjectIdentifier faest_em_128f = faest.branch("8").branch("2");
    ASN1ObjectIdentifier faest_em_192s = faest.branch("9").branch("2");
    ASN1ObjectIdentifier faest_em_192f = faest.branch("10").branch("2");
    ASN1ObjectIdentifier faest_em_256s = faest.branch("11").branch("2");
    ASN1ObjectIdentifier faest_em_256f = faest.branch("12").branch("2");

    /*
     * FAEST, NIST round 3 (FAEST v3). The parameter sets keep their names, but v3 neither makes nor
     * accepts a v2 signature although the two versions encode their keys alike. Each identifier is
     * the parameter-set leaf with .3 appended. The round-2 identifiers above remain the ones in use
     * until the round-3 implementation replaces the round-2 one.
     */
    ASN1ObjectIdentifier faest_128s_r3 = faest.branch("1").branch("3");
    ASN1ObjectIdentifier faest_128f_r3 = faest.branch("2").branch("3");
    ASN1ObjectIdentifier faest_192s_r3 = faest.branch("3").branch("3");
    ASN1ObjectIdentifier faest_192f_r3 = faest.branch("4").branch("3");
    ASN1ObjectIdentifier faest_256s_r3 = faest.branch("5").branch("3");
    ASN1ObjectIdentifier faest_256f_r3 = faest.branch("6").branch("3");

    ASN1ObjectIdentifier faest_em_128s_r3 = faest.branch("7").branch("3");
    ASN1ObjectIdentifier faest_em_128f_r3 = faest.branch("8").branch("3");
    ASN1ObjectIdentifier faest_em_192s_r3 = faest.branch("9").branch("3");
    ASN1ObjectIdentifier faest_em_192f_r3 = faest.branch("10").branch("3");
    ASN1ObjectIdentifier faest_em_256s_r3 = faest.branch("11").branch("3");
    ASN1ObjectIdentifier faest_em_256f_r3 = faest.branch("12").branch("3");

    /**
     * MQOM v2.1 ("MQ on my Mind"). BC-allocated arc pending NIST OID assignment.
     * 36 child OIDs follow the canonical naming
     * {@code mqom2_<category>_<base-field>_<trade-off>_<variant>}
     * with category in {cat1, cat3, cat5}, base-field in {gf2, gf16, gf256},
     * trade-off in {fast, short}, variant in {r3, r5} (the 3-round and 5-round protocol
     * variants, not NIST rounds).
     * <p>
     * Each identifier is a parameter-set leaf with .2 appended for version 2.1, the NIST round-2
     * version; version 3.0 takes the Open Quantum Safe identifiers below. Bouncy Castle 1.85 to 1.87
     * used the bare leaves, which are still read but no longer written.
     */
    ASN1ObjectIdentifier mqom = bc_sig.branch("13");
    ASN1ObjectIdentifier mqom2_cat1_gf2_fast_r3      = mqom.branch("1").branch("2");
    ASN1ObjectIdentifier mqom2_cat1_gf2_fast_r5      = mqom.branch("2").branch("2");
    ASN1ObjectIdentifier mqom2_cat1_gf2_short_r3     = mqom.branch("3").branch("2");
    ASN1ObjectIdentifier mqom2_cat1_gf2_short_r5     = mqom.branch("4").branch("2");
    ASN1ObjectIdentifier mqom2_cat1_gf16_fast_r3     = mqom.branch("5").branch("2");
    ASN1ObjectIdentifier mqom2_cat1_gf16_fast_r5     = mqom.branch("6").branch("2");
    ASN1ObjectIdentifier mqom2_cat1_gf16_short_r3    = mqom.branch("7").branch("2");
    ASN1ObjectIdentifier mqom2_cat1_gf16_short_r5    = mqom.branch("8").branch("2");
    ASN1ObjectIdentifier mqom2_cat1_gf256_fast_r3    = mqom.branch("9").branch("2");
    ASN1ObjectIdentifier mqom2_cat1_gf256_fast_r5    = mqom.branch("10").branch("2");
    ASN1ObjectIdentifier mqom2_cat1_gf256_short_r3   = mqom.branch("11").branch("2");
    ASN1ObjectIdentifier mqom2_cat1_gf256_short_r5   = mqom.branch("12").branch("2");
    ASN1ObjectIdentifier mqom2_cat3_gf2_fast_r3      = mqom.branch("13").branch("2");
    ASN1ObjectIdentifier mqom2_cat3_gf2_fast_r5      = mqom.branch("14").branch("2");
    ASN1ObjectIdentifier mqom2_cat3_gf2_short_r3     = mqom.branch("15").branch("2");
    ASN1ObjectIdentifier mqom2_cat3_gf2_short_r5     = mqom.branch("16").branch("2");
    ASN1ObjectIdentifier mqom2_cat3_gf16_fast_r3     = mqom.branch("17").branch("2");
    ASN1ObjectIdentifier mqom2_cat3_gf16_fast_r5     = mqom.branch("18").branch("2");
    ASN1ObjectIdentifier mqom2_cat3_gf16_short_r3    = mqom.branch("19").branch("2");
    ASN1ObjectIdentifier mqom2_cat3_gf16_short_r5    = mqom.branch("20").branch("2");
    ASN1ObjectIdentifier mqom2_cat3_gf256_fast_r3    = mqom.branch("21").branch("2");
    ASN1ObjectIdentifier mqom2_cat3_gf256_fast_r5    = mqom.branch("22").branch("2");
    ASN1ObjectIdentifier mqom2_cat3_gf256_short_r3   = mqom.branch("23").branch("2");
    ASN1ObjectIdentifier mqom2_cat3_gf256_short_r5   = mqom.branch("24").branch("2");
    ASN1ObjectIdentifier mqom2_cat5_gf2_fast_r3      = mqom.branch("25").branch("2");
    ASN1ObjectIdentifier mqom2_cat5_gf2_fast_r5      = mqom.branch("26").branch("2");
    ASN1ObjectIdentifier mqom2_cat5_gf2_short_r3     = mqom.branch("27").branch("2");
    ASN1ObjectIdentifier mqom2_cat5_gf2_short_r5     = mqom.branch("28").branch("2");
    ASN1ObjectIdentifier mqom2_cat5_gf16_fast_r3     = mqom.branch("29").branch("2");
    ASN1ObjectIdentifier mqom2_cat5_gf16_fast_r5     = mqom.branch("30").branch("2");
    ASN1ObjectIdentifier mqom2_cat5_gf16_short_r3    = mqom.branch("31").branch("2");
    ASN1ObjectIdentifier mqom2_cat5_gf16_short_r5    = mqom.branch("32").branch("2");
    ASN1ObjectIdentifier mqom2_cat5_gf256_fast_r3    = mqom.branch("33").branch("2");
    ASN1ObjectIdentifier mqom2_cat5_gf256_fast_r5    = mqom.branch("34").branch("2");
    ASN1ObjectIdentifier mqom2_cat5_gf256_short_r3   = mqom.branch("35").branch("2");
    ASN1ObjectIdentifier mqom2_cat5_gf256_short_r5   = mqom.branch("36").branch("2");

    /*
     * MQOM, NIST round 3 (MQOM v3.0) - the Open Quantum Safe identifiers. Version 3.0 removed all 36
     * version 2.1 sets and defines 18 new ones: fast and short over GF(16) and shorter over GF(2), each
     * with the correlated-tree (ct) and one-tree (ot) optimisation, for categories 1, 3 and 5. The
     * version 2.1 identifiers above remain the ones in use until the version 3.0 implementation
     * replaces the version 2.1 one.
     */
    /** 1.3.9999.11.1.9 OQS_OID_MQOM3CAT1GF16FASTCT */
    ASN1ObjectIdentifier mqom3_cat1_gf16_fast_ct = new ASN1ObjectIdentifier("1.3.9999.11.1.9");
    /** 1.3.9999.11.1.11 OQS_OID_MQOM3CAT1GF16FASTOT */
    ASN1ObjectIdentifier mqom3_cat1_gf16_fast_ot = new ASN1ObjectIdentifier("1.3.9999.11.1.11");
    /** 1.3.9999.11.1.13 OQS_OID_MQOM3CAT1GF16SHORTCT */
    ASN1ObjectIdentifier mqom3_cat1_gf16_short_ct = new ASN1ObjectIdentifier("1.3.9999.11.1.13");
    /** 1.3.9999.11.1.15 OQS_OID_MQOM3CAT1GF16SHORTOT */
    ASN1ObjectIdentifier mqom3_cat1_gf16_short_ot = new ASN1ObjectIdentifier("1.3.9999.11.1.15");
    /** 1.3.9999.11.1.17 OQS_OID_MQOM3CAT1GF2SHORTERCT */
    ASN1ObjectIdentifier mqom3_cat1_gf2_shorter_ct = new ASN1ObjectIdentifier("1.3.9999.11.1.17");
    /** 1.3.9999.11.1.19 OQS_OID_MQOM3CAT1GF2SHORTEROT */
    ASN1ObjectIdentifier mqom3_cat1_gf2_shorter_ot = new ASN1ObjectIdentifier("1.3.9999.11.1.19");
    /** 1.3.9999.11.3.9 OQS_OID_MQOM3CAT3GF16FASTCT */
    ASN1ObjectIdentifier mqom3_cat3_gf16_fast_ct = new ASN1ObjectIdentifier("1.3.9999.11.3.9");
    /** 1.3.9999.11.3.11 OQS_OID_MQOM3CAT3GF16FASTOT */
    ASN1ObjectIdentifier mqom3_cat3_gf16_fast_ot = new ASN1ObjectIdentifier("1.3.9999.11.3.11");
    /** 1.3.9999.11.3.13 OQS_OID_MQOM3CAT3GF16SHORTCT */
    ASN1ObjectIdentifier mqom3_cat3_gf16_short_ct = new ASN1ObjectIdentifier("1.3.9999.11.3.13");
    /** 1.3.9999.11.3.15 OQS_OID_MQOM3CAT3GF16SHORTOT */
    ASN1ObjectIdentifier mqom3_cat3_gf16_short_ot = new ASN1ObjectIdentifier("1.3.9999.11.3.15");
    /** 1.3.9999.11.3.17 OQS_OID_MQOM3CAT3GF2SHORTERCT */
    ASN1ObjectIdentifier mqom3_cat3_gf2_shorter_ct = new ASN1ObjectIdentifier("1.3.9999.11.3.17");
    /** 1.3.9999.11.3.19 OQS_OID_MQOM3CAT3GF2SHORTEROT */
    ASN1ObjectIdentifier mqom3_cat3_gf2_shorter_ot = new ASN1ObjectIdentifier("1.3.9999.11.3.19");
    /** 1.3.9999.11.5.9 OQS_OID_MQOM3CAT5GF16FASTCT */
    ASN1ObjectIdentifier mqom3_cat5_gf16_fast_ct = new ASN1ObjectIdentifier("1.3.9999.11.5.9");
    /** 1.3.9999.11.5.11 OQS_OID_MQOM3CAT5GF16FASTOT */
    ASN1ObjectIdentifier mqom3_cat5_gf16_fast_ot = new ASN1ObjectIdentifier("1.3.9999.11.5.11");
    /** 1.3.9999.11.5.13 OQS_OID_MQOM3CAT5GF16SHORTCT */
    ASN1ObjectIdentifier mqom3_cat5_gf16_short_ct = new ASN1ObjectIdentifier("1.3.9999.11.5.13");
    /** 1.3.9999.11.5.15 OQS_OID_MQOM3CAT5GF16SHORTOT */
    ASN1ObjectIdentifier mqom3_cat5_gf16_short_ot = new ASN1ObjectIdentifier("1.3.9999.11.5.15");
    /** 1.3.9999.11.5.17 OQS_OID_MQOM3CAT5GF2SHORTERCT */
    ASN1ObjectIdentifier mqom3_cat5_gf2_shorter_ct = new ASN1ObjectIdentifier("1.3.9999.11.5.17");
    /** 1.3.9999.11.5.19 OQS_OID_MQOM3CAT5GF2SHORTEROT */
    ASN1ObjectIdentifier mqom3_cat5_gf2_shorter_ot = new ASN1ObjectIdentifier("1.3.9999.11.5.19");

    /**
     * UOV (Unbalanced Oil and Vinegar). BC-allocated arc pending NIST OID
     * assignment from the additional-signatures round of NIST's PQC
     * standardisation. Twelve child OIDs follow the canonical naming
     * {@code uov_<security-level>_<encoding-variant>} where
     * security-level is in {Is, Ip, III, V} and encoding-variant is in
     * {classic, pkc, pkc_skc}. See pqov reference implementation
     * (https://github.com/pqov/pqov) for the algorithm definitions.
     * <p>
     * Each identifier is a parameter-set leaf with .2 appended for the NIST round-2 version, which
     * the implementation follows; the round-3 identifiers below append .3 to the same leaves. Bouncy
     * Castle 1.85 to 1.87 used the bare leaves, which are still read but no longer written.
     */
    ASN1ObjectIdentifier uov = bc_sig.branch("14");
    ASN1ObjectIdentifier uov_Is_classic   = uov.branch("1").branch("2");
    ASN1ObjectIdentifier uov_Is_pkc       = uov.branch("2").branch("2");
    ASN1ObjectIdentifier uov_Is_pkc_skc   = uov.branch("3").branch("2");
    ASN1ObjectIdentifier uov_Ip_classic   = uov.branch("4").branch("2");
    ASN1ObjectIdentifier uov_Ip_pkc       = uov.branch("5").branch("2");
    ASN1ObjectIdentifier uov_Ip_pkc_skc   = uov.branch("6").branch("2");
    ASN1ObjectIdentifier uov_III_classic  = uov.branch("7").branch("2");
    ASN1ObjectIdentifier uov_III_pkc      = uov.branch("8").branch("2");
    ASN1ObjectIdentifier uov_III_pkc_skc  = uov.branch("9").branch("2");
    ASN1ObjectIdentifier uov_V_classic    = uov.branch("10").branch("2");
    ASN1ObjectIdentifier uov_V_pkc        = uov.branch("11").branch("2");
    ASN1ObjectIdentifier uov_V_pkc_skc    = uov.branch("12").branch("2");

    /*
     * UOV, NIST round 3. Round 3 changed (n, m) of uov-Ip, uov-III and uov-V. Its changelog leaves
     * uov-Is as it was, but uov-Is takes round-3 identifiers too, so that every round-3 set ends in .3.
     * Each round-3 identifier is the parameter-set leaf with .3 appended. The round-2 identifiers above
     * remain the ones in use until the round-3 implementation replaces the round-2 one.
     */
    ASN1ObjectIdentifier uov_Is_classic_r3   = uov.branch("1").branch("3");
    ASN1ObjectIdentifier uov_Is_pkc_r3       = uov.branch("2").branch("3");
    ASN1ObjectIdentifier uov_Is_pkc_skc_r3   = uov.branch("3").branch("3");
    ASN1ObjectIdentifier uov_Ip_classic_r3   = uov.branch("4").branch("3");
    ASN1ObjectIdentifier uov_Ip_pkc_r3       = uov.branch("5").branch("3");
    ASN1ObjectIdentifier uov_Ip_pkc_skc_r3   = uov.branch("6").branch("3");
    ASN1ObjectIdentifier uov_III_classic_r3  = uov.branch("7").branch("3");
    ASN1ObjectIdentifier uov_III_pkc_r3      = uov.branch("8").branch("3");
    ASN1ObjectIdentifier uov_III_pkc_skc_r3  = uov.branch("9").branch("3");
    ASN1ObjectIdentifier uov_V_classic_r3    = uov.branch("10").branch("3");
    ASN1ObjectIdentifier uov_V_pkc_r3        = uov.branch("11").branch("3");
    ASN1ObjectIdentifier uov_V_pkc_skc_r3    = uov.branch("12").branch("3");

    /**
     * SQIsign (Short Quaternion and Isogeny Signature). BC-allocated arc
     * pending NIST OID assignment from the additional-signatures round of
     * NIST's PQC standardisation. Three child OIDs follow the canonical
     * NIST-API parameter-set naming {@code sqisign_lvl<n>} with
     * n in {1, 3, 5}.
     * <p>
     * Each identifier is a parameter-set leaf with .2 appended for SQIsign v2, the NIST round-2
     * version; the round-3 identifiers below, which the implementation uses, append .3 to the same
     * leaves. Bouncy Castle 1.85 to 1.87 implemented v2 under the bare leaves. v3 neither makes nor
     * accepts a v2 signature, so neither the bare leaves nor the round-2 identifiers are recognised:
     * a v2 key is refused rather than read as a v3 one.
     */
    ASN1ObjectIdentifier sqisign       = bc_sig.branch("19");
    ASN1ObjectIdentifier sqisign_lvl1  = sqisign.branch("1").branch("2");
    ASN1ObjectIdentifier sqisign_lvl3  = sqisign.branch("2").branch("2");
    ASN1ObjectIdentifier sqisign_lvl5  = sqisign.branch("3").branch("2");

    /*
     * SQIsign, NIST round 3 (SQIsign v3). The parameter sets keep their names, but v3 defines them
     * over new primes and neither makes nor accepts a v2 signature. Each identifier is the
     * parameter-set leaf with .3 appended.
     */
    ASN1ObjectIdentifier sqisign_lvl1_r3  = sqisign.branch("1").branch("3");
    ASN1ObjectIdentifier sqisign_lvl3_r3  = sqisign.branch("2").branch("3");
    ASN1ObjectIdentifier sqisign_lvl5_r3  = sqisign.branch("3").branch("3");

    /**
     * HAETAE &mdash; lattice-based signature scheme submitted to the
     * KpqC (Korean Post-Quantum Cryptography) standardisation effort. See
     * <a href="https://kpqc.or.kr">KpqC</a> and the HAETAE team's
     * specification document.
     * <p>
     * Three parameter sets are provided: HAETAE-2 (NIST level 2), HAETAE-3
     * (NIST level 3) and HAETAE-5 (NIST level 5).
     */
    ASN1ObjectIdentifier haetae = bc_sig.branch("18");

    ASN1ObjectIdentifier haetae2 = haetae.branch("1");
    ASN1ObjectIdentifier haetae3 = haetae.branch("2");
    ASN1ObjectIdentifier haetae5 = haetae.branch("3");

    /**
     * NTRU+
     * */
    ASN1ObjectIdentifier pqc_kem_ntruplus = bc_kem.branch("10");
    ASN1ObjectIdentifier ntruplus768 = pqc_kem_ntruplus.branch("1");
    ASN1ObjectIdentifier ntruplus864 = pqc_kem_ntruplus.branch("2");
    ASN1ObjectIdentifier ntruplus1152 = pqc_kem_ntruplus.branch("3");

    /**
     * Hawk PQC signature scheme — parent arc and the three parameter-set OIDs
     * (hawk-256, hawk-512, hawk-1024).
     */
    ASN1ObjectIdentifier hawk = bc_sig.branch("15");
    ASN1ObjectIdentifier hawk256 = hawk.branch("1");
    ASN1ObjectIdentifier hawk512 = hawk.branch("2");
    ASN1ObjectIdentifier hawk1024 = hawk.branch("3");

    /**
     * SDitH (Syndrome-Decoding-in-the-Head). BC-allocated arc pending NIST OID
     * assignment. Version 1.1 of the specification, the round-1 submission, defines 12 variants
     * formed from the cross of {hypercube, threshold} × {cat1, cat3, cat5} × {gf256, p251};
     * all 12 are wired in. Leaves are assigned in canonical order:
     * hypercube cat1/3/5 gf256 = .1/.2/.3, hypercube cat1/3/5 p251 = .4/.5/.6,
     * threshold cat1/3/5 gf256 = .7/.8/.9, threshold cat1/3/5 p251 = .10/.11/.12,
     * and each identifier is its leaf with .1 appended for the round-1 version. Bouncy Castle 1.85
     * to 1.87 used the bare leaves, which are still read but no longer written.
     * Versions 2.0 (round 2) and 3.0 (round 3) replaced this MPC-in-the-Head scheme with a
     * VOLE-in-the-Head one over GF(2).
     */
    ASN1ObjectIdentifier sdith = bc_sig.branch("16");
    ASN1ObjectIdentifier sdith_hypercube_cat1_gf256 = sdith.branch("1").branch("1");
    ASN1ObjectIdentifier sdith_hypercube_cat3_gf256 = sdith.branch("2").branch("1");
    ASN1ObjectIdentifier sdith_hypercube_cat5_gf256 = sdith.branch("3").branch("1");
    ASN1ObjectIdentifier sdith_hypercube_cat1_p251  = sdith.branch("4").branch("1");
    ASN1ObjectIdentifier sdith_hypercube_cat3_p251  = sdith.branch("5").branch("1");
    ASN1ObjectIdentifier sdith_hypercube_cat5_p251  = sdith.branch("6").branch("1");
    ASN1ObjectIdentifier sdith_threshold_cat1_gf256 = sdith.branch("7").branch("1");
    ASN1ObjectIdentifier sdith_threshold_cat3_gf256 = sdith.branch("8").branch("1");
    ASN1ObjectIdentifier sdith_threshold_cat5_gf256 = sdith.branch("9").branch("1");
    ASN1ObjectIdentifier sdith_threshold_cat1_p251  = sdith.branch("10").branch("1");
    ASN1ObjectIdentifier sdith_threshold_cat3_p251  = sdith.branch("11").branch("1");
    ASN1ObjectIdentifier sdith_threshold_cat5_p251  = sdith.branch("12").branch("1");

    /*
     * SDitH, NIST round 3 (SD-in-the-Head-3, version 3.0). None of its twelve proposed parameter sets
     * has a counterpart above, so they take the BC leaves 13 to 24 with .3 appended: the six main sets
     * with hash-based grinding, then the six alternative sets with cipher-based grinding. The
     * version 1.1 identifiers above remain the ones in use until the version 3.0 implementation
     * replaces the version 1.1 one.
     */
    ASN1ObjectIdentifier sdith3_L1_gf2_short = sdith.branch("13").branch("3");
    ASN1ObjectIdentifier sdith3_L1_gf2_fast  = sdith.branch("14").branch("3");
    ASN1ObjectIdentifier sdith3_L3_gf2_short = sdith.branch("15").branch("3");
    ASN1ObjectIdentifier sdith3_L3_gf2_fast  = sdith.branch("16").branch("3");
    ASN1ObjectIdentifier sdith3_L5_gf2_short = sdith.branch("17").branch("3");
    ASN1ObjectIdentifier sdith3_L5_gf2_fast  = sdith.branch("18").branch("3");

    ASN1ObjectIdentifier sdith3_L1_gf2_short_cipherpow = sdith.branch("19").branch("3");
    ASN1ObjectIdentifier sdith3_L1_gf2_fast_cipherpow  = sdith.branch("20").branch("3");
    ASN1ObjectIdentifier sdith3_L3_gf2_short_cipherpow = sdith.branch("21").branch("3");
    ASN1ObjectIdentifier sdith3_L3_gf2_fast_cipherpow  = sdith.branch("22").branch("3");
    ASN1ObjectIdentifier sdith3_L5_gf2_short_cipherpow = sdith.branch("23").branch("3");
    ASN1ObjectIdentifier sdith3_L5_gf2_fast_cipherpow  = sdith.branch("24").branch("3");

    /**
     * QR-UOV &mdash; multivariate signature scheme based on quotient-ring UOV.
     * Round 2 submission to the NIST PQC additional signatures process.
     * <p>
     * Twelve parameter sets covering NIST security categories 1/3/5 with various
     * (q, L, v, m) combinations.
     * <p>
     * Each identifier is a parameter-set leaf with .2 appended for the NIST round-2 version, which
     * the implementation follows; the round-3 identifiers below append .3 to the same leaves. Bouncy
     * Castle 1.85 to 1.87 used the bare leaves, which are still read but no longer written.
     */
    ASN1ObjectIdentifier qruov = bc_sig.branch("17");

    ASN1ObjectIdentifier qruov1q127L3v156m54 = qruov.branch("1").branch("2");
    ASN1ObjectIdentifier qruov1q31L3v165m60 = qruov.branch("2").branch("2");
    ASN1ObjectIdentifier qruov1q31L10v600m70 = qruov.branch("3").branch("2");
    ASN1ObjectIdentifier qruov1q7L10v740m100 = qruov.branch("4").branch("2");
    ASN1ObjectIdentifier qruov3q127L3v228m78 = qruov.branch("5").branch("2");
    ASN1ObjectIdentifier qruov3q31L3v246m87 = qruov.branch("6").branch("2");
    ASN1ObjectIdentifier qruov3q31L10v890m100 = qruov.branch("7").branch("2");
    ASN1ObjectIdentifier qruov3q7L10v1100m140 = qruov.branch("8").branch("2");
    ASN1ObjectIdentifier qruov5q127L3v306m105 = qruov.branch("9").branch("2");
    ASN1ObjectIdentifier qruov5q31L3v324m114 = qruov.branch("10").branch("2");
    ASN1ObjectIdentifier qruov5q31L10v1120m120 = qruov.branch("11").branch("2");
    ASN1ObjectIdentifier qruov5q7L10v1490m190 = qruov.branch("12").branch("2");

    /*
     * QR-UOV, NIST round 3. Round 3 changed signing and verification (a rank threshold on the oil
     * system, and the signature is the lexicographically smaller of s and -s), so no set is compatible
     * with round 2. It keeps all twelve round-2 (q, L, v, m) sets, whose identifiers are their
     * leaves with .3 appended, and adds three q = 127, L = 10 sets, which take the BC leaves 13 to 15
     * with .3 appended. As in round 2, the identifiers name the sets with the SHAKE-based PRG. The
     * round-2 identifiers above remain the ones in use until the round-3 implementation replaces the
     * round-2 one.
     */
    ASN1ObjectIdentifier qruov1q127L3v156m54_r3 = qruov.branch("1").branch("3");
    ASN1ObjectIdentifier qruov1q31L3v165m60_r3 = qruov.branch("2").branch("3");
    ASN1ObjectIdentifier qruov1q31L10v600m70_r3 = qruov.branch("3").branch("3");
    ASN1ObjectIdentifier qruov1q7L10v740m100_r3 = qruov.branch("4").branch("3");
    ASN1ObjectIdentifier qruov3q127L3v228m78_r3 = qruov.branch("5").branch("3");
    ASN1ObjectIdentifier qruov3q31L3v246m87_r3 = qruov.branch("6").branch("3");
    ASN1ObjectIdentifier qruov3q31L10v890m100_r3 = qruov.branch("7").branch("3");
    ASN1ObjectIdentifier qruov3q7L10v1100m140_r3 = qruov.branch("8").branch("3");
    ASN1ObjectIdentifier qruov5q127L3v306m105_r3 = qruov.branch("9").branch("3");
    ASN1ObjectIdentifier qruov5q31L3v324m114_r3 = qruov.branch("10").branch("3");
    ASN1ObjectIdentifier qruov5q31L10v1120m120_r3 = qruov.branch("11").branch("3");
    ASN1ObjectIdentifier qruov5q7L10v1490m190_r3 = qruov.branch("12").branch("3");

    ASN1ObjectIdentifier qruov1q127L10v540m60 = qruov.branch("13").branch("3");
    ASN1ObjectIdentifier qruov3q127L10v820m90 = qruov.branch("14").branch("3");
    ASN1ObjectIdentifier qruov5q127L10v1040m110 = qruov.branch("15").branch("3");

    /**
     * AIMer post-quantum digital signature scheme (KpqC Round 2 submission).
     * Parent arc and the six parameter-set OIDs
     * (aimer-128f/s, aimer-192f/s, aimer-256f/s).
     * <p>
     * bc-sig.16/17/18/19 are taken by SDitH/QR-UOV/Haetae/SQIsign; AIMer takes bc-sig.20.
     */
    ASN1ObjectIdentifier aimer = bc_sig.branch("20");
    ASN1ObjectIdentifier aimer_128f = aimer.branch("1");
    ASN1ObjectIdentifier aimer_128s = aimer.branch("2");
    ASN1ObjectIdentifier aimer_192f = aimer.branch("3");
    ASN1ObjectIdentifier aimer_192s = aimer.branch("4");
    ASN1ObjectIdentifier aimer_256f = aimer.branch("5");
    ASN1ObjectIdentifier aimer_256s = aimer.branch("6");

    /**
     * SMAUG-T
     * */
    ASN1ObjectIdentifier pqc_kem_smaugt = bc_kem.branch("11");
    ASN1ObjectIdentifier smaugt_mode1 = pqc_kem_smaugt.branch("1");
    ASN1ObjectIdentifier smaugt_mode3 = pqc_kem_smaugt.branch("2");
    ASN1ObjectIdentifier smaugt_mode5 = pqc_kem_smaugt.branch("3");
    ASN1ObjectIdentifier smaugt_modet = pqc_kem_smaugt.branch("4");

    /**
     * Composite FrodoKEM test OIDs for draft-song-lamps-pq-composite-frodokem and
     * draft-song-lamps-cms-composite-frodokem, for interoperability testing until IANA assigns the drafts'
     * TBD1 to TBD8 under id-alg (1.3.6.1.5.5.7.6). Branch N stands for TBDN.
     * <p>
     * The names follow the -02 revisions of the drafts, which add SHAKE to the names of TBD1 to TBD4; the -01
     * name is given beside each of those. The names may change again as the drafts are revised, but these
     * OIDs will not.
     */
    ASN1ObjectIdentifier pqc_kem_composite_frodokem = bc_kem.branch("12");
    /** TBD1 id-FrodoKEM976-SHAKE-RSA3072-SHA3-256 (-01: id-FrodoKEM976-RSA3072-SHA3-256) */
    ASN1ObjectIdentifier id_FrodoKEM976_SHAKE_RSA3072_SHA3_256 = pqc_kem_composite_frodokem.branch("1");
    /** TBD2 id-FrodoKEM976-SHAKE-X25519-SHA3-256 (-01: id-FrodoKEM976-X25519-SHA3-256) */
    ASN1ObjectIdentifier id_FrodoKEM976_SHAKE_X25519_SHA3_256 = pqc_kem_composite_frodokem.branch("2");
    /** TBD3 id-FrodoKEM1344-SHAKE-RSA4096-SHA3-256 (-01: id-FrodoKEM1344-RSA4096-SHA3-256) */
    ASN1ObjectIdentifier id_FrodoKEM1344_SHAKE_RSA4096_SHA3_256 = pqc_kem_composite_frodokem.branch("3");
    /** TBD4 id-FrodoKEM1344-SHAKE-X448-SHA3-256 (-01: id-FrodoKEM1344-X448-SHA3-256) */
    ASN1ObjectIdentifier id_FrodoKEM1344_SHAKE_X448_SHA3_256 = pqc_kem_composite_frodokem.branch("4");
    /** TBD5 id-FrodoKEM976-AES-RSA3072-SHA3-256 */
    ASN1ObjectIdentifier id_FrodoKEM976_AES_RSA3072_SHA3_256 = pqc_kem_composite_frodokem.branch("5");
    /** TBD6 id-FrodoKEM976-AES-X25519-SHA3-256 */
    ASN1ObjectIdentifier id_FrodoKEM976_AES_X25519_SHA3_256 = pqc_kem_composite_frodokem.branch("6");
    /** TBD7 id-FrodoKEM1344-AES-RSA4096-SHA3-256 */
    ASN1ObjectIdentifier id_FrodoKEM1344_AES_RSA4096_SHA3_256 = pqc_kem_composite_frodokem.branch("7");
    /** TBD8 id-FrodoKEM1344-AES-X448-SHA3-256 */
    ASN1ObjectIdentifier id_FrodoKEM1344_AES_X448_SHA3_256 = pqc_kem_composite_frodokem.branch("8");

    /**
     * attributes(6) - CMS/S-MIME attribute types
     * <p>
     * 1.3.6.1.4.1.22554.6
     */
    ASN1ObjectIdentifier bc_attr = bc.branch("6");

    /**
     * c509(7) - stand-in object identifiers for C509 integer codes with no registered OID
     * (draft-ietf-cose-cbor-encoded-cert-21 Section 8). There is one sub-arc per C509 registry:
     * RDN Attributes(1), Extensions(2), Certificate Policies(3), Extended Key Usages(4) and
     * CR Attributes(5). Under a registry's sub-arc a code N &gt;= 0 is { 0 N } and a code N &lt; 0 is
     * { 1 (-(N + 1)) }. They exist only so a natively signed (type 2) C509 structure can be viewed
     * through the OID-based ASN.1 types and must never appear in an X.509 encoding.
     * <p>
     * 1.3.6.1.4.1.22554.7
     */
    ASN1ObjectIdentifier bc_c509 = bc.branch("7");

    /**
     * X-Wing, the X25519 and ML-KEM-768 hybrid KEM of draft-connolly-cfrg-xwing-kem-11. The value is the
     * draft's id-XWing (Section 5.8), assigned in its authors' private enterprise arc rather than in the
     * Bouncy Castle arc: { 1 3 6 1 4 1 62253 25722 }. The subjectPublicKey is the raw 1216-byte
     * encapsulation key and the privateKey OCTET STRING the raw 32-byte seed, both with parameters absent.
     */
    ASN1ObjectIdentifier xwing = new ASN1ObjectIdentifier("1.3.6.1.4.1.62253.25722").intern();
}
