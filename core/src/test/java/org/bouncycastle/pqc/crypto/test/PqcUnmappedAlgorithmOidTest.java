package org.bouncycastle.pqc.crypto.test;

import java.io.IOException;
import java.lang.reflect.Field;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import junit.framework.TestCase;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.bc.BCObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.pqc.legacy.sphincsplus.SPHINCSPlusKeyGenerationParameters;
import org.bouncycastle.pqc.legacy.sphincsplus.SPHINCSPlusKeyPairGenerator;
import org.bouncycastle.pqc.legacy.sphincsplus.SPHINCSPlusParameters;
import org.bouncycastle.pqc.legacy.sphincsplus.SPHINCSPlusPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.util.PrivateKeyFactory;
import org.bouncycastle.pqc.crypto.util.PrivateKeyInfoFactory;
import org.bouncycastle.pqc.crypto.util.PublicKeyFactory;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.crypto.AsymmetricCipherKeyPairGenerator;
import org.bouncycastle.crypto.KeyGenerationParameters;
import org.bouncycastle.internal.asn1.bc.LegacyRoundOids;
import org.bouncycastle.pqc.crypto.faest.FaestKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.faest.FaestKeyPairGenerator;
import org.bouncycastle.pqc.crypto.faest.FaestParameters;
import org.bouncycastle.pqc.crypto.mqom.MQOMKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.mqom.MQOMKeyPairGenerator;
import org.bouncycastle.pqc.crypto.mqom.MQOMParameters;
import org.bouncycastle.pqc.crypto.qruov.QRUOVKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.qruov.QRUOVKeyPairGenerator;
import org.bouncycastle.pqc.crypto.qruov.QRUOVParameters;
import org.bouncycastle.pqc.crypto.sdith.SDitHKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.sdith.SDitHKeyPairGenerator;
import org.bouncycastle.pqc.crypto.sdith.SDitHParameters;
import org.bouncycastle.pqc.crypto.snova.SnovaKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.snova.SnovaKeyPairGenerator;
import org.bouncycastle.pqc.crypto.snova.SnovaParameters;
import org.bouncycastle.pqc.crypto.snova.SnovaPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.snova.SnovaPublicKeyParameters;
import org.bouncycastle.pqc.crypto.uov.UOVKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.uov.UOVKeyPairGenerator;
import org.bouncycastle.pqc.crypto.uov.UOVParameters;
import org.bouncycastle.pqc.crypto.util.SubjectPublicKeyInfoFactory;
import org.bouncycastle.util.Arrays;

/**
 * Regression tests for the algorithm-identifier dispatch in the PQC {@link PrivateKeyFactory} /
 * {@link PublicKeyFactory}.
 * <p>
 * The private-key dispatch used to select a branch with {@code algOID.on(&lt;arc&gt;)}, a subtree
 * test that matches <i>every</i> leaf below the arc — including leaves that have no entry in the
 * matching {@code Utils.*Params} table. The branch then passed the {@code null} lookup result
 * straight into a {@code *PrivateKeyParameters} constructor, so a PKCS#8 blob naming such an OID
 * escaped {@code createKey} with a {@link NullPointerException} (or, where the constructor merely
 * stores the parameters, returned a key object carrying {@code null} parameters that failed later,
 * far from the parse). Both are wrong for a method whose contract is {@code throws IOException}.
 * <p>
 * The concrete reported case is the OQS interop arc 1.3.9999.6, which carries 16 <i>hybrid</i>
 * (ECDSA-P256 / RSA-3072 / P-384 / P-521 combined with SPHINCS+) OIDs that are declared in
 * {@link BCObjectIdentifiers} but deliberately not implemented — e.g.
 * {@code p256_sphincs_sha2_128f_simple} = 1.3.9999.6.4.14.
 */
public class PqcUnmappedAlgorithmOidTest
    extends TestCase
{
    /**
     * The 16 OQS hybrid OIDs under 1.3.9999.6: declared in BCObjectIdentifiers, deliberately not
     * implemented, and matched by {@code algOID.on(sphincsPlus_interop)}.
     */
    private static final ASN1ObjectIdentifier[] OQS_HYBRID_OIDS = new ASN1ObjectIdentifier[]
    {
        BCObjectIdentifiers.p256_sphincs_sha2_128f_simple,
        BCObjectIdentifiers.rsa_3072_sphincs_sha2_128f_simple,
        BCObjectIdentifiers.p256_sphincs_sha2_128s_simple,
        BCObjectIdentifiers.rsa_3072_sphincs_sha2_128s_simple,
        BCObjectIdentifiers.p384_sphincs_sha2_192f_simple,
        BCObjectIdentifiers.p384_sphincs_sha2192s_simple,
        BCObjectIdentifiers.p521_sphincs_sha2_256f_simple,
        BCObjectIdentifiers.p521_sphincs_sha2_256s_simple,
        BCObjectIdentifiers.p256_sphincs_shake_128f_simple,
        BCObjectIdentifiers.rsa_3072_sphincs_shake_128f_simple,
        BCObjectIdentifiers.p256_sphincs_shake_128s_simple,
        BCObjectIdentifiers.rsa_3072_sphincs_shake_128s_simple,
        BCObjectIdentifiers.p384_sphincs_shake_192f_simple,
        BCObjectIdentifiers.p384_sphincs_shake_192s_simple,
        BCObjectIdentifiers.p521_sphincs_shake256f_simple,
        BCObjectIdentifiers.p521_sphincs_shake256s_simple,
    };

    /**
     * The NIST round-3 additional-signature OIDs below a dispatch arc: declared in
     * BCObjectIdentifiers ahead of the round-3 implementations, so not yet recognised. An entry
     * leaves this list when its round-3 implementation is wired in.
     */
    private static final ASN1ObjectIdentifier[] ROUND3_UNIMPLEMENTED_OIDS = new ASN1ObjectIdentifier[]
    {
        BCObjectIdentifiers.faest_128s_r3,
        BCObjectIdentifiers.faest_128f_r3,
        BCObjectIdentifiers.faest_192s_r3,
        BCObjectIdentifiers.faest_192f_r3,
        BCObjectIdentifiers.faest_256s_r3,
        BCObjectIdentifiers.faest_256f_r3,
        BCObjectIdentifiers.faest_em_128s_r3,
        BCObjectIdentifiers.faest_em_128f_r3,
        BCObjectIdentifiers.faest_em_192s_r3,
        BCObjectIdentifiers.faest_em_192f_r3,
        BCObjectIdentifiers.faest_em_256s_r3,
        BCObjectIdentifiers.faest_em_256f_r3,
        BCObjectIdentifiers.qruov1q127L3v156m54_r3,
        BCObjectIdentifiers.qruov1q31L3v165m60_r3,
        BCObjectIdentifiers.qruov1q31L10v600m70_r3,
        BCObjectIdentifiers.qruov1q7L10v740m100_r3,
        BCObjectIdentifiers.qruov3q127L3v228m78_r3,
        BCObjectIdentifiers.qruov3q31L3v246m87_r3,
        BCObjectIdentifiers.qruov3q31L10v890m100_r3,
        BCObjectIdentifiers.qruov3q7L10v1100m140_r3,
        BCObjectIdentifiers.qruov5q127L3v306m105_r3,
        BCObjectIdentifiers.qruov5q31L3v324m114_r3,
        BCObjectIdentifiers.qruov5q31L10v1120m120_r3,
        BCObjectIdentifiers.qruov5q7L10v1490m190_r3,
        BCObjectIdentifiers.qruov1q127L10v540m60,
        BCObjectIdentifiers.qruov3q127L10v820m90,
        BCObjectIdentifiers.qruov5q127L10v1040m110,
    };

    /**
     * The SQIsign v2 OIDs, declared in BCObjectIdentifiers below the sqisign arc but no longer
     * recognised: SQIsign v3 replaced v2, so a key under one of these must be turned away rather
     * than read as the v3 parameter set of the same name.
     */
    private static final ASN1ObjectIdentifier[] SQISIGN_V2_OIDS = new ASN1ObjectIdentifier[]
    {
        BCObjectIdentifiers.sqisign_lvl1,
        BCObjectIdentifiers.sqisign_lvl3,
        BCObjectIdentifiers.sqisign_lvl5,
    };

    /**
     * The SNOVA round-2 OIDs, declared in BCObjectIdentifiers below the snova arc but no longer
     * recognised: round 3 replaced round 2, no round-2 key is a round-3 one, and two round-2 sets
     * encode their public keys at the same length as a round-3 set, so a key under one of these must be
     * turned away rather than read as an unrelated round-3 parameter set. In leaf order.
     */
    private static final ASN1ObjectIdentifier[] SNOVA_ROUND2_OIDS = new ASN1ObjectIdentifier[]
    {
        BCObjectIdentifiers.snova_24_5_4_ssk,
        BCObjectIdentifiers.snova_24_5_4_esk,
        BCObjectIdentifiers.snova_24_5_4_shake_ssk,
        BCObjectIdentifiers.snova_24_5_4_shake_esk,
        BCObjectIdentifiers.snova_24_5_5_ssk,
        BCObjectIdentifiers.snova_24_5_5_esk,
        BCObjectIdentifiers.snova_24_5_5_shake_ssk,
        BCObjectIdentifiers.snova_24_5_5_shake_esk,
        BCObjectIdentifiers.snova_25_8_3_ssk,
        BCObjectIdentifiers.snova_25_8_3_esk,
        BCObjectIdentifiers.snova_25_8_3_shake_ssk,
        BCObjectIdentifiers.snova_25_8_3_shake_esk,
        BCObjectIdentifiers.snova_29_6_5_ssk,
        BCObjectIdentifiers.snova_29_6_5_esk,
        BCObjectIdentifiers.snova_29_6_5_shake_ssk,
        BCObjectIdentifiers.snova_29_6_5_shake_esk,
        BCObjectIdentifiers.snova_37_8_4_ssk,
        BCObjectIdentifiers.snova_37_8_4_esk,
        BCObjectIdentifiers.snova_37_8_4_shake_ssk,
        BCObjectIdentifiers.snova_37_8_4_shake_esk,
        BCObjectIdentifiers.snova_37_17_2_ssk,
        BCObjectIdentifiers.snova_37_17_2_esk,
        BCObjectIdentifiers.snova_37_17_2_shake_ssk,
        BCObjectIdentifiers.snova_37_17_2_shake_esk,
        BCObjectIdentifiers.snova_49_11_3_ssk,
        BCObjectIdentifiers.snova_49_11_3_esk,
        BCObjectIdentifiers.snova_49_11_3_shake_ssk,
        BCObjectIdentifiers.snova_49_11_3_shake_esk,
        BCObjectIdentifiers.snova_56_25_2_ssk,
        BCObjectIdentifiers.snova_56_25_2_esk,
        BCObjectIdentifiers.snova_56_25_2_shake_ssk,
        BCObjectIdentifiers.snova_56_25_2_shake_esk,
        BCObjectIdentifiers.snova_60_10_4_ssk,
        BCObjectIdentifiers.snova_60_10_4_esk,
        BCObjectIdentifiers.snova_60_10_4_shake_ssk,
        BCObjectIdentifiers.snova_60_10_4_shake_esk,
        BCObjectIdentifiers.snova_66_15_3_ssk,
        BCObjectIdentifiers.snova_66_15_3_esk,
        BCObjectIdentifiers.snova_66_15_3_shake_ssk,
        BCObjectIdentifiers.snova_66_15_3_shake_esk,
        BCObjectIdentifiers.snova_75_33_2_ssk,
        BCObjectIdentifiers.snova_75_33_2_esk,
        BCObjectIdentifiers.snova_75_33_2_shake_ssk,
        BCObjectIdentifiers.snova_75_33_2_shake_esk,
    };

    /**
     * Every arc the private-key dispatch used to select with {@code algOID.on(arc)}. An arbitrary
     * undeclared leaf below each of these is matched by the subtree test but has no parameters.
     * An arc leaves this list when its branch leaves the factories - the round 3 Classic McEliece
     * arc pqc_kem_mceliece went with the deprecated implementation (its declared OIDs are still in
     * BCObjectIdentifiers but, like the frodokem ones, deliberately no longer decode).
     */
    private static final ASN1ObjectIdentifier[] DISPATCH_ARCS = new ASN1ObjectIdentifier[]
    {
        BCObjectIdentifiers.sphincsPlus,
        BCObjectIdentifiers.sphincsPlus_interop,
        BCObjectIdentifiers.pqc_kem_saber,
        BCObjectIdentifiers.pqc_kem_ntru,
        BCObjectIdentifiers.pqc_kem_ntrulprime,
        BCObjectIdentifiers.pqc_kem_sntruprime,
        BCObjectIdentifiers.pqc_kem_bike,
        BCObjectIdentifiers.pqc_kem_hqc,
        BCObjectIdentifiers.snova,
        BCObjectIdentifiers.hawk,
        BCObjectIdentifiers.pqc_kem_ntruplus,
        BCObjectIdentifiers.aimer,
        BCObjectIdentifiers.pqc_kem_smaugt,
        BCObjectIdentifiers.faest,
        BCObjectIdentifiers.qruov,
        BCObjectIdentifiers.sqisign,
        BCObjectIdentifiers.haetae,
    };

    /**
     * Private-key bodies covering the shapes the various branches parse before (or instead of)
     * reaching the parameters lookup: a bare OCTET STRING, an integer-led SEQUENCE of OCTET
     * STRINGs (the shape the removed round 3 Classic McEliece branch parsed), and an
     * NTRU-Prime-shaped SEQUENCE of OCTET STRINGs.
     */
    private static ASN1Encodable[] privateKeyBodies()
    {
        return new ASN1Encodable[]
        {
            new DEROctetString(new byte[64]),
            new DERSequence(new ASN1Encodable[]
            {
                new ASN1Integer(0), new DEROctetString(new byte[32]), new DEROctetString(new byte[32]),
                new DEROctetString(new byte[32]), new DEROctetString(new byte[32]), new DEROctetString(new byte[32])
            }),
            new DERSequence(new ASN1Encodable[]
            {
                new DEROctetString(new byte[32]), new DEROctetString(new byte[32]),
                new DEROctetString(new byte[32]), new DEROctetString(new byte[32]),
                new DEROctetString(new byte[32])
            }),
        };
    }

    /**
     * The reported case: a PKCS#8 PrivateKeyInfo tagged with the OQS hybrid OID 1.3.9999.6.4.14
     * used to leave createKey as a NullPointerException.
     */
    public void testOqsHybridP256Sphincs128fPrivateKeyRejected()
        throws Exception
    {
        ASN1ObjectIdentifier algOID = BCObjectIdentifiers.p256_sphincs_sha2_128f_simple;

        assertEquals("1.3.9999.6.4.14", algOID.getId());
        assertTrue("test premise: OID is matched by the OQS interop subtree",
            algOID.on(BCObjectIdentifiers.sphincsPlus_interop));

        PrivateKeyInfo keyInfo = new PrivateKeyInfo(new AlgorithmIdentifier(algOID),
            new DEROctetString(new byte[64]));

        try
        {
            PrivateKeyFactory.createKey(keyInfo.getEncoded());
            fail("no exception for unmapped OQS hybrid OID");
        }
        catch (IOException e)
        {
            // expected: the declared contract
        }
    }

    /**
     * All 16 OQS hybrid OIDs, over every private-key body shape.
     */
    public void testOqsHybridPrivateKeysRejected()
        throws Exception
    {
        for (int i = 0; i != OQS_HYBRID_OIDS.length; i++)
        {
            assertUnmappedPrivateKeyRejected(OQS_HYBRID_OIDS[i]);
        }
    }

    /**
     * The general form: an undeclared leaf under each arc the dispatch used to accept wholesale.
     */
    public void testUndeclaredLeafUnderEachDispatchArcRejected()
        throws Exception
    {
        for (int i = 0; i != DISPATCH_ARCS.length; i++)
        {
            assertUnmappedPrivateKeyRejected(DISPATCH_ARCS[i].branch("9999"));
        }
    }

    private void assertUnmappedPrivateKeyRejected(ASN1ObjectIdentifier algOID)
        throws Exception
    {
        ASN1Encodable[] bodies = privateKeyBodies();

        for (int i = 0; i != bodies.length; i++)
        {
            PrivateKeyInfo keyInfo = new PrivateKeyInfo(new AlgorithmIdentifier(algOID), bodies[i]);

            try
            {
                PrivateKeyFactory.createKey(keyInfo.getEncoded());
                fail("no exception for unmapped OID " + algOID + " (body " + i + ")");
            }
            catch (IOException e)
            {
                // expected: the declared contract
            }
            catch (RuntimeException e)
            {
                fail("RuntimeException past declared throws for unmapped OID " + algOID
                    + " (body " + i + "): " + e);
            }
        }
    }

    /**
     * Public-key side. The 16 hybrid OIDs are not in the PublicKeyFactory converter table at all,
     * so they were already rejected cleanly; the leak there came from converter registrations
     * whose OID has no entry in the matching parameters table — the bare SPHINCS+ arc, the OQS
     * round-3 OID 1.3.9999.6.4.10, and the vestigial Kyber-AES OIDs.
     */
    public void testUnbackedPublicKeyRegistrationsRejected()
        throws Exception
    {
        ASN1ObjectIdentifier[] oids = new ASN1ObjectIdentifier[]
        {
            BCObjectIdentifiers.sphincsPlus,                      // bare arc, never a parameter set
            new ASN1ObjectIdentifier("1.3.9999.6.4.10"),          // OQS round-3 SPHINCS+ OID
            BCObjectIdentifiers.kyber512_aes,
            BCObjectIdentifiers.kyber768_aes,
            BCObjectIdentifiers.kyber1024_aes,
        };

        for (int i = 0; i != oids.length; i++)
        {
            SubjectPublicKeyInfo keyInfo = new SubjectPublicKeyInfo(
                new AlgorithmIdentifier(oids[i]), new byte[64]);

            try
            {
                PublicKeyFactory.createKey(keyInfo.getEncoded());
                fail("no exception for unbacked public key OID " + oids[i]);
            }
            catch (IOException e)
            {
                // expected: the declared contract
            }
            catch (RuntimeException e)
            {
                fail("RuntimeException past declared throws for unbacked public key OID "
                    + oids[i] + ": " + e);
            }
        }
    }

    /**
     * Bouncy Castle 1.81 to 1.87 identified the NIST round-2 versions of SNOVA, FAEST, MQOM, UOV,
     * QR-UOV and SQIsign, and the round-1 version of SDitH, by bare parameter-set leaves; each
     * identifier now has its round appended. A key under a bare leaf is still read, as the parameter
     * set the leaf names, and is written under the current identifier. SNOVA and SQIsign are the
     * exceptions: round 3 has replaced the round 2 SNOVA's bare leaves name, and v3 the v2 SQIsign's
     * name; see {@link #testSnovaRound2OidsRejected()} and {@link #testSQIsignV2OidsRejected()}.
     */
    public void testLegacyRoundLeavesRead()
        throws Exception
    {
        assertEquals(BCObjectIdentifiers.faest.branch("1").branch("2"), BCObjectIdentifiers.faest_128s);
        assertEquals(BCObjectIdentifiers.mqom.branch("1").branch("2"), BCObjectIdentifiers.mqom2_cat1_gf2_fast_r3);
        assertEquals(BCObjectIdentifiers.uov.branch("1").branch("2"), BCObjectIdentifiers.uov_Is_classic);
        assertEquals(BCObjectIdentifiers.qruov.branch("1").branch("2"), BCObjectIdentifiers.qruov1q127L3v156m54);
        assertEquals(BCObjectIdentifiers.sdith.branch("1").branch("1"),
            BCObjectIdentifiers.sdith_hypercube_cat1_gf256);

        ASN1ObjectIdentifier[] arcs = new ASN1ObjectIdentifier[]
        {
            BCObjectIdentifiers.faest, BCObjectIdentifiers.mqom, BCObjectIdentifiers.uov,
            BCObjectIdentifiers.qruov, BCObjectIdentifiers.sdith
        };
        int[] leafCounts = new int[]{ 12, 36, 12, 12, 12 };
        String[] rounds = new String[]{ "2", "2", "2", "2", "1" };

        for (int a = 0; a != arcs.length; a++)
        {
            for (int leaf = 1; leaf <= leafCounts[a]; leaf++)
            {
                ASN1ObjectIdentifier legacy = arcs[a].branch(Integer.toString(leaf));

                assertEquals(legacy.branch(rounds[a]), LegacyRoundOids.getCurrent(legacy));
                assertFalse("private key under legacy leaf " + legacy + " is not recognised",
                    isRejectedAsUnrecognised(legacy));
            }
            // the leaf after the last one was never a parameter set
            assertNull(LegacyRoundOids.getCurrent(arcs[a].branch(Integer.toString(leafCounts[a] + 1))));
        }

        SecureRandom random = new SecureRandom();
        AsymmetricCipherKeyPairGenerator[] generators = new AsymmetricCipherKeyPairGenerator[]
        {
            new FaestKeyPairGenerator(), new MQOMKeyPairGenerator(),
            new UOVKeyPairGenerator(), new QRUOVKeyPairGenerator(), new SDitHKeyPairGenerator()
        };
        KeyGenerationParameters[] genParams = new KeyGenerationParameters[]
        {
            new FaestKeyGenerationParameters(random, FaestParameters.faest_128s),
            new MQOMKeyGenerationParameters(random, MQOMParameters.mqom2_cat1_gf2_fast_r3),
            new UOVKeyGenerationParameters(random, UOVParameters.uov_Is),
            new QRUOVKeyGenerationParameters(random, QRUOVParameters.qruov_1_q127_L3_v156_m54_shake),
            new SDitHKeyGenerationParameters(random, SDitHParameters.sdith_hypercube_cat1_gf256)
        };

        for (int i = 0; i != generators.length; i++)
        {
            generators[i].init(genParams[i]);
            AsymmetricCipherKeyPair kp = generators[i].generateKeyPair();

            PrivateKeyInfo privInfo = PrivateKeyInfoFactory.createPrivateKeyInfo(kp.getPrivate());
            SubjectPublicKeyInfo pubInfo = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(kp.getPublic());
            ASN1ObjectIdentifier current = privInfo.getPrivateKeyAlgorithm().getAlgorithm();
            String id = current.getId();
            ASN1ObjectIdentifier legacy = new ASN1ObjectIdentifier(id.substring(0, id.lastIndexOf('.')));

            assertEquals(current, LegacyRoundOids.getCurrent(legacy));
            assertEquals(current, pubInfo.getAlgorithm().getAlgorithm());

            byte[] legacyPriv = withAlgorithm(privInfo, 1, legacy);
            byte[] legacyPub = withAlgorithm(pubInfo, 0, legacy);

            assertTrue(current + ": private key not written under the current OID", Arrays.areEqual(
                privInfo.getEncoded(),
                PrivateKeyInfoFactory.createPrivateKeyInfo(PrivateKeyFactory.createKey(legacyPriv)).getEncoded()));
            assertTrue(current + ": public key not written under the current OID", Arrays.areEqual(
                pubInfo.getEncoded(),
                SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(PublicKeyFactory.createKey(legacyPub))
                    .getEncoded()));
        }
    }

    /**
     * SNOVA round 3 replaced round 2, whose 44 parameter sets Bouncy Castle 1.81 to 1.87 identified by
     * the bare leaves 1 to 44 of the snova arc; their round-2 identifiers append .2 to the same leaves.
     * No round-2 key is a round-3 one, yet two round-2 sets encode their public keys at the length of a
     * round-3 set, so a key under a bare leaf or a round-2 identifier must be turned away as an
     * unrecognised algorithm rather than read as an unrelated round-3 parameter set. The nine round-3
     * sets with SHAKE128 public-key expansion take the Open Quantum Safe identifiers, which are outside
     * the snova arc, and the nine with AES-128-CTR the BC leaves 45 to 53 with .3 appended; each is read
     * as the set it names and written back unchanged.
     */
    public void testSnovaRound2OidsRejected()
        throws Exception
    {
        assertEquals("test premise: round 2 appends .2 to the leaf",
            BCObjectIdentifiers.snova.branch("1").branch("2"), BCObjectIdentifiers.snova_24_5_4_ssk);
        assertEquals("test premise: the AES round-3 sets append .3 to the leaves 45 to 53",
            BCObjectIdentifiers.snova.branch("45").branch("3"), BCObjectIdentifiers.snova_I_K_aes);

        for (int leaf = 1; leaf <= 44; leaf++)
        {
            ASN1ObjectIdentifier bare = BCObjectIdentifiers.snova.branch(Integer.toString(leaf));
            ASN1ObjectIdentifier round2 = bare.branch("2");

            assertEquals("test premise: " + bare + " names the round-2 parameter set", round2,
                LegacyRoundOids.getCurrent(bare));
            assertEquals("test premise: " + round2 + " is a declared SNOVA round-2 OID", round2,
                SNOVA_ROUND2_OIDS[leaf - 1]);

            assertSnovaRound2OidRejected(bare);
            assertSnovaRound2OidRejected(round2);
        }
        // nothing beyond the round-2 leaves is a legacy SNOVA OID
        assertNull(LegacyRoundOids.getCurrent(BCObjectIdentifiers.snova.branch("45")));

        SnovaParameters[] sets = new SnovaParameters[]
        {
            SnovaParameters.SNOVA_I_K, SnovaParameters.SNOVA_I_B, SnovaParameters.SNOVA_I_S,
            SnovaParameters.SNOVA_III_K, SnovaParameters.SNOVA_III_B, SnovaParameters.SNOVA_III_S,
            SnovaParameters.SNOVA_V_K, SnovaParameters.SNOVA_V_B, SnovaParameters.SNOVA_V_S,
            SnovaParameters.SNOVA_I_K_AES, SnovaParameters.SNOVA_I_B_AES, SnovaParameters.SNOVA_I_S_AES,
            SnovaParameters.SNOVA_III_K_AES, SnovaParameters.SNOVA_III_B_AES, SnovaParameters.SNOVA_III_S_AES,
            SnovaParameters.SNOVA_V_K_AES, SnovaParameters.SNOVA_V_B_AES, SnovaParameters.SNOVA_V_S_AES
        };
        for (int i = 0; i != sets.length; i++)
        {
            ASN1ObjectIdentifier round3 = (i < 9)
                ? new ASN1ObjectIdentifier("1.3.9999.10." + (i + 1) + ".3")
                : BCObjectIdentifiers.snova.branch(Integer.toString(45 + i - 9)).branch("3");

            // a generated key pair, as reading a private key checks the hash of its public key it holds
            SnovaKeyPairGenerator kpGen = new SnovaKeyPairGenerator();
            kpGen.init(new SnovaKeyGenerationParameters(new SecureRandom(), sets[i]));
            AsymmetricCipherKeyPair kp = kpGen.generateKeyPair();

            PrivateKeyInfo privInfo = PrivateKeyInfoFactory.createPrivateKeyInfo(kp.getPrivate());
            SubjectPublicKeyInfo pubInfo = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(kp.getPublic());

            assertEquals(sets[i].getName(), round3, privInfo.getPrivateKeyAlgorithm().getAlgorithm());
            assertEquals(sets[i].getName(), round3, pubInfo.getAlgorithm().getAlgorithm());

            SnovaPrivateKeyParameters priv = (SnovaPrivateKeyParameters)PrivateKeyFactory.createKey(privInfo);
            SnovaPublicKeyParameters pub = (SnovaPublicKeyParameters)PublicKeyFactory.createKey(pubInfo);

            assertSame(sets[i], priv.getParameters());
            assertSame(sets[i], pub.getParameters());
            assertTrue(Arrays.areEqual(privInfo.getEncoded(),
                PrivateKeyInfoFactory.createPrivateKeyInfo(priv).getEncoded()));
            assertTrue(Arrays.areEqual(pubInfo.getEncoded(),
                SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(pub).getEncoded()));
        }
    }

    private static void assertSnovaRound2OidRejected(ASN1ObjectIdentifier algOID)
        throws Exception
    {
        assertTrue("SNOVA round-2 OID " + algOID + " still dispatches as a private key",
            isRejectedAsUnrecognised(algOID));

        SubjectPublicKeyInfo keyInfo = new SubjectPublicKeyInfo(new AlgorithmIdentifier(algOID), new byte[64]);
        try
        {
            PublicKeyFactory.createKey(keyInfo.getEncoded());
            fail("public key under the SNOVA round-2 OID " + algOID + " accepted");
        }
        catch (IOException e)
        {
            assertTrue("SNOVA round-2 OID " + algOID + " as a public key: " + e.getMessage(),
                e.getMessage() != null && e.getMessage().indexOf("not recognised") >= 0);
        }
    }

    private static byte[] withAlgorithm(ASN1Encodable keyInfo, int algIndex, ASN1ObjectIdentifier algOID)
        throws IOException
    {
        ASN1Sequence seq = ASN1Sequence.getInstance(keyInfo);
        ASN1EncodableVector v = new ASN1EncodableVector();
        for (int i = 0; i != seq.size(); i++)
        {
            v.add(i == algIndex ? new AlgorithmIdentifier(algOID) : seq.getObjectAt(i));
        }
        return new DERSequence(v).getEncoded();
    }

    /**
     * SQIsign v3 replaced SQIsign v2, whose three parameter sets Bouncy Castle 1.85 to 1.87
     * identified by the bare leaves 1 to 3 of the sqisign arc; their round-2 identifiers append .2
     * to the same leaves, and v3's append .3. A key under a bare leaf or a round-2 identifier must
     * be turned away as an unrecognised algorithm rather than read as the v3 parameter set of the
     * same name.
     */
    public void testSQIsignV2OidsRejected()
        throws Exception
    {
        assertEquals("test premise: v3 appends .3 to the leaf",
            BCObjectIdentifiers.sqisign.branch("1").branch("3"), BCObjectIdentifiers.sqisign_lvl1_r3);
        assertEquals("test premise: v2 appends .2 to the leaf",
            BCObjectIdentifiers.sqisign.branch("1").branch("2"), BCObjectIdentifiers.sqisign_lvl1);

        for (int leaf = 1; leaf <= 3; leaf++)
        {
            ASN1ObjectIdentifier bare = BCObjectIdentifiers.sqisign.branch(Integer.toString(leaf));
            ASN1ObjectIdentifier round2 = bare.branch("2");

            assertNull(bare + " is still a legacy OID", LegacyRoundOids.getCurrent(bare));
            assertEquals("test premise: " + round2 + " is a declared SQIsign v2 OID", round2,
                SQISIGN_V2_OIDS[leaf - 1]);

            assertSQIsignV2OidRejected(bare);
            assertSQIsignV2OidRejected(round2);
        }
    }

    private static void assertSQIsignV2OidRejected(ASN1ObjectIdentifier algOID)
        throws Exception
    {
        assertTrue("SQIsign v2 OID " + algOID + " still dispatches as a private key",
            isRejectedAsUnrecognised(algOID));

        SubjectPublicKeyInfo keyInfo = new SubjectPublicKeyInfo(new AlgorithmIdentifier(algOID), new byte[64]);
        try
        {
            PublicKeyFactory.createKey(keyInfo.getEncoded());
            fail("public key under the SQIsign v2 OID " + algOID + " accepted");
        }
        catch (IOException e)
        {
            assertTrue("SQIsign v2 OID " + algOID + " as a public key: " + e.getMessage(),
                e.getMessage() != null && e.getMessage().indexOf("not recognised") >= 0);
        }
    }

    /**
     * Compatibility assertion and drift guard in one. Every OID declared in BCObjectIdentifiers
     * below one of the dispatch arcs must either still reach its branch, or be one of the 16
     * known-unimplemented OQS hybrids, the round-3 OIDs declared ahead of their implementations, the
     * SNOVA round-2 OIDs, retired with the round-2 implementation, or the SQIsign v2 OIDs, retired
     * with the v2 implementation.
     * A declared OID that stops dispatching means the narrowed
     * predicate cut too deep; a newly declared OID with no parameters table entry shows up here as
     * an unexpected "not recognised", which is exactly the drift that produced this defect.
     */
    public void testDeclaredOidsUnderDispatchArcsStillDispatch()
        throws Exception
    {
        Set expectedUnmapped = new HashSet();
        for (int i = 0; i != OQS_HYBRID_OIDS.length; i++)
        {
            expectedUnmapped.add(OQS_HYBRID_OIDS[i].getId());
        }
        for (int i = 0; i != ROUND3_UNIMPLEMENTED_OIDS.length; i++)
        {
            expectedUnmapped.add(ROUND3_UNIMPLEMENTED_OIDS[i].getId());
        }
        for (int i = 0; i != SNOVA_ROUND2_OIDS.length; i++)
        {
            expectedUnmapped.add(SNOVA_ROUND2_OIDS[i].getId());
        }
        for (int i = 0; i != SQISIGN_V2_OIDS.length; i++)
        {
            expectedUnmapped.add(SQISIGN_V2_OIDS[i].getId());
        }

        List unexpectedUnmapped = new ArrayList();
        int dispatched = 0;

        Field[] fields = BCObjectIdentifiers.class.getDeclaredFields();
        for (int f = 0; f != fields.length; f++)
        {
            if (!ASN1ObjectIdentifier.class.isAssignableFrom(fields[f].getType()))
            {
                continue;
            }

            ASN1ObjectIdentifier algOID = (ASN1ObjectIdentifier)fields[f].get(null);
            if (!isUnderDispatchArc(algOID))
            {
                continue;
            }

            if (isRejectedAsUnrecognised(algOID))
            {
                if (!expectedUnmapped.contains(algOID.getId()))
                {
                    unexpectedUnmapped.add(fields[f].getName() + " (" + algOID + ")");
                }
            }
            else
            {
                dispatched++;
            }
        }

        assertTrue("declared OIDs under a dispatch arc no longer recognised: " + unexpectedUnmapped,
            unexpectedUnmapped.isEmpty());
        assertTrue("expected a substantial set of mapped OIDs to still dispatch, got " + dispatched,
            dispatched > 100);
    }

    private static boolean isUnderDispatchArc(ASN1ObjectIdentifier algOID)
    {
        for (int i = 0; i != DISPATCH_ARCS.length; i++)
        {
            if (algOID.on(DISPATCH_ARCS[i]))
            {
                return true;
            }
        }
        return false;
    }

    /**
     * True when every body shape is turned away as an unrecognised algorithm identifier - i.e. the
     * OID reaches no branch at all, as opposed to reaching one and failing on the bogus key body.
     */
    private static boolean isRejectedAsUnrecognised(ASN1ObjectIdentifier algOID)
        throws IOException
    {
        ASN1Encodable[] bodies = privateKeyBodies();

        for (int i = 0; i != bodies.length; i++)
        {
            PrivateKeyInfo keyInfo = new PrivateKeyInfo(new AlgorithmIdentifier(algOID), bodies[i]);

            try
            {
                PrivateKeyFactory.createKey(keyInfo.getEncoded());
                return false;
            }
            catch (Exception e)
            {
                String msg = e.getMessage();
                if (msg == null || msg.indexOf("not recognised") < 0)
                {
                    return false;
                }
            }
        }

        return true;
    }

    /**
     * End-to-end compatibility on the arc that carries the reported hybrids: a real SPHINCS+ key
     * whose OID (1.3.9999.6.4.13) is a sibling leaf of 1.3.9999.6.4.14 must still round-trip.
     */
    public void testOqsInteropArcRealKeyStillRoundTrips()
        throws Exception
    {
        SPHINCSPlusKeyPairGenerator kpGen = new SPHINCSPlusKeyPairGenerator();
        kpGen.init(new SPHINCSPlusKeyGenerationParameters(new SecureRandom(), SPHINCSPlusParameters.sha2_128f));

        AsymmetricCipherKeyPair kp = kpGen.generateKeyPair();
        SPHINCSPlusPrivateKeyParameters priv = (SPHINCSPlusPrivateKeyParameters)kp.getPrivate();

        PrivateKeyInfo keyInfo = PrivateKeyInfoFactory.createPrivateKeyInfo(priv);

        assertEquals("test premise: encoded under the OQS interop arc",
            BCObjectIdentifiers.sphincsPlus_sha2_128f, keyInfo.getPrivateKeyAlgorithm().getAlgorithm());
        assertTrue("test premise: sibling leaf of the reported hybrid OID",
            keyInfo.getPrivateKeyAlgorithm().getAlgorithm().on(BCObjectIdentifiers.sphincsPlus_interop));

        SPHINCSPlusPrivateKeyParameters decoded =
            (SPHINCSPlusPrivateKeyParameters)PrivateKeyFactory.createKey(keyInfo.getEncoded());

        assertEquals(priv.getParameters(), decoded.getParameters());
        assertTrue(Arrays.areEqual(priv.getEncoded(), decoded.getEncoded()));
    }
}
