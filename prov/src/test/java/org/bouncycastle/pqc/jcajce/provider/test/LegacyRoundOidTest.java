package org.bouncycastle.pqc.jcajce.provider.test;

import java.io.IOException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

import junit.framework.TestCase;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.bc.BCObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.pqc.crypto.util.PrivateKeyFactory;
import org.bouncycastle.pqc.crypto.util.PublicKeyFactory;
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Strings;

/**
 * Bouncy Castle 1.81 to 1.87 identified the NIST additional-signature parameter sets by OIDs without
 * the round suffix they now carry. Keys and signatures under those OIDs must still be read through the
 * JCA, and keys read that way must be written under the current OID. MAYO and SNOVA are the exceptions:
 * round 3 changed all of their parameter sets, so keys under their round-2 OIDs must be refused.
 */
public class LegacyRoundOidTest
    extends TestCase
{
    public void setUp()
    {
        if (Security.getProvider(BouncyCastlePQCProvider.PROVIDER_NAME) == null)
        {
            Security.addProvider(new BouncyCastlePQCProvider());
        }
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null)
        {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    /**
     * SNOVA is the other exception: round 3 replaced the round 2 that 1.81 to 1.87 implemented under the bare
     * leaves, and no round-2 key is a round-3 one, so a key or signature under a bare leaf or its round-2
     * identifier is refused rather than read. SNOVA_24_5_4 of round 2 encodes its public key at the
     * length of SNOVA_I_S, so a SNOVA_I_S key relabelled with its OIDs is the case that could otherwise
     * decode.
     */
    public void testSnovaRound2Refused()
        throws Exception
    {
        KeyPair kp = KeyPairGenerator.getInstance("SNOVA_I_S", "BCPQC").generateKeyPair();
        byte[] pubEnc = kp.getPublic().getEncoded();
        byte[] privEnc = kp.getPrivate().getEncoded();
        assertEquals(BCObjectIdentifiers.snova_I_S, SubjectPublicKeyInfo.getInstance(pubEnc).getAlgorithm().getAlgorithm());

        ASN1ObjectIdentifier[] round2 = new ASN1ObjectIdentifier[]
        {
            BCObjectIdentifiers.snova.branch("1"), BCObjectIdentifiers.snova_24_5_4_ssk
        };
        for (int i = 0; i != round2.length; i++)
        {
            byte[] legacyPubEnc = withAlgorithm(pubEnc, 0, round2[i]);
            byte[] legacyPrivEnc = withAlgorithm(privEnc, 1, round2[i]);

            KeyFactory kf = KeyFactory.getInstance("Snova", "BCPQC");
            try
            {
                kf.generatePublic(new X509EncodedKeySpec(legacyPubEnc));
                fail(round2[i] + ": public key read");
            }
            catch (InvalidKeySpecException e)
            {
                // expected
            }
            try
            {
                kf.generatePrivate(new PKCS8EncodedKeySpec(legacyPrivEnc));
                fail(round2[i] + ": private key read");
            }
            catch (InvalidKeySpecException e)
            {
                // expected
            }

            // the BC provider bridge, as used for certificates
            assertNull(BouncyCastleProvider.getPublicKey(SubjectPublicKeyInfo.getInstance(legacyPubEnc)));
            assertNull(BouncyCastleProvider.getPrivateKey(PrivateKeyInfo.getInstance(legacyPrivEnc)));

            String[] types = new String[]{ "KeyFactory", "Signature" };
            for (int t = 0; t != types.length; t++)
            {
                try
                {
                    if (t == 0)
                    {
                        KeyFactory.getInstance(round2[i].getId(), "BCPQC");
                    }
                    else
                    {
                        Signature.getInstance(round2[i].getId(), "BCPQC");
                    }
                    fail(round2[i] + ": " + types[t] + " registered");
                }
                catch (NoSuchAlgorithmException e)
                {
                    // expected
                }
            }
        }
    }

    public void testSDitH()
        throws Exception
    {
        checkLegacyOid("SDITH-HYPERCUBE-CAT1-GF256", BCObjectIdentifiers.sdith_hypercube_cat1_gf256,
            BCObjectIdentifiers.sdith.branch("1"));
    }

    /**
     * MAYO-3 and MAYO-5 keep their round-2 key sizes, so a round-2 key would decode without complaint and then
     * sign under round 3 if its OID were ever recognised again.
     */
    public void testMayoRound2OidsRefused()
        throws Exception
    {
        checkRefusedOid("MAYO-1", BCObjectIdentifiers.mayo_1_r3, BCObjectIdentifiers.mayo_1);
        checkRefusedOid("MAYO-2", BCObjectIdentifiers.mayo_2_r3, BCObjectIdentifiers.mayo_2);
        checkRefusedOid("MAYO-3", BCObjectIdentifiers.mayo_3_r3, BCObjectIdentifiers.mayo_3);
        checkRefusedOid("MAYO-5", BCObjectIdentifiers.mayo_5_r3, BCObjectIdentifiers.mayo_5);
    }

    private void checkRefusedOid(String name, ASN1ObjectIdentifier current, ASN1ObjectIdentifier legacy)
        throws Exception
    {
        KeyPair kp = KeyPairGenerator.getInstance(name, "BCPQC").generateKeyPair();

        byte[] pubEnc = kp.getPublic().getEncoded();
        byte[] privEnc = kp.getPrivate().getEncoded();
        assertEquals(current, SubjectPublicKeyInfo.getInstance(pubEnc).getAlgorithm().getAlgorithm());
        assertEquals(current, PrivateKeyInfo.getInstance(privEnc).getPrivateKeyAlgorithm().getAlgorithm());

        byte[] legacyPubEnc = withAlgorithm(pubEnc, 0, legacy);
        byte[] legacyPrivEnc = withAlgorithm(privEnc, 1, legacy);

        // the lightweight key factories
        try
        {
            PublicKeyFactory.createKey(legacyPubEnc);
            fail(name + ": lightweight public key factory read a round-2 key");
        }
        catch (IOException e)
        {
            assertTrue(e.getMessage().startsWith("algorithm identifier in public key not recognised"));
        }
        try
        {
            PrivateKeyFactory.createKey(legacyPrivEnc);
            fail(name + ": lightweight private key factory read a round-2 key");
        }
        catch (IOException e)
        {
            assertTrue(e.getMessage().startsWith("algorithm identifier in private key not recognised"));
        }

        // the parameter-set and generic key factories
        String[] factoryNames = new String[]{ name, "Mayo" };
        for (int i = 0; i != factoryNames.length; i++)
        {
            KeyFactory kf = KeyFactory.getInstance(factoryNames[i], "BCPQC");
            try
            {
                kf.generatePublic(new X509EncodedKeySpec(legacyPubEnc));
                fail(factoryNames[i] + ": KeyFactory read a round-2 public key");
            }
            catch (InvalidKeySpecException e)
            {
                // expected
            }
            try
            {
                kf.generatePrivate(new PKCS8EncodedKeySpec(legacyPrivEnc));
                fail(factoryNames[i] + ": KeyFactory read a round-2 private key");
            }
            catch (InvalidKeySpecException e)
            {
                // expected
            }
        }

        // nothing is registered under the round-2 OID
        try
        {
            KeyFactory.getInstance(legacy.getId(), "BCPQC");
            fail(name + ": KeyFactory registered under the round-2 OID");
        }
        catch (NoSuchAlgorithmException e)
        {
            // expected
        }
        try
        {
            Signature.getInstance(legacy.getId(), "BCPQC");
            fail(name + ": Signature registered under the round-2 OID");
        }
        catch (NoSuchAlgorithmException e)
        {
            // expected
        }

        // the BC provider bridge, as used for certificates
        assertNull(BouncyCastleProvider.getPublicKey(SubjectPublicKeyInfo.getInstance(legacyPubEnc)));
        assertNull(BouncyCastleProvider.getPrivateKey(PrivateKeyInfo.getInstance(legacyPrivEnc)));
    }

    private void checkLegacyOid(String name, ASN1ObjectIdentifier current, ASN1ObjectIdentifier legacy)
        throws Exception
    {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(name, "BCPQC");
        KeyPair kp = kpg.generateKeyPair();

        byte[] pubEnc = kp.getPublic().getEncoded();
        byte[] privEnc = kp.getPrivate().getEncoded();
        assertEquals(current, SubjectPublicKeyInfo.getInstance(pubEnc).getAlgorithm().getAlgorithm());
        assertEquals(current, PrivateKeyInfo.getInstance(privEnc).getPrivateKeyAlgorithm().getAlgorithm());

        byte[] legacyPubEnc = withAlgorithm(pubEnc, 0, legacy);
        byte[] legacyPrivEnc = withAlgorithm(privEnc, 1, legacy);

        // the parameter-set and generic key factories, and the factory named by the legacy OID
        String[] factoryNames = new String[]{ name, legacy.getId() };
        for (int i = 0; i != factoryNames.length; i++)
        {
            KeyFactory kf = KeyFactory.getInstance(factoryNames[i], "BCPQC");

            PublicKey pub = kf.generatePublic(new X509EncodedKeySpec(legacyPubEnc));
            PrivateKey priv = kf.generatePrivate(new PKCS8EncodedKeySpec(legacyPrivEnc));

            assertTrue(factoryNames[i] + ": public key not written under the current OID",
                Arrays.areEqual(pubEnc, pub.getEncoded()));
            assertTrue(factoryNames[i] + ": private key not written under the current OID",
                Arrays.areEqual(privEnc, priv.getEncoded()));
        }

        // the BC provider bridge, as used for certificates
        PublicKey bcPub = BouncyCastleProvider.getPublicKey(SubjectPublicKeyInfo.getInstance(legacyPubEnc));
        PrivateKey bcPriv = BouncyCastleProvider.getPrivateKey(PrivateKeyInfo.getInstance(legacyPrivEnc));
        assertNotNull(bcPub);
        assertNotNull(bcPriv);
        assertTrue(Arrays.areEqual(pubEnc, bcPub.getEncoded()));
        assertTrue(Arrays.areEqual(privEnc, bcPriv.getEncoded()));

        // a signature identified by the legacy OID, as in a certificate made by an earlier release
        byte[] msg = Strings.toByteArray("legacy round OID");
        Signature signer = Signature.getInstance(name, "BCPQC");
        signer.initSign(kp.getPrivate());
        signer.update(msg);
        byte[] sig = signer.sign();

        Signature verifier = Signature.getInstance(legacy.getId(), "BCPQC");
        verifier.initVerify(bcPub);
        verifier.update(msg);
        assertTrue(verifier.verify(sig));
    }

    private static byte[] withAlgorithm(byte[] keyInfo, int algIndex, ASN1ObjectIdentifier algOID)
        throws Exception
    {
        ASN1Sequence seq = ASN1Sequence.getInstance(keyInfo);
        ASN1EncodableVector v = new ASN1EncodableVector();
        for (int i = 0; i != seq.size(); i++)
        {
            v.add(i == algIndex ? new AlgorithmIdentifier(algOID) : seq.getObjectAt(i));
        }
        return new DERSequence(v).getEncoded();
    }
}
