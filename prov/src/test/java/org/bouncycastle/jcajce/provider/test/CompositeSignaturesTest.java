package org.bouncycastle.jcajce.provider.test;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import java.security.SignatureException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

import junit.framework.TestCase;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.iana.IANAObjectIdentifiers;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.internal.asn1.misc.MiscObjectIdentifiers;
import org.bouncycastle.jce.interfaces.ECPointEncoder;
import org.bouncycastle.jcajce.CompositePrivateKey;
import org.bouncycastle.jcajce.CompositePublicKey;
import org.bouncycastle.jcajce.interfaces.MLDSAPrivateKey;
import org.bouncycastle.jcajce.interfaces.MLDSAPublicKey;
import org.bouncycastle.jcajce.provider.asymmetric.compositesignatures.CompositeIndex;
import org.bouncycastle.jcajce.spec.CompositeSignatureSpec;
import org.bouncycastle.jcajce.spec.ContextParameterSpec;
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.bouncycastle.jcajce.spec.MLDSAPrivateKeySpec;
import org.bouncycastle.jcajce.spec.MLDSAPublicKeySpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.test.TestResourceFinder;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Strings;
import org.bouncycastle.util.encoders.Base64;
import org.bouncycastle.util.encoders.Hex;

public class CompositeSignaturesTest
    extends TestCase
{
    private static String[] compositeSignaturesOIDs = {
        "1.3.6.1.5.5.7.6.37", // id_MLDSA44_RSA2048_PSS_SHA256
        "1.3.6.1.5.5.7.6.38", // id_MLDSA44_RSA2048_PKCS15_SHA256 
        "1.3.6.1.5.5.7.6.39", // id_MLDSA44_Ed25519_SHA512 
        "1.3.6.1.5.5.7.6.40", // id_MLDSA44_ECDSA_P256_SHA256 
        "1.3.6.1.5.5.7.6.41", // id_MLDSA65_RSA3072_PSS_SHA512 
        "1.3.6.1.5.5.7.6.42", // id_MLDSA65_RSA3072_PKCS15_SHA512 
        "1.3.6.1.5.5.7.6.43", // id_MLDSA65_RSA4096_PSS_SHA512 
        "1.3.6.1.5.5.7.6.44", // id_MLDSA65_RSA4096_PKCS15_SHA512 
        "1.3.6.1.5.5.7.6.45", // id_MLDSA65_ECDSA_P256_SHA512 
        "1.3.6.1.5.5.7.6.46", // id_MLDSA65_ECDSA_P384_SHA512 
        "1.3.6.1.5.5.7.6.47", // id_MLDSA65_ECDSA_brainpoolP256r1_SHA512 
        "1.3.6.1.5.5.7.6.48", // id_MLDSA65_Ed25519_SHA512 
        "1.3.6.1.5.5.7.6.49", // id_MLDSA87_ECDSA_P384_SHA512 
        "1.3.6.1.5.5.7.6.50", // id_MLDSA87_ECDSA_brainpoolP384r1_SHA512 
        "1.3.6.1.5.5.7.6.51", // id_MLDSA87_Ed448_SHAKE256 
        "1.3.6.1.5.5.7.6.52", // id_MLDSA87_RSA3072_PSS_SHA512 
        "1.3.6.1.5.5.7.6.53", // id_MLDSA87_RSA4096_PSS_SHA512 
        "1.3.6.1.5.5.7.6.54"  // id_MLDSA87_ECDSA_P521_SHA512
    };

    static final Map<String, String> oidMap = new HashMap<String, String>();

    static
    {
        oidMap.put("id-ML-DSA-44", "2.16.840.1.101.3.4.3.17");
        oidMap.put("id-ML-DSA-65", "2.16.840.1.101.3.4.3.18");
        oidMap.put("id-ML-DSA-87", "2.16.840.1.101.3.4.3.19");
        oidMap.put("id-MLDSA44-RSA2048-PSS-SHA256", IANAObjectIdentifiers.id_MLDSA44_RSA2048_PSS_SHA256.getId());
        oidMap.put("id-MLDSA44-RSA2048-PKCS15-SHA256", IANAObjectIdentifiers.id_MLDSA44_RSA2048_PKCS15_SHA256.getId());
        oidMap.put("id-MLDSA44-Ed25519-SHA512", IANAObjectIdentifiers.id_MLDSA44_Ed25519_SHA512.getId());
        oidMap.put("id-MLDSA44-ECDSA-P256-SHA256", IANAObjectIdentifiers.id_MLDSA44_ECDSA_P256_SHA256.getId());
        oidMap.put("id-MLDSA65-RSA3072-PSS-SHA512", IANAObjectIdentifiers.id_MLDSA65_RSA3072_PSS_SHA512.getId());
        oidMap.put("id-MLDSA65-RSA3072-PKCS15-SHA512", IANAObjectIdentifiers.id_MLDSA65_RSA3072_PKCS15_SHA512.getId());
        oidMap.put("id-MLDSA65-RSA4096-PSS-SHA512",  IANAObjectIdentifiers.id_MLDSA65_RSA4096_PSS_SHA512.getId());
        oidMap.put("id-MLDSA65-RSA4096-PKCS15-SHA512", IANAObjectIdentifiers.id_MLDSA65_RSA4096_PKCS15_SHA512.getId());
        oidMap.put("id-MLDSA65-ECDSA-P256-SHA512", IANAObjectIdentifiers.id_MLDSA65_ECDSA_P256_SHA512.getId());
        oidMap.put("id-MLDSA65-ECDSA-P384-SHA512", IANAObjectIdentifiers.id_MLDSA65_ECDSA_P384_SHA512.getId());
        oidMap.put("id-MLDSA65-ECDSA-brainpoolP256r1-SHA512", IANAObjectIdentifiers.id_MLDSA65_ECDSA_brainpoolP256r1_SHA512.getId());
        oidMap.put("id-MLDSA65-Ed25519-SHA512", IANAObjectIdentifiers.id_MLDSA65_Ed25519_SHA512.getId());
        oidMap.put("id-MLDSA87-ECDSA-P384-SHA512", IANAObjectIdentifiers.id_MLDSA87_ECDSA_P384_SHA512.getId());
        oidMap.put("id-MLDSA87-ECDSA-brainpoolP384r1-SHA512", IANAObjectIdentifiers.id_MLDSA87_ECDSA_brainpoolP384r1_SHA512.getId());
        oidMap.put("id-MLDSA87-Ed448-SHAKE256", IANAObjectIdentifiers.id_MLDSA87_Ed448_SHAKE256.getId());
        oidMap.put("id-MLDSA87-RSA3072-PSS-SHA512", IANAObjectIdentifiers.id_MLDSA87_RSA3072_PSS_SHA512.getId());
        oidMap.put("id-MLDSA87-RSA4096-PSS-SHA512", IANAObjectIdentifiers.id_MLDSA87_RSA4096_PSS_SHA512.getId());
        oidMap.put("id-MLDSA87-ECDSA-P521-SHA512", IANAObjectIdentifiers.id_MLDSA87_ECDSA_P521_SHA512.getId());
    }


    public static final String messageToBeSigned = "Hello, how was your day?";

    public void setUp()
    {
        Security.addProvider(new BouncyCastleProvider());
    }

    /**
     * CompositePublicKey.getEncoded() now normalises an EC component to an uncompressed point, as
     * section 4 of the composite signature draft requires. That is a write-side change only: a
     * composite public key that an earlier release wrote with a compressed EC component - the
     * shorter body assembled by hand here - must still decode, and must still verify a signature
     * made by the matching private key. Re-encoding it yields the normalised (longer) form.
     */
    public void testCompressedECComponentStillDecodes()
        throws Exception
    {
        KeyPair kp = KeyPairGenerator.getInstance("MLDSA65-ECDSA-P256-SHA512", "BC").generateKeyPair();
        CompositePublicKey pub = (CompositePublicKey)kp.getPublic();

        byte[] mldsaPK = SubjectPublicKeyInfo.getInstance(pub.getPublicKeys().get(0).getEncoded()).getPublicKeyData().getOctets();

        PublicKey ecPub = pub.getPublicKeys().get(1);
        ((ECPointEncoder)ecPub).setPointFormat("COMPRESSED");
        byte[] compressedEC = SubjectPublicKeyInfo.getInstance(ecPub.getEncoded()).getPublicKeyData().getOctets();
        assertEquals("EC component should be a compressed point", 33, compressedEC.length);

        SubjectPublicKeyInfo legacy = new SubjectPublicKeyInfo(
            new AlgorithmIdentifier(IANAObjectIdentifiers.id_MLDSA65_ECDSA_P256_SHA512),
            Arrays.concatenate(mldsaPK, compressedEC));

        PublicKey decoded = KeyFactory.getInstance("MLDSA65-ECDSA-P256-SHA512", "BC")
            .generatePublic(new X509EncodedKeySpec(legacy.getEncoded()));

        Signature signer = Signature.getInstance("MLDSA65-ECDSA-P256-SHA512", "BC");
        signer.initSign(kp.getPrivate());
        signer.update(Strings.toByteArray(messageToBeSigned));
        byte[] signature = signer.sign();

        Signature verifier = Signature.getInstance("MLDSA65-ECDSA-P256-SHA512", "BC");
        verifier.initVerify(decoded);
        verifier.update(Strings.toByteArray(messageToBeSigned));
        assertTrue("a key decoded from a compressed EC component must still verify", verifier.verify(signature));

        // and the key that comes back re-encodes in the normalised form
        assertTrue("re-encoding must produce the uncompressed form",
            Arrays.areEqual(pub.getEncoded(), decoded.getEncoded()));
    }

    /**
     * A truncated composite-signature public key whose body is the raw concatenation form (not a DER SEQUENCE)
     * and is shorter than the first component must surface as a checked IOException from
     * generatePublic(SubjectPublicKeyInfo), not an unchecked NegativeArraySizeException escaping the
     * KeyFactorySpi.split helper. Mirrors the compositekem sibling guard.
     */
    public void testMalformedTruncatedCompositePublicKey()
        throws Exception
    {
        org.bouncycastle.jcajce.provider.asymmetric.compositesignatures.KeyFactorySpi keyFactorySpi =
            new org.bouncycastle.jcajce.provider.asymmetric.compositesignatures.KeyFactorySpi();

        // id_MLDSA44_ECDSA_P256_SHA256 expects a first component of 1312 bytes; supply only 16 raw bytes
        // that do not parse as a DER SEQUENCE, forcing the raw-concatenation split path.
        byte[] truncatedBody = new byte[16];
        SubjectPublicKeyInfo malformed = new SubjectPublicKeyInfo(
            new AlgorithmIdentifier(IANAObjectIdentifiers.id_MLDSA44_ECDSA_P256_SHA256), truncatedBody);

        try
        {
            keyFactorySpi.generatePublic(malformed);
            fail("expected IOException for truncated composite public key");
        }
        catch (java.io.IOException e)
        {
            TestCase.assertEquals("malformed composite public key: body shorter than the first component", e.getMessage());
        }
    }

    /**
     * The only public key encoding for the composite ML-DSA OIDs is the bare concatenation
     * mldsaPK || tradPK. The superseded SEQUENCE forms - two OCTET STRINGs or two BIT STRINGs - gave
     * the same key a second SubjectPublicKeyInfo, and must be rejected with an IOException.
     */
    public void testSequenceFormPublicKeyRejected()
        throws Exception
    {
        ASN1ObjectIdentifier[] oids = new ASN1ObjectIdentifier[]{
            IANAObjectIdentifiers.id_MLDSA44_ECDSA_P256_SHA256,
            IANAObjectIdentifiers.id_MLDSA44_Ed25519_SHA512,
            IANAObjectIdentifiers.id_MLDSA44_RSA2048_PSS_SHA256
        };

        for (int i = 0; i != oids.length; i++)
        {
            org.bouncycastle.jcajce.provider.asymmetric.compositesignatures.KeyFactorySpi keyFactorySpi =
                new org.bouncycastle.jcajce.provider.asymmetric.compositesignatures.KeyFactorySpi();
            KeyPairGenerator kpGen = KeyPairGenerator.getInstance(oids[i].getId(), "BC");
            SubjectPublicKeyInfo info = SubjectPublicKeyInfo.getInstance(kpGen.generateKeyPair().getPublic().getEncoded());
            byte[] body = info.getPublicKeyData().getOctets();
            byte[] mldsaPK = Arrays.copyOfRange(body, 0, 1312);
            byte[] tradPK = Arrays.copyOfRange(body, 1312, body.length);

            // the raw form decodes, and re-encodes to the same SubjectPublicKeyInfo
            assertTrue(Arrays.areEqual(info.getEncoded(), keyFactorySpi.generatePublic(info).getEncoded()));

            ASN1EncodableVector octets = new ASN1EncodableVector();
            octets.add(new DEROctetString(mldsaPK));
            octets.add(new DEROctetString(tradPK));
            checkPublicKeyRejected(keyFactorySpi, new SubjectPublicKeyInfo(info.getAlgorithm(), new DERSequence(octets).getEncoded()));

            ASN1EncodableVector bits = new ASN1EncodableVector();
            bits.add(new DERBitString(mldsaPK));
            bits.add(new DERBitString(tradPK));
            checkPublicKeyRejected(keyFactorySpi, new SubjectPublicKeyInfo(info.getAlgorithm(), new DERSequence(bits).getEncoded()));
        }

        // SEQUENCE bodies of the wrong arity are rejected as too short, not with an unchecked exception
        org.bouncycastle.jcajce.provider.asymmetric.compositesignatures.KeyFactorySpi keyFactorySpi =
            new org.bouncycastle.jcajce.provider.asymmetric.compositesignatures.KeyFactorySpi();
        for (int size = 1; size <= 3; size++)
        {
            ASN1EncodableVector v = new ASN1EncodableVector();
            for (int i = 0; i != size; i++)
            {
                v.add(new DEROctetString(new byte[8]));
            }

            try
            {
                keyFactorySpi.generatePublic(new SubjectPublicKeyInfo(
                    new AlgorithmIdentifier(IANAObjectIdentifiers.id_MLDSA44_ECDSA_P256_SHA256), new DERSequence(v).getEncoded()));
                fail("no exception");
            }
            catch (java.io.IOException e)
            {
                TestCase.assertEquals("malformed composite public key: body shorter than the first component", e.getMessage());
            }
        }
    }

    private static void checkPublicKeyRejected(
        org.bouncycastle.jcajce.provider.asymmetric.compositesignatures.KeyFactorySpi keyFactorySpi, SubjectPublicKeyInfo info)
        throws java.io.IOException
    {
        try
        {
            keyFactorySpi.generatePublic(info);
            fail("no exception for " + info.getAlgorithm().getAlgorithm());
        }
        catch (java.io.IOException e)
        {
            // expected
        }

        try
        {
            KeyFactory.getInstance(info.getAlgorithm().getAlgorithm().getId(), "BC").generatePublic(new X509EncodedKeySpec(info.getEncoded()));
            fail("no exception for " + info.getAlgorithm().getAlgorithm());
        }
        catch (java.security.spec.InvalidKeySpecException e)
        {
            // expected
        }
        catch (java.security.GeneralSecurityException e)
        {
            fail("unexpected: " + e);
        }
    }

    /**
     * A truncated composite-signature private key whose body is shorter than the 32-byte ML-DSA seed
     * must surface as a checked IOException from generatePrivate(PrivateKeyInfo), not an unchecked
     * IllegalArgumentException ("32 &gt; N") escaping out of Arrays.copyOfRange. Mirrors the compositekem
     * sibling guard and the generatePublic-side split() guard exercised by
     * testMalformedTruncatedCompositePublicKey.
     */
    public void testMalformedTruncatedCompositePrivateKey()
        throws Exception
    {
        org.bouncycastle.jcajce.provider.asymmetric.compositesignatures.KeyFactorySpi keyFactorySpi =
            new org.bouncycastle.jcajce.provider.asymmetric.compositesignatures.KeyFactorySpi();

        // id_MLDSA44_ECDSA_P256_SHA256 expects a 32-byte ML-DSA seed followed by the traditional key;
        // supply only a 16-byte raw octet body, shorter than the seed.
        byte[] truncatedBody = new byte[16];
        PrivateKeyInfo malformed = new PrivateKeyInfo(
            new AlgorithmIdentifier(IANAObjectIdentifiers.id_MLDSA44_ECDSA_P256_SHA256), new DEROctetString(truncatedBody));

        try
        {
            keyFactorySpi.generatePrivate(malformed);
            fail("expected IOException for truncated composite private key");
        }
        catch (java.io.IOException e)
        {
            TestCase.assertEquals("malformed composite private key: body shorter than the ML-DSA seed", e.getMessage());
        }
    }

    public void testTestVectors()
        throws Exception
    {
        List<Map<String, Object>> testVectors = readTestVectorsFromJson("pqc/crypto/composite", "testvectors.json");
        compositeSignaturesTest(testVectors);
    }

    public void testKeyPairGeneration()
        throws Exception
    {
        for (ASN1ObjectIdentifier asnOid : CompositeIndex.getSupportedIdentifiers())
        {
            String oid = asnOid.getId();
            KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance(oid, "BC");
            KeyPair keyPair = keyPairGenerator.generateKeyPair();
            CompositePublicKey compositePublicKey = (CompositePublicKey)keyPair.getPublic();
            CompositePrivateKey compositePrivateKey = (CompositePrivateKey)keyPair.getPrivate();

            ASN1ObjectIdentifier compAlg = compositePrivateKey.getAlgorithmIdentifier().getAlgorithm();
            if (compAlg.equals(IANAObjectIdentifiers.id_MLDSA44_RSA2048_PKCS15_SHA256))
            {
                check_RSA_Composite("ML-DSA-44", 2048, compositePublicKey, compositePrivateKey);
            }
            else if (compAlg.equals(IANAObjectIdentifiers.id_MLDSA65_RSA3072_PKCS15_SHA512))
            {
                check_RSA_Composite("ML-DSA-65", 3072, compositePublicKey, compositePrivateKey);
            }
            else if (compAlg.equals(IANAObjectIdentifiers.id_MLDSA87_RSA3072_PSS_SHA512))
            {
                check_RSA_Composite("ML-DSA-87", 3072, compositePublicKey, compositePrivateKey);
            }
            else if (compAlg.equals(IANAObjectIdentifiers.id_MLDSA87_RSA4096_PSS_SHA512))
            {
                check_RSA_Composite("ML-DSA-87", 4096, compositePublicKey, compositePrivateKey);
            }
            else if (compAlg.equals(IANAObjectIdentifiers.id_MLDSA44_Ed25519_SHA512))
            {
                check_EdDSA_Composite("ML-DSA-44", "Ed25519", compositePublicKey, compositePrivateKey);
            }
            else if (compAlg.equals(IANAObjectIdentifiers.id_MLDSA65_Ed25519_SHA512))
            {
                check_EdDSA_Composite("ML-DSA-65", "Ed25519", compositePublicKey, compositePrivateKey);
            }
            else if (compAlg.equals(IANAObjectIdentifiers.id_MLDSA87_Ed448_SHAKE256))
            {
                check_EdDSA_Composite("ML-DSA-87", "Ed448", compositePublicKey, compositePrivateKey);
            }
            else if (compAlg.equals(IANAObjectIdentifiers.id_MLDSA44_ECDSA_P256_SHA256))
            {
                check_ECDSA_Composite("ML-DSA-44", compositePublicKey, compositePrivateKey);
            }
            else if (compAlg.equals(IANAObjectIdentifiers.id_MLDSA65_ECDSA_P256_SHA512))
            {
                check_ECDSA_Composite("ML-DSA-65", compositePublicKey, compositePrivateKey);
            }
            else if (compAlg.equals(IANAObjectIdentifiers.id_MLDSA65_ECDSA_P384_SHA512))
            {
                check_ECDSA_Composite("ML-DSA-65", compositePublicKey, compositePrivateKey);
            }
            else if (compAlg.equals(IANAObjectIdentifiers.id_MLDSA87_ECDSA_brainpoolP384r1_SHA512))
            {
                check_ECDSA_Composite("ML-DSA-87", compositePublicKey, compositePrivateKey);
            }
            else if (compAlg.equals(IANAObjectIdentifiers.id_MLDSA87_ECDSA_P384_SHA512))
            {
                check_ECDSA_Composite("ML-DSA-87", compositePublicKey, compositePrivateKey);
            }
            else if (compAlg.equals(IANAObjectIdentifiers.id_MLDSA87_ECDSA_P521_SHA512))
            {
                check_ECDSA_Composite("ML-DSA-87", compositePublicKey, compositePrivateKey);
            }
            else if (compAlg.equals(IANAObjectIdentifiers.id_MLDSA65_ECDSA_brainpoolP256r1_SHA512))
            {
                check_ECDSA_Composite("ML-DSA-65", compositePublicKey, compositePrivateKey);
            }
            else if (compAlg.equals(IANAObjectIdentifiers.id_MLDSA44_RSA2048_PSS_SHA256))
            {
                check_RSA_Composite("ML-DSA-44", 2048, compositePublicKey, compositePrivateKey);
            }
            else if (compAlg.equals(IANAObjectIdentifiers.id_MLDSA65_RSA3072_PSS_SHA512))
            {
                check_RSA_Composite("ML-DSA-65", 3072, compositePublicKey, compositePrivateKey);
            }
            else if (compAlg.equals(IANAObjectIdentifiers.id_MLDSA65_RSA4096_PSS_SHA512))
            {
                check_RSA_Composite("ML-DSA-65", 4096, compositePublicKey, compositePrivateKey);
            }
            else if (compAlg.equals(IANAObjectIdentifiers.id_MLDSA65_RSA4096_PKCS15_SHA512))
            {
                check_RSA_Composite("ML-DSA-65", 4096, compositePublicKey, compositePrivateKey);
            }
            else
            {
                throw new IllegalStateException("untested: " + CompositeIndex.getAlgorithmName(compAlg));
            }
        }
    }

    private void check_RSA_Composite(String firstAlg, int rsaKeySize, CompositePublicKey compPub, CompositePrivateKey compPriv)
    {
        TestCase.assertEquals(firstAlg, compPub.getPublicKeys().get(0).getAlgorithm());
        TestCase.assertEquals("RSA", compPub.getPublicKeys().get(1).getAlgorithm());
        RSAPublicKey rsaPublicKey = (RSAPublicKey)compPub.getPublicKeys().get(1);
        RSAPrivateKey rsaPrivateKey = (RSAPrivateKey)compPriv.getPrivateKeys().get(1);
        TestCase.assertEquals(rsaKeySize, rsaPublicKey.getModulus().bitLength());
        TestCase.assertEquals(rsaKeySize, rsaPrivateKey.getModulus().bitLength());
    }

    private void check_EdDSA_Composite(String firstAlg, String edDSAAlg, CompositePublicKey compPub, CompositePrivateKey compPriv)
    {
        TestCase.assertEquals(firstAlg, compPub.getPublicKeys().get(0).getAlgorithm());
        TestCase.assertEquals(edDSAAlg, compPub.getPublicKeys().get(1).getAlgorithm());
        TestCase.assertEquals(firstAlg, compPriv.getPrivateKeys().get(0).getAlgorithm());
        TestCase.assertEquals(edDSAAlg, compPriv.getPrivateKeys().get(1).getAlgorithm());
    }

    private void check_ECDSA_Composite(String firstAlg, CompositePublicKey compPub, CompositePrivateKey compPriv)
    {
        TestCase.assertEquals(firstAlg, compPub.getPublicKeys().get(0).getAlgorithm());
        TestCase.assertEquals("EC", compPub.getPublicKeys().get(1).getAlgorithm());
        TestCase.assertEquals(firstAlg, compPriv.getPrivateKeys().get(0).getAlgorithm());
        TestCase.assertEquals("EC", compPriv.getPrivateKeys().get(1).getAlgorithm());
    }

    public void testKeyBuilders()
        throws Exception
    {
        String[] algorithms = new String[]{
            "MLDSA44-RSA2048-PSS-SHA256",
            "MLDSA44-RSA2048-PKCS15-SHA256",
            "MLDSA44-Ed25519-SHA512",
            "MLDSA44-ECDSA-P256-SHA256",
            "MLDSA65-RSA3072-PSS-SHA512",
            "MLDSA65-RSA3072-PKCS15-SHA512",
            "MLDSA65-RSA4096-PSS-SHA512",
            "MLDSA65-RSA4096-PKCS15-SHA512",
            "MLDSA65-ECDSA-P256-SHA512",
            "MLDSA65-ECDSA-P384-SHA512",
            "MLDSA65-ECDSA-brainpoolP256r1-SHA512",
            "MLDSA65-Ed25519-SHA512",
            "MLDSA87-ECDSA-P384-SHA512",
            "MLDSA87-ECDSA-brainpoolP384R1-SHA512",
            "MLDSA87-Ed448-SHAKE256",
            "MLDSA87-RSA4096-PSS-SHA512",
            "MLDSA87-ECDSA-P521-SHA512",
            "MLDSA87-RSA3072-PSS-SHA512"
        };

        CompositePublicKey.Builder pubBuilder = null;
        CompositePrivateKey.Builder privBuilder = null;

        for (int i = 0; i != algorithms.length; i++)
        {
            pubBuilder = CompositePublicKey.builder(algorithms[i]);
            privBuilder = CompositePrivateKey.builder(algorithms[i]);
        }

        assertNotNull(pubBuilder);
        assertNotNull(privBuilder);
    }

    public void testSelfComposition()
        throws Exception
    {
        KeyPairGenerator mldsaKpGen = KeyPairGenerator.getInstance("ML-DSA", "BC");

        mldsaKpGen.initialize(MLDSAParameterSpec.ml_dsa_44);

        KeyPair mldsaKp = mldsaKpGen.generateKeyPair();

        KeyPairGenerator ecKpGen = KeyPairGenerator.getInstance("EC", "BC");

        ecKpGen.initialize(new ECGenParameterSpec("P-256"));

        KeyPair ecKp = ecKpGen.generateKeyPair();

        CompositePublicKey compPublicKey = new CompositePublicKey(IANAObjectIdentifiers.id_MLDSA44_ECDSA_P256_SHA256, mldsaKp.getPublic(), ecKp.getPublic());
        CompositePrivateKey compPrivateKey = new CompositePrivateKey(IANAObjectIdentifiers.id_MLDSA44_ECDSA_P256_SHA256, mldsaKp.getPrivate(), ecKp.getPrivate());

        Signature signature = Signature.getInstance(IANAObjectIdentifiers.id_MLDSA44_ECDSA_P256_SHA256.getId(), "BC");
        signature.initSign(compPrivateKey);
        signature.update(Strings.toUTF8ByteArray(messageToBeSigned));
        byte[] signatureValue = signature.sign();

        signature.initVerify(compPublicKey);
        signature.update(Strings.toUTF8ByteArray(messageToBeSigned));
        TestCase.assertTrue(signature.verify(signatureValue));

        KeyFactory compFact = KeyFactory.getInstance(IANAObjectIdentifiers.id_MLDSA44_ECDSA_P256_SHA256.getId(), "BC");
        PrivateKey compPriv = compFact.generatePrivate(new PKCS8EncodedKeySpec(compPrivateKey.getEncoded()));
        PublicKey compPub = compFact.generatePublic(new X509EncodedKeySpec(compPublicKey.getEncoded()));

        signature.initSign(compPriv);
        signature.update(Strings.toUTF8ByteArray(messageToBeSigned));
        signatureValue = signature.sign();

        signature.initVerify(compPub);
        signature.update(Strings.toUTF8ByteArray(messageToBeSigned));
        TestCase.assertTrue(signature.verify(signatureValue));

    }

    public void testMixedComposition()
        throws Exception
    {
        if (Security.getProvider("SunEC") == null)
        {
            return;
        }
        KeyPairGenerator mldsaKpGen = KeyPairGenerator.getInstance("ML-DSA", "BC");

        mldsaKpGen.initialize(MLDSAParameterSpec.ml_dsa_44);

        KeyPair mldsaKp = mldsaKpGen.generateKeyPair();

        KeyPairGenerator ecKpGen = KeyPairGenerator.getInstance("EC", "SunEC");

        ecKpGen.initialize(new ECGenParameterSpec("secp256r1"));

        KeyPair ecKp = ecKpGen.generateKeyPair();

        CompositePublicKey compPublicKey = CompositePublicKey.builder(IANAObjectIdentifiers.id_MLDSA44_ECDSA_P256_SHA256)
            .addPublicKey(mldsaKp.getPublic(), "BC")
            .addPublicKey(ecKp.getPublic(), "SunEC")
            .build();
        CompositePrivateKey compPrivateKey = CompositePrivateKey.builder(IANAObjectIdentifiers.id_MLDSA44_ECDSA_P256_SHA256)
            .addPrivateKey(mldsaKp.getPrivate(), "BC")
            .addPrivateKey(ecKp.getPrivate(), "SunEC")
            .build();

        Signature signature = Signature.getInstance(IANAObjectIdentifiers.id_MLDSA44_ECDSA_P256_SHA256.getId(), "BC");
        signature.initSign(compPrivateKey);
        signature.update(Strings.toUTF8ByteArray(messageToBeSigned));
        byte[] signatureValue = signature.sign();

        signature.initVerify(compPublicKey);
        signature.update(Strings.toUTF8ByteArray(messageToBeSigned));
        TestCase.assertTrue(signature.verify(signatureValue));

        signature = Signature.getInstance("COMPOSITE", "BC");

        signature.initVerify(compPublicKey);
        signature.update(Strings.toUTF8ByteArray(messageToBeSigned));
        TestCase.assertTrue(signature.verify(signatureValue));

        KeyFactory compFact = KeyFactory.getInstance(IANAObjectIdentifiers.id_MLDSA44_ECDSA_P256_SHA256.getId(), "BC");
        PrivateKey compPriv = compFact.generatePrivate(new PKCS8EncodedKeySpec(compPrivateKey.getEncoded()));
        PublicKey compPub = compFact.generatePublic(new X509EncodedKeySpec(compPublicKey.getEncoded()));
        signature = Signature.getInstance(IANAObjectIdentifiers.id_MLDSA44_ECDSA_P256_SHA256.getId(), "BC");

        signature.initSign(compPriv);
        signature.update(Strings.toUTF8ByteArray(messageToBeSigned));
        signatureValue = signature.sign();

        signature.initVerify(compPub);
        signature.update(Strings.toUTF8ByteArray(messageToBeSigned));
        TestCase.assertTrue(signature.verify(signatureValue));

        //
        // as COMPOSITE on sig creation
        //
        compPublicKey = CompositePublicKey.builder(IANAObjectIdentifiers.id_MLDSA44_ECDSA_P256_SHA256)
            .addPublicKey(mldsaKp.getPublic(), "BC")
            .addPublicKey(ecKp.getPublic(), "SunEC")
            .build();
        compPrivateKey = CompositePrivateKey.builder(IANAObjectIdentifiers.id_MLDSA44_ECDSA_P256_SHA256)
            .addPrivateKey(mldsaKp.getPrivate(), "BC")
            .addPrivateKey(ecKp.getPrivate(), "SunEC")
            .build();

        signature = Signature.getInstance("COMPOSITE", "BC");

        signature.initSign(compPriv);
        signature.update(Strings.toUTF8ByteArray(messageToBeSigned));
        signatureValue = signature.sign();

        signature = Signature.getInstance(IANAObjectIdentifiers.id_MLDSA44_ECDSA_P256_SHA256.getId(), "BC");
        signature.initVerify(compPub);
        signature.update(Strings.toUTF8ByteArray(messageToBeSigned));
        TestCase.assertTrue(signature.verify(signatureValue));
    }

    public void testMixedCompositionHSMStyle()
        throws Exception
    {
        if (Security.getProvider("SunEC") == null)
        {
            return;
        }
        KeyPairGenerator mldsaKpGen = KeyPairGenerator.getInstance("ML-DSA", "BC");

        mldsaKpGen.initialize(MLDSAParameterSpec.ml_dsa_44);

        KeyPair mldsaKp = mldsaKpGen.generateKeyPair();

        KeyPairGenerator ecKpGen = KeyPairGenerator.getInstance("EC", "SunEC");

        ecKpGen.initialize(new ECGenParameterSpec("secp256r1"));

        KeyPair ecKp = ecKpGen.generateKeyPair();

        CompositePublicKey compPublicKey = CompositePublicKey.builder(IANAObjectIdentifiers.id_MLDSA44_ECDSA_P256_SHA256)
            .addPublicKey(mldsaKp.getPublic(), "BC")
            .addPublicKey(ecKp.getPublic(), "SunEC")
            .build();
        CompositePrivateKey compPrivateKey = CompositePrivateKey.builder(IANAObjectIdentifiers.id_MLDSA44_ECDSA_P256_SHA256)
            .addPrivateKey(new ProxyHSMPrivateKey((MLDSAPrivateKey)mldsaKp.getPrivate()), "BC")
            .addPrivateKey(ecKp.getPrivate(), "SunEC")
            .build();

        Signature signature = Signature.getInstance("COMPOSITE", "BC");
        
        try
        {
            signature.initSign(compPrivateKey);
            fail("proxy HSM key did not fail with BC");
        }
        catch (InvalidKeyException e)
        {
            // we want to make sure it got at least as far as passing key to ML-DSA implementation
            assertEquals("unknown private key passed to ML-DSA", e.getMessage());
        }
    }

    public void testMixedCompositionWithNull()
        throws Exception
    {
        if (Security.getProvider("SunEC") == null)
        {
            return;
        }
        KeyPairGenerator mldsaKpGen = KeyPairGenerator.getInstance("ML-DSA", "BC");

        mldsaKpGen.initialize(MLDSAParameterSpec.ml_dsa_44);

        KeyPair mldsaKp = mldsaKpGen.generateKeyPair();

        KeyPairGenerator ecKpGen = KeyPairGenerator.getInstance("EC", "SunEC");

        ecKpGen.initialize(new ECGenParameterSpec("secp256r1"));

        KeyPair ecKp = ecKpGen.generateKeyPair();

        CompositePublicKey compPublicKey = CompositePublicKey.builder(IANAObjectIdentifiers.id_MLDSA44_ECDSA_P256_SHA256)
            .addPublicKey(mldsaKp.getPublic())
            .addPublicKey(ecKp.getPublic()).build();
        CompositePrivateKey compPrivateKey = CompositePrivateKey.builder(IANAObjectIdentifiers.id_MLDSA44_ECDSA_P256_SHA256)
            .addPrivateKey(mldsaKp.getPrivate())
            .addPrivateKey(ecKp.getPrivate(), "SunEC")
            .build();

        Signature signature = Signature.getInstance(IANAObjectIdentifiers.id_MLDSA44_ECDSA_P256_SHA256.getId(), "BC");
        signature.initSign(compPrivateKey);
        signature.update(Strings.toUTF8ByteArray(messageToBeSigned));
        byte[] signatureValue = signature.sign();

        signature.initVerify(compPublicKey);
        signature.update(Strings.toUTF8ByteArray(messageToBeSigned));
        TestCase.assertTrue(signature.verify(signatureValue));

        KeyFactory compFact = KeyFactory.getInstance(IANAObjectIdentifiers.id_MLDSA44_ECDSA_P256_SHA256.getId(), "BC");
        PrivateKey compPriv = compFact.generatePrivate(new PKCS8EncodedKeySpec(compPrivateKey.getEncoded()));
        PublicKey compPub = compFact.generatePublic(new X509EncodedKeySpec(compPublicKey.getEncoded()));

        signature.initSign(compPriv);
        signature.update(Strings.toUTF8ByteArray(messageToBeSigned));
        signatureValue = signature.sign();

        signature.initVerify(compPub);
        signature.update(Strings.toUTF8ByteArray(messageToBeSigned));
        TestCase.assertTrue(signature.verify(signatureValue));

    }

    public void testPrehash()
        throws Exception
    {
        doTestPrehash("MLDSA44-ECDSA-P256-SHA256", "SHA256");
        doTestPrehash("MLDSA65-ECDSA-P256-SHA512", "SHA512");
    }

    public void testNamedPrehash()
        throws Exception
    {
        for (Iterator it = CompositeIndex.getSupportedIdentifiers().iterator(); it.hasNext(); )
        {
            String name = CompositeIndex.getAlgorithmName((ASN1ObjectIdentifier)it.next());
            doTestNamedPrehash(name, name.substring(name.lastIndexOf("-") + 1));
        }
    }

    public void testPrehashWithContext()
        throws Exception
    {
        doTestPrehash("MLDSA44-ECDSA-P256-SHA256", "SHA256", new ContextParameterSpec(Hex.decode("deadbeef")));
        doTestPrehash("MLDSA65-ECDSA-P256-SHA512", "SHA512", new ContextParameterSpec(Hex.decode("deadbeef")));
    }

    private void doTestPrehash(String sigName, String digestName)
        throws Exception
    {
        byte[] msg = Strings.toUTF8ByteArray(messageToBeSigned);
        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance(sigName, "BC");
        KeyPair keyPair = keyPairGenerator.generateKeyPair();

        // full msg sign, verify hash
        Signature signature = Signature.getInstance(sigName, "BC");
        signature.initSign(keyPair.getPrivate());
        signature.update(msg);

        byte[] signatureValue = signature.sign();

        signature.initVerify(keyPair.getPublic());
        signature.setParameter(new CompositeSignatureSpec(true));
        signature.update(MessageDigest.getInstance(digestName, "BC").digest(msg));
        assertTrue(signature.verify(signatureValue));

        // full msg sign, verify hash
        signature = Signature.getInstance(sigName, "BC");
        signature.initSign(keyPair.getPrivate());
        signature.setParameter(new CompositeSignatureSpec(true));
        signature.update(MessageDigest.getInstance(digestName, "BC").digest(msg));

        signatureValue = signature.sign();

        signature.initVerify(keyPair.getPublic());
        signature.setParameter(new CompositeSignatureSpec(false));
        signature.update(msg);
        assertTrue(signature.verify(signatureValue));

        // exceptions
        signature.initSign(keyPair.getPrivate());
        try
        {
            signature.setParameter(new CompositeSignatureSpec(true));
            signature.update(Hex.decode("beef"));
            signature.sign();
            fail("sign");
        }
        catch (SignatureException e)
        {
            assertEquals("provided pre-hash digest is the wrong length", e.getMessage());
        }

        // exceptions
        signature.initVerify(keyPair.getPublic());
        try
        {
            signature.setParameter(new CompositeSignatureSpec(true));
            signature.update(Hex.decode("beef"));
            signature.verify(signatureValue);
            fail("verify");
        }
        catch (SignatureException e)
        {
            assertEquals("provided pre-hash digest is the wrong length", e.getMessage());
        }
    }

    private void doTestNamedPrehash(String sigName, String digestName)
        throws Exception
    {
        byte[] msg = Strings.toUTF8ByteArray(messageToBeSigned);
        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance(sigName, "BC");
        KeyPair keyPair = keyPairGenerator.generateKeyPair();

        // full msg sign, verify hash
        Signature signature = Signature.getInstance(sigName, "BC");
        signature.initSign(keyPair.getPrivate());
        signature.update(msg);

        byte[] signatureValue = signature.sign();

        signature = Signature.getInstance(sigName + "-PREHASH", "BC");
        signature.initVerify(keyPair.getPublic());
        signature.update(MessageDigest.getInstance(digestName, "BC").digest(msg));
        assertTrue(signature.verify(signatureValue));

        // full msg sign, verify hash
        signature = Signature.getInstance(sigName + "-PREHASH", "BC");
        signature.initSign(keyPair.getPrivate());
        signature.update(MessageDigest.getInstance(digestName, "BC").digest(msg));

        signatureValue = signature.sign();

        signature = Signature.getInstance(sigName, "BC");
        signature.initVerify(keyPair.getPublic());
        signature.update(msg);
        assertTrue(signature.verify(signatureValue));

        // exceptions
        signature = Signature.getInstance(sigName + "-PREHASH", "BC");
        signature.initSign(keyPair.getPrivate());
        try
        {
            signature.update(Hex.decode("beef"));
            signature.sign();
            fail("sign");
        }
        catch (SignatureException e)
        {
            assertEquals("provided pre-hash digest is the wrong length", e.getMessage());
        }

        // exceptions
        signature.initVerify(keyPair.getPublic());
        try
        {
            signature.setParameter(new CompositeSignatureSpec(true));
            signature.update(Hex.decode("beef"));
            signature.verify(signatureValue);
            fail("verify");
        }
        catch (SignatureException e)
        {
            assertEquals("provided pre-hash digest is the wrong length", e.getMessage());
        }
    }

    private void doTestPrehash(String sigName, String digestName, ContextParameterSpec contextSpec)
        throws Exception
    {
        byte[] msg = Strings.toUTF8ByteArray(messageToBeSigned);
        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance(sigName, "BC");
        KeyPair keyPair = keyPairGenerator.generateKeyPair();

        // full msg sign, verify hash
        Signature signature = Signature.getInstance(sigName, "BC");
        signature.initSign(keyPair.getPrivate());
        signature.setParameter(contextSpec);
        signature.update(msg);

        byte[] signatureValue = signature.sign();

        signature.initVerify(keyPair.getPublic());
        signature.setParameter(new CompositeSignatureSpec(true, contextSpec));
        signature.update(MessageDigest.getInstance(digestName, "BC").digest(msg));
        assertTrue(signature.verify(signatureValue));

        // check reflection case
        signature.initVerify(keyPair.getPublic());
        signature.setParameter(new CompositeSignatureSpec(true, new MyContextSpec(contextSpec.getContext())));
        signature.update(MessageDigest.getInstance(digestName, "BC").digest(msg));
        assertTrue(signature.verify(signatureValue));

        // full msg sign, verify hash
        signature = Signature.getInstance(sigName, "BC");
        signature.initSign(keyPair.getPrivate());
        signature.setParameter(new CompositeSignatureSpec(true, contextSpec));
        signature.update(MessageDigest.getInstance(digestName, "BC").digest(msg));

        signatureValue = signature.sign();

        signature.initVerify(keyPair.getPublic());
        signature.setParameter(new CompositeSignatureSpec(false, contextSpec));
        signature.update(msg);
        assertTrue(signature.verify(signatureValue));

        signature.initVerify(keyPair.getPublic());
        signature.setParameter(new CompositeSignatureSpec(false));
        signature.update(msg);
        assertFalse(signature.verify(signatureValue));
    }

    public void testSigningAndVerificationInternal()
        throws Exception
    {
        byte[] msg = Strings.toUTF8ByteArray(messageToBeSigned);

        for (String oid : compositeSignaturesOIDs)
        {
            KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance(oid, "BC");
            KeyPair keyPair = keyPairGenerator.generateKeyPair();
            Signature signature = Signature.getInstance(oid, "BC");
            signature.initSign(keyPair.getPrivate());
            signature.update(msg);
            byte[] signatureValue = signature.sign();

            signature.initVerify(keyPair.getPublic());
            signature.update(msg);
            TestCase.assertTrue(signature.verify(signatureValue));

            Signature compSig = Signature.getInstance("COMPOSITE", "BC");

            compSig.initVerify(keyPair.getPublic());
            compSig.update(msg);

            TestCase.assertTrue(compSig.verify(signatureValue));

            compSig.initSign(keyPair.getPrivate());
            compSig.update(msg);
            signatureValue = compSig.sign();

            signature.initVerify(keyPair.getPublic());
            signature.update(msg);
            TestCase.assertTrue(signature.verify(signatureValue));
        }
    }

    public void testContextParameterSpec()
        throws Exception
    {
        String oid = IANAObjectIdentifiers.id_MLDSA44_ECDSA_P256_SHA256.getId(); // MLDSA44withECDSA_P256_SHA256

        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance(oid, "BC");
        KeyPair keyPair = keyPairGenerator.generateKeyPair();
        Signature signature = Signature.getInstance(oid, "BC");
        signature.initSign(keyPair.getPrivate());

        signature.setParameter(new ContextParameterSpec(Strings.toByteArray("Hello, world!")));

        signature.update(Strings.toUTF8ByteArray(messageToBeSigned));
        byte[] signatureValue = signature.sign();

        signature = Signature.getInstance(oid, "BC");

        signature.initVerify(keyPair.getPublic());

        signature.setParameter(new ContextParameterSpec(Strings.toByteArray("Hello, world!")));

        signature.update(Strings.toUTF8ByteArray(messageToBeSigned));
        TestCase.assertTrue(signature.verify(signatureValue));
    }

    /**
     * A spec that is not one of the composite provider's own but carries a context the way the
     * ML-DSA specs of other providers do, which SpecUtil.getContextFrom picks up reflectively.
     */
    public static class ForeignContextSpec
        implements AlgorithmParameterSpec
    {
        private final byte[] context;

        public ForeignContextSpec(byte[] context)
        {
            this.context = context;
        }

        public byte[] getContext()
        {
            return context;
        }
    }

    /**
     * The context may be set either side of initSign / initVerify, as it may be for the base
     * ML-DSA and SLH-DSA services (github #2396). Setting it first used to let a
     * NullPointerException out of engineSetParameter, which is declared to throw
     * InvalidAlgorithmParameterException, from dereferencing the key that was not there yet -
     * with no key the intent is unknowable, so the null key fell into the signing branch and every
     * one of the composite services failed identically (github #2412).
     */
    public void testSetParameterBeforeInit()
        throws Exception
    {
        String[] algorithms = new String[]
            {
                "MLDSA44-ECDSA-P256-SHA256",
                "MLDSA65-Ed25519-SHA512",
                "MLDSA44-ECDSA-P256-SHA256-PREHASH"
            };

        // the -PREHASH services are handed the digest of the message rather than the message
        String[] preHashDigests = new String[]{ null, null, "SHA256" };

        byte[] context = Strings.toByteArray("Hello, world!");

        for (int i = 0; i != algorithms.length; i++)
        {
            String algorithm = algorithms[i];

            byte[] msg = Strings.toUTF8ByteArray(messageToBeSigned);

            if (preHashDigests[i] != null)
            {
                msg = MessageDigest.getInstance(preHashDigests[i], "BC").digest(msg);
            }

            // only the plain names carry a KeyPairGenerator; the -PREHASH service takes the same key
            String keyAlgorithm = algorithm.endsWith("-PREHASH")
                ? algorithm.substring(0, algorithm.length() - "-PREHASH".length()) : algorithm;

            KeyPair kp = KeyPairGenerator.getInstance(keyAlgorithm, "BC").generateKeyPair();

            Signature before = Signature.getInstance(algorithm, "BC");

            before.setParameter(new ContextParameterSpec(context));
            before.initSign(kp.getPrivate());
            before.update(msg);

            byte[] sigBefore = before.sign();

            Signature verifier = Signature.getInstance(algorithm, "BC");

            verifier.setParameter(new ContextParameterSpec(context));
            verifier.initVerify(kp.getPublic());
            verifier.update(msg);

            assertTrue(algorithm, verifier.verify(sigBefore));

            // the context has to have reached the signer rather than been dropped on the way
            Signature noContext = Signature.getInstance(algorithm, "BC");

            noContext.initVerify(kp.getPublic());
            noContext.update(msg);

            assertFalse(algorithm + ": verified without the context", noContext.verify(sigBefore));

            // and a signature made with the context set afterwards has to verify against it
            Signature after = Signature.getInstance(algorithm, "BC");

            after.initSign(kp.getPrivate());
            after.setParameter(new ContextParameterSpec(context));
            after.update(msg);

            Signature check = Signature.getInstance(algorithm, "BC");

            check.setParameter(new ContextParameterSpec(context));
            check.initVerify(kp.getPublic());
            check.update(msg);

            assertTrue(algorithm + ": context set before init differs from after", check.verify(after.sign()));
        }
    }

    /**
     * The generic COMPOSITE service takes its algorithm from the key, so before initialisation it
     * has neither a key nor a digest - both of the parameter specs it accepts dereferenced one of
     * them.
     */
    public void testSetParameterBeforeInitOnGenericService()
        throws Exception
    {
        byte[] context = Strings.toByteArray("Hello, world!");
        byte[] msg = Strings.toUTF8ByteArray(messageToBeSigned);

        KeyPair kp = KeyPairGenerator.getInstance("MLDSA65-Ed25519-SHA512", "BC").generateKeyPair();

        Signature signer = Signature.getInstance("COMPOSITE", "BC");

        signer.setParameter(new ContextParameterSpec(context));
        signer.initSign(kp.getPrivate());
        signer.update(msg);

        byte[] sig = signer.sign();

        Signature verifier = Signature.getInstance("COMPOSITE", "BC");

        verifier.setParameter(new ContextParameterSpec(context));
        verifier.initVerify(kp.getPublic());
        verifier.update(msg);

        assertTrue(verifier.verify(sig));

        // the pre-hash choice likewise has to survive until the key names the algorithm
        Signature prehashSigner = Signature.getInstance("COMPOSITE", "BC");

        prehashSigner.setParameter(new CompositeSignatureSpec(true, new ContextParameterSpec(context)));
        prehashSigner.initSign(kp.getPrivate());

        MessageDigest digest = MessageDigest.getInstance("SHA512", "BC");

        prehashSigner.update(digest.digest(msg));

        byte[] prehashSig = prehashSigner.sign();

        Signature prehashVerifier = Signature.getInstance("MLDSA65-Ed25519-SHA512-PREHASH", "BC");

        prehashVerifier.setParameter(new ContextParameterSpec(context));
        prehashVerifier.initVerify(kp.getPublic());
        prehashVerifier.update(digest.digest(msg));

        assertTrue(prehashVerifier.verify(prehashSig));
    }

    /**
     * getParameters() caches the AlgorithmParameters it builds, so a context set after it has been
     * asked for once has to clear that cache rather than go on reporting the previous context.
     */
    public void testGetParametersNotStaleAfterReset()
        throws Exception
    {
        byte[] first = Strings.toByteArray("first context");
        byte[] second = Strings.toByteArray("second context");

        KeyPair kp = KeyPairGenerator.getInstance("MLDSA44-ECDSA-P256-SHA256", "BC").generateKeyPair();

        Signature sig = Signature.getInstance("MLDSA44-ECDSA-P256-SHA256", "BC");

        // init first, so this isolates the cache rather than tripping over the set-before-init path
        sig.initSign(kp.getPrivate());
        sig.setParameter(new ContextParameterSpec(first));

        assertTrue(Arrays.areEqual(first,
            sig.getParameters().getParameterSpec(ContextParameterSpec.class).getContext()));

        sig.setParameter(new ContextParameterSpec(second));

        assertTrue("getParameters() still reported the previous context", Arrays.areEqual(second,
            sig.getParameters().getParameterSpec(ContextParameterSpec.class).getContext()));
    }


    /**
     * The component signatures are given their parameters - the domain separator as the ML-DSA
     * context, and the combination's PSSParameterSpec - by baseSigInit(), which used to be reached
     * only from engineUpdate(). Signing an empty message is legal JCA usage and calls neither
     * update overload, so it produced a signature made with an empty ML-DSA context and the
     * provider's default PSS parameters: nothing else would accept it, and BC disagreed with itself
     * depending on whether the caller wrote update(new byte[0]) or nothing at all.
     */
    public void testEmptyMessage()
        throws Exception
    {
        String[] algorithms = new String[]
        {
            "MLDSA44-RSA2048-PSS-SHA256",       // the PSSParameterSpec half of the priming
            "MLDSA44-ECDSA-P256-SHA256",
            "MLDSA87-Ed448-SHAKE256"
        };

        for (int a = 0; a != algorithms.length; a++)
        {
            String algorithm = algorithms[a];

            KeyPair kp = KeyPairGenerator.getInstance(algorithm, "BC").generateKeyPair();

            Signature noUpdate = Signature.getInstance(algorithm, "BC");
            noUpdate.initSign(kp.getPrivate());
            byte[] sigNoUpdate = noUpdate.sign();

            Signature emptyUpdate = Signature.getInstance(algorithm, "BC");
            emptyUpdate.initSign(kp.getPrivate());
            emptyUpdate.update(new byte[0]);
            byte[] sigEmptyUpdate = emptyUpdate.sign();

            // both spellings of "the empty message" have to be accepted by both spellings of the verifier
            for (int i = 0; i != 2; i++)
            {
                byte[] sig = (i == 0) ? sigNoUpdate : sigEmptyUpdate;

                Signature v1 = Signature.getInstance(algorithm, "BC");
                v1.initVerify(kp.getPublic());
                assertTrue(algorithm + ": empty message rejected by a verifier that did not call update",
                    v1.verify(sig));

                Signature v2 = Signature.getInstance(algorithm, "BC");
                v2.initVerify(kp.getPublic());
                v2.update(new byte[0]);
                assertTrue(algorithm + ": empty message rejected by a verifier that called update(new byte[0])",
                    v2.verify(sig));
            }

            // and the generic service, which reaches the same code by a different route
            Signature generic = Signature.getInstance("COMPOSITE", "BC");
            generic.initVerify(kp.getPublic());
            assertTrue(algorithm + ": empty message rejected through the generic COMPOSITE service",
                generic.verify(sigNoUpdate));
        }
    }

    /**
     * len(ctx) travels in M' as a single byte, so a context over 255 bytes would be silently
     * truncated in the length field - BC signed happily and round-tripped with itself, while no
     * conforming implementation would produce or check the same bytes. The bound is the one the
     * base ML-DSA and EdDSA services already enforce; the composite routes around theirs because
     * the ML-DSA component is initialised with the (always short) domain separator as its context.
     */
    public void testContextLengthBound()
        throws Exception
    {
        KeyPair kp = KeyPairGenerator.getInstance("MLDSA44-ECDSA-P256-SHA256", "BC").generateKeyPair();

        // 255 is the largest legal context, and it still has to work
        Signature signer = Signature.getInstance("MLDSA44-ECDSA-P256-SHA256", "BC");
        signer.initSign(kp.getPrivate());
        signer.setParameter(new ContextParameterSpec(new byte[255]));
        signer.update(Strings.toByteArray(messageToBeSigned));

        byte[] sig = signer.sign();

        Signature verifier = Signature.getInstance("MLDSA44-ECDSA-P256-SHA256", "BC");
        verifier.initVerify(kp.getPublic());
        verifier.setParameter(new ContextParameterSpec(new byte[255]));
        verifier.update(Strings.toByteArray(messageToBeSigned));

        assertTrue(verifier.verify(sig));

        // 256 is not, by any of the three routes into the composite's context
        AlgorithmParameterSpec[] tooLong = new AlgorithmParameterSpec[]
        {
            new ContextParameterSpec(new byte[256]),
            new CompositeSignatureSpec(false, new ContextParameterSpec(new byte[300])),
            new ForeignContextSpec(new byte[256])
        };

        for (int i = 0; i != tooLong.length; i++)
        {
            Signature over = Signature.getInstance("MLDSA44-ECDSA-P256-SHA256", "BC");
            over.initSign(kp.getPrivate());

            try
            {
                over.setParameter(tooLong[i]);
                fail("context over 255 bytes accepted for " + tooLong[i].getClass().getName());
            }
            catch (InvalidAlgorithmParameterException e)
            {
                assertEquals("context too long", e.getMessage());
            }
        }
    }

    /**
     * A signature too short to split threw before the accumulated message was cleared, so the bytes
     * fed before the rejected signature were still there for the next update() to append to and
     * every subsequent verify on the object failed for no visible reason.
     */
    public void testStateResetAfterMalformedSignature()
        throws Exception
    {
        KeyPair kp = KeyPairGenerator.getInstance("MLDSA44-ECDSA-P256-SHA256", "BC").generateKeyPair();

        byte[] second = Strings.toByteArray("second message");

        Signature signer = Signature.getInstance("MLDSA44-ECDSA-P256-SHA256", "BC");
        signer.initSign(kp.getPrivate());
        signer.update(second);

        byte[] sig = signer.sign();

        Signature verifier = Signature.getInstance("MLDSA44-ECDSA-P256-SHA256", "BC");
        verifier.initVerify(kp.getPublic());
        verifier.update(Strings.toByteArray("first message"));

        try
        {
            verifier.verify(new byte[10]);
            fail("malformed composite signature accepted");
        }
        catch (SignatureException e)
        {
            assertEquals("malformed composite signature", e.getMessage());
        }

        verifier.update(second);

        assertTrue("verifier still carried the message from before the rejected signature",
            verifier.verify(sig));
    }

    /**
     * An initSign or initVerify ends the operation in progress. The message bytes update() had
     * buffered in the pre-hash digest were kept across it and taken as the start of the next message,
     * so a re-initialised signer signed the abandoned bytes followed by the new message and a
     * re-initialised verifier rejected a valid signature. They are now discarded at the start of every
     * init, before the key is examined, so an init that refuses its key ends the message as well.
     * The -PREHASH services, whose buffer holds the caller's digest, and the generic COMPOSITE
     * service, which learns the algorithm from the key, are covered too.
     */
    public void testReinitDiscardsMessage()
        throws Exception
    {
        String[] algorithms = new String[]
        {
            "MLDSA44-RSA2048-PSS-SHA256",
            "MLDSA44-ECDSA-P256-SHA256",
            "MLDSA87-Ed448-SHAKE256"
        };
        String[] digests = new String[]{ "SHA256", "SHA256", "SHAKE256" };
        byte[] abandoned = Strings.toByteArray("abandoned message");
        byte[] msg = Strings.toByteArray("the message signed");
        KeyPair other = KeyPairGenerator.getInstance("MLDSA65-ECDSA-P384-SHA512", "BC").generateKeyPair();

        for (int a = 0; a != algorithms.length; a++)
        {
            String algorithm = algorithms[a];
            KeyPair kp = KeyPairGenerator.getInstance(algorithm, "BC").generateKeyPair();
            byte[] digest = MessageDigest.getInstance(digests[a], "BC").digest(msg);
            byte[] abandonedDigest = MessageDigest.getInstance(digests[a], "BC").digest(abandoned);

            String[] names = new String[]{ algorithm, "COMPOSITE", algorithm + "-PREHASH" };
            for (int n = 0; n != names.length; n++)
            {
                String name = names[n];
                boolean prehash = name.endsWith("-PREHASH");
                byte[] junk = prehash ? abandonedDigest : abandoned;
                byte[] input = prehash ? digest : msg;
                Signature sig = Signature.getInstance(name, "BC");

                // initSign after initSign
                sig.initSign(kp.getPrivate());
                sig.update(junk);
                sig.initSign(kp.getPrivate());
                sig.update(input);
                byte[] signature = sig.sign();
                assertTrue(name + ": initSign kept the message of the operation it ended",
                    verifies(algorithm, kp.getPublic(), msg, signature));

                // initSign after initVerify
                sig.initVerify(kp.getPublic());
                sig.update(junk);
                sig.initSign(kp.getPrivate());
                sig.update(input);
                assertTrue(name + ": initSign kept the message of the verification it ended",
                    verifies(algorithm, kp.getPublic(), msg, sig.sign()));

                // initVerify after initVerify
                sig.initVerify(kp.getPublic());
                sig.update(junk);
                sig.initVerify(kp.getPublic());
                sig.update(input);
                assertTrue(name + ": initVerify kept the message of the verification it ended", sig.verify(signature));

                // an init that refuses its key ends the message as well
                sig.initVerify(kp.getPublic());
                sig.update(junk);
                if (n != 1)
                {
                    try
                    {
                        sig.initVerify(other.getPublic());
                        fail(name + ": verifier accepted a key of another composite algorithm");
                    }
                    catch (InvalidKeyException e)
                    {
                        // expected
                    }
                    sig.update(input);
                    assertTrue(name + ": a refused initVerify kept the message of the verification it ended",
                        sig.verify(signature));
                }
            }
        }
    }

    private static boolean verifies(String algorithm, PublicKey key, byte[] msg, byte[] signature)
        throws Exception
    {
        Signature verifier = Signature.getInstance(algorithm, "BC");
        verifier.initVerify(key);
        verifier.update(msg);
        return verifier.verify(signature);
    }

    /**
     * initialize(null, random) is documented as existing only to supply a SecureRandom, but it
     * forwarded to a component only where CompositeIndex held a non-null spec for it - which was
     * never the case for ML-DSA, and for MLDSA44-Ed25519-SHA512 was true of neither component, so
     * the caller's RNG was dropped entirely.
     */
    public void testKeyPairGeneratorSecureRandom()
        throws Exception
    {
        // neither component of this combination had a spec, so nothing consumed the random at all
        CountingSecureRandom counting = new CountingSecureRandom();

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("MLDSA44-Ed25519-SHA512", "BC");
        kpg.initialize(null, counting);
        kpg.generateKeyPair();

        assertTrue("supplied SecureRandom was never drawn from", counting.calls > 0);

        // and it has to be the only source, or the key pair would not be reproducible from the seed
        for (Iterator it = CompositeIndex.getSupportedIdentifiers().iterator(); it.hasNext(); )
        {
            String algorithm = CompositeIndex.getAlgorithmName((ASN1ObjectIdentifier)it.next());

            if (algorithm.indexOf("RSA") >= 0)
            {
                continue;       // an RSA prime search draws an unbounded, seed-dependent amount
            }

            KeyPairGenerator first = KeyPairGenerator.getInstance(algorithm, "BC");
            first.initialize(null, new SeededSecureRandom(7));

            KeyPairGenerator second = KeyPairGenerator.getInstance(algorithm, "BC");
            second.initialize(null, new SeededSecureRandom(7));

            assertTrue(algorithm + ": key pair not determined by the supplied SecureRandom",
                Arrays.areEqual(first.generateKeyPair().getPublic().getEncoded(),
                    second.generateKeyPair().getPublic().getEncoded()));
        }
    }

    /**
     * The SPI carried no SecureRandom field and did not override engineInitSign(PrivateKey,
     * SecureRandom), so the JCA base class parked the caller's random in appRandom where nothing
     * consulted it and each component signed from its own provider default.
     */
    public void testInitSignSecureRandom()
        throws Exception
    {
        KeyPair kp = KeyPairGenerator.getInstance("MLDSA44-ECDSA-P256-SHA256", "BC").generateKeyPair();

        byte[] msg = Strings.toByteArray(messageToBeSigned);

        byte[] a = signWith(kp.getPrivate(), msg, new SeededSecureRandom(1));
        byte[] b = signWith(kp.getPrivate(), msg, new SeededSecureRandom(1));
        byte[] c = signWith(kp.getPrivate(), msg, new SeededSecureRandom(2));

        assertTrue("signature not determined by the SecureRandom passed to initSign",
            Arrays.areEqual(a, b));
        assertFalse("a different SecureRandom gave the same signature", Arrays.areEqual(a, c));

        Signature verifier = Signature.getInstance("MLDSA44-ECDSA-P256-SHA256", "BC");
        verifier.initVerify(kp.getPublic());
        verifier.update(msg);

        assertTrue(verifier.verify(a));

        // initVerify has to forget it again, or a later initSign(key) would inherit it
        CountingSecureRandom counting = new CountingSecureRandom();

        Signature sig = Signature.getInstance("MLDSA44-ECDSA-P256-SHA256", "BC");
        sig.initSign(kp.getPrivate(), counting);
        sig.initVerify(kp.getPublic());
        sig.update(msg);

        assertTrue(sig.verify(a));
    }

    private byte[] signWith(PrivateKey privateKey, byte[] msg, SecureRandom random)
        throws Exception
    {
        Signature signer = Signature.getInstance("MLDSA44-ECDSA-P256-SHA256", "BC");

        signer.initSign(privateKey, random);
        signer.update(msg);

        return signer.sign();
    }

    /**
     * The 14 draft-13 HashMLDSA OIDs were never in CompositeIndex.pairings, so nothing ever backed
     * them with a service, but they remained keys in the other two maps and names in the pkix
     * signature-algorithm finder - a name that resolved to an AlgorithmIdentifier no provider could
     * then use.
     */
    public void testSupersededNamesGone()
        throws Exception
    {
        ASN1ObjectIdentifier[] superseded = new ASN1ObjectIdentifier[]
        {
            MiscObjectIdentifiers.id_HashMLDSA44_RSA2048_PSS_SHA256,
            MiscObjectIdentifiers.id_HashMLDSA65_ECDSA_P384_SHA512,
            MiscObjectIdentifiers.id_HashMLDSA87_Ed448_SHA512
        };

        for (int i = 0; i != superseded.length; i++)
        {
            assertFalse(CompositeIndex.isAlgorithmSupported(superseded[i]));
            assertNull("superseded OID still named by CompositeIndex",
                CompositeIndex.getAlgorithmName(superseded[i]));
        }

        // conversely, every name CompositeIndex does hand out has to resolve to a real service
        for (Iterator it = CompositeIndex.getSupportedIdentifiers().iterator(); it.hasNext(); )
        {
            ASN1ObjectIdentifier oid = (ASN1ObjectIdentifier)it.next();
            String name = CompositeIndex.getAlgorithmName(oid);

            assertNotNull(name);
            assertNotNull(Signature.getInstance(name, "BC"));
            assertNotNull(Signature.getInstance(name + "-PREHASH", "BC"));
            assertNotNull(Signature.getInstance(oid.getId(), "BC"));
            assertNotNull(KeyPairGenerator.getInstance(name, "BC"));
        }
    }

    /**
     * The SupportedKeyClasses / SupportedKeyFormats maps were built and then never passed to an
     * addAlgorithm call, so JCA key-class filtering did not work for any composite service.
     */
    public void testServiceAttributesPublished()
        throws Exception
    {
        Provider prov = Security.getProvider("BC");

        String[] services = new String[]
        {
            "MLDSA44-ECDSA-P256-SHA256",
            "MLDSA44-ECDSA-P256-SHA256-PREHASH",
            "COMPOSITE"
        };

        for (int i = 0; i != services.length; i++)
        {
            Provider.Service service = prov.getService("Signature", services[i]);

            assertNotNull(services[i], service);
            assertEquals(services[i],
                "org.bouncycastle.jcajce.CompositePublicKey|org.bouncycastle.jcajce.CompositePrivateKey",
                service.getAttribute("SupportedKeyClasses"));
            assertEquals(services[i], "PKCS#8|X.509", service.getAttribute("SupportedKeyFormats"));
        }

        Provider.Service keyFactory = prov.getService("KeyFactory", "COMPOSITE");

        assertNotNull(keyFactory);
        assertEquals("PKCS#8|X.509", keyFactory.getAttribute("SupportedKeyFormats"));
    }

    /**
     * A spec carrying a context that is not one of the provider's own is accepted, as it is by the
     * base ML-DSA services. It used to be applied and then reported as rejected by the same call,
     * so a caller that took the exception at its word went on to produce signatures bound to a
     * context it believed had not been set.
     */
    public void testForeignContextSpecAccepted()
        throws Exception
    {
        byte[] context = Strings.toByteArray("Hello, world!");
        byte[] msg = Strings.toUTF8ByteArray(messageToBeSigned);

        KeyPair kp = KeyPairGenerator.getInstance("MLDSA44-ECDSA-P256-SHA256", "BC").generateKeyPair();

        Signature signer = Signature.getInstance("MLDSA44-ECDSA-P256-SHA256", "BC");

        signer.initSign(kp.getPrivate());
        signer.setParameter(new ForeignContextSpec(context));
        signer.update(msg);

        byte[] sig = signer.sign();

        Signature verifier = Signature.getInstance("MLDSA44-ECDSA-P256-SHA256", "BC");

        verifier.initVerify(kp.getPublic());
        verifier.setParameter(new ContextParameterSpec(context));
        verifier.update(msg);

        assertTrue(verifier.verify(sig));

        // a spec carrying no context at all is still rejected
        Signature unknown = Signature.getInstance("MLDSA44-ECDSA-P256-SHA256", "BC");

        unknown.initSign(kp.getPrivate());

        try
        {
            unknown.setParameter(new ECGenParameterSpec("P-256"));
            fail("no exception");
        }
        catch (InvalidAlgorithmParameterException e)
        {
            assertEquals("unknown parameterSpec passed to composite signature", e.getMessage());
        }
    }

    public void compositeSignaturesTest(List<Map<String, Object>> testVectors)
        throws Exception
    {
        for (int i = 0; i < testVectors.size(); i++)
        {

            Map<String, Object> map = testVectors.get(i);
            String tcId = (String)map.get("tcId");
            byte[] pk = (byte[])map.get("pk");
            byte[] x5c = (byte[])map.get("x5c");
            byte[] sk = (byte[])map.get("sk");
            byte[] sk_pkcs8 = (byte[])map.get("sk_pkcs8");
            byte[] s = (byte[])map.get("s");
            byte[] m = (byte[])map.get("m");
            byte[] x5cpk = null;
            PublicKey pubKey = null, certPubKey = null;
            PrivateKey[] signingKeys;
            PrivateKey privKey = null;
            CertificateFactory cf = CertificateFactory.getInstance("X.509", "BC");
            X509Certificate cert = null;
            try
            {
                cert = (X509Certificate)cf.generateCertificate(new ByteArrayInputStream(x5c));
            }
            catch (Exception e)
            {
                //Ignore IOException
            }

            if (tcId.contains("id-ML-DSA"))
            {
                KeyFactory kFact = KeyFactory.getInstance("ML-DSA", "BC");
                MLDSAParameterSpec parameterSpec = null;
                if (tcId.contains("44"))
                {
                    parameterSpec = MLDSAParameterSpec.ml_dsa_44;
                }
                else if (tcId.contains("65"))
                {
                    parameterSpec = MLDSAParameterSpec.ml_dsa_65;
                }
                else if (tcId.contains("87"))
                {
                    parameterSpec = MLDSAParameterSpec.ml_dsa_87;
                }
                MLDSAPrivateKeySpec privSpec = new MLDSAPrivateKeySpec(parameterSpec, sk);
                assertTrue(privSpec.isSeed());
                privKey = kFact.generatePrivate(privSpec);
                MLDSAPublicKeySpec pubSpec = new MLDSAPublicKeySpec(((MLDSAPrivateKey)privKey).getParameterSpec(),
                    ((MLDSAPrivateKey)privKey).getPublicKey().getPublicData());
                pubKey = kFact.generatePublic(pubSpec);
                x5cpk = ((MLDSAPublicKey)cert.getPublicKey()).getPublicData();
                certPubKey = kFact.generatePublic(new MLDSAPublicKeySpec(((MLDSAPrivateKey)privKey).getParameterSpec(),
                    x5cpk));
                signingKeys = new PrivateKey[]{ privKey };
            }
            else
            {
                KeyFactory keyFactory = KeyFactory.getInstance(oidMap.get(tcId), "BC");
                pubKey = keyFactory.generatePublic(new X509EncodedKeySpec(new SubjectPublicKeyInfo(
                    new AlgorithmIdentifier(new ASN1ObjectIdentifier(oidMap.get(tcId))), pk).getEncoded()));
                privKey = keyFactory.generatePrivate(new PKCS8EncodedKeySpec(new PrivateKeyInfo(
                    new AlgorithmIdentifier(new ASN1ObjectIdentifier(oidMap.get(tcId))), new DEROctetString(sk)).getEncoded()));
                certPubKey = cert.getPublicKey();
                x5cpk = certPubKey.getEncoded();
                byte[] pkEncoded = SubjectPublicKeyInfo.getInstance(pubKey.getEncoded()).getPublicKeyData().getBytes();
                TestCase.assertTrue(Arrays.areEqual(pkEncoded, pk));
                byte[] skEncoded = PrivateKeyInfo.getInstance(privKey.getEncoded()).getPrivateKey().getOctets();
                PrivateKey pkcs8Key = keyFactory.generatePrivate(new PKCS8EncodedKeySpec(sk_pkcs8));
                signingKeys = new PrivateKey[]{ privKey, pkcs8Key };
                TestCase.assertTrue(Arrays.areEqual(skEncoded, sk));
            }
            Signature signature = Signature.getInstance(oidMap.get(tcId), "BC");
            //1. Load the public key pk or certificate x5c and use it to verify the signature s over the message m.
            signature.initVerify(pubKey);
            signature.update(m);

            TestCase.assertTrue(signature.verify(s));
            // 2. Validate the self-signed certificate x5c.
            cert.verify(cert.getPublicKey(), "BC");
            signature.initVerify(certPubKey);
            signature.update(m);
            TestCase.assertTrue(signature.verify(s));
            // Compare public keys
            //TestCase.assertTrue(Arrays.areEqual(pk, x5cpk));

            // 3. Load the signing private key sk and use it to produce a new signature which can be verified using the provided pk or x5c.
            for (PrivateKey signingKey : signingKeys)
            {
                signature.initSign(signingKey);
                signature.update(m);
                byte[] signatureValue = signature.sign();
                signature.initVerify(pubKey);
                signature.update(m);
                TestCase.assertTrue(signature.verify(signatureValue));
            }
        }
    }


    public static List<Map<String, Object>> readTestVectorsFromJson(String homeDire, String fileName)
        throws Exception
    {
        InputStream src = TestResourceFinder.findTestResource(homeDire, fileName);
        BufferedReader bin = new BufferedReader(new InputStreamReader(src));
        String line;
        List<Map<String, Object>> testCases = new ArrayList<Map<String, Object>>();
        HashMap<String, Object> map = new HashMap<String, Object>();
        StringBuilder currentObject = null;
        byte[] m = null;
        while ((line = bin.readLine()) != null)
        {
            line = line.trim();

            if (line.startsWith("{"))
            {
                currentObject = new StringBuilder();
            }

            if (currentObject != null)
            {
                currentObject.append(line);
            }

            if ((line.endsWith("},") || line.endsWith("}")) && currentObject != null)
            {
                String jsonObj = currentObject.toString();
                Map<String, Object> testCase = parseJsonObject(jsonObj);
                testCase.put("m", m);
                testCases.add(testCase);
                currentObject = null;
            }

            if (currentObject != null && currentObject.toString().contains("\"m\":"))
            {
                m = Base64.decode(extractString(currentObject.toString(), "m"));
                currentObject = new StringBuilder();
            }
        }

        return testCases;
    }

    private static Map<String, Object> parseJsonObject(String json)
    {
        HashMap<String, Object> testCase = new HashMap<String, Object>();
        testCase.put("tcId", extractString(json, "tcId"));
        testCase.put("pk", Base64.decode(extractString(json, "pk")));
        testCase.put("x5c", Base64.decode(extractString(json, "x5c")));
        testCase.put("sk", Base64.decode(extractString(json, "sk")));
        testCase.put("sk_pkcs8", Base64.decode(extractString(json, "sk_pkcs8")));
        testCase.put("s", Base64.decode(extractString(json, "s")));
        return testCase;
    }

    private static String extractString(String json, String key)
    {
        String pattern = "\"" + key + "\"";
        int start = json.indexOf(pattern);
        if (start < 0)
        {
            return "";
        }

        start = json.indexOf(":", start) + 1;
        while (json.charAt(start) != '"')
        {
            start++;
        }
        start++;

        int end = start;
        while (json.charAt(end) != '"')
        {
            end++;
        }

        return json.substring(start, end).replace("\\\"", "\"");
    }

    public static class MyContextSpec
        implements AlgorithmParameterSpec
    {
        private final byte[] context;

        MyContextSpec(byte[] context)
        {
            this.context = context;
        }

        public byte[] getContext()
        {
            return context;
        }
    }

    private static class ProxyHSMPrivateKey
        implements MLDSAPrivateKey
    {
        private final MLDSAPrivateKey privateKey;

        ProxyHSMPrivateKey(MLDSAPrivateKey privateKey)
        {
            this.privateKey = privateKey;
        }

        @Override
        public String getAlgorithm()
        {
            return privateKey.getAlgorithm();
        }

        @Override
        public String getFormat()
        {
            throw new IllegalStateException("getFormat() called");
        }

        @Override
        public byte[] getEncoded()
        {
            throw new IllegalStateException("getEncoded() called");
        }

        @Override
        public MLDSAParameterSpec getParameterSpec()
        {
            return privateKey.getParameterSpec();
        }

        @Override
        public MLDSAPublicKey getPublicKey()
        {
            return privateKey.getPublicKey();
        }

        @Override
        public byte[] getPrivateData()
        {
            throw new IllegalStateException("getPrivateData() called");
        }

        @Override
        public byte[] getSeed()
        {
            throw new IllegalStateException("getSeed() called");
        }

        @Override
        public MLDSAPrivateKey getPrivateKey(boolean preferSeedOnly)
        {
            throw new IllegalStateException("getPrivateKey() called");
        }
    }

    static class CountingSecureRandom
        extends SecureRandom
    {
        int calls;

        public void nextBytes(byte[] bytes)
        {
            calls++;
            super.nextBytes(bytes);
        }
    }

    /**
     * A fully deterministic SecureRandom - a SHA-256 counter stream - so that "the key/signature is
     * a function of the supplied random" can be asserted without depending on any JDK PRNG being
     * reproducible from a seed. Not for any use outside these tests.
     */
    static class SeededSecureRandom
        extends SecureRandom
    {
        private final byte[] seed;
        private int counter;

        SeededSecureRandom(int seed)
        {
            this.seed = new byte[]{(byte)(seed >>> 24), (byte)(seed >>> 16), (byte)(seed >>> 8), (byte)seed};
        }

        public void nextBytes(byte[] bytes)
        {
            SHA256Digest digest = new SHA256Digest();
            byte[] block = new byte[digest.getDigestSize()];

            for (int off = 0; off < bytes.length; off += block.length)
            {
                digest.reset();
                digest.update(seed, 0, seed.length);
                digest.update((byte)(counter >>> 24));
                digest.update((byte)(counter >>> 16));
                digest.update((byte)(counter >>> 8));
                digest.update((byte)counter);
                digest.doFinal(block, 0);

                counter++;

                System.arraycopy(block, 0, bytes, off, Math.min(block.length, bytes.length - off));
            }
        }

        public byte[] generateSeed(int numBytes)
        {
            byte[] rv = new byte[numBytes];

            nextBytes(rv);

            return rv;
        }
    }

}
