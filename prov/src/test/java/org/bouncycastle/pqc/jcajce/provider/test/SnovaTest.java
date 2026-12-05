package org.bouncycastle.pqc.jcajce.provider.test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

import junit.framework.TestCase;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.bc.BCObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.pqc.crypto.snova.SnovaParameters;
import org.bouncycastle.pqc.crypto.snova.SnovaPrivateKeyParameters;
import org.bouncycastle.pqc.jcajce.interfaces.SnovaKey;
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider;
import org.bouncycastle.pqc.jcajce.provider.snova.BCSnovaPrivateKey;
import org.bouncycastle.pqc.jcajce.spec.SnovaParameterSpec;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Strings;

public class SnovaTest
    extends TestCase
{
    public static void main(String[] args)
        throws Exception
    {
        SnovaTest test = new SnovaTest();
        test.setUp();
        test.testPrivateKeyRecovery();
        test.testPublicKeyRecovery();
        test.testRestrictedKeyPairGen();
        test.testNamedKeyPairGenDefaults();
        test.testUnnamedKeyPairGenDefault();
        test.testSnovaRandomSig();
        test.testSnovaSign();
        test.testReinitDiscardsBufferedMessage();
        test.testInitSignWithoutRandomUsesDefaultSource();
        test.testForeignPublicKeyKeepsCause();
        test.testBcProviderKeyInfoConverter();
        test.testAesTwinKeysDiffer();
        test.testRefusedPrivateKeyInfo();
    }

    private static final SnovaParameterSpec[] SPECS = new SnovaParameterSpec[]
        {
            SnovaParameterSpec.SNOVA_I_K,
            SnovaParameterSpec.SNOVA_I_B,
            SnovaParameterSpec.SNOVA_I_S,
            SnovaParameterSpec.SNOVA_III_K,
            SnovaParameterSpec.SNOVA_III_B,
            SnovaParameterSpec.SNOVA_III_S,
            SnovaParameterSpec.SNOVA_V_K,
            SnovaParameterSpec.SNOVA_V_B,
            SnovaParameterSpec.SNOVA_V_S,
            SnovaParameterSpec.SNOVA_I_K_AES,
            SnovaParameterSpec.SNOVA_I_B_AES,
            SnovaParameterSpec.SNOVA_I_S_AES,
            SnovaParameterSpec.SNOVA_III_K_AES,
            SnovaParameterSpec.SNOVA_III_B_AES,
            SnovaParameterSpec.SNOVA_III_S_AES,
            SnovaParameterSpec.SNOVA_V_K_AES,
            SnovaParameterSpec.SNOVA_V_B_AES,
            SnovaParameterSpec.SNOVA_V_S_AES,
        };

    byte[] msg = Strings.toByteArray("Hello World!");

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

    public void testPrivateKeyRecovery()
        throws Exception
    {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("Snova", "BCPQC");

        kpg.initialize(SnovaParameterSpec.SNOVA_I_K, new RiggedRandom());

        KeyPair kp = kpg.generateKeyPair();

        KeyFactory kFact = KeyFactory.getInstance("Snova", "BCPQC");

        SnovaKey privKey = (SnovaKey)kFact.generatePrivate(new PKCS8EncodedKeySpec(kp.getPrivate().getEncoded()));

        assertEquals(kp.getPrivate(), privKey);
        assertEquals(kp.getPrivate().getAlgorithm(), privKey.getAlgorithm());
        assertEquals(kp.getPrivate().hashCode(), privKey.hashCode());

        ByteArrayOutputStream bOut = new ByteArrayOutputStream();
        ObjectOutputStream oOut = new ObjectOutputStream(bOut);

        oOut.writeObject(privKey);

        oOut.close();

        ObjectInputStream oIn = new ObjectInputStream(new ByteArrayInputStream(bOut.toByteArray()));

        SnovaKey privKey2 = (SnovaKey)oIn.readObject();

        assertEquals(privKey, privKey2);
        assertEquals(privKey.getAlgorithm(), privKey2.getAlgorithm());
        assertEquals(privKey.hashCode(), privKey2.hashCode());
    }

    public void testPublicKeyRecovery()
        throws Exception
    {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("Snova", "BCPQC");

        kpg.initialize(SnovaParameterSpec.SNOVA_I_S_AES, new SnovaTest.RiggedRandom());

        KeyPair kp = kpg.generateKeyPair();

        KeyFactory kFact = KeyFactory.getInstance(SnovaParameterSpec.SNOVA_I_S_AES.getName(), "BCPQC");

        SnovaKey pubKey = (SnovaKey)kFact.generatePublic(new X509EncodedKeySpec(kp.getPublic().getEncoded()));

        assertEquals(kp.getPublic(), pubKey);
        assertEquals(kp.getPublic().getAlgorithm(), pubKey.getAlgorithm());
        assertEquals(kp.getPublic().hashCode(), pubKey.hashCode());

        ByteArrayOutputStream bOut = new ByteArrayOutputStream();
        ObjectOutputStream oOut = new ObjectOutputStream(bOut);

        oOut.writeObject(pubKey);

        oOut.close();

        ObjectInputStream oIn = new ObjectInputStream(new ByteArrayInputStream(bOut.toByteArray()));

        SnovaKey pubKey2 = (SnovaKey)oIn.readObject();

        assertEquals(pubKey, pubKey2);
        assertEquals(pubKey.getAlgorithm(), pubKey2.getAlgorithm());
        assertEquals(pubKey.hashCode(), pubKey2.hashCode());
    }

    public void testSnovaSign()
        throws Exception
    {
        for (int i = 0; i != SPECS.length; i++)
        {
            testSnova(SPECS[i], wrongSpec(SPECS[i]));
        }
    }

    /**
     * A parameter set other than spec: the AES twin of a SHAKE set and the SHAKE twin of an AES set,
     * since a twin's keys have the same lengths.
     */
    private static SnovaParameterSpec wrongSpec(SnovaParameterSpec spec)
    {
        String name = spec.getName();

        return SnovaParameterSpec.fromName(name.endsWith("_AES")
            ? name.substring(0, name.length() - "_AES".length()) : name + "_AES");
    }

    private void testSnova(SnovaParameterSpec spec, SnovaParameterSpec wrongSpec)
        throws Exception
    {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("Snova", "BCPQC");

        kpg.initialize(spec, new SecureRandom());

        KeyPair kp = kpg.generateKeyPair();

        Signature sig = Signature.getInstance(spec.getName(), "BCPQC");

        sig.initSign(kp.getPrivate(), new SecureRandom());

        sig.update(msg, 0, msg.length);

        byte[] s = sig.sign();

        sig = Signature.getInstance(spec.getName(), "BCPQC");

        assertEquals(spec.getName(), Strings.toUpperCase(sig.getAlgorithm()));

        sig.initVerify(kp.getPublic());

        sig.update(msg, 0, msg.length);

        assertTrue(sig.verify(s));

        kpg = KeyPairGenerator.getInstance("Snova", "BCPQC");

        kpg.initialize(wrongSpec, new SecureRandom());

        kp = kpg.generateKeyPair();

        try
        {
            sig.initVerify(kp.getPublic());
            fail("no exception");
        }
        catch (InvalidKeyException e)
        {
            assertEquals("signature configured for " + spec.getName(), e.getMessage());
        }

        try
        {
            sig.initSign(kp.getPrivate(), new SecureRandom());
            fail("no exception");
        }
        catch (InvalidKeyException e)
        {
            assertEquals("signature configured for " + spec.getName(), e.getMessage());
        }
    }

    /**
     * initSign / initVerify start a new message: bytes passed to update() before a re-initialisation,
     * or before switching between signing and verifying, must not reach the next signature.
     */
    public void testReinitDiscardsBufferedMessage()
        throws Exception
    {
        byte[] stale = Strings.toByteArray("stale");

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("Snova", "BCPQC");

        kpg.initialize(SnovaParameterSpec.SNOVA_I_S, new SecureRandom());

        KeyPair kp = kpg.generateKeyPair();

        Signature signer = Signature.getInstance("Snova", "BCPQC");

        signer.initSign(kp.getPrivate(), new SecureRandom());

        signer.update(msg, 0, msg.length);

        byte[] s = signer.sign();

        // an abandoned sign, then a sign of msg: the result is a signature on msg alone
        Signature sig = Signature.getInstance("Snova", "BCPQC");

        sig.initSign(kp.getPrivate(), new SecureRandom());
        sig.update(stale, 0, stale.length);
        sig.initSign(kp.getPrivate(), new SecureRandom());
        sig.update(msg, 0, msg.length);

        byte[] s2 = sig.sign();

        Signature verifier = Signature.getInstance("Snova", "BCPQC");

        verifier.initVerify(kp.getPublic());
        verifier.update(msg, 0, msg.length);

        assertTrue("re-initSign kept the earlier update", verifier.verify(s2));

        // an abandoned verify, then a verify of msg
        sig.initVerify(kp.getPublic());
        sig.update(stale, 0, stale.length);
        sig.initVerify(kp.getPublic());
        sig.update(msg, 0, msg.length);

        assertTrue("re-initVerify kept the earlier update", sig.verify(s));

        // an abandoned sign, then a verify of msg on the same object
        sig.initSign(kp.getPrivate(), new SecureRandom());
        sig.update(stale, 0, stale.length);
        sig.initVerify(kp.getPublic());
        sig.update(msg, 0, msg.length);

        assertTrue("initVerify after initSign kept the earlier update", sig.verify(s));
    }

    /**
     * initSign(key) takes its randomness from the default source, not from the SecureRandom an earlier
     * initSign(key, random) on the same object was given.
     */
    public void testInitSignWithoutRandomUsesDefaultSource()
        throws Exception
    {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("Snova", "BCPQC");

        kpg.initialize(SnovaParameterSpec.SNOVA_I_S, new SecureRandom());

        KeyPair kp = kpg.generateKeyPair();

        CountingSecureRandom random = new CountingSecureRandom();
        Signature signer = Signature.getInstance("Snova", "BCPQC");

        signer.initSign(kp.getPrivate(), random);
        signer.update(msg, 0, msg.length);
        signer.sign();

        assertTrue("initSign(key, random) did not draw from random", random.count > 0);

        int count = random.count;

        signer.initSign(kp.getPrivate());
        signer.update(msg, 0, msg.length);

        byte[] s = signer.sign();

        assertEquals("initSign(key) drew from the SecureRandom of an earlier init", count, random.count);

        Signature verifier = Signature.getInstance("Snova", "BCPQC");

        verifier.initVerify(kp.getPublic());
        verifier.update(msg, 0, msg.length);

        assertTrue(verifier.verify(s));
    }

    /**
     * A public key that is not a SNOVA key is refused with an InvalidKeyException that keeps the
     * decoding failure as its cause.
     */
    public void testForeignPublicKeyKeepsCause()
        throws Exception
    {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC", "BC");

        kpg.initialize(256, new SecureRandom());

        PublicKey ecKey = kpg.generateKeyPair().getPublic();

        Signature sig = Signature.getInstance("Snova", "BCPQC");

        try
        {
            sig.initVerify(ecKey);
            fail("no exception");
        }
        catch (InvalidKeyException e)
        {
            assertTrue(e.getMessage(), e.getMessage().startsWith("unknown public key passed to Snova: "));
            assertNotNull("cause dropped", e.getCause());
        }
    }

    public void testRestrictedKeyPairGen()
        throws Exception
    {
        for (int i = 0; i != SPECS.length; i++)
        {
            doTestRestrictedKeyPairGen(SPECS[i]);
        }
    }

    private void doTestRestrictedKeyPairGen(SnovaParameterSpec spec)
        throws Exception
    {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(spec.getName(), "BCPQC");

        kpg.initialize(spec, new SecureRandom());

        KeyPair kp = kpg.generateKeyPair();

        assertEquals(spec.getName(), kp.getPublic().getAlgorithm());
        assertEquals(spec.getName(), kp.getPrivate().getAlgorithm());

        SnovaParameterSpec altSpec = wrongSpec(spec);

        kpg = KeyPairGenerator.getInstance(spec.getName(), "BCPQC");

        try
        {
            kpg.initialize(altSpec, new SecureRandom());
            fail("no exception");
        }
        catch (InvalidAlgorithmParameterException e)
        {
            assertEquals("key pair generator locked to " + spec.getName(), e.getMessage());
        }
    }

    /**
     * A generator selected by parameter set name must default to that parameter set, not to
     * the generic generator's default of SNOVA_I_K.
     */
    public void testNamedKeyPairGenDefaults()
        throws Exception
    {
        for (int i = 0; i != SPECS.length; i++)
        {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance(SPECS[i].getName(), "BCPQC");

            KeyPair kp = kpg.generateKeyPair();

            assertEquals(SPECS[i].getName(), ((SnovaKey)kp.getPublic()).getParameterSpec().getName());
            assertEquals(SPECS[i].getName(), ((SnovaKey)kp.getPrivate()).getParameterSpec().getName());
        }
    }

    public void testUnnamedKeyPairGenDefault()
        throws Exception
    {
        KeyPair kp = KeyPairGenerator.getInstance("Snova", "BCPQC").generateKeyPair();

        assertEquals(SnovaParameterSpec.SNOVA_I_K.getName(),
            ((SnovaKey)kp.getPublic()).getParameterSpec().getName());
    }

    public void testSnovaRandomSig()
        throws Exception
    {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("Snova", "BCPQC");

        kpg.initialize(SnovaParameterSpec.SNOVA_I_B, new SecureRandom());

        KeyPair kp = kpg.generateKeyPair();

        Signature sig = Signature.getInstance("Snova", "BCPQC");

        sig.initSign(kp.getPrivate(), new SecureRandom());

        sig.update(msg, 0, msg.length);

        byte[] s = sig.sign();

        sig = Signature.getInstance("Snova", "BCPQC");

        sig.initVerify(kp.getPublic());

        sig.update(msg, 0, msg.length);

        assertTrue(sig.verify(s));
    }

    /**
     * Every parameter set's keys decode through the standard BC provider, which reaches the BCPQC key
     * factory through the converters BouncyCastleProvider registers for each OID.
     */
    public void testBcProviderKeyInfoConverter()
        throws Exception
    {
        for (int i = 0; i != SPECS.length; i++)
        {
            SnovaParameterSpec spec = SPECS[i];

            KeyPairGenerator kpg = KeyPairGenerator.getInstance("Snova", "BCPQC");
            kpg.initialize(spec, new RiggedRandom());
            KeyPair kp = kpg.generateKeyPair();

            PublicKey decPub = BouncyCastleProvider.getPublicKey(SubjectPublicKeyInfo.getInstance(
                kp.getPublic().getEncoded()));
            PrivateKey decPriv = BouncyCastleProvider.getPrivateKey(PrivateKeyInfo.getInstance(
                kp.getPrivate().getEncoded()));

            assertNotNull(spec.getName() + ": BC provider returned null for SubjectPublicKeyInfo", decPub);
            assertNotNull(spec.getName() + ": BC provider returned null for PrivateKeyInfo", decPriv);

            assertEquals(spec.getName(), ((SnovaKey)decPub).getParameterSpec().getName());
            assertEquals(spec.getName(), ((SnovaKey)decPriv).getParameterSpec().getName());

            assertEquals(spec.getName() + ": public key equality", kp.getPublic(), decPub);
            assertEquals(spec.getName() + ": private key equality", kp.getPrivate(), decPriv);
        }
    }

    /**
     * A SHAKE set and its AES twin have keys of the same lengths, and the key encodings do not name the
     * parameter set, so the same bytes are a key of either: a key and the same bytes as a key of the
     * twin are not equal. The private key holds a hash of its public key, which the twin's expansion of
     * the public seed does not give, so a PKCS#8 private key is refused under the twin's identifier; the
     * same bytes can still be made a private key of the twin through the lightweight API.
     */
    public void testAesTwinKeysDiffer()
        throws Exception
    {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("Snova", "BCPQC");
        kpg.initialize(SnovaParameterSpec.SNOVA_I_K, new RiggedRandom());
        KeyPair kp = kpg.generateKeyPair();

        KeyFactory kFact = KeyFactory.getInstance("Snova", "BCPQC");
        AlgorithmIdentifier twinAlg = new AlgorithmIdentifier(BCObjectIdentifiers.snova_I_K_aes);

        PrivateKeyInfo privInfo = PrivateKeyInfo.getInstance(kp.getPrivate().getEncoded());
        try
        {
            kFact.generatePrivate(new PKCS8EncodedKeySpec(
                new PrivateKeyInfo(twinAlg, privInfo.parsePrivateKey()).getEncoded()));
            fail("private key read under the identifier of its AES twin");
        }
        catch (InvalidKeySpecException e)
        {
            assertEquals("inconsistent SNOVA_I_K_AES private key", e.getCause().getMessage());
        }

        byte[] sk = ASN1OctetString.getInstance(privInfo.parsePrivateKey()).getOctets();
        PrivateKey twinPriv = new BCSnovaPrivateKey(new SnovaPrivateKeyParameters(SnovaParameters.SNOVA_I_K_AES, sk));
        SubjectPublicKeyInfo pubInfo = SubjectPublicKeyInfo.getInstance(kp.getPublic().getEncoded());
        PublicKey twinPub = kFact.generatePublic(new X509EncodedKeySpec(
            new SubjectPublicKeyInfo(twinAlg, pubInfo.getPublicKeyData().getBytes()).getEncoded()));

        assertEquals(SnovaParameterSpec.SNOVA_I_K_AES.getName(), twinPriv.getAlgorithm());
        assertEquals(SnovaParameterSpec.SNOVA_I_K_AES.getName(), twinPub.getAlgorithm());
        // test premise: the twin public key carries the same bytes
        assertTrue(Arrays.areEqual(pubInfo.getPublicKeyData().getBytes(),
            SubjectPublicKeyInfo.getInstance(twinPub.getEncoded()).getPublicKeyData().getBytes()));

        assertFalse(kp.getPrivate().equals(twinPriv));
        assertFalse(twinPriv.equals(kp.getPrivate()));
        assertFalse(kp.getPublic().equals(twinPub));
        assertFalse(twinPub.equals(kp.getPublic()));
    }

    /**
     * A key pair encodes with the private key alone as the PKCS#8 private key, and a PKCS#8 private key
     * the lightweight factory refuses (the private key one byte short or one byte over, the private key
     * followed by the public key, the form oqs-provider's default build writes, a private key whose seeds
     * or hash of its public key are altered, or one read under the identifier of its AES twin) is refused
     * through KeyFactory as an InvalidKeySpecException, and through the BC provider's PKCS#8 bridge as an
     * IOException, each keeping the factory's refusal as its cause.
     */
    public void testRefusedPrivateKeyInfo()
        throws Exception
    {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("Snova", "BCPQC");
        kpg.initialize(SnovaParameterSpec.SNOVA_I_S, new SecureRandom());
        KeyPair kp = kpg.generateKeyPair();

        byte[] pk = SubjectPublicKeyInfo.getInstance(kp.getPublic().getEncoded()).getPublicKeyData().getOctets();
        PrivateKeyInfo privInfo = PrivateKeyInfo.getInstance(kp.getPrivate().getEncoded());
        byte[] sk = ASN1OctetString.getInstance(privInfo.parsePrivateKey()).getOctets();
        assertEquals("PKCS#8 private key is not the private key alone",
            SnovaParameters.SNOVA_I_S.getPrivateKeyLength(), sk.length);

        AlgorithmIdentifier alg = privInfo.getPrivateKeyAlgorithm();
        String invalidLength = "'privateKey' has invalid length";
        String inconsistent = "inconsistent SNOVA_I_S private key";

        String[] labels = { "one byte short", "one byte over", "the private key followed by the public key",
            "public seed altered", "private seed altered", "hash altered", "read under the AES twin's identifier" };
        AlgorithmIdentifier[] algs = { alg, alg, alg, alg, alg, alg,
            new AlgorithmIdentifier(BCObjectIdentifiers.snova_I_S_aes) };
        byte[][] refused = { Arrays.copyOfRange(sk, 0, sk.length - 1), Arrays.append(sk, (byte)0),
            Arrays.concatenate(sk, pk), alter(sk, 0), alter(sk, 16), alter(sk, sk.length - 1), sk };
        String[] messages = { invalidLength, invalidLength, invalidLength, inconsistent, inconsistent, inconsistent,
            "inconsistent SNOVA_I_S_AES private key" };

        KeyFactory kFact = KeyFactory.getInstance("Snova", "BCPQC");

        for (int i = 0; i != refused.length; i++)
        {
            byte[] enc = new PrivateKeyInfo(algs[i], new DEROctetString(refused[i])).getEncoded();

            try
            {
                kFact.generatePrivate(new PKCS8EncodedKeySpec(enc));
                fail(labels[i] + ": read through KeyFactory");
            }
            catch (InvalidKeySpecException e)
            {
                assertEquals(labels[i], messages[i], e.getCause().getMessage());
            }

            try
            {
                BouncyCastleProvider.getPrivateKey(PrivateKeyInfo.getInstance(enc));
                fail(labels[i] + ": read through the BC provider");
            }
            catch (IOException e)
            {
                assertEquals(labels[i], messages[i], e.getCause().getMessage());
            }
        }

        // positive control: the encoding the refused ones were made from
        assertEquals(kp.getPrivate(), kFact.generatePrivate(new PKCS8EncodedKeySpec(privInfo.getEncoded())));
        assertEquals(kp.getPrivate(), BouncyCastleProvider.getPrivateKey(privInfo));
    }

    private static byte[] alter(byte[] sk, int off)
    {
        byte[] altered = Arrays.clone(sk);
        altered[off] ^= 0x01;
        return altered;
    }

    private static class CountingSecureRandom
        extends SecureRandom
    {
        int count;

        public void nextBytes(byte[] bytes)
        {
            count++;
            super.nextBytes(bytes);
        }
    }

    private static class RiggedRandom
        extends SecureRandom
    {
        public void nextBytes(byte[] bytes)
        {
            for (int i = 0; i != bytes.length; i++)
            {
                bytes[i] = (byte)(i & 0xff);
            }
        }
    }
}
