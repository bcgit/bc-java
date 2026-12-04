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
import org.bouncycastle.pqc.crypto.mayo.MayoParameters;
import org.bouncycastle.pqc.jcajce.interfaces.MayoKey;
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider;
import org.bouncycastle.pqc.jcajce.spec.MayoParameterSpec;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Strings;
import org.bouncycastle.util.test.FixedSecureRandom;

public class MayoTest
    extends TestCase
{
    public static void main(String[] args)
        throws Exception
    {
        MayoTest test = new MayoTest();
        test.setUp();
        test.testMayo3();
        test.testMayo5();
        test.testMayoRandomSig();
        test.testReinitDiscardsBufferedMessage();
        test.testInitSignWithoutRandomUsesDefaultSource();
        test.testForeignPublicKeyKeepsCause();
        test.testPrivateKeyRecovery();
        test.testPublicKeyRecovery();
        test.testRestrictedKeyPairGen();
        test.testRefusedPrivateKeyInfo();
        test.testKeyEqualityIncludesParameterSet();
    }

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
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("Mayo", "BCPQC");

        kpg.initialize(MayoParameterSpec.mayo1, new RiggedRandom());

        KeyPair kp = kpg.generateKeyPair();

        KeyFactory kFact = KeyFactory.getInstance("Mayo", "BCPQC");

        MayoKey privKey = (MayoKey)kFact.generatePrivate(new PKCS8EncodedKeySpec(kp.getPrivate().getEncoded()));

        assertEquals(kp.getPrivate(), privKey);
        assertEquals(kp.getPrivate().getAlgorithm(), privKey.getAlgorithm());
        assertEquals(kp.getPrivate().hashCode(), privKey.hashCode());

        ByteArrayOutputStream bOut = new ByteArrayOutputStream();
        ObjectOutputStream oOut = new ObjectOutputStream(bOut);

        oOut.writeObject(privKey);

        oOut.close();

        ObjectInputStream oIn = new ObjectInputStream(new ByteArrayInputStream(bOut.toByteArray()));

        MayoKey privKey2 = (MayoKey)oIn.readObject();

        assertEquals(privKey, privKey2);
        assertEquals(privKey.getAlgorithm(), privKey2.getAlgorithm());
        assertEquals(privKey.hashCode(), privKey2.hashCode());
    }

    public void testPublicKeyRecovery()
        throws Exception
    {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("Mayo", "BCPQC");

        kpg.initialize(MayoParameterSpec.mayo2, new MayoTest.RiggedRandom());

        KeyPair kp = kpg.generateKeyPair();

        KeyFactory kFact = KeyFactory.getInstance("MAYO-2", "BCPQC");

        MayoKey pubKey = (MayoKey)kFact.generatePublic(new X509EncodedKeySpec(kp.getPublic().getEncoded()));

        assertEquals(kp.getPublic(), pubKey);
        assertEquals(kp.getPublic().getAlgorithm(), pubKey.getAlgorithm());
        assertEquals(kp.getPublic().hashCode(), pubKey.hashCode());

        ByteArrayOutputStream bOut = new ByteArrayOutputStream();
        ObjectOutputStream oOut = new ObjectOutputStream(bOut);

        oOut.writeObject(pubKey);

        oOut.close();

        ObjectInputStream oIn = new ObjectInputStream(new ByteArrayInputStream(bOut.toByteArray()));

        MayoKey pubKey2 = (MayoKey)oIn.readObject();

        assertEquals(pubKey, pubKey2);
        assertEquals(pubKey.getAlgorithm(), pubKey2.getAlgorithm());
        assertEquals(pubKey.hashCode(), pubKey2.hashCode());
    }

    public void testMayo5()
        throws Exception
    {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("Mayo", "BCPQC");

        kpg.initialize(MayoParameterSpec.mayo5, new SecureRandom());

        KeyPair kp = kpg.generateKeyPair();

        Signature sig = Signature.getInstance("MAYO-5", "BCPQC");

        sig.initSign(kp.getPrivate(), new SecureRandom());

        sig.update(msg, 0, msg.length);

        byte[] s = sig.sign();

        sig = Signature.getInstance("MAYO-5", "BCPQC");

        assertEquals("MAYO-5", Strings.toUpperCase(sig.getAlgorithm()));

        sig.initVerify(kp.getPublic());

        sig.update(msg, 0, msg.length);

        assertTrue(sig.verify(s));

        kpg = KeyPairGenerator.getInstance("Mayo", "BCPQC");

        kpg.initialize(MayoParameterSpec.mayo1, new SecureRandom());

        kp = kpg.generateKeyPair();

        try
        {
            sig.initVerify(kp.getPublic());
            fail("no exception");
        }
        catch (InvalidKeyException e)
        {
            assertEquals("signature configured for MAYO-5", e.getMessage());
        }
    }

    public void testMayo3()
        throws Exception
    {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("Mayo", "BCPQC");

        kpg.initialize(MayoParameterSpec.mayo3, new SecureRandom());

        KeyPair kp = kpg.generateKeyPair();

        Signature sig = Signature.getInstance("MAYO-3", "BCPQC");

        sig.initSign(kp.getPrivate(), new SecureRandom());

        sig.update(msg, 0, msg.length);

        byte[] s = sig.sign();

        sig = Signature.getInstance("MAYO-3", "BCPQC");

        assertEquals("MAYO-3", Strings.toUpperCase(sig.getAlgorithm()));

        sig.initVerify(kp.getPublic());

        sig.update(msg, 0, msg.length);

        assertTrue(sig.verify(s));

        kpg = KeyPairGenerator.getInstance("Mayo", "BCPQC");

        kpg.initialize(MayoParameterSpec.mayo5, new SecureRandom());

        kp = kpg.generateKeyPair();

        try
        {
            sig.initVerify(kp.getPublic());
            fail("no exception");
        }
        catch (InvalidKeyException e)
        {
            assertEquals("signature configured for MAYO-3", e.getMessage());
        }
    }

    public void testRestrictedKeyPairGen()
        throws Exception
    {
        doTestRestrictedKeyPairGen(MayoParameterSpec.mayo1);
        doTestRestrictedKeyPairGen(MayoParameterSpec.mayo2);
        doTestRestrictedKeyPairGen(MayoParameterSpec.mayo3);
        doTestRestrictedKeyPairGen(MayoParameterSpec.mayo5);
    }

    private void doTestRestrictedKeyPairGen(MayoParameterSpec spec)
        throws Exception
    {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(spec.getName(), "BCPQC");

        kpg.initialize(spec, new SecureRandom());

        KeyPair kp = kpg.generateKeyPair();

        assertEquals(spec.getName(), kp.getPublic().getAlgorithm());
        assertEquals(spec.getName(), kp.getPrivate().getAlgorithm());

        MayoParameterSpec altSpec = (spec == MayoParameterSpec.mayo1)
            ? MayoParameterSpec.mayo2
            : MayoParameterSpec.mayo1;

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

    public void testMayoRandomSig()
        throws Exception
    {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("Mayo", "BCPQC");

        kpg.initialize(MayoParameterSpec.mayo2, new SecureRandom());

        KeyPair kp = kpg.generateKeyPair();

        Signature sig = Signature.getInstance("Mayo", "BCPQC");

        sig.initSign(kp.getPrivate(), new SecureRandom());

        sig.update(msg, 0, msg.length);

        byte[] s = sig.sign();

        sig = Signature.getInstance("Mayo", "BCPQC");

        sig.initVerify(kp.getPublic());

        sig.update(msg, 0, msg.length);

        assertTrue(sig.verify(s));
    }

    /**
     * initSign / initVerify start a new message: bytes passed to update() before a re-initialisation,
     * or before switching between signing and verifying, must not reach the next signature.
     */
    public void testReinitDiscardsBufferedMessage()
        throws Exception
    {
        byte[] stale = Strings.toByteArray("stale");

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("Mayo", "BCPQC");

        kpg.initialize(MayoParameterSpec.mayo1, new SecureRandom());

        KeyPair kp = kpg.generateKeyPair();

        Signature signer = Signature.getInstance("Mayo", "BCPQC");

        signer.initSign(kp.getPrivate(), new SecureRandom());

        signer.update(msg, 0, msg.length);

        byte[] s = signer.sign();

        // an abandoned sign, then a sign of msg: the result is a signature on msg alone
        Signature sig = Signature.getInstance("Mayo", "BCPQC");

        sig.initSign(kp.getPrivate(), new SecureRandom());
        sig.update(stale, 0, stale.length);
        sig.initSign(kp.getPrivate(), new SecureRandom());
        sig.update(msg, 0, msg.length);

        byte[] s2 = sig.sign();

        Signature verifier = Signature.getInstance("Mayo", "BCPQC");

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
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("Mayo", "BCPQC");

        kpg.initialize(MayoParameterSpec.mayo1, new SecureRandom());

        KeyPair kp = kpg.generateKeyPair();

        CountingSecureRandom random = new CountingSecureRandom();
        Signature signer = Signature.getInstance("Mayo", "BCPQC");

        signer.initSign(kp.getPrivate(), random);
        signer.update(msg, 0, msg.length);
        signer.sign();

        assertTrue("initSign(key, random) did not draw from random", random.count > 0);

        int count = random.count;

        signer.initSign(kp.getPrivate());
        signer.update(msg, 0, msg.length);

        byte[] s = signer.sign();

        assertEquals("initSign(key) drew from the SecureRandom of an earlier init", count, random.count);

        Signature verifier = Signature.getInstance("Mayo", "BCPQC");

        verifier.initVerify(kp.getPublic());
        verifier.update(msg, 0, msg.length);

        assertTrue(verifier.verify(s));
    }

    /**
     * A public key that is not a MAYO key is refused with an InvalidKeyException that keeps the
     * decoding failure as its cause.
     */
    public void testForeignPublicKeyKeepsCause()
        throws Exception
    {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC", "BC");

        kpg.initialize(256, new SecureRandom());

        PublicKey ecKey = kpg.generateKeyPair().getPublic();

        Signature sig = Signature.getInstance("Mayo", "BCPQC");

        try
        {
            sig.initVerify(ecKey);
            fail("no exception");
        }
        catch (InvalidKeyException e)
        {
            assertTrue(e.getMessage(), e.getMessage().startsWith("unknown public key passed to Mayo: "));
            assertNotNull("cause dropped", e.getCause());
        }
    }

    /**
     * A key pair encodes with the public key itself as the SubjectPublicKeyInfo BIT STRING, as oqs-provider
     * writes it, and the private seed alone as the PKCS#8 private key, and a PKCS#8 private key the
     * lightweight factory refuses (the seed one byte short or one byte over, or the seed followed by the
     * public key, the form oqs-provider's default build writes) is refused through KeyFactory as an
     * InvalidKeySpecException, and through the BC provider's PKCS#8 bridge as an IOException, each keeping
     * the factory's refusal as its cause.
     */
    public void testRefusedPrivateKeyInfo()
        throws Exception
    {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("Mayo", "BCPQC");
        kpg.initialize(MayoParameterSpec.mayo1, new SecureRandom());
        KeyPair kp = kpg.generateKeyPair();

        byte[] pk = SubjectPublicKeyInfo.getInstance(kp.getPublic().getEncoded()).getPublicKeyData().getOctets();
        assertEquals(MayoParameters.mayo1.getCpkBytes(), pk.length);

        PrivateKeyInfo privInfo = PrivateKeyInfo.getInstance(kp.getPrivate().getEncoded());
        byte[] sk = ASN1OctetString.getInstance(privInfo.parsePrivateKey()).getOctets();
        assertEquals("PKCS#8 private key is not the seed alone", MayoParameters.mayo1.getCskBytes(), sk.length);

        String[] labels = { "one byte short", "one byte over", "the seed followed by the public key" };
        byte[][] refused = { Arrays.copyOfRange(sk, 0, sk.length - 1), Arrays.append(sk, (byte)0),
            Arrays.concatenate(sk, pk) };

        KeyFactory kFact = KeyFactory.getInstance("Mayo", "BCPQC");

        for (int i = 0; i != refused.length; i++)
        {
            byte[] enc = new PrivateKeyInfo(privInfo.getPrivateKeyAlgorithm(), new DEROctetString(refused[i]))
                .getEncoded();

            try
            {
                kFact.generatePrivate(new PKCS8EncodedKeySpec(enc));
                fail(labels[i] + ": read through KeyFactory");
            }
            catch (InvalidKeySpecException e)
            {
                assertEquals(labels[i], "'seed_sk' has invalid length", e.getCause().getMessage());
            }

            try
            {
                BouncyCastleProvider.getPrivateKey(PrivateKeyInfo.getInstance(enc));
                fail(labels[i] + ": read through the BC provider");
            }
            catch (IOException e)
            {
                assertEquals(labels[i], "'seed_sk' has invalid length", e.getCause().getMessage());
            }
        }

        // positive control: the encodings the refused ones were made from
        assertEquals(kp.getPrivate(), kFact.generatePrivate(new PKCS8EncodedKeySpec(privInfo.getEncoded())));
        assertEquals(kp.getPrivate(), BouncyCastleProvider.getPrivateKey(privInfo));
        assertEquals(kp.getPublic(), kFact.generatePublic(new X509EncodedKeySpec(kp.getPublic().getEncoded())));
    }

    /**
     * MAYO-1 and MAYO-2 seeds are both 24 bytes, so one seed is a private key of either set and the
     * parameter set is part of a key's identity: a PKCS#8 private key, which holds the seed alone, read
     * under the other set's identifier, or a key pair generated for the other set from the same entropy,
     * is a different key.
     */
    public void testKeyEqualityIncludesParameterSet()
        throws Exception
    {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("Mayo", "BCPQC");
        kpg.initialize(MayoParameterSpec.mayo1, new SecureRandom());
        KeyPair kp = kpg.generateKeyPair();

        PrivateKeyInfo privInfo = PrivateKeyInfo.getInstance(kp.getPrivate().getEncoded());
        byte[] sk = ASN1OctetString.getInstance(privInfo.parsePrivateKey()).getOctets();
        assertEquals(MayoParameters.mayo2.getCskBytes(), sk.length);

        KeyFactory kFact = KeyFactory.getInstance("Mayo", "BCPQC");

        PrivateKey otherSet = kFact.generatePrivate(new PKCS8EncodedKeySpec(
            new PrivateKeyInfo(new AlgorithmIdentifier(BCObjectIdentifiers.mayo_2_r3), new DEROctetString(sk))
                .getEncoded()));
        assertEquals("MAYO-2", otherSet.getAlgorithm());
        assertFalse("private keys of different sets equal", kp.getPrivate().equals(otherSet));
        assertFalse("private keys of different sets equal", otherSet.equals(kp.getPrivate()));

        // the same encoding under its own identifier is the key it came from
        PrivateKey sameSet = kFact.generatePrivate(new PKCS8EncodedKeySpec(privInfo.getEncoded()));
        assertEquals(kp.getPrivate(), sameSet);
        assertEquals(kp.getPrivate().hashCode(), sameSet.hashCode());

        kpg.initialize(MayoParameterSpec.mayo1, new FixedSecureRandom(sk));
        KeyPair kp1 = kpg.generateKeyPair();
        kpg.initialize(MayoParameterSpec.mayo2, new FixedSecureRandom(sk));
        KeyPair kp2 = kpg.generateKeyPair();

        // the same entropy for the same set gives the same key pair
        assertEquals(kp.getPrivate(), kp1.getPrivate());
        assertEquals(kp.getPublic(), kp1.getPublic());

        assertFalse("private keys of different sets equal", kp1.getPrivate().equals(kp2.getPrivate()));
        assertFalse("private keys of different sets equal", kp2.getPrivate().equals(kp1.getPrivate()));
        assertFalse("public keys of different sets equal", kp1.getPublic().equals(kp2.getPublic()));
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

