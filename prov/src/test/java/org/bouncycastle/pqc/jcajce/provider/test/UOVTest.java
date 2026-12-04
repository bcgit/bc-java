package org.bouncycastle.pqc.jcajce.provider.test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

import junit.framework.TestCase;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.pqc.jcajce.interfaces.UOVKey;
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider;
import org.bouncycastle.pqc.jcajce.spec.UOVParameterSpec;
import org.bouncycastle.util.Strings;

/**
 * JCA-level test for the UOV BCPQC provider wrapper. Covers all twelve
 * parameter sets (4 security levels × 3 encoding variants) via
 * Signature.getInstance / KeyPairGenerator.getInstance / KeyFactory.getInstance
 * against the BCPQC provider. testBcProviderKeyInfoConverter verifies the
 * BC↔BCPQC bridge (BouncyCastleProvider.loadPQCKeys()).
 */
public class UOVTest
    extends TestCase
{
    private static final UOVParameterSpec[] SPECS = new UOVParameterSpec[]{
        UOVParameterSpec.uov_Is,
        UOVParameterSpec.uov_Is_pkc,
        UOVParameterSpec.uov_Is_pkc_skc,
        UOVParameterSpec.uov_Ip,
        UOVParameterSpec.uov_Ip_pkc,
        UOVParameterSpec.uov_Ip_pkc_skc,
        UOVParameterSpec.uov_III,
        UOVParameterSpec.uov_III_pkc,
        UOVParameterSpec.uov_III_pkc_skc,
        UOVParameterSpec.uov_V,
        UOVParameterSpec.uov_V_pkc,
        UOVParameterSpec.uov_V_pkc_skc,
    };

    private final byte[] msg = Strings.toByteArray("Hello World!");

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

    public void testParameterSpecRoundTrip()
    {
        for (UOVParameterSpec spec : SPECS)
        {
            assertEquals(spec, UOVParameterSpec.fromName(spec.getName()));
            assertEquals(spec, UOVParameterSpec.fromName(spec.getName().toLowerCase()));
        }
    }

    public void testPrivateKeyRecovery()
        throws Exception
    {
        for (UOVParameterSpec spec : SPECS)
        {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("UOV", "BCPQC");
            kpg.initialize(spec, new SecureRandom());
            KeyPair kp = kpg.generateKeyPair();

            KeyFactory kFact = KeyFactory.getInstance("UOV", "BCPQC");
            UOVKey priv = (UOVKey)kFact.generatePrivate(
                new PKCS8EncodedKeySpec(kp.getPrivate().getEncoded()));
            assertEquals(spec.getName(), kp.getPrivate(), priv);
            assertEquals(spec.getName(), kp.getPrivate().hashCode(), priv.hashCode());
            assertEquals(spec.getName(), spec, priv.getParameterSpec());

            // Java serialization round-trip
            ByteArrayOutputStream bOut = new ByteArrayOutputStream();
            ObjectOutputStream oOut = new ObjectOutputStream(bOut);
            oOut.writeObject(priv);
            oOut.close();
            ObjectInputStream oIn = new ObjectInputStream(new ByteArrayInputStream(bOut.toByteArray()));
            UOVKey priv2 = (UOVKey)oIn.readObject();
            assertEquals(spec.getName(), priv, priv2);
            assertEquals(spec.getName(), priv.hashCode(), priv2.hashCode());
        }
    }

    public void testPublicKeyRecovery()
        throws Exception
    {
        for (UOVParameterSpec spec : SPECS)
        {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("UOV", "BCPQC");
            kpg.initialize(spec, new SecureRandom());
            KeyPair kp = kpg.generateKeyPair();

            KeyFactory kFact = KeyFactory.getInstance("UOV", "BCPQC");
            UOVKey pub = (UOVKey)kFact.generatePublic(
                new X509EncodedKeySpec(kp.getPublic().getEncoded()));
            assertEquals(spec.getName(), kp.getPublic(), pub);
            assertEquals(spec.getName(), kp.getPublic().hashCode(), pub.hashCode());

            ByteArrayOutputStream bOut = new ByteArrayOutputStream();
            ObjectOutputStream oOut = new ObjectOutputStream(bOut);
            oOut.writeObject(pub);
            oOut.close();
            ObjectInputStream oIn = new ObjectInputStream(new ByteArrayInputStream(bOut.toByteArray()));
            UOVKey pub2 = (UOVKey)oIn.readObject();
            assertEquals(spec.getName(), pub, pub2);
        }
    }

    public void testSignVerifyRoundTrip()
        throws Exception
    {
        for (UOVParameterSpec spec : SPECS)
        {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("UOV", "BCPQC");
            kpg.initialize(spec, new SecureRandom());
            KeyPair kp = kpg.generateKeyPair();

            // Sign with the generic "UOV" Signature alias.
            Signature sig = Signature.getInstance("UOV", "BCPQC");
            sig.initSign(kp.getPrivate(), new SecureRandom());
            sig.update(msg);
            byte[] s = sig.sign();

            Signature ver = Signature.getInstance("UOV", "BCPQC");
            ver.initVerify(kp.getPublic());
            ver.update(msg);
            assertTrue(spec.getName() + ": verify own sig", ver.verify(s));

            // Per-variant signature alias.
            Signature spec2 = Signature.getInstance(spec.getName(), "BCPQC");
            spec2.initVerify(kp.getPublic());
            spec2.update(msg);
            assertTrue(spec.getName() + ": verify via spec name", spec2.verify(s));
        }
    }

    public void testRestrictedSignature()
        throws Exception
    {
        doRestricted(UOVParameterSpec.uov_Ip, UOVParameterSpec.uov_V);
        doRestricted(UOVParameterSpec.uov_Ip_pkc, UOVParameterSpec.uov_Ip);
        doRestricted(UOVParameterSpec.uov_III_pkc_skc, UOVParameterSpec.uov_III_pkc);
    }

    private void doRestricted(UOVParameterSpec spec, UOVParameterSpec wrongSpec)
        throws Exception
    {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("UOV", "BCPQC");
        kpg.initialize(spec, new SecureRandom());
        KeyPair kp = kpg.generateKeyPair();

        Signature sig = Signature.getInstance(spec.getName(), "BCPQC");
        sig.initSign(kp.getPrivate(), new SecureRandom());
        sig.update(msg);
        byte[] s = sig.sign();

        Signature ver = Signature.getInstance(spec.getName(), "BCPQC");
        ver.initVerify(kp.getPublic());
        ver.update(msg);
        assertTrue(spec.getName() + ": correct-variant verify", ver.verify(s));

        KeyPairGenerator kpg2 = KeyPairGenerator.getInstance("UOV", "BCPQC");
        kpg2.initialize(wrongSpec, new SecureRandom());
        KeyPair wrong = kpg2.generateKeyPair();

        try
        {
            ver = Signature.getInstance(spec.getName(), "BCPQC");
            ver.initVerify(wrong.getPublic());
            fail(spec.getName() + ": expected InvalidKeyException for wrong variant");
        }
        catch (InvalidKeyException e)
        {
            assertEquals("signature configured for " + Strings.toUpperCase(spec.getName()), e.getMessage());
        }
    }

    public void testTamperedSignature()
        throws Exception
    {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("UOV", "BCPQC");
        kpg.initialize(UOVParameterSpec.uov_Ip, new SecureRandom());
        KeyPair kp = kpg.generateKeyPair();

        Signature sig = Signature.getInstance("UOV", "BCPQC");
        sig.initSign(kp.getPrivate(), new SecureRandom());
        sig.update(msg);
        byte[] s = sig.sign();
        s[0] ^= 0x01;

        Signature ver = Signature.getInstance("UOV", "BCPQC");
        ver.initVerify(kp.getPublic());
        ver.update(msg);
        assertFalse(ver.verify(s));
    }

    /**
     * initSign / initVerify start a new message even when they refuse the key, and leave the object unusable until
     * an init succeeds: java.security.Signature records an init only once it has succeeded, so update(), sign() and
     * verify() reach the SPI, which must refuse them rather than go on under the earlier key or message.
     */
    public void testRefusedInitDiscardsBufferedMessage()
        throws Exception
    {
        byte[] stale = Strings.toByteArray("stale");

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("UOV", "BCPQC");
        kpg.initialize(UOVParameterSpec.uov_Ip, new SecureRandom());
        KeyPair kp = kpg.generateKeyPair();

        KeyPairGenerator ecKpg = KeyPairGenerator.getInstance("EC", "BC");
        ecKpg.initialize(256, new SecureRandom());
        KeyPair ecKp = ecKpg.generateKeyPair();

        Signature signer = Signature.getInstance("UOV", "BCPQC");
        signer.initSign(kp.getPrivate(), new SecureRandom());
        signer.update(msg);
        byte[] s = signer.sign();

        Signature sig = Signature.getInstance("UOV", "BCPQC");
        Signature verifier = Signature.getInstance("UOV", "BCPQC");

        // an abandoned sign, then a refused initSign: the object refuses to go on, and a new init signs msg alone
        sig.initSign(kp.getPrivate(), new SecureRandom());
        sig.update(stale);
        try
        {
            sig.initSign(ecKp.getPrivate());
            fail("no exception");
        }
        catch (InvalidKeyException e)
        {
            // expected
        }
        assertUpdateRefused(sig);
        sig.initSign(kp.getPrivate(), new SecureRandom());
        sig.update(msg);
        byte[] s2 = sig.sign();

        verifier.initVerify(kp.getPublic());
        verifier.update(msg);
        assertTrue("refused initSign kept the earlier update", verifier.verify(s2));

        // an abandoned verify, then a refused initVerify
        sig.initVerify(kp.getPublic());
        sig.update(stale);
        try
        {
            sig.initVerify(ecKp.getPublic());
            fail("no exception");
        }
        catch (InvalidKeyException e)
        {
            // expected
        }
        assertUpdateRefused(sig);
        sig.initVerify(kp.getPublic());
        sig.update(msg);
        assertTrue("refused initVerify kept the earlier update", sig.verify(s));

        // an abandoned sign, then a refused initVerify
        sig.initSign(kp.getPrivate(), new SecureRandom());
        sig.update(stale);
        try
        {
            sig.initVerify(ecKp.getPublic());
            fail("no exception");
        }
        catch (InvalidKeyException e)
        {
            // expected
        }
        assertUpdateRefused(sig);
    }

    private void assertUpdateRefused(Signature sig)
    {
        try
        {
            sig.update(msg);
            fail("update() accepted after a refused init");
        }
        catch (SignatureException e)
        {
            // expected
        }
    }

    /**
     * initSign(key) takes its randomness from the default source, not from the SecureRandom an earlier
     * initSign(key, random) on the same object was given.
     */
    public void testInitSignWithoutRandomUsesDefaultSource()
        throws Exception
    {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("UOV", "BCPQC");

        kpg.initialize(UOVParameterSpec.uov_Ip, new SecureRandom());

        KeyPair kp = kpg.generateKeyPair();

        CountingSecureRandom random = new CountingSecureRandom();
        Signature signer = Signature.getInstance("UOV", "BCPQC");

        signer.initSign(kp.getPrivate(), random);
        signer.update(msg, 0, msg.length);
        signer.sign();

        assertTrue("initSign(key, random) did not draw from random", random.count > 0);

        int count = random.count;

        signer.initSign(kp.getPrivate());
        signer.update(msg, 0, msg.length);

        byte[] s = signer.sign();

        assertEquals("initSign(key) drew from the SecureRandom of an earlier init", count, random.count);

        Signature verifier = Signature.getInstance("UOV", "BCPQC");

        verifier.initVerify(kp.getPublic());
        verifier.update(msg, 0, msg.length);

        assertTrue(verifier.verify(s));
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

    /**
     * A public key that is not a UOV key is refused with an InvalidKeyException that keeps the
     * decoding failure as its cause.
     */
    public void testForeignPublicKeyKeepsCause()
        throws Exception
    {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC", "BC");
        kpg.initialize(256, new SecureRandom());
        PublicKey ecKey = kpg.generateKeyPair().getPublic();

        Signature sig = Signature.getInstance("UOV", "BCPQC");

        try
        {
            sig.initVerify(ecKey);
            fail("no exception");
        }
        catch (InvalidKeyException e)
        {
            assertTrue(e.getMessage(), e.getMessage().startsWith("unknown public key passed to UOV: "));
            assertNotNull("cause dropped", e.getCause());
        }
    }

    /**
     * The BC↔BCPQC bridge regression test (skill step 11 / pitfall 1).
     * For every parameter set, generate a keypair via BCPQC, then decode both
     * key encodings through BouncyCastleProvider — exercising the
     * AsymmetricKeyInfoConverter entries registered in
     * BouncyCastleProvider.loadPQCKeys(). If this fails but the other tests
     * pass, the loadPQCKeys() wiring was missed.
     */
    public void testBcProviderKeyInfoConverter()
        throws Exception
    {
        BouncyCastleProvider bc = new BouncyCastleProvider();
        for (UOVParameterSpec spec : SPECS)
        {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("UOV", "BCPQC");
            kpg.initialize(spec, new SecureRandom());
            KeyPair kp = kpg.generateKeyPair();

            PublicKey pub = bc.getPublicKey(SubjectPublicKeyInfo.getInstance(kp.getPublic().getEncoded()));
            assertNotNull(spec.getName() + ": BC failed to decode SubjectPublicKeyInfo", pub);
            assertTrue(spec.getName() + ": decoded pub not UOVKey", pub instanceof UOVKey);
            assertEquals(spec.getName(), spec, ((UOVKey)pub).getParameterSpec());
            assertEquals(spec.getName(), kp.getPublic(), pub);

            PrivateKey priv = bc.getPrivateKey(PrivateKeyInfo.getInstance(kp.getPrivate().getEncoded()));
            assertNotNull(spec.getName() + ": BC failed to decode PrivateKeyInfo", priv);
            assertTrue(spec.getName() + ": decoded priv not UOVKey", priv instanceof UOVKey);
            assertEquals(spec.getName(), spec, ((UOVKey)priv).getParameterSpec());
            assertEquals(spec.getName(), kp.getPrivate(), priv);
        }
    }
}
