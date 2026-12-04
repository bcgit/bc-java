package org.bouncycastle.pqc.jcajce.provider.test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

import junit.framework.TestCase;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.bc.BCObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.pqc.crypto.sqisign.SQIsignKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.sqisign.SQIsignKeyPairGenerator;
import org.bouncycastle.pqc.crypto.sqisign.SQIsignParameters;
import org.bouncycastle.pqc.crypto.sqisign.SQIsignPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.sqisign.SQIsignPublicKeyParameters;
import org.bouncycastle.pqc.crypto.util.PrivateKeyInfoFactory;
import org.bouncycastle.pqc.crypto.util.SubjectPublicKeyInfoFactory;
import org.bouncycastle.pqc.jcajce.interfaces.SQIsignKey;
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider;
import org.bouncycastle.pqc.jcajce.provider.sqisign.BCSQIsignPrivateKey;
import org.bouncycastle.pqc.jcajce.provider.sqisign.BCSQIsignPublicKey;
import org.bouncycastle.pqc.jcajce.spec.SQIsignParameterSpec;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Strings;

/**
 * Provider-side wiring tests for SQIsign. These cover the BCPQC ↔ BC
 * plumbing — parameter-set spec lookup, key-encoding round trip, the
 * {@link BouncyCastleProvider} key-info-converter bridge, algorithm
 * registration and the SignatureSpi parameter-set check — using synthetic raw
 * key bytes so they stay fast and independent of the (comparatively expensive)
 * isogeny engine. {@link #testSQIsignSign()} additionally drives a real
 * keygen + sign + verify cycle through the JCE API to confirm the
 * {@code Signature.getInstance(...) → SQIsignSigner →} engine path is wired
 * end to end; it exercises the level-1 parameter set (the fastest) since the
 * per-level wiring is otherwise identical and already covered for all three
 * levels by the synthetic-byte tests. The reference known-answer vectors,
 * {@code bc-test-data/pqc/crypto/sqisign/kat/sqisign_p324_3.rsp},
 * {@code sqisign_p500_27.rsp} and {@code sqisign_p664_17.rsp}, are run by the
 * lightweight {@code org.bouncycastle.pqc.crypto.test.SQIsignTest}.
 */
public class SQIsignTest
    extends TestCase
{
    public static void main(String[] args)
        throws Exception
    {
        SQIsignTest test = new SQIsignTest();
        test.setUp();
        test.testParameterSpecLookup();
        test.testAlgorithmsRegistered();
        test.testKeyFactoryRoundTrip();
        test.testBcProviderKeyInfoConverter();
        test.testV2OidKeysRefused();
        test.testSignatureWrongParameterSet();
        test.testSQIsignSign();
        test.testReinitDiscardsBufferedMessage();
        test.testInitSignWithoutRandomUsesDefaultSource();
        test.testRefusedInitLeavesSignatureUninitialised();
        test.testForeignProviderKeys();
        test.testGetParameterUnsupported();
        test.testMalformedSignatureVerifiesFalse();
        test.testMalformedPrivateKeySign();
    }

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

    public void testParameterSpecLookup()
    {
        assertSame(SQIsignParameterSpec.sqisign_lvl1, SQIsignParameterSpec.fromName("sqisign_lvl1"));
        assertSame(SQIsignParameterSpec.sqisign_lvl1, SQIsignParameterSpec.fromName("SQIsign_lvl1"));
        assertSame(SQIsignParameterSpec.sqisign_lvl3, SQIsignParameterSpec.fromName("sqisign_lvl3"));
        assertSame(SQIsignParameterSpec.sqisign_lvl5, SQIsignParameterSpec.fromName("sqisign_lvl5"));
        assertNull(SQIsignParameterSpec.fromName("not-a-sqisign-set"));

        assertEquals("sqisign_lvl1", SQIsignParameterSpec.sqisign_lvl1.getName());
        assertEquals("sqisign_lvl3", SQIsignParameterSpec.sqisign_lvl3.getName());
        assertEquals("sqisign_lvl5", SQIsignParameterSpec.sqisign_lvl5.getName());
    }

    public void testAlgorithmsRegistered()
        throws NoSuchAlgorithmException, NoSuchProviderException
    {
        KeyFactory.getInstance("SQIsign", "BCPQC");
        KeyFactory.getInstance("sqisign_lvl1", "BCPQC");
        KeyFactory.getInstance("sqisign_lvl3", "BCPQC");
        KeyFactory.getInstance("sqisign_lvl5", "BCPQC");

        KeyFactory.getInstance(BCObjectIdentifiers.sqisign_lvl1_r3.getId(), "BCPQC");

        KeyPairGenerator.getInstance("SQIsign", "BCPQC");
        KeyPairGenerator.getInstance("sqisign_lvl1", "BCPQC");

        Signature.getInstance("SQIsign", "BCPQC");
        Signature.getInstance("sqisign_lvl1", "BCPQC");
        Signature.getInstance("sqisign_lvl3", "BCPQC");
        Signature.getInstance("sqisign_lvl5", "BCPQC");
    }

    public void testUnnamedKeyPairGenDefault()
        throws Exception
    {
        KeyPair kp = KeyPairGenerator.getInstance("SQIsign", "BCPQC").generateKeyPair();

        assertEquals(SQIsignParameterSpec.sqisign_lvl1.getName(),
            ((SQIsignKey)kp.getPublic()).getParameterSpec().getName());
    }

    public void testKeyFactoryRoundTrip()
        throws Exception
    {
        doKeyFactoryRoundTrip(SQIsignParameters.sqisign_lvl1, SQIsignParameterSpec.sqisign_lvl1);
        doKeyFactoryRoundTrip(SQIsignParameters.sqisign_lvl3, SQIsignParameterSpec.sqisign_lvl3);
        doKeyFactoryRoundTrip(SQIsignParameters.sqisign_lvl5, SQIsignParameterSpec.sqisign_lvl5);
    }

    private void doKeyFactoryRoundTrip(SQIsignParameters params, SQIsignParameterSpec spec)
        throws Exception
    {
        byte[] pkBytes = patternedBytes(params.getPublicKeyLength(), 0x11);
        byte[] skBytes = patternedBytes(params.getPrivateKeyLength(), 0x22);

        BCSQIsignPublicKey pubKey = new BCSQIsignPublicKey(new SQIsignPublicKeyParameters(params, pkBytes));
        BCSQIsignPrivateKey privKey = new BCSQIsignPrivateKey(new SQIsignPrivateKeyParameters(params, skBytes));

        assertEquals(spec.getName(), pubKey.getAlgorithm());
        assertEquals(spec.getName(), privKey.getAlgorithm());
        assertEquals(spec.getName(), pubKey.getParameterSpec().getName());
        assertEquals(spec.getName(), privKey.getParameterSpec().getName());

        KeyFactory kf = KeyFactory.getInstance("SQIsign", "BCPQC");

        SQIsignKey decodedPub = (SQIsignKey)kf.generatePublic(new X509EncodedKeySpec(pubKey.getEncoded()));
        SQIsignKey decodedPriv = (SQIsignKey)kf.generatePrivate(new PKCS8EncodedKeySpec(privKey.getEncoded()));

        assertEquals(pubKey, decodedPub);
        assertEquals(privKey, decodedPriv);
        assertEquals(spec.getName(), decodedPub.getParameterSpec().getName());
        assertEquals(spec.getName(), decodedPriv.getParameterSpec().getName());

        ByteArrayOutputStream bOut = new ByteArrayOutputStream();
        ObjectOutputStream oOut = new ObjectOutputStream(bOut);
        oOut.writeObject(pubKey);
        oOut.writeObject(privKey);
        oOut.close();

        ObjectInputStream oIn = new ObjectInputStream(new ByteArrayInputStream(bOut.toByteArray()));
        SQIsignKey reReadPub = (SQIsignKey)oIn.readObject();
        SQIsignKey reReadPriv = (SQIsignKey)oIn.readObject();
        assertEquals(pubKey, reReadPub);
        assertEquals(privKey, reReadPriv);
    }

    /**
     * Verify the BC ↔ BCPQC bridge: BouncyCastleProvider.getPublicKey /
     * getPrivateKey must recognise SQIsign OIDs and produce SQIsignKey
     * instances equal to the originals. If this fails but
     * {@link #testKeyFactoryRoundTrip()} passes, the loadPQCKeys() entries
     * for SQIsign were forgotten.
     */
    public void testBcProviderKeyInfoConverter()
        throws Exception
    {
        doBcKeyInfoRoundTrip(SQIsignParameters.sqisign_lvl1, SQIsignParameterSpec.sqisign_lvl1);
        doBcKeyInfoRoundTrip(SQIsignParameters.sqisign_lvl3, SQIsignParameterSpec.sqisign_lvl3);
        doBcKeyInfoRoundTrip(SQIsignParameters.sqisign_lvl5, SQIsignParameterSpec.sqisign_lvl5);
    }

    private void doBcKeyInfoRoundTrip(SQIsignParameters params, SQIsignParameterSpec spec)
        throws IOException
    {
        byte[] pkBytes = patternedBytes(params.getPublicKeyLength(), 0x33);
        byte[] skBytes = patternedBytes(params.getPrivateKeyLength(), 0x44);

        SQIsignPublicKeyParameters pubParams = new SQIsignPublicKeyParameters(params, pkBytes);
        SQIsignPrivateKeyParameters privParams = new SQIsignPrivateKeyParameters(params, skBytes);

        SubjectPublicKeyInfo pubInfo = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(pubParams);
        PrivateKeyInfo privInfo = PrivateKeyInfoFactory.createPrivateKeyInfo(privParams);

        PublicKey decPub = BouncyCastleProvider.getPublicKey(pubInfo);
        PrivateKey decPriv = BouncyCastleProvider.getPrivateKey(privInfo);

        assertNotNull(spec.getName() + ": BC provider returned null for SubjectPublicKeyInfo", decPub);
        assertNotNull(spec.getName() + ": BC provider returned null for PrivateKeyInfo", decPriv);

        assertTrue(spec.getName() + ": decoded public key is not an SQIsignKey", decPub instanceof SQIsignKey);
        assertTrue(spec.getName() + ": decoded private key is not an SQIsignKey", decPriv instanceof SQIsignKey);

        assertEquals(spec.getName() + ": public key parameter spec mismatch",
            spec.getName(), ((SQIsignKey)decPub).getParameterSpec().getName());
        assertEquals(spec.getName() + ": private key parameter spec mismatch",
            spec.getName(), ((SQIsignKey)decPriv).getParameterSpec().getName());

        assertEquals(spec.getName() + ": public key equality",
            new BCSQIsignPublicKey(pubParams), decPub);
        assertEquals(spec.getName() + ": private key equality",
            new BCSQIsignPrivateKey(privParams), decPriv);
    }

    /**
     * Bouncy Castle 1.85 to 1.87 implemented SQIsign v2 under the bare leaves 1 to 3 of the sqisign arc, whose
     * round-2 identifiers append .2 to the same leaves. Version 3 replaced it, so a key under either must not be read
     * as the v3 key of the same name on any provider path: the BC and BCPQC key-info converters return null, the
     * SQIsign KeyFactory refuses the encoding, and neither OID names a KeyFactory or Signature service. The same key
     * under its round-3 OID is read on every one of those paths, so the refusals are for the OID alone.
     */
    public void testV2OidKeysRefused()
        throws Exception
    {
        SQIsignParameters[] params = new SQIsignParameters[]{ SQIsignParameters.sqisign_lvl1,
            SQIsignParameters.sqisign_lvl3, SQIsignParameters.sqisign_lvl5 };

        for (int i = 0; i != params.length; i++)
        {
            SubjectPublicKeyInfo pubInfo = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(
                new SQIsignPublicKeyParameters(params[i], patternedBytes(params[i].getPublicKeyLength(), 0x55)));
            PrivateKeyInfo privInfo = PrivateKeyInfoFactory.createPrivateKeyInfo(
                new SQIsignPrivateKeyParameters(params[i], patternedBytes(params[i].getPrivateKeyLength(), 0x66)));
            ASN1ObjectIdentifier current = pubInfo.getAlgorithm().getAlgorithm();
            String id = current.getId();
            ASN1ObjectIdentifier bare = new ASN1ObjectIdentifier(id.substring(0, id.lastIndexOf('.')));
            assertEquals("test premise: the round-3 OID appends .3 to the leaf", bare.branch("3"), current);

            assertKeyOidRead(pubInfo, privInfo, current);
            assertKeyOidRefused(pubInfo, privInfo, bare);
            assertKeyOidRefused(pubInfo, privInfo, bare.branch("2"));
        }
    }

    private static void assertKeyOidRead(SubjectPublicKeyInfo pubInfo, PrivateKeyInfo privInfo,
        ASN1ObjectIdentifier oid)
        throws Exception
    {
        byte[] pubEnc = withAlgorithm(pubInfo, 0, oid);
        byte[] privEnc = withAlgorithm(privInfo, 1, oid);

        assertNotNull(oid + ": BC", BouncyCastleProvider.getPublicKey(SubjectPublicKeyInfo.getInstance(pubEnc)));
        assertNotNull(oid + ": BC", BouncyCastleProvider.getPrivateKey(PrivateKeyInfo.getInstance(privEnc)));
        assertNotNull(oid + ": BCPQC",
            BouncyCastlePQCProvider.getPublicKey(SubjectPublicKeyInfo.getInstance(pubEnc)));
        assertNotNull(oid + ": BCPQC",
            BouncyCastlePQCProvider.getPrivateKey(PrivateKeyInfo.getInstance(privEnc)));

        KeyFactory keyFactory = KeyFactory.getInstance("SQIsign", "BCPQC");
        keyFactory.generatePublic(new X509EncodedKeySpec(pubEnc));
        keyFactory.generatePrivate(new PKCS8EncodedKeySpec(privEnc));

        KeyFactory.getInstance(oid.getId(), "BCPQC");
        KeyFactory.getInstance("OID." + oid.getId(), "BCPQC");
        Signature.getInstance(oid.getId(), "BCPQC");
        Signature.getInstance("OID." + oid.getId(), "BCPQC");
    }

    private static void assertKeyOidRefused(SubjectPublicKeyInfo pubInfo, PrivateKeyInfo privInfo,
        ASN1ObjectIdentifier oid)
        throws Exception
    {
        byte[] pubEnc = withAlgorithm(pubInfo, 0, oid);
        byte[] privEnc = withAlgorithm(privInfo, 1, oid);

        assertNull(oid + ": BC", BouncyCastleProvider.getPublicKey(SubjectPublicKeyInfo.getInstance(pubEnc)));
        assertNull(oid + ": BC", BouncyCastleProvider.getPrivateKey(PrivateKeyInfo.getInstance(privEnc)));
        assertNull(oid + ": BCPQC", BouncyCastlePQCProvider.getPublicKey(SubjectPublicKeyInfo.getInstance(pubEnc)));
        assertNull(oid + ": BCPQC", BouncyCastlePQCProvider.getPrivateKey(PrivateKeyInfo.getInstance(privEnc)));

        KeyFactory keyFactory = KeyFactory.getInstance("SQIsign", "BCPQC");
        try
        {
            keyFactory.generatePublic(new X509EncodedKeySpec(pubEnc));
            fail(oid + ": public key read");
        }
        catch (InvalidKeySpecException e)
        {
            assertEquals("incorrect algorithm OID for key: " + oid, e.getMessage());
        }
        try
        {
            keyFactory.generatePrivate(new PKCS8EncodedKeySpec(privEnc));
            fail(oid + ": private key read");
        }
        catch (InvalidKeySpecException e)
        {
            assertEquals("incorrect algorithm OID for key: " + oid, e.getMessage());
        }

        String[] names = new String[]{ oid.getId(), "OID." + oid.getId() };
        for (int i = 0; i != names.length; i++)
        {
            try
            {
                KeyFactory.getInstance(names[i], "BCPQC");
                fail(names[i] + ": names a KeyFactory");
            }
            catch (NoSuchAlgorithmException e)
            {
                // expected
            }
            try
            {
                Signature.getInstance(names[i], "BCPQC");
                fail(names[i] + ": names a Signature");
            }
            catch (NoSuchAlgorithmException e)
            {
                // expected
            }
        }
    }

    /** The encoding of keyInfo with the AlgorithmIdentifier at algIndex replaced by one of algOid. */
    private static byte[] withAlgorithm(ASN1Encodable keyInfo, int algIndex, ASN1ObjectIdentifier algOid)
        throws IOException
    {
        ASN1Sequence seq = ASN1Sequence.getInstance(keyInfo);
        ASN1EncodableVector v = new ASN1EncodableVector();
        for (int i = 0; i != seq.size(); i++)
        {
            v.add(i == algIndex ? new AlgorithmIdentifier(algOid) : seq.getObjectAt(i));
        }
        return new DERSequence(v).getEncoded();
    }

    /**
     * Confirm the SignatureSpi enforces the same parameter set on the key and
     * the algorithm name: initVerify with a key from a different parameter set
     * must throw the canonical "signature configured for ..." message.
     */
    public void testSignatureWrongParameterSet()
        throws Exception
    {
        byte[] pkBytes = patternedBytes(SQIsignParameters.sqisign_lvl1.getPublicKeyLength(), 0x55);
        BCSQIsignPublicKey lvl1Pub = new BCSQIsignPublicKey(
            new SQIsignPublicKeyParameters(SQIsignParameters.sqisign_lvl1, pkBytes));

        Signature lvl3Sig = Signature.getInstance("sqisign_lvl3", "BCPQC");

        try
        {
            lvl3Sig.initVerify(lvl1Pub);
            fail("initVerify accepted a key for a different parameter set");
        }
        catch (java.security.InvalidKeyException e)
        {
            assertEquals("signature configured for sqisign_lvl3", e.getMessage());
        }
    }

    /**
     * Drive a real keygen + sign + verify cycle through the JCE API, proving
     * the engine is reachable end to end via both the parameter-set-specific
     * ({@code "sqisign_lvl1"}) and the generic ({@code "SQIsign"}) Signature
     * forms, and that a tampered message is rejected. Level 1 only — the
     * per-level SignatureSpi / KeyPairGeneratorSpi wiring is identical and the
     * higher levels are materially slower; their plumbing is covered by the
     * synthetic-byte tests above.
     */
    public void testSQIsignSign()
        throws Exception
    {
        byte[] msg = Strings.toByteArray("the cat sat on the SQIsign mat");

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("sqisign_lvl1", "BCPQC");
        kpg.initialize(SQIsignParameterSpec.sqisign_lvl1, new SecureRandom());
        KeyPair kp = kpg.generateKeyPair();

        assertTrue(kp.getPublic() instanceof SQIsignKey);
        assertTrue(kp.getPrivate() instanceof SQIsignKey);
        assertEquals("sqisign_lvl1", kp.getPublic().getAlgorithm());
        assertEquals("sqisign_lvl1", kp.getPrivate().getAlgorithm());

        // parameter-set-specific Signature form
        byte[] sig = doSign("sqisign_lvl1", kp.getPrivate(), msg);
        assertTrue("parameter-set Signature verify failed",
            doVerify("sqisign_lvl1", kp.getPublic(), msg, sig));

        // generic "SQIsign" Signature form (parameter set carried by the key)
        byte[] sig2 = doSign("SQIsign", kp.getPrivate(), msg);
        assertTrue("generic Signature verify failed",
            doVerify("SQIsign", kp.getPublic(), msg, sig2));

        // a tampered message must not verify
        byte[] tampered = Arrays.clone(msg);
        tampered[0] ^= 0x01;
        assertFalse("tampered message verified",
            doVerify("sqisign_lvl1", kp.getPublic(), tampered, sig));
    }

    /**
     * initSign / initVerify start a new message: bytes passed to update() before a re-initialisation,
     * or before switching between signing and verifying, must not reach the next signature.
     */
    public void testReinitDiscardsBufferedMessage()
        throws Exception
    {
        byte[] msg = Strings.toByteArray("the cat sat on the SQIsign mat");
        byte[] stale = Strings.toByteArray("stale");

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("SQIsign", "BCPQC");
        kpg.initialize(SQIsignParameterSpec.sqisign_lvl1, new SecureRandom());
        KeyPair kp = kpg.generateKeyPair();

        Signature signer = Signature.getInstance("SQIsign", "BCPQC");
        signer.initSign(kp.getPrivate(), new SecureRandom());
        signer.update(msg);
        byte[] s = signer.sign();

        // an abandoned sign, then a sign of msg: the result is a signature on msg alone
        Signature sig = Signature.getInstance("SQIsign", "BCPQC");
        sig.initSign(kp.getPrivate(), new SecureRandom());
        sig.update(stale);
        sig.initSign(kp.getPrivate(), new SecureRandom());
        sig.update(msg);
        byte[] s2 = sig.sign();

        Signature verifier = Signature.getInstance("SQIsign", "BCPQC");
        verifier.initVerify(kp.getPublic());
        verifier.update(msg);
        assertTrue("re-initSign kept the earlier update", verifier.verify(s2));

        // an abandoned verify, then a verify of msg
        sig.initVerify(kp.getPublic());
        sig.update(stale);
        sig.initVerify(kp.getPublic());
        sig.update(msg);
        assertTrue("re-initVerify kept the earlier update", sig.verify(s));

        // an abandoned sign, then a verify of msg on the same object
        sig.initSign(kp.getPrivate(), new SecureRandom());
        sig.update(stale);
        sig.initVerify(kp.getPublic());
        sig.update(msg);
        assertTrue("initVerify after initSign kept the earlier update", sig.verify(s));
    }

    /**
     * initSign(key) takes its randomness from the default source, not from the SecureRandom an earlier
     * initSign(key, random) on the same object was given.
     */
    public void testInitSignWithoutRandomUsesDefaultSource()
        throws Exception
    {
        byte[] msg = Strings.toByteArray("the cat sat on the SQIsign mat");

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("SQIsign", "BCPQC");
        kpg.initialize(SQIsignParameterSpec.sqisign_lvl1, new SecureRandom());
        KeyPair kp = kpg.generateKeyPair();

        CountingSecureRandom random = new CountingSecureRandom();
        Signature signer = Signature.getInstance("SQIsign", "BCPQC");
        signer.initSign(kp.getPrivate(), random);
        signer.update(msg);
        signer.sign();
        assertTrue("initSign(key, random) did not draw from random", random.count > 0);

        int count = random.count;
        signer.initSign(kp.getPrivate());
        signer.update(msg);
        byte[] s = signer.sign();
        assertEquals("initSign(key) drew from the SecureRandom of an earlier init", count, random.count);
        assertTrue(doVerify("SQIsign", kp.getPublic(), msg, s));
    }

    /**
     * java.security.Signature records an init only once it has succeeded, so after a refused one it goes on passing
     * update(), sign() and verify() to the SPI. They must then refuse, not sign or verify under the key of the init
     * before.
     */
    public void testRefusedInitLeavesSignatureUninitialised()
        throws Exception
    {
        byte[] msg = Strings.toByteArray("the cat sat on the SQIsign mat");
        byte[] stale = Strings.toByteArray("stale");

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("sqisign_lvl1", "BCPQC");
        kpg.initialize(SQIsignParameterSpec.sqisign_lvl1, new SecureRandom());
        KeyPair kp = kpg.generateKeyPair();
        byte[] s = doSign("sqisign_lvl1", kp.getPrivate(), msg);

        // keys of another parameter set, which a sqisign_lvl1 Signature refuses
        SQIsignParameters lvl3 = SQIsignParameters.sqisign_lvl3;
        PrivateKey lvl3Priv = new BCSQIsignPrivateKey(
            new SQIsignPrivateKeyParameters(lvl3, patternedBytes(lvl3.getPrivateKeyLength(), 0x33)));
        PublicKey lvl3Pub = new BCSQIsignPublicKey(
            new SQIsignPublicKeyParameters(lvl3, patternedBytes(lvl3.getPublicKeyLength(), 0x55)));

        Signature sig = Signature.getInstance("sqisign_lvl1", "BCPQC");

        // a refused initSign while signing
        sig.initSign(kp.getPrivate(), new SecureRandom());
        sig.update(stale);
        try
        {
            sig.initSign(lvl3Priv);
            fail("initSign accepted a key for a different parameter set");
        }
        catch (InvalidKeyException e)
        {
            assertEquals("signature configured for sqisign_lvl1", e.getMessage());
        }
        assertUninitialised(sig, true, s);

        // a refused initVerify while verifying
        sig.initVerify(kp.getPublic());
        sig.update(msg);
        try
        {
            sig.initVerify(lvl3Pub);
            fail("initVerify accepted a key for a different parameter set");
        }
        catch (InvalidKeyException e)
        {
            assertEquals("signature configured for sqisign_lvl1", e.getMessage());
        }
        assertUninitialised(sig, false, s);

        // a refused initSign while verifying: verify() must not check s under the earlier public key
        sig.initVerify(kp.getPublic());
        sig.update(msg);
        try
        {
            sig.initSign(lvl3Priv);
            fail("initSign accepted a key for a different parameter set");
        }
        catch (InvalidKeyException e)
        {
            assertEquals("signature configured for sqisign_lvl1", e.getMessage());
        }
        assertUninitialised(sig, false, s);

        // an init that succeeds makes the object usable again, over the message given after it alone
        sig.initSign(kp.getPrivate(), new SecureRandom());
        sig.update(msg);
        byte[] s2 = sig.sign();
        sig.initVerify(kp.getPublic());
        sig.update(msg);
        assertTrue("signature after a successful re-init did not verify", sig.verify(s2));
    }

    /**
     * A key from another provider, known only by its standard encoding, is converted by the Signature services: a
     * private key from its PKCS#8 encoding, as a public key from its X.509 one. A key of another parameter set is
     * still refused once converted, and one that cannot be exported is refused, leaving the object uninitialised.
     */
    public void testForeignProviderKeys()
        throws Exception
    {
        byte[] msg = Strings.toByteArray("the cat sat on the SQIsign mat");

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("sqisign_lvl1", "BCPQC");
        kpg.initialize(SQIsignParameterSpec.sqisign_lvl1, new SecureRandom());
        KeyPair kp = kpg.generateKeyPair();
        PrivateKey foreignPriv = new ForeignPrivateKey("SQIsign", kp.getPrivate().getEncoded());
        PublicKey foreignPub = new ForeignPublicKey("SQIsign", kp.getPublic().getEncoded());

        String[] algs = new String[]{ "SQIsign", "sqisign_lvl1" };
        for (int i = 0; i != algs.length; i++)
        {
            byte[] s = doSign(algs[i], foreignPriv, msg);
            assertTrue(algs[i] + ": signature from a converted private key did not verify",
                doVerify(algs[i], kp.getPublic(), msg, s));
            assertTrue(algs[i] + ": signature did not verify under a converted public key",
                doVerify(algs[i], foreignPub, msg, s));
        }

        // a key of another parameter set is still refused once converted
        try
        {
            Signature.getInstance("sqisign_lvl3", "BCPQC").initSign(foreignPriv);
            fail("initSign accepted a converted key for a different parameter set");
        }
        catch (InvalidKeyException e)
        {
            assertEquals("signature configured for sqisign_lvl3", e.getMessage());
        }

        // a key that cannot be exported, such as one held in a token, is refused as before
        Signature sig = Signature.getInstance("SQIsign", "BCPQC");
        sig.initSign(foreignPriv, new SecureRandom());
        sig.update(msg);
        try
        {
            sig.initSign(new ForeignPrivateKey("SQIsign", null));
            fail("initSign accepted a private key without an encoding");
        }
        catch (InvalidKeyException e)
        {
            assertEquals("unknown private key passed to SQIsign", e.getMessage());
        }
        assertUninitialised(sig, true, null);
    }

    /**
     * Signature.getParameter(String) is not supported, and the exception names the method that refuses it.
     */
    public void testGetParameterUnsupported()
        throws Exception
    {
        Signature sig = Signature.getInstance("SQIsign", "BCPQC");
        try
        {
            sig.getParameter("any");
            fail("getParameter(String) supported");
        }
        catch (UnsupportedOperationException e)
        {
            assertEquals("engineGetParameter unsupported", e.getMessage());
        }
    }

    /**
     * Signature.verify() reports a signature that does not decode by returning false, never with an unchecked
     * exception: empty, 3 bytes, all zero, and one byte too long or too short.
     */
    public void testMalformedSignatureVerifiesFalse()
        throws Exception
    {
        byte[] msg = Strings.toByteArray("the cat sat on the SQIsign mat");

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("sqisign_lvl1", "BCPQC");
        kpg.initialize(SQIsignParameterSpec.sqisign_lvl1, new SecureRandom());
        KeyPair kp = kpg.generateKeyPair();
        byte[] s = doSign("sqisign_lvl1", kp.getPrivate(), msg);

        byte[][] malformed = new byte[][]{
            new byte[0],
            new byte[3],
            new byte[s.length],
            Arrays.concatenate(s, new byte[1]),
            Arrays.copyOfRange(s, 0, s.length - 1)
        };
        String[] names = new String[]{ "empty", "3 bytes", "all zero", "signature + 1", "signature - 1" };

        Signature verifier = Signature.getInstance("sqisign_lvl1", "BCPQC");
        verifier.initVerify(kp.getPublic());
        for (int i = 0; i < malformed.length; i++)
        {
            verifier.update(msg);
            assertFalse(names[i] + " signature verified", verifier.verify(malformed[i]));
        }

        // and the object is still usable for the real one
        verifier.update(msg);
        assertTrue("signature did not verify after the malformed ones", verifier.verify(s));
    }

    private static void assertUninitialised(Signature sig, boolean signing, byte[] signature)
    {
        try
        {
            sig.update((byte)0);
            fail("update(byte) accepted after a refused init");
        }
        catch (SignatureException e)
        {
            assertEquals("SQIsign signature not initialised", e.getMessage());
        }
        try
        {
            sig.update(new byte[4], 0, 4);
            fail("update(byte[], int, int) accepted after a refused init");
        }
        catch (SignatureException e)
        {
            assertEquals("SQIsign signature not initialised", e.getMessage());
        }
        try
        {
            if (signing)
            {
                sig.sign();
                fail("sign() accepted after a refused init");
            }
            else
            {
                sig.verify(signature);
                fail("verify() accepted after a refused init");
            }
        }
        catch (SignatureException e)
        {
            assertEquals("SQIsign signature not initialised", e.getMessage());
        }
    }

    /**
     * A private key whose secret part did not come from key generation (here zero after the public key) makes signing
     * fail. Through the provider that failure must surface as a SignatureException that names and carries its cause,
     * and within a minute: signing runs in a thread of its own, so a signer that never gives up fails the test rather
     * than hanging it.
     */
    public void testMalformedPrivateKeySign()
        throws Exception
    {
        SQIsignParameters params = SQIsignParameters.sqisign_lvl1;
        SQIsignKeyPairGenerator kpg = new SQIsignKeyPairGenerator();
        kpg.init(new SQIsignKeyGenerationParameters(new SecureRandom(), params));
        byte[] skBytes = ((SQIsignPrivateKeyParameters)kpg.generateKeyPair().getPrivate()).getEncoded();
        Arrays.fill(skBytes, params.getPublicKeyLength(), skBytes.length, (byte)0);
        PrivateKey privKey = new BCSQIsignPrivateKey(new SQIsignPrivateKeyParameters(params, skBytes));

        final Signature signer = Signature.getInstance("SQIsign", "BCPQC");
        signer.initSign(privKey, new SecureRandom());
        signer.update(Strings.toByteArray("the cat sat on the SQIsign mat"));
        Throwable thrown = runInTime("signing with a malformed private key", new Task()
        {
            public void run()
                throws Exception
            {
                signer.sign();
            }
        });
        assertNotNull("signed with a malformed private key", thrown);
        assertTrue("unexpected " + thrown, thrown instanceof SignatureException);
        assertNotNull("SignatureException without its cause", thrown.getCause());
        assertEquals(thrown.getCause().toString(), thrown.getMessage());
    }

    private interface Task
    {
        void run()
            throws Exception;
    }

    /** Runs task in a thread of its own and returns what it threw, or null; fails if it takes more than a minute. */
    private static Throwable runInTime(String what, final Task task)
        throws InterruptedException
    {
        final Throwable[] thrown = new Throwable[1];
        Thread thread = new Thread()
        {
            public void run()
            {
                try
                {
                    task.run();
                }
                catch (Throwable e)
                {
                    thrown[0] = e;
                }
            }
        };
        thread.setDaemon(true);
        thread.start();
        thread.join(60000);
        assertFalse(what + ": still running after a minute", thread.isAlive());
        return thrown[0];
    }

    private static byte[] doSign(String alg, PrivateKey key, byte[] msg)
        throws Exception
    {
        Signature s = Signature.getInstance(alg, "BCPQC");
        s.initSign(key);
        s.update(msg);
        return s.sign();
    }

    private static boolean doVerify(String alg, PublicKey key, byte[] msg, byte[] sig)
        throws Exception
    {
        Signature s = Signature.getInstance(alg, "BCPQC");
        s.initVerify(key);
        s.update(msg);
        return s.verify(sig);
    }

    /**
     * A public key as another provider might present it: only the algorithm family name, X.509 encoding.
     */
    private static class ForeignPublicKey
        implements PublicKey
    {
        private final String algorithm;
        private final byte[] encoding;

        ForeignPublicKey(String algorithm, byte[] encoding)
        {
            this.algorithm = algorithm;
            this.encoding = encoding;
        }

        public String getAlgorithm()
        {
            return algorithm;
        }

        public String getFormat()
        {
            return "X.509";
        }

        public byte[] getEncoded()
        {
            return Arrays.clone(encoding);
        }
    }

    /**
     * A private key as another provider might present it: only the algorithm family name, PKCS#8 encoding.
     */
    private static class ForeignPrivateKey
        implements PrivateKey
    {
        private final String algorithm;
        private final byte[] encoding;

        ForeignPrivateKey(String algorithm, byte[] encoding)
        {
            this.algorithm = algorithm;
            this.encoding = encoding;
        }

        public String getAlgorithm()
        {
            return algorithm;
        }

        public String getFormat()
        {
            return "PKCS#8";
        }

        public byte[] getEncoded()
        {
            return Arrays.clone(encoding);
        }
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

    private static byte[] patternedBytes(int len, int seed)
    {
        byte[] out = new byte[len];
        for (int i = 0; i != len; i++)
        {
            out[i] = (byte)((seed + i) & 0xff);
        }
        return out;
    }
}
