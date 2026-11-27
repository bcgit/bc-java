package org.bouncycastle.cms.test;

import java.math.BigInteger;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyFactorySpi;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.interfaces.ECPrivateKey;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.KeySpec;
import java.util.Collection;

import javax.crypto.KeyAgreement;
import javax.crypto.KeyAgreementSpi;
import javax.crypto.SecretKey;

import junit.framework.TestCase;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.edec.EdECObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.cms.CMSAlgorithm;
import org.bouncycastle.cms.CMSEnvelopedData;
import org.bouncycastle.cms.CMSEnvelopedDataGenerator;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.RecipientInformation;
import org.bouncycastle.cms.jcajce.JceCMSContentEncryptorBuilder;
import org.bouncycastle.cms.jcajce.JceKeyAgreeEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKeyAgreeRecipientInfoGenerator;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.Arrays;

/**
 * Key agreement recipients must work with a token (HSM) private key, whose getEncoded() returns null. A stub
 * provider stands in for the HSM: its keys are opaque and its KeyFactory/KeyAgreement delegate to BC internally.
 */
public class KeyAgreeTokenKeyEnvelopedDataTest
    extends TestCase
{
    private static final String BC = BouncyCastleProvider.PROVIDER_NAME;
    private static final byte[] KEY_ID = new byte[]{ 1, 2, 3, 4, 5 };
    private static final byte[] DATA = "enveloped for a key that never leaves the token".getBytes();

    public void setUp()
    {
        if (Security.getProvider(BC) == null)
        {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    public void testECTokenKey()
        throws Exception
    {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC", BC);
        kpg.initialize(new ECGenParameterSpec("P-256"));

        doTokenKeyRound(kpg, CMSAlgorithm.ECDH_SHA256KDF, true);
    }

    public void testX25519TokenKey()
        throws Exception
    {
        doTokenKeyRound(KeyPairGenerator.getInstance("X25519", BC), CMSAlgorithm.ECDH_HKDF_SHA256, false);
    }

    public void testUnknownTokenKeyGivesClearError()
        throws Exception
    {
        PrivateKey key = new TokenKey(null)
        {
            public String getAlgorithm()
            {
                return "XDH";
            }
        };

        try
        {
            new JceKeyAgreeEnvelopedRecipient(key).getPrivateKeyAlgorithmIdentifier();
            fail("no exception");
        }
        catch (IllegalStateException e)
        {
            assertTrue(e.getMessage(), e.getMessage().indexOf("setPrivateKeyAlgorithmIdentifier") >= 0);
        }
    }

    private void doTokenKeyRound(KeyPairGenerator kpg, ASN1ObjectIdentifier kaOid, boolean isEC)
        throws Exception
    {
        KeyPair origKP = kpg.generateKeyPair();
        KeyPair reciKP = kpg.generateKeyPair();

        JceKeyAgreeRecipientInfoGenerator recGen =
            new JceKeyAgreeRecipientInfoGenerator(kaOid, origKP.getPrivate(), origKP.getPublic(), CMSAlgorithm.AES128_WRAP);
        recGen.addRecipient(KEY_ID, reciKP.getPublic());
        recGen.setProvider(BC);

        CMSEnvelopedDataGenerator edGen = new CMSEnvelopedDataGenerator();
        edGen.addRecipientInfoGenerator(recGen);

        CMSEnvelopedData ed = edGen.generate(new CMSProcessableByteArray(DATA),
            new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES128_CBC).setProvider(BC).build());

        PrivateKey tokenKey = isEC
            ? new ECTokenKey((ECPrivateKey)reciKP.getPrivate()) : new TokenKey(reciKP.getPrivate());
        assertNull(tokenKey.getEncoded());

        JceKeyAgreeEnvelopedRecipient recipient = new JceKeyAgreeEnvelopedRecipient(tokenKey);

        // derived from the key's parameters, it must match what the software key's encoding says
        assertEquals(PrivateKeyInfo.getInstance(reciKP.getPrivate().getEncoded()).getPrivateKeyAlgorithm(),
            recipient.getPrivateKeyAlgorithmIdentifier());

        recipient.setProvider(new TokenProvider(kaOid)).setUnwrappingProvider(BC).setContentProvider(BC);

        Collection c = new CMSEnvelopedData(ed.getEncoded()).getRecipientInfos().getRecipients();
        assertEquals(1, c.size());

        byte[] recovered = ((RecipientInformation)c.iterator().next()).getContent(recipient);

        assertTrue(Arrays.areEqual(DATA, recovered));
    }

    /**
     * A private key whose material is not exportable, as returned by a PKCS#11 provider.
     */
    static class TokenKey
        implements PrivateKey
    {
        final PrivateKey inner;

        TokenKey(PrivateKey inner)
        {
            this.inner = inner;
        }

        public String getAlgorithm()
        {
            return inner.getAlgorithm();
        }

        public String getFormat()
        {
            return null;
        }

        public byte[] getEncoded()
        {
            return null;
        }
    }

    /**
     * An EC token key: the curve is visible, the private value is not.
     */
    static class ECTokenKey
        extends TokenKey
        implements ECPrivateKey
    {
        ECTokenKey(ECPrivateKey inner)
        {
            super(inner);
        }

        public BigInteger getS()
        {
            return null;
        }

        public ECParameterSpec getParams()
        {
            return ((ECPrivateKey)inner).getParams();
        }
    }

    static class TokenProvider
        extends Provider
    {
        static ASN1ObjectIdentifier agreementOid;

        TokenProvider(ASN1ObjectIdentifier kaOid)
        {
            super("TokenStub", 1.0, "key agreement accepting opaque token keys");

            agreementOid = kaOid;

            put("KeyAgreement." + kaOid.getId(), TokenKeyAgreementSpi.class.getName());
            put("KeyFactory." + X9ObjectIdentifiers.id_ecPublicKey.getId(), ECKeyFactorySpi.class.getName());
            put("KeyFactory." + EdECObjectIdentifiers.id_X25519.getId(), X25519KeyFactorySpi.class.getName());
        }
    }

    public static class TokenKeyAgreementSpi
        extends KeyAgreementSpi
    {
        private final KeyAgreement bcAgreement;

        public TokenKeyAgreementSpi()
            throws Exception
        {
            bcAgreement = KeyAgreement.getInstance(TokenProvider.agreementOid.getId(), BC);
        }

        protected void engineInit(Key key, SecureRandom random)
            throws InvalidKeyException
        {
            bcAgreement.init(unwrap(key), random);
        }

        protected void engineInit(Key key, AlgorithmParameterSpec params, SecureRandom random)
            throws InvalidKeyException, InvalidAlgorithmParameterException
        {
            bcAgreement.init(unwrap(key), params, random);
        }

        protected Key engineDoPhase(Key key, boolean lastPhase)
            throws InvalidKeyException
        {
            return bcAgreement.doPhase(key, lastPhase);
        }

        protected byte[] engineGenerateSecret()
        {
            return bcAgreement.generateSecret();
        }

        protected int engineGenerateSecret(byte[] sharedSecret, int offset)
        {
            throw new UnsupportedOperationException();
        }

        protected SecretKey engineGenerateSecret(String algorithm)
            throws java.security.NoSuchAlgorithmException, InvalidKeyException
        {
            return bcAgreement.generateSecret(algorithm);
        }

        private static Key unwrap(Key key)
            throws InvalidKeyException
        {
            if (!(key instanceof TokenKey))
            {
                throw new InvalidKeyException("token key agreement only accepts token keys");
            }
            return ((TokenKey)key).inner;
        }
    }

    public static class ECKeyFactorySpi
        extends DelegatingKeyFactorySpi
    {
        public ECKeyFactorySpi()
            throws Exception
        {
            super("EC");
        }
    }

    public static class X25519KeyFactorySpi
        extends DelegatingKeyFactorySpi
    {
        public X25519KeyFactorySpi()
            throws Exception
        {
            super("X25519");
        }
    }

    static class DelegatingKeyFactorySpi
        extends KeyFactorySpi
    {
        private final KeyFactory bcFactory;

        DelegatingKeyFactorySpi(String algorithm)
            throws Exception
        {
            bcFactory = KeyFactory.getInstance(algorithm, BC);
        }

        protected PublicKey engineGeneratePublic(KeySpec keySpec)
            throws InvalidKeySpecException
        {
            return bcFactory.generatePublic(keySpec);
        }

        protected PrivateKey engineGeneratePrivate(KeySpec keySpec)
        {
            throw new UnsupportedOperationException();
        }

        protected KeySpec engineGetKeySpec(Key key, Class keySpec)
        {
            throw new UnsupportedOperationException();
        }

        protected Key engineTranslateKey(Key key)
        {
            throw new UnsupportedOperationException();
        }
    }

    public static void main(String[] args)
    {
        junit.textui.TestRunner.run(KeyAgreeTokenKeyEnvelopedDataTest.class);
    }
}
