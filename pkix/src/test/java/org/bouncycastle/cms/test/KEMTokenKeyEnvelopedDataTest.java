package org.bouncycastle.cms.test;

import java.security.AlgorithmParameters;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.Security;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Collection;

import javax.crypto.Cipher;
import javax.crypto.CipherSpi;

import junit.framework.TestCase;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.cms.CMSAlgorithm;
import org.bouncycastle.cms.CMSEnvelopedData;
import org.bouncycastle.cms.CMSEnvelopedDataGenerator;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.KEMRecipientInformation;
import org.bouncycastle.cms.RecipientInformationStore;
import org.bouncycastle.cms.jcajce.JceCMSContentEncryptorBuilder;
import org.bouncycastle.cms.jcajce.JceKEMEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKEMRecipientInfoGenerator;
import org.bouncycastle.jcajce.spec.MLKEMParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.encoders.Hex;

/**
 * KEM recipients must work with a token (HSM) private key, whose getEncoded() returns null. A stub
 * provider stands in for the HSM: its key is opaque and its ML-KEM cipher delegates to BC internally.
 */
public class KEMTokenKeyEnvelopedDataTest
    extends TestCase
{
    private static final String BC = BouncyCastleProvider.PROVIDER_NAME;
    private static final byte[] KEY_ID = Hex.decode("0102030405060708090a0b0c0d0e0f1011121314");
    private static final byte[] DATA = "enveloped for a key that never leaves the token".getBytes();

    public void setUp()
    {
        if (Security.getProvider(BC) == null)
        {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    public void testMLKemTokenKey()
        throws Exception
    {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-KEM", BC);
        kpg.initialize(MLKEMParameterSpec.ml_kem_768);
        KeyPair kp = kpg.generateKeyPair();

        JceKEMRecipientInfoGenerator gen = new JceKEMRecipientInfoGenerator(KEY_ID, kp.getPublic(), CMSAlgorithm.AES256_WRAP)
            .setKDF(CMSAlgorithm.SHA256_HKDF).setProvider(BC);

        CMSEnvelopedDataGenerator edGen = new CMSEnvelopedDataGenerator();
        edGen.addRecipientInfoGenerator(gen);

        CMSEnvelopedData ed = edGen.generate(new CMSProcessableByteArray(DATA),
            new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES256_CBC).setProvider(BC).build());

        RecipientInformationStore recipients = new CMSEnvelopedData(ed.getEncoded()).getRecipientInfos();
        Collection c = recipients.getRecipients();
        assertEquals(1, c.size());

        KEMRecipientInformation recipient = (KEMRecipientInformation)c.iterator().next();

        PrivateKey tokenKey = new TokenKey(kp.getPrivate());
        assertNull(tokenKey.getEncoded());

        byte[] recovered = recipient.getContent(
            new JceKEMEnvelopedRecipient(tokenKey).setProvider(new TokenProvider()).setContentProvider(BC));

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

    static class TokenProvider
        extends Provider
    {
        TokenProvider()
        {
            super("TokenStub", 1.0, "ML-KEM cipher accepting opaque token keys");

            put("Cipher." + NISTObjectIdentifiers.id_alg_ml_kem_768.getId(), TokenMLKEMCipherSpi.class.getName());
        }
    }

    public static class TokenMLKEMCipherSpi
        extends CipherSpi
    {
        private final Cipher bcCipher;

        public TokenMLKEMCipherSpi()
            throws Exception
        {
            bcCipher = Cipher.getInstance("ML-KEM", BC);
        }

        protected void engineInit(int opmode, Key key, AlgorithmParameterSpec params, SecureRandom random)
            throws java.security.InvalidKeyException, java.security.InvalidAlgorithmParameterException
        {
            if (!(key instanceof TokenKey))
            {
                throw new java.security.InvalidKeyException("token cipher only accepts token keys");
            }
            bcCipher.init(opmode, ((TokenKey)key).inner, params, random);
        }

        protected Key engineUnwrap(byte[] wrappedKey, String wrappedKeyAlgorithm, int wrappedKeyType)
            throws java.security.InvalidKeyException, java.security.NoSuchAlgorithmException
        {
            return bcCipher.unwrap(wrappedKey, wrappedKeyAlgorithm, wrappedKeyType);
        }

        protected void engineInit(int opmode, Key key, SecureRandom random)
        {
            throw new UnsupportedOperationException();
        }

        protected void engineInit(int opmode, Key key, AlgorithmParameters params, SecureRandom random)
        {
            throw new UnsupportedOperationException();
        }

        protected void engineSetMode(String mode)
        {
            throw new UnsupportedOperationException();
        }

        protected void engineSetPadding(String padding)
        {
            throw new UnsupportedOperationException();
        }

        protected int engineGetBlockSize()
        {
            return 0;
        }

        protected int engineGetOutputSize(int inputLen)
        {
            return 0;
        }

        protected byte[] engineGetIV()
        {
            return null;
        }

        protected AlgorithmParameters engineGetParameters()
        {
            return null;
        }

        protected byte[] engineUpdate(byte[] input, int inputOffset, int inputLen)
        {
            throw new UnsupportedOperationException();
        }

        protected int engineUpdate(byte[] input, int inputOffset, int inputLen, byte[] output, int outputOffset)
        {
            throw new UnsupportedOperationException();
        }

        protected byte[] engineDoFinal(byte[] input, int inputOffset, int inputLen)
        {
            throw new UnsupportedOperationException();
        }

        protected int engineDoFinal(byte[] input, int inputOffset, int inputLen, byte[] output, int outputOffset)
        {
            throw new UnsupportedOperationException();
        }
    }

    public static void main(String[] args)
    {
        junit.textui.TestRunner.run(KEMTokenKeyEnvelopedDataTest.class);
    }
}
