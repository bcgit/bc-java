package org.bouncycastle.jcajce.provider.test;

import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.Signature;
import java.security.interfaces.EdECPrivateKey;
import java.security.interfaces.XECPrivateKey;
import java.security.spec.NamedParameterSpec;

import javax.crypto.KeyAgreement;
import javax.security.auth.Destroyable;

import junit.framework.TestCase;
import org.bouncycastle.jcajce.interfaces.EdDSAPrivateKey;
import org.bouncycastle.jcajce.interfaces.XDHPrivateKey;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * Runs the EdEC key destruction checks against the multi-release jar, where the provider hands out
 * the JDK 11/15 key classes (BC11XDHPrivateKey, BC15EdDSAPrivateKey) and the SPIs resolve keys
 * through the XDHKeys/EdDSAKeys overlay twins. The overlay-only accessors getScalar()/getBytes()
 * must refuse a destroyed key, and the twins must still refuse it at initialisation. See github #2586.
 */
public class EdECKeyDestructionMRTest
    extends TestCase
{
    private static final String BC = BouncyCastleProvider.PROVIDER_NAME;

    public void setUp()
    {
        if (Security.getProvider(BC) == null)
        {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    public void testBaseDestructionChecks()
        throws Exception
    {
        EdECKeyDestructionTest base = new EdECKeyDestructionTest();
        base.setUp();
        base.testDestroyErasesEdDSAPrivateKey();
        base.testDestroyErasesXDHPrivateKey();
    }

    public void testEdECPrivateKeyGetBytes()
        throws Exception
    {
        for (String algorithm : new String[]{ "Ed25519", "Ed448" })
        {
            KeyPair kp = KeyPairGenerator.getInstance(algorithm, BC).generateKeyPair();
            EdECPrivateKey priv = (EdECPrivateKey)kp.getPrivate();

            assertTrue(algorithm + ": key bytes expected before destroy()", priv.getBytes().isPresent());

            ((Destroyable)priv).destroy();

            try
            {
                priv.getBytes();
                fail(algorithm + ": getBytes() should throw once destroyed");
            }
            catch (IllegalStateException e)
            {
                assertEquals("key destroyed", e.getMessage());
            }

            assertEquals(algorithm, ((NamedParameterSpec)priv.getParams()).getName());
            assertEquals(algorithm + ": public key should survive destroy()", kp.getPublic(), ((EdDSAPrivateKey)priv).getPublicKey());

            try
            {
                Signature.getInstance(algorithm, BC).initSign(priv);
                fail(algorithm + ": initSign() should refuse a destroyed key");
            }
            catch (InvalidKeyException e)
            {
                assertEquals("key destroyed", e.getMessage());
            }
        }
    }

    public void testXECPrivateKeyGetScalar()
        throws Exception
    {
        for (String algorithm : new String[]{ "X25519", "X448" })
        {
            KeyPair kp = KeyPairGenerator.getInstance(algorithm, BC).generateKeyPair();
            XECPrivateKey priv = (XECPrivateKey)kp.getPrivate();

            assertTrue(algorithm + ": scalar expected before destroy()", priv.getScalar().isPresent());

            ((Destroyable)priv).destroy();

            try
            {
                priv.getScalar();
                fail(algorithm + ": getScalar() should throw once destroyed");
            }
            catch (IllegalStateException e)
            {
                assertEquals("key destroyed", e.getMessage());
            }

            assertEquals(algorithm, ((NamedParameterSpec)priv.getParams()).getName());
            assertEquals(algorithm + ": public key should survive destroy()", kp.getPublic(), ((XDHPrivateKey)priv).getPublicKey());

            try
            {
                KeyAgreement.getInstance(algorithm, BC).init(priv);
                fail(algorithm + ": KeyAgreement.init() should refuse a destroyed key");
            }
            catch (InvalidKeyException e)
            {
                assertEquals("key destroyed", e.getMessage());
            }
        }
    }
}
