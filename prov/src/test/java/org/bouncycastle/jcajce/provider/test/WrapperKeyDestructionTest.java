package org.bouncycastle.jcajce.provider.test;

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Security;
import java.security.spec.PKCS8EncodedKeySpec;

import javax.security.auth.DestroyFailedException;
import javax.security.auth.Destroyable;

import junit.framework.TestCase;
import org.bouncycastle.jcajce.CompositePrivateKey;
import org.bouncycastle.jcajce.MLDSAProxyPrivateKey;
import org.bouncycastle.jcajce.util.PrivateKeyAnnotator;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * Verifies that the wrapper private keys in org.bouncycastle.jcajce honour the JCA
 * {@link javax.security.auth.Destroyable} contract: a {@link CompositePrivateKey} destroys its
 * components and reports a component it cannot destroy, an annotated key destroys the key it wraps,
 * and an {@link MLDSAProxyPrivateKey} (which holds no secret) can be marked destroyed. See github #2586.
 */
public class WrapperKeyDestructionTest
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

    public void testDestroyErasesCompositePrivateKey()
        throws Exception
    {
        String algorithm = "MLDSA44-Ed25519-SHA512";
        final CompositePrivateKey priv = (CompositePrivateKey)KeyPairGenerator.getInstance(algorithm, BC).generateKeyPair().getPrivate();

        assertTrue("composite key must be destroyable", priv instanceof Destroyable);
        assertFalse("composite key reported destroyed before destroy()", priv.isDestroyed());

        int preHashCode = priv.hashCode();
        PrivateKey copy = KeyFactory.getInstance(algorithm, BC).generatePrivate(new PKCS8EncodedKeySpec(priv.getEncoded()));
        assertEquals("copy should equal original before destroy()", priv, copy);

        priv.destroy();

        assertTrue("composite key not reported destroyed after destroy()", priv.isDestroyed());
        for (int i = 0; i != priv.getPrivateKeys().size(); i++)
        {
            assertTrue("component " + i + " not destroyed", ((Destroyable)priv.getPrivateKeys().get(i)).isDestroyed());
        }
        assertFalse("destroying a key must not destroy a copy", ((Destroyable)copy).isDestroyed());

        try
        {
            priv.getEncoded();
            fail("getEncoded() should throw once destroyed");
        }
        catch (IllegalStateException e)
        {
            assertEquals("key destroyed", e.getMessage());
        }

        assertEquals("hashCode should be stable across destroy()", preHashCode, priv.hashCode());
        assertTrue("destroyed key should still equal itself", priv.equals(priv));
        assertFalse("destroyed key should not equal a live copy", priv.equals(copy));
        assertFalse("live copy should not equal a destroyed key", copy.equals(priv));

        // idempotent
        priv.destroy();
        assertTrue(priv.isDestroyed());
    }

    public void testCompositeReportsUndestroyableComponent()
        throws Exception
    {
        PrivateKey edKey = KeyPairGenerator.getInstance("Ed25519", BC).generateKeyPair().getPrivate();
        CompositePrivateKey priv = new CompositePrivateKey(new PrivateKey[]{ new PlainPrivateKey(), edKey });

        try
        {
            priv.destroy();
            fail("destroy() should report the component it could not destroy");
        }
        catch (DestroyFailedException e)
        {
            assertEquals("unable to destroy component key: Plain", e.getMessage());
        }

        // the destroyable component is still destroyed, and the composite is no longer usable
        assertTrue("Ed25519 component not destroyed", ((Destroyable)edKey).isDestroyed());
        assertFalse("composite should not report destroyed while a component survives", priv.isDestroyed());
        try
        {
            priv.getEncoded();
            fail("getEncoded() should throw once a component is destroyed");
        }
        catch (IllegalStateException e)
        {
            assertEquals("key destroyed", e.getMessage());
        }
    }

    public void testDestroyAnnotatedPrivateKey()
        throws Exception
    {
        PrivateKey edKey = KeyPairGenerator.getInstance("Ed25519", BC).generateKeyPair().getPrivate();
        PrivateKey annotated = PrivateKeyAnnotator.annotate(edKey, "label");

        assertTrue("annotated key must be destroyable", annotated instanceof Destroyable);
        assertFalse(((Destroyable)annotated).isDestroyed());

        ((Destroyable)annotated).destroy();

        assertTrue("annotated key not reported destroyed", ((Destroyable)annotated).isDestroyed());
        assertTrue("wrapped key not destroyed", ((Destroyable)edKey).isDestroyed());

        PrivateKey plain = PrivateKeyAnnotator.annotate(new PlainPrivateKey(), "plain");
        try
        {
            ((Destroyable)plain).destroy();
            fail("destroy() should fail for a wrapped key that is not destroyable");
        }
        catch (DestroyFailedException e)
        {
            // expected - from Java 8 the wrapped key's inherited default destroy() throws it
        }
        assertFalse(((Destroyable)plain).isDestroyed());
    }

    public void testDestroyMLDSAProxyPrivateKey()
        throws Exception
    {
        KeyPair kp = KeyPairGenerator.getInstance("ML-DSA-44", BC).generateKeyPair();
        MLDSAProxyPrivateKey proxy = new MLDSAProxyPrivateKey(kp.getPublic());

        assertTrue("proxy key must be destroyable", proxy instanceof Destroyable);
        assertFalse(proxy.isDestroyed());

        proxy.destroy();

        assertTrue("proxy key not reported destroyed", proxy.isDestroyed());
        assertNotNull("public key should survive destroy()", proxy.getPublicKey());
    }

    /**
     * A private key that does not implement destroy() (from Java 8 it inherits the throwing default).
     */
    private static class PlainPrivateKey
        implements PrivateKey
    {
        public String getAlgorithm()
        {
            return "Plain";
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
}
