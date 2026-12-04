package org.bouncycastle.jcajce.provider.test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectOutputStream;
import java.lang.reflect.Field;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;

import javax.crypto.KeyAgreement;
import javax.security.auth.Destroyable;

import junit.framework.TestCase;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.Ed448PrivateKeyParameters;
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.X448PrivateKeyParameters;
import org.bouncycastle.jcajce.interfaces.EdDSAPrivateKey;
import org.bouncycastle.jcajce.interfaces.XDHPrivateKey;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.math.ec.rfc8032.Ed25519;
import org.bouncycastle.math.ec.rfc8032.Ed448;
import org.bouncycastle.pqc.crypto.xwing.XWingKEMExtractor;
import org.bouncycastle.pqc.crypto.xwing.XWingKEMGenerator;
import org.bouncycastle.pqc.crypto.xwing.XWingPrivateKeyParameters;
import org.bouncycastle.util.Arrays;

/**
 * Verifies that the EdDSA (Ed25519, Ed448), XDH (X25519, X448) and X-Wing private keys honour the JCA
 * {@link javax.security.auth.Destroyable} contract: {@code destroy()} zeroizes the private key held by
 * the lightweight parameters, {@code isDestroyed()} flips, the secret-bearing accessors throw
 * afterwards while the public key survives, signature and key agreement initialisation refuse the key,
 * {@code hashCode()} is stable, equality collapses to identity and a destroyed key cannot be
 * serialized. The lightweight parameter objects underneath are covered too. See github #2586.
 */
public class EdECKeyDestructionTest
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

    public void testDestroyErasesEdDSAPrivateKey()
        throws Exception
    {
        checkEdDSA("Ed25519");
        checkEdDSA("Ed448");
    }

    public void testDestroyErasesXDHPrivateKey()
        throws Exception
    {
        checkXDH("X25519");
        checkXDH("X448");
    }

    public void testDestroyErasesEdECLightweightKeys()
        throws Exception
    {
        byte[] msg = new byte[]{ 1, 2, 3 };

        final Ed25519PrivateKeyParameters ed25519 = new Ed25519PrivateKeyParameters(new SecureRandom());
        byte[] ed25519Pub = ed25519.generatePublicKey().getEncoded();
        final byte[] ed25519Sig = new byte[Ed25519PrivateKeyParameters.SIGNATURE_SIZE];
        final byte[] ed25519Msg = msg;

        checkLightweightDestroy("Ed25519", ed25519, ed25519.getEncoded());
        checkThrowsDestroyed("Ed25519 params: sign()", new Callable()
        {
            public Object call()
            {
                ed25519.sign(Ed25519.Algorithm.Ed25519, null, ed25519Msg, 0, ed25519Msg.length, ed25519Sig, 0);
                return null;
            }
        });
        checkThrowsDestroyed("Ed25519 params: encode()", new Callable()
        {
            public Object call()
            {
                ed25519.encode(new byte[Ed25519PrivateKeyParameters.KEY_SIZE], 0);
                return null;
            }
        });
        assertTrue("Ed25519 params: public key should survive destroy()", Arrays.areEqual(ed25519Pub, ed25519.generatePublicKey().getEncoded()));

        final Ed448PrivateKeyParameters ed448 = new Ed448PrivateKeyParameters(new SecureRandom());
        byte[] ed448Pub = ed448.generatePublicKey().getEncoded();
        final byte[] ed448Sig = new byte[Ed448PrivateKeyParameters.SIGNATURE_SIZE];
        final byte[] ed448Msg = msg;

        checkLightweightDestroy("Ed448", ed448, ed448.getEncoded());
        checkThrowsDestroyed("Ed448 params: sign()", new Callable()
        {
            public Object call()
            {
                ed448.sign(Ed448.Algorithm.Ed448, new byte[0], ed448Msg, 0, ed448Msg.length, ed448Sig, 0);
                return null;
            }
        });
        assertTrue("Ed448 params: public key should survive destroy()", Arrays.areEqual(ed448Pub, ed448.generatePublicKey().getEncoded()));

        final X25519PrivateKeyParameters x25519 = new X25519PrivateKeyParameters(new SecureRandom());
        final X25519PrivateKeyParameters x25519Peer = new X25519PrivateKeyParameters(new SecureRandom());
        byte[] x25519Pub = x25519.generatePublicKey().getEncoded();

        checkLightweightDestroy("X25519", x25519, x25519.getEncoded());
        checkThrowsDestroyed("X25519 params: generateSecret()", new Callable()
        {
            public Object call()
            {
                x25519.generateSecret(x25519Peer.generatePublicKey(), new byte[X25519PrivateKeyParameters.SECRET_SIZE], 0);
                return null;
            }
        });
        assertTrue("X25519 params: public key should survive destroy()", Arrays.areEqual(x25519Pub, x25519.generatePublicKey().getEncoded()));

        final X448PrivateKeyParameters x448 = new X448PrivateKeyParameters(new SecureRandom());
        final X448PrivateKeyParameters x448Peer = new X448PrivateKeyParameters(new SecureRandom());
        byte[] x448Pub = x448.generatePublicKey().getEncoded();

        checkLightweightDestroy("X448", x448, x448.getEncoded());
        checkThrowsDestroyed("X448 params: generateSecret()", new Callable()
        {
            public Object call()
            {
                x448.generateSecret(x448Peer.generatePublicKey(), new byte[X448PrivateKeyParameters.SECRET_SIZE], 0);
                return null;
            }
        });
        assertTrue("X448 params: public key should survive destroy()", Arrays.areEqual(x448Pub, x448.generatePublicKey().getEncoded()));
    }

    public void testDestroyErasesXWingPrivateKey()
        throws Exception
    {
        KeyPair kp = KeyPairGenerator.getInstance("X-WING", BC).generateKeyPair();

        checkDestroy("X-WING", kp.getPrivate());

        // the lightweight parameters underneath: destroying them takes the ML-KEM and X25519 parts too
        byte[] seed = new byte[32];
        new SecureRandom().nextBytes(seed);
        final XWingPrivateKeyParameters params = new XWingPrivateKeyParameters(seed);
        byte[] pub = params.getPublicKeyParameters().getEncoded();
        SecretWithEncapsulation secEnc = new XWingKEMGenerator(new SecureRandom()).generateEncapsulated(params.getPublicKeyParameters());
        final byte[] encapsulation = secEnc.getEncapsulation();

        assertTrue("X-Wing params: seed round trip", Arrays.areEqual(seed, params.getSeed()));

        checkLightweightDestroy("X-Wing", params, null);

        checkThrowsDestroyed("X-Wing params: getSeed()", new Callable()
        {
            public Object call()
            {
                return params.getSeed();
            }
        });
        assertTrue("X-Wing params: public key should survive destroy()", Arrays.areEqual(pub, params.getPublicKeyParameters().getEncoded()));

        try
        {
            new XWingKEMExtractor(params).extractSecret(encapsulation);
            fail("X-Wing params: decapsulation should fail once destroyed");
        }
        catch (IllegalStateException e)
        {
            assertEquals("key destroyed", e.getMessage());
        }
    }

    private void checkEdDSA(String algorithm)
        throws Exception
    {
        KeyPair kp = KeyPairGenerator.getInstance(algorithm, BC).generateKeyPair();
        PrivateKey priv = kp.getPrivate();
        PublicKey pub = kp.getPublic();

        checkDestroy(algorithm, priv);

        assertEquals(algorithm + ": public key should survive destroy()", pub, ((EdDSAPrivateKey)priv).getPublicKey());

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

    private void checkXDH(String algorithm)
        throws Exception
    {
        KeyPair kp = KeyPairGenerator.getInstance(algorithm, BC).generateKeyPair();
        PrivateKey priv = kp.getPrivate();
        PublicKey pub = kp.getPublic();

        checkDestroy(algorithm, priv);

        assertEquals(algorithm + ": public key should survive destroy()", pub, ((XDHPrivateKey)priv).getPublicKey());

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

    private void checkDestroy(String algorithm, final PrivateKey priv)
        throws Exception
    {
        byte[] enc = priv.getEncoded();
        assertNotNull(algorithm + ": no encoding", enc);
        assertTrue(algorithm + ": key must be destroyable", priv instanceof Destroyable);

        Destroyable dPriv = (Destroyable)priv;
        assertFalse(algorithm + ": key reported destroyed before destroy()", dPriv.isDestroyed());

        int preHashCode = priv.hashCode();

        PrivateKey copy = KeyFactory.getInstance(algorithm, BC).generatePrivate(new PKCS8EncodedKeySpec(enc));
        assertEquals(algorithm + ": copy should equal original before destroy()", priv, copy);
        assertEquals(algorithm + ": copy should hash as original before destroy()", preHashCode, copy.hashCode());

        // must succeed without throwing DestroyFailedException
        dPriv.destroy();

        assertTrue(algorithm + ": key not reported destroyed after destroy()", dPriv.isDestroyed());
        assertFalse(algorithm + ": destroying a key must not destroy a copy", ((Destroyable)copy).isDestroyed());

        checkThrowsDestroyed(algorithm + ": getEncoded()", new Callable()
        {
            public Object call()
            {
                return priv.getEncoded();
            }
        });

        // hashCode is stable, and equality collapses to identity
        assertEquals(algorithm + ": hashCode should be stable across destroy()", preHashCode, priv.hashCode());
        assertTrue(algorithm + ": destroyed key should still equal itself", priv.equals(priv));
        assertFalse(algorithm + ": destroyed key should not equal a live copy", priv.equals(copy));
        assertFalse(algorithm + ": live copy should not equal a destroyed key", copy.equals(priv));
        assertNotNull(algorithm + ": toString() should not throw once destroyed", priv.toString());
        assertEquals(algorithm + ": algorithm name should survive destroy()", priv.getAlgorithm(), copy.getAlgorithm());

        checkSerializationFails(algorithm, priv);

        // destroy() is idempotent - a second call must not throw
        dPriv.destroy();
        assertTrue(dPriv.isDestroyed());
    }

    private void checkLightweightDestroy(String algorithm, final Object params, byte[] keyBytes)
        throws Exception
    {
        assertTrue(algorithm + " params: must be destroyable", params instanceof Destroyable);

        Destroyable dParams = (Destroyable)params;
        assertFalse(algorithm + " params: reported destroyed before destroy()", dParams.isDestroyed());

        dParams.destroy();

        assertTrue(algorithm + " params: not reported destroyed after destroy()", dParams.isDestroyed());

        if (keyBytes != null)
        {
            // the private key is zeroized in place, not just hidden
            Field data = params.getClass().getDeclaredField("data");
            data.setAccessible(true);
            byte[] held = (byte[])data.get(params);
            assertEquals(algorithm + " params: wrong key length", keyBytes.length, held.length);
            assertTrue(algorithm + " params: private key not zeroized", Arrays.areAllZeroes(held, 0, held.length));

            checkThrowsDestroyed(algorithm + " params: getEncoded()", new Callable()
            {
                public Object call()
                {
                    try
                    {
                        return params.getClass().getMethod("getEncoded", new Class[0]).invoke(params, new Object[0]);
                    }
                    catch (java.lang.reflect.InvocationTargetException e)
                    {
                        throw (RuntimeException)e.getCause();
                    }
                    catch (Exception e)
                    {
                        throw new RuntimeException(e.toString());
                    }
                }
            });
        }

        // idempotent
        dParams.destroy();
        assertTrue(dParams.isDestroyed());
    }

    private void checkThrowsDestroyed(String what, Callable call)
    {
        try
        {
            call.call();
            fail(what + " should throw once destroyed");
        }
        catch (IllegalStateException e)
        {
            assertEquals("key destroyed", e.getMessage());
        }
    }

    private void checkSerializationFails(String algorithm, PrivateKey priv)
        throws Exception
    {
        ObjectOutputStream oOut = new ObjectOutputStream(new ByteArrayOutputStream());
        try
        {
            oOut.writeObject(priv);
            fail(algorithm + ": serialization should throw once destroyed");
        }
        catch (IOException e)
        {
            // expected - the declared exception, carrying the destroyed message
            assertEquals("key destroyed", e.getMessage());
        }
        catch (IllegalStateException e)
        {
            fail(algorithm + ": IllegalStateException must not escape writeObject");
        }
    }

    private interface Callable
    {
        Object call();
    }
}
