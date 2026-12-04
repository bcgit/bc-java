package org.bouncycastle.pqc.crypto.xwing;

import javax.security.auth.Destroyable;

import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters;
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.X25519PublicKeyParameters;
import org.bouncycastle.util.Arrays;

public class XWingPrivateKeyParameters
    extends XWingKeyParameters
    implements Destroyable
{
    private final transient byte[] seed;
    private final transient MLKEMPrivateKeyParameters kyberPrivateKey;
    private final transient X25519PrivateKeyParameters xdhPrivateKey;
    private final transient MLKEMPublicKeyParameters kyberPublicKey;
    private final transient X25519PublicKeyParameters xdhPublicKey;
    private volatile boolean destroyed;

    public XWingPrivateKeyParameters(byte[] seed,
                                     MLKEMPrivateKeyParameters kyberPrivateKey,
                                     X25519PrivateKeyParameters xdhPrivateKey,
                                     MLKEMPublicKeyParameters kyberPublicKey,
                                     X25519PublicKeyParameters xdhPublicKey)
    {
        super(true);
        this.seed = Arrays.clone(seed);
        this.kyberPrivateKey = kyberPrivateKey;
        this.xdhPrivateKey = xdhPrivateKey;
        this.kyberPublicKey = kyberPublicKey;
        this.xdhPublicKey = xdhPublicKey;
    }

    public XWingPrivateKeyParameters(byte[] seed)
    {
        super(true);
        XWingPrivateKeyParameters key = (XWingPrivateKeyParameters)XWingKeyPairGenerator.genKeyPair(seed).getPrivate();
        this.seed = key.seed;
        this.kyberPrivateKey = key.kyberPrivateKey;
        this.xdhPrivateKey = key.xdhPrivateKey;
        this.kyberPublicKey = key.kyberPublicKey;
        this.xdhPublicKey = key.xdhPublicKey;
    }

    public byte[] getSeed()
    {
        return cloneSeed();
    }

    /**
     * Return the encapsulation key this decapsulation key expands to.
     *
     * @return the matching public key parameters.
     */
    public XWingPublicKeyParameters getPublicKeyParameters()
    {
        return new XWingPublicKeyParameters(kyberPublicKey, xdhPublicKey);
    }

    MLKEMPrivateKeyParameters getKyberPrivateKey()
    {
        return kyberPrivateKey;
    }

    MLKEMPublicKeyParameters getKyberPublicKey()
    {
        return kyberPublicKey;
    }

    X25519PrivateKeyParameters getXDHPrivateKey()
    {
        return xdhPrivateKey;
    }

    X25519PublicKeyParameters getXDHPublicKey()
    {
        return xdhPublicKey;
    }

    public byte[] getEncoded()
    {
        return cloneSeed();
    }

    /**
     * Zeroize the seed and destroy the ML-KEM and X25519 component keys. The public key remains
     * available; the seed accessors and decapsulation throw {@link IllegalStateException} afterwards.
     */
    public synchronized void destroy()
    {
        if (!destroyed)
        {
            destroyed = true;
            Arrays.clear(seed);
            kyberPrivateKey.destroy();
            xdhPrivateKey.destroy();
        }
    }

    public boolean isDestroyed()
    {
        return destroyed;
    }

    private byte[] cloneSeed()
    {
        byte[] rv = Arrays.clone(seed);
        if (destroyed)
        {
            throw new IllegalStateException("key destroyed");
        }

        return rv;
    }
}
