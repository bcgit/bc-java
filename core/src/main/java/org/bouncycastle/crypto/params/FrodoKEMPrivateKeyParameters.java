package org.bouncycastle.crypto.params;

import javax.security.auth.Destroyable;

import org.bouncycastle.crypto.kems.frodo.FrodoKEMEngine;
import org.bouncycastle.util.Arrays;

public class FrodoKEMPrivateKeyParameters
    extends FrodoKEMKeyParameters
    implements Destroyable
{
    final byte[] privateKey;

    private final int hashCode;

    private volatile boolean destroyed;

    public FrodoKEMPrivateKeyParameters(FrodoKEMParameters params, byte[] privateKey)
    {
        super(true, params);

        if (privateKey.length != FrodoKEMEngine.getInstance(params).getPrivateKeySize())
        {
            throw new IllegalArgumentException("'privateKey' has invalid length");
        }

        this.privateKey = Arrays.clone(privateKey);
        // the private key is s || pk || S^T || pkh, with s the length of a session key
        this.hashCode = FrodoKEMPublicKeyParameters.hashCode(params, this.privateKey, params.getSessionKeySize() / 8);
    }

    /**
     * Compare this key with another in constant time. A destroyed key is only equal to itself.
     *
     * @param o the other object.
     * @return true if o is a FrodoKEM private key with the same parameter set and encoding, false otherwise.
     */
    public boolean equals(Object o)
    {
        if (o == this)
        {
            return true;
        }

        if (o instanceof FrodoKEMPrivateKeyParameters)
        {
            FrodoKEMPrivateKeyParameters other = (FrodoKEMPrivateKeyParameters)o;

            if (destroyed || other.destroyed || getParameters() != other.getParameters())
            {
                return false;
            }

            return Arrays.constantTimeAreEqual(privateKey, other.privateKey);
        }

        return false;
    }

    /**
     * Return a hash code from the public seedA embedded in the key, matching the hash code of the corresponding
     * public key. It is fixed at construction, so it does not change when the key is destroyed.
     */
    public int hashCode()
    {
        return hashCode;
    }

    public byte[] getEncoded()
    {
        return cloneWithCheck(privateKey);
    }

    /**
     * Zeroize the secret key material held by this object.
     */
    public synchronized void destroy()
    {
        if (!destroyed)
        {
            destroyed = true;
            Arrays.clear(privateKey);
        }
    }

    public boolean isDestroyed()
    {
        return destroyed;
    }

    private byte[] cloneWithCheck(byte[] fieldValue)
    {
        byte[] rv = Arrays.clone(fieldValue);
        if (destroyed)
        {
            throw new IllegalStateException("key destroyed");
        }

        return rv;
    }
}
