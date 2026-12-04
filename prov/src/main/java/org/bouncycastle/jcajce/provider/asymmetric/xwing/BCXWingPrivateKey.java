package org.bouncycastle.jcajce.provider.asymmetric.xwing;

import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;

import javax.security.auth.Destroyable;

import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.crypto.util.PrivateKeyFactory;
import org.bouncycastle.crypto.util.PrivateKeyInfoFactory;
import org.bouncycastle.jcajce.interfaces.XWingPrivateKey;
import org.bouncycastle.jcajce.interfaces.XWingPublicKey;
import org.bouncycastle.pqc.crypto.xwing.XWingPrivateKeyParameters;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Exceptions;

public class BCXWingPrivateKey
    implements XWingPrivateKey, Destroyable
{
    private static final long serialVersionUID = 1L;

    private transient XWingPrivateKeyParameters params;

    public BCXWingPrivateKey(XWingPrivateKeyParameters params)
    {
        this.params = params;
    }

    public BCXWingPrivateKey(PrivateKeyInfo keyInfo)
        throws IOException
    {
        init(keyInfo);
    }

    private void init(PrivateKeyInfo keyInfo)
        throws IOException
    {
        this.params = (XWingPrivateKeyParameters)PrivateKeyFactory.createKey(keyInfo);
    }

    public boolean equals(Object o)
    {
        if (o == this)
        {
            return true;
        }

        if (o instanceof BCXWingPrivateKey)
        {
            BCXWingPrivateKey otherKey = (BCXWingPrivateKey)o;

            // a destroyed key no longer exposes its value, so it is only equal to itself.
            if (isDestroyed() || otherKey.isDestroyed())
            {
                return false;
            }

            return Arrays.constantTimeAreEqual(params.getSeed(), otherKey.params.getSeed());
        }

        return false;
    }

    public int hashCode()
    {
        return getPublicKey().hashCode();
    }

    public XWingPublicKey getPublicKey()
    {
        return new BCXWingPublicKey(params.getPublicKeyParameters());
    }

    /**
     * @return name of the algorithm - "X-WING".
     */
    public final String getAlgorithm()
    {
        return "X-WING";
    }

    public byte[] getEncoded()
    {
        if (isDestroyed())
        {
            throw new IllegalStateException("key destroyed");
        }

        try
        {
            PrivateKeyInfo pki = PrivateKeyInfoFactory.createPrivateKeyInfo(params);

            return pki.getEncoded();
        }
        catch (IOException e)
        {
            return null;
        }
    }

    public String getFormat()
    {
        return "PKCS#8";
    }

    XWingPrivateKeyParameters getKeyParams()
    {
        return params;
    }

    /**
     * Destroy this key, zeroizing the seed and the ML-KEM and X25519 component keys it expands to.
     * <p>
     * After destruction {@link #isDestroyed()} returns true, {@link #getEncoded()} throws
     * {@link IllegalStateException} and the key can no longer be used or serialized. The public key
     * and {@link #hashCode()} are unaffected.
     */
    public void destroy()
    {
        params.destroy();
    }

    public boolean isDestroyed()
    {
        return params.isDestroyed();
    }

    private void readObject(
        ObjectInputStream in)
        throws IOException, ClassNotFoundException
    {
        in.defaultReadObject();

        byte[] enc = (byte[])in.readObject();

        init(PrivateKeyInfo.getInstance(enc));
    }

    private void writeObject(
        ObjectOutputStream out)
        throws IOException
    {
        out.defaultWriteObject();

        try
        {
            out.writeObject(this.getEncoded());
        }
        catch (IllegalStateException e)
        {
            throw Exceptions.ioException(e.getMessage(), e);
        }
    }
}
