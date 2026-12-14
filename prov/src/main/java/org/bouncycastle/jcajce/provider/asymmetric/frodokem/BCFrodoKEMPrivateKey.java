package org.bouncycastle.jcajce.provider.asymmetric.frodokem;

import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.security.spec.AlgorithmParameterSpec;

import javax.security.auth.Destroyable;

import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.crypto.params.FrodoKEMPrivateKeyParameters;
import org.bouncycastle.crypto.util.PrivateKeyFactory;
import org.bouncycastle.crypto.util.PrivateKeyInfoFactory;
import org.bouncycastle.jcajce.interfaces.FrodoKEMPrivateKey;
import org.bouncycastle.jcajce.provider.asymmetric.util.NamedParameterSpecUtil;
import org.bouncycastle.jcajce.spec.FrodoKEMParameterSpec;
import org.bouncycastle.util.Exceptions;

public class BCFrodoKEMPrivateKey
    implements FrodoKEMPrivateKey, Destroyable
{
    private static final long serialVersionUID = 1L;

    private transient FrodoKEMPrivateKeyParameters params;

    private transient String algorithm;

    public BCFrodoKEMPrivateKey(
        FrodoKEMPrivateKeyParameters params)
    {
        init(params);
    }

    public BCFrodoKEMPrivateKey(PrivateKeyInfo keyInfo)
        throws IOException
    {
        init(keyInfo);
    }

    private void init(PrivateKeyInfo keyInfo)
        throws IOException
    {
        this.params = (FrodoKEMPrivateKeyParameters)PrivateKeyFactory.createKey(keyInfo);
        this.algorithm = FrodoKEMParameterSpec.fromName(params.getParameters().getName()).getName();
    }

    private void init(FrodoKEMPrivateKeyParameters params)
    {
        this.params = params;
        this.algorithm = FrodoKEMParameterSpec.fromName(params.getParameters().getName()).getName();
    }

    public boolean equals(Object o)
    {
        if (o == this)
        {
            return true;
        }

        if (o instanceof BCFrodoKEMPrivateKey)
        {
            // the parameters compare in constant time, and a destroyed key is only equal to itself
            return params.equals(((BCFrodoKEMPrivateKey)o).params);
        }

        return false;
    }

    public int hashCode()
    {
        return params.hashCode();
    }

    /**
     * @return name of the algorithm - "FRODOKEM..." followed by the parameter type.
     */
    public final String getAlgorithm()
    {
        return algorithm;
    }

    public byte[] getEncoded()
    {
        if (params.isDestroyed())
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

    /**
     * Return the parameter set of this key as a java.security.spec.NamedParameterSpec, the form the
     * JDK's own keys report through java.security.AsymmetricKey.getParams() from Java 22.
     *
     * @return a NamedParameterSpec naming the parameter set on Java 11 and later, null otherwise.
     */
    public AlgorithmParameterSpec getParams()
    {
        return NamedParameterSpecUtil.getNamedParameterSpec(getAlgorithm());
    }

    public FrodoKEMParameterSpec getParameterSpec()
    {
        return FrodoKEMParameterSpec.fromName(params.getParameters().getName());
    }

    /**
     * Destroy this key, zeroizing the secret key material it holds.
     * <p>
     * After destruction {@link #isDestroyed()} returns true and {@link #getEncoded()} throws
     * {@link IllegalStateException}.
     */
    public synchronized void destroy()
    {
        params.destroy();
    }

    public boolean isDestroyed()
    {
        return params.isDestroyed();
    }

    FrodoKEMPrivateKeyParameters getKeyParams()
    {
        return params;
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
