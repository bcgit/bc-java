package org.bouncycastle.pqc.jcajce.provider.mayo;

import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.security.PrivateKey;
import java.security.spec.AlgorithmParameterSpec;

import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.jcajce.provider.asymmetric.util.NamedParameterSpecUtil;
import org.bouncycastle.pqc.crypto.mayo.MayoPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.util.PrivateKeyFactory;
import org.bouncycastle.pqc.crypto.util.PrivateKeyInfoFactory;
import org.bouncycastle.pqc.jcajce.interfaces.MayoKey;
import org.bouncycastle.pqc.jcajce.spec.MayoParameterSpec;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Strings;

public class BCMayoPrivateKey
    implements PrivateKey, MayoKey
{
    private static final long serialVersionUID = 1L;

    private transient MayoPrivateKeyParameters params;
    private transient ASN1Set attributes;

    public BCMayoPrivateKey(
        MayoPrivateKeyParameters params)
    {
        this.params = params;
    }

    public BCMayoPrivateKey(PrivateKeyInfo keyInfo)
        throws IOException
    {
        init(keyInfo);
    }

    private void init(PrivateKeyInfo keyInfo)
        throws IOException
    {
        this.attributes = keyInfo.getAttributes();
        this.params = (MayoPrivateKeyParameters) PrivateKeyFactory.createKey(keyInfo);
    }

    /**
     * Compare this private key with another object.
     *
     * @param o the other object
     * @return the result of the comparison
     */
    public boolean equals(Object o)
    {
        if (o == this)
        {
            return true;
        }

        if (o instanceof BCMayoPrivateKey)
        {
            BCMayoPrivateKey otherKey = (BCMayoPrivateKey)o;

            // MAYO-1 and MAYO-2 seeds are both 24 bytes, so the same seed can be a key of two sets.
            // '&' rather than '&&', so the secret compare runs whatever the parameter sets are.
            return params.getParameters() == otherKey.params.getParameters()
                & Arrays.constantTimeAreEqual(params.getEncoded(), otherKey.params.getEncoded());
        }

        return false;
    }

    public int hashCode()
    {
        // the seed is secret, and a key read without its public key would have to derive it from the
        // seed, as long a job as generating a key pair, so the hash code is the parameter set's.
        return getAlgorithm().hashCode();
    }

    /**
     * @return name of the algorithm - "MAYO-1", "MAYO-2", "MAYO-3" or "MAYO-5", the key's parameter set
     */
    public final String getAlgorithm()
    {
        return Strings.toUpperCase(params.getParameters().getName());
    }

    public byte[] getEncoded()
    {

        try
        {
            PrivateKeyInfo pki = PrivateKeyInfoFactory.createPrivateKeyInfo(params, attributes);

            return pki.getEncoded();
        }
        catch (IOException e)
        {
            return null;
        }
    }

    /**
     * Return the parameter set of this key as a java.security.spec.NamedParameterSpec, the form the
     * JDK's own keys report through java.security.AsymmetricKey.getParams() from Java 22.
     *
     * @return a NamedParameterSpec naming the parameter set on Java 11 and later, null otherwise.
     */
    public AlgorithmParameterSpec getParams()
    {
        return NamedParameterSpecUtil.getNamedParameterSpec(getParameterSpec().getName());
    }

    public MayoParameterSpec getParameterSpec()
    {
        return MayoParameterSpec.fromName(params.getParameters().getName());
    }

    public String getFormat()
    {
        return "PKCS#8";
    }

    MayoPrivateKeyParameters getKeyParams()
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

        out.writeObject(this.getEncoded());
    }
}

