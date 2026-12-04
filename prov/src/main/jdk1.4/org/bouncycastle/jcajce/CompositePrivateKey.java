package org.bouncycastle.jcajce;

import java.io.IOException;
import java.security.PrivateKey;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import javax.security.auth.DestroyFailedException;
import javax.security.auth.Destroyable;

import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.internal.asn1.misc.MiscObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.util.Integers;

/**
 * A composite private key class.
 */
public class CompositePrivateKey
    implements PrivateKey, Destroyable
{
    private final List<PrivateKey> keys;

    private Integer destroyedHashCode;

    /**
     * Create a composite key containing a single private key.
     *
     * @param keys the private keys the composite private key wraps.
     */
    public CompositePrivateKey(PrivateKey[] keys)
    {
        if (keys == null || keys.length == 0)
        {
            throw new IllegalArgumentException("at least one public key must be provided");
        }

        List<PrivateKey> keyList = new ArrayList<PrivateKey>(keys.length);
        for (int i = 0; i != keys.length; i++)
        {
            keyList.add(keys[i]);
        }
        this.keys = Collections.unmodifiableList(keyList);
    }

    /**
     * Return a list of the component private keys making up this composite.
     * 
     * @return an immutable list of private keys.
     */
    public List<PrivateKey> getPrivateKeys()
    {
        return keys;
    }

    public String getAlgorithm()
    {
        return "Composite";
    }

    public String getFormat()
    {
        return "PKCS#8";
    }

    public byte[] getEncoded()
    {
        if (hasDestroyedComponent())
        {
            throw new IllegalStateException("key destroyed");
        }

        ASN1EncodableVector v = new ASN1EncodableVector();

        for (int i = 0; i != keys.size(); i++)
        {
            v.add(PrivateKeyInfo.getInstance(((PrivateKey)keys.get(i)).getEncoded()));
        }

        try
        {
            return new PrivateKeyInfo(
                new AlgorithmIdentifier(MiscObjectIdentifiers.id_alg_composite), new DERSequence(v)).getEncoded(ASN1Encoding.DER);
        }
        catch (IOException e)
        {
            throw new IllegalStateException("unable to encode composite key: " + e.getMessage());
        }
    }

    public int hashCode()
    {
        synchronized (keys)
        {
            if (destroyedHashCode != null)
            {
                return destroyedHashCode.intValue();
            }
        }

        return keys.hashCode();
    }

    public boolean equals(Object o)
    {
        if (o == this)
        {
            return true;
        }

        if (o instanceof CompositePrivateKey)
        {
            // a destroyed key no longer exposes its value, so it is only equal to itself.
            if (hasDestroyedComponent() || ((CompositePrivateKey)o).hasDestroyedComponent())
            {
                return false;
            }

            return keys.equals(((CompositePrivateKey)o).keys);
        }

        return false;
    }

    /**
     * Destroy this key by destroying each of its component keys.
     * <p>
     * The components are the keys returned by {@link #getPrivateKeys()}, the objects the composite
     * was built from, so they are destroyed as well. Every component is attempted; if one is not {@link Destroyable}, or
     * fails to destroy, a {@link DestroyFailedException} is thrown once the others have been destroyed.
     *
     * @throws DestroyFailedException if a component key could not be destroyed.
     */
    public void destroy()
        throws DestroyFailedException
    {
        synchronized (keys)
        {
            if (destroyedHashCode == null)
            {
                // freeze the hash before the components go, so hash containers holding this key keep working.
                try
                {
                    destroyedHashCode = Integers.valueOf(keys.hashCode());
                }
                catch (RuntimeException e)
                {
                    destroyedHashCode = Integers.valueOf(-1);
                }
            }
        }

        String failed = null;
        for (int i = 0; i != keys.size(); i++)
        {
            PrivateKey key = (PrivateKey)keys.get(i);
            try
            {
                if (key instanceof Destroyable)
                {
                    ((Destroyable)key).destroy();
                }
                else
                {
                    failed = key.getAlgorithm();
                }
            }
            catch (DestroyFailedException e)
            {
                failed = key.getAlgorithm();
            }
        }

        if (failed != null)
        {
            throw new DestroyFailedException("unable to destroy component key: " + failed);
        }
    }

    /**
     * Return true if every component key has been destroyed.
     *
     * @return true if this key is destroyed, false otherwise.
     */
    public boolean isDestroyed()
    {
        for (int i = 0; i != keys.size(); i++)
        {
            Object key = keys.get(i);
            if (!(key instanceof Destroyable) || !((Destroyable)key).isDestroyed())
            {
                return false;
            }
        }

        return true;
    }

    private boolean hasDestroyedComponent()
    {
        for (int i = 0; i != keys.size(); i++)
        {
            Object key = keys.get(i);
            if (key instanceof Destroyable && ((Destroyable)key).isDestroyed())
            {
                return true;
            }
        }

        return false;
    }
}
