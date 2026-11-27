package org.bouncycastle.cms.jcajce;

import java.io.IOException;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.interfaces.ECPrivateKey;
import java.security.spec.ECParameterSpec;

import org.bouncycastle.asn1.edec.EdECObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x9.X962Parameters;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.jcajce.util.DefaultJcaJceHelper;
import org.bouncycastle.util.Exceptions;

/**
 * Finds the AlgorithmIdentifier of a recipient's private key. A token (HSM) key has no encoding, so its
 * algorithm is described from the key's parameters or name instead.
 * <p>
 * Version hook: the jdk1.4 copy (no java.security.interfaces.EC* types) must keep the same signature.
 */
class RecipientKeyAlgorithms
{
    static AlgorithmIdentifier getAlgorithmIdentifier(PrivateKey key)
    {
        byte[] encoded = key.getEncoded();
        if (encoded != null)
        {
            return PrivateKeyInfo.getInstance(encoded).getPrivateKeyAlgorithm();
        }

        if (key instanceof ECPrivateKey)
        {
            return new AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey,
                getECParameters(((ECPrivateKey)key).getParams()));
        }

        String algorithm = key.getAlgorithm();
        if ("X25519".equalsIgnoreCase(algorithm))
        {
            return new AlgorithmIdentifier(EdECObjectIdentifiers.id_X25519);
        }
        if ("X448".equalsIgnoreCase(algorithm))
        {
            return new AlgorithmIdentifier(EdECObjectIdentifiers.id_X448);
        }

        throw new IllegalStateException("cannot determine the algorithm identifier of a " + algorithm
            + " private key with no encoding: use setPrivateKeyAlgorithmIdentifier()");
    }

    private static X962Parameters getECParameters(ECParameterSpec spec)
    {
        if (spec == null)
        {
            throw new IllegalStateException("EC private key with no encoding has no parameters: use setPrivateKeyAlgorithmIdentifier()");
        }

        try
        {
            AlgorithmParameters params = new DefaultJcaJceHelper().createAlgorithmParameters("EC");

            params.init(spec);

            return X962Parameters.getInstance(params.getEncoded());
        }
        catch (GeneralSecurityException e)
        {
            throw Exceptions.illegalStateException("unable to encode EC private key parameters: " + e.getMessage(), e);
        }
        catch (IOException e)
        {
            throw Exceptions.illegalStateException("unable to encode EC private key parameters: " + e.getMessage(), e);
        }
    }
}
