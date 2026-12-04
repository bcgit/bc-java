package org.bouncycastle.cms.jcajce;

import java.security.PrivateKey;

import org.bouncycastle.asn1.edec.EdECObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;

/**
 * Finds the AlgorithmIdentifier of a recipient's private key. A token (HSM) key has no encoding, so its
 * algorithm is described from the key's name instead.
 * <p>
 * Version hook: JDK 1.4 copy of src/main/java's, without the EC branch (no java.security.interfaces.EC* types);
 * keep the signature in step with it.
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
}
