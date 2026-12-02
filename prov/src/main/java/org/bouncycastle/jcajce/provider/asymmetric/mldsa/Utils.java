package org.bouncycastle.jcajce.provider.asymmetric.mldsa;

import java.security.InvalidKeyException;
import java.security.Key;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.HashMap;
import java.util.Map;

import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.jcajce.provider.util.SecurityExceptions;
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;

class Utils
{
    private static final MLDSAKeyFactorySpi keyFactory = new MLDSAKeyFactorySpi.Hash();

    private static Map parameters = new HashMap();

    static
    {
        parameters.put(MLDSAParameterSpec.ml_dsa_44.getName(), MLDSAParameters.ml_dsa_44);
        parameters.put(MLDSAParameterSpec.ml_dsa_65.getName(), MLDSAParameters.ml_dsa_65);
        parameters.put(MLDSAParameterSpec.ml_dsa_87.getName(), MLDSAParameters.ml_dsa_87);
        parameters.put(MLDSAParameterSpec.ml_dsa_44_with_sha512.getName(), MLDSAParameters.ml_dsa_44_with_sha512);
        parameters.put(MLDSAParameterSpec.ml_dsa_65_with_sha512.getName(), MLDSAParameters.ml_dsa_65_with_sha512);
        parameters.put(MLDSAParameterSpec.ml_dsa_87_with_sha512.getName(), MLDSAParameters.ml_dsa_87_with_sha512);
    }

    static MLDSAParameters getParameters(String paramName)
    {
        return (MLDSAParameters)parameters.get(paramName);
    }

    /**
     * Return the BC form of an ML-DSA public key, converting a key from another provider (such as the JDK's
     * own, from Java 24) via its X.509 encoding.
     *
     * @param key the key to convert.
     * @return a BCMLDSAPublicKey for the same key.
     * @throws InvalidKeyException if key is not an ML-DSA public key.
     */
    static BCMLDSAPublicKey toBCPublicKey(PublicKey key)
        throws InvalidKeyException
    {
        if (key instanceof BCMLDSAPublicKey)
        {
            return (BCMLDSAPublicKey)key;
        }

        Key bcKey = translate(key, "unknown public key passed to ML-DSA");
        if (!(bcKey instanceof BCMLDSAPublicKey))
        {
            throw new InvalidKeyException("unknown public key passed to ML-DSA");
        }

        return (BCMLDSAPublicKey)bcKey;
    }

    /**
     * Return the BC form of an ML-DSA private key, converting a key from another provider (such as the JDK's
     * own, from Java 24) via its PKCS#8 encoding. A key that cannot be exported, such as one held in a token,
     * is refused.
     *
     * @param key the key to convert.
     * @return a BCMLDSAPrivateKey for the same key.
     * @throws InvalidKeyException if key is not an extractable ML-DSA private key.
     */
    static BCMLDSAPrivateKey toBCPrivateKey(PrivateKey key)
        throws InvalidKeyException
    {
        if (key instanceof BCMLDSAPrivateKey)
        {
            return (BCMLDSAPrivateKey)key;
        }

        Key bcKey = translate(key, "unknown private key passed to ML-DSA");
        if (!(bcKey instanceof BCMLDSAPrivateKey))
        {
            throw new InvalidKeyException("unknown private key passed to ML-DSA");
        }

        return (BCMLDSAPrivateKey)bcKey;
    }

    private static Key translate(Key key, String message)
        throws InvalidKeyException
    {
        try
        {
            return keyFactory.engineTranslateKey(key);
        }
        catch (InvalidKeyException e)
        {
            throw SecurityExceptions.invalidKeyException(message, e);
        }
        catch (RuntimeException e)
        {
            // a provider key may refuse getFormat() or getEncoded() outright.
            throw SecurityExceptions.invalidKeyException(message, e);
        }
    }
}
