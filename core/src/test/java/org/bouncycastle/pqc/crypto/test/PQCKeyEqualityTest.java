package org.bouncycastle.pqc.crypto.test;

import java.security.SecureRandom;

import javax.security.auth.DestroyFailedException;
import javax.security.auth.Destroyable;

import junit.framework.TestCase;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.generators.FrodoKEMKeyPairGenerator;
import org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator;
import org.bouncycastle.crypto.generators.MLKEMKeyPairGenerator;
import org.bouncycastle.crypto.params.FrodoKEMKeyGenerationParameters;
import org.bouncycastle.crypto.params.FrodoKEMParameters;
import org.bouncycastle.crypto.params.FrodoKEMPrivateKeyParameters;
import org.bouncycastle.crypto.params.FrodoKEMPublicKeyParameters;
import org.bouncycastle.crypto.params.MLDSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.params.MLKEMKeyGenerationParameters;
import org.bouncycastle.crypto.params.MLKEMParameters;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters;
import org.bouncycastle.pqc.crypto.falcon.FalconKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.falcon.FalconKeyPairGenerator;
import org.bouncycastle.pqc.crypto.falcon.FalconParameters;
import org.bouncycastle.pqc.crypto.falcon.FalconPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.falcon.FalconPublicKeyParameters;

/**
 * Value equality and hash codes of the ML-DSA, ML-KEM, FrodoKEM and Falcon key parameters: equal keys hash alike,
 * a private key hashes like its public key, and a private key's hash code survives destroy().
 */
public class PQCKeyEqualityTest
    extends TestCase
{
    private static final SecureRandom random = new SecureRandom();

    public void testMLDSA()
    {
        MLDSAKeyPairGenerator kpg = new MLDSAKeyPairGenerator();
        kpg.init(new MLDSAKeyGenerationParameters(random, MLDSAParameters.ml_dsa_65));
        AsymmetricCipherKeyPair kp = kpg.generateKeyPair();
        MLDSAPublicKeyParameters pub = (MLDSAPublicKeyParameters)kp.getPublic();
        MLDSAPrivateKeyParameters priv = (MLDSAPrivateKeyParameters)kp.getPrivate();

        MLDSAPublicKeyParameters pubCopy = new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, pub.getEncoded());
        MLDSAPrivateKeyParameters privSeed = new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, priv.getSeed());
        MLDSAPrivateKeyParameters privExpanded = new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, priv.getEncoded());

        checkPublic(pub, pubCopy, priv);
        checkPublic(pub, priv.getPublicKeyParameters(), priv);
        // seed and expanded forms of the same key are equal
        checkPrivate(priv, privSeed, pub);
        checkPrivate(priv, privExpanded, pub);
        checkPrivate(priv, priv.withPreferredFormat(MLDSAPrivateKeyParameters.SEED_ONLY), pub);

        // the same key bytes under the pre-hash parameter set are a different key
        assertFalse(pub.equals(new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65_with_sha512, pub.getEncoded())));
        assertFalse(priv.equals(new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65_with_sha512, priv.getEncoded())));

        AsymmetricCipherKeyPair other = kpg.generateKeyPair();
        assertFalse(pub.equals(other.getPublic()));
        assertFalse(priv.equals(other.getPrivate()));

        checkDestroy(priv, privExpanded);
    }

    public void testMLKEM()
    {
        MLKEMKeyPairGenerator kpg = new MLKEMKeyPairGenerator();
        kpg.init(new MLKEMKeyGenerationParameters(random, MLKEMParameters.ml_kem_768));
        AsymmetricCipherKeyPair kp = kpg.generateKeyPair();
        MLKEMPublicKeyParameters pub = (MLKEMPublicKeyParameters)kp.getPublic();
        MLKEMPrivateKeyParameters priv = (MLKEMPrivateKeyParameters)kp.getPrivate();

        MLKEMPublicKeyParameters pubCopy = new MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, pub.getEncoded());
        MLKEMPrivateKeyParameters privSeed = new MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, priv.getSeed());
        MLKEMPrivateKeyParameters privExpanded = new MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, priv.getEncoded());

        checkPublic(pub, pubCopy, priv);
        checkPublic(pub, priv.getPublicKeyParameters(), priv);
        checkPrivate(priv, privSeed, pub);
        checkPrivate(priv, privExpanded, pub);
        checkPrivate(priv, priv.withPreferredFormat(MLKEMPrivateKeyParameters.SEED_ONLY), pub);

        AsymmetricCipherKeyPair other = kpg.generateKeyPair();
        assertFalse(pub.equals(other.getPublic()));
        assertFalse(priv.equals(other.getPrivate()));

        checkDestroy(priv, privExpanded);
    }

    public void testFrodoKEM()
    {
        FrodoKEMKeyPairGenerator kpg = new FrodoKEMKeyPairGenerator();
        kpg.init(new FrodoKEMKeyGenerationParameters(random, FrodoKEMParameters.frodokem976shake));
        AsymmetricCipherKeyPair kp = kpg.generateKeyPair();
        FrodoKEMPublicKeyParameters pub = (FrodoKEMPublicKeyParameters)kp.getPublic();
        FrodoKEMPrivateKeyParameters priv = (FrodoKEMPrivateKeyParameters)kp.getPrivate();

        FrodoKEMPublicKeyParameters pubCopy = new FrodoKEMPublicKeyParameters(FrodoKEMParameters.frodokem976shake, pub.getEncoded());
        FrodoKEMPrivateKeyParameters privCopy = new FrodoKEMPrivateKeyParameters(FrodoKEMParameters.frodokem976shake, priv.getEncoded());

        checkPublic(pub, pubCopy, priv);
        checkPrivate(priv, privCopy, pub);

        // same sizes, different parameter set
        assertFalse(pub.equals(new FrodoKEMPublicKeyParameters(FrodoKEMParameters.frodokem976aes, pub.getEncoded())));
        assertFalse(priv.equals(new FrodoKEMPrivateKeyParameters(FrodoKEMParameters.frodokem976aes, priv.getEncoded())));

        AsymmetricCipherKeyPair other = kpg.generateKeyPair();
        assertFalse(pub.equals(other.getPublic()));
        assertFalse(priv.equals(other.getPrivate()));

        checkDestroy(priv, privCopy);
    }

    public void testFalcon()
    {
        FalconKeyPairGenerator kpg = new FalconKeyPairGenerator();
        kpg.init(new FalconKeyGenerationParameters(random, FalconParameters.falcon_512));
        AsymmetricCipherKeyPair kp = kpg.generateKeyPair();
        FalconPublicKeyParameters pub = (FalconPublicKeyParameters)kp.getPublic();
        FalconPrivateKeyParameters priv = (FalconPrivateKeyParameters)kp.getPrivate();

        FalconPublicKeyParameters pubCopy = new FalconPublicKeyParameters(FalconParameters.falcon_512, pub.getH());
        // no retained public key: the hash code needs the public key derived
        FalconPrivateKeyParameters privNoPk = new FalconPrivateKeyParameters(FalconParameters.falcon_512,
            priv.getSpolyf(), priv.getG(), priv.getSpolyF(), null);

        checkPublic(pub, pubCopy, priv);
        checkPrivate(priv, privNoPk, pub);

        AsymmetricCipherKeyPair other = kpg.generateKeyPair();
        assertFalse(pub.equals(other.getPublic()));
        assertFalse(priv.equals(other.getPrivate()));
    }

    private static void checkPublic(Object pub, Object pubCopy, Object priv)
    {
        assertNotSame(pub, pubCopy);
        assertEquals(pub, pubCopy);
        assertEquals(pub.hashCode(), pubCopy.hashCode());
        assertEquals(pub.hashCode(), priv.hashCode());
        assertFalse(pub.equals(priv));
        assertFalse(priv.equals(pub));
    }

    private static void checkPrivate(Object priv, Object privCopy, Object pub)
    {
        assertNotSame(priv, privCopy);
        assertEquals(priv, privCopy);
        assertEquals(privCopy, priv);
        assertEquals(priv.hashCode(), privCopy.hashCode());
        assertEquals(pub.hashCode(), privCopy.hashCode());
    }

    private static void checkDestroy(Destroyable priv, Destroyable privCopy)
    {
        int hashCode = privCopy.hashCode();
        try
        {
            privCopy.destroy();
        }
        catch (DestroyFailedException e)
        {
            fail(e.toString());
        }

        // a destroyed key keeps its hash code, so it can still be found and removed from a hash set
        assertEquals(hashCode, privCopy.hashCode());
        assertEquals(privCopy, privCopy);
        assertFalse(privCopy.equals(priv));
        assertFalse(priv.equals(privCopy));
    }
}
