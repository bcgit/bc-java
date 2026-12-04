package org.bouncycastle.jcajce.provider.asymmetric.compositekem;

import java.security.AlgorithmParameters;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.InvalidParameterException;
import java.security.Key;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.CipherSpi;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.SecretKey;
import javax.crypto.ShortBufferException;
import javax.crypto.spec.SecretKeySpec;
import javax.security.auth.DestroyFailedException;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.iana.IANAObjectIdentifiers;
import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.Wrapper;
import org.bouncycastle.jcajce.CompositePrivateKey;
import org.bouncycastle.jcajce.CompositePublicKey;
import org.bouncycastle.jcajce.provider.asymmetric.util.WrapUtil;
import org.bouncycastle.jcajce.provider.util.SecurityExceptions;
import org.bouncycastle.jcajce.provider.asymmetric.util.KdfUtil;
import org.bouncycastle.jcajce.spec.KTSParameterSpec;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Exceptions;

/**
 * KEM Cipher (KTS wrap/unwrap) for Composite ML-KEM (draft-ietf-lamps-pq-composite-kem), enabling
 * composite recipients in CMS via JceKEMRecipientInfoGenerator / JceKEMEnvelopedRecipient.
 * <p>
 * The provider registers one subclass per parameter set, which only accepts a key of that set, so
 * the algorithm a caller (or a CMS KEMRecipientInfo's kem field) names is the one the key is used
 * with. The generic {@link Base} takes the composite OID from the key and accepts any of them.
 */
public class CompositeKEMCipherSpi
    extends CipherSpi
{
    private final String algorithmName;
    private final ASN1ObjectIdentifier compositeOID;

    private KTSParameterSpec kemParameterSpec;
    private CompositeMLKEMEngine engine;
    private CompositePublicKey wrapKey;
    private CompositePrivateKey unwrapKey;

    public CompositeKEMCipherSpi(String algorithmName)
    {
        this.algorithmName = algorithmName;
        this.compositeOID = null;
    }

    protected CompositeKEMCipherSpi(ASN1ObjectIdentifier compositeOID)
    {
        this.algorithmName = CompositeIndex.getAlgorithmName(compositeOID);
        this.compositeOID = compositeOID;
    }

    private void checkParameterSet(ASN1ObjectIdentifier keyOID)
        throws InvalidKeyException
    {
        if (compositeOID != null && !compositeOID.equals(keyOID))
        {
            throw new InvalidKeyException("key is not a " + algorithmName + " key");
        }
    }

    protected void engineSetMode(String mode)
        throws NoSuchAlgorithmException
    {
        throw new NoSuchAlgorithmException("Cannot support mode " + mode);
    }

    protected void engineSetPadding(String padding)
        throws NoSuchPaddingException
    {
        throw new NoSuchPaddingException("Padding " + padding + " unknown");
    }

    protected int engineGetKeySize(Key key)
    {
        return 2048; // TODO
    }

    protected int engineGetBlockSize()
    {
        return 0;
    }

    protected int engineGetOutputSize(int i)
    {
        return -1;        // can't use with update/doFinal
    }

    protected byte[] engineGetIV()
    {
        return null;
    }

    protected AlgorithmParameters engineGetParameters()
    {
        return null;
    }

    protected void engineInit(int opmode, Key key, SecureRandom random)
        throws InvalidKeyException
    {
        try
        {
            engineInit(opmode, key, (AlgorithmParameterSpec)null, random);
        }
        catch (InvalidAlgorithmParameterException e)
        {
            throw Exceptions.illegalArgumentException(e.getMessage(), e);
        }
    }

    protected void engineInit(int opmode, Key key, AlgorithmParameterSpec paramSpec, SecureRandom random)
        throws InvalidKeyException, InvalidAlgorithmParameterException
    {
        if (paramSpec == null)
        {
            kemParameterSpec = new KTSParameterSpec.Builder("AES-KWP", 256).build();
        }
        else
        {
            if (!(paramSpec instanceof KTSParameterSpec))
            {
                throw new InvalidAlgorithmParameterException(algorithmName + " can only accept KTSParameterSpec");
            }

            kemParameterSpec = (KTSParameterSpec)paramSpec;

            KdfUtil.checkKdfSupported(kemParameterSpec);
        }

        if (opmode == Cipher.WRAP_MODE)
        {
            if (key instanceof CompositePublicKey)
            {
                checkParameterSet(((CompositePublicKey)key).getAlgorithmIdentifier().getAlgorithm());
                wrapKey = (CompositePublicKey)key;
                engine = new CompositeMLKEMEngine(wrapKey.getAlgorithmIdentifier().getAlgorithm(),
                    (random != null) ? random : CryptoServicesRegistrar.getSecureRandom());
            }
            else
            {
                throw new InvalidKeyException("Only a composite public key can be used for wrapping");
            }
        }
        else if (opmode == Cipher.UNWRAP_MODE)
        {
            if (key instanceof CompositePrivateKey)
            {
                checkParameterSet(((CompositePrivateKey)key).getAlgorithmIdentifier().getAlgorithm());
                unwrapKey = (CompositePrivateKey)key;
                engine = new CompositeMLKEMEngine(unwrapKey.getAlgorithmIdentifier().getAlgorithm());
            }
            else
            {
                throw new InvalidKeyException("Only a composite private key can be used for unwrapping");
            }
        }
        else
        {
            throw new InvalidParameterException("Cipher only valid for wrapping/unwrapping");
        }
    }

    protected void engineInit(int opmode, Key key, AlgorithmParameters algorithmParameters, SecureRandom random)
        throws InvalidKeyException, InvalidAlgorithmParameterException
    {
        AlgorithmParameterSpec paramSpec = null;

        if (algorithmParameters != null)
        {
            try
            {
                paramSpec = algorithmParameters.getParameterSpec(KTSParameterSpec.class);
            }
            catch (Exception e)
            {
                throw new InvalidAlgorithmParameterException("can't handle parameter " + algorithmParameters.toString());
            }
        }

        engineInit(opmode, key, paramSpec, random);
    }

    protected byte[] engineUpdate(byte[] bytes, int i, int i1)
    {
        throw new IllegalStateException("Not supported in a wrapping mode");
    }

    protected int engineUpdate(byte[] bytes, int i, int i1, byte[] bytes1, int i2)
        throws ShortBufferException
    {
        throw new IllegalStateException("Not supported in a wrapping mode");
    }

    protected byte[] engineDoFinal(byte[] bytes, int i, int i1)
        throws IllegalBlockSizeException, BadPaddingException
    {
        throw new IllegalStateException("Not supported in a wrapping mode");
    }

    protected int engineDoFinal(byte[] bytes, int i, int i1, byte[] bytes1, int i2)
        throws ShortBufferException, IllegalBlockSizeException, BadPaddingException
    {
        throw new IllegalStateException("Not supported in a wrapping mode");
    }

    protected byte[] engineWrap(Key key)
        throws IllegalBlockSizeException, InvalidKeyException
    {
        byte[] encoded = key.getEncoded();
        if (encoded == null)
        {
            throw new InvalidKeyException("Cannot wrap key, null encoding.");
        }

        SecretWithEncapsulation secEnc = null;
        try
        {
            secEnc = engine.encapsulate(wrapKey);

            Wrapper kWrap = WrapUtil.getKeyWrapper(kemParameterSpec, secEnc.getSecret());

            byte[] encapsulation = secEnc.getEncapsulation();

            byte[] keyToWrap = key.getEncoded();

            try
            {
                return Arrays.concatenate(encapsulation, kWrap.wrap(keyToWrap, 0, keyToWrap.length));
            }
            finally
            {
                Arrays.clear(keyToWrap);
            }
        }
        catch (IllegalArgumentException e)
        {
            throw SecurityExceptions.illegalBlockSizeException("unable to generate KTS secret: " + e.getMessage(), e);
        }
        finally
        {
            try
            {
                if (secEnc != null)
                {
                    secEnc.destroy();
                }
            }
            catch (DestroyFailedException e)
            {
                // ignore
            }
        }
    }

    protected Key engineUnwrap(byte[] wrappedKey, String wrappedKeyAlgorithm, int wrappedKeyType)
        throws InvalidKeyException, NoSuchAlgorithmException
    {
        if (wrappedKeyType != Cipher.SECRET_KEY)
        {
            throw new InvalidKeyException("only SECRET_KEY supported");
        }

        byte[] secret = null;
        try
        {
            int encapsulationLength = engine.getEncapsulationLength(unwrapKey);

            // Arrays.copyOfRange zero-pads a range that runs off the end, so without this the
            // decapsulation would run on a padded encapsulation and fail later and less clearly.
            if (wrappedKey.length < encapsulationLength)
            {
                throw new InvalidKeyException("malformed composite KEM ciphertext: shorter than the encapsulation");
            }

            secret = engine.decapsulate(unwrapKey, Arrays.copyOfRange(wrappedKey, 0, encapsulationLength));

            Wrapper kWrap = WrapUtil.getKeyUnwrapper(kemParameterSpec, secret);

            byte[] keyEncBytes = Arrays.copyOfRange(wrappedKey, encapsulationLength, wrappedKey.length);

            return new SecretKeySpec(kWrap.unwrap(keyEncBytes, 0, keyEncBytes.length), wrappedKeyAlgorithm);
        }
        catch (InvalidCipherTextException e)
        {
            throw SecurityExceptions.invalidKeyException("unable to extract KTS secret: " + e.getMessage(), e);
        }
        catch (InvalidKeyException e)
        {
            throw e;
        }
        catch (Exception e)
        {
            throw SecurityExceptions.invalidKeyException("unable to extract KTS secret: " + e.getMessage(), e);
        }
        finally
        {
            Arrays.clear(secret);
        }
    }

    public static class Base
        extends CompositeKEMCipherSpi
    {
        public Base()
        {
            super("COMPOSITE-KEM");
        }
    }

    public static class MLKEM768_RSA2048_SHA3_256
        extends CompositeKEMCipherSpi
    {
        public MLKEM768_RSA2048_SHA3_256()
        {
            super(IANAObjectIdentifiers.id_MLKEM768_RSA2048_SHA3_256);
        }
    }

    public static class MLKEM768_RSA3072_SHA3_256
        extends CompositeKEMCipherSpi
    {
        public MLKEM768_RSA3072_SHA3_256()
        {
            super(IANAObjectIdentifiers.id_MLKEM768_RSA3072_SHA3_256);
        }
    }

    public static class MLKEM768_RSA4096_SHA3_256
        extends CompositeKEMCipherSpi
    {
        public MLKEM768_RSA4096_SHA3_256()
        {
            super(IANAObjectIdentifiers.id_MLKEM768_RSA4096_SHA3_256);
        }
    }

    public static class MLKEM768_X25519_SHA3_256
        extends CompositeKEMCipherSpi
    {
        public MLKEM768_X25519_SHA3_256()
        {
            super(IANAObjectIdentifiers.id_MLKEM768_X25519_SHA3_256);
        }
    }

    public static class MLKEM768_ECDH_P256_SHA3_256
        extends CompositeKEMCipherSpi
    {
        public MLKEM768_ECDH_P256_SHA3_256()
        {
            super(IANAObjectIdentifiers.id_MLKEM768_ECDH_P256_SHA3_256);
        }
    }

    public static class MLKEM768_ECDH_P384_SHA3_256
        extends CompositeKEMCipherSpi
    {
        public MLKEM768_ECDH_P384_SHA3_256()
        {
            super(IANAObjectIdentifiers.id_MLKEM768_ECDH_P384_SHA3_256);
        }
    }

    public static class MLKEM768_ECDH_brainpoolP256r1_SHA3_256
        extends CompositeKEMCipherSpi
    {
        public MLKEM768_ECDH_brainpoolP256r1_SHA3_256()
        {
            super(IANAObjectIdentifiers.id_MLKEM768_ECDH_brainpoolP256r1_SHA3_256);
        }
    }

    public static class MLKEM1024_RSA3072_SHA3_256
        extends CompositeKEMCipherSpi
    {
        public MLKEM1024_RSA3072_SHA3_256()
        {
            super(IANAObjectIdentifiers.id_MLKEM1024_RSA3072_SHA3_256);
        }
    }

    public static class MLKEM1024_ECDH_P384_SHA3_256
        extends CompositeKEMCipherSpi
    {
        public MLKEM1024_ECDH_P384_SHA3_256()
        {
            super(IANAObjectIdentifiers.id_MLKEM1024_ECDH_P384_SHA3_256);
        }
    }

    public static class MLKEM1024_ECDH_brainpoolP384r1_SHA3_256
        extends CompositeKEMCipherSpi
    {
        public MLKEM1024_ECDH_brainpoolP384r1_SHA3_256()
        {
            super(IANAObjectIdentifiers.id_MLKEM1024_ECDH_brainpoolP384r1_SHA3_256);
        }
    }

    public static class MLKEM1024_X448_SHA3_256
        extends CompositeKEMCipherSpi
    {
        public MLKEM1024_X448_SHA3_256()
        {
            super(IANAObjectIdentifiers.id_MLKEM1024_X448_SHA3_256);
        }
    }

    public static class MLKEM1024_ECDH_P521_SHA3_256
        extends CompositeKEMCipherSpi
    {
        public MLKEM1024_ECDH_P521_SHA3_256()
        {
            super(IANAObjectIdentifiers.id_MLKEM1024_ECDH_P521_SHA3_256);
        }
    }
}
