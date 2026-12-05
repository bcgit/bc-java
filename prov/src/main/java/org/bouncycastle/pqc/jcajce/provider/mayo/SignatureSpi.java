package org.bouncycastle.pqc.jcajce.provider.mayo;

import java.io.ByteArrayOutputStream;
import java.security.InvalidKeyException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.SignatureException;
import java.security.spec.AlgorithmParameterSpec;

import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.jcajce.provider.asymmetric.util.BaseInitRandomSignature;
import org.bouncycastle.jcajce.provider.util.SecurityExceptions;
import org.bouncycastle.pqc.crypto.mayo.MayoParameters;
import org.bouncycastle.pqc.crypto.mayo.MayoSigner;
import org.bouncycastle.util.Strings;

public class SignatureSpi
    extends BaseInitRandomSignature
{
    private final ByteArrayOutputStream bOut;
    private final MayoSigner signer;
    private final MayoParameters parameters;
    private boolean initialised;

    protected SignatureSpi(MayoSigner signer)
    {
        super("Mayo");

        this.bOut = new ByteArrayOutputStream();
        this.signer = signer;
        this.parameters = null;
    }

    protected SignatureSpi(MayoSigner signer, MayoParameters parameters)
    {
        super(Strings.toUpperCase(parameters.getName()));
        this.parameters = parameters;

        this.bOut = new ByteArrayOutputStream();
        this.signer = signer;
    }

    protected void engineInitVerify(PublicKey publicKey)
        throws InvalidKeyException
    {
        // as in signInit
        uninitialise();

        if (!(publicKey instanceof BCMayoPublicKey))
        {
            try
            {
                publicKey = new BCMayoPublicKey(SubjectPublicKeyInfo.getInstance(publicKey.getEncoded()));
            }
            catch (Exception e)
            {
                throw SecurityExceptions.invalidKeyException("unknown public key passed to Mayo: " + e.getMessage(), e);
            }
        }

        BCMayoPublicKey key = (BCMayoPublicKey)publicKey;

        if (parameters != null)
        {
            String canonicalAlg = Strings.toUpperCase(parameters.getName());
            if (!canonicalAlg.equals(key.getAlgorithm()))
            {
                throw new InvalidKeyException("signature configured for " + canonicalAlg);
            }
        }

        signer.init(false, key.getKeyParams());
        initialised = true;
    }

    protected void signInit(PrivateKey privateKey, SecureRandom random)
        throws InvalidKeyException
    {
        // Signature records an init only once it succeeds, so a refused one must not leave the old key usable
        uninitialise();

        if (privateKey instanceof BCMayoPrivateKey)
        {
            BCMayoPrivateKey key = (BCMayoPrivateKey)privateKey;
            CipherParameters param = key.getKeyParams();

            if (parameters != null)
            {
                String canonicalAlg = Strings.toUpperCase(parameters.getName());
                if (!canonicalAlg.equals(key.getAlgorithm()))
                {
                    throw new InvalidKeyException("signature configured for " + canonicalAlg);
                }
            }

            if (random != null)
            {
                signer.init(true, new ParametersWithRandom(param, random));
            }
            else
            {
                signer.init(true, param);
            }
            initialised = true;
        }
        else
        {
            throw new InvalidKeyException("unknown private key passed to Mayo");
        }
    }

    private void uninitialise()
    {
        initialised = false;
        bOut.reset();
    }

    private void checkInitialised()
        throws SignatureException
    {
        if (!initialised)
        {
            throw new SignatureException("Mayo signature not initialised");
        }
    }

    protected void engineUpdate(byte b)
        throws SignatureException
    {
        checkInitialised();
        bOut.write(b);
    }

    protected void engineUpdate(byte[] b, int off, int len)
        throws SignatureException
    {
        checkInitialised();
        bOut.write(b, off, len);
    }

    protected byte[] engineSign()
        throws SignatureException
    {
        checkInitialised();
        try
        {
            byte[] message = bOut.toByteArray();

            bOut.reset();

            return signer.generateSignature(message);
        }
        catch (Exception e)
        {
            throw SecurityExceptions.signatureException(e.toString(), e);
        }
    }

    protected boolean engineVerify(byte[] sigBytes)
        throws SignatureException
    {
        checkInitialised();
        byte[] message = bOut.toByteArray();

        bOut.reset();

        return signer.verifySignature(message, sigBytes);
    }

    protected void engineSetParameter(AlgorithmParameterSpec params)
    {
        // TODO
        throw new UnsupportedOperationException("engineSetParameter unsupported");
    }

    /**
     * @deprecated replaced with #engineSetParameter(java.security.spec.AlgorithmParameterSpec)
     */
    protected void engineSetParameter(String param, Object value)
    {
        throw new UnsupportedOperationException("engineSetParameter unsupported");
    }

    /**
     * @deprecated
     */
    protected Object engineGetParameter(String param)
    {
        throw new UnsupportedOperationException("engineGetParameter unsupported");
    }

    public static class Base
        extends org.bouncycastle.pqc.jcajce.provider.mayo.SignatureSpi
    {
        public Base()
        {
            super(new MayoSigner());
        }
    }

    public static class Mayo1
        extends org.bouncycastle.pqc.jcajce.provider.mayo.SignatureSpi
    {
        public Mayo1()
        {
            super(new MayoSigner(), MayoParameters.mayo1);
        }
    }

    public static class Mayo2
        extends org.bouncycastle.pqc.jcajce.provider.mayo.SignatureSpi
    {
        public Mayo2()
        {
            super(new MayoSigner(), MayoParameters.mayo2);
        }
    }

    public static class Mayo3
        extends org.bouncycastle.pqc.jcajce.provider.mayo.SignatureSpi
    {
        public Mayo3()
        {
            super(new MayoSigner(), MayoParameters.mayo3);
        }
    }

    public static class Mayo5
        extends org.bouncycastle.pqc.jcajce.provider.mayo.SignatureSpi
    {
        public Mayo5()
        {
            super(new MayoSigner(), MayoParameters.mayo5);
        }
    }
}

