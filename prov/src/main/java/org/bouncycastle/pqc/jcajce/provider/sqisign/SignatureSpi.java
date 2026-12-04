package org.bouncycastle.pqc.jcajce.provider.sqisign;

import java.io.ByteArrayOutputStream;
import java.security.InvalidKeyException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.SignatureException;
import java.security.spec.AlgorithmParameterSpec;

import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.jcajce.provider.asymmetric.util.BaseInitRandomSignatureSpi;
import org.bouncycastle.jcajce.provider.util.SecurityExceptions;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.pqc.crypto.sqisign.SQIsignParameters;
import org.bouncycastle.pqc.crypto.sqisign.SQIsignSigner;

public class SignatureSpi
    extends BaseInitRandomSignatureSpi
{
    private final ByteArrayOutputStream bOut;
    private final SQIsignSigner signer;
    private final SQIsignParameters parameters;
    private boolean initialised;

    protected SignatureSpi(SQIsignSigner signer)
    {
        this.bOut = new ByteArrayOutputStream();
        this.signer = signer;
        this.parameters = null;
    }

    protected SignatureSpi(SQIsignSigner signer, SQIsignParameters parameters)
    {
        this.bOut = new ByteArrayOutputStream();
        this.signer = signer;
        this.parameters = parameters;
    }

    protected void engineInitVerify(PublicKey publicKey)
        throws InvalidKeyException
    {
        // as in signInit
        uninitialise();

        if (!(publicKey instanceof BCSQIsignPublicKey))
        {
            try
            {
                publicKey = new BCSQIsignPublicKey(SubjectPublicKeyInfo.getInstance(publicKey.getEncoded()));
            }
            catch (Exception e)
            {
                throw SecurityExceptions.invalidKeyException("unknown public key passed to SQIsign", e);
            }
        }

        BCSQIsignPublicKey key = (BCSQIsignPublicKey)publicKey;

        if (parameters != null)
        {
            String canonicalAlg = parameters.getName();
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
        // the previous key is dropped before the new one is examined: java.security.Signature records an init only once
        // it has succeeded, so after a refused one it goes on calling update(), sign() and verify() here, and they must
        // then refuse rather than go on under the key of the init before
        uninitialise();

        if (!(privateKey instanceof BCSQIsignPrivateKey))
        {
            // a key from another provider is converted from its PKCS#8 encoding, as engineInitVerify converts a
            // public key; one that cannot be exported, such as a key held in a token, is refused
            try
            {
                privateKey = new BCSQIsignPrivateKey(PrivateKeyInfo.getInstance(privateKey.getEncoded()));
            }
            catch (Exception e)
            {
                throw SecurityExceptions.invalidKeyException("unknown private key passed to SQIsign", e);
            }
        }

        BCSQIsignPrivateKey key = (BCSQIsignPrivateKey)privateKey;
        CipherParameters param = key.getKeyParams();

        if (parameters != null)
        {
            String canonicalAlg = parameters.getName();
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
            // an init was refused after the last one that succeeded
            throw new SignatureException("SQIsign signature not initialised");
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
        extends SignatureSpi
    {
        public Base()
        {
            super(new SQIsignSigner());
        }
    }

    public static class SQIsign_lvl1
        extends SignatureSpi
    {
        public SQIsign_lvl1()
        {
            super(new SQIsignSigner(), SQIsignParameters.sqisign_lvl1);
        }
    }

    public static class SQIsign_lvl3
        extends SignatureSpi
    {
        public SQIsign_lvl3()
        {
            super(new SQIsignSigner(), SQIsignParameters.sqisign_lvl3);
        }
    }

    public static class SQIsign_lvl5
        extends SignatureSpi
    {
        public SQIsign_lvl5()
        {
            super(new SQIsignSigner(), SQIsignParameters.sqisign_lvl5);
        }
    }
}
