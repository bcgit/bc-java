package org.bouncycastle.pqc.jcajce.provider.snova;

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
import org.bouncycastle.pqc.crypto.snova.SnovaParameters;
import org.bouncycastle.pqc.crypto.snova.SnovaSigner;
import org.bouncycastle.util.Strings;

public class SignatureSpi
    extends BaseInitRandomSignature
{
    private final ByteArrayOutputStream bOut;
    private final SnovaSigner signer;
    private final SnovaParameters parameters;
    private boolean initialised;

    protected SignatureSpi(SnovaSigner signer)
    {
        super("Snova");

        this.bOut = new ByteArrayOutputStream();
        this.signer = signer;
        this.parameters = null;
    }

    protected SignatureSpi(SnovaSigner signer, SnovaParameters parameters)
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

        if (!(publicKey instanceof BCSnovaPublicKey))
        {
            try
            {
                publicKey = new BCSnovaPublicKey(SubjectPublicKeyInfo.getInstance(publicKey.getEncoded()));
            }
            catch (Exception e)
            {
                throw SecurityExceptions.invalidKeyException("unknown public key passed to Snova: " + e.getMessage(), e);
            }
        }

        BCSnovaPublicKey key = (BCSnovaPublicKey)publicKey;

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

        if (privateKey instanceof BCSnovaPrivateKey)
        {
            BCSnovaPrivateKey key = (BCSnovaPrivateKey)privateKey;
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
            throw new InvalidKeyException("unknown private key passed to Snova");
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
            throw new SignatureException("Snova signature not initialised");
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
        extends org.bouncycastle.pqc.jcajce.provider.snova.SignatureSpi
    {
        public Base()
        {
            super(new SnovaSigner());
        }
    }

    public static class SNOVA_I_K
        extends org.bouncycastle.pqc.jcajce.provider.snova.SignatureSpi
    {
        public SNOVA_I_K()
        {
            super(new SnovaSigner(), SnovaParameters.SNOVA_I_K);
        }
    }

    public static class SNOVA_I_B
        extends org.bouncycastle.pqc.jcajce.provider.snova.SignatureSpi
    {
        public SNOVA_I_B()
        {
            super(new SnovaSigner(), SnovaParameters.SNOVA_I_B);
        }
    }

    public static class SNOVA_I_S
        extends org.bouncycastle.pqc.jcajce.provider.snova.SignatureSpi
    {
        public SNOVA_I_S()
        {
            super(new SnovaSigner(), SnovaParameters.SNOVA_I_S);
        }
    }

    public static class SNOVA_III_K
        extends org.bouncycastle.pqc.jcajce.provider.snova.SignatureSpi
    {
        public SNOVA_III_K()
        {
            super(new SnovaSigner(), SnovaParameters.SNOVA_III_K);
        }
    }

    public static class SNOVA_III_B
        extends org.bouncycastle.pqc.jcajce.provider.snova.SignatureSpi
    {
        public SNOVA_III_B()
        {
            super(new SnovaSigner(), SnovaParameters.SNOVA_III_B);
        }
    }

    public static class SNOVA_III_S
        extends org.bouncycastle.pqc.jcajce.provider.snova.SignatureSpi
    {
        public SNOVA_III_S()
        {
            super(new SnovaSigner(), SnovaParameters.SNOVA_III_S);
        }
    }

    public static class SNOVA_V_K
        extends org.bouncycastle.pqc.jcajce.provider.snova.SignatureSpi
    {
        public SNOVA_V_K()
        {
            super(new SnovaSigner(), SnovaParameters.SNOVA_V_K);
        }
    }

    public static class SNOVA_V_B
        extends org.bouncycastle.pqc.jcajce.provider.snova.SignatureSpi
    {
        public SNOVA_V_B()
        {
            super(new SnovaSigner(), SnovaParameters.SNOVA_V_B);
        }
    }

    public static class SNOVA_V_S
        extends org.bouncycastle.pqc.jcajce.provider.snova.SignatureSpi
    {
        public SNOVA_V_S()
        {
            super(new SnovaSigner(), SnovaParameters.SNOVA_V_S);
        }
    }

    public static class SNOVA_I_K_AES
        extends org.bouncycastle.pqc.jcajce.provider.snova.SignatureSpi
    {
        public SNOVA_I_K_AES()
        {
            super(new SnovaSigner(), SnovaParameters.SNOVA_I_K_AES);
        }
    }

    public static class SNOVA_I_B_AES
        extends org.bouncycastle.pqc.jcajce.provider.snova.SignatureSpi
    {
        public SNOVA_I_B_AES()
        {
            super(new SnovaSigner(), SnovaParameters.SNOVA_I_B_AES);
        }
    }

    public static class SNOVA_I_S_AES
        extends org.bouncycastle.pqc.jcajce.provider.snova.SignatureSpi
    {
        public SNOVA_I_S_AES()
        {
            super(new SnovaSigner(), SnovaParameters.SNOVA_I_S_AES);
        }
    }

    public static class SNOVA_III_K_AES
        extends org.bouncycastle.pqc.jcajce.provider.snova.SignatureSpi
    {
        public SNOVA_III_K_AES()
        {
            super(new SnovaSigner(), SnovaParameters.SNOVA_III_K_AES);
        }
    }

    public static class SNOVA_III_B_AES
        extends org.bouncycastle.pqc.jcajce.provider.snova.SignatureSpi
    {
        public SNOVA_III_B_AES()
        {
            super(new SnovaSigner(), SnovaParameters.SNOVA_III_B_AES);
        }
    }

    public static class SNOVA_III_S_AES
        extends org.bouncycastle.pqc.jcajce.provider.snova.SignatureSpi
    {
        public SNOVA_III_S_AES()
        {
            super(new SnovaSigner(), SnovaParameters.SNOVA_III_S_AES);
        }
    }

    public static class SNOVA_V_K_AES
        extends org.bouncycastle.pqc.jcajce.provider.snova.SignatureSpi
    {
        public SNOVA_V_K_AES()
        {
            super(new SnovaSigner(), SnovaParameters.SNOVA_V_K_AES);
        }
    }

    public static class SNOVA_V_B_AES
        extends org.bouncycastle.pqc.jcajce.provider.snova.SignatureSpi
    {
        public SNOVA_V_B_AES()
        {
            super(new SnovaSigner(), SnovaParameters.SNOVA_V_B_AES);
        }
    }

    public static class SNOVA_V_S_AES
        extends org.bouncycastle.pqc.jcajce.provider.snova.SignatureSpi
    {
        public SNOVA_V_S_AES()
        {
            super(new SnovaSigner(), SnovaParameters.SNOVA_V_S_AES);
        }
    }
}

