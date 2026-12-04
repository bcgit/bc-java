package org.bouncycastle.jcajce.provider.asymmetric.util;

import java.security.AlgorithmParameters;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.PrivateKey;
import java.security.ProviderException;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.SignatureException;
import java.security.SignatureSpi;
import java.security.spec.AlgorithmParameterSpec;

import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.params.ParametersWithContext;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.jcajce.spec.ContextParameterSpec;
import org.bouncycastle.jcajce.util.BCJcaJceHelper;
import org.bouncycastle.jcajce.util.JcaJceHelper;
import org.bouncycastle.jcajce.util.SpecUtil;
import org.bouncycastle.util.Exceptions;

/**
 * Base class for the ML-DSA and SLH-DSA signature services. An {@code initSign(PrivateKey)}
 * with no SecureRandom signs in the deterministic form of FIPS 204 / FIPS 205; an
 * {@code initSign(PrivateKey, SecureRandom)} signs in the "hedged" form, drawing the per-signature
 * randomness from the SecureRandom given. FIPS 204 sec. 3.4 and FIPS 205 sec. 9.2 make the hedged
 * form the default and note that it is the one to use where side-channel and fault attacks are a
 * concern, so pass a SecureRandom unless a deterministic signature is specifically wanted.
 */
public abstract class BaseDeterministicOrRandomSignature
    extends SignatureSpi
{
    private final JcaJceHelper helper = new BCJcaJceHelper();
    private final AlgorithmParameterSpec originalSpec;

    protected AlgorithmParameters engineParams;
    protected ContextParameterSpec paramSpec;

    protected AsymmetricKeyParameter keyParams;
    protected boolean isInitState = true;
    // false from the start of an init until it succeeds; Signature records an init only once it succeeds
    private boolean initialised;

    protected BaseDeterministicOrRandomSignature(String name)
    {
        this.originalSpec = ContextParameterSpec.EMPTY_CONTEXT_SPEC;
    }

    final protected void engineInitVerify(PublicKey publicKey)
        throws InvalidKeyException
    {
        uninitialise();
        verifyInit(publicKey);
        isInitState = true;
        reInit();
        initialised = true;
    }

    protected abstract void verifyInit(PublicKey publicKey) throws InvalidKeyException;

    final protected void engineInitSign(
        PrivateKey privateKey)
        throws InvalidKeyException
    {
        uninitialise();
        signInit(privateKey, null);
        isInitState = true;
        reInit();
        initialised = true;
    }

    final protected void engineInitSign(
        PrivateKey privateKey,
        SecureRandom random)
        throws InvalidKeyException
    {
        uninitialise();
        signInit(privateKey, random);
        isInitState = true;
        reInit();
        initialised = true;
    }

    protected abstract void signInit(PrivateKey privateKey, SecureRandom random)
        throws InvalidKeyException;

    // drops the key of the last init before the new one is examined, so a refused init cannot leave either key in use
    private void uninitialise()
    {
        initialised = false;
        keyParams = null;
    }

    /**
     * Refuses an operation when the last init was refused: java.security.Signature records an init only once it has
     * succeeded, so after a refused one it goes on passing update(), sign() and verify() to this SPI.
     */
    protected void checkInitialised()
        throws SignatureException
    {
        if (!initialised)
        {
            throw new SignatureException("signature not initialised");
        }
    }

    final protected void engineUpdate(
        byte b)
        throws SignatureException
    {
        checkInitialised();
        isInitState = false;
        updateEngine(b);
    }

    protected abstract void updateEngine(byte b) throws SignatureException;

    final protected void engineUpdate(
        byte[] b,
        int off,
        int len)
        throws SignatureException
    {
        checkInitialised();
        isInitState = false;
        updateEngine(b, off, len);
    }

    protected abstract void updateEngine(byte[] buf, int off, int len) throws SignatureException;

    /**
     * Set the signature context, either before or after engineInitSign / engineInitVerify.
     * <p>
     * Where the signature has a key already the underlying signer is re-initialised with the new
     * context at once; where it does not the context is recorded and applied when the key arrives,
     * as the RSASSA-PSS implementation does with its own parameters. Calling this first used to let
     * a NullPointerException out of a method declared to throw InvalidAlgorithmParameterException,
     * from dereferencing the key that was not there yet (see
     * <a href="https://github.com/bcgit/bc-java/issues/2396">github #2396</a>).
     * </p>
     */
    protected void engineSetParameter(
        AlgorithmParameterSpec params)
        throws InvalidAlgorithmParameterException
    {
        if (params == null)
        {
            if (originalSpec != null)
            {
                params = originalSpec;
            }
            else
            {
                return;
            }
        }

        if (!isInitState)
        {
            throw new ProviderException("cannot call setParameter in the middle of update");
        }

        if (params instanceof ContextParameterSpec)
        {
            setContext((ContextParameterSpec)params);
        }
        else
        {
            byte[] context = SpecUtil.getContextFrom(params);
            if (context != null)
            {                   
                setContext(new ContextParameterSpec(context));
            }
            else
            {
                throw new InvalidAlgorithmParameterException("unknown AlgorithmParameterSpec in signature");
            }
        }
    }

    private void setContext(ContextParameterSpec context)
    {
        this.paramSpec = context;
        this.engineParams = null;

        if (keyParams != null)
        {
            reInit();
        }
    }

    private void reInit()
    {
        CipherParameters param = keyParams;

        if (keyParams.isPrivate())
        {
            if (appRandom != null)
            {
                param = new ParametersWithRandom(param, appRandom);
            }

            if (paramSpec != null)
            {
                param = new ParametersWithContext(param, paramSpec.getContext());
            }

            reInitialize(true, param);
        }
        else
        {
            if (paramSpec != null)
            {
                param = new ParametersWithContext(param, paramSpec.getContext());
            }

            reInitialize(false, param);
        }
    }

    protected abstract void reInitialize(boolean forSigning, CipherParameters params);

    protected final AlgorithmParameters engineGetParameters()
    {
        if (engineParams == null)
        {
            if (paramSpec != null && paramSpec != ContextParameterSpec.EMPTY_CONTEXT_SPEC)
            {
                try
                {
                    engineParams = helper.createAlgorithmParameters("CONTEXT");
                    engineParams.init(paramSpec);
                }
                catch (Exception e)
                {
                    throw Exceptions.illegalStateException(e.toString(), e);
                }
            }
        }

        return engineParams;
    }

    /**
     * @deprecated replaced with <a href = "#engineSetParameter(java.security.spec.AlgorithmParameterSpec)">engineSetParameter(java.security.spec.AlgorithmParameterSpec)</a>
     */
    protected final void engineSetParameter(
        String param,
        Object value)
    {
        throw new UnsupportedOperationException("SetParameter unsupported");
    }

    /**
     * @deprecated replaced with <a href = "#engineGetParameters()">engineGetParameters()</a>
     */
    protected final Object engineGetParameter(
        String param)
    {
        throw new UnsupportedOperationException("GetParameter unsupported");
    }
}
