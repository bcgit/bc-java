package org.bouncycastle.pqc.crypto.mike;

import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.CryptoServicePurpose;
import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.bouncycastle.crypto.OutputLengthException;
import org.bouncycastle.crypto.RawAgreement;
import org.bouncycastle.crypto.constraints.DefaultServiceProperties;

/** MIKE non-interactive key agreement. The result is SHA3-256 of the four absolute invariants. */
public final class MIKEAgreement
    implements RawAgreement
{
    private MIKEPrivateKeyParameters privateKey;

    public void init(CipherParameters parameters)
    {
        privateKey = null;
        if (!(parameters instanceof MIKEPrivateKeyParameters))
        {
            throw new IllegalArgumentException("MIKE private key required");
        }
        MIKEPrivateKeyParameters key = (MIKEPrivateKeyParameters)parameters;
        if (key.isDestroyed())
        {
            throw new IllegalStateException("key destroyed");
        }
        CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties("MIKE",
            key.getParameters().strength, key, CryptoServicePurpose.AGREEMENT));
        privateKey = key;
    }

    public int getAgreementSize()
    {
        return 32;
    }

    public void calculateAgreement(CipherParameters publicKey, byte[] buf, int off)
    {
        MIKEPrivateKeyParameters key = privateKey;
        if (key == null)
        {
            throw new IllegalStateException("MIKE agreement not initialized");
        }
        MIKEParameters params = key.getParameters();
        if (!(publicKey instanceof MIKEPublicKeyParameters)
            || ((MIKEPublicKeyParameters)publicKey).getParameters() != params)
        {
            throw new IllegalArgumentException("matching MIKE public key required");
        }
        if (off < 0 || off > buf.length - getAgreementSize())
        {
            throw new OutputLengthException("MIKE output buffer too short");
        }

        MIKEField work = new MIKEField(params.field);
        try
        {
            MIKECurve.Point[] basis = ((MIKEPublicKeyParameters)publicKey).getBasis(work);
            MIKETheta.hash(work, MIKEGluing.compute(work, basis, key), buf, off);
        }
        finally
        {
            work.clear();
        }
    }
}
