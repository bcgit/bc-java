package org.bouncycastle.crypto.params;

import org.bouncycastle.crypto.signers.mldsa.MLDSAEngine;
import org.bouncycastle.util.Arrays;

public class MLDSAPublicKeyParameters
    extends MLDSAKeyParameters
{
    static byte[] getEncoded(byte[] rho, byte[] t1)
    {
        return Arrays.concatenate(rho, t1);
    }

    /**
     * Hash code for an ML-DSA key: rho is a uniformly random seed, and equal keys share it, so it stands for the
     * whole key. Shared with {@link MLDSAPrivateKeyParameters} so a key pair hashes alike.
     */
    static int hashCode(MLDSAParameters parameters, byte[] rho)
    {
        return 31 * parameters.getName().hashCode() + Arrays.hashCode(rho);
    }

    final byte[] rho;
    final byte[] t1;

    private final int hashCode;

    public MLDSAPublicKeyParameters(MLDSAParameters params, byte[] encoding)
    {
        super(false, params);

        MLDSAEngine engine = MLDSAEngine.getInstance(params, null);
        if (encoding.length != MLDSAEngine.SeedBytes + engine.getDilithiumK() * MLDSAEngine.DilithiumPolyT1PackedBytes)
        {
            throw new IllegalArgumentException("'encoding' has invalid length");
        }

        this.rho = Arrays.copyOfRange(encoding, 0, MLDSAEngine.SeedBytes);
        this.t1 = Arrays.copyOfRange(encoding, MLDSAEngine.SeedBytes, encoding.length);
        this.hashCode = hashCode(params, this.rho);
    }

    public MLDSAPublicKeyParameters(MLDSAParameters params, byte[] rho, byte[] t1)
    {
        super(false, params);
        if (rho == null)
        {
            throw new NullPointerException("rho cannot be null");
        }
        if (t1 == null)
        {
            throw new NullPointerException("t1 cannot be null");
        }

        MLDSAEngine engine = MLDSAEngine.getInstance(params, null);
        if (rho.length != MLDSAEngine.SeedBytes)
        {
            throw new IllegalArgumentException("'rho' has invalid length");
        }
        if (t1.length != engine.getDilithiumK() * MLDSAEngine.DilithiumPolyT1PackedBytes)
        {
            throw new IllegalArgumentException("'t1' has invalid length");
        }

        this.rho = Arrays.clone(rho);
        this.t1 = Arrays.clone(t1);
        this.hashCode = hashCode(params, this.rho);
    }

    public byte[] getEncoded()
    {
        return getEncoded(rho, t1);
    }

    public boolean equals(Object o)
    {
        if (o == this)
        {
            return true;
        }

        if (o instanceof MLDSAPublicKeyParameters)
        {
            MLDSAPublicKeyParameters other = (MLDSAPublicKeyParameters)o;

            return getParameters() == other.getParameters()
                && Arrays.areEqual(rho, other.rho) && Arrays.areEqual(t1, other.t1);
        }

        return false;
    }

    public int hashCode()
    {
        return hashCode;
    }

    public byte[] getRho()
    {
        return Arrays.clone(rho);
    }

    public byte[] getT1()
    {
        return Arrays.clone(t1);
    }
}
