package org.bouncycastle.crypto.params;

import org.bouncycastle.crypto.kems.mlkem.MLKEMEngine;
import org.bouncycastle.util.Arrays;

public class MLKEMPublicKeyParameters
    extends MLKEMKeyParameters
{
    static byte[] getEncoded(byte[] t, byte[] rho)
    {
        return Arrays.concatenate(t, rho);
    }

    /**
     * Hash code for an ML-KEM key: rho is a uniformly random seed, and equal keys share it, so it stands for the
     * whole key. Shared with {@link MLKEMPrivateKeyParameters} so a key pair hashes alike.
     */
    static int hashCode(MLKEMParameters parameters, byte[] rho)
    {
        return 31 * parameters.getName().hashCode() + Arrays.hashCode(rho);
    }

    final byte[] t;
    final byte[] rho;

    private final int hashCode;

    public MLKEMPublicKeyParameters(MLKEMParameters params, byte[] t, byte[] rho)
    {
        super(false, params);

        MLKEMEngine engine = MLKEMEngine.getInstance(params);

        if (t.length != engine.getPolyVecBytes())
        {
            throw new IllegalArgumentException("'t' has invalid length");
        }
        if (rho.length != MLKEMEngine.SymBytes)
        {
            throw new IllegalArgumentException("'rho' has invalid length");
        }

        this.t = Arrays.clone(t);
        this.rho = Arrays.clone(rho);

        if (!engine.checkModulus(this.t))
        {
            throw new IllegalArgumentException("Modulus check failed for ML-KEM public key");
        }

        this.hashCode = hashCode(params, this.rho);
    }

    public MLKEMPublicKeyParameters(MLKEMParameters params, byte[] encoding)
    {
        super(false, params);

        MLKEMEngine engine = MLKEMEngine.getInstance(params);

        if (encoding.length != engine.getIndCpaPublicKeyBytes())
        {
            throw new IllegalArgumentException("'encoding' has invalid length");
        }

        this.t = Arrays.copyOfRange(encoding, 0, encoding.length - MLKEMEngine.SymBytes);
        this.rho = Arrays.copyOfRange(encoding, encoding.length - MLKEMEngine.SymBytes, encoding.length);

        if (!engine.checkModulus(this.t))
        {
            throw new IllegalArgumentException("Modulus check failed for ML-KEM public key");
        }

        this.hashCode = hashCode(params, this.rho);
    }

    public byte[] getEncoded()
    {
        return getEncoded(t, rho);
    }

    public boolean equals(Object o)
    {
        if (o == this)
        {
            return true;
        }

        if (o instanceof MLKEMPublicKeyParameters)
        {
            MLKEMPublicKeyParameters other = (MLKEMPublicKeyParameters)o;

            return getParameters() == other.getParameters()
                && Arrays.areEqual(rho, other.rho) && Arrays.areEqual(t, other.t);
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

    public byte[] getT()
    {
        return Arrays.clone(t);
    }
}
