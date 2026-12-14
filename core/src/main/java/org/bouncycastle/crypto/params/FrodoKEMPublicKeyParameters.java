package org.bouncycastle.crypto.params;

import org.bouncycastle.crypto.kems.frodo.FrodoKEMEngine;
import org.bouncycastle.util.Arrays;

public class FrodoKEMPublicKeyParameters
    extends FrodoKEMKeyParameters
{
    /** Length of seedA, the pseudo-random seed at the start of a FrodoKEM public key. */
    private static final int SEED_A_BYTES = 16;

    /**
     * Hash code for a FrodoKEM key: seedA is pseudo-random, and equal keys share it, so it stands for the whole
     * key. Shared with {@link FrodoKEMPrivateKeyParameters}, where the public key starts at offset pkOff.
     */
    static int hashCode(FrodoKEMParameters parameters, byte[] key, int pkOff)
    {
        return 31 * parameters.getName().hashCode() + Arrays.hashCode(key, pkOff, SEED_A_BYTES);
    }

    final byte[] publicKey;

    private final int hashCode;

    public FrodoKEMPublicKeyParameters(FrodoKEMParameters params, byte[] publicKey)
    {
        super(false, params);

        if (publicKey.length != FrodoKEMEngine.getInstance(params).getPublicKeySize())
        {
            throw new IllegalArgumentException("'publicKey' has invalid length");
        }

        this.publicKey = Arrays.clone(publicKey);
        this.hashCode = hashCode(params, this.publicKey, 0);
    }

    public boolean equals(Object o)
    {
        if (o == this)
        {
            return true;
        }

        if (o instanceof FrodoKEMPublicKeyParameters)
        {
            FrodoKEMPublicKeyParameters other = (FrodoKEMPublicKeyParameters)o;

            return getParameters() == other.getParameters() && Arrays.areEqual(publicKey, other.publicKey);
        }

        return false;
    }

    public int hashCode()
    {
        return hashCode;
    }

    public byte[] getEncoded()
    {
        return Arrays.clone(publicKey);
    }
}
