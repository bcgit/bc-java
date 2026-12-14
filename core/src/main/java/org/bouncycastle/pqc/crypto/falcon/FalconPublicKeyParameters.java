package org.bouncycastle.pqc.crypto.falcon;

import org.bouncycastle.util.Arrays;

public class FalconPublicKeyParameters
    extends FalconKeyParameters
{
    /** How much of the encoded public polynomial goes into the hash code. */
    private static final int HASH_BYTES = 32;

    /**
     * Hash code for a Falcon key: h is pseudo-random, so a prefix of its encoding stands for the whole key. Shared
     * with {@link FalconPrivateKeyParameters} so a key pair hashes alike.
     */
    static int hashCode(FalconParameters parameters, byte[] H)
    {
        return 31 * parameters.getName().hashCode() + Arrays.hashCode(H, 0, Math.min(HASH_BYTES, H.length));
    }

    private final byte[] H;
    private final int hashCode;

    public FalconPublicKeyParameters(FalconParameters parameters, byte[] H)
    {
        super(false, parameters);
        // H carries the modq-encoded public polynomial (the leading header byte
        // is stripped by the decoder), so its length is fixed per degree.
        if (H.length != 14 * (1 << parameters.getLogN()) / 8)
        {
            throw new IllegalArgumentException("'H' has invalid length");
        }
        this.H = Arrays.clone(H);
        this.hashCode = hashCode(parameters, this.H);
    }

    public boolean equals(Object o)
    {
        if (o == this)
        {
            return true;
        }

        if (o instanceof FalconPublicKeyParameters)
        {
            FalconPublicKeyParameters other = (FalconPublicKeyParameters)o;

            return getParameters() == other.getParameters() && Arrays.areEqual(H, other.H);
        }

        return false;
    }

    public int hashCode()
    {
        return hashCode;
    }

    public byte[] getH()
    {
        return Arrays.clone(H);
    }
}
