package org.bouncycastle.pqc.crypto.mayo;

import org.bouncycastle.util.Arrays;

public class MayoPublicKeyParameters
    extends MayoKeyParameters
{
    private final byte[] p;

    public MayoPublicKeyParameters(MayoParameters params, byte[] p)
    {
        super(false, params);

        if (p.length != params.getCpkBytes())
        {
            throw new IllegalArgumentException("'p' has invalid length");
        }

        this.p = Arrays.clone(p);
    }

    /**
     * The encoded compact public key, the same bytes as {@link #getEncoded()}. Note the name
     * predates the encoding: this is the whole cpk - the public seed followed by packed
     * Upper(P3) - and not a P matrix on its own.
     *
     * @deprecated use {@link #getEncoded()} - the name misdescribes what is returned.
     */
    @Deprecated
    public byte[] getP()
    {
        return getEncoded();
    }

    public byte[] getEncoded()
    {
        return Arrays.clone(p);
    }
}
