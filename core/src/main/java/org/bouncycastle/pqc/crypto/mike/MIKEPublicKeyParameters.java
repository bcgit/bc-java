package org.bouncycastle.pqc.crypto.mike;

import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.util.Arrays;

/** A canonical MIKE Montgomery coefficient, encoded as real then imaginary, both little-endian. */
public final class MIKEPublicKeyParameters
    extends AsymmetricKeyParameter
{
    private final MIKEParameters parameters;
    private final byte[] encoding;
    private MIKEField.Fp2 coefficient;
    private MIKECurve.Point[] basis;

    /**
     * Decode and validate a peer key, including supersingularity and model selection.
     *
     * @throws IllegalArgumentException if the encoding or curve is invalid.
     */
    public MIKEPublicKeyParameters(MIKEParameters parameters, byte[] encoding)
    {
        super(false);
        if (encoding == null || encoding.length != parameters.getPublicKeyLength())
        {
            throw new IllegalArgumentException("invalid MIKE public key length");
        }
        this.parameters = parameters;
        this.encoding = Arrays.clone(encoding);
        validate();
    }

    // Locally generated keys need the variable-time public basis search only if used as a peer.
    MIKEPublicKeyParameters(MIKEParameters parameters, MIKECurve curve, byte[] scalar)
    {
        super(false);
        this.parameters = parameters;
        this.encoding = curve.publicKey(scalar);
        int n = parameters.field.bytes;
        if (Arrays.areAllZeroes(encoding, n, n))
        {
            throw new IllegalStateException("unsupported MIKE subfield curve");
        }
    }

    private synchronized void validate()
    {
        if (basis == null)
        {
            coefficient = parameters.field.decode2(encoding, 0);
            MIKECurve curve = new MIKECurve(parameters, parameters.field, coefficient);
            basis = curve.validate(encoding);
        }
    }

    MIKECurve.Point[] getBasis(MIKEField work)
    {
        validate();
        MIKECurve curve = new MIKECurve(parameters, work, coefficient);
        MIKECurve.Point[] points = new MIKECurve.Point[basis.length];
        for (int i = 0; i < points.length; ++i)
        {
            points[i] = curve.new Point(work.copy(basis[i].x), work.copy(basis[i].y));
        }
        return points;
    }

    public MIKEParameters getParameters()
    {
        return parameters;
    }

    public byte[] getEncoded()
    {
        return Arrays.clone(encoding);
    }
}
