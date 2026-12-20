package org.bouncycastle.pqc.crypto.mike;

import javax.security.auth.Destroyable;

import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.pqc.crypto.mike.MIKECurve.Point;
import org.bouncycastle.util.Arrays;

/** A little-endian MIKE scalar, less than 2^e and congruent to 3 modulo 8. */
public final class MIKEPrivateKeyParameters
    extends AsymmetricKeyParameter
    implements Destroyable
{
    private final MIKEParameters parameters;
    private final byte[] scalar;
    private MIKEPublicKeyParameters publicKey;
    private boolean destroyed;

    public MIKEPrivateKeyParameters(MIKEParameters parameters, byte[] encoding)
    {
        super(true);
        if (encoding == null || encoding.length != parameters.getPrivateKeyLength())
        {
            throw new IllegalArgumentException("invalid MIKE private key length");
        }
        this.parameters = parameters;
        this.scalar = Arrays.clone(encoding);
        // All six exponents are 4 mod 8.
        if (((scalar[0] & 7) | (scalar[scalar.length - 1] & 0xF0)) != 3)
        {
            Arrays.clear(scalar);
            throw new IllegalArgumentException("non-canonical MIKE scalar");
        }
    }

    public MIKEParameters getParameters()
    {
        return parameters;
    }

    private void checkNotDestroyed()
    {
        if (destroyed)
        {
            throw new IllegalStateException("key destroyed");
        }
    }

    public synchronized byte[] getEncoded()
    {
        checkNotDestroyed();
        return Arrays.clone(scalar);
    }

    // Keep the scalar in its owning key. Lock only through the ladders, so
    // destroy cannot erase it mid-read and the subsequent chains can run in parallel.
    synchronized Point[][] kernel(Point[] basis)
    {
        checkNotDestroyed();
        // Rows on -P and Q, then on -P32 and Q32 (only bits 1..5 contribute).
        return new Point[][]{
            basis[0].neg().multiples(scalar, parameters.e), basis[1].multiples(scalar, parameters.e),
            basis[2].neg().multiples(scalar, 6), basis[3].multiples(scalar, 6) };
    }

    public synchronized MIKEPublicKeyParameters generatePublicKey()
    {
        if (publicKey == null)
        {
            checkNotDestroyed();
            MIKEField work = new MIKEField(parameters.field);
            try
            {
                MIKECurve curve = new MIKECurve(parameters, work, parameters.a);
                publicKey = new MIKEPublicKeyParameters(parameters, curve, scalar);
            }
            finally
            {
                work.clear();
            }
        }
        return publicKey;
    }

    public synchronized void destroy()
    {
        if (!destroyed)
        {
            try
            {
                generatePublicKey();
            }
            finally
            {
                erase();
            }
        }
    }

    // Failed key generation must not retry public key derivation just to erase the key.
    synchronized void erase()
    {
        Arrays.clear(scalar);
        destroyed = true;
    }

    public synchronized boolean isDestroyed()
    {
        return destroyed;
    }
}
