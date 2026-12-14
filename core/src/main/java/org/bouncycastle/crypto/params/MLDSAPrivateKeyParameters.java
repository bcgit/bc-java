package org.bouncycastle.crypto.params;

import javax.security.auth.Destroyable;

import org.bouncycastle.crypto.signers.mldsa.MLDSAEngine;
import org.bouncycastle.util.Arrays;

public class MLDSAPrivateKeyParameters
    extends MLDSAKeyParameters
    implements Destroyable
{
    public static final int BOTH = 0;
    public static final int SEED_ONLY = 1;
    public static final int EXPANDED_KEY = 2;

    final byte[] rho;
    final byte[] k;
    final byte[] tr;
    final byte[] s1;
    final byte[] s2;
    final byte[] t0;

    private final byte[] t1;
    private final byte[] seed;

    private final int prefFormat;
    private final int hashCode;

    private volatile boolean destroyed;

    public MLDSAPrivateKeyParameters(MLDSAParameters params, byte[] encoding)
    {
        this(params, encoding, null);
    }

    public MLDSAPrivateKeyParameters(MLDSAParameters params, byte[] rho, byte[] K, byte[] tr, byte[] s1, byte[] s2, byte[] t0, byte[] t1)
    {
        this(params, rho, K, tr, s1, s2, t0, t1, null);
    }

    public MLDSAPrivateKeyParameters(MLDSAParameters params, byte[] rho, byte[] K, byte[] tr, byte[] s1, byte[] s2, byte[] t0, byte[] t1, byte[] seed)
    {
        super(true, params);

        MLDSAEngine eng = MLDSAEngine.getInstance(params, null);

        checkLength(rho, MLDSAEngine.SeedBytes, "rho");
        checkLength(K, MLDSAEngine.SeedBytes, "K");
        checkLength(tr, MLDSAEngine.TrBytes, "tr");
        checkLength(s1, eng.getDilithiumL() * eng.getDilithiumPolyEtaPackedBytes(), "s1");
        checkLength(s2, eng.getDilithiumK() * eng.getDilithiumPolyEtaPackedBytes(), "s2");
        checkLength(t0, eng.getDilithiumK() * MLDSAEngine.DilithiumPolyT0PackedBytes, "t0");
        if (t1 != null)
        {
            checkLength(t1, eng.getDilithiumK() * MLDSAEngine.DilithiumPolyT1PackedBytes, "t1");
        }
        if (seed != null)
        {
            checkLength(seed, MLDSAEngine.SeedBytes, "seed");
        }

        this.rho = Arrays.clone(rho);
        this.k = Arrays.clone(K);
        this.tr = Arrays.clone(tr);
        this.s1 = Arrays.clone(s1);
        this.s2 = Arrays.clone(s2);
        this.t0 = Arrays.clone(t0);
        this.t1 = Arrays.clone(t1);
        this.seed = Arrays.clone(seed);
        this.prefFormat = (seed != null) ? BOTH : EXPANDED_KEY;
        this.hashCode = MLDSAPublicKeyParameters.hashCode(params, this.rho);
    }

    public MLDSAPrivateKeyParameters(MLDSAParameters params, byte[] encoding, MLDSAPublicKeyParameters pubKey)
    {
        super(true, params);

        MLDSAEngine eng = MLDSAEngine.getInstance(params, null);

        int expandedKeyLength = 2 * MLDSAEngine.SeedBytes + MLDSAEngine.TrBytes
            + (eng.getDilithiumL() + eng.getDilithiumK()) * eng.getDilithiumPolyEtaPackedBytes()
            + eng.getDilithiumK() * MLDSAEngine.DilithiumPolyT0PackedBytes;
        if (encoding.length != MLDSAEngine.SeedBytes && encoding.length != expandedKeyLength)
        {
            throw new IllegalArgumentException("'encoding' has invalid length");
        }

        if (encoding.length == MLDSAEngine.SeedBytes)
        {
            byte[][] keyDetails = eng.generateKeyPairInternal(encoding);

            this.rho = keyDetails[0];
            this.k = keyDetails[1];
            this.tr = keyDetails[2];
            this.s1 = keyDetails[3];
            this.s2 = keyDetails[4];
            this.t0 = keyDetails[5];
            this.t1 = keyDetails[6];
            this.seed = keyDetails[7];
        }
        else
        {
            int index = 0;
            this.rho = Arrays.copyOfRange(encoding, 0, MLDSAEngine.SeedBytes);
            index += MLDSAEngine.SeedBytes;
            this.k = Arrays.copyOfRange(encoding, index, index + MLDSAEngine.SeedBytes);
            index += MLDSAEngine.SeedBytes;
            this.tr = Arrays.copyOfRange(encoding, index, index + MLDSAEngine.TrBytes);
            index += MLDSAEngine.TrBytes;
            int delta = eng.getDilithiumL() * eng.getDilithiumPolyEtaPackedBytes();
            this.s1 = Arrays.copyOfRange(encoding, index, index + delta);
            index += delta;
            delta = eng.getDilithiumK() * eng.getDilithiumPolyEtaPackedBytes();
            this.s2 = Arrays.copyOfRange(encoding, index, index + delta);
            index += delta;
            delta = eng.getDilithiumK() * MLDSAEngine.DilithiumPolyT0PackedBytes;
            this.t0 = Arrays.copyOfRange(encoding, index, index + delta);
            index += delta;
            this.t1 = eng.deriveT1(rho, k, tr, s1, s2, t0);
            this.seed = null;

            // FIPS 204 Algorithm 6: tr is H(pk), so an expanded key whose tr does not match its rho and t1 cannot sign
            if (!Arrays.constantTimeAreEqual(this.tr, eng.deriveTr(this.rho, this.t1)))
            {
                throw new IllegalArgumentException("'encoding' has inconsistent tr");
            }
        }

        if (pubKey != null)
        {
            if (!Arrays.constantTimeAreEqual(this.t1, pubKey.getT1()) || !Arrays.constantTimeAreEqual(this.rho, pubKey.getRho()))
            {
                throw new IllegalArgumentException("passed in public key does not match private values");
            }
        }

        this.prefFormat = (seed != null) ? BOTH : EXPANDED_KEY;
        this.hashCode = MLDSAPublicKeyParameters.hashCode(params, this.rho);
    }

    private MLDSAPrivateKeyParameters(MLDSAPrivateKeyParameters params, int preferredFormat)
    {
        super(true, params.getParameters());

        this.rho = Arrays.clone(params.rho);
        this.k = Arrays.clone(params.k);
        this.tr = Arrays.clone(params.tr);
        this.s1 = Arrays.clone(params.s1);
        this.s2 = Arrays.clone(params.s2);
        this.t0 = Arrays.clone(params.t0);
        this.t1 = Arrays.clone(params.t1);
        this.seed = Arrays.clone(params.seed);
        this.prefFormat = preferredFormat;
        this.hashCode = params.hashCode;
    }

    /** @deprecated Use {@link #withPreferredFormat(int)} instead. */
    public MLDSAPrivateKeyParameters getParametersWithFormat(int format)
    {
        return withPreferredFormat(format);
    }

    /**
     * Return a copy of this key with the given preferred encoding format. The copy holds its own copy of the
     * key material, so destroying either object leaves the other usable.
     *
     * @param format the preferred format: {@link #BOTH}, {@link #SEED_ONLY} or {@link #EXPANDED_KEY}.
     * @return a new key object with the given preferred format.
     * @throws IllegalStateException if this key has been destroyed, or a seed format is asked for and there is no seed.
     */
    public MLDSAPrivateKeyParameters withPreferredFormat(int format)
    {
        if (destroyed)
        {
            throw new IllegalStateException("key destroyed");
        }

        switch (format)
        {
        case BOTH:
        case SEED_ONLY:
        {
            if (this.seed == null)
            {
                throw new IllegalStateException("no seed available");
            }
            break;
        }
        case EXPANDED_KEY:
            break;
        default:
            throw new IllegalArgumentException("unknown format");
        }

        return new MLDSAPrivateKeyParameters(this, format);
    }

    public int getPreferredFormat()
    {
        return prefFormat;
    }

    public byte[] getEncoded()
    {
        return cloneWithCheck(Arrays.concatenate(new byte[][]{rho, k, tr, s1, s2, t0}));
    }

    /**
     * Compare this key with another, in constant time over the expanded key. A destroyed key is only equal to
     * itself, and the preferred format and the presence of a seed are not compared.
     *
     * @param o the other object.
     * @return true if o is an ML-DSA private key with the same parameter set and expanded key, false otherwise.
     */
    public boolean equals(Object o)
    {
        if (o == this)
        {
            return true;
        }

        if (o instanceof MLDSAPrivateKeyParameters)
        {
            MLDSAPrivateKeyParameters other = (MLDSAPrivateKeyParameters)o;

            if (destroyed || other.destroyed || getParameters() != other.getParameters())
            {
                return false;
            }

            // non-short-circuit & so the time taken does not depend on which component differs
            return Arrays.constantTimeAreEqual(rho, other.rho) & Arrays.constantTimeAreEqual(k, other.k)
                & Arrays.constantTimeAreEqual(tr, other.tr) & Arrays.constantTimeAreEqual(s1, other.s1)
                & Arrays.constantTimeAreEqual(s2, other.s2) & Arrays.constantTimeAreEqual(t0, other.t0);
        }

        return false;
    }

    /**
     * Return a hash code from the public seed rho, matching the hash code of the corresponding public key. It is
     * fixed at construction, so it does not change when the key is destroyed.
     */
    public int hashCode()
    {
        return hashCode;
    }

    public byte[] getK()
    {
        return cloneWithCheck(k);
    }

    /**
     * @deprecated Use {@link #getEncoded()} instead.
     */
    @Deprecated
    @SuppressWarnings("InlineMeSuggester")
    public byte[] getPrivateKey()
    {
        return getEncoded();
    }

    public byte[] getPublicKey()
    {
        return cloneWithCheck(MLDSAPublicKeyParameters.getEncoded(rho, t1));
    }

    public byte[] getSeed()
    {
        return cloneWithCheck(seed);
    }

    public MLDSAPublicKeyParameters getPublicKeyParameters()
    {
        if (this.t1 == null)
        {
            return null;
        }

        return new MLDSAPublicKeyParameters(getParameters(), rho, t1);
    }

    public byte[] getRho()
    {
        return cloneWithCheck(rho);
    }

    public byte[] getS1()
    {
        return cloneWithCheck(s1);
    }

    public byte[] getS2()
    {
        return cloneWithCheck(s2);
    }

    public byte[] getT0()
    {
        return cloneWithCheck(t0);
    }

    public byte[] getT1()
    {
        return cloneWithCheck(t1);
    }

    public byte[] getTr()
    {
        return cloneWithCheck(tr);
    }

    /**
     * Zeroize the secret key material held by this object. Objects derived from this one, for example
     * through {@link #withPreferredFormat(int)}, hold their own copies and are not affected.
     */
    public synchronized void destroy()
    {
        if (!destroyed)
        {
            destroyed = true;
            Arrays.clear(rho);
            Arrays.clear(k);
            Arrays.clear(tr);
            Arrays.clear(s1);
            Arrays.clear(s2);
            Arrays.clear(t0);
            Arrays.clear(t1);
            Arrays.clear(seed);
        }
    }

    public boolean isDestroyed()
    {
        return destroyed;
    }

    private static void checkLength(byte[] value, int expectedLength, String name)
    {
        if (value == null)
        {
            throw new NullPointerException("'" + name + "' cannot be null");
        }
        if (value.length != expectedLength)
        {
            throw new IllegalArgumentException("'" + name + "' has invalid length");
        }
    }

    private byte[] cloneWithCheck(byte[] fieldValue)
    {
        byte[] rv = Arrays.clone(fieldValue);
        if (destroyed)
        {
            throw new IllegalStateException("key destroyed");
        }

        return rv;
    }
}
