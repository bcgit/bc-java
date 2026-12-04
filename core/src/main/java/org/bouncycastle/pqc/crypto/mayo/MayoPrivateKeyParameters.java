package org.bouncycastle.pqc.crypto.mayo;

import org.bouncycastle.util.Arrays;

/**
 * A MAYO private key: the private seed seed_sk, csk_bytes long, held with its public key when that
 * is known.
 */
public class MayoPrivateKeyParameters
    extends MayoKeyParameters
{
    private final byte[] seed_sk;
    // the public key, as given or once derived from the seed
    private MayoPublicKeyParameters publicKey;

    /**
     * Base constructor, for a private key whose public key is derived from its seed when it is asked
     * for.
     *
     * @param params the parameter set of the key.
     * @param seed_sk the private seed.
     */
    public MayoPrivateKeyParameters(MayoParameters params, byte[] seed_sk)
    {
        this(params, seed_sk, null, false);
    }

    /**
     * Constructor for a private key with its public key.
     *
     * @param params the parameter set of the key.
     * @param seed_sk the private seed.
     * @param publicKey the public key of the private key, or null to derive it from the seed when it
     * is asked for.
     * @throws IllegalArgumentException if the public key is of another parameter set, or is not the
     * public key the seed gives. Checking the last takes as long as deriving the public key, about as
     * long as generating a key pair.
     */
    public MayoPrivateKeyParameters(MayoParameters params, byte[] seed_sk, MayoPublicKeyParameters publicKey)
    {
        this(params, seed_sk, publicKey, true);
    }

    /**
     * Key generation derives the public key it gives with the private key from the seed, so it
     * leaves out the check of one against the other.
     */
    MayoPrivateKeyParameters(MayoParameters params, byte[] seed_sk, MayoPublicKeyParameters publicKey,
                             boolean checkPublicKey)
    {
        super(true, params);

        if (seed_sk.length != params.getCskBytes())
        {
            throw new IllegalArgumentException("'seed_sk' has invalid length");
        }

        if (publicKey != null && checkPublicKey)
        {
            if (publicKey.getParameters() != params)
            {
                throw new IllegalArgumentException("'publicKey' is of another parameter set");
            }

            if (!Arrays.constantTimeAreEqual(MayoKeyPairGenerator.derivePublicKey(params, seed_sk),
                publicKey.getEncoded()))
            {
                throw new IllegalArgumentException("'publicKey' is not the public key of 'seed_sk'");
            }
        }

        this.seed_sk = Arrays.clone(seed_sk);
        this.publicKey = publicKey;
    }

    public byte[] getEncoded()
    {
        return Arrays.clone(seed_sk);
    }

    /**
     * The private key's seed, the same bytes as {@link #getEncoded()}.
     */
    public byte[] getSeedSk()
    {
        return getEncoded();
    }

    /**
     * Return the public key of this private key: the one it was constructed with, or else the one
     * its seed gives, which takes about as long to derive as a key pair takes to generate.
     *
     * @return the public key of this private key.
     */
    public synchronized MayoPublicKeyParameters getPublicKeyParameters()
    {
        if (publicKey == null)
        {
            MayoParameters params = getParameters();
            publicKey = new MayoPublicKeyParameters(params, MayoKeyPairGenerator.derivePublicKey(params, seed_sk));
        }
        return publicKey;
    }
}
