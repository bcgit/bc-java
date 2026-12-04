package org.bouncycastle.pqc.crypto.sqisign;

import java.security.SecureRandom;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.AsymmetricCipherKeyPairGenerator;
import org.bouncycastle.crypto.KeyGenerationParameters;
import org.bouncycastle.util.Arrays;

/**
 * SQIsign key-pair generator.
 * <p>
 * Each key pair takes 48 bytes from the random source; every random choice of the key generation is derived from
 * them, as in the reference implementation, so the NIST KAT generator's random source reproduces its key pairs.
 * </p>
 * <p>
 * {@link #generateKeyPair()} throws an {@link IllegalStateException}, with negligible probability, when the
 * ideal-to-isogeny translation finds no solution, where the reference implementation aborts, or when the search for a
 * point of the torsion basis of the public key's curve gives up. Its other failures it retries from the same 48 bytes,
 * as the reference implementation does.
 * </p>
 * <p>
 * Key generation is constant time only in part, as in the reference implementation; see the package documentation.
 * </p>
 */
public class SQIsignKeyPairGenerator
    implements AsymmetricCipherKeyPairGenerator
{
    private SQIsignParameters params;
    private SecureRandom random;
    private boolean initialized;

    public void init(KeyGenerationParameters param)
    {
        SQIsignKeyGenerationParameters p = (SQIsignKeyGenerationParameters)param;
        this.params = p.getParameters();
        this.random = p.getRandom();
        this.initialized = true;
    }

    public AsymmetricCipherKeyPair generateKeyPair()
    {
        if (!initialized)
        {
            throw new IllegalStateException("SQIsign key pair generator not initialized");
        }

        SQIsignEngine engine = params.getEngine();
        SQIsignPublicKeyData pk = new SQIsignPublicKeyData(engine.gf);
        SQIsignSecretKeyData sk = new SQIsignSecretKeyData(engine.gf);
        byte[] seed = new byte[SQIsignPrng.SEED_BYTES];
        random.nextBytes(seed);
        try
        {
            engine.keyGen.keygen(pk, sk, seed);
        }
        finally
        {
            Arrays.fill(seed, (byte)0);
        }

        byte[] pkEnc = new byte[engine.publicKeyBytes];
        byte[] skEnc = new byte[engine.secretKeyBytes];
        try
        {
            engine.encode.publicKeyToBytes(pkEnc, 0, pk);
            engine.encode.secretKeyToBytes(skEnc, 0, sk, pk);
            return new AsymmetricCipherKeyPair(new SQIsignPublicKeyParameters(params, pkEnc),
                new SQIsignPrivateKeyParameters(params, skEnc));
        }
        finally
        {
            Arrays.fill(skEnc, (byte)0);
        }
    }
}
