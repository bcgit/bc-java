package org.bouncycastle.pqc.crypto.snova;

import java.security.SecureRandom;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.AsymmetricCipherKeyPairGenerator;
import org.bouncycastle.crypto.KeyGenerationParameters;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.math.raw.GF16;
import org.bouncycastle.util.Arrays;

/**
 * Implementation of the SNOVA asymmetric key pair generator, following the round 3 specification
 * (SNOVA v3.0).
 * <p>
 * A key pair comes from one 48-byte draw: a 16-byte public seed and a 32-byte private seed. The
 * public key is the public seed followed by the packed P22 of the m1 public matrices; the private
 * key is the two seeds followed by the first 48 bytes of SHAKE256 of the public key.
 * </p>
 *
 * <p>References:</p>
 * <ul>
 *   <li><a href="https://snova.pqclab.org/">SNOVA Official Website</a></li>
 *   <li><a href="https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/SNOVA_specifications.pdf">SNOVA Specification, version 3.0</a></li>
 *   <li><a href="https://github.com/PQCLAB-SNOVA/SNOVA">SNOVA Reference Implementation</a></li>
 * </ul>
 */
public class SnovaKeyPairGenerator
    implements AsymmetricCipherKeyPairGenerator
{
    private static final int seedLength = 48;
    static final int publicSeedLength = 16;
    static final int privateSeedLength = 32;
    static final int publicKeyHashLength = 48;
    private SnovaParameters params;
    private SecureRandom random;
    private boolean initialized;

    @Override
    public void init(KeyGenerationParameters param)
    {
        SnovaKeyGenerationParameters snovaParams = (SnovaKeyGenerationParameters)param;
        this.params = snovaParams.getParameters();
        this.random = snovaParams.getRandom();
        this.initialized = true;
    }

    @Override
    public AsymmetricCipherKeyPair generateKeyPair()
    {
        if (!initialized)
        {
            throw new IllegalStateException("SNOVA key pair generator not initialized");
        }

        // the public seed, then the private seed
        byte[] seedPair = new byte[seedLength];
        byte[] sk = new byte[params.getPrivateKeyLength()];

        try
        {
            random.nextBytes(seedPair);

            byte[] pk = derivePublicKey(params, seedPair);

            System.arraycopy(seedPair, 0, sk, 0, seedLength);
            hashPublicKey(pk, sk, seedLength);

            SnovaPublicKeyParameters pubKey = new SnovaPublicKeyParameters(params, pk);
            // the private key parameters keep a copy of their own, and have no need to check a public
            // key the private key was just formed from
            SnovaPrivateKeyParameters privKey = new SnovaPrivateKeyParameters(params, sk, pubKey, false);

            return new AsymmetricCipherKeyPair(pubKey, privKey);
        }
        finally
        {
            Arrays.fill(seedPair, (byte)0);
            Arrays.fill(sk, (byte)0);
        }
    }

    /**
     * The hash of a public key that a private key holds and the signed hash absorbs: the first
     * publicKeyHashLength bytes of SHAKE256 of the public key, written to out at outOff.
     */
    static void hashPublicKey(byte[] pk, byte[] out, int outOff)
    {
        SHAKEDigest shake = new SHAKEDigest(256);
        shake.update(pk, 0, pk.length);
        shake.doFinal(out, outOff, publicKeyHashLength);
    }

    /**
     * The public key of a seed pair, the public seed at seeds[0] followed by the private seed: the
     * public seed, then the packed P22 of the m1 public matrices.
     */
    static byte[] derivePublicKey(SnovaParameters params, byte[] seeds)
    {
        SnovaEngine engine = SnovaEngine.getInstance(params);

        int lsq = params.getLsq();
        byte[] t12 = new byte[params.getV() * params.getO() * lsq];
        byte[] f12 = new byte[params.getM1() * params.getV() * params.getO() * lsq];
        byte[] p22 = new byte[params.getM1() * params.getO() * params.getO() * lsq];

        try
        {
            engine.genT12(seeds, publicSeedLength, t12);
            byte[] p = engine.genPublicMatrices(seeds, 0);
            engine.genF12AndP22(p, t12, f12, p22);

            byte[] pk = new byte[params.getPublicKeyLength()];
            System.arraycopy(seeds, 0, pk, 0, publicSeedLength);
            GF16.encode(p22, pk, publicSeedLength, p22.length);
            return pk;
        }
        finally
        {
            Arrays.fill(t12, (byte)0);
            Arrays.fill(f12, (byte)0);
        }
    }
}
