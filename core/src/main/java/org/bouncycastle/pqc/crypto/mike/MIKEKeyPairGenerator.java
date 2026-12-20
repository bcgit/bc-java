package org.bouncycastle.pqc.crypto.mike;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.AsymmetricCipherKeyPairGenerator;
import org.bouncycastle.crypto.CryptoServicePurpose;
import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.bouncycastle.crypto.KeyGenerationParameters;
import org.bouncycastle.crypto.constraints.DefaultServiceProperties;
import org.bouncycastle.util.Arrays;

public final class MIKEKeyPairGenerator
    implements AsymmetricCipherKeyPairGenerator
{
    private MIKEKeyGenerationParameters params;

    public void init(KeyGenerationParameters parameters)
    {
        params = null;
        if (!(parameters instanceof MIKEKeyGenerationParameters))
        {
            throw new IllegalArgumentException("MIKE key generation parameters required");
        }
        CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties("MIKEKeyGen",
            parameters.getStrength(), parameters, CryptoServicePurpose.KEYGEN));
        params = (MIKEKeyGenerationParameters)parameters;
    }

    public AsymmetricCipherKeyPair generateKeyPair()
    {
        MIKEKeyGenerationParameters generation = params;
        if (generation == null)
        {
            throw new IllegalStateException("MIKE key pair generator not initialized");
        }
        MIKEParameters p = generation.getParameters();
        byte[] scalar = new byte[p.getPrivateKeyLength()];
        MIKEPrivateKeyParameters sk = null;
        try
        {
            generation.getRandom().nextBytes(scalar);
            scalar[0] = (byte)((scalar[0] & 0xF8) | 3);
            scalar[scalar.length - 1] &= 0x0F;
            sk = new MIKEPrivateKeyParameters(p, scalar);
            AsymmetricCipherKeyPair pair = new AsymmetricCipherKeyPair(sk.generatePublicKey(), sk);
            sk = null;
            return pair;
        }
        finally
        {
            Arrays.clear(scalar);
            if (sk != null)
            {
                sk.erase();
            }
        }
    }
}
