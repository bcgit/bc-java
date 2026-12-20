package org.bouncycastle.pqc.crypto.mike;

import java.security.SecureRandom;

import org.bouncycastle.crypto.KeyGenerationParameters;

public final class MIKEKeyGenerationParameters
    extends KeyGenerationParameters
{
    private final MIKEParameters parameters;

    public MIKEKeyGenerationParameters(SecureRandom random, MIKEParameters parameters)
    {
        super(random, parameters.strength);
        this.parameters = parameters;
    }

    public MIKEParameters getParameters()
    {
        return parameters;
    }
}
