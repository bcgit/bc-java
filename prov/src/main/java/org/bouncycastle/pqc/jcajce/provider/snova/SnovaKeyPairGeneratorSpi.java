package org.bouncycastle.pqc.jcajce.provider.snova;

import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidParameterException;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;
import java.util.HashMap;
import java.util.Map;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.bouncycastle.jcajce.util.SpecUtil;
import org.bouncycastle.pqc.crypto.snova.SnovaKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.snova.SnovaKeyPairGenerator;
import org.bouncycastle.pqc.crypto.snova.SnovaParameters;
import org.bouncycastle.pqc.crypto.snova.SnovaPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.snova.SnovaPublicKeyParameters;
import org.bouncycastle.pqc.jcajce.spec.SnovaParameterSpec;
import org.bouncycastle.util.Strings;

public class SnovaKeyPairGeneratorSpi
    extends java.security.KeyPairGenerator
{
    private static Map parameters = new HashMap();

    static
    {
        parameters.put("SNOVA_I_K", SnovaParameters.SNOVA_I_K);
        parameters.put("SNOVA_I_B", SnovaParameters.SNOVA_I_B);
        parameters.put("SNOVA_I_S", SnovaParameters.SNOVA_I_S);
        parameters.put("SNOVA_III_K", SnovaParameters.SNOVA_III_K);
        parameters.put("SNOVA_III_B", SnovaParameters.SNOVA_III_B);
        parameters.put("SNOVA_III_S", SnovaParameters.SNOVA_III_S);
        parameters.put("SNOVA_V_K", SnovaParameters.SNOVA_V_K);
        parameters.put("SNOVA_V_B", SnovaParameters.SNOVA_V_B);
        parameters.put("SNOVA_V_S", SnovaParameters.SNOVA_V_S);
        parameters.put("SNOVA_I_K_AES", SnovaParameters.SNOVA_I_K_AES);
        parameters.put("SNOVA_I_B_AES", SnovaParameters.SNOVA_I_B_AES);
        parameters.put("SNOVA_I_S_AES", SnovaParameters.SNOVA_I_S_AES);
        parameters.put("SNOVA_III_K_AES", SnovaParameters.SNOVA_III_K_AES);
        parameters.put("SNOVA_III_B_AES", SnovaParameters.SNOVA_III_B_AES);
        parameters.put("SNOVA_III_S_AES", SnovaParameters.SNOVA_III_S_AES);
        parameters.put("SNOVA_V_K_AES", SnovaParameters.SNOVA_V_K_AES);
        parameters.put("SNOVA_V_B_AES", SnovaParameters.SNOVA_V_B_AES);
        parameters.put("SNOVA_V_S_AES", SnovaParameters.SNOVA_V_S_AES);
        parameters.put(SnovaParameterSpec.SNOVA_I_K.getName(), SnovaParameters.SNOVA_I_K);
        parameters.put(SnovaParameterSpec.SNOVA_I_B.getName(), SnovaParameters.SNOVA_I_B);
        parameters.put(SnovaParameterSpec.SNOVA_I_S.getName(), SnovaParameters.SNOVA_I_S);
        parameters.put(SnovaParameterSpec.SNOVA_III_K.getName(), SnovaParameters.SNOVA_III_K);
        parameters.put(SnovaParameterSpec.SNOVA_III_B.getName(), SnovaParameters.SNOVA_III_B);
        parameters.put(SnovaParameterSpec.SNOVA_III_S.getName(), SnovaParameters.SNOVA_III_S);
        parameters.put(SnovaParameterSpec.SNOVA_V_K.getName(), SnovaParameters.SNOVA_V_K);
        parameters.put(SnovaParameterSpec.SNOVA_V_B.getName(), SnovaParameters.SNOVA_V_B);
        parameters.put(SnovaParameterSpec.SNOVA_V_S.getName(), SnovaParameters.SNOVA_V_S);
        parameters.put(SnovaParameterSpec.SNOVA_I_K_AES.getName(), SnovaParameters.SNOVA_I_K_AES);
        parameters.put(SnovaParameterSpec.SNOVA_I_B_AES.getName(), SnovaParameters.SNOVA_I_B_AES);
        parameters.put(SnovaParameterSpec.SNOVA_I_S_AES.getName(), SnovaParameters.SNOVA_I_S_AES);
        parameters.put(SnovaParameterSpec.SNOVA_III_K_AES.getName(), SnovaParameters.SNOVA_III_K_AES);
        parameters.put(SnovaParameterSpec.SNOVA_III_B_AES.getName(), SnovaParameters.SNOVA_III_B_AES);
        parameters.put(SnovaParameterSpec.SNOVA_III_S_AES.getName(), SnovaParameters.SNOVA_III_S_AES);
        parameters.put(SnovaParameterSpec.SNOVA_V_K_AES.getName(), SnovaParameters.SNOVA_V_K_AES);
        parameters.put(SnovaParameterSpec.SNOVA_V_B_AES.getName(), SnovaParameters.SNOVA_V_B_AES);
        parameters.put(SnovaParameterSpec.SNOVA_V_S_AES.getName(), SnovaParameters.SNOVA_V_S_AES);
    }

    SnovaKeyGenerationParameters param;
    private SnovaParameters snovaParameters;
    SnovaKeyPairGenerator engine = new SnovaKeyPairGenerator();

    SecureRandom random = CryptoServicesRegistrar.getSecureRandom();
    boolean initialised = false;

    public SnovaKeyPairGeneratorSpi()
    {
        super("Snova");
    }

    protected SnovaKeyPairGeneratorSpi(SnovaParameters SnovaParameters)
    {
        super(SnovaParameters.getName());
        this.snovaParameters = SnovaParameters;

        param = new SnovaKeyGenerationParameters(random, SnovaParameters);

        engine.init(param);
        initialised = true;
    }

    public void initialize(
        int strength,
        SecureRandom random)
    {
        // what the JCA specifies here; it extends IllegalArgumentException, so catches still match
        throw new InvalidParameterException("use AlgorithmParameterSpec");
    }

    public void initialize(
        AlgorithmParameterSpec params,
        SecureRandom random)
        throws InvalidAlgorithmParameterException
    {
        String name = getNameFromParams(params);

        if (name != null)
        {
            SnovaParameters snovaParams = (SnovaParameters)parameters.get(name);
            if (snovaParams == null)
            {
                throw new InvalidAlgorithmParameterException("unknown parameter set name: " + name);
            }

            if (snovaParameters != null && !snovaParams.getName().equals(snovaParameters.getName()))
            {
                throw new InvalidAlgorithmParameterException("key pair generator locked to " + getAlgorithm());
            }

            param = new SnovaKeyGenerationParameters(random, snovaParams);

            engine.init(param);
            initialised = true;
        }
        else
        {
            throw new InvalidAlgorithmParameterException("invalid ParameterSpec: " + params);
        }
    }

    private static String getNameFromParams(AlgorithmParameterSpec paramSpec)
    {
        if (paramSpec instanceof SnovaParameterSpec)
        {
            SnovaParameterSpec SnovaParams = (SnovaParameterSpec)paramSpec;
            return SnovaParams.getName();
        }
        else
        {
            String name = SpecUtil.getNameFrom(paramSpec);

            // null where the spec has no getName(), which the caller reports as the exception it declares
            return (name == null) ? null : Strings.toUpperCase(name);
        }
    }

    public KeyPair generateKeyPair()
    {
        if (!initialised)
        {
            param = new SnovaKeyGenerationParameters(random, SnovaParameters.SNOVA_I_K);

            engine.init(param);
            initialised = true;
        }

        AsymmetricCipherKeyPair pair = engine.generateKeyPair();
        SnovaPublicKeyParameters pub = (SnovaPublicKeyParameters)pair.getPublic();
        SnovaPrivateKeyParameters priv = (SnovaPrivateKeyParameters)pair.getPrivate();

        return new KeyPair(new BCSnovaPublicKey(pub), new BCSnovaPrivateKey(priv));
    }

    public static class SNOVA_I_K
        extends SnovaKeyPairGeneratorSpi
    {
        public SNOVA_I_K()
        {
            super(SnovaParameters.SNOVA_I_K);
        }
    }

    public static class SNOVA_I_B
        extends SnovaKeyPairGeneratorSpi
    {
        public SNOVA_I_B()
        {
            super(SnovaParameters.SNOVA_I_B);
        }
    }

    public static class SNOVA_I_S
        extends SnovaKeyPairGeneratorSpi
    {
        public SNOVA_I_S()
        {
            super(SnovaParameters.SNOVA_I_S);
        }
    }

    public static class SNOVA_III_K
        extends SnovaKeyPairGeneratorSpi
    {
        public SNOVA_III_K()
        {
            super(SnovaParameters.SNOVA_III_K);
        }
    }

    public static class SNOVA_III_B
        extends SnovaKeyPairGeneratorSpi
    {
        public SNOVA_III_B()
        {
            super(SnovaParameters.SNOVA_III_B);
        }
    }

    public static class SNOVA_III_S
        extends SnovaKeyPairGeneratorSpi
    {
        public SNOVA_III_S()
        {
            super(SnovaParameters.SNOVA_III_S);
        }
    }

    public static class SNOVA_V_K
        extends SnovaKeyPairGeneratorSpi
    {
        public SNOVA_V_K()
        {
            super(SnovaParameters.SNOVA_V_K);
        }
    }

    public static class SNOVA_V_B
        extends SnovaKeyPairGeneratorSpi
    {
        public SNOVA_V_B()
        {
            super(SnovaParameters.SNOVA_V_B);
        }
    }

    public static class SNOVA_V_S
        extends SnovaKeyPairGeneratorSpi
    {
        public SNOVA_V_S()
        {
            super(SnovaParameters.SNOVA_V_S);
        }
    }

    public static class SNOVA_I_K_AES
        extends SnovaKeyPairGeneratorSpi
    {
        public SNOVA_I_K_AES()
        {
            super(SnovaParameters.SNOVA_I_K_AES);
        }
    }

    public static class SNOVA_I_B_AES
        extends SnovaKeyPairGeneratorSpi
    {
        public SNOVA_I_B_AES()
        {
            super(SnovaParameters.SNOVA_I_B_AES);
        }
    }

    public static class SNOVA_I_S_AES
        extends SnovaKeyPairGeneratorSpi
    {
        public SNOVA_I_S_AES()
        {
            super(SnovaParameters.SNOVA_I_S_AES);
        }
    }

    public static class SNOVA_III_K_AES
        extends SnovaKeyPairGeneratorSpi
    {
        public SNOVA_III_K_AES()
        {
            super(SnovaParameters.SNOVA_III_K_AES);
        }
    }

    public static class SNOVA_III_B_AES
        extends SnovaKeyPairGeneratorSpi
    {
        public SNOVA_III_B_AES()
        {
            super(SnovaParameters.SNOVA_III_B_AES);
        }
    }

    public static class SNOVA_III_S_AES
        extends SnovaKeyPairGeneratorSpi
    {
        public SNOVA_III_S_AES()
        {
            super(SnovaParameters.SNOVA_III_S_AES);
        }
    }

    public static class SNOVA_V_K_AES
        extends SnovaKeyPairGeneratorSpi
    {
        public SNOVA_V_K_AES()
        {
            super(SnovaParameters.SNOVA_V_K_AES);
        }
    }

    public static class SNOVA_V_B_AES
        extends SnovaKeyPairGeneratorSpi
    {
        public SNOVA_V_B_AES()
        {
            super(SnovaParameters.SNOVA_V_B_AES);
        }
    }

    public static class SNOVA_V_S_AES
        extends SnovaKeyPairGeneratorSpi
    {
        public SNOVA_V_S_AES()
        {
            super(SnovaParameters.SNOVA_V_S_AES);
        }
    }
}

