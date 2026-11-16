package org.bouncycastle.pqc.jcajce.provider;

import org.bouncycastle.asn1.bc.BCObjectIdentifiers;
import org.bouncycastle.jcajce.provider.config.ConfigurableProvider;
import org.bouncycastle.jcajce.provider.util.AsymmetricAlgorithmProvider;
import org.bouncycastle.pqc.jcajce.provider.snova.SnovaKeyFactorySpi;

public class Snova
{
    private static final String PREFIX = "org.bouncycastle.pqc.jcajce.provider.snova.";

    public static class Mappings
        extends AsymmetricAlgorithmProvider
    {
        public Mappings()
        {
        }

        public void configure(ConfigurableProvider provider)
        {
            provider.addAlgorithm("KeyFactory.Snova", PREFIX + "SnovaKeyFactorySpi");

            addKeyFactoryAlgorithm(provider, "SNOVA_I_K", PREFIX + "SnovaKeyFactorySpi$SNOVA_I_K", BCObjectIdentifiers.snova_I_K, new SnovaKeyFactorySpi.SNOVA_I_K());
            addKeyFactoryAlgorithm(provider, "SNOVA_I_B", PREFIX + "SnovaKeyFactorySpi$SNOVA_I_B", BCObjectIdentifiers.snova_I_B, new SnovaKeyFactorySpi.SNOVA_I_B());
            addKeyFactoryAlgorithm(provider, "SNOVA_I_S", PREFIX + "SnovaKeyFactorySpi$SNOVA_I_S", BCObjectIdentifiers.snova_I_S, new SnovaKeyFactorySpi.SNOVA_I_S());
            addKeyFactoryAlgorithm(provider, "SNOVA_III_K", PREFIX + "SnovaKeyFactorySpi$SNOVA_III_K", BCObjectIdentifiers.snova_III_K, new SnovaKeyFactorySpi.SNOVA_III_K());
            addKeyFactoryAlgorithm(provider, "SNOVA_III_B", PREFIX + "SnovaKeyFactorySpi$SNOVA_III_B", BCObjectIdentifiers.snova_III_B, new SnovaKeyFactorySpi.SNOVA_III_B());
            addKeyFactoryAlgorithm(provider, "SNOVA_III_S", PREFIX + "SnovaKeyFactorySpi$SNOVA_III_S", BCObjectIdentifiers.snova_III_S, new SnovaKeyFactorySpi.SNOVA_III_S());
            addKeyFactoryAlgorithm(provider, "SNOVA_V_K", PREFIX + "SnovaKeyFactorySpi$SNOVA_V_K", BCObjectIdentifiers.snova_V_K, new SnovaKeyFactorySpi.SNOVA_V_K());
            addKeyFactoryAlgorithm(provider, "SNOVA_V_B", PREFIX + "SnovaKeyFactorySpi$SNOVA_V_B", BCObjectIdentifiers.snova_V_B, new SnovaKeyFactorySpi.SNOVA_V_B());
            addKeyFactoryAlgorithm(provider, "SNOVA_V_S", PREFIX + "SnovaKeyFactorySpi$SNOVA_V_S", BCObjectIdentifiers.snova_V_S, new SnovaKeyFactorySpi.SNOVA_V_S());
            addKeyFactoryAlgorithm(provider, "SNOVA_I_K_AES", PREFIX + "SnovaKeyFactorySpi$SNOVA_I_K_AES", BCObjectIdentifiers.snova_I_K_aes, new SnovaKeyFactorySpi.SNOVA_I_K_AES());
            addKeyFactoryAlgorithm(provider, "SNOVA_I_B_AES", PREFIX + "SnovaKeyFactorySpi$SNOVA_I_B_AES", BCObjectIdentifiers.snova_I_B_aes, new SnovaKeyFactorySpi.SNOVA_I_B_AES());
            addKeyFactoryAlgorithm(provider, "SNOVA_I_S_AES", PREFIX + "SnovaKeyFactorySpi$SNOVA_I_S_AES", BCObjectIdentifiers.snova_I_S_aes, new SnovaKeyFactorySpi.SNOVA_I_S_AES());
            addKeyFactoryAlgorithm(provider, "SNOVA_III_K_AES", PREFIX + "SnovaKeyFactorySpi$SNOVA_III_K_AES", BCObjectIdentifiers.snova_III_K_aes, new SnovaKeyFactorySpi.SNOVA_III_K_AES());
            addKeyFactoryAlgorithm(provider, "SNOVA_III_B_AES", PREFIX + "SnovaKeyFactorySpi$SNOVA_III_B_AES", BCObjectIdentifiers.snova_III_B_aes, new SnovaKeyFactorySpi.SNOVA_III_B_AES());
            addKeyFactoryAlgorithm(provider, "SNOVA_III_S_AES", PREFIX + "SnovaKeyFactorySpi$SNOVA_III_S_AES", BCObjectIdentifiers.snova_III_S_aes, new SnovaKeyFactorySpi.SNOVA_III_S_AES());
            addKeyFactoryAlgorithm(provider, "SNOVA_V_K_AES", PREFIX + "SnovaKeyFactorySpi$SNOVA_V_K_AES", BCObjectIdentifiers.snova_V_K_aes, new SnovaKeyFactorySpi.SNOVA_V_K_AES());
            addKeyFactoryAlgorithm(provider, "SNOVA_V_B_AES", PREFIX + "SnovaKeyFactorySpi$SNOVA_V_B_AES", BCObjectIdentifiers.snova_V_B_aes, new SnovaKeyFactorySpi.SNOVA_V_B_AES());
            addKeyFactoryAlgorithm(provider, "SNOVA_V_S_AES", PREFIX + "SnovaKeyFactorySpi$SNOVA_V_S_AES", BCObjectIdentifiers.snova_V_S_aes, new SnovaKeyFactorySpi.SNOVA_V_S_AES());

            
            provider.addAlgorithm("KeyPairGenerator.Snova", PREFIX + "SnovaKeyPairGeneratorSpi");

            addKeyPairGeneratorAlgorithm(provider, "SNOVA_I_K", PREFIX + "SnovaKeyPairGeneratorSpi$SNOVA_I_K", BCObjectIdentifiers.snova_I_K);
            addKeyPairGeneratorAlgorithm(provider, "SNOVA_I_B", PREFIX + "SnovaKeyPairGeneratorSpi$SNOVA_I_B", BCObjectIdentifiers.snova_I_B);
            addKeyPairGeneratorAlgorithm(provider, "SNOVA_I_S", PREFIX + "SnovaKeyPairGeneratorSpi$SNOVA_I_S", BCObjectIdentifiers.snova_I_S);
            addKeyPairGeneratorAlgorithm(provider, "SNOVA_III_K", PREFIX + "SnovaKeyPairGeneratorSpi$SNOVA_III_K", BCObjectIdentifiers.snova_III_K);
            addKeyPairGeneratorAlgorithm(provider, "SNOVA_III_B", PREFIX + "SnovaKeyPairGeneratorSpi$SNOVA_III_B", BCObjectIdentifiers.snova_III_B);
            addKeyPairGeneratorAlgorithm(provider, "SNOVA_III_S", PREFIX + "SnovaKeyPairGeneratorSpi$SNOVA_III_S", BCObjectIdentifiers.snova_III_S);
            addKeyPairGeneratorAlgorithm(provider, "SNOVA_V_K", PREFIX + "SnovaKeyPairGeneratorSpi$SNOVA_V_K", BCObjectIdentifiers.snova_V_K);
            addKeyPairGeneratorAlgorithm(provider, "SNOVA_V_B", PREFIX + "SnovaKeyPairGeneratorSpi$SNOVA_V_B", BCObjectIdentifiers.snova_V_B);
            addKeyPairGeneratorAlgorithm(provider, "SNOVA_V_S", PREFIX + "SnovaKeyPairGeneratorSpi$SNOVA_V_S", BCObjectIdentifiers.snova_V_S);
            addKeyPairGeneratorAlgorithm(provider, "SNOVA_I_K_AES", PREFIX + "SnovaKeyPairGeneratorSpi$SNOVA_I_K_AES", BCObjectIdentifiers.snova_I_K_aes);
            addKeyPairGeneratorAlgorithm(provider, "SNOVA_I_B_AES", PREFIX + "SnovaKeyPairGeneratorSpi$SNOVA_I_B_AES", BCObjectIdentifiers.snova_I_B_aes);
            addKeyPairGeneratorAlgorithm(provider, "SNOVA_I_S_AES", PREFIX + "SnovaKeyPairGeneratorSpi$SNOVA_I_S_AES", BCObjectIdentifiers.snova_I_S_aes);
            addKeyPairGeneratorAlgorithm(provider, "SNOVA_III_K_AES", PREFIX + "SnovaKeyPairGeneratorSpi$SNOVA_III_K_AES", BCObjectIdentifiers.snova_III_K_aes);
            addKeyPairGeneratorAlgorithm(provider, "SNOVA_III_B_AES", PREFIX + "SnovaKeyPairGeneratorSpi$SNOVA_III_B_AES", BCObjectIdentifiers.snova_III_B_aes);
            addKeyPairGeneratorAlgorithm(provider, "SNOVA_III_S_AES", PREFIX + "SnovaKeyPairGeneratorSpi$SNOVA_III_S_AES", BCObjectIdentifiers.snova_III_S_aes);
            addKeyPairGeneratorAlgorithm(provider, "SNOVA_V_K_AES", PREFIX + "SnovaKeyPairGeneratorSpi$SNOVA_V_K_AES", BCObjectIdentifiers.snova_V_K_aes);
            addKeyPairGeneratorAlgorithm(provider, "SNOVA_V_B_AES", PREFIX + "SnovaKeyPairGeneratorSpi$SNOVA_V_B_AES", BCObjectIdentifiers.snova_V_B_aes);
            addKeyPairGeneratorAlgorithm(provider, "SNOVA_V_S_AES", PREFIX + "SnovaKeyPairGeneratorSpi$SNOVA_V_S_AES", BCObjectIdentifiers.snova_V_S_aes);
            
            addSignatureAlgorithm(provider, "Snova", PREFIX + "SignatureSpi$Base", BCObjectIdentifiers.snova);

            addSignatureAlgorithm(provider, "SNOVA_I_K", PREFIX + "SignatureSpi$SNOVA_I_K", BCObjectIdentifiers.snova_I_K);
            addSignatureAlgorithm(provider, "SNOVA_I_B", PREFIX + "SignatureSpi$SNOVA_I_B", BCObjectIdentifiers.snova_I_B);
            addSignatureAlgorithm(provider, "SNOVA_I_S", PREFIX + "SignatureSpi$SNOVA_I_S", BCObjectIdentifiers.snova_I_S);
            addSignatureAlgorithm(provider, "SNOVA_III_K", PREFIX + "SignatureSpi$SNOVA_III_K", BCObjectIdentifiers.snova_III_K);
            addSignatureAlgorithm(provider, "SNOVA_III_B", PREFIX + "SignatureSpi$SNOVA_III_B", BCObjectIdentifiers.snova_III_B);
            addSignatureAlgorithm(provider, "SNOVA_III_S", PREFIX + "SignatureSpi$SNOVA_III_S", BCObjectIdentifiers.snova_III_S);
            addSignatureAlgorithm(provider, "SNOVA_V_K", PREFIX + "SignatureSpi$SNOVA_V_K", BCObjectIdentifiers.snova_V_K);
            addSignatureAlgorithm(provider, "SNOVA_V_B", PREFIX + "SignatureSpi$SNOVA_V_B", BCObjectIdentifiers.snova_V_B);
            addSignatureAlgorithm(provider, "SNOVA_V_S", PREFIX + "SignatureSpi$SNOVA_V_S", BCObjectIdentifiers.snova_V_S);
            addSignatureAlgorithm(provider, "SNOVA_I_K_AES", PREFIX + "SignatureSpi$SNOVA_I_K_AES", BCObjectIdentifiers.snova_I_K_aes);
            addSignatureAlgorithm(provider, "SNOVA_I_B_AES", PREFIX + "SignatureSpi$SNOVA_I_B_AES", BCObjectIdentifiers.snova_I_B_aes);
            addSignatureAlgorithm(provider, "SNOVA_I_S_AES", PREFIX + "SignatureSpi$SNOVA_I_S_AES", BCObjectIdentifiers.snova_I_S_aes);
            addSignatureAlgorithm(provider, "SNOVA_III_K_AES", PREFIX + "SignatureSpi$SNOVA_III_K_AES", BCObjectIdentifiers.snova_III_K_aes);
            addSignatureAlgorithm(provider, "SNOVA_III_B_AES", PREFIX + "SignatureSpi$SNOVA_III_B_AES", BCObjectIdentifiers.snova_III_B_aes);
            addSignatureAlgorithm(provider, "SNOVA_III_S_AES", PREFIX + "SignatureSpi$SNOVA_III_S_AES", BCObjectIdentifiers.snova_III_S_aes);
            addSignatureAlgorithm(provider, "SNOVA_V_K_AES", PREFIX + "SignatureSpi$SNOVA_V_K_AES", BCObjectIdentifiers.snova_V_K_aes);
            addSignatureAlgorithm(provider, "SNOVA_V_B_AES", PREFIX + "SignatureSpi$SNOVA_V_B_AES", BCObjectIdentifiers.snova_V_B_aes);
            addSignatureAlgorithm(provider, "SNOVA_V_S_AES", PREFIX + "SignatureSpi$SNOVA_V_S_AES", BCObjectIdentifiers.snova_V_S_aes);
        }
    }
}
