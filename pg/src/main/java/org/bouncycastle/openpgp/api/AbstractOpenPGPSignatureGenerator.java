package org.bouncycastle.openpgp.api;

import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPKeyPair;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPSignatureGenerator;
import org.bouncycastle.openpgp.api.exception.KeyPassphraseException;
import org.bouncycastle.openpgp.api.operator.PGPContentSignerBuilderProviderFactory;
import org.bouncycastle.openpgp.operator.PGPContentSignerBuilder;
import org.bouncycastle.openpgp.operator.PGPContentSignerBuilderProvider;

import java.util.LinkedHashSet;
import java.util.Set;

public abstract class AbstractOpenPGPSignatureGenerator
{

    protected final OpenPGPPolicy policy;
    protected final OpenPGPImplementation implementation;
    protected final Set<PGPContentSignerBuilderProviderFactory> customContentSignerBuilderProviderFactories = new LinkedHashSet<PGPContentSignerBuilderProviderFactory>();

    public AbstractOpenPGPSignatureGenerator(OpenPGPImplementation implementation,
                                             OpenPGPPolicy policy)
    {
        this.implementation = implementation;
        this.policy = policy;
    }

    /**
     * Add a custom {@link PGPContentSignerBuilderProviderFactory} for external key signing.
     * This is useful to allow e.g. signing with keys stored on hardware tokens or smart cards.
     * @param factory custom factory
     */
    protected void doAddCustomPGPContentSignerBuilderProviderFactory(PGPContentSignerBuilderProviderFactory factory)
    {
        customContentSignerBuilderProviderFactories.add(factory);
    }

    protected PGPSignatureGenerator initSignatureGenerator(
            SignatureParameters parameters,
            OpenPGPKey.OpenPGPSecretKey signingKey,
            KeyPassphraseProvider passphraseProvider)
            throws PGPException
    {
        if (parameters == null)
        {
            throw new IllegalStateException("SignatureParameters MUST NOT be null.");
        }

        if (signingKey.getPGPSecretKey().isExternalKey())
        {
            PGPPublicKey publicKey = signingKey.getPGPPublicKey();
            for (PGPContentSignerBuilderProviderFactory sigFac : customContentSignerBuilderProviderFactories)
            {
                PGPContentSignerBuilderProvider sigProv;
                try
                {
                    sigProv = sigFac.getPGPContentSignerBuilderProvider(
                            signingKey, passphraseProvider, parameters.getSignatureHashAlgorithmId());
                    if (sigProv == null)
                    {
                        // no matching card found
                        continue;
                    }
                }
                catch (PGPException e)
                {
                    // No matching card found
                    continue;
                }

                PGPContentSignerBuilder contentSignerBuilder;
                try
                {
                    contentSignerBuilder = sigProv.get(publicKey);
                }
                catch (IllegalArgumentException e)
                {
                    // Mismatched key
                    continue;
                }

                PGPSignatureGenerator sigGen = new PGPSignatureGenerator(contentSignerBuilder, publicKey);
                sigGen.init(parameters.getSignatureType(), null);

                return Utils.applyDefaultSubpackets(publicKey, parameters, parameters.getSignatureCreationTime(), null, sigGen);
            }

            throw new PGPException("Cannot initialize signature generator for external key " + signingKey.getKeyIdentifier());
        }
        else
        {
            char[] passphrase = passphraseProvider.getKeyPassword(signingKey);
            PGPKeyPair unlockedKey = signingKey.unlock(passphrase).getKeyPair();
            if (unlockedKey == null)
            {
                throw new KeyPassphraseException(signingKey, new PGPException("Cannot unlock secret key."));
            }

            return Utils.getPgpSignatureGenerator(implementation, signingKey.getPGPPublicKey(),
                    unlockedKey.getPrivateKey(), parameters, parameters.getSignatureCreationTime(), null);
        }
    }


    protected abstract int getPreferredHashAlgorithm(OpenPGPCertificate.OpenPGPComponentKey key);

}
