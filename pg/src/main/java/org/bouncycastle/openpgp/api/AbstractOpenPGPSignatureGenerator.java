package org.bouncycastle.openpgp.api;

import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.Set;

import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPKeyPair;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPSignatureGenerator;
import org.bouncycastle.openpgp.api.exception.KeyPassphraseException;
import org.bouncycastle.openpgp.api.operator.PGPContentSignerBuilderProviderFactory;
import org.bouncycastle.openpgp.operator.PGPContentSignerBuilder;
import org.bouncycastle.openpgp.operator.PGPContentSignerBuilderProvider;

/**
 * Base class of the signature generators of the API: what they share in signing with a key that is either
 * unlocked with a passphrase or held externally, on a card or token.
 */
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

    /**
     * Return a signature generator for a signature by the given key: unlocked with the passphrase provider, or
     * for a key held externally, by one of the custom factories.
     *
     * @param parameters signature parameters
     * @param signingKey signing key
     * @param passphraseProvider provider of the key's passphrase, or of the PIN of the card or token holding it
     * @return initialised signature generator
     * @throws PGPException if the key cannot be unlocked, or no factory can sign for an external key
     */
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
            return initExternalSignatureGenerator(parameters, signingKey, passphraseProvider, null);
        }

        char[] passphrase = passphraseProvider.getKeyPassword(signingKey);
        PGPKeyPair unlockedKey = signingKey.unlock(passphrase).getKeyPair();
        if (unlockedKey == null)
        {
            throw new KeyPassphraseException(signingKey, new PGPException("Cannot unlock secret key."));
        }

        return Utils.getPgpSignatureGenerator(implementation, signingKey.getPGPPublicKey(),
            unlockedKey.getPrivateKey(), parameters, parameters.getSignatureCreationTime(), null);
    }

    /**
     * Return a signature generator for a key held externally, from the first custom factory that has the key.
     * The operation, if any, is applied to the hashed subpackets before the function the parameters carry.
     */
    PGPSignatureGenerator initExternalSignatureGenerator(
        SignatureParameters parameters,
        OpenPGPKey.OpenPGPSecretKey signingKey,
        KeyPassphraseProvider passphraseProvider,
        Utils.HashedSubpacketsOperation operation)
        throws PGPException
    {
        PGPPublicKey publicKey = signingKey.getPGPPublicKey();
        for (Iterator<PGPContentSignerBuilderProviderFactory> it = customContentSignerBuilderProviderFactories.iterator(); it.hasNext();)
        {
            PGPContentSignerBuilderProviderFactory sigFac = it.next();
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

            return Utils.applyDefaultSubpackets(publicKey, parameters, parameters.getSignatureCreationTime(), operation, sigGen);
        }

        throw new PGPException("Cannot initialize signature generator for external key " + signingKey.getKeyIdentifier());
    }
    protected abstract int getPreferredHashAlgorithm(OpenPGPCertificate.OpenPGPComponentKey key);
}
