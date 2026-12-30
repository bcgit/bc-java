package org.bouncycastle.jsse.provider;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.Hashtable;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.SortedSet;
import java.util.TreeSet;
import java.util.Vector;

import org.bouncycastle.jsse.BCSSLContext;
import org.bouncycastle.jsse.BCSSLParameters;
import org.bouncycastle.jsse.BCX509ExtendedKeyManager;
import org.bouncycastle.jsse.BCX509ExtendedTrustManager;
import org.bouncycastle.jsse.java.security.BCAlgorithmConstraints;
import org.bouncycastle.jsse.java.security.BCCryptoPrimitive;
import org.bouncycastle.tls.ProtocolVersion;
import org.bouncycastle.tls.SignatureAndHashAlgorithm;
import org.bouncycastle.tls.TlsUtils;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCrypto;
import org.bouncycastle.util.Properties;

final class ContextData
    implements BCSSLContext
{
    private static final Set<BCCryptoPrimitive> TLS_CRYPTO_PRIMITIVES_BC = JsseUtils.KEY_AGREEMENT_CRYPTO_PRIMITIVES_BC;

    private final boolean fipsMode;
    private final JcaTlsCrypto crypto;
    private final BCX509ExtendedKeyManager x509KeyManager;
    private final BCX509ExtendedTrustManager x509TrustManager;
    private final Map<String, CipherSuiteInfo> supportedCipherSuites;
    private final Map<String, ProtocolVersion> supportedProtocols;
    private final String[] defaultCipherSuitesClient;
    private final String[] defaultCipherSuitesServer;
    private final String[] defaultProtocolsClient;
    private final String[] defaultProtocolsServer;
    private final ProvSSLSessionContext clientSessionContext;
    private final ProvSSLSessionContext serverSessionContext;
    private final NamedGroupInfo.PerContext namedGroups;
    private final SignatureSchemeInfo.PerContext signatureSchemes;
    private final ExtensionTypeInfo.PerContext extensionTypes;
    private final int maxHandshakeMessageSize;
    private final int handshakeTimeoutMillis;
    private final boolean serverEnableStatusRequest;
    private final OcspStapleCache ocspStapleCache;
    private final boolean defaultUseNamedGroupsOrder;
    private final boolean defaultUseSignatureSchemesOrder;
    private final boolean clientEnableDelegatedTasks;
    private final boolean serverEnableDelegatedTasks;

    ContextData(boolean fipsMode, JcaTlsCrypto crypto, BCX509ExtendedKeyManager x509KeyManager,
        BCX509ExtendedTrustManager x509TrustManager, Map<String, CipherSuiteInfo> supportedCipherSuites,
        Map<String, ProtocolVersion> supportedProtocols, String[] defaultCipherSuitesClient,
        String[] defaultCipherSuitesServer, String[] defaultProtocolsClient, String[] defaultProtocolsServer)
    {
        this.fipsMode = fipsMode;
        this.crypto = crypto;
        this.x509KeyManager = x509KeyManager;
        this.x509TrustManager = x509TrustManager;
        this.supportedCipherSuites = supportedCipherSuites;
        this.supportedProtocols = supportedProtocols;
        this.defaultCipherSuitesClient = defaultCipherSuitesClient;
        this.defaultCipherSuitesServer = defaultCipherSuitesServer;
        this.defaultProtocolsClient = defaultProtocolsClient;
        this.defaultProtocolsServer = defaultProtocolsServer;
        this.clientSessionContext = new ProvSSLSessionContext(this);
        this.serverSessionContext = new ProvSSLSessionContext(this);
        this.namedGroups = NamedGroupInfo.createPerContext(fipsMode, crypto);
        this.signatureSchemes = SignatureSchemeInfo.createPerContext(fipsMode, crypto, namedGroups);
        /*
         * NOTE: read per context, like the named groups and signature schemes above. SunJSSE reads
         * jdk.tls.client.disableExtensions and jdk.tls.server.disableExtensions once per class load.
         */
        this.extensionTypes = ExtensionTypeInfo.createPerContext();
        this.maxHandshakeMessageSize = PropertyUtils.getIntegerSystemProperty(
            "jdk.tls.maxHandshakeMessageSize", 32768, 1024, Integer.MAX_VALUE);
        this.handshakeTimeoutMillis = PropertyUtils.getIntegerSystemProperty(
            "org.bouncycastle.jsse.handshakeTimeoutMillis", 0, 0, Integer.MAX_VALUE);
        /*
         * NOTE: read per context rather than once per class load, unlike the neighbouring jsse
         * switches. SunJSSE reads this one per context too (an SSLContextImpl instance field), so a
         * process can host one SSLContext that staples and another that does not.
         */
        this.serverEnableStatusRequest = PropertyUtils.getBooleanSystemProperty(
            "jdk.tls.server.enableStatusRequestExtension", false);
        // nothing reaches the cache unless a server in this context staples, so don't build one
        this.ocspStapleCache = serverEnableStatusRequest ? OcspStapleCache.create(crypto.getHelper()) : null;
        /*
         * NOTE: also read per context (see above), so that an SSLContext initialised after the
         * property is set honours it and one initialised before is unaffected. It only seeds the
         * default in ProvSSLParameters; a value set on the connection's BCSSLParameters still wins.
         */
        this.defaultUseNamedGroupsOrder = PropertyUtils.getBooleanSystemProperty(
            Properties.JSSE_USE_NAMED_GROUPS_ORDER, false);
        // NOTE: also read per context, and only a default, like the named groups order above.
        this.defaultUseSignatureSchemesOrder = PropertyUtils.getBooleanSystemProperty(
            Properties.JSSE_USE_SIGNATURE_SCHEMES_ORDER, false);
        /*
         * NOTE: also read per context (see above). Whether an SSLEngine from this context hands out
         * handshake steps as delegated tasks (see ProvSSLEngine.getDelegatedTask) rather than running
         * them inside wrap/unwrap, per role.
         */
        this.clientEnableDelegatedTasks = PropertyUtils.getBooleanSystemProperty(
            Properties.JSSE_CLIENT_ENABLE_DELEGATED_TASKS, false);
        this.serverEnableDelegatedTasks = PropertyUtils.getBooleanSystemProperty(
            Properties.JSSE_SERVER_ENABLE_DELEGATED_TASKS, false);
    }

    int[] getActiveCipherSuites(JcaTlsCrypto crypto, ProvSSLParameters sslParameters,
        ProtocolVersion[] activeProtocolVersions)
    {
        String[] enabledCipherSuites = sslParameters.getCipherSuitesArray();
        BCAlgorithmConstraints algorithmConstraints = sslParameters.getAlgorithmConstraints();

        ProtocolVersion latest = ProtocolVersion.getLatestTLS(activeProtocolVersions);
        ProtocolVersion earliest = ProtocolVersion.getEarliestTLS(activeProtocolVersions);

        boolean post13Active = TlsUtils.isTLSv13(latest);
        boolean pre13Active = !TlsUtils.isTLSv13(earliest);

        int[] candidates = new int[enabledCipherSuites.length];

        int count = 0;
        for (String enabledCipherSuite : enabledCipherSuites)
        {
            CipherSuiteInfo candidate = supportedCipherSuites.get(enabledCipherSuite);
            if (null == candidate)
            {
                continue;
            }
            if (candidate.isTLSv13())
            {
                if (!post13Active)
                {
                    continue;
                }
            }
            else
            {
                if (!pre13Active)
                {
                    continue;
                }
            }
            if (!algorithmConstraints.permits(TLS_CRYPTO_PRIMITIVES_BC, enabledCipherSuite, null))
            {
                continue;
            }

            /*
             * TODO[jsse] SunJSSE also checks that the cipher suite is usable for at least one of
             * the active protocol versions. Also, if the cipher suite involves a key exchange,
             * there must be at least one suitable NamedGroup available.
             */

            candidates[count++] = candidate.getCipherSuite();
        }

        /*
         * TODO Move cipher suite management into CipherSuiteInfo (PerConnection/PerContext pattern
         * like NamedGroupInfo) to avoid unnecessary repetition of these sorts of checks.
         */
        int[] result = TlsUtils.getSupportedCipherSuites(crypto, candidates, 0, count);

        if (result.length < 1)
        {
            // TODO[jsse] Refactor so that this can be an SSLHandshakeException?
            throw new IllegalStateException("No usable cipher suites enabled");
        }

        return result;
    }

    ProtocolVersion[] getActiveProtocolVersions(ProvSSLParameters sslParameters)
    {
//        String[] enabledCipherSuites = sslParameters.getCipherSuitesArray();
        String[] enabledProtocols = sslParameters.getProtocolsArray();
        BCAlgorithmConstraints algorithmConstraints = sslParameters.getAlgorithmConstraints();

        SortedSet<ProtocolVersion> result = new TreeSet<ProtocolVersion>(new Comparator<ProtocolVersion>()
        {
            public int compare(ProtocolVersion o1, ProtocolVersion o2)
            {
                return o1.isLaterVersionOf(o2) ? -1 : o2.isLaterVersionOf(o1) ? 1 : 0;
            }
        });

        for (String enabledProtocol : enabledProtocols)
        {
            ProtocolVersion candidate = supportedProtocols.get(enabledProtocol);
            if (null == candidate)
            {
                continue;
            }
            if (!algorithmConstraints.permits(TLS_CRYPTO_PRIMITIVES_BC, enabledProtocol, null))
            {
                continue;
            }

            /*
             * TODO[jsse] SunJSSE also checks that there is at least one "activatable" cipher suite
             * that could be used for this protocol version.
             */

            result.add(candidate);
        }

        if (result.isEmpty())
        {
            // TODO[jsse] Refactor so that this can be an SSLHandshakeException?
            throw new IllegalStateException("No usable protocols enabled");
        }

        return result.toArray(new ProtocolVersion[result.size()]);
    }

    ProvSSLSessionContext getClientSessionContext()
    {
        return clientSessionContext;
    }

    JcaTlsCrypto getCrypto()
    {
        return crypto;
    }

    String[] getDefaultCipherSuites(boolean isClient)
    {
        return implGetDefaultCipherSuites(isClient).clone();
    }

    String[] getDefaultProtocols(boolean isClient)
    {
        return implGetDefaultProtocols(isClient).clone();
    }

    public BCSSLParameters getDefaultParameters(boolean isClient)
    {
        return SSLParametersUtil.getParameters(getDefaultSSLParameters(isClient));
    }

    ProvSSLParameters getDefaultSSLParameters(boolean isClient)
    {
        return new ProvSSLParameters(this, implGetDefaultCipherSuites(isClient), implGetDefaultProtocols(isClient));
    }

    int getMaxHandshakeMessageSize()
    {
        return maxHandshakeMessageSize;
    }

    int getHandshakeTimeoutMillis()
    {
        return handshakeTimeoutMillis;
    }

    /**
     * Whether a server in this context offers RFC 6066 status_request / RFC 6961 status_request_v2,
     * from <code>jdk.tls.server.enableStatusRequestExtension</code>. Off unless asked for, since
     * enabling it has the server make outbound OCSP requests on a client's behalf.
     */
    boolean isServerEnableStatusRequest()
    {
        return serverEnableStatusRequest;
    }

    /**
     * The OCSP responses available for a server in this context to staple. Held per context, as the
     * JDK holds its own StatusResponseManager, so that connections share it - a cache scoped to a
     * connection would never see a second hit.
     *
     * @return the cache, or null when {@link #isServerEnableStatusRequest()} is false and nothing
     *         would ever ask it for a response.
     */
    OcspStapleCache getOcspStapleCache()
    {
        return ocspStapleCache;
    }

    /**
     * The initial value of {@link ProvSSLParameters#getUseNamedGroupsOrder()} for parameters created
     * in this context, from <code>org.bouncycastle.jsse.useNamedGroupsOrder</code> (default false).
     */
    boolean getDefaultUseNamedGroupsOrder()
    {
        return defaultUseNamedGroupsOrder;
    }

    /**
     * The initial value of {@link ProvSSLParameters#getUseSignatureSchemesOrder()} for parameters created
     * in this context, from <code>org.bouncycastle.jsse.useSignatureSchemesOrder</code> (default false).
     */
    boolean getDefaultUseSignatureSchemesOrder()
    {
        return defaultUseSignatureSchemesOrder;
    }

    boolean getEnableDelegatedTasks(boolean isClient)
    {
        return isClient ? clientEnableDelegatedTasks : serverEnableDelegatedTasks;
    }

    NamedGroupInfo.PerConnection getNamedGroupsClient(ProvSSLParameters sslParameters,
        ProtocolVersion[] activeProtocolVersions)
    {
        return NamedGroupInfo.createPerConnectionClient(namedGroups, sslParameters, activeProtocolVersions);
    }

    NamedGroupInfo.PerConnection getNamedGroupsServer(ProvSSLParameters sslParameters,
        ProtocolVersion negotiatedVersion)
    {
        return NamedGroupInfo.createPerConnectionServer(namedGroups, sslParameters, negotiatedVersion);
    }

    ProvSSLSessionContext getServerSessionContext()
    {
        return serverSessionContext;
    }

    List<SignatureSchemeInfo> getSignatureSchemes(Vector<SignatureAndHashAlgorithm> sigAndHashAlgs)
    {
        return SignatureSchemeInfo.getSignatureSchemes(signatureSchemes, sigAndHashAlgs);
    }

    SignatureSchemeInfo.PerConnection getSignatureSchemesClient(ProvSSLParameters sslParameters,
        ProtocolVersion[] activeProtocolVersions, NamedGroupInfo.PerConnection namedGroups)
    {
        return SignatureSchemeInfo.createPerConnectionClient(signatureSchemes, sslParameters, activeProtocolVersions,
            namedGroups);
    }

    SignatureSchemeInfo.PerConnection getSignatureSchemesServer(ProvSSLParameters sslParameters,
        ProtocolVersion negotiatedVersion, NamedGroupInfo.PerConnection namedGroups)
    {
        return SignatureSchemeInfo.createPerConnectionServer(signatureSchemes, sslParameters, negotiatedVersion,
            namedGroups);
    }

    String[] getSupportedCipherSuites()
    {
        return JsseUtils.getKeysArray(supportedCipherSuites);
    }

    String[] getSupportedCipherSuites(String[] cipherSuites)
    {
        if (null == cipherSuites)
        {
            throw new NullPointerException("'cipherSuites' cannot be null");
        }

        ArrayList<String> result = new ArrayList<String>(cipherSuites.length);
        for (String cipherSuite : cipherSuites)
        {
            if (TlsUtils.isNullOrEmpty(cipherSuite))
            {
                throw new IllegalArgumentException("'cipherSuites' cannot contain null or empty string elements");
            }

            if (supportedCipherSuites.containsKey(cipherSuite))
            {
                result.add(cipherSuite);
            }
        }

        // NOTE: This method must always return a copy, so no fast path when all supported
        return JsseUtils.getArray(result);
    }

    String[] getSupportedProtocols()
    {
        return JsseUtils.getKeysArray(supportedProtocols);
    }

    public BCSSLParameters getSupportedParameters(boolean isClient)
    {
        return SSLParametersUtil.getParameters(getSupportedSSLParameters(isClient));
    }

    ProvSSLParameters getSupportedSSLParameters(boolean isClient)
    {
        return new ProvSSLParameters(this, getSupportedCipherSuites(), getSupportedProtocols());
    }

    BCX509ExtendedKeyManager getX509KeyManager()
    {
        return x509KeyManager;
    }

    BCX509ExtendedTrustManager getX509TrustManager()
    {
        return x509TrustManager;
    }

    /**
     * Whether the given extension type (see {@link org.bouncycastle.tls.ExtensionType}) was disabled by
     * <code>jdk.tls.client.disableExtensions</code> (for a client) or
     * <code>jdk.tls.server.disableExtensions</code> (for a server) when this context was initialised.
     * Never true of an extension that cannot be disabled (see {@link ExtensionTypeInfo}).
     */
    boolean isExtensionDisabled(boolean isClient, int extensionType)
    {
        return extensionTypes.isDisabled(isClient, extensionType);
    }

    /**
     * Removes the extensions disabled for the given role (see {@link #isExtensionDisabled}) from a
     * table of extension data keyed by extension type.
     *
     * @param extensions the table to remove from (may be null, for a message without extensions).
     */
    void removeDisabledExtensions(boolean isClient, Hashtable<Integer, byte[]> extensions)
    {
        extensionTypes.removeDisabled(isClient, extensions);
    }

    boolean isFipsMode()
    {
        return fipsMode;
    }

    boolean isSupportedProtocols(String[] protocols)
    {
        if (protocols == null)
        {
            return false;
        }
        for (String protocol : protocols)
        {
            if (protocol == null || !supportedProtocols.containsKey(protocol))
            {
                return false;
            }
        }
        return true;
    }

    void updateDefaultSSLParameters(ProvSSLParameters sslParameters, boolean isClient)
    {
        if (sslParameters.getCipherSuitesArray() == implGetDefaultCipherSuites(!isClient))
        {
            sslParameters.setCipherSuitesArray(implGetDefaultCipherSuites(isClient));
        }
        if (sslParameters.getProtocolsArray() == implGetDefaultProtocols(!isClient))
        {
            sslParameters.setProtocolsArray(implGetDefaultProtocols(isClient));
        }
    }

    String validateNegotiatedCipherSuite(ProvSSLParameters sslParameters, int cipherSuite)
    {
        // NOTE: The redundancy among these various checks is intentional
        String name = ProvSSLContextSpi.getCipherSuiteName(cipherSuite);
        if (null == name
            || !JsseUtils.contains(sslParameters.getCipherSuitesArray(), name)
            || !sslParameters.getAlgorithmConstraints().permits(TLS_CRYPTO_PRIMITIVES_BC, name, null)
            || !supportedCipherSuites.containsKey(name))
        {
            throw new IllegalStateException("SSL connection negotiated unsupported ciphersuite: " + cipherSuite);
        }
        return name;
    }

    String validateNegotiatedProtocol(ProvSSLParameters sslParameters, ProtocolVersion protocol)
    {
        // NOTE: The redundancy among these various checks is intentional
        String name = ProvSSLContextSpi.getProtocolVersionName(protocol);
        if (null == name
            || !JsseUtils.contains(sslParameters.getProtocolsArray(), name)
            || !sslParameters.getAlgorithmConstraints().permits(TLS_CRYPTO_PRIMITIVES_BC, name, null)
            || !supportedProtocols.containsKey(name))
        {
            throw new IllegalStateException("SSL connection negotiated unsupported protocol: " + protocol);
        }
        return name;
    }

    private String[] implGetDefaultCipherSuites(boolean isClient)
    {
        return isClient ? defaultCipherSuitesClient : defaultCipherSuitesServer;
    }

    private String[] implGetDefaultProtocols(boolean isClient)
    {
        return isClient ? defaultProtocolsClient : defaultProtocolsServer;
    }
}
