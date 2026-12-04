package org.bouncycastle.jsse.provider;

import java.util.HashMap;
import java.util.Hashtable;
import java.util.Map;
import java.util.logging.Logger;

import org.bouncycastle.tls.ExtensionType;
import org.bouncycastle.tls.TlsUtils;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Integers;

/**
 * The TLS extensions that the <code>jdk.tls.client.disableExtensions</code> and
 * <code>jdk.tls.server.disableExtensions</code> system properties ask to have disabled, held by
 * extension type (see {@link ExtensionType}) for each role.
 * <p>
 * The value of each property is a comma-separated list of extension names as registered by IANA
 * ("TLS ExtensionType Values"), e.g. <code>server_name,status_request</code>. As for SunJSSE, names
 * are case-sensitive, surrounding whitespace and empty entries are dropped, and a name that is not
 * recognised is ignored, as is a repeated one.
 * <p>
 * Unlike SunJSSE, some extensions cannot be disabled (see {@link #DENY_DISABLE}); naming one is
 * also ignored. A disabled extension is one this endpoint neither sends nor acts on: a client leaves
 * it out of its ClientHello, and a server handles a ClientHello as though it were not there, so does
 * not respond to it. An extension a TLS 1.3 server may send on its own initiative (in
 * CertificateRequest) is not sent by a server that has disabled it and is passed over by a client
 * that has.
 */
class ExtensionTypeInfo
{
    private static final Logger LOG = Logger.getLogger(ExtensionTypeInfo.class.getName());

    private static final String PROPERTY_CLIENT_DISABLE_EXTENSIONS = "jdk.tls.client.disableExtensions";
    private static final String PROPERTY_SERVER_DISABLE_EXTENSIONS = "jdk.tls.server.disableExtensions";

    /**
     * The extension types that neither property can disable, because the handshake is not coherent
     * without them or because they exist to close an attack:
     * <ul>
     * <li>supported_versions, key_share, supported_groups, signature_algorithms: TLS 1.3 cannot be
     * negotiated without them, and without supported_versions an endpoint that still supports TLS 1.3
     * negotiates TLS 1.2 in a way its peer must take for a downgrade attack.</li>
     * <li>cookie: a client has to return the one in a HelloRetryRequest, and a server requires the one
     * it sent to come back.</li>
     * <li>pre_shared_key, psk_key_exchange_modes, early_data: the TLS 1.3 PSK extensions depend on each
     * other and on the handshake transcript.</li>
     * <li>extended_master_secret, renegotiation_info: these protect TLS 1.2 and earlier against the
     * triple handshake and renegotiation attacks; whether they are required is configured elsewhere.</li>
     * </ul>
     */
    private static final int[] DENY_DISABLE = { ExtensionType.supported_versions, ExtensionType.key_share,
        ExtensionType.supported_groups, ExtensionType.signature_algorithms, ExtensionType.cookie,
        ExtensionType.pre_shared_key, ExtensionType.psk_key_exchange_modes, ExtensionType.early_data,
        ExtensionType.extended_master_secret, ExtensionType.renegotiation_info };

    /**
     * The extension types by name, for every type {@link ExtensionType} recognises. Built on first
     * use, which is the first time one of the properties is found to name anything.
     */
    private static class ByName
    {
        private static final Map<String, Integer> INDEX = createIndex();

        private static Map<String, Integer> createIndex()
        {
            Map<String, Integer> index = new HashMap<String, Integer>();
            for (int extensionType = 0; extensionType <= 0xFFFF; ++extensionType)
            {
                if (ExtensionType.isRecognized(extensionType))
                {
                    index.put(ExtensionType.getName(extensionType), Integers.valueOf(extensionType));
                }
            }
            return index;
        }
    }

    static class PerContext
    {
        private final int[] disabledClient;
        private final int[] disabledServer;

        PerContext(int[] disabledClient, int[] disabledServer)
        {
            this.disabledClient = disabledClient;
            this.disabledServer = disabledServer;
        }

        boolean isDisabled(boolean isClient, int extensionType)
        {
            return Arrays.contains(isClient ? disabledClient : disabledServer, extensionType);
        }

        /**
         * Removes the disabled extensions from a table of extension data keyed by extension type.
         *
         * @param extensions the table to remove from (may be null, for a message without extensions).
         */
        void removeDisabled(boolean isClient, Hashtable<Integer, byte[]> extensions)
        {
            if (null != extensions)
            {
                int[] disabled = isClient ? disabledClient : disabledServer;
                for (int i = 0; i < disabled.length; ++i)
                {
                    extensions.remove(Integers.valueOf(disabled[i]));
                }
            }
        }
    }

    static PerContext createPerContext()
    {
        int[] disabledClient = createDisabledFromProperty(PROPERTY_CLIENT_DISABLE_EXTENSIONS);
        int[] disabledServer = createDisabledFromProperty(PROPERTY_SERVER_DISABLE_EXTENSIONS);

        return new PerContext(disabledClient, disabledServer);
    }

    /**
     * @return the extension type with the given (case-sensitive) name, or -1 if there is none.
     */
    static int getExtensionTypeByName(String name)
    {
        Integer extensionType = ByName.INDEX.get(name);

        return null == extensionType ? -1 : extensionType.intValue();
    }

    private static int[] createDisabledFromProperty(String propertyName)
    {
        String[] names = PropertyUtils.getStringArraySystemProperty(propertyName);
        if (null == names || names.length < 1)
        {
            return TlsUtils.EMPTY_INTS;
        }

        return createDisabled(names, propertyName);
    }

    private static int[] createDisabled(String[] names, String description)
    {
        int[] result = new int[names.length];
        int count = 0;
        for (String name : names)
        {
            int extensionType = getExtensionTypeByName(name);
            if (extensionType < 0)
            {
                LOG.warning("'" + description + "' contains unrecognised ExtensionType: " + name);
                continue;
            }

            if (Arrays.contains(DENY_DISABLE, extensionType))
            {
                LOG.warning("'" + description + "' contains ExtensionType that cannot be disabled: " + name);
                continue;
            }

            if (contains(result, count, extensionType))
            {
                continue;
            }

            result[count++] = extensionType;
        }
        if (count < result.length)
        {
            result = Arrays.copyOf(result, count);
        }
        return result;
    }

    private static boolean contains(int[] buf, int count, int value)
    {
        for (int i = 0; i < count; ++i)
        {
            if (buf[i] == value)
            {
                return true;
            }
        }
        return false;
    }
}
