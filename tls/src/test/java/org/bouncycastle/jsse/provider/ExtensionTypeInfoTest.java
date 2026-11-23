package org.bouncycastle.jsse.provider;

import java.util.Hashtable;

import junit.framework.TestCase;

import org.bouncycastle.tls.ExtensionType;

/**
 * The reading of the <code>jdk.tls.client.disableExtensions</code> and
 * <code>jdk.tls.server.disableExtensions</code> system properties into an
 * {@link ExtensionTypeInfo.PerContext}: the name index over {@link ExtensionType}, the value syntax
 * (which follows SunJSSE), the separation of the two roles, and that the properties are read when the
 * per-context data is created.
 */
public class ExtensionTypeInfoTest
    extends TestCase
{
    private static final String PROPERTY_CLIENT = "jdk.tls.client.disableExtensions";
    private static final String PROPERTY_SERVER = "jdk.tls.server.disableExtensions";

    private String savedClient, savedServer;

    protected void setUp()
    {
        savedClient = System.getProperty(PROPERTY_CLIENT);
        savedServer = System.getProperty(PROPERTY_SERVER);

        System.clearProperty(PROPERTY_CLIENT);
        System.clearProperty(PROPERTY_SERVER);
    }

    protected void tearDown()
    {
        restore(PROPERTY_CLIENT, savedClient);
        restore(PROPERTY_SERVER, savedServer);
    }

    /**
     * Every name SunJSSE (as of jdk-28) accepts in these properties, other than
     * quic_transport_parameters, resolves to the extension type it names.
     */
    public void testNamesAcceptedBySunJSSE()
    {
        Object[][] expected = {
            { "server_name", 0 },
            { "max_fragment_length", 1 },
            { "status_request", 5 },
            { "supported_groups", 10 },
            { "ec_point_formats", 11 },
            { "signature_algorithms", 13 },
            { "application_layer_protocol_negotiation", 16 },
            { "status_request_v2", 17 },
            { "extended_master_secret", 23 },
            { "compress_certificate", 27 },
            { "session_ticket", 35 },
            { "pre_shared_key", 41 },
            { "supported_versions", 43 },
            { "cookie", 44 },
            { "psk_key_exchange_modes", 45 },
            { "certificate_authorities", 47 },
            { "signature_algorithms_cert", 50 },
            { "key_share", 51 },
            { "renegotiation_info", 0xff01 },
        };

        for (Object[] entry : expected)
        {
            String name = (String)entry[0];
            int extensionType = ((Integer)entry[1]).intValue();

            assertEquals(name, extensionType, ExtensionTypeInfo.getExtensionTypeByName(name));
        }
    }

    /**
     * The index holds exactly the types ExtensionType recognises, each under the name it reports, so
     * no two recognised types share a name and the "UNKNOWN" placeholder is not a name.
     */
    public void testNameIndexMatchesExtensionType()
    {
        int recognized = 0;
        for (int extensionType = 0; extensionType <= 0xFFFF; ++extensionType)
        {
            String name = ExtensionType.getName(extensionType);

            if (ExtensionType.isRecognized(extensionType))
            {
                ++recognized;
                assertFalse("recognised type without a name: " + extensionType, "UNKNOWN".equals(name));
                assertEquals(name, extensionType, ExtensionTypeInfo.getExtensionTypeByName(name));
            }
            else
            {
                assertEquals("named type not recognised: " + extensionType, "UNKNOWN", name);
            }
        }

        assertTrue(recognized > 0);
        assertEquals(-1, ExtensionTypeInfo.getExtensionTypeByName("UNKNOWN"));
    }

    public void testNamesNotRecognised()
    {
        // case-sensitive, as documented for SunJSSE
        assertEquals(-1, ExtensionTypeInfo.getExtensionTypeByName("Server_Name"));
        assertEquals(-1, ExtensionTypeInfo.getExtensionTypeByName("SERVER_NAME"));
        // no numeric form
        assertEquals(-1, ExtensionTypeInfo.getExtensionTypeByName("0"));
        assertEquals(-1, ExtensionTypeInfo.getExtensionTypeByName(""));
        assertEquals(-1, ExtensionTypeInfo.getExtensionTypeByName("bogus"));
    }

    public void testUnset()
    {
        ExtensionTypeInfo.PerContext perContext = ExtensionTypeInfo.createPerContext();

        assertNoneDisabled(perContext, true);
        assertNoneDisabled(perContext, false);
    }

    public void testEmptyValues()
    {
        String[] values = { "", " ", ",", " , ,", "\"\"", "\" , \"" };
        for (String value : values)
        {
            System.setProperty(PROPERTY_CLIENT, value);
            System.setProperty(PROPERTY_SERVER, value);

            ExtensionTypeInfo.PerContext perContext = ExtensionTypeInfo.createPerContext();

            assertNoneDisabled(perContext, true);
            assertNoneDisabled(perContext, false);
        }
    }

    /**
     * The value the SunJSSE probe was run with: one pair of surrounding double quotes is stripped,
     * entries are trimmed, and wrongly-cased, unknown, empty and repeated entries are dropped.
     */
    public void testValueSyntax()
    {
        System.setProperty(PROPERTY_CLIENT,
            "\" server_name , Status_Request,bogus,,ec_point_formats,ec_point_formats\"");

        ExtensionTypeInfo.PerContext perContext = ExtensionTypeInfo.createPerContext();

        assertDisabled(perContext, true, new int[]{ ExtensionType.server_name, ExtensionType.ec_point_formats });
        assertNoneDisabled(perContext, false);
    }

    /**
     * Unlike SunJSSE, the extensions a handshake is not coherent or not safe without cannot be
     * disabled: naming them is ignored, for either role, without affecting the rest of the list.
     */
    public void testNotDisableable()
    {
        String[] names = { "supported_versions", "key_share", "supported_groups", "signature_algorithms", "cookie",
            "pre_shared_key", "psk_key_exchange_modes", "early_data", "extended_master_secret", "renegotiation_info" };

        StringBuilder all = new StringBuilder("server_name");
        for (String name : names)
        {
            assertTrue(name, ExtensionTypeInfo.getExtensionTypeByName(name) >= 0);

            System.setProperty(PROPERTY_CLIENT, name);
            System.setProperty(PROPERTY_SERVER, name);

            ExtensionTypeInfo.PerContext perContext = ExtensionTypeInfo.createPerContext();

            assertNoneDisabled(perContext, true);
            assertNoneDisabled(perContext, false);

            all.append(',').append(name);
        }
        all.append(",status_request");

        System.setProperty(PROPERTY_CLIENT, all.toString());
        System.setProperty(PROPERTY_SERVER, all.toString());

        ExtensionTypeInfo.PerContext perContext = ExtensionTypeInfo.createPerContext();

        int[] expected = { ExtensionType.server_name, ExtensionType.status_request };
        assertDisabled(perContext, true, expected);
        assertDisabled(perContext, false, expected);
    }

    public void testRemoveDisabled()
    {
        System.setProperty(PROPERTY_CLIENT, "server_name,status_request");
        System.setProperty(PROPERTY_SERVER, "application_layer_protocol_negotiation");

        ExtensionTypeInfo.PerContext perContext = ExtensionTypeInfo.createPerContext();

        int[] present = { ExtensionType.server_name, ExtensionType.application_layer_protocol_negotiation,
            ExtensionType.supported_groups };

        Hashtable<Integer, byte[]> client = createExtensions(present);
        perContext.removeDisabled(true, client);
        assertEquals(createExtensions(new int[]{ ExtensionType.application_layer_protocol_negotiation,
            ExtensionType.supported_groups }).keySet(), client.keySet());

        Hashtable<Integer, byte[]> server = createExtensions(present);
        perContext.removeDisabled(false, server);
        assertEquals(createExtensions(new int[]{ ExtensionType.server_name, ExtensionType.supported_groups })
            .keySet(), server.keySet());

        // a message without extensions has no table
        perContext.removeDisabled(true, null);
        perContext.removeDisabled(false, null);
    }

    public void testSeparatorsAndQuotes()
    {
        // only a comma separates
        System.setProperty(PROPERTY_CLIENT, "server_name;status_request");
        // only double quotes are stripped
        System.setProperty(PROPERTY_SERVER, "'server_name'");

        ExtensionTypeInfo.PerContext perContext = ExtensionTypeInfo.createPerContext();

        assertNoneDisabled(perContext, true);
        assertNoneDisabled(perContext, false);
    }

    public void testRolesAreSeparate()
    {
        System.setProperty(PROPERTY_CLIENT, "server_name,status_request");
        System.setProperty(PROPERTY_SERVER, "application_layer_protocol_negotiation");

        ExtensionTypeInfo.PerContext perContext = ExtensionTypeInfo.createPerContext();

        assertDisabled(perContext, true, new int[]{ ExtensionType.server_name, ExtensionType.status_request });
        assertDisabled(perContext, false, new int[]{ ExtensionType.application_layer_protocol_negotiation });
    }

    /**
     * An extension BC implements that SunJSSE only knows by name (so ignores) is still recorded here.
     */
    public void testNameBeyondSunJSSE()
    {
        System.setProperty(PROPERTY_SERVER, "encrypt_then_mac");

        ExtensionTypeInfo.PerContext perContext = ExtensionTypeInfo.createPerContext();

        assertNoneDisabled(perContext, true);
        assertDisabled(perContext, false, new int[]{ ExtensionType.encrypt_then_mac });
    }

    public void testReadWhenCreated()
    {
        ExtensionTypeInfo.PerContext before = ExtensionTypeInfo.createPerContext();

        System.setProperty(PROPERTY_CLIENT, "server_name");

        ExtensionTypeInfo.PerContext during = ExtensionTypeInfo.createPerContext();

        System.clearProperty(PROPERTY_CLIENT);

        ExtensionTypeInfo.PerContext after = ExtensionTypeInfo.createPerContext();

        assertNoneDisabled(before, true);
        assertDisabled(during, true, new int[]{ ExtensionType.server_name });
        assertNoneDisabled(after, true);
    }

    private static void assertDisabled(ExtensionTypeInfo.PerContext perContext, boolean isClient, int[] expected)
    {
        for (int extensionType = 0; extensionType <= 0xFFFF; ++extensionType)
        {
            boolean expectDisabled = false;
            for (int i = 0; i < expected.length; ++i)
            {
                expectDisabled |= expected[i] == extensionType;
            }

            assertEquals((isClient ? "client " : "server ") + ExtensionType.getText(extensionType), expectDisabled,
                perContext.isDisabled(isClient, extensionType));
        }
    }

    private static void assertNoneDisabled(ExtensionTypeInfo.PerContext perContext, boolean isClient)
    {
        assertDisabled(perContext, isClient, new int[0]);
    }

    private static Hashtable<Integer, byte[]> createExtensions(int[] extensionTypes)
    {
        Hashtable<Integer, byte[]> extensions = new Hashtable<Integer, byte[]>();
        for (int i = 0; i < extensionTypes.length; ++i)
        {
            extensions.put(Integer.valueOf(extensionTypes[i]), new byte[0]);
        }
        return extensions;
    }

    private static void restore(String propertyName, String value)
    {
        if (null == value)
        {
            System.clearProperty(propertyName);
        }
        else
        {
            System.setProperty(propertyName, value);
        }
    }
}
