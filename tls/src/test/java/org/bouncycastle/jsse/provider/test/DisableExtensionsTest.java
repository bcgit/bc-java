package org.bouncycastle.jsse.provider.test;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.Collections;
import java.util.Hashtable;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedKeyManager;

import junit.framework.TestCase;

import org.bouncycastle.jsse.BCSNIHostName;
import org.bouncycastle.jsse.BCSNIMatcher;
import org.bouncycastle.jsse.BCSNIServerName;
import org.bouncycastle.jsse.BCSSLConnection;
import org.bouncycastle.jsse.BCSSLParameters;
import org.bouncycastle.jsse.BCSSLSocket;
import org.bouncycastle.tls.AlertDescription;
import org.bouncycastle.tls.DefaultTlsServer;
import org.bouncycastle.tls.ExtensionType;
import org.bouncycastle.tls.TlsFatalAlert;
import org.bouncycastle.tls.TlsServerProtocol;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCryptoProvider;
import org.bouncycastle.util.Integers;

/**
 * The <code>jdk.tls.client.disableExtensions</code> and <code>jdk.tls.server.disableExtensions</code>
 * system properties, each a comma-separated list of TLS extension names. A client leaves the
 * extensions it has disabled out of its ClientHello; a server handles a ClientHello as though the
 * ones it has disabled were not in it. Extensions that cannot be disabled coherently or safely
 * (supported_versions, key_share, extended_master_secret, ...) are left alone whatever the
 * properties say. Both are read when the SSLContext is initialised.
 */
public class DisableExtensionsTest
    extends TestCase
{
    private static final String PROPERTY_CLIENT = "jdk.tls.client.disableExtensions";
    private static final String PROPERTY_SERVER = "jdk.tls.server.disableExtensions";

    private static final String HOST = "localhost";
    private static final String SNI_HOST = "test.bouncycastle.org";
    private static final char[] KEY_PASS = "keyPassword".toCharArray();
    private static final int TIMEOUT_MILLIS = 30000;

    private static final String TLS12 = "TLSv1.2";
    private static final String TLS13 = "TLSv1.3";

    private static final String CBC_SUITE = "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256";

    /** Every extension name the properties are not allowed to disable. */
    private static final String DENY_DISABLE = "supported_versions,key_share,supported_groups,"
        + "signature_algorithms,cookie,pre_shared_key,psk_key_exchange_modes,early_data,"
        + "extended_master_secret,renegotiation_info";

    private static final int CLIENT_AUTH = 1;
    private static final int SNI_MATCHER_REJECTS = 2;
    private static final int CBC = 4;
    private static final int SERVER_WANTS_ECDSA_CERTS = 8;
    private static final int CLIENT_SIG_SCHEMES_CERT = 16;

    private static KeyPair serverKeyPair, clientKeyPair;
    private static X509Certificate serverCert, clientCert;

    private String savedClient, savedServer;

    protected void setUp()
        throws Exception
    {
        ProviderUtils.setupLowPriority(false);

        savedClient = System.getProperty(PROPERTY_CLIENT);
        savedServer = System.getProperty(PROPERTY_SERVER);

        System.clearProperty(PROPERTY_CLIENT);
        System.clearProperty(PROPERTY_SERVER);

        synchronized (DisableExtensionsTest.class)
        {
            if (null == serverKeyPair)
            {
                serverKeyPair = TestUtils.generateRSAKeyPair();
                serverCert = TestUtils.generateRootCert(serverKeyPair);
                clientKeyPair = TestUtils.generateRSAKeyPair();
                clientCert = TestUtils.generateRootCert(clientKeyPair);
            }
        }
    }

    protected void tearDown()
    {
        restore(PROPERTY_CLIENT, savedClient);
        restore(PROPERTY_SERVER, savedServer);
    }

    public void testNothingDisabled12()
        throws Exception
    {
        implTestNothingDisabled(TLS12);
    }

    public void testNothingDisabled13()
        throws Exception
    {
        implTestNothingDisabled(TLS13);
    }

    public void testClientServerName12()
        throws Exception
    {
        implTestClientServerName(TLS12);
    }

    public void testClientServerName13()
        throws Exception
    {
        implTestClientServerName(TLS13);
    }

    public void testServerServerName12()
        throws Exception
    {
        implTestServerServerName(TLS12);
    }

    public void testServerServerName13()
        throws Exception
    {
        implTestServerServerName(TLS13);
    }

    public void testClientALPN12()
        throws Exception
    {
        implTestALPN(TLS12, "application_layer_protocol_negotiation", null);
    }

    public void testClientALPN13()
        throws Exception
    {
        implTestALPN(TLS13, "application_layer_protocol_negotiation", null);
    }

    public void testServerALPN12()
        throws Exception
    {
        implTestALPN(TLS12, null, "application_layer_protocol_negotiation");
    }

    public void testServerALPN13()
        throws Exception
    {
        implTestALPN(TLS13, null, "application_layer_protocol_negotiation");
    }

    /**
     * In TLS 1.3 the server sends certificate_authorities as an extension of its CertificateRequest,
     * unprompted: a server that has disabled it does not send it, and a client that has disabled it
     * takes no notice of it.
     */
    public void testCertificateAuthorities13()
        throws Exception
    {
        Handshake baseline = handshake(TLS13, null, null, CLIENT_AUTH);
        baseline.assertSucceeded();
        assertTrue(baseline.clientKeys.asked);
        assertNotNull("issuers expected from the CertificateRequest", baseline.clientKeys.issuers);
        assertEquals(1, baseline.clientKeys.issuers.length);

        Handshake serverDisabled = handshake(TLS13, null, "certificate_authorities", CLIENT_AUTH);
        serverDisabled.assertSucceeded();
        assertTrue(serverDisabled.clientKeys.asked);
        assertNull("server sent certificate_authorities", serverDisabled.clientKeys.issuers);

        Handshake clientDisabled = handshake(TLS13, "certificate_authorities", null, CLIENT_AUTH);
        clientDisabled.assertSucceeded();
        assertTrue(clientDisabled.clientKeys.asked);
        assertNull("client used certificate_authorities", clientDisabled.clientKeys.issuers);
    }

    /**
     * Up to TLS 1.2 the certificate authorities are a field of the CertificateRequest, not an
     * extension, so are untouched.
     */
    public void testCertificateAuthorities12()
        throws Exception
    {
        Handshake handshake = handshake(TLS12, "certificate_authorities", "certificate_authorities", CLIENT_AUTH);
        handshake.assertSucceeded();
        assertTrue(handshake.clientKeys.asked);
        assertNotNull(handshake.clientKeys.issuers);
        assertEquals(1, handshake.clientKeys.issuers.length);
    }

    /**
     * Likewise signature_algorithms_cert in a TLS 1.3 CertificateRequest. The server here asks for
     * certificates signed with ECDSA and the client only has one signed with RSA, so the client can
     * only authenticate when the server does not send the extension or the client disregards it.
     */
    public void testSignatureAlgorithmsCert13()
        throws Exception
    {
        int options = CLIENT_AUTH | SERVER_WANTS_ECDSA_CERTS;

        Handshake baseline = handshake(TLS13, null, null, options);
        assertNotNull("client had a certificate the server would take", baseline.server.failure);

        Handshake serverDisabled = handshake(TLS13, null, "signature_algorithms_cert", options);
        serverDisabled.assertSucceeded();

        Handshake clientDisabled = handshake(TLS13, "signature_algorithms_cert", null, options);
        clientDisabled.assertSucceeded();
    }

    /**
     * The client's own signature_algorithms_cert, which BCJSSE only sends when the cert signature
     * schemes are configured separately.
     */
    public void testClientHelloSignatureAlgorithmsCert()
        throws Exception
    {
        Integer sigAlgsCert = Integers.valueOf(ExtensionType.signature_algorithms_cert);

        String[] protocols = { TLS12, TLS13 };
        for (String protocol : protocols)
        {
            Set<Integer> baseline = captureClientHelloExtensions(protocol, null, CLIENT_SIG_SCHEMES_CERT);
            assertTrue(baseline.contains(sigAlgsCert));

            Set<Integer> expected = new TreeSet<Integer>(baseline);
            expected.remove(sigAlgsCert);

            assertEquals(expected,
                captureClientHelloExtensions(protocol, "signature_algorithms_cert", CLIENT_SIG_SCHEMES_CERT));
        }
    }

    /**
     * Everything else BCJSSE offers and can disable, all at once, on a CBC cipher suite so that a
     * half-applied encrypt_then_mac would break the record layer.
     */
    public void testManyDisabled12()
        throws Exception
    {
        String disabled = "server_name,application_layer_protocol_negotiation,status_request,status_request_v2,"
            + "ec_point_formats,encrypt_then_mac,signature_algorithms_cert,max_fragment_length,session_ticket";

        Handshake client = handshake(TLS12, disabled, null, CLIENT_AUTH | CBC);
        client.assertSucceeded();
        assertEquals(CBC_SUITE, client.cipherSuite);
        assertTrue(client.server.requestedNames.isEmpty());

        Handshake server = handshake(TLS12, null, disabled, CLIENT_AUTH | CBC);
        server.assertSucceeded();
        assertEquals(CBC_SUITE, server.cipherSuite);
        assertTrue(server.server.requestedNames.isEmpty());
    }

    public void testManyDisabled13()
        throws Exception
    {
        String disabled = "server_name,application_layer_protocol_negotiation,status_request,status_request_v2,"
            + "certificate_authorities,signature_algorithms_cert,max_fragment_length";

        Handshake client = handshake(TLS13, disabled, null, CLIENT_AUTH);
        client.assertSucceeded();
        assertTrue(client.server.requestedNames.isEmpty());

        Handshake server = handshake(TLS13, null, disabled, CLIENT_AUTH);
        server.assertSucceeded();
        assertTrue(server.server.requestedNames.isEmpty());
    }

    /**
     * Naming the extensions that cannot be disabled changes nothing, on either side.
     */
    public void testNotDisableable()
        throws Exception
    {
        String[] protocols = { TLS12, TLS13 };
        for (String protocol : protocols)
        {
            Handshake handshake = handshake(protocol, DENY_DISABLE, DENY_DISABLE, CLIENT_AUTH);
            handshake.assertSucceeded();
            assertEquals(protocol, handshake.protocol);
            assertEquals(Collections.singletonList(SNI_HOST), handshake.server.requestedNames);
            assertEquals("http/1.1", handshake.client.applicationProtocol);
        }
    }

    /**
     * Each property applies to its own role only.
     */
    public void testOtherRole()
        throws Exception
    {
        String disabled = "server_name,application_layer_protocol_negotiation";

        SSLContext clientContext = createClientContext(PROPERTY_SERVER, disabled, null);
        SSLContext serverContext = createServerContext(PROPERTY_CLIENT, disabled);

        Handshake handshake = handshake(TLS13, clientContext, serverContext, null, 0);
        handshake.assertSucceeded();
        assertEquals(Collections.singletonList(SNI_HOST), handshake.server.requestedNames);
        assertEquals("http/1.1", handshake.client.applicationProtocol);
    }

    /**
     * The extension types in the ClientHello a BCJSSE client actually puts on the wire.
     */
    public void testClientHelloExtensions()
        throws Exception
    {
        String[] protocols = { TLS12, TLS13 };
        for (String protocol : protocols)
        {
            Set<Integer> baseline = captureClientHelloExtensions(protocol, null);

            assertTrue(baseline.contains(Integers.valueOf(ExtensionType.server_name)));
            assertTrue(baseline.contains(Integers.valueOf(ExtensionType.application_layer_protocol_negotiation)));
            assertTrue(baseline.contains(Integers.valueOf(ExtensionType.status_request)));
            assertTrue(baseline.contains(Integers.valueOf(ExtensionType.supported_groups)));
            assertTrue(baseline.contains(Integers.valueOf(ExtensionType.signature_algorithms)));

            // Exactly the named extensions go, and nothing else
            {
                Set<Integer> expected = new TreeSet<Integer>(baseline);
                expected.remove(Integers.valueOf(ExtensionType.server_name));
                expected.remove(Integers.valueOf(ExtensionType.status_request));

                assertEquals(expected, captureClientHelloExtensions(protocol, " server_name , status_request,bogus"));
            }

            // Every disableable extension the client offers can be disabled together
            {
                StringBuilder all = new StringBuilder(DENY_DISABLE);
                Set<Integer> expected = new TreeSet<Integer>();
                for (Integer extensionType : baseline)
                {
                    String name = ExtensionType.getName(extensionType.intValue());
                    if (isNotDisableable(name))
                    {
                        expected.add(extensionType);
                    }
                    else
                    {
                        all.append(',').append(name);
                    }
                }

                assertFalse(expected.isEmpty());
                assertTrue(expected.size() < baseline.size());
                assertEquals(expected, captureClientHelloExtensions(protocol, all.toString()));
            }

            // The extensions that cannot be disabled are all still sent
            assertEquals(baseline, captureClientHelloExtensions(protocol, DENY_DISABLE));
        }
    }

    private void implTestNothingDisabled(String protocol)
        throws Exception
    {
        Handshake handshake = handshake(protocol, null, null, CLIENT_AUTH);
        handshake.assertSucceeded();
        assertEquals(protocol, handshake.protocol);
        assertEquals(Collections.singletonList(SNI_HOST), handshake.server.requestedNames);
        assertEquals("http/1.1", handshake.client.applicationProtocol);
        assertEquals("http/1.1", handshake.server.applicationProtocol);

        // The matcher used below does reject the name when the server takes notice of it
        Handshake rejected = handshake(protocol, null, null, SNI_MATCHER_REJECTS);
        assertNotNull("server accepted a name its SNI matcher rejects", rejected.server.failure);
        assertNotNull(rejected.client.failure);
    }

    private void implTestClientServerName(String protocol)
        throws Exception
    {
        Handshake handshake = handshake(protocol, "server_name", null, 0);
        handshake.assertSucceeded();
        assertTrue(handshake.server.requestedNames.isEmpty());
        assertEquals("http/1.1", handshake.client.applicationProtocol);

        // No name was sent, so there is nothing for the server's matcher to reject
        handshake = handshake(protocol, "server_name", null, SNI_MATCHER_REJECTS);
        handshake.assertSucceeded();
        assertTrue(handshake.server.requestedNames.isEmpty());
    }

    private void implTestServerServerName(String protocol)
        throws Exception
    {
        Handshake handshake = handshake(protocol, null, "server_name", 0);
        handshake.assertSucceeded();
        assertTrue(handshake.server.requestedNames.isEmpty());
        assertEquals("http/1.1", handshake.client.applicationProtocol);

        // The server takes no notice of the name the client sent, so its matcher never sees it
        handshake = handshake(protocol, null, "server_name", SNI_MATCHER_REJECTS);
        handshake.assertSucceeded();
        assertTrue(handshake.server.requestedNames.isEmpty());
    }

    private void implTestALPN(String protocol, String clientDisabled, String serverDisabled)
        throws Exception
    {
        Handshake handshake = handshake(protocol, clientDisabled, serverDisabled, 0);
        handshake.assertSucceeded();
        assertEquals("", handshake.client.applicationProtocol);
        assertEquals("", handshake.server.applicationProtocol);
        assertEquals(Collections.singletonList(SNI_HOST), handshake.server.requestedNames);
    }

    private static boolean isNotDisableable(String name)
    {
        return ("," + DENY_DISABLE + ",").indexOf("," + name + ",") >= 0;
    }

    /**
     * A handshake (and an exchange of application data) between a client and a server whose
     * contexts were each initialised with the given value for their own role's property; the
     * properties are cleared again before the handshake.
     */
    private static Handshake handshake(String protocol, String clientDisabled, String serverDisabled, int options)
        throws Exception
    {
        RecordingKeyManager clientKeys = 0 != (options & CLIENT_AUTH) ? createRecordingKeyManager() : null;

        SSLContext clientContext = createClientContext(PROPERTY_CLIENT, clientDisabled, clientKeys);
        SSLContext serverContext = createServerContext(PROPERTY_SERVER, serverDisabled);

        return handshake(protocol, clientContext, serverContext, clientKeys, options);
    }

    private static Handshake handshake(final String protocol, SSLContext clientContext, SSLContext serverContext,
        RecordingKeyManager clientKeys, final int options)
        throws Exception
    {
        assertNull(System.getProperty(PROPERTY_CLIENT));
        assertNull(System.getProperty(PROPERTY_SERVER));

        final Handshake handshake = new Handshake(clientKeys);

        final SSLServerSocket sSock = (SSLServerSocket)serverContext.getServerSocketFactory().createServerSocket(0);
        try
        {
            sSock.setSoTimeout(TIMEOUT_MILLIS);

            Thread serverThread = new Thread(new Runnable()
            {
                public void run()
                {
                    try
                    {
                        SSLSocket socket = (SSLSocket)sSock.accept();
                        try
                        {
                            socket.setSoTimeout(TIMEOUT_MILLIS);
                            configure(socket, protocol, options);

                            BCSSLSocket bcSocket = (BCSSLSocket)socket;
                            BCSSLParameters parameters = bcSocket.getParameters();
                            parameters.setApplicationProtocols(new String[]{ "http/1.1" });
                            if (0 != (options & CLIENT_AUTH))
                            {
                                parameters.setNeedClientAuth(true);
                            }
                            if (0 != (options & SERVER_WANTS_ECDSA_CERTS))
                            {
                                parameters.setSignatureSchemesCert(new String[]{ "ecdsa_secp256r1_sha256" });
                            }
                            if (0 != (options & SNI_MATCHER_REJECTS))
                            {
                                parameters.setSNIMatchers(Collections.<BCSNIMatcher>singletonList(new BCSNIMatcher(0)
                                {
                                    public boolean matches(BCSNIServerName serverName)
                                    {
                                        return false;
                                    }
                                }));
                            }
                            bcSocket.setParameters(parameters);

                            socket.startHandshake();
                            handshake.server.record(bcSocket);

                            int b = socket.getInputStream().read();
                            OutputStream output = socket.getOutputStream();
                            output.write(b);
                            output.flush();
                        }
                        finally
                        {
                            socket.close();
                        }
                    }
                    catch (Throwable t)
                    {
                        handshake.server.failure = t;
                    }
                }
            });
            serverThread.setDaemon(true);
            serverThread.start();

            try
            {
                SSLSocket socket = (SSLSocket)clientContext.getSocketFactory().createSocket(HOST,
                    sSock.getLocalPort());
                try
                {
                    socket.setSoTimeout(TIMEOUT_MILLIS);
                    configure(socket, protocol, options);
                    configureClient((BCSSLSocket)socket, options);

                    socket.startHandshake();
                    handshake.client.record((BCSSLSocket)socket);
                    handshake.protocol = socket.getSession().getProtocol();
                    handshake.cipherSuite = socket.getSession().getCipherSuite();

                    OutputStream output = socket.getOutputStream();
                    output.write('!');
                    output.flush();

                    InputStream input = socket.getInputStream();
                    if ('!' != input.read())
                    {
                        throw new IOException("no echo from the server");
                    }
                }
                finally
                {
                    socket.close();
                }
            }
            catch (Throwable t)
            {
                handshake.client.failure = t;
            }

            serverThread.join(2 * TIMEOUT_MILLIS);
            assertFalse("server did not finish", serverThread.isAlive());
        }
        finally
        {
            sSock.close();
        }

        return handshake;
    }

    private static void configure(SSLSocket socket, String protocol, int options)
    {
        socket.setEnabledProtocols(new String[]{ protocol });
        if (0 != (options & CBC))
        {
            socket.setEnabledCipherSuites(new String[]{ CBC_SUITE });
        }
    }

    private static void configureClient(BCSSLSocket bcSocket, int options)
    {
        BCSSLParameters parameters = bcSocket.getParameters();
        parameters.setServerNames(Collections.<BCSNIServerName>singletonList(new BCSNIHostName(SNI_HOST)));
        parameters.setApplicationProtocols(new String[]{ "h2", "http/1.1" });
        if (0 != (options & CLIENT_SIG_SCHEMES_CERT))
        {
            parameters.setSignatureSchemesCert(new String[]{ "rsa_pkcs1_sha256", "ecdsa_secp256r1_sha256" });
        }
        bcSocket.setParameters(parameters);
    }

    /**
     * The extension types of the ClientHello sent by a BCJSSE client whose context was initialised
     * with the given value of the client property, as seen by a low-level server that reads them and
     * then abandons the handshake.
     */
    private static Set<Integer> captureClientHelloExtensions(String protocol, String clientDisabled)
        throws Exception
    {
        return captureClientHelloExtensions(protocol, clientDisabled, 0);
    }

    private static Set<Integer> captureClientHelloExtensions(String protocol, String clientDisabled,
        int options)
        throws Exception
    {
        SSLContext clientContext = createClientContext(PROPERTY_CLIENT, clientDisabled, null);

        final Set<Integer> captured = new TreeSet<Integer>();
        final Throwable[] serverFailure = new Throwable[1];

        final ServerSocket sSock = new ServerSocket(0);
        try
        {
            sSock.setSoTimeout(TIMEOUT_MILLIS);

            Thread serverThread = new Thread(new Runnable()
            {
                public void run()
                {
                    try
                    {
                        Socket socket = sSock.accept();
                        try
                        {
                            socket.setSoTimeout(TIMEOUT_MILLIS);

                            TlsServerProtocol serverProtocol = new TlsServerProtocol(socket.getInputStream(),
                                socket.getOutputStream());
                            serverProtocol.accept(new DefaultTlsServer(new JcaTlsCryptoProvider()
                                .setProvider(ProviderUtils.PROVIDER_NAME_BC).create(new SecureRandom()))
                            {
                                public void processClientExtensions(@SuppressWarnings("rawtypes") Hashtable extensions)
                                    throws IOException
                                {
                                    synchronized (captured)
                                    {
                                        for (Object extensionType : extensions.keySet())
                                        {
                                            captured.add((Integer)extensionType);
                                        }
                                    }

                                    throw new TlsFatalAlert(AlertDescription.handshake_failure);
                                }
                            });

                            serverFailure[0] = new IllegalStateException("handshake was not abandoned");
                        }
                        catch (TlsFatalAlert expected)
                        {
                        }
                        finally
                        {
                            socket.close();
                        }
                    }
                    catch (Throwable t)
                    {
                        serverFailure[0] = t;
                    }
                }
            });
            serverThread.setDaemon(true);
            serverThread.start();

            SSLSocket socket = (SSLSocket)clientContext.getSocketFactory().createSocket(HOST, sSock.getLocalPort());
            try
            {
                socket.setSoTimeout(TIMEOUT_MILLIS);
                configure(socket, protocol, 0);
                configureClient((BCSSLSocket)socket, options);

                socket.startHandshake();

                fail("handshake was not abandoned");
            }
            catch (IOException expected)
            {
            }
            finally
            {
                socket.close();
            }

            serverThread.join(2 * TIMEOUT_MILLIS);
            assertFalse("server did not finish", serverThread.isAlive());
        }
        finally
        {
            sSock.close();
        }

        assertNull(String.valueOf(serverFailure[0]), serverFailure[0]);

        synchronized (captured)
        {
            assertFalse("no ClientHello extensions seen", captured.isEmpty());
            return new TreeSet<Integer>(captured);
        }
    }

    private static SSLContext createClientContext(String propertyName, String disabled,
        RecordingKeyManager clientKeys)
        throws Exception
    {
        KeyStore trustStore = createKeyStore();
        trustStore.setCertificateEntry("server", serverCert);

        TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX", ProviderUtils.PROVIDER_NAME_BCJSSE);
        tmf.init(trustStore);

        KeyManager[] keyManagers = null == clientKeys ? null : new KeyManager[]{ clientKeys };

        return createContext(propertyName, disabled, keyManagers, tmf);
    }

    private static SSLContext createServerContext(String propertyName, String disabled)
        throws Exception
    {
        KeyStore trustStore = createKeyStore();
        trustStore.setCertificateEntry("client", clientCert);

        TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX", ProviderUtils.PROVIDER_NAME_BCJSSE);
        tmf.init(trustStore);

        return createContext(propertyName, disabled, createKeyManagers(serverKeyPair.getPrivate(), serverCert), tmf);
    }

    /**
     * Initialises a context while the given property has the given value (null for unset), then
     * clears the property: what the context goes on to do shows what it read at this point.
     */
    private static SSLContext createContext(String propertyName, String disabled, KeyManager[] keyManagers,
        TrustManagerFactory tmf)
        throws Exception
    {
        if (null != disabled)
        {
            System.setProperty(propertyName, disabled);
        }
        try
        {
            SSLContext context = SSLContext.getInstance("TLS", ProviderUtils.PROVIDER_NAME_BCJSSE);
            context.init(keyManagers, tmf.getTrustManagers(),
                SecureRandom.getInstance("DEFAULT", ProviderUtils.PROVIDER_NAME_BC));
            return context;
        }
        finally
        {
            System.clearProperty(propertyName);
        }
    }

    private static RecordingKeyManager createRecordingKeyManager()
        throws Exception
    {
        KeyManager[] keyManagers = createKeyManagers(clientKeyPair.getPrivate(), clientCert);

        return new RecordingKeyManager((X509ExtendedKeyManager)keyManagers[0]);
    }

    private static KeyManager[] createKeyManagers(PrivateKey privateKey, X509Certificate certificate)
        throws Exception
    {
        KeyStore keyStore = createKeyStore();
        keyStore.setKeyEntry("key", privateKey, KEY_PASS, new X509Certificate[]{ certificate });

        KeyManagerFactory kmf = KeyManagerFactory.getInstance("PKIX", ProviderUtils.PROVIDER_NAME_BCJSSE);
        kmf.init(keyStore, KEY_PASS);

        return kmf.getKeyManagers();
    }

    private static KeyStore createKeyStore()
        throws GeneralSecurityException, IOException
    {
        KeyStore keyStore = KeyStore.getInstance("PKCS12", ProviderUtils.PROVIDER_NAME_BC);
        keyStore.load(null, null);
        return keyStore;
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

    private static class Handshake
    {
        final Peer client = new Peer();
        final Peer server = new Peer();
        final RecordingKeyManager clientKeys;

        volatile String protocol;
        volatile String cipherSuite;

        Handshake(RecordingKeyManager clientKeys)
        {
            this.clientKeys = clientKeys;
        }

        void assertSucceeded()
        {
            assertNull("client failed: " + client.failure, client.failure);
            assertNull("server failed: " + server.failure, server.failure);
        }
    }

    private static class Peer
    {
        volatile Throwable failure;
        volatile List<String> requestedNames;
        volatile String applicationProtocol;

        void record(BCSSLSocket bcSocket)
        {
            BCSSLConnection connection = bcSocket.getConnection();

            List<String> names = new java.util.ArrayList<String>();
            for (BCSNIServerName serverName : connection.getSession().getRequestedServerNames())
            {
                names.add(((BCSNIHostName)serverName).getAsciiName());
            }

            this.requestedNames = names;
            this.applicationProtocol = connection.getApplicationProtocol();
        }
    }

    /**
     * Records the issuers the client is asked to choose a key for, which are the certificate
     * authorities of the server's CertificateRequest (null when it gave none).
     */
    private static class RecordingKeyManager
        extends X509ExtendedKeyManager
    {
        private final X509ExtendedKeyManager delegate;

        volatile boolean asked = false;
        volatile Principal[] issuers = null;

        RecordingKeyManager(X509ExtendedKeyManager delegate)
        {
            this.delegate = delegate;
        }

        public String chooseClientAlias(String[] keyType, Principal[] issuers, Socket socket)
        {
            this.asked = true;
            this.issuers = issuers;
            return delegate.chooseClientAlias(keyType, issuers, socket);
        }

        public String chooseEngineClientAlias(String[] keyType, Principal[] issuers, SSLEngine engine)
        {
            this.asked = true;
            this.issuers = issuers;
            return delegate.chooseEngineClientAlias(keyType, issuers, engine);
        }

        public String chooseServerAlias(String keyType, Principal[] issuers, Socket socket)
        {
            return delegate.chooseServerAlias(keyType, issuers, socket);
        }

        public String chooseEngineServerAlias(String keyType, Principal[] issuers, SSLEngine engine)
        {
            return delegate.chooseEngineServerAlias(keyType, issuers, engine);
        }

        public X509Certificate[] getCertificateChain(String alias)
        {
            return delegate.getCertificateChain(alias);
        }

        public String[] getClientAliases(String keyType, Principal[] issuers)
        {
            return delegate.getClientAliases(keyType, issuers);
        }

        public PrivateKey getPrivateKey(String alias)
        {
            return delegate.getPrivateKey(alias);
        }

        public String[] getServerAliases(String keyType, Principal[] issuers)
        {
            return delegate.getServerAliases(keyType, issuers);
        }
    }
}
