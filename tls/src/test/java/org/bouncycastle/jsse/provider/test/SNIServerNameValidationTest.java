package org.bouncycastle.jsse.provider.test;

import java.net.Socket;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Vector;

import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedKeyManager;

import org.bouncycastle.jsse.BCSNIHostName;
import org.bouncycastle.jsse.BCSNIServerName;
import org.bouncycastle.jsse.BCSSLSocket;
import org.bouncycastle.tls.AlertDescription;
import org.bouncycastle.tls.DefaultTlsClient;
import org.bouncycastle.tls.NameType;
import org.bouncycastle.tls.ProtocolVersion;
import org.bouncycastle.tls.ServerName;
import org.bouncycastle.tls.ServerOnlyTlsAuthentication;
import org.bouncycastle.tls.TlsAuthentication;
import org.bouncycastle.tls.TlsClientProtocol;
import org.bouncycastle.tls.TlsFatalAlert;
import org.bouncycastle.tls.TlsFatalAlertReceived;
import org.bouncycastle.tls.TlsServerCertificate;
import org.bouncycastle.tls.crypto.impl.bc.BcTlsCrypto;
import org.bouncycastle.util.Strings;

import junit.framework.TestCase;

/**
 * A BCJSSE server checks the host_name of a "server_name" extension when it processes the
 * ClientHello, and refuses one that is not a valid host name with illegal_parameter - whatever key
 * manager is in use, as SunJSSE does - unless the extension is disabled on the server, when it is
 * not looked at. The client here is the low-level API, which can send any bytes as a name.
 */
public class SNIServerNameValidationTest
    extends TestCase
{
    private static final String PROPERTY_SERVER = "jdk.tls.server.disableExtensions";

    private static final String VALID_NAME = "test.bouncycastle.org";
    private static final String UNDERSCORE_NAME = "bad_name.bouncycastle.org";
    private static final char[] KEY_PASS = "keyPassword".toCharArray();
    private static final int TIMEOUT_MILLIS = 30000;

    private static KeyPair serverKeyPair;
    private static X509Certificate serverCert;

    protected void setUp()
        throws Exception
    {
        ProviderUtils.setupLowPriority(false);

        synchronized (SNIServerNameValidationTest.class)
        {
            if (null == serverKeyPair)
            {
                serverKeyPair = TestUtils.generateRSAKeyPair();
                serverCert = TestUtils.generateRootCert(serverKeyPair);
            }
        }
    }

    public void testValidName12()
        throws Exception
    {
        implTestValidName(ProtocolVersion.TLSv12);
    }

    public void testValidName13()
        throws Exception
    {
        implTestValidName(ProtocolVersion.TLSv13);
    }

    public void testUnderscoreName12()
        throws Exception
    {
        assertRejected(handshake(ProtocolVersion.TLSv12, Strings.toByteArray(UNDERSCORE_NAME), null, false));
    }

    public void testUnderscoreName13()
        throws Exception
    {
        assertRejected(handshake(ProtocolVersion.TLSv13, Strings.toByteArray(UNDERSCORE_NAME), null, false));
    }

    public void testOtherInvalidNames()
        throws Exception
    {
        assertRejected(handshake(ProtocolVersion.TLSv13, Strings.toByteArray("not a host name"), null, false));
        assertRejected(handshake(ProtocolVersion.TLSv13, Strings.toByteArray("test.bouncycastle.org."), null, false));

        // not UTF-8
        assertRejected(handshake(ProtocolVersion.TLSv13, new byte[]{ 't', (byte)0xC3, (byte)0x28, '.', 'o', 'r', 'g' },
            null, false));
    }

    /**
     * The result must not depend on whether the key manager asks for the requested names: this one
     * never does.
     */
    public void testUnderscoreNameKeyManagerIgnoresNames12()
        throws Exception
    {
        assertRejected(handshake(ProtocolVersion.TLSv12, Strings.toByteArray(UNDERSCORE_NAME), null, true));
    }

    public void testUnderscoreNameKeyManagerIgnoresNames13()
        throws Exception
    {
        assertRejected(handshake(ProtocolVersion.TLSv13, Strings.toByteArray(UNDERSCORE_NAME), null, true));
    }

    public void testUnderscoreNameServerNameDisabled12()
        throws Exception
    {
        implTestServerNameDisabled(ProtocolVersion.TLSv12);
    }

    public void testUnderscoreNameServerNameDisabled13()
        throws Exception
    {
        implTestServerNameDisabled(ProtocolVersion.TLSv13);
    }

    private static void implTestValidName(ProtocolVersion version)
        throws Exception
    {
        for (int i = 0; i < 2; ++i)
        {
            Result result = handshake(version, Strings.toByteArray(VALID_NAME), null, i > 0);

            result.assertSucceeded();
            assertNotNull(result.requestedServerNames);
            assertEquals(1, result.requestedServerNames.size());
            assertEquals(new BCSNIHostName(VALID_NAME), result.requestedServerNames.get(0));
        }
    }

    private static void implTestServerNameDisabled(ProtocolVersion version)
        throws Exception
    {
        Result result = handshake(version, Strings.toByteArray(UNDERSCORE_NAME), "server_name", false);

        result.assertSucceeded();
        assertNotNull(result.requestedServerNames);
        assertTrue(result.requestedServerNames.isEmpty());
    }

    private static void assertRejected(Result result)
    {
        assertNotNull("server accepted the name", result.serverError);
        assertTrue("server failed with " + result.serverError, result.serverError instanceof TlsFatalAlert);
        assertEquals(AlertDescription.getText(AlertDescription.illegal_parameter),
            AlertDescription.getText(((TlsFatalAlert)result.serverError).getAlertDescription()));

        assertNotNull("client completed the handshake", result.clientError);
        assertTrue("client failed with " + result.clientError, result.clientError instanceof TlsFatalAlertReceived);
        assertEquals(AlertDescription.getText(AlertDescription.illegal_parameter),
            AlertDescription.getText(((TlsFatalAlertReceived)result.clientError).getAlertDescription()));
    }

    private static Result handshake(final ProtocolVersion version, final byte[] sniName, String serverDisabled,
        boolean keyManagerIgnoresNames)
        throws Exception
    {
        SSLContext serverContext = createServerContext(serverDisabled, keyManagerIgnoresNames);

        final Result result = new Result();
        final SSLServerSocket serverSocket = (SSLServerSocket)serverContext.getServerSocketFactory()
            .createServerSocket(0);

        Thread serverThread = new Thread(new Runnable()
        {
            public void run()
            {
                try
                {
                    SSLSocket socket = (SSLSocket)serverSocket.accept();
                    try
                    {
                        socket.setSoTimeout(TIMEOUT_MILLIS);
                        socket.startHandshake();

                        result.requestedServerNames = ((BCSSLSocket)socket).getConnection().getSession()
                            .getRequestedServerNames();
                    }
                    finally
                    {
                        socket.close();
                    }
                }
                catch (Throwable t)
                {
                    result.serverError = t;
                }
            }
        });
        serverThread.start();

        try
        {
            Socket socket = new Socket("localhost", serverSocket.getLocalPort());
            try
            {
                socket.setSoTimeout(TIMEOUT_MILLIS);

                TlsClientProtocol protocol = new TlsClientProtocol(socket.getInputStream(), socket.getOutputStream());
                protocol.connect(new DefaultTlsClient(new BcTlsCrypto(new SecureRandom()))
                {
                    protected ProtocolVersion[] getSupportedVersions()
                    {
                        return version.only();
                    }

                    protected Vector getSNIServerNames()
                    {
                        Vector names = new Vector();
                        names.addElement(new ServerName(NameType.host_name, sniName));
                        return names;
                    }

                    public TlsAuthentication getAuthentication()
                    {
                        return new ServerOnlyTlsAuthentication()
                        {
                            public void notifyServerCertificate(TlsServerCertificate serverCertificate)
                            {
                            }
                        };
                    }
                });
                protocol.close();
            }
            catch (Throwable t)
            {
                result.clientError = t;
            }
            finally
            {
                socket.close();
            }
        }
        finally
        {
            serverThread.join(TIMEOUT_MILLIS);
            serverSocket.close();
        }

        return result;
    }

    private static SSLContext createServerContext(String serverDisabled, boolean keyManagerIgnoresNames)
        throws Exception
    {
        KeyManager[] keyManagers;
        if (keyManagerIgnoresNames)
        {
            keyManagers = new KeyManager[]{ new FixedKeyManager(serverKeyPair.getPrivate(), serverCert) };
        }
        else
        {
            KeyStore keyStore = createKeyStore();
            keyStore.setKeyEntry("server", serverKeyPair.getPrivate(), KEY_PASS, new X509Certificate[]{ serverCert });

            KeyManagerFactory kmf = KeyManagerFactory.getInstance("PKIX", ProviderUtils.PROVIDER_NAME_BCJSSE);
            kmf.init(keyStore, KEY_PASS);
            keyManagers = kmf.getKeyManagers();
        }

        TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX", ProviderUtils.PROVIDER_NAME_BCJSSE);
        tmf.init(createKeyStore());

        // The property is read when the SSLContext is initialised
        String saved = System.getProperty(PROPERTY_SERVER);
        try
        {
            restore(serverDisabled);

            SSLContext context = SSLContext.getInstance("TLS", ProviderUtils.PROVIDER_NAME_BCJSSE);
            context.init(keyManagers, tmf.getTrustManagers(),
                SecureRandom.getInstance("DEFAULT", ProviderUtils.PROVIDER_NAME_BC));
            return context;
        }
        finally
        {
            restore(saved);
        }
    }

    private static KeyStore createKeyStore()
        throws Exception
    {
        KeyStore keyStore = KeyStore.getInstance("PKCS12", ProviderUtils.PROVIDER_NAME_BC);
        keyStore.load(null, null);
        return keyStore;
    }

    private static void restore(String value)
    {
        if (null == value)
        {
            System.clearProperty(PROPERTY_SERVER);
        }
        else
        {
            System.setProperty(PROPERTY_SERVER, value);
        }
    }

    private static class Result
    {
        volatile Throwable clientError, serverError;
        volatile List<BCSNIServerName> requestedServerNames;

        void assertSucceeded()
        {
            if (null != serverError)
            {
                fail("server failed: " + serverError);
            }
            if (null != clientError)
            {
                fail("client failed: " + clientError);
            }
        }
    }

    /**
     * A key manager that offers its one RSA key without looking at the connection at all.
     */
    private static class FixedKeyManager
        extends X509ExtendedKeyManager
    {
        private static final String ALIAS = "server";

        private final PrivateKey privateKey;
        private final X509Certificate certificate;

        FixedKeyManager(PrivateKey privateKey, X509Certificate certificate)
        {
            this.privateKey = privateKey;
            this.certificate = certificate;
        }

        public String chooseClientAlias(String[] keyTypes, Principal[] issuers, Socket socket)
        {
            return null;
        }

        public String chooseEngineClientAlias(String[] keyTypes, Principal[] issuers, SSLEngine engine)
        {
            return null;
        }

        public String chooseEngineServerAlias(String keyType, Principal[] issuers, SSLEngine engine)
        {
            return "RSA".equalsIgnoreCase(keyType) ? ALIAS : null;
        }

        public String chooseServerAlias(String keyType, Principal[] issuers, Socket socket)
        {
            return "RSA".equalsIgnoreCase(keyType) ? ALIAS : null;
        }

        public X509Certificate[] getCertificateChain(String alias)
        {
            return ALIAS.equals(alias) ? new X509Certificate[]{ certificate } : null;
        }

        public String[] getClientAliases(String keyType, Principal[] issuers)
        {
            return null;
        }

        public PrivateKey getPrivateKey(String alias)
        {
            return ALIAS.equals(alias) ? privateKey : null;
        }

        public String[] getServerAliases(String keyType, Principal[] issuers)
        {
            return "RSA".equalsIgnoreCase(keyType) ? new String[]{ ALIAS } : null;
        }
    }
}
