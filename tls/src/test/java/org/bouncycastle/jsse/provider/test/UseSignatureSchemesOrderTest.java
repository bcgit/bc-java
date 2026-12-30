package org.bouncycastle.jsse.provider.test;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.Vector;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

import junit.framework.TestCase;

import org.bouncycastle.jsse.BCSSLParameters;
import org.bouncycastle.jsse.BCSSLSocket;
import org.bouncycastle.tls.AlertDescription;
import org.bouncycastle.tls.CertificateRequest;
import org.bouncycastle.tls.CertificateType;
import org.bouncycastle.tls.CipherSuite;
import org.bouncycastle.tls.DefaultTlsClient;
import org.bouncycastle.tls.HashAlgorithm;
import org.bouncycastle.tls.ProtocolVersion;
import org.bouncycastle.tls.SignatureAlgorithm;
import org.bouncycastle.tls.SignatureScheme;
import org.bouncycastle.tls.TlsAuthentication;
import org.bouncycastle.tls.TlsClientProtocol;
import org.bouncycastle.tls.TlsCredentials;
import org.bouncycastle.tls.TlsFatalAlertReceived;
import org.bouncycastle.tls.TlsServerCertificate;
import org.bouncycastle.tls.crypto.Tls13Verifier;
import org.bouncycastle.tls.crypto.TlsCertificate;
import org.bouncycastle.tls.crypto.TlsVerifier;
import org.bouncycastle.tls.crypto.impl.bc.BcTlsCertificate;
import org.bouncycastle.tls.crypto.impl.bc.BcTlsCrypto;
import org.bouncycastle.util.Properties;

/**
 * {@link BCSSLParameters#setUseSignatureSchemesOrder(boolean)} and the
 * <code>org.bouncycastle.jsse.useSignatureSchemesOrder</code> system property that sets its default
 * for connections of an SSLContext initialised while it is true.
 * <p>
 * The client is a low-level {@link TlsClientProtocol} whose crypto records the signature scheme it is
 * asked to verify the server's handshake signature with. By default it offers rsa_pss_rsae_sha256,
 * rsa_pss_rsae_sha512 then ecdsa_secp256r1_sha256, which the server prefers in the reverse order, so
 * the scheme recorded says whose order was used.
 */
public class UseSignatureSchemesOrderTest
    extends TestCase
{
    private static final String PROPERTY_NAME = Properties.JSSE_USE_SIGNATURE_SCHEMES_ORDER;

    private static final String HOST = "localhost";

    private static final int ECDSA = SignatureScheme.ecdsa_secp256r1_sha256;
    private static final int ED25519 = SignatureScheme.ed25519;
    private static final int RSA_SHA256 = SignatureScheme.rsa_pss_rsae_sha256;
    private static final int RSA_SHA512 = SignatureScheme.rsa_pss_rsae_sha512;

    // rsa_pkcs1_sha256 is there for the RSA certificate's own signature; the server does not enable it
    private static final int[] CLIENT_SCHEMES = new int[]{ RSA_SHA256, RSA_SHA512, ECDSA,
        SignatureScheme.rsa_pkcs1_sha256 };

    private static final String[] SERVER_SCHEMES = new String[]{ "ed25519", "ecdsa_secp256r1_sha256",
        "rsa_pss_rsae_sha512", "rsa_pss_rsae_sha256" };

    /** Leave the connection's useSignatureSchemesOrder at the context's default. */
    private static final Boolean DEFAULT = null;

    protected void setUp()
    {
        ProviderUtils.setupLowPriority(false);
        System.clearProperty(PROPERTY_NAME);
    }

    protected void tearDown()
    {
        System.clearProperty(PROPERTY_NAME);
    }

    /** With an RSA and an EC credential available, the order decides which certificate is used. */
    public void testCertificateSelection13()
        throws Exception
    {
        SSLContext serverContext = createServerContext(true);

        assertEquals(RSA_SHA256, negotiate(serverContext, ProtocolVersion.TLSv13, DEFAULT));
        assertEquals(RSA_SHA256, negotiate(serverContext, ProtocolVersion.TLSv13, Boolean.FALSE));
        assertEquals(ECDSA, negotiate(serverContext, ProtocolVersion.TLSv13, Boolean.TRUE));
    }

    /** An ECDHE_ECDSA cipher suite allows either certificate, so the order decides in TLS 1.2 as well. */
    public void testCertificateSelection12()
        throws Exception
    {
        // a BC key store, as BC's TLS credentials do not accept the JDK's own EdDSA private keys
        KeyStore ks = KeyStore.getInstance("PKCS12", ProviderUtils.PROVIDER_NAME_BC);
        ks.load(null, null);
        addCredential(ks, "ec", TestUtils.generateECKeyPair());
        addCredential(ks, "ed25519", TestUtils.generateEd25519KeyPair());

        SSLContext serverContext = NamedGroupTestUtil.createServerContext(ProviderUtils.getProviderBCJSSE(), ks);

        int[] clientSchemes = new int[]{ ECDSA, ED25519 };

        assertEquals(ECDSA, negotiate(serverContext, ProtocolVersion.TLSv12, Boolean.FALSE, clientSchemes));
        assertEquals(ED25519, negotiate(serverContext, ProtocolVersion.TLSv12, Boolean.TRUE, clientSchemes));
    }

    /**
     * With only an RSA credential the certificate is the same either way, and the order decides which
     * RSA scheme signs. The schemes the server prefers to those have no credential and are passed over.
     */
    public void testSchemeSelection13()
        throws Exception
    {
        implTestSchemeSelection(ProtocolVersion.TLSv13);
    }

    public void testSchemeSelection12()
        throws Exception
    {
        implTestSchemeSelection(ProtocolVersion.TLSv12);
    }

    /**
     * The server prefers ECDSA, and has a credential for it, but the client did not offer it. It must not
     * be used; the server's next choice that the client did offer is.
     */
    public void testServerPreferenceNotOffered()
        throws Exception
    {
        SSLContext serverContext = createServerContext(true);

        int[] withoutECDSA = new int[]{ RSA_SHA256, RSA_SHA512, SignatureScheme.rsa_pkcs1_sha256 };

        assertEquals(RSA_SHA256, negotiate(serverContext, ProtocolVersion.TLSv13, Boolean.FALSE, withoutECDSA));
        assertEquals(RSA_SHA512, negotiate(serverContext, ProtocolVersion.TLSv13, Boolean.TRUE, withoutECDSA));

        // and with rsa_pss_rsae_sha512 not offered either, the server is left with its last choice
        int[] withoutSHA512 = new int[]{ RSA_SHA256, SignatureScheme.rsa_pkcs1_sha256 };

        assertEquals(RSA_SHA256, negotiate(serverContext, ProtocolVersion.TLSv12, Boolean.FALSE, withoutSHA512));
        assertEquals(RSA_SHA256, negotiate(serverContext, ProtocolVersion.TLSv12, Boolean.TRUE, withoutSHA512));
    }

    /** With no scheme in common there is nothing to order, and the handshake fails either way. */
    public void testNoCommonScheme()
        throws Exception
    {
        implTestNoCommonScheme(new int[]{ SignatureScheme.rsa_pss_rsae_sha384, SignatureScheme.rsa_pkcs1_sha256 });
    }

    /** As for no common scheme, but with none that the server even recognises (these are private use). */
    public void testNoRecognisedScheme()
        throws Exception
    {
        implTestNoCommonScheme(new int[]{ 0xFE01, 0xFE02 });
    }

    public void testProperty()
        throws Exception
    {
        SSLContext before = createServerContext(true);

        System.setProperty(PROPERTY_NAME, "true");

        SSLContext after = createServerContext(true);

        assertFalse(getDefaultUseSignatureSchemesOrder(before));
        assertTrue(getDefaultUseSignatureSchemesOrder(after));

        // read when the SSLContext is initialised, so the earlier context is unaffected
        assertEquals(RSA_SHA256, negotiate(before, ProtocolVersion.TLSv13, DEFAULT));
        assertEquals(ECDSA, negotiate(after, ProtocolVersion.TLSv13, DEFAULT));

        // the property is only the default; the connection's own setting still wins
        assertEquals(RSA_SHA256, negotiate(after, ProtocolVersion.TLSv13, Boolean.FALSE));

        System.clearProperty(PROPERTY_NAME);

        // and clearing it does not reach into the context that already read it
        assertTrue(getDefaultUseSignatureSchemesOrder(after));
        assertEquals(ECDSA, negotiate(after, ProtocolVersion.TLSv13, DEFAULT));
    }

    public void testPropertyFalse()
        throws Exception
    {
        System.setProperty(PROPERTY_NAME, "false");

        SSLContext serverContext = createServerContext(true);

        assertFalse(getDefaultUseSignatureSchemesOrder(serverContext));

        assertEquals(RSA_SHA256, negotiate(serverContext, ProtocolVersion.TLSv13, DEFAULT));
        assertEquals(ECDSA, negotiate(serverContext, ProtocolVersion.TLSv13, Boolean.TRUE));
    }

    private static void implTestSchemeSelection(ProtocolVersion version)
        throws Exception
    {
        SSLContext serverContext = createServerContext(false);

        assertEquals(RSA_SHA256, negotiate(serverContext, version, DEFAULT));
        assertEquals(RSA_SHA256, negotiate(serverContext, version, Boolean.FALSE));
        assertEquals(RSA_SHA512, negotiate(serverContext, version, Boolean.TRUE));
    }

    private static void implTestNoCommonScheme(int[] clientSchemes)
        throws Exception
    {
        SSLContext serverContext = createServerContext(true);

        checkHandshakeFailure(serverContext, ProtocolVersion.TLSv13, Boolean.FALSE, clientSchemes);
        checkHandshakeFailure(serverContext, ProtocolVersion.TLSv13, Boolean.TRUE, clientSchemes);
        checkHandshakeFailure(serverContext, ProtocolVersion.TLSv12, Boolean.FALSE, clientSchemes);
        checkHandshakeFailure(serverContext, ProtocolVersion.TLSv12, Boolean.TRUE, clientSchemes);
    }

    private static void checkHandshakeFailure(SSLContext serverContext, ProtocolVersion version,
        Boolean useSignatureSchemesOrder, int[] clientSchemes)
        throws Exception
    {
        try
        {
            negotiate(serverContext, version, useSignatureSchemesOrder, clientSchemes);
            fail("handshake should fail with no signature scheme in common");
        }
        catch (TlsFatalAlertReceived e)
        {
            assertEquals(AlertDescription.handshake_failure, e.getAlertDescription());
        }
    }

    private static SSLContext createServerContext(boolean withEC)
        throws Exception
    {
        KeyStore ks = KeyStore.getInstance("JKS");
        ks.load(null, null);
        addCredential(ks, "rsa", TestUtils.generateRSAKeyPair());
        if (withEC)
        {
            addCredential(ks, "ec", TestUtils.generateECKeyPair());
        }

        return NamedGroupTestUtil.createServerContext(ProviderUtils.getProviderBCJSSE(), ks);
    }

    private static void addCredential(KeyStore ks, String alias, KeyPair keyPair)
        throws Exception
    {
        ks.setKeyEntry(alias, keyPair.getPrivate(), NamedGroupTestUtil.KEY_PASSWORD,
            new X509Certificate[]{ TestUtils.generateRootCert(keyPair) });
    }

    /** The default a fresh socket from the context reports, as an application would see it. */
    private static boolean getDefaultUseSignatureSchemesOrder(SSLContext context)
        throws IOException
    {
        BCSSLSocket socket = (BCSSLSocket)context.getSocketFactory().createSocket();
        try
        {
            return socket.getParameters().getUseSignatureSchemesOrder();
        }
        finally
        {
            ((Socket)socket).close();
        }
    }

    private static int negotiate(SSLContext serverContext, ProtocolVersion version, Boolean useSignatureSchemesOrder)
        throws Exception
    {
        return negotiate(serverContext, version, useSignatureSchemesOrder, CLIENT_SCHEMES);
    }

    /**
     * One handshake against a server socket from serverContext, returning the signature scheme the
     * server signed with.
     *
     * @param useSignatureSchemesOrder the value to set on the accepted socket's parameters, or null to
     *                                 leave the context's default in place.
     * @param clientSchemes            the signature schemes the client offers, most preferred first.
     */
    private static int negotiate(SSLContext serverContext, ProtocolVersion version, Boolean useSignatureSchemesOrder,
        int[] clientSchemes)
        throws Exception
    {
        SSLServerSocket sSock = (SSLServerSocket)serverContext.getServerSocketFactory().createServerSocket(0);
        try
        {
            sSock.setEnabledProtocols(new String[]{ "TLSv1.2", "TLSv1.3" });

            final Exception[] serverFailure = new Exception[1];
            Thread serverThread = startEchoServer(sSock, useSignatureSchemesOrder, serverFailure);

            RecordingCrypto crypto = new RecordingCrypto();

            Socket socket = new Socket(HOST, sSock.getLocalPort());
            try
            {
                TlsClientProtocol protocol = new TlsClientProtocol(socket.getInputStream(),
                    socket.getOutputStream());
                protocol.connect(new SchemeOrderClient(crypto, version, clientSchemes));

                OutputStream output = protocol.getOutputStream();
                output.write('!');
                output.flush();

                assertEquals('!', protocol.getInputStream().read());

                protocol.close();
            }
            finally
            {
                socket.close();
            }

            serverThread.join(30000);

            if (null != serverFailure[0])
            {
                throw serverFailure[0];
            }

            return crypto.signatureScheme;
        }
        finally
        {
            sSock.close();
        }
    }

    private static Thread startEchoServer(final SSLServerSocket serverSocket, final Boolean useSignatureSchemesOrder,
        final Exception[] serverFailure)
    {
        Thread serverThread = new Thread(new Runnable()
        {
            public void run()
            {
                SSLSocket socket = null;
                try
                {
                    socket = (SSLSocket)serverSocket.accept();
                    socket.setUseClientMode(false);

                    BCSSLSocket bcSocket = (BCSSLSocket)socket;
                    BCSSLParameters bcParams = bcSocket.getParameters();
                    bcParams.setSignatureSchemes(SERVER_SCHEMES);
                    if (null != useSignatureSchemesOrder)
                    {
                        bcParams.setUseSignatureSchemesOrder(useSignatureSchemesOrder.booleanValue());
                    }
                    bcSocket.setParameters(bcParams);

                    InputStream input = socket.getInputStream();
                    OutputStream output = socket.getOutputStream();

                    int b = input.read();
                    output.write(b);
                    output.flush();
                }
                catch (Exception e)
                {
                    serverFailure[0] = e;
                }
                finally
                {
                    if (null != socket)
                    {
                        try
                        {
                            socket.close();
                        }
                        catch (IOException e)
                        {
                            // ignore
                        }
                    }
                }
            }
        }, "UseSignatureSchemesOrderTest-server");

        serverThread.setDaemon(true);
        serverThread.start();

        return serverThread;
    }

    /** Records the scheme of the last verifier created from a peer certificate. */
    private static class RecordingCrypto
        extends BcTlsCrypto
    {
        int signatureScheme = -1;

        RecordingCrypto()
        {
            super(new SecureRandom());
        }

        public TlsCertificate createCertificate(short type, byte[] encoding)
            throws IOException
        {
            assertEquals(CertificateType.X509, type);

            return new BcTlsCertificate(this, encoding)
            {
                public TlsVerifier createVerifier(short signatureAlgorithm)
                    throws IOException
                {
                    // TLS 1.2: the hash isn't given, but ECDSA is only offered with SHA-256 and the other
                    // schemes expected here are 'intrinsic'
                    signatureScheme = SignatureAlgorithm.ecdsa == signatureAlgorithm
                        ?   ECDSA
                        :   SignatureScheme.from(HashAlgorithm.Intrinsic, signatureAlgorithm);
                    return super.createVerifier(signatureAlgorithm);
                }

                public Tls13Verifier createVerifier(int scheme)
                    throws IOException
                {
                    signatureScheme = scheme;
                    return super.createVerifier(scheme);
                }
            };
        }
    }

    private static class SchemeOrderClient
        extends DefaultTlsClient
    {
        private final ProtocolVersion version;
        private final int[] signatureSchemes;

        SchemeOrderClient(RecordingCrypto crypto, ProtocolVersion version, int[] signatureSchemes)
        {
            super(crypto);

            this.version = version;
            this.signatureSchemes = signatureSchemes;
        }

        protected ProtocolVersion[] getSupportedVersions()
        {
            return version.only();
        }

        protected int[] getSupportedCipherSuites()
        {
            return new int[]{ CipherSuite.TLS_AES_128_GCM_SHA256,
                CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 };
        }

        protected Vector getSupportedSignatureAlgorithms()
        {
            Vector result = new Vector();
            for (int i = 0; i < signatureSchemes.length; ++i)
            {
                result.addElement(SignatureScheme.getSignatureAndHashAlgorithm(signatureSchemes[i]));
            }
            return result;
        }

        public TlsAuthentication getAuthentication()
        {
            return new TlsAuthentication()
            {
                public void notifyServerCertificate(TlsServerCertificate serverCertificate)
                {
                    // the credentials are the test's own; what is under test is their selection
                }

                public TlsCredentials getClientCredentials(CertificateRequest certificateRequest)
                {
                    return null;
                }
            };
        }
    }
}
