package org.bouncycastle.jsse.provider.test;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;

import junit.framework.TestCase;
import org.bouncycastle.tls.Certificate;
import org.bouncycastle.tls.CertificateEntry;
import org.bouncycastle.tls.DefaultTlsServer;
import org.bouncycastle.tls.NamedGroup;
import org.bouncycastle.tls.ProtocolVersion;
import org.bouncycastle.tls.SignatureAndHashAlgorithm;
import org.bouncycastle.tls.TlsCredentials;
import org.bouncycastle.tls.TlsServerProtocol;
import org.bouncycastle.tls.TlsUtils;
import org.bouncycastle.tls.crypto.TlsCryptoParameters;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaDefaultTlsCredentialedSigner;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCrypto;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCryptoProvider;

/**
 * The key exchange a BCJSSE client left at its default named groups ends up with in TLS 1.3. The
 * hybrid groups come ahead of the classical ones, so a server supporting a hybrid other than
 * X25519MLKEM768 gets that hybrid (after a HelloRetryRequest) rather than a classical group.
 * <p>
 * The server is a low-level {@link TlsServerProtocol}, which is what exposes the negotiated group.
 * It lists its classical groups first, but follows the client's order (preferLocalSupportedGroups()
 * is false), so the group that comes out is the client's preference.
 */
public class DefaultNamedGroupsOrderTest
    extends TestCase
{
    private static final String HOST = "localhost";

    protected void setUp()
    {
        // BC first: with the JDK providers ahead of it, the client offers no ML-KEM groups at all
        ProviderUtils.setupHighPriority(false);
    }

    public void testSecP256r1MLKEM768AheadOfClassical()
        throws Exception
    {
        assertNegotiated(NamedGroup.SecP256r1MLKEM768,
            new int[]{ NamedGroup.x25519, NamedGroup.secp256r1, NamedGroup.SecP256r1MLKEM768 });
    }

    public void testSecP384r1MLKEM1024AheadOfClassical()
        throws Exception
    {
        assertNegotiated(NamedGroup.SecP384r1MLKEM1024,
            new int[]{ NamedGroup.secp384r1, NamedGroup.secp256r1, NamedGroup.SecP384r1MLKEM1024 });
    }

    public void testX25519MLKEM768StillFirst()
        throws Exception
    {
        assertNegotiated(NamedGroup.X25519MLKEM768, new int[]{ NamedGroup.x25519, NamedGroup.SecP256r1MLKEM768,
            NamedGroup.SecP384r1MLKEM1024, NamedGroup.X25519MLKEM768 });
    }

    public void testClassicalOnlyPeer()
        throws Exception
    {
        assertNegotiated(NamedGroup.x25519, new int[]{ NamedGroup.secp256r1, NamedGroup.x25519 });
    }

    private static void assertNegotiated(int expected, int[] serverGroups)
        throws Exception
    {
        GroupServer server = negotiate(serverGroups);

        assertEquals(server.describe(), expected, server.getNegotiatedGroup());
    }

    /**
     * One TLS 1.3 handshake from a default BCJSSE client to a server supporting serverGroups,
     * returning the server, which knows the group it negotiated.
     */
    private static GroupServer negotiate(int[] serverGroups)
        throws Exception
    {
        KeyPair keyPair = TestUtils.generateRSAKeyPair();
        X509Certificate cert = TestUtils.generateRootCert(keyPair);

        KeyStore ts = KeyStore.getInstance("JKS");
        ts.load(null, null);
        ts.setCertificateEntry("ca", cert);

        TrustManagerFactory trustMgrFact = TrustManagerFactory.getInstance("PKIX", ProviderUtils.PROVIDER_NAME_BCJSSE);
        trustMgrFact.init(ts);

        SSLContext clientContext = SSLContext.getInstance("TLS", ProviderUtils.PROVIDER_NAME_BCJSSE);
        clientContext.init(null, trustMgrFact.getTrustManagers(),
            SecureRandom.getInstance("DEFAULT", ProviderUtils.PROVIDER_NAME_BC));

        JcaTlsCrypto crypto = (JcaTlsCrypto)new JcaTlsCryptoProvider().setProvider(ProviderUtils.PROVIDER_NAME_BC)
            .create(new SecureRandom());
        GroupServer tlsServer = new GroupServer(crypto, serverGroups, keyPair.getPrivate(), cert);

        ServerSocket serverSocket = new ServerSocket(0);
        try
        {
            final Exception[] serverFailure = new Exception[1];
            Thread serverThread = startServer(serverSocket, tlsServer, serverFailure);

            SSLSocket socket = (SSLSocket)clientContext.getSocketFactory().createSocket(HOST,
                serverSocket.getLocalPort());
            try
            {
                socket.setEnabledProtocols(new String[]{ "TLSv1.3" });

                OutputStream output = socket.getOutputStream();
                output.write('!');
                output.flush();

                assertEquals('!', socket.getInputStream().read());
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

            return tlsServer;
        }
        finally
        {
            serverSocket.close();
        }
    }

    private static Thread startServer(final ServerSocket serverSocket, final GroupServer tlsServer,
        final Exception[] serverFailure)
    {
        Thread serverThread = new Thread(new Runnable()
        {
            public void run()
            {
                Socket socket = null;
                try
                {
                    socket = serverSocket.accept();

                    TlsServerProtocol protocol = new TlsServerProtocol(socket.getInputStream(),
                        socket.getOutputStream());
                    protocol.accept(tlsServer);

                    InputStream input = protocol.getInputStream();
                    OutputStream output = protocol.getOutputStream();
                    output.write(input.read());
                    output.flush();

                    protocol.close();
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
        }, "DefaultNamedGroupsOrderTest-server");

        serverThread.setDaemon(true);
        serverThread.start();

        return serverThread;
    }

    /**
     * A TLS 1.3 server supporting only the given groups, with an RSA credential, that records the
     * group negotiated.
     */
    private static class GroupServer
        extends DefaultTlsServer
    {
        private final JcaTlsCrypto crypto;
        private final int[] groups;
        private final PrivateKey privateKey;
        private final X509Certificate cert;

        private int negotiatedGroup = -1;
        private int[] clientGroups;

        GroupServer(JcaTlsCrypto crypto, int[] groups, PrivateKey privateKey, X509Certificate cert)
        {
            super(crypto);

            this.crypto = crypto;
            this.groups = groups;
            this.privateKey = privateKey;
            this.cert = cert;
        }

        int getNegotiatedGroup()
        {
            return negotiatedGroup;
        }

        protected ProtocolVersion[] getSupportedVersions()
        {
            return ProtocolVersion.TLSv13.only();
        }

        public int[] getSupportedGroups()
        {
            return groups;
        }

        public TlsCredentials getCredentials()
            throws IOException
        {
            Certificate chain = new Certificate(TlsUtils.EMPTY_BYTES,
                new CertificateEntry[]{ new CertificateEntry(crypto.createCertificate(encode(cert)), null) });

            return new JcaDefaultTlsCredentialedSigner(new TlsCryptoParameters(context), crypto, privateKey, chain,
                SignatureAndHashAlgorithm.rsa_pss_rsae_sha256);
        }

        public void notifyHandshakeComplete()
            throws IOException
        {
            super.notifyHandshakeComplete();

            negotiatedGroup = context.getSecurityParametersConnection().getNegotiatedGroup();
            clientGroups = context.getSecurityParametersConnection().getClientSupportedGroups();
        }

        String describe()
        {
            StringBuffer sb = new StringBuffer(
                "negotiated " + NamedGroup.getName(negotiatedGroup) + ", client offered");
            for (int i = 0; null != clientGroups && i < clientGroups.length; ++i)
            {
                sb.append(' ').append(NamedGroup.getName(clientGroups[i]));
            }
            return sb.toString();
        }

        private static byte[] encode(X509Certificate cert)
            throws IOException
        {
            try
            {
                return cert.getEncoded();
            }
            catch (Exception e)
            {
                throw new IOException(e.getMessage());
            }
        }
    }
}
