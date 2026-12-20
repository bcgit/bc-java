package org.bouncycastle.jsse.provider.test;

import java.nio.Buffer;
import java.nio.ByteBuffer;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.cert.X509Certificate;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLException;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;

import junit.framework.TestCase;

import org.bouncycastle.util.Arrays;

/**
 * Session resumption must not let a client skip a need-client-auth requirement: a TLS 1.2 session in
 * which the client answered the CertificateRequest with an empty Certificate (allowed under
 * want-client-auth) must not be resumed on a connection that needs client authentication.
 */
public class ClientAuthResumptionTest
    extends TestCase
{
    private static final char[] PASSWORD = "password".toCharArray();
    private static final String PROTOCOL = "TLSv1.2";

    private SSLContext serverContext;
    private SSLContext clientContextNoCert;
    private SSLContext clientContextWithCert;
    private TrustManager[] trustManagers;

    protected void setUp() throws Exception
    {
        ProviderUtils.setupLowPriority(false);

        KeyPair caKeyPair = TestUtils.generateECKeyPair();
        X509Certificate caCert = TestUtils.generateRootCert(caKeyPair);

        KeyStore ts = KeyStore.getInstance("JKS");
        ts.load(null, null);
        ts.setCertificateEntry("ca", caCert);

        KeyStore ks = KeyStore.getInstance("JKS");
        ks.load(null, null);
        ks.setKeyEntry("entity", caKeyPair.getPrivate(), PASSWORD, new X509Certificate[]{ caCert });

        TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX", ProviderUtils.PROVIDER_NAME_BCJSSE);
        tmf.init(ts);
        trustManagers = tmf.getTrustManagers();

        KeyManagerFactory kmf = KeyManagerFactory.getInstance("PKIX", ProviderUtils.PROVIDER_NAME_BCJSSE);
        kmf.init(ks, PASSWORD);

        serverContext = SSLContext.getInstance("TLS", ProviderUtils.PROVIDER_NAME_BCJSSE);
        serverContext.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);

        clientContextNoCert = createNoCertContext();

        clientContextWithCert = SSLContext.getInstance("TLS", ProviderUtils.PROVIDER_NAME_BCJSSE);
        clientContextWithCert.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
    }

    public void testEmptyCertificateSessionNotResumedUnderNeedClientAuth() throws Exception
    {
        Connection want = connect(clientContextNoCert, false);
        assertTrue("want-client-auth handshake without a certificate should succeed", want.established);

        // a fresh client without a certificate is refused under need-client-auth
        Connection control = connect(createNoCertContext(), true);
        assertFalse("need-client-auth handshake without a certificate should fail", control.established);

        // ... and must also be refused when it offers the session from its want-client-auth connection
        Connection need = connect(clientContextNoCert, true);
        assertFalse("session with an empty client certificate resumed under need-client-auth", need.established);
    }

    public void testEmptyCertificateSessionResumedUnderWantClientAuth() throws Exception
    {
        Connection first = connect(clientContextNoCert, false);
        assertTrue(first.established);

        Connection second = connect(clientContextNoCert, false);
        assertTrue(second.established);
        assertTrue("session should be resumed", Arrays.areEqual(first.sessionID, second.sessionID));
    }

    public void testCertificateSessionResumedUnderNeedClientAuth() throws Exception
    {
        Connection want = connect(clientContextWithCert, false);
        assertTrue(want.established);

        Connection need = connect(clientContextWithCert, true);
        assertTrue(need.established);
        assertTrue("session should be resumed", Arrays.areEqual(want.sessionID, need.sessionID));
    }

    private SSLContext createNoCertContext() throws Exception
    {
        KeyStore emptyKs = KeyStore.getInstance("JKS");
        emptyKs.load(null, null);
        KeyManagerFactory emptyKmf = KeyManagerFactory.getInstance("PKIX", ProviderUtils.PROVIDER_NAME_BCJSSE);
        emptyKmf.init(emptyKs, PASSWORD);

        SSLContext context = SSLContext.getInstance("TLS", ProviderUtils.PROVIDER_NAME_BCJSSE);
        context.init(emptyKmf.getKeyManagers(), trustManagers, null);
        return context;
    }

    private Connection connect(SSLContext clientContext, boolean needClientAuth) throws Exception
    {
        SSLEngine client = clientContext.createSSLEngine("localhost", 443);
        client.setUseClientMode(true);
        client.setEnabledProtocols(new String[]{ PROTOCOL });

        SSLEngine server = serverContext.createSSLEngine();
        server.setUseClientMode(false);
        server.setEnabledProtocols(new String[]{ PROTOCOL });
        if (needClientAuth)
        {
            server.setNeedClientAuth(true);
        }
        else
        {
            server.setWantClientAuth(true);
        }

        Connection connection = new Connection();
        connection.established = handshake(client, server);
        if (connection.established)
        {
            connection.sessionID = server.getSession().getId();
        }
        return connection;
    }

    private static boolean handshake(SSLEngine client, SSLEngine server) throws Exception
    {
        ByteBuffer clientToServer = ByteBuffer.allocate(client.getSession().getPacketBufferSize() * 4);
        ByteBuffer serverToClient = ByteBuffer.allocate(server.getSession().getPacketBufferSize() * 4);
        ByteBuffer clientApp = ByteBuffer.allocate(client.getSession().getApplicationBufferSize() * 4);
        ByteBuffer serverApp = ByteBuffer.allocate(server.getSession().getApplicationBufferSize() * 4);
        ByteBuffer empty = ByteBuffer.allocate(0);

        try
        {
            client.beginHandshake();
            server.beginHandshake();

            for (int i = 0; i < 200; ++i)
            {
                runTasks(client);
                runTasks(server);

                client.wrap(empty, clientToServer);
                server.wrap(empty, serverToClient);

                ((Buffer)clientToServer).flip();
                server.unwrap(clientToServer, serverApp);
                clientToServer.compact();

                ((Buffer)serverToClient).flip();
                client.unwrap(serverToClient, clientApp);
                serverToClient.compact();

                if (isClosed(client) || isClosed(server))
                {
                    return false;
                }

                if (isDone(client) && isDone(server)
                    && clientToServer.position() == 0 && serverToClient.position() == 0)
                {
                    return true;
                }
            }
        }
        catch (SSLException e)
        {
            return false;
        }

        fail("handshake did not complete");
        return false;
    }

    private static boolean isClosed(SSLEngine engine)
    {
        return engine.isInboundDone() || engine.isOutboundDone();
    }

    private static boolean isDone(SSLEngine engine)
    {
        HandshakeStatus status = engine.getHandshakeStatus();
        return status == HandshakeStatus.NOT_HANDSHAKING || status == HandshakeStatus.FINISHED;
    }

    private static void runTasks(SSLEngine engine)
    {
        Runnable task;
        while ((task = engine.getDelegatedTask()) != null)
        {
            task.run();
        }
    }

    private static class Connection
    {
        boolean established;
        byte[] sessionID;
    }
}
