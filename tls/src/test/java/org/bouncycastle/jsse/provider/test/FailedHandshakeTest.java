package org.bouncycastle.jsse.provider.test;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

import org.bouncycastle.util.Strings;

import junit.framework.TestCase;

/**
 * Once the initial handshake of a BCJSSE socket has failed, reading or writing application data
 * must fail with an {@link IOException} (as {@link InputStream#read()} and
 * {@link OutputStream#write(int)} declare), never an unchecked exception - callers that catch only
 * IOException would otherwise lose the thread serving the connection.
 */
public class FailedHandshakeTest
    extends TestCase
{
    // Not a TLS record: the content type 'H' is invalid, so the handshake fails at the record layer.
    private static final byte[] NOT_TLS = Strings.toByteArray("HTTP/1.1 400 Bad Request\r\n\r\n");

    protected void setUp()
    {
        ProviderUtils.setupLowPriority(false);
    }

    public void testClientDirectAfterStartHandshake() throws Exception
    {
        runClient(false, false);
    }

    public void testClientDirectAfterGetSession() throws Exception
    {
        runClient(false, true);
    }

    public void testClientWrapAfterStartHandshake() throws Exception
    {
        runClient(true, false);
    }

    public void testClientWrapAfterGetSession() throws Exception
    {
        runClient(true, true);
    }

    public void testServerAfterStartHandshake() throws Exception
    {
        runServer(false);
    }

    public void testServerAfterGetSession() throws Exception
    {
        runServer(true);
    }

    private void runClient(boolean layered, boolean viaGetSession) throws Exception
    {
        final ServerSocket ss = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
        try
        {
            ss.setSoTimeout(30000);

            startDaemon(new Runnable()
            {
                public void run()
                {
                    try
                    {
                        Socket s = ss.accept();
                        try
                        {
                            InputStream in = s.getInputStream();
                            in.read(new byte[1024]);            // (part of) the ClientHello
                            s.getOutputStream().write(NOT_TLS);
                            s.getOutputStream().flush();
                            drain(in);
                        }
                        finally
                        {
                            s.close();
                        }
                    }
                    catch (Exception ignored)
                    {
                    }
                }
            });

            SSLContext context = SSLContext.getInstance("TLS", ProviderUtils.PROVIDER_NAME_BCJSSE);
            context.init(null, null, null);
            SSLSocketFactory factory = context.getSocketFactory();

            SSLSocket sslSocket;
            if (layered)
            {
                Socket plain = new Socket(ss.getInetAddress(), ss.getLocalPort());
                sslSocket = (SSLSocket)factory.createSocket(plain, "localhost", ss.getLocalPort(), true);
            }
            else
            {
                sslSocket = (SSLSocket)factory.createSocket(ss.getInetAddress(), ss.getLocalPort());
            }

            try
            {
                sslSocket.setSoTimeout(30000);
                failHandshake(sslSocket, viaGetSession);
                checkUseAfterFailure(sslSocket);
            }
            finally
            {
                sslSocket.close();
            }
        }
        finally
        {
            ss.close();
        }
    }

    private void runServer(boolean viaGetSession) throws Exception
    {
        SSLContext context = SSLContext.getInstance("TLS", ProviderUtils.PROVIDER_NAME_BCJSSE);
        context.init(null, null, null);

        final SSLServerSocket ss = (SSLServerSocket)context.getServerSocketFactory().createServerSocket(0, 1,
            InetAddress.getByName("127.0.0.1"));
        try
        {
            ss.setSoTimeout(30000);

            final InetAddress address = ss.getInetAddress();
            final int port = ss.getLocalPort();

            startDaemon(new Runnable()
            {
                public void run()
                {
                    try
                    {
                        Socket s = new Socket(address, port);
                        try
                        {
                            s.getOutputStream().write(NOT_TLS);
                            s.getOutputStream().flush();
                            drain(s.getInputStream());
                        }
                        finally
                        {
                            s.close();
                        }
                    }
                    catch (Exception ignored)
                    {
                    }
                }
            });

            SSLSocket accepted = (SSLSocket)ss.accept();
            try
            {
                accepted.setSoTimeout(30000);
                failHandshake(accepted, viaGetSession);
                checkUseAfterFailure(accepted);
            }
            finally
            {
                accepted.close();
            }
        }
        finally
        {
            ss.close();
        }
    }

    private static void failHandshake(SSLSocket sslSocket, boolean viaGetSession)
    {
        if (viaGetSession)
        {
            // getSession() runs the handshake and swallows its failure
            SSLSession session = sslSocket.getSession();
            assertEquals("SSL_NULL_WITH_NULL_NULL", session.getCipherSuite());
        }
        else
        {
            try
            {
                sslSocket.startHandshake();
                fail("handshake with a non-TLS peer succeeded");
            }
            catch (IOException e)
            {
                // expected
            }
        }
    }

    private static void checkUseAfterFailure(SSLSocket sslSocket) throws IOException
    {
        InputStream in = sslSocket.getInputStream();
        OutputStream out = sslSocket.getOutputStream();

        // Twice each: the first call after startHandshake() must not be the only one that is right
        for (int i = 0; i < 2; ++i)
        {
            try
            {
                in.read();
                fail("read() after a failed handshake did not throw");
            }
            catch (IOException e)
            {
                // expected
            }

            try
            {
                in.read(new byte[16], 0, 16);
                fail("read(byte[], int, int) after a failed handshake did not throw");
            }
            catch (IOException e)
            {
                // expected
            }

            try
            {
                out.write(new byte[16], 0, 16);
                fail("write(byte[], int, int) after a failed handshake did not throw");
            }
            catch (IOException e)
            {
                // expected
            }
        }
    }

    private static void drain(InputStream in) throws IOException
    {
        byte[] buf = new byte[1024];
        while (in.read(buf) >= 0)
        {
        }
    }

    private static void startDaemon(Runnable r)
    {
        Thread t = new Thread(r);
        t.setDaemon(true);
        t.start();
    }
}
