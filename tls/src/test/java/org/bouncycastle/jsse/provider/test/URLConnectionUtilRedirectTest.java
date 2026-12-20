package org.bouncycastle.jsse.provider.test;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.URL;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.cert.X509Certificate;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;

import junit.framework.TestCase;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.ExtensionsGenerator;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.jsse.util.URLConnectionUtil;
import org.bouncycastle.util.Strings;

/**
 * URLConnectionUtil must check the server certificate of a redirect target against the host the
 * redirect goes to, not the host of the URL first opened.
 */
public class URLConnectionUtilRedirectTest
    extends TestCase
{
    private static final char[] PASSWORD = "password".toCharArray();

    private SSLContext clientContext;
    private SSLServerSocket serverSocket;
    private int port;

    protected void setUp() throws Exception
    {
        ProviderUtils.setupLowPriority(false);

        KeyPair caKeyPair = TestUtils.generateECKeyPair();
        X509Certificate caCert = TestUtils.generateRootCert(caKeyPair);

        // the server's certificate names "localhost" only, so it is not valid for "127.0.0.1"
        KeyPair serverKeyPair = TestUtils.generateECKeyPair();
        ExtensionsGenerator extGen = new ExtensionsGenerator();
        extGen.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        extGen.addExtension(Extension.subjectAlternativeName, false,
            new GeneralNames(new GeneralName(GeneralName.dNSName, "localhost")));
        X509Certificate serverCert = TestUtils.createCert(X500Name.getInstance(caCert.getSubjectX500Principal().getEncoded()),
            caKeyPair.getPrivate(), "CN=localhost", "SHA256withECDSA", extGen.generate(), serverKeyPair.getPublic());

        KeyStore ks = KeyStore.getInstance("JKS");
        ks.load(null, null);
        ks.setKeyEntry("server", serverKeyPair.getPrivate(), PASSWORD, new X509Certificate[]{ serverCert, caCert });

        KeyManagerFactory kmf = KeyManagerFactory.getInstance("PKIX", ProviderUtils.PROVIDER_NAME_BCJSSE);
        kmf.init(ks, PASSWORD);

        SSLContext serverContext = SSLContext.getInstance("TLS", ProviderUtils.PROVIDER_NAME_BCJSSE);
        serverContext.init(kmf.getKeyManagers(), null, null);

        KeyStore ts = KeyStore.getInstance("JKS");
        ts.load(null, null);
        ts.setCertificateEntry("ca", caCert);

        TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX", ProviderUtils.PROVIDER_NAME_BCJSSE);
        tmf.init(ts);

        clientContext = SSLContext.getInstance("TLS", ProviderUtils.PROVIDER_NAME_BCJSSE);
        clientContext.init(null, tmf.getTrustManagers(), null);

        serverSocket = (SSLServerSocket)serverContext.getServerSocketFactory().createServerSocket(0);
        port = serverSocket.getLocalPort();

        Thread server = new Thread(new Runnable()
        {
            public void run()
            {
                serve();
            }
        });
        server.setDaemon(true);
        server.start();
    }

    protected void tearDown() throws Exception
    {
        serverSocket.close();
    }

    public void testDirect() throws Exception
    {
        assertEquals(200, fetch("https://localhost:" + port + "/ok"));
    }

    public void testRedirectToSameHost() throws Exception
    {
        assertEquals(200, fetch("https://localhost:" + port + "/to/localhost"));
    }

    public void testDirectToHostNotInCertificate() throws Exception
    {
        try
        {
            fetch("https://127.0.0.1:" + port + "/ok");
            fail("certificate for localhost accepted for 127.0.0.1");
        }
        catch (IOException e)
        {
            // expected
        }
    }

    public void testRedirectToHostNotInCertificate() throws Exception
    {
        try
        {
            fetch("https://localhost:" + port + "/to/127.0.0.1");
            fail("certificate for localhost accepted for 127.0.0.1 after a redirect");
        }
        catch (IOException e)
        {
            // expected
        }
    }

    private int fetch(String url) throws IOException
    {
        HttpsURLConnection connection = (HttpsURLConnection)new URLConnectionUtil(clientContext.getSocketFactory())
            .openConnection(new URL(url));
        connection.setConnectTimeout(10000);
        connection.setReadTimeout(10000);
        try
        {
            int status = connection.getResponseCode();
            connection.getInputStream().close();
            return status;
        }
        finally
        {
            connection.disconnect();
        }
    }

    private void serve()
    {
        for (;;)
        {
            SSLSocket s;
            try
            {
                s = (SSLSocket)serverSocket.accept();
            }
            catch (IOException e)
            {
                return;
            }

            try
            {
                s.setSoTimeout(10000);
                BufferedReader r = new BufferedReader(new InputStreamReader(s.getInputStream(), "ISO-8859-1"));
                String requestLine = r.readLine();
                String line;
                while ((line = r.readLine()) != null && line.length() > 0)
                {
                    // skip the headers
                }

                String path = requestLine.split(" ")[1];
                String response = path.startsWith("/to/")
                    ? "HTTP/1.1 302 Found\r\nLocation: https://" + path.substring(4) + ":" + port
                        + "/ok\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    : "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

                OutputStream out = s.getOutputStream();
                out.write(Strings.toByteArray(response));
                out.flush();
            }
            catch (Exception e)
            {
                // a refused handshake ends up here
            }
            finally
            {
                try
                {
                    s.close();
                }
                catch (IOException e)
                {
                    // ignore
                }
            }
        }
    }
}
