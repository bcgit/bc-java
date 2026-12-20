package org.bouncycastle.jsse.util;

import java.io.IOException;
import java.io.InputStream;
import java.net.Proxy;
import java.net.Socket;
import java.net.URL;
import java.net.URLConnection;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLSocketFactory;

import org.bouncycastle.jsse.BCSSLSocket;

public class URLConnectionUtil
{
    protected final SSLSocketFactory sslSocketFactory;

    public URLConnectionUtil()
    {
        this(null);
    }

    public URLConnectionUtil(SSLSocketFactory sslSocketFactory)
    {
        this.sslSocketFactory = sslSocketFactory;
    }

    public URLConnection openConnection(URL url) throws IOException
    {
        return configureConnection(url, url.openConnection());
    }

    public URLConnection openConnection(URL url, Proxy proxy) throws IOException
    {
        return configureConnection(url, url.openConnection(proxy));
    }

    /** @deprecated Use {@link #openStream(URL)} instead */
    public InputStream openInputStream(URL url) throws IOException
    {
        return openConnection(url).getInputStream();
    }

    public InputStream openStream(URL url) throws IOException
    {
        return openConnection(url).getInputStream();
    }

    protected URLConnection configureConnection(URL url, URLConnection connection)
    {
        if (!(connection instanceof HttpsURLConnection))
        {
            return connection;
        }

        HttpsURLConnection https = (HttpsURLConnection)connection;

        SSLSocketFactory delegate = this.sslSocketFactory;
        if (null == delegate)
        {
            delegate = https.getSSLSocketFactory();
        }

        https.setSSLSocketFactory(createSSLSocketFactory(delegate, https));

        return https;
    }

    /**
     * Create the socket factory for a connection. The default sets the host of the connection's
     * current URL on each socket, so a redirect to another host is checked against the host it goes to.
     *
     * @param delegate the factory that creates the sockets.
     * @param connection the connection the factory is for.
     * @return a socket factory for the connection.
     */
    protected SSLSocketFactory createSSLSocketFactory(SSLSocketFactory delegate, HttpsURLConnection connection)
    {
        return new ConnectionHostSocketFactory(delegate, connection);
    }

    /**
     * @deprecated No longer called by {@link #configureConnection(URL, URLConnection)}: the factory it
     * returns gives every socket the host of <code>url</code>, including the socket for a redirect to
     * another host. Override {@link #createSSLSocketFactory(SSLSocketFactory, HttpsURLConnection)} instead.
     */
    protected SSLSocketFactory createSSLSocketFactory(SSLSocketFactory delegate, URL url)
    {
        return new SetHostSocketFactory(delegate, url);
    }

    /**
     * Sets the host of the connection's URL at the time each socket is created. HttpsURLConnection
     * updates its URL before it connects to a redirect location and reuses this factory for it.
     */
    private static class ConnectionHostSocketFactory
        extends CustomSSLSocketFactory
    {
        private final HttpsURLConnection connection;

        ConnectionHostSocketFactory(SSLSocketFactory delegate, HttpsURLConnection connection)
        {
            super(delegate);

            this.connection = connection;
        }

        protected Socket configureSocket(Socket s)
        {
            if (s instanceof BCSSLSocket)
            {
                String host = connection.getURL().getHost();
                if (host != null && host.length() > 0)
                {
                    ((BCSSLSocket)s).setHost(host);
                }
            }
            return s;
        }
    }
}
