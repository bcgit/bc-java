package org.bouncycastle.tls.test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;

import org.bouncycastle.tls.TlsClientProtocol;
import org.bouncycastle.tls.TlsProtocol;
import org.bouncycastle.tls.TlsServerProtocol;
import org.bouncycastle.util.Strings;

import junit.framework.TestCase;

/**
 * Once the initial handshake has failed (or the connection closed during it), application data calls must report
 * the closed connection - an {@link IOException}, or end of stream for a read after a clean close - rather than
 * the {@link IllegalStateException} reserved for calls made while the handshake is still pending. Blocking stream
 * callers commonly catch only IOException.
 * <p>
 * The peer is canned input, so no second thread or real handshake is needed.
 */
public class TlsProtocolFailedHandshakeTest
    extends TestCase
{
    // Not a TLS record: the content type 'H' (72) is invalid.
    private static final byte[] INVALID_RECORD = Strings.toByteArray("HTTP/1.1 400 Bad Request\r\n\r\n");

    // A TLS 1.2 alert record: fatal(2) handshake_failure(40).
    private static final byte[] FATAL_ALERT = new byte[]{ 21, 3, 3, 0, 2, 2, 40 };

    // The peer closes the transport before sending anything.
    private static final byte[] END_OF_STREAM = new byte[0];

    public void testClientInvalidRecord() throws Exception
    {
        checkUseAfterFailure(failClient(INVALID_RECORD));
    }

    public void testClientFatalAlert() throws Exception
    {
        checkUseAfterFailure(failClient(FATAL_ALERT));
    }

    public void testClientEndOfStream() throws Exception
    {
        checkUseAfterFailure(failClient(END_OF_STREAM));
    }

    public void testServerInvalidRecord() throws Exception
    {
        checkUseAfterFailure(failServer(INVALID_RECORD));
    }

    public void testServerFatalAlert() throws Exception
    {
        checkUseAfterFailure(failServer(FATAL_ALERT));
    }

    public void testServerEndOfStream() throws Exception
    {
        checkUseAfterFailure(failServer(END_OF_STREAM));
    }

    public void testNonBlockingClientFailure() throws Exception
    {
        TlsClientProtocol protocol = new TlsClientProtocol();
        protocol.connect(new MockTlsClient(null));

        try
        {
            protocol.offerInput(INVALID_RECORD);
            fail("offerInput() accepted an invalid record during the handshake");
        }
        catch (IOException e)
        {
            // expected
        }

        assertTrue(protocol.isClosed());
        checkNonBlockingUseAfterClose(protocol);
    }

    public void testNonBlockingClientClosedDuringHandshake() throws Exception
    {
        TlsClientProtocol protocol = new TlsClientProtocol();
        protocol.connect(new MockTlsClient(null));

        // A close, not a failure: the handshake is abandoned with user_canceled and close_notify
        protocol.close();

        assertTrue(protocol.isClosed());
        checkNonBlockingUseAfterClose(protocol);
    }

    private static TlsProtocol failClient(byte[] peerInput) throws IOException
    {
        TlsClientProtocol protocol = new TlsClientProtocol(new ByteArrayInputStream(peerInput),
            new ByteArrayOutputStream());
        try
        {
            protocol.connect(new MockTlsClient(null));
            fail("connect() succeeded against a failing peer");
        }
        catch (IOException e)
        {
            // expected
        }
        return protocol;
    }

    private static TlsProtocol failServer(byte[] peerInput) throws IOException
    {
        TlsServerProtocol protocol = new TlsServerProtocol(new ByteArrayInputStream(peerInput),
            new ByteArrayOutputStream());
        try
        {
            protocol.accept(new MockTlsServer());
            fail("accept() succeeded against a failing peer");
        }
        catch (IOException e)
        {
            // expected
        }
        return protocol;
    }

    private static void checkUseAfterFailure(TlsProtocol protocol)
    {
        assertTrue(protocol.isClosed());

        // NOTE: getInputStream()/getOutputStream() are only available once the handshake completes; the streams
        // delegate to readApplicationData/writeApplicationData.
        byte[] buf = new byte[16];

        // Twice each: a repeated call must not change the answer
        for (int i = 0; i < 2; ++i)
        {
            try
            {
                protocol.readApplicationData(buf, 0, buf.length);
                fail("readApplicationData() after a failed handshake did not throw");
            }
            catch (IOException e)
            {
                // expected
            }

            try
            {
                protocol.writeApplicationData(buf, 0, buf.length);
                fail("writeApplicationData() after a failed handshake did not throw");
            }
            catch (IOException e)
            {
                // expected
            }
        }
    }

    private static void checkNonBlockingUseAfterClose(TlsClientProtocol protocol)
    {
        byte[] buf = new byte[16];

        for (int i = 0; i < 2; ++i)
        {
            assertEquals(0, protocol.readInput(buf, 0, buf.length));

            try
            {
                protocol.writeApplicationData(buf, 0, buf.length);
                fail("writeApplicationData() after the handshake ended did not throw");
            }
            catch (IOException e)
            {
                // expected
            }

            try
            {
                protocol.offerInput(buf);
                fail("offerInput() after the handshake ended did not throw");
            }
            catch (IOException e)
            {
                // expected
            }
        }
    }
}
