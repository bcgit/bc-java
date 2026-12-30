package org.bouncycastle.tls.test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.Hashtable;
import java.util.Vector;

import org.bouncycastle.tls.AlertDescription;
import org.bouncycastle.tls.CipherSuite;
import org.bouncycastle.tls.ClientHello;
import org.bouncycastle.tls.ContentType;
import org.bouncycastle.tls.DTLSRequest;
import org.bouncycastle.tls.DTLSServerProtocol;
import org.bouncycastle.tls.DTLSVerifier;
import org.bouncycastle.tls.DatagramSender;
import org.bouncycastle.tls.HandshakeType;
import org.bouncycastle.tls.ProtocolVersion;
import org.bouncycastle.tls.TlsExtensionsUtils;
import org.bouncycastle.tls.TlsFatalAlert;
import org.bouncycastle.tls.TlsUtils;
import org.bouncycastle.tls.crypto.impl.bc.BcTlsCrypto;
import org.bouncycastle.util.Arrays;

import junit.framework.TestCase;

public class DTLSVerifierTest
    extends TestCase
{
    private static final int RECORD_HEADER_LENGTH = FilteredDatagramTransport.RECORD_HEADER_LENGTH;
    private static final int MESSAGE_HEADER_LENGTH = 12;

    private static final byte[] CLIENT_ID = new byte[]{ 1, 2, 3, 4 };
    private static final byte[] NO_COOKIE = new byte[0];
    private static final int[] CIPHER_SUITES = new int[]{ CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 };

    private final BcTlsCrypto crypto = new BcTlsCrypto();
    private final DTLSVerifier verifier = new DTLSVerifier(crypto);
    private final byte[] random = new byte[32];
    private final Sender sender = new Sender();

    protected void setUp()
    {
        crypto.getSecureRandom().nextBytes(random);
    }

    public void testUnfragmented() throws Exception
    {
        byte[] cookie = requestCookie();

        byte[] body = clientHello(random, cookie, CIPHER_SUITES, 1300);
        assertNotNull(verify(CLIENT_ID, body, 0, body.length));
        assertEquals(0, sender.sent.size());
    }

    public void testFragmented() throws Exception
    {
        byte[] body = clientHello(random, NO_COOKIE, CIPHER_SUITES, 1300);

        // Only the first fragment is answered
        assertNull(verify(CLIENT_ID, body, 1200, body.length - 1200));
        assertEquals(0, sender.sent.size());
        assertNull(verify(CLIENT_ID, body, 0, 1200));
        byte[] cookie = receiveCookie();

        body = clientHello(random, cookie, CIPHER_SUITES, 1300);
        assertNull(verify(CLIENT_ID, body, 1000, body.length - 1000));
        assertNotNull(verify(CLIENT_ID, body, 0, 1000));
        assertEquals(0, sender.sent.size());
    }

    public void testPackedFragments() throws Exception
    {
        // RFC 6347 4.2.3. Two fragments share a single record.
        byte[] body = clientHello(random, NO_COOKIE, CIPHER_SUITES, 1300);
        assertNull(verifyPacked(CLIENT_ID, body, 200));
        byte[] cookie = receiveCookie();

        body = clientHello(random, cookie, CIPHER_SUITES, 1300);
        assertNotNull(verifyPacked(CLIENT_ID, body, 200));
        assertEquals(0, sender.sent.size());
    }

    public void testFirstFragmentTooShort() throws Exception
    {
        byte[] body = clientHello(random, NO_COOKIE, CIPHER_SUITES, 1300);
        int required = clientHello(random, NO_COOKIE, CIPHER_SUITES, 0).length;

        for (int length = 0; length < required; ++length)
        {
            assertNull(verify(CLIENT_ID, body, 0, length));
            assertEquals(0, sender.sent.size());
        }

        // A second fragment in the same record cannot supply the missing prefix.
        assertNull(verifyPacked(CLIENT_ID, body, required - 1));
        assertEquals(0, sender.sent.size());

        assertNull(verify(CLIENT_ID, body, 0, required));
        byte[] cookie = receiveCookie();

        body = clientHello(random, cookie, CIPHER_SUITES, 1300);
        required += cookie.length;
        assertNull(verify(CLIENT_ID, body, 0, required - 1));
        assertEquals(0, sender.sent.size());
        assertNotNull(verify(CLIENT_ID, body, 0, required));
    }

    public void testCookieBinding() throws Exception
    {
        byte[] cookie = requestCookie();

        checkCookieRejected(new byte[]{ 1, 2, 3, 5 }, clientHello(random, cookie, CIPHER_SUITES, 1300));
        byte[] otherRandom = Arrays.clone(random);
        otherRandom[0] ^= 1;
        checkCookieRejected(CLIENT_ID, clientHello(otherRandom, cookie, CIPHER_SUITES, 1300));
        checkCookieRejected(CLIENT_ID, clientHello(random, cookie, new int[]{ CIPHER_SUITES[0] }, 1300));

        // RFC 6347 4.2.1 does not require the extensions to be repeated
        byte[] body = clientHello(random, cookie, CIPHER_SUITES, 100);
        assertNotNull(verify(CLIENT_ID, body, 0, body.length));
        assertEquals(0, sender.sent.size());
    }

    public void testServerRefusesClientHelloOverItsLimit() throws Exception
    {
        byte[] body = clientHello(random, requestCookie(), CIPHER_SUITES, 1300);

        checkServerRefuses(verify(CLIENT_ID, body, 0, body.length));
        checkServerRefuses(verify(CLIENT_ID, body, 0, 1000));
    }

    private static void checkServerRefuses(DTLSRequest request) throws Exception
    {
        MockDTLSServer server = new MockDTLSServer()
        {
            public int getHandshakeTimeoutMillis()
            {
                return 1000;
            }

            public int getMaxHandshakeMessageSize()
            {
                return 1024;
            }
        };

        try
        {
            new DTLSServerProtocol().accept(server, new MockDatagramAssociation(1500).getServer(), request);
            fail("ClientHello over the limit was accepted");
        }
        catch (TlsFatalAlert fatalAlert)
        {
            assertEquals(AlertDescription.internal_error, fatalAlert.getAlertDescription());
        }
    }

    private void checkCookieRejected(byte[] clientID, byte[] body) throws Exception
    {
        assertNull(verify(clientID, body, 0, 1200));
        receiveCookie();
    }

    private byte[] requestCookie() throws Exception
    {
        byte[] body = clientHello(random, NO_COOKIE, CIPHER_SUITES, 1300);
        assertNull(verify(CLIENT_ID, body, 0, body.length));
        return receiveCookie();
    }

    private byte[] receiveCookie() throws Exception
    {
        assertEquals(1, sender.sent.size());
        byte[] record = (byte[])sender.sent.remove(0);
        assertEquals(7, TlsUtils.readUint48(record, 5));
        assertEquals(HandshakeType.hello_verify_request, TlsUtils.readUint8(record, RECORD_HEADER_LENGTH));
        int cookieOff = RECORD_HEADER_LENGTH + MESSAGE_HEADER_LENGTH + 3;
        assertEquals(record.length - cookieOff, TlsUtils.readUint8(record, cookieOff - 1));
        return Arrays.copyOfRange(record, cookieOff, record.length);
    }

    private DTLSRequest verify(byte[] clientID, byte[] body, int fragmentOff, int fragmentLen) throws Exception
    {
        byte[] record = createRecord(MESSAGE_HEADER_LENGTH + fragmentLen);
        writeFragment(record, RECORD_HEADER_LENGTH, body, fragmentOff, fragmentLen);

        return verifier.verifyRequest(clientID, record, 0, record.length, sender);
    }

    private DTLSRequest verifyPacked(byte[] clientID, byte[] body, int split) throws Exception
    {
        byte[] record = createRecord(2 * MESSAGE_HEADER_LENGTH + body.length);
        int off = writeFragment(record, RECORD_HEADER_LENGTH, body, 0, split);
        writeFragment(record, off, body, split, body.length - split);

        return verifier.verifyRequest(clientID, record, 0, record.length, sender);
    }

    private static byte[] createRecord(int length)
    {
        byte[] record = new byte[RECORD_HEADER_LENGTH + length];
        TlsUtils.writeUint8(ContentType.handshake, record, 0);
        TlsUtils.writeVersion(ProtocolVersion.DTLSv10, record, 1);
        TlsUtils.writeUint48(7, record, 5);
        TlsUtils.writeUint16(length, record, 11);
        return record;
    }

    private static int writeFragment(byte[] record, int off, byte[] body, int fragmentOff, int fragmentLen)
    {
        TlsUtils.writeUint8(HandshakeType.client_hello, record, off);
        TlsUtils.writeUint24(body.length, record, off + 1);
        TlsUtils.writeUint24(fragmentOff, record, off + 6);
        TlsUtils.writeUint24(fragmentLen, record, off + 9);
        System.arraycopy(body, fragmentOff, record, off + MESSAGE_HEADER_LENGTH, fragmentLen);
        return off + MESSAGE_HEADER_LENGTH + fragmentLen;
    }

    private static byte[] clientHello(byte[] random, byte[] cookie, int[] cipherSuites, int padding)
        throws IOException
    {
        Hashtable extensions = new Hashtable();
        if (padding > 0)
        {
            TlsExtensionsUtils.addPaddingExtension(extensions, padding);
        }

        ClientHello hello = new ClientHello(ProtocolVersion.DTLSv12, random, new byte[0], cookie, cipherSuites,
            extensions, 0);
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        hello.encode(null, buf);
        return buf.toByteArray();
    }

    private static class Sender
        implements DatagramSender
    {
        final Vector sent = new Vector();

        public int getSendLimit()
        {
            return 1500;
        }

        public void send(byte[] buf, int off, int len)
        {
            sent.addElement(Arrays.copyOfRange(buf, off, off + len));
        }
    }
}
