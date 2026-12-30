package org.bouncycastle.tls;

public class DTLSRequest
{
    private final long recordSeq;
    private final byte[] message;

    DTLSRequest(long recordSeq, byte[] message)
    {
        this.recordSeq = recordSeq;
        this.message = message;
    }

    /**
     * @return the ClientHello message (including header), or its first fragment and any others in the same record.
     */
    byte[] getMessage()
    {
        return message;
    }

    int getMessageSeq()
    {
        return TlsUtils.readUint16(message, 4);
    }

    long getRecordSeq()
    {
        return recordSeq;
    }
}
