package org.bouncycastle.jsse.provider;

import java.security.Principal;
import java.util.List;

import org.bouncycastle.jsse.BCSNIServerName;

class JsseSecurityParameters
{
    NamedGroupInfo.PerConnection namedGroups;
    /**
     * Server only: the names of the client's "server_name" extension, as checked and converted when
     * the ClientHello was processed (empty if it sent none). Null for a client, whose handshake
     * session derives them from the extension it sent.
     */
    List<BCSNIServerName> requestedServerNames;
    SignatureSchemeInfo.PerConnection signatureSchemes;
    List<byte[]> statusResponses;
    Principal[] trustedIssuers;

    void clear()
    {
        this.namedGroups = null;
        this.requestedServerNames = null;
        this.signatureSchemes = null;
        this.statusResponses = null;
        this.trustedIssuers = null;
    }
}
