package org.bouncycastle.crypto.params;

/**
 * Test access to the XMSS and XMSS^MT parameter sets as BC 1.87 and earlier used them, which the
 * library only gives a key decoded from those releases' encodings. Tests use it to generate keys the
 * way those releases did, so that the known answers recorded from them go on pinning a derivation
 * stored keys still depend on.
 */
public class XMSSLegacyParameters
{
    private XMSSLegacyParameters()
    {
    }

    public static XMSSParameters of(XMSSParameters params)
    {
        return params.withLegacy(true);
    }

    public static XMSSMTParameters of(XMSSMTParameters params)
    {
        return params.withLegacy(true);
    }
}
