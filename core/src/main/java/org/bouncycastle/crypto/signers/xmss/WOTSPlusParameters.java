package org.bouncycastle.crypto.signers.xmss;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;

/**
 * WOTS+ Parameters.
 */
final class WOTSPlusParameters
{
    /**
     * The message digest size.
     */
    private final int digestSize;
    /**
     * The number of n-byte string elements in a WOTS+ secret key, public key,
     * and signature.
     */
    private final int len;
    /**
     * len1.
     */
    private final int len1;
    /**
     * len2.
     */
    private final int len2;
    private final ASN1ObjectIdentifier treeDigest;
    /**
     * Whether these are the WOTS+ parameters of a key BC 1.87 and earlier generated, which differs from
     * one generated since in two ways. Its WOTS+ private keys are PRF(PRF(SK_SEED, ADRS),
     * toByte(i, 32)) rather than the PRFkeygen(SK_SEED, SEED || ADRS) of SP 800-208 sec. 6.2, for
     * every n; and at n = 24 its keyed hash functions take a toByte(x, 24) prefix rather than the
     * toByte(x, 4) of SP 800-208 sec. 5.2 and 5.4. Only the second affects verification.
     */
    private final boolean legacy;

    /**
     * The n of the two SP 800-208 parameter set families, SHA-256/192 and SHAKE256/192, whose
     * keyed hash functions are prefixed with a 4-byte toByte(x, 4) rather than the toByte(x, n) of
     * every other parameter set (SP 800-208 sec. 5.2 and 5.4 against RFC 8391 sec. 5.1 and SP
     * 800-208 sec. 5.1 and 5.3).
     */
    static final int SHORT_PREFIX_DIGEST_SIZE = 24;

    /**
     * The length of that shorter prefix.
     */
    private static final int SHORT_PREFIX_SIZE = 4;

    /**
     * The Winternitz parameter, fixed at 16 by RFC 8391 sec. 5. It is a constant rather than a
     * field with a getter because no parameter set varies it: len1, len2 and the OID lookup below
     * are derived from it here, and WOTSPlus reads it directly for the chain lengths and the
     * base-w conversion.
     */
    static final int WINTERNITZ_PARAMETER = 16;

    /**
     * Constructor...
     *
     * @param treeDigest The digest used for WOTS+.
     */
    public WOTSPlusParameters(ASN1ObjectIdentifier treeDigest)
    {
        this(treeDigest, DigestUtil.getDigest(treeDigest).getDigestSize());
    }

    /**
     * Constructor with explicit digest size (security parameter n).
     *
     * @param treeDigest The digest used for WOTS+.
     * @param digestSize The security parameter n in bytes.
     */
    public WOTSPlusParameters(ASN1ObjectIdentifier treeDigest, int digestSize)
    {
        this(treeDigest, digestSize, false);
    }

    /**
     * Constructor with explicit digest size, and the choice between these parameters as BC 1.87 and
     * earlier implemented them and as SP 800-208 specifies them.
     *
     * @param treeDigest The digest used for WOTS+.
     * @param digestSize The security parameter n in bytes.
     * @param legacy     whether these are the WOTS+ parameters of a key BC 1.87 and earlier generated:
     *                   see {@link #hasLegacyKeyDerivation()} and {@link #hasShortHashPrefix()}.
     */
    WOTSPlusParameters(ASN1ObjectIdentifier treeDigest, int digestSize, boolean legacy)
    {
        this.treeDigest = treeDigest;
        this.digestSize = digestSize;
        this.legacy = legacy;
        len1 = (int)Math.ceil((double)(8 * digestSize) / XMSSUtil.log2(WINTERNITZ_PARAMETER));
        len2 = (int)Math.floor(XMSSUtil.log2(len1 * (WINTERNITZ_PARAMETER - 1)) / XMSSUtil.log2(WINTERNITZ_PARAMETER)) + 1;
        len = len1 + len2;
        String algName = DigestUtil.getDigestName(treeDigest);
        // The identifier this answers with is not kept - nothing anywhere reads a WOTS+ parameter
        // set identifier - but whether there is one at all is the only thing that rejects a
        // security parameter no XMSS parameter set defines. n arrives unexamined through the
        // public XMSSParameters(height, tree digest OID, n) and XMSSMTParameters(height, layers,
        // tree digest OID, n) constructors, and len1, len2 and len above are computed from
        // whatever it is, so a SHA-256 asked for at n = 17, or truncated to 64, is stopped here
        // and nowhere else.
        if (WOTSPlusOid.lookup(algName, digestSize, WINTERNITZ_PARAMETER, len) == null)
        {
            throw new IllegalArgumentException("cannot find OID for digest algorithm: " + algName);
        }
    }

    /**
     * Getter digestSize.
     *
     * @return digestSize.
     */
    public int getTreeDigestSize()
    {
        return digestSize;
    }

    /**
     * Getter len.
     *
     * @return len.
     */
    public int getLen()
    {
        return len;
    }

    /**
     * Getter len1.
     *
     * @return len1.
     */
    public int getLen1()
    {
        return len1;
    }

    /**
     * Getter len2.
     *
     * @return len2.
     */
    public int getLen2()
    {
        return len2;
    }

    public ASN1ObjectIdentifier getTreeDigest()
    {
        return treeDigest;
    }

    /**
     * The length of the toByte(x, len) prefix the keyed hash functions put ahead of their key: 4
     * for the SP 800-208 n = 24 parameter sets, n for every other one - and n for an n = 24 one
     * taking BC 1.87 and earlier's legacy prefix.
     */
    int getHashPrefixSize()
    {
        return hasShortHashPrefix() ? SHORT_PREFIX_SIZE : digestSize;
    }

    /**
     * Whether the keyed hash functions take the 4-byte SP 800-208 n = 24 prefix: an n = 24 parameter
     * set other than one of BC 1.87 and earlier's.
     */
    boolean hasShortHashPrefix()
    {
        return digestSize == SHORT_PREFIX_DIGEST_SIZE && !legacy;
    }

    /**
     * Whether a WOTS+ private key is derived as BC 1.87 and earlier derived it, PRF(PRF(SK_SEED, ADRS),
     * toByte(i, 32)), rather than as PRFkeygen(SK_SEED, SEED || ADRS) per SP 800-208 sec. 6.2. That
     * is what a traversal state records, as its version, of the key it belongs to: the derivation
     * is the one thing about a key that nothing in its public key or signatures says.
     */
    boolean hasLegacyKeyDerivation()
    {
        return legacy;
    }
}
