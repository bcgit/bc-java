package org.bouncycastle.tls;

/**
 * Processor interface for a PSK identity.
 */
public interface TlsPSKIdentity
{
    void skipIdentityHint();

    void notifyIdentityHint(byte[] psk_identity_hint);

    byte[] getPSKIdentity();

    /**
     * Return the pre-shared key. The key exchange takes a copy, so the array returned is neither kept nor
     * modified.
     *
     * @return the pre-shared key.
     */
    byte[] getPSK();
}
