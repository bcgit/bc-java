package org.bouncycastle.crypto.params;

import java.math.BigInteger;

import javax.security.auth.Destroyable;

import org.bouncycastle.math.ec.sm9.SM9Curve;
import org.bouncycastle.math.ec.sm9.SM9G2Point;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.BigIntegers;

/**
 * SM9 encryption master private key ke (GM/T 0044.4-2016). Held by the KGC;
 * derives the master public key P_pub-e = [ke]P1 and users' encryption private
 * keys de = [t2]P2 from their identities.
 */
public class SM9EncMasterPrivateKeyParameters
    extends AsymmetricKeyParameter
    implements Destroyable, SM9EncUserKeyParametersGenerator
{
    /**
     * The encryption private-key generation function identifier hid, 0x03 - the
     * value used by the GM/T 0044.5-2016 Annex C/D worked examples (and, note,
     * by the official English edition's Annex B key exchange example).
     * <p>
     * hid is not fixed by the standard: GM/T 0044.3-2016 defines it as the
     * "identifier of the encryption private key generating function, denoted by
     * one byte", which the KGC chooses and publishes. These constants are the
     * two identifier values the published GM/T 0044 examples use, and the
     * defaults here; the explicit-hid entry points take whatever value a KGC
     * publishes, the one exception being that a KEM or decryption key may not be
     * derived under {@link #HID_EXCHANGE}, which names the other function.
     */
    public static final byte HID = (byte)0x03;

    /**
     * The key-exchange private-key generation function identifier hid, 0x02, as
     * used by the Chinese edition of the GM/T 0044.5-2016 Annex B worked example
     * (the official English edition of the same annex chose 0x03 - see the hid
     * note on {@link #HID}; the KGC's published choice governs).
     * GM/T 0044.5-2025, Annex B.2 also uses 0x03 with a separate exchange master key.
     * <p>
     * Key exchange runs on the encryption master key: a single master key may
     * serve both key exchange and KEM / public-key encryption. That sharing is
     * the design of GM/T 0044, not a caller-side shortcut - GM/T 0044.3-2016 6.1
     * names the protocol's own inputs as the encryption public key P_pub-e and
     * the encryption private key de. The hid is folded into the derivation
     * (t1 = H1(identity || hid, N) + ke, see {@link #generateUserKey(byte[], byte)}),
     * so when the KGC publishes distinct hids for the two functions the user
     * keys obtained under them are as independent as keys for two different
     * identities. If the two collide on one master key, a user's exchange key
     * and decryption key are the identical G2 point - and since the exchange
     * pairs that point with a peer-supplied value, any peer would gain the
     * pairing oracle on de that the KEM's security argument assumes away. The
     * API therefore derives the two usages as distinct key objects
     * ({@link #generateUserKey(byte[], byte)} vs
     * {@link #generateExchangeKey(byte[])}) which the consumers mutually
     * reject; a KGC whose lifecycles differ should prefer separate master keys
     * outright, as the GM/T 0044.5 worked examples themselves do.
     */
    public static final byte HID_EXCHANGE = (byte)0x02;

    private BigInteger ke;
    private volatile boolean destroyed;
    private final SM9EncMasterPublicKeyParameters publicParams;

    public SM9EncMasterPrivateKeyParameters(BigInteger ke)
    {
        super(true);
        if (ke == null)
        {
            throw new NullPointerException("ke cannot be null");
        }
        if (ke.signum() <= 0 || ke.compareTo(SM9Curve.N) >= 0)
        {
            throw new IllegalArgumentException("ke must be in [1, N-1]");
        }
        this.ke = ke;
        this.publicParams = new SM9EncMasterPublicKeyParameters(SM9Curve.multiplySecure(SM9Curve.P1, ke).normalize());
    }

    public SM9EncMasterPublicKeyParameters getPublicKeyParameters()
    {
        return publicParams;
    }

    /**
     * The master private key ke as a 32-byte big-endian scalar.
     */
    public byte[] getEncoded()
    {
        return BigIntegers.asUnsignedByteArray(32, checkedKe());
    }

    public static SM9EncMasterPrivateKeyParameters fromEncoded(byte[] enc)
    {
        SM9KeyDerivation.checkScalarEncoding(enc);
        return new SM9EncMasterPrivateKeyParameters(new BigInteger(1, enc));
    }

    /**
     * Rebuild a master private key and check it against the master public key its KGC
     * published. A key decoded from its scalar alone always agrees with the public key it
     * derives from that scalar, so a stale or substituted scalar - still 32 bytes, still in
     * [1, N-1] - imports as a well-formed key pair that is simply not the KGC's, and every user
     * key it then issues is consistent with that wrong public key, and imports under it;
     * comparing against the published one is the check the import of a user key cannot make.
     */
    public static SM9EncMasterPrivateKeyParameters fromEncoded(byte[] enc, SM9EncMasterPublicKeyParameters publicKey)
    {
        if (publicKey == null)
        {
            throw new NullPointerException("publicKey cannot be null");
        }
        SM9EncMasterPrivateKeyParameters key = fromEncoded(enc);
        if (!Arrays.areEqual(key.getPublicKeyParameters().getEncoded(), publicKey.getEncoded()))
        {
            key.destroy();
            throw new IllegalArgumentException("SM9 master private key does not match its master public key");
        }
        return key;
    }

    /**
     * Derive the KEM / decryption private key de = [t2]P2 (a G2 point) for the
     * user identified by {@code identity} under the given hid (GM/T 0044.4-2016):
     * t1 = H1(identity||hid, N) + ke; if t1 = 0 the master key must be regenerated;
     * otherwise t2 = ke*t1^-1. The derived key records the hid it was formed
     * under. For a key-exchange user key use
     * {@link #generateExchangeKey(byte[])} - the two usages are kept on
     * separate keys and the consumers enforce it.
     * <p>
     * The hid is the KGC's published choice and may be any one byte, with one
     * exception: {@link #HID_EXCHANGE} names the key exchange's generation function,
     * and a KEM / decryption key derived under it would be the identical G2 point as
     * the exchange key of the same identity - the collision the separate usages exist
     * to prevent (see {@link #HID_EXCHANGE}), reached without the consumers' usage
     * check ever being consulted. A KGC publishing neither of these two values
     * separates its own functions by publishing two values of its own.
     * <p>
     * <b>Usage warning:</b> the key this returns should be used for the KEM or for
     * public-key encryption, but not for both. A KGC offering both functions publishes a
     * separate hid for each and calls this once per function, as it already does for the
     * key exchange, so that the two keys are distinct.
     */
    public SM9EncPrivateKeyParameters generateUserKey(byte[] identity, byte hid)
    {
        return generateUserKey(identity, hid, SM9EncPrivateKeyParameters.USAGE_UNSPECIFIED);
    }

    /**
     * Derive the KEM / decryption private key of the user identified by {@code identity} under the
     * given hid, as {@link #generateUserKey(byte[], byte)} does, declared for one of the two. A key
     * declared for {@link SM9EncPrivateKeyParameters#USAGE_KEM} or
     * {@link SM9EncPrivateKeyParameters#USAGE_DECRYPTION} is refused for the other on every use, its
     * first included; {@link SM9EncPrivateKeyParameters#USAGE_UNSPECIFIED} declares neither - see
     * {@link SM9EncPrivateKeyParameters#recordUsage(int)}.
     *
     * @param identity the user's identity.
     * @param hid the hid the KGC publishes for the function the key serves.
     * @param usage {@link SM9EncPrivateKeyParameters#USAGE_KEM},
     * {@link SM9EncPrivateKeyParameters#USAGE_DECRYPTION} or
     * {@link SM9EncPrivateKeyParameters#USAGE_UNSPECIFIED}.
     * @return the user's key.
     */
    public SM9EncPrivateKeyParameters generateUserKey(byte[] identity, byte hid, int usage)
    {
        SM9EncPrivateKeyParameters.checkDeclaredUsage(usage);
        checkEncryptionHid(hid);
        return generateKey(identity, hid, usage);
    }

    /**
     * Derive the key-exchange private key of the user identified by {@code identity}
     * (GM/T 0044.3-2016), under {@link #HID_EXCHANGE} - the hid the standard's
     * Chinese-edition worked example publishes for the exchange.
     */
    public SM9EncPrivateKeyParameters generateExchangeKey(byte[] identity)
    {
        return generateKey(identity, HID_EXCHANGE, SM9EncPrivateKeyParameters.USAGE_KEY_EXCHANGE);
    }

    /**
     * Derive the key-exchange private key of the user identified by {@code identity}
     * under an explicit hid, for a KGC whose published exchange hid is not
     * {@link #HID_EXCHANGE} (the official English edition's Annex B example
     * runs the exchange under 0x03, on its own master key).
     * <p>
     * A master key that issues exchange keys under {@link #HID} issues them as the
     * identical points as its KEM / decryption keys, so it must serve the exchange
     * alone - which is how the example that needs this overload is written. Where
     * one master key serves both functions the KGC publishes two hids, and the
     * no-argument {@link #generateExchangeKey(byte[])} is the call to make.
     */
    public SM9EncPrivateKeyParameters generateExchangeKey(byte[] identity, byte hid)
    {
        return generateKey(identity, hid, SM9EncPrivateKeyParameters.USAGE_KEY_EXCHANGE);
    }

    private SM9EncPrivateKeyParameters generateKey(byte[] identity, byte hid, int usage)
    {
        SM9SigPrivateKeyParameters.checkContext(publicParams, identity);
        // t2 = ke * (H1(identity || hid, N) + ke)^-1 mod N, in the constant-time arithmetic the
        // signature derivation shares
        BigInteger t2 = SM9KeyDerivation.t2(checkedKe(), identity, hid,
            "SM9 encryption master key must be regenerated for this identity");
        SM9G2Point de = SM9Curve.P2.multiply(t2);
        return new SM9EncPrivateKeyParameters(de, publicParams, identity, hid, usage);
    }

    /**
     * The hid of a KEM / decryption user key, which HID_EXCHANGE cannot be: a key
     * derived under the exchange's generation function is the exchange key of that
     * identity, whatever usage the resulting object claims.
     * <p>
     * That is the one value this refuses, and it is a rule about this API's own two named
     * constants rather than about the KGC's choice: a KGC that publishes neither is separating
     * its two functions by publishing two values of its own, which is what the rule exists to
     * make it do.
     */
    static void checkEncryptionHid(byte hid)
    {
        if (hid == HID_EXCHANGE)
        {
            throw new IllegalArgumentException(
                "hid must not be HID_EXCHANGE (0x02) for a KEM or decryption user key - that hid names the key exchange");
        }
    }

    /**
     * Destroy this object, dropping its reference to the master secret ke.
     * <p>
     * As {@link BigInteger} is immutable the secret value cannot be zeroized in place;
     * destruction drops the reference and marks the key destroyed, after which
     * {@link #getEncoded()} and {@link #generateUserKey(byte[], byte)} throw
     * {@link IllegalStateException}. The public key parameters remain available.
     */
    public synchronized void destroy()
    {
        if (!destroyed)
        {
            destroyed = true;
            ke = null;
        }
    }

    public boolean isDestroyed()
    {
        return destroyed;
    }

    private BigInteger checkedKe()
    {
        // the null check catches a destroy() in progress whose flag write is not yet visible;
        // as BigInteger is immutable a non-null snapshot is always the intact pre-destroy value.
        BigInteger value = this.ke;
        if (destroyed || value == null)
        {
            throw new IllegalStateException("key destroyed");
        }
        return value;
    }
}
