package org.bouncycastle.math.ec.rfc9380;

import org.bouncycastle.math.ec.rfc8032.Ed25519;
import org.bouncycastle.util.Arrays;

/**
 * A low-level implementation of the suites for edwards25519 specified in
 * <a href="https://www.rfc-editor.org/rfc/rfc9380">RFC 9380</a> (Hashing to Elliptic Curves).
 * <p>
 * Points are output in the 32-byte encoding of <a href="https://www.rfc-editor.org/rfc/rfc8032">RFC 8032</a>, as
 * used for {@link Ed25519} public keys. A domain separation tag longer than 255 bytes is replaced by a hash of it, as
 * the RFC specifies.
 * </p>
 */
public abstract class Edwards25519
{
    /**
     * The size in bytes of an encoded point.
     */
    public static final int POINT_SIZE = Ed25519.PUBLIC_KEY_SIZE;

    /**
     * Encode a message to a point in the prime-order subgroup, using the {@code encode_to_curve} suite
     * {@code edwards25519_XMD:SHA-512_ELL2_NU_}.
     * <p>
     * The distribution of the result is not uniform; use {@link #hashToCurve(byte[], byte[], int, int, byte[], int)}
     * where a random oracle is required.
     * </p>
     *
     * @param dst  the domain separation tag, which cannot be empty.
     * @param m    the message.
     * @param mOff the offset into {@code m} at which the message starts.
     * @param mLen the length of the message.
     * @param p    the buffer to receive the encoded point ({@link #POINT_SIZE} bytes).
     * @param pOff the offset into {@code p} at which to start writing.
     */
    public static void encodeToCurve(byte[] dst, byte[] m, int mOff, int mLen, byte[] p, int pOff)
    {
        if (dst == null)
        {
            throw new NullPointerException("'dst' cannot be null");
        }
        Arrays.validateSegment(m, mOff, mLen);
        Arrays.validateSegment(p, pOff, POINT_SIZE);

        byte[] fe = HashToField.forCurve25519(dst, m, mOff, mLen, 1);
        try
        {
            Ed25519.Elligator2.mapToSubgroup(fe, 0, p, pOff);
        }
        finally
        {
            Arrays.clear(fe);
        }
    }

    /**
     * Hash a message to a point in the prime-order subgroup, using the {@code hash_to_curve} suite
     * {@code edwards25519_XMD:SHA-512_ELL2_RO_}.
     *
     * @param dst  the domain separation tag, which cannot be empty.
     * @param m    the message.
     * @param mOff the offset into {@code m} at which the message starts.
     * @param mLen the length of the message.
     * @param p    the buffer to receive the encoded point ({@link #POINT_SIZE} bytes).
     * @param pOff the offset into {@code p} at which to start writing.
     */
    public static void hashToCurve(byte[] dst, byte[] m, int mOff, int mLen, byte[] p, int pOff)
    {
        if (dst == null)
        {
            throw new NullPointerException("'dst' cannot be null");
        }
        Arrays.validateSegment(m, mOff, mLen);
        Arrays.validateSegment(p, pOff, POINT_SIZE);

        byte[] fes = HashToField.forCurve25519(dst, m, mOff, mLen, 2);
        try
        {
            Ed25519.Elligator2.mapSumToSubgroup(fes, 0, p, pOff);
        }
        finally
        {
            Arrays.clear(fes);
        }
    }
}
