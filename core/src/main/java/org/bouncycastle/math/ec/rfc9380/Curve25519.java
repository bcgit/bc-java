package org.bouncycastle.math.ec.rfc9380;

import org.bouncycastle.math.ec.rfc7748.X25519;
import org.bouncycastle.util.Arrays;

/**
 * A low-level implementation of the suites for curve25519 specified in
 * <a href="https://www.rfc-editor.org/rfc/rfc9380">RFC 9380</a> (Hashing to Elliptic Curves).
 * <p>
 * The methods here give the result in the form used by {@link X25519}, i.e. the 32-byte encoding of the u-coordinate
 * only. The v-coordinate of the point is not output, and the neutral element (which no known message hashes to) is
 * output as zero. A domain separation tag longer than 255 bytes is replaced by a hash of it, as the RFC specifies.
 * </p>
 */
public abstract class Curve25519
{
    /**
     * Encode a message to a point in the prime-order subgroup, using the {@code encode_to_curve} suite
     * {@code curve25519_XMD:SHA-512_ELL2_NU_}, and output its u-coordinate.
     * <p>
     * The distribution of the result is not uniform; use
     * {@link #hashToCurveX25519(byte[], byte[], int, int, byte[], int)} where a random oracle is required.
     * </p>
     *
     * @param dst  the domain separation tag, which cannot be empty.
     * @param m    the message.
     * @param mOff the offset into {@code m} at which the message starts.
     * @param mLen the length of the message.
     * @param u    the buffer to receive the u-coordinate ({@link X25519#POINT_SIZE} bytes).
     * @param uOff the offset into {@code u} at which to start writing.
     */
    public static void encodeToCurveX25519(byte[] dst, byte[] m, int mOff, int mLen, byte[] u, int uOff)
    {
        if (dst == null)
        {
            throw new NullPointerException("'dst' cannot be null");
        }
        Arrays.validateSegment(m, mOff, mLen);
        Arrays.validateSegment(u, uOff, X25519.POINT_SIZE);

        byte[] fe = HashToField.forCurve25519(dst, m, mOff, mLen, 1);
        try
        {
            X25519.Elligator2.mapToSubgroup(fe, 0, u, uOff);
        }
        finally
        {
            Arrays.clear(fe);
        }
    }

    /**
     * Hash a message to a point in the prime-order subgroup, using the {@code hash_to_curve} suite
     * {@code curve25519_XMD:SHA-512_ELL2_RO_}, and output its u-coordinate.
     *
     * @param dst  the domain separation tag, which cannot be empty.
     * @param m    the message.
     * @param mOff the offset into {@code m} at which the message starts.
     * @param mLen the length of the message.
     * @param u    the buffer to receive the u-coordinate ({@link X25519#POINT_SIZE} bytes).
     * @param uOff the offset into {@code u} at which to start writing.
     */
    public static void hashToCurveX25519(byte[] dst, byte[] m, int mOff, int mLen, byte[] u, int uOff)
    {
        if (dst == null)
        {
            throw new NullPointerException("'dst' cannot be null");
        }
        Arrays.validateSegment(m, mOff, mLen);
        Arrays.validateSegment(u, uOff, X25519.POINT_SIZE);

        byte[] fes = HashToField.forCurve25519(dst, m, mOff, mLen, 2);
        try
        {
            X25519.Elligator2.mapSumToSubgroup(fes, 0, u, uOff);
        }
        finally
        {
            Arrays.clear(fes);
        }
    }
}
