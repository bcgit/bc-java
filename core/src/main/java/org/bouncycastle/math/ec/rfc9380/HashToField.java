package org.bouncycastle.math.ec.rfc9380;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.math.ec.rfc7748.X25519Field;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Bytes;
import org.bouncycastle.util.Pack;

/**
 * The {@code hash_to_field} function of <a href="https://www.rfc-editor.org/rfc/rfc9380">RFC 9380</a> (section 5),
 * as instantiated by the suites in this package.
 */
abstract class HashToField
{
    private static final int DIGEST_SIZE = 64;

    // L == ceil((ceil(log2(p)) + k) / 8), where p == 2^255 - 19 and k == 128
    private static final int L25519 = 48;

    // The size of an encoded element of GF(2^255 - 19)
    private static final int FIELD_BYTES_25519 = 32;

    // "H2C-OVERSIZE-DST-"
    private static final byte[] OVERSIZE_DST_PREFIX = new byte[]{ 0x48, 0x32, 0x43, 0x2d, 0x4f, 0x56, 0x45, 0x52, 0x53,
        0x49, 0x5a, 0x45, 0x2d, 0x44, 0x53, 0x54, 0x2d };

    // Z_pad for expand_message_xmd: a (zero) input block of the digest
    private static final byte[] Z_PAD = new byte[128];

    /**
     * Hash a message to elements of GF(2^255 - 19), as for the curve25519 and edwards25519 suites
     * ({@code expand_message_xmd} with SHA-512, L == 48).
     *
     * @param dst   the domain separation tag, which cannot be empty.
     * @param m     the message.
     * @param mOff  the offset into {@code m} at which the message starts.
     * @param mLen  the length of the message.
     * @param count the number of field elements.
     * @return the field elements, one after the other, each fully reduced and encoded as 32 bytes (little-endian).
     */
    static byte[] forCurve25519(byte[] dst, byte[] m, int mOff, int mLen, int count)
    {
        Digest d = createDigest();
        byte[] dstPrime = createDstPrime(d, dst);

        d.update(Z_PAD, 0, Z_PAD.length);
        d.update(m, mOff, mLen);

        byte[] uniformBytes = expandMessageXmd(d, dstPrime, count * L25519);
        try
        {
            return reduce25519(uniformBytes, count);
        }
        finally
        {
            Arrays.clear(uniformBytes);
        }
    }

    private static Digest createDigest()
    {
        SHA512Digest d = new SHA512Digest();
        if (d.getDigestSize() != DIGEST_SIZE || d.getByteLength() != Z_PAD.length)
        {
            throw new IllegalStateException();
        }
        return d;
    }

    private static byte[] createDstPrime(Digest d, byte[] dst)
    {
        int dstLen = dst.length;
        if (dstLen < 1)
        {
            throw new IllegalArgumentException("'dst' cannot be empty");
        }

        byte[] dstPrime;
        if (dstLen > 255)
        {
            dstLen = DIGEST_SIZE;
            dstPrime = new byte[dstLen + 1];

            d.update(OVERSIZE_DST_PREFIX, 0, OVERSIZE_DST_PREFIX.length);
            d.update(dst, 0, dst.length);
            d.doFinal(dstPrime, 0);
        }
        else
        {
            dstPrime = new byte[dstLen + 1];
            System.arraycopy(dst, 0, dstPrime, 0, dstLen);
        }

        dstPrime[dstLen] = (byte)dstLen;
        return dstPrime;
    }

    // Each element is OS2IP of L25519 bytes, reduced. Not private so that tests can reach arbitrary values.
    static byte[] reduce25519(byte[] uniformBytes, int count)
    {
        byte[] fes = new byte[count * FIELD_BYTES_25519];
        int[] z = X25519Field.create();

        for (int i = 0; i < count; ++i)
        {
            decode25519(uniformBytes, i * L25519, z);
            X25519Field.normalize(z);
            X25519Field.encode(z, fes, i * FIELD_BYTES_25519);
        }

        return fes;
    }

    private static void decode25519(byte[] bs, int off, int[] z)
    {
        // OS2IP of L25519 bytes, reduced using 2^255 == 19 and 2^256 == 38 (mod p)
        int[] n = new int[16];
        for (int i = 0; i < L25519 / 4; ++i)
        {
            n[L25519 / 4 - 1 - i] = Pack.bigEndianToInt(bs, off + i * 4);
        }

        int[] t = X25519Field.create();

        X25519Field.decode255(n, 0, z, 0);
        X25519Field.decode255(n, 8, t, 0);
        X25519Field.mul(t, 38, t);
        t[0] += 19 * (n[7] >>> 31);
        X25519Field.add(z, t, z);

        Arrays.clear(n);
    }

    private static byte[] expandMessageXmd(Digest d, byte[] dstPrime, int lenInBytes)
    {
        // The digest has already been updated with Z_pad || msg. The result may be longer than requested.
//        assert 0 < lenInBytes && lenInBytes <= 255 * DIGEST_SIZE;

        int ell = (lenInBytes + (DIGEST_SIZE - 1)) / DIGEST_SIZE;

        byte[] b_0 = new byte[DIGEST_SIZE];
        byte[] uniformBytes = new byte[ell * DIGEST_SIZE];

        d.update((byte)(lenInBytes >>> 8));
        d.update((byte)lenInBytes);
        d.update((byte)0x00);
        d.update(dstPrime, 0, dstPrime.length);
        d.doFinal(b_0, 0);

        d.update(b_0, 0, DIGEST_SIZE);
        d.update((byte)0x01);
        d.update(dstPrime, 0, dstPrime.length);
        d.doFinal(uniformBytes, 0);

        for (int i = 2; i <= ell; ++i)
        {
            int off = (i - 1) * DIGEST_SIZE;

            Bytes.xor(DIGEST_SIZE, b_0, 0, uniformBytes, off - DIGEST_SIZE, uniformBytes, off);

            d.update(uniformBytes, off, DIGEST_SIZE);
            d.update((byte)i);
            d.update(dstPrime, 0, dstPrime.length);
            d.doFinal(uniformBytes, off);
        }

        Arrays.clear(b_0);

        return uniformBytes;
    }
}
