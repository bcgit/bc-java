package org.bouncycastle.math.ec.rfc9380;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.Xof;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.math.ec.rfc7748.X25519Field;
import org.bouncycastle.math.ec.rfc7748.X448Field;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Bytes;
import org.bouncycastle.util.Pack;

/**
 * The {@code hash_to_field} function of <a href="https://www.rfc-editor.org/rfc/rfc9380">RFC 9380</a> (section 5),
 * as instantiated by the suites in this package.
 */
abstract class HashToField
{
    // The digest size of SHA-512
    private static final int DIGEST_SIZE = 64;

    // L == ceil((ceil(log2(p)) + k) / 8), where p == 2^255 - 19 and k == 128
    private static final int L25519 = 48;

    // The size of an encoded element of GF(2^255 - 19)
    private static final int FIELD_BYTES_25519 = 32;

    // L == ceil((ceil(log2(p)) + k) / 8), where p == 2^448 - 2^224 - 1 and k == 224
    private static final int L448 = 84;

    // The size of an encoded element of GF(2^448 - 2^224 - 1)
    private static final int FIELD_BYTES_448 = 56;

    // The size of the hash that replaces a DST longer than 255 bytes: ceil(2 * k / 8), where k == 224
    private static final int HASHED_DST_SIZE_448 = 56;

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
        byte[] dstPrime = createDstPrime(d, dst, DIGEST_SIZE);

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

    /**
     * Hash a message to elements of GF(2^448 - 2^224 - 1), as for the curve448 and edwards448 suites
     * ({@code expand_message_xof} with SHAKE256, L == 84).
     *
     * @param dst   the domain separation tag, which cannot be empty.
     * @param m     the message.
     * @param mOff  the offset into {@code m} at which the message starts.
     * @param mLen  the length of the message.
     * @param count the number of field elements.
     * @return the field elements, one after the other, each fully reduced and encoded as 56 bytes (little-endian).
     */
    static byte[] forCurve448(byte[] dst, byte[] m, int mOff, int mLen, int count)
    {
        Xof d = new SHAKEDigest(256);
        byte[] dstPrime = createDstPrime(d, dst, HASHED_DST_SIZE_448);

        d.update(m, mOff, mLen);

        byte[] uniformBytes = expandMessageXof(d, dstPrime, count * L448);
        try
        {
            return reduce448(uniformBytes, count);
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

    private static byte[] createDstPrime(Digest d, byte[] dst, int hashedDstSize)
    {
        int dstLen = dst.length;
        if (dstLen < 1)
        {
            throw new IllegalArgumentException("'dst' cannot be empty");
        }

        byte[] dstPrime;
        if (dstLen > 255)
        {
            dstLen = hashedDstSize;
            dstPrime = new byte[dstLen + 1];

            d.update(OVERSIZE_DST_PREFIX, 0, OVERSIZE_DST_PREFIX.length);
            d.update(dst, 0, dst.length);
            if (d instanceof Xof)
            {
                ((Xof)d).doFinal(dstPrime, 0, dstLen);
            }
            else
            {
                d.doFinal(dstPrime, 0);
            }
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

    private static void decode448(byte[] bs, int off, int[] z)
    {
        // OS2IP of L448 bytes, n == n0 + 2^448 * n1, reduced using 2^448 == 2^224 + 1 (mod p)
        byte[] n0 = new byte[56];
        for (int i = 0; i < 56; ++i)
        {
            n0[i] = bs[off + L448 - 1 - i];
        }

        // n1 + 2^224 * n1
        byte[] n1 = new byte[56];
        for (int i = 0; i < 28; ++i)
        {
            n1[i] = n1[28 + i] = bs[off + L448 - 57 - i];
        }

        int[] t = X448Field.create();

        X448Field.decode448(n0, z);
        X448Field.decode448(n1, t);
        X448Field.add(z, t, z);

        Arrays.clear(n0);
        Arrays.clear(n1);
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

    private static byte[] expandMessageXof(Xof d, byte[] dstPrime, int lenInBytes)
    {
        // The XOF has already been updated with msg
//        assert 0 < lenInBytes && lenInBytes <= 65535;

        byte[] uniformBytes = new byte[lenInBytes];

        d.update((byte)(lenInBytes >>> 8));
        d.update((byte)lenInBytes);
        d.update(dstPrime, 0, dstPrime.length);
        d.doFinal(uniformBytes, 0, lenInBytes);

        return uniformBytes;
    }

    // Each element is OS2IP of L448 bytes, reduced. Not private so that tests can reach arbitrary values.
    static byte[] reduce448(byte[] uniformBytes, int count)
    {
        byte[] fes = new byte[count * FIELD_BYTES_448];
        int[] z = X448Field.create();

        for (int i = 0; i < count; ++i)
        {
            decode448(uniformBytes, i * L448, z);
            X448Field.normalize(z);
            X448Field.encode(z, fes, i * FIELD_BYTES_448);
        }

        return fes;
    }
}
