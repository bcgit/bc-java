package org.bouncycastle.crypto.hash2curve.test.impl;

import java.io.ByteArrayOutputStream;

import junit.framework.TestCase;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.ExtendedDigest;
import org.bouncycastle.crypto.digests.NonMemoableDigest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA3Digest;
import org.bouncycastle.crypto.digests.SHA512tDigest;
import org.bouncycastle.crypto.digests.SM3Digest;
import org.bouncycastle.crypto.hash2curve.impl.XmdMessageExpansion;
import org.bouncycastle.crypto.util.DigestFactory;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Strings;
import org.bouncycastle.util.encoders.Hex;

/**
 * Digest coverage for expand_message_xmd (RFC 9380 section 5.3.1).
 */
public class XmdMessageExpansionTest
    extends TestCase
{
    private static final byte[] DST = Strings.toByteArray("QUUX-V01-CS02-with-expander-SHA256-128");

    // RFC 9380 appendix K.1, msg = "abc", len_in_bytes = 0x20
    public void testSHA256Vector()
    {
        XmdMessageExpansion xmd = new XmdMessageExpansion(new SHA256Digest(), 128);

        assertTrue(Arrays.areEqual(
            Hex.decode("d8ccab23b5985ccea865c6c97b6e5b8350e794e603b4b97902f53a8a0d605615"),
            xmd.expandMessage(Strings.toByteArray("abc"), DST, 0x20)));
    }

    public void testSM3()
    {
        checkDigest(new SM3Digest(), 128);
    }

    public void testSHA512_224()
    {
        checkDigest(new SHA512tDigest(224), 112);
        checkDigest((ExtendedDigest)DigestFactory.createSHA512_224(), 112);
    }

    public void testSHA512_256()
    {
        checkDigest(new SHA512tDigest(256), 128);
        checkDigest((ExtendedDigest)DigestFactory.createSHA512_256(), 128);
    }

    public void testSHA3()
    {
        checkDigest(new SHA3Digest(256), 128);
    }

    public void testDigestFactoryClone()
    {
        checkClone(DigestFactory.createSHA512_224());
        checkClone(DigestFactory.createSHA512_256());

        try
        {
            DigestFactory.cloneDigest(new SM3Digest());
            fail("no exception");
        }
        catch (IllegalArgumentException e)
        {
            assertEquals("unable to clone digest: SM3", e.getMessage());
        }
    }

    public void testDigestWithoutCopy()
    {
        try
        {
            new XmdMessageExpansion(new NonMemoableDigest(new SM3Digest()), 128);
            fail("no exception");
        }
        catch (IllegalArgumentException e)
        {
            assertEquals("unable to clone digest: SM3", e.getMessage());
        }
    }

    private static void checkClone(Digest digest)
    {
        byte[] input = Strings.toByteArray("abc");

        digest.update(input, 0, input.length);

        Digest copy = DigestFactory.cloneDigest(digest);

        assertTrue(copy != digest);
        assertTrue(Arrays.areEqual(doFinal(digest), doFinal(copy)));
    }

    private static void checkDigest(ExtendedDigest digest, int k)
    {
        XmdMessageExpansion xmd = new XmdMessageExpansion(digest, k);
        byte[] msg = Strings.toByteArray("abcdef0123456789");
        int[] lengths = new int[]{ 1, digest.getDigestSize(), digest.getDigestSize() + 1, 0x80 };

        for (int i = 0; i != lengths.length; i++)
        {
            byte[] expected = expandMessageXmd(digest, msg, DST, lengths[i]);
            byte[] actual = xmd.expandMessage(msg, DST, lengths[i]);

            assertEquals(lengths[i], actual.length);
            assertTrue(digest.getAlgorithmName() + " length " + lengths[i], Arrays.areEqual(expected, actual));
            // the configured digest is copied for each hash, so a second call gives the same answer
            assertTrue(Arrays.areEqual(actual, xmd.expandMessage(msg, DST, lengths[i])));
        }
    }

    // expand_message_xmd written directly from RFC 9380 section 5.3.1
    private static byte[] expandMessageXmd(ExtendedDigest digest, byte[] msg, byte[] dst, int lenInBytes)
    {
        int bInBytes = digest.getDigestSize();
        int ell = (lenInBytes + bInBytes - 1) / bInBytes;
        ByteArrayOutputStream uniform = new ByteArrayOutputStream();

        digest.reset();
        digest.update(new byte[digest.getByteLength()], 0, digest.getByteLength());
        digest.update(msg, 0, msg.length);
        digest.update((byte)(lenInBytes >>> 8));
        digest.update((byte)lenInBytes);
        digest.update((byte)0);
        updateDstPrime(digest, dst);
        byte[] b0 = doFinal(digest);

        byte[] bi = new byte[bInBytes];
        for (int i = 1; i <= ell; i++)
        {
            for (int j = 0; j != bInBytes; j++)
            {
                digest.update((byte)(b0[j] ^ bi[j]));
            }
            digest.update((byte)i);
            updateDstPrime(digest, dst);
            bi = doFinal(digest);
            uniform.write(bi, 0, bi.length);
        }

        return Arrays.copyOfRange(uniform.toByteArray(), 0, lenInBytes);
    }

    private static void updateDstPrime(Digest digest, byte[] dst)
    {
        digest.update(dst, 0, dst.length);
        digest.update((byte)dst.length);
    }

    private static byte[] doFinal(Digest digest)
    {
        byte[] out = new byte[digest.getDigestSize()];

        digest.doFinal(out, 0);

        return out;
    }
}
