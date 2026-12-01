package org.bouncycastle.crypto.test;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.AsconHash256;
import org.bouncycastle.crypto.digests.AsconXof128;
import org.bouncycastle.crypto.digests.ISAPDigest;
import org.bouncycastle.crypto.digests.PhotonBeetleDigest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA3Digest;
import org.bouncycastle.crypto.digests.XoodyakDigest;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.test.SimpleTest;

/**
 * HMac block length B: the explicit-block-length constructor, and the rejection of a B shorter than the digest
 * output (RFC 2104 assumes L &lt;= B). HMac(Digest) takes B from getByteLength(), which for the small-rate sponge
 * digests is shorter than their output.
 */
public class HMacBlockLengthTest
    extends SimpleTest
{
    public String getName()
    {
        return "HMacBlockLength";
    }

    public void performTest()
        throws Exception
    {
        explicitDefaultMatches(new SHA256Digest(), 64);
        explicitDefaultMatches(new SHA3Digest(256), 136);

        rejected(new AsconHash256());
        rejected(new AsconXof128());
        rejected(new ISAPDigest());
        rejected(new PhotonBeetleDigest());
        rejected(new XoodyakDigest());

        rejected(new SHA256Digest(), 31);
        rejected(new AsconHash256(), 8);

        // B = 32 for Ascon-Hash256 is the choice of the libcose implementation of draft-ochkas-cose-ascon.
        explicitMatchesReference(new AsconHash256(), 32);
        explicitMatchesReference(new PhotonBeetleDigest(), 32);
        explicitMatchesReference(new SHA256Digest(), 32);
        explicitMatchesReference(new SHA256Digest(), 64);
    }

    private void explicitDefaultMatches(Digest digest, int blockLength)
    {
        int[] keyLengths = { 0, 16, blockLength, blockLength + 1 };
        for (int i = 0; i != keyLengths.length; i++)
        {
            byte[] key = pattern(keyLengths[i], 1);
            byte[] msg = pattern(100, 2);

            byte[] a = mac(new HMac(cloneDigest(digest)), key, msg);
            byte[] b = mac(new HMac(cloneDigest(digest), blockLength), key, msg);

            isTrue(digest.getAlgorithmName() + " explicit B=" + blockLength + " differs, key " + keyLengths[i],
                Arrays.areEqual(a, b));
        }
    }

    private void explicitMatchesReference(Digest digest, int blockLength)
    {
        int[] keyLengths = { 0, 16, blockLength, blockLength + 1, 3 * blockLength };
        int[] msgLengths = { 0, 1, 7, 8, 33, 200 };
        for (int i = 0; i != keyLengths.length; i++)
        {
            byte[] key = pattern(keyLengths[i], 3);

            HMac hMac = new HMac(cloneDigest(digest), blockLength);
            hMac.init(new KeyParameter(key));

            for (int j = 0; j != msgLengths.length; j++)
            {
                byte[] msg = pattern(msgLengths[j], 4);

                // reuse after doFinal, so the saved ipad/opad states are exercised too
                byte[] tag = new byte[hMac.getMacSize()];
                hMac.update(msg, 0, msg.length);
                hMac.doFinal(tag, 0);

                byte[] expected = reference(cloneDigest(digest), blockLength, key, msg);

                isTrue(digest.getAlgorithmName() + " B=" + blockLength + " key " + keyLengths[i] + " msg "
                    + msgLengths[j], Arrays.areEqual(expected, tag));
            }
        }
    }

    private void rejected(Digest digest)
    {
        try
        {
            new HMac(digest);
            fail(digest.getAlgorithmName() + " accepted with its own block length");
        }
        catch (IllegalArgumentException e)
        {
            // expected
        }
    }

    private void rejected(Digest digest, int blockLength)
    {
        try
        {
            new HMac(digest, blockLength);
            fail(digest.getAlgorithmName() + " accepted with block length " + blockLength);
        }
        catch (IllegalArgumentException e)
        {
            isTrue(e.getMessage(), e.getMessage().startsWith("block length " + blockLength + " is less than"));
        }
    }

    /**
     * RFC 2104 written out directly: H((K' ^ opad) || H((K' ^ ipad) || text)), K' the key (hashed if longer than B)
     * zero-padded to B bytes.
     */
    private static byte[] reference(Digest digest, int blockLength, byte[] key, byte[] msg)
    {
        byte[] k = new byte[blockLength];
        if (key.length > blockLength)
        {
            digest.update(key, 0, key.length);
            digest.doFinal(k, 0);
        }
        else
        {
            System.arraycopy(key, 0, k, 0, key.length);
        }

        byte[] inner = new byte[digest.getDigestSize()];
        for (int i = 0; i != blockLength; i++)
        {
            digest.update((byte)(k[i] ^ 0x36));
        }
        digest.update(msg, 0, msg.length);
        digest.doFinal(inner, 0);

        byte[] outer = new byte[digest.getDigestSize()];
        for (int i = 0; i != blockLength; i++)
        {
            digest.update((byte)(k[i] ^ 0x5c));
        }
        digest.update(inner, 0, inner.length);
        digest.doFinal(outer, 0);

        return outer;
    }

    private static byte[] mac(HMac hMac, byte[] key, byte[] msg)
    {
        hMac.init(new KeyParameter(key));
        hMac.update(msg, 0, msg.length);
        byte[] out = new byte[hMac.getMacSize()];
        hMac.doFinal(out, 0);
        return out;
    }

    private static Digest cloneDigest(Digest digest)
    {
        if (digest instanceof AsconHash256)
        {
            return new AsconHash256();
        }
        if (digest instanceof PhotonBeetleDigest)
        {
            return new PhotonBeetleDigest();
        }
        if (digest instanceof SHA3Digest)
        {
            return new SHA3Digest(digest.getDigestSize() * 8);
        }
        return new SHA256Digest();
    }

    private static byte[] pattern(int len, int seed)
    {
        byte[] b = new byte[len];
        for (int i = 0; i != len; i++)
        {
            b[i] = (byte)(i * 7 + seed);
        }
        return b;
    }

    public static void main(String[] args)
    {
        runTest(new HMacBlockLengthTest());
    }
}
