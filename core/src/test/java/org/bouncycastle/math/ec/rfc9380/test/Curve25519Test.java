package org.bouncycastle.math.ec.rfc9380.test;

import junit.framework.TestCase;
import org.bouncycastle.math.ec.rfc7748.X25519;
import org.bouncycastle.math.ec.rfc9380.Curve25519;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Strings;
import org.bouncycastle.util.encoders.Hex;

public class Curve25519Test
    extends TestCase
{
    // RFC 9380 J.4.1
    public void testHashToCurveVectors()
    {
        String dst = "QUUX-V01-CS02-with-curve25519_XMD:SHA-512_ELL2_RO_";

        checkToCurveVector(true, dst, "",
            "2de3780abb67e861289f5749d16d3e217ffa722192d16bbd9d1bfb9d112b98c0");
        checkToCurveVector(true, dst, "abc",
            "2b4419f1f2d48f5872de692b0aca72cc7b0a60915dd70bde432e826b6abc526d");
        checkToCurveVector(true, dst, "abcdef0123456789",
            "68ca1ea5a6acf4e9956daa101709b1eee6c1bb0df1de3b90d4602382a104c036");
        checkToCurveVector(true, dst, "q128_" + repeat('q', 128),
            "096e9c8bae6c06b554c1ee69383bb0e82267e064236b3a30608d4ed20b73ac5a");
        checkToCurveVector(true, dst, "a512_" + repeat('a', 512),
            "1bc61845a138e912f047b5e70ba9606ba2a447a4dade024c8ef3dd42b7bbc5fe");
    }

    // RFC 9380 J.4.2
    public void testEncodeToCurveVectors()
    {
        String dst = "QUUX-V01-CS02-with-curve25519_XMD:SHA-512_ELL2_NU_";

        checkToCurveVector(false, dst, "",
            "1bb913f0c9daefa0b3375378ffa534bda5526c97391952a7789eb976edfe4d08");
        checkToCurveVector(false, dst, "abc",
            "7c22950b7d900fa866334262fcaea47a441a578df43b894b4625c9b450f9a026");
        checkToCurveVector(false, dst, "abcdef0123456789",
            "31ad08a8b0deeb2a4d8b0206ca25f567ab4e042746f792f4b7973f3ae2096c52");
        checkToCurveVector(false, dst, "q128_" + repeat('q', 128),
            "027877759d155b1997d0d84683a313eb78bdb493271d935b622900459d52ceaa");
        checkToCurveVector(false, dst, "a512_" + repeat('a', 512),
            "5fd892c0958d1a75f54c3182a18d286efab784e774d1e017ba2fb252998b5dc1");
    }

    /*
     * RFC 9380 has no vectors for these suites with a DST longer than 255 bytes (which is replaced by its hash). The
     * expected values are from an independent implementation that reproduces the RFC 9380 vectors above.
     */
    public void testToCurveLongDst()
    {
        byte[] m = Strings.toByteArray("abc");

        checkToCurve(true, createToCurveDst(255), m,
            Hex.decodeStrict("53877f11a123d4c22340348bda286178f9187646080b309a77a8f67bee26e707"));
        checkToCurve(false, createToCurveDst(255), m,
            Hex.decodeStrict("f44247965d74da74c772871c9e248fb6e2b4e5cf3089a512ce849ef6106de762"));
        checkToCurve(true, createToCurveDst(256), m,
            Hex.decodeStrict("c209d4f9a97c70751ad8d9c3eb682d5f2cb8cbd50f24dce9ead2ff6265b44204"));
        checkToCurve(false, createToCurveDst(256), m,
            Hex.decodeStrict("d7d501dca79694f380b9ae2f1babc6ea89c97249d8c40baff082cf5781993938"));
        checkToCurve(true, createToCurveDst(300), m,
            Hex.decodeStrict("f58f43c126a2da1435b212c4e77954b5d37992d9338da3e23889a8524e2c1c28"));
        checkToCurve(false, createToCurveDst(300), m,
            Hex.decodeStrict("2b0f79447581b4f51df3e1ef37668a5fa8edb5cb9274c36feb28f10d67d11c2b"));
    }

    public void testToCurveArguments()
    {
        byte[] dst = Strings.toByteArray("QUUX-V01-CS02-with-curve25519_XMD:SHA-512_ELL2_RO_");
        byte[] m = new byte[3];
        byte[] p = new byte[X25519.POINT_SIZE];

        for (int i = 0; i < 2; ++i)
        {
            boolean hashToCurve = i == 0;

            checkToCurveFails(hashToCurve, null, m, 0, m.length, p, 0, NullPointerException.class);
            checkToCurveFails(hashToCurve, dst, null, 0, 0, p, 0, NullPointerException.class);
            checkToCurveFails(hashToCurve, new byte[0], m, 0, m.length, p, 0, IllegalArgumentException.class);
            checkToCurveFails(hashToCurve, dst, m, 1, m.length, p, 0, IndexOutOfBoundsException.class);
            checkToCurveFails(hashToCurve, dst, m, 0, m.length, p, 1, IndexOutOfBoundsException.class);
        }
    }

    private static byte[] createToCurveDst(int length)
    {
        byte[] dst = new byte[length];
        for (int i = 0; i < length; ++i)
        {
            dst[i] = (byte)(i * 7 + 1);
        }
        return dst;
    }

    private static void checkToCurve(boolean hashToCurve, byte[] dst, byte[] m, byte[] expected)
    {
        String text = (hashToCurve ? "hashToCurve" : "encodeToCurve") + " (message length " + m.length + ")";

        byte[] mBuf = new byte[1 + m.length + 1];
        System.arraycopy(m, 0, mBuf, 1, m.length);

        byte[] pBuf = new byte[1 + X25519.POINT_SIZE + 1];
        if (hashToCurve)
        {
            Curve25519.hashToCurveX25519(dst, mBuf, 1, m.length, pBuf, 1);
        }
        else
        {
            Curve25519.encodeToCurveX25519(dst, mBuf, 1, m.length, pBuf, 1);
        }

        assertTrue(text, Arrays.areEqual(expected, 0, expected.length, pBuf, 1, 1 + X25519.POINT_SIZE));
        assertEquals(text, 0, pBuf[0]);
        assertEquals(text, 0, pBuf[1 + X25519.POINT_SIZE]);
    }

    private static void checkToCurveFails(boolean hashToCurve, byte[] dst, byte[] m, int mOff, int mLen, byte[] p,
        int pOff, Class expected)
    {
        try
        {
            if (hashToCurve)
            {
                Curve25519.hashToCurveX25519(dst, m, mOff, mLen, p, pOff);
            }
            else
            {
                Curve25519.encodeToCurveX25519(dst, m, mOff, mLen, p, pOff);
            }
            fail("expected " + expected.getName());
        }
        catch (RuntimeException e)
        {
            assertTrue(e.getClass().getName(), expected.isInstance(e));
        }
    }

    private static void checkToCurveVector(boolean hashToCurve, String dst, String msg, String sPx)
    {
        // The RFC 7748 encoding of the u-coordinate (given as big-endian hex)
        byte[] expected = Arrays.reverse(Hex.decodeStrict(sPx));

        checkToCurve(hashToCurve, Strings.toByteArray(dst), Strings.toByteArray(msg), expected);
    }

    private static String repeat(char c, int count)
    {
        char[] cs = new char[count];
        java.util.Arrays.fill(cs, c);
        return new String(cs);
    }
}
