package org.bouncycastle.math.ec.rfc9380.test;

import junit.framework.TestCase;
import org.bouncycastle.math.ec.rfc7748.X448;
import org.bouncycastle.math.ec.rfc9380.Curve448;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Strings;
import org.bouncycastle.util.encoders.Hex;

public class Curve448Test
    extends TestCase
{
    // RFC 9380 J.6.1
    public void testHashToCurveVectors()
    {
        String dst = "QUUX-V01-CS02-with-curve448_XOF:SHAKE256_ELL2_RO_";

        checkToCurveVector(true, dst, "",
            "5ea5ff623d27c75e73717514134e73e419f831a875ca9e82915fdfc7"
            + "069d0a9f8b532cfb32b1d8dd04ddeedbe3fa1d0d681c01e825d6a9ea");
        checkToCurveVector(true, dst, "abc",
            "9b2f7ce34878d7cebf34c582db14958308ea09366d1ec71f646411d3"
            + "de0ae564d082b06f40cd30dfc08d9fb7cb21df390cf207806ad9d0e4");
        checkToCurveVector(true, dst, "abcdef0123456789",
            "f54ecd14b85a50eeeee0618452df3a75be7bfba11da5118774ae4ea5"
            + "5ac204e153f77285d780c4acee6c96abe3577a0c0b00be6e790cf194");
        checkToCurveVector(true, dst, "q128_" + repeat('q', 128),
            "5bd67c4f88adf6beb10f7e0d0054659776a55c97b809ec8b3101729e"
            + "104fd0f684e103792f267fd87cc4afc25a073956ef4f268fb02824d5");
        checkToCurveVector(true, dst, "a512_" + repeat('a', 512),
            "ea441c10b3636ecedd5c0dfcae96384cc40de8390a0ab648765b4508"
            + "da12c586d55dc981275776507ebca0e4d1bcaa302bb69dcfa31b3451");
    }

    // RFC 9380 J.6.2
    public void testEncodeToCurveVectors()
    {
        String dst = "QUUX-V01-CS02-with-curve448_XOF:SHAKE256_ELL2_NU_";

        checkToCurveVector(false, dst, "",
            "b65e8dbb279fd656f926f68d463b13ca7a982b32f5da9c7cc58afcf6"
            + "199e4729863fb75ca9ae3c95c6887d95a5102637a1c5c40ff0aafadc");
        checkToCurveVector(false, dst, "abc",
            "51aceca4fa95854bbaba58d8a5e17a86c07acadef32e1188cafda262"
            + "32131800002cc2f27c7aec454e5e0c615bddffb7df6a5f7f0f14793f");
        checkToCurveVector(false, dst, "abcdef0123456789",
            "c6d65987f146b8d0cb5d2c44e1872ac3af1f458f6a8bd8c232ffe8b9"
            + "d09496229a5a27f350eb7d97305bcc4e0f38328718352e8e3129ed71");
        checkToCurveVector(false, dst, "q128_" + repeat('q', 128),
            "9b8d008863beb4a02fb9e4efefd2eba867307fb1c7ce01746115d32e"
            + "1db551bb254e8e3e4532d5c74a83949a69a60519ecc9178083cbe943");
        checkToCurveVector(false, dst, "a512_" + repeat('a', 512),
            "8746dc34799112d1f20acda9d7f722c9abb29b1fb6b7e9e566983843"
            + "c20bd7c9bfad21b45c5166b808d2f5d44e188f1fdaf29cdee8a72e4c");
    }

    /*
     * RFC 9380 has no vectors for these suites with a DST longer than 255 bytes (which is replaced by its hash). The
     * expected values are from an independent implementation that reproduces the RFC 9380 vectors above.
     */
    public void testToCurveLongDst()
    {
        byte[] m = Strings.toByteArray("abc");

        checkToCurve(true, createToCurveDst(255), m,
            Hex.decodeStrict("2fa982a5d0e3fa3236e75c58769fa655a41ebcfdc8ea9f10bc0e704c"
                + "e4083b491020045b181393480245a1d17464f5988ebc80b0cceacb31"));
        checkToCurve(false, createToCurveDst(255), m,
            Hex.decodeStrict("a92575819a7cad77dc952e85191695e2050cfef339fb8077f4864e82"
                + "488b7f62a2191688c171e8841f556c08cf32693fe11ce0f36dedc43c"));
        checkToCurve(true, createToCurveDst(256), m,
            Hex.decodeStrict("25525c4420ada55254150dc6a4685b30916ef0377a590c425375feba"
                + "346efcda4e506f8da9445840055ec6b81f0f7ba6e086c561ad24a544"));
        checkToCurve(false, createToCurveDst(256), m,
            Hex.decodeStrict("6c3a6c93adcc016ca86115d7c5a631aaa8a3bc30eed582a7f149c6f2"
                + "8e6c80c01e4a479c1c045e417291abd89f53657cf9586c8ca1115b33"));
        checkToCurve(true, createToCurveDst(300), m,
            Hex.decodeStrict("294c22e32d1b452cf0735f7a0aad62357115729e52284a2871b79d93"
                + "934e58ecd0606f573a69285b95e7889e8f05a999d8e7b22fe71519de"));
        checkToCurve(false, createToCurveDst(300), m,
            Hex.decodeStrict("e981a8814bbd6e1c4609753a6427073ebe163931fced10e8ae68b547"
                + "10583afedd0fe4da254eb72433886dbb88ddd1957bafa04347fa70ea"));
    }

    public void testToCurveArguments()
    {
        byte[] dst = Strings.toByteArray("QUUX-V01-CS02-with-curve448_XOF:SHAKE256_ELL2_RO_");
        byte[] m = new byte[3];
        byte[] p = new byte[X448.POINT_SIZE];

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

        byte[] pBuf = new byte[1 + X448.POINT_SIZE + 1];
        if (hashToCurve)
        {
            Curve448.hashToCurveX448(dst, mBuf, 1, m.length, pBuf, 1);
        }
        else
        {
            Curve448.encodeToCurveX448(dst, mBuf, 1, m.length, pBuf, 1);
        }

        assertTrue(text, Arrays.areEqual(expected, 0, expected.length, pBuf, 1, 1 + X448.POINT_SIZE));
        assertEquals(text, 0, pBuf[0]);
        assertEquals(text, 0, pBuf[1 + X448.POINT_SIZE]);
    }

    private static void checkToCurveFails(boolean hashToCurve, byte[] dst, byte[] m, int mOff, int mLen, byte[] p,
        int pOff, Class expected)
    {
        try
        {
            if (hashToCurve)
            {
                Curve448.hashToCurveX448(dst, m, mOff, mLen, p, pOff);
            }
            else
            {
                Curve448.encodeToCurveX448(dst, m, mOff, mLen, p, pOff);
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
