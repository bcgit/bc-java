package org.bouncycastle.math.ec.rfc9380.test;

import junit.framework.TestCase;
import org.bouncycastle.math.ec.rfc8032.Ed448;
import org.bouncycastle.math.ec.rfc9380.Edwards448;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Strings;
import org.bouncycastle.util.encoders.Hex;

public class Edwards448Test
    extends TestCase
{
    // RFC 9380 J.7.1
    public void testHashToCurveVectors()
    {
        String dst = "QUUX-V01-CS02-with-edwards448_XOF:SHAKE256_ELL2_RO_";

        checkToCurveVector(true, dst, "",
            "73036d4a88949c032f01507005c133884e2f0d81f9a950826245dda9"
            + "e844fc78186c39daaa7147ead3e462cff60e9c6340b58134480b4d17",
            "94c1d61b43728e5d784ef4fcb1f38e1075f3aef5e99866911de5a234"
            + "f1aafdc26b554344742e6ba0420b71b298671bbeb2b7736618634610");
        checkToCurveVector(true, dst, "abc",
            "4e0158acacffa545adb818a6ed8e0b870e6abc24dfc1dc45cf9a052e"
            + "98469275d9ff0c168d6a5ac7ec05b742412ee090581f12aa398f9f8c",
            "894d3fa437b2d2e28cdc3bfaade035430f350ec5239b6b406b5501da"
            + "6f6d6210ff26719cad83b63e97ab26a12df6dec851d6bf38e294af9a");
        checkToCurveVector(true, dst, "abcdef0123456789",
            "2c25b4503fadc94b27391933b557abdecc601c13ed51c5de68389484"
            + "f93dbd6c22e5f962d9babf7a39f39f994312f8ca23344847e1fbf176",
            "d5e6f5350f430e53a110f5ac7fcc82a96cb865aeca982029522d3260"
            + "1e41c042a9dfbdfbefa2b0bdcdc3bc58cca8a7cd546803083d3a8548");
        checkToCurveVector(true, dst, "q128_" + repeat('q', 128),
            "a1861a9464ae31249a0e60bf38791f3663049a3f5378998499a83292"
            + "e159a2fecff838eb9bc6939e5c6ae76eb074ad4aae39b55b72ca0b9a",
            "580a2798c5b904f8adfec5bd29fb49b4633cd9f8c2935eb4a0f12e5d"
            + "fa0285680880296bb729c6405337525fb5ed3dff930c137314f60401");
        checkToCurveVector(true, dst, "a512_" + repeat('a', 512),
            "987c5ac19dd4b47835466a50b2d9feba7c8491b8885a04edf577e15a"
            + "9f2c98b203ec2cd3e5390b3d20bba0fa6fc3eecefb5029a317234401",
            "5e273fcfff6b007bb6771e90509275a71ff1480c459ded26fc7b1066"
            + "4db0a68aaa98bc7ecb07e49cf05b80ae5ac653fbdd14276bbd35ccbc");
    }

    // RFC 9380 J.7.2
    public void testEncodeToCurveVectors()
    {
        String dst = "QUUX-V01-CS02-with-edwards448_XOF:SHAKE256_ELL2_NU_";

        checkToCurveVector(false, dst, "",
            "eb5a1fc376fd73230af2de0f3374087cc7f279f0460114cf0a6c12d6"
            + "d044c16de34ec2350c34b26bf110377655ab77936869d085406af71e",
            "df5dcea6d42e8f494b279a500d09e895d26ac703d75ca6d118e8ca58"
            + "bf6f608a2a383f292fce1563ff995dce75aede1fdc8e7c0c737ae9ad");
        checkToCurveVector(false, dst, "abc",
            "4623a64bceaba3202df76cd8b6e3daf70164f3fcbda6d6e340f7fab5"
            + "cdf89140d955f722524f5fe4d968fef6ba2853ff4ea086c2f67d8110",
            "abaac321a169761a8802ab5b5d10061fec1a83c670ac6bc959547003"
            + "17ee5f82870120e0e2c5a21b12a0c7ad17ebd343363604c4bcecafd1");
        checkToCurveVector(false, dst, "abcdef0123456789",
            "e9eb562e76db093baa43a31b7edd04ec4aadcef3389a7b9c58a19cf8"
            + "7f8ae3d154e134b6b3ed45847a741e33df51903da681629a4b8bcc2e",
            "0cf6606927ad7eb15dbc193993bc7e4dda744b311a8ec4274c8f738f"
            + "74f605934582474c79260f60280fe35bd37d4347e59184cbfa12cbc4");
        checkToCurveVector(false, dst, "q128_" + repeat('q', 128),
            "122a3234d34b26c69749f23356452bf9501efa2d94859d5ef741fef0"
            + "24156d9d191a03a2ad24c38186f93e02d05572575968b083d8a39738",
            "ddf55e74eb4414c2c1fa4aa6bc37c4ab470a3fed6bb5af1e43570309"
            + "b162fb61879bb15f9ea49c712efd42d0a71666430f9f0d4a20505050");
        checkToCurveVector(false, dst, "a512_" + repeat('a', 512),
            "221704949b1ce1ab8dd174dc9b8c56fcffa27179569ce9219c0c2fe1"
            + "83d3d23343a4c42a0e2e9d6b9d0feb1df3883ec489b6671d1fa64089",
            "ebdecfdc87142d1a919034bf22ecfad934c9a85effff14b594ae2c00"
            + "943ca62a39d6ee3be9df0bb504ce8a9e1669bc6959c42ad6a1d3b686");
    }

    /*
     * RFC 9380 has no vectors for these suites with a DST longer than 255 bytes (which is replaced by its hash). The
     * expected values are from an independent implementation that reproduces the RFC 9380 vectors above.
     */
    public void testToCurveLongDst()
    {
        byte[] m = Strings.toByteArray("abc");

        checkToCurve(true, createToCurveDst(255), m,
            Hex.decodeStrict("7aafcfc7dd417a2d08557702e500f30ca7c32aa9c2190435fd1775bc"
                + "e904eb6e8dfd23f11dfef5b821e81f4d4953d31dc4f3b4279bbc2f1c"
                + "00"));
        checkToCurve(false, createToCurveDst(255), m,
            Hex.decodeStrict("9d36871433b8e1e28f2d7e58a8a605ef2064fe89060dfdd02c684a14"
                + "8c24e1c01610d343c00e857f2fa2779133fe2b030acaa019a3279b92"
                + "00"));
        checkToCurve(true, createToCurveDst(256), m,
            Hex.decodeStrict("cd1310c4800ec88a4337e79d2c60ec12f5a9011b22c26913c2217c34"
                + "cf32158bc619e12787faf5e460f89c55b1b034972b79dda05f63c723"
                + "80"));
        checkToCurve(false, createToCurveDst(256), m,
            Hex.decodeStrict("093f3883b96407ada70e73f13b47de61b821cf29b32c376ce961a15a"
                + "672190538d93f21fa07285c822cbabade4bdd4e8fbc6d1e1a5040d5d"
                + "80"));
        checkToCurve(true, createToCurveDst(300), m,
            Hex.decodeStrict("34ee9e5cd4246b058cbfede3fb3af0279921c96d760c63fb43e97dc8"
                + "72aaf8da6666036dd9203b5b9baea5cc240da15146f543053b8b277b"
                + "80"));
        checkToCurve(false, createToCurveDst(300), m,
            Hex.decodeStrict("366648dedf706a19a0a684411d90cae2a77ccbc799572a87b82f9033"
                + "d654e3afa518be83ac5bc6f5e47746638b97cbb156c75c74b960bae1"
                + "00"));
    }

    public void testToCurveArguments()
    {
        byte[] dst = Strings.toByteArray("QUUX-V01-CS02-with-edwards448_XOF:SHAKE256_ELL2_RO_");
        byte[] m = new byte[3];
        byte[] p = new byte[Edwards448.POINT_SIZE];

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

        byte[] pBuf = new byte[1 + Edwards448.POINT_SIZE + 1];
        if (hashToCurve)
        {
            Edwards448.hashToCurve(dst, mBuf, 1, m.length, pBuf, 1);
        }
        else
        {
            Edwards448.encodeToCurve(dst, mBuf, 1, m.length, pBuf, 1);
        }

        assertTrue(text, Arrays.areEqual(expected, 0, expected.length, pBuf, 1, 1 + Edwards448.POINT_SIZE));
        assertEquals(text, 0, pBuf[0]);
        assertEquals(text, 0, pBuf[1 + Edwards448.POINT_SIZE]);
        assertTrue(text, Ed448.validatePublicKeyFull(pBuf, 1));
    }

    private static void checkToCurveFails(boolean hashToCurve, byte[] dst, byte[] m, int mOff, int mLen, byte[] p,
        int pOff, Class expected)
    {
        try
        {
            if (hashToCurve)
            {
                Edwards448.hashToCurve(dst, m, mOff, mLen, p, pOff);
            }
            else
            {
                Edwards448.encodeToCurve(dst, m, mOff, mLen, p, pOff);
            }
            fail("expected " + expected.getName());
        }
        catch (RuntimeException e)
        {
            assertTrue(e.getClass().getName(), expected.isInstance(e));
        }
    }

    private static void checkToCurveVector(boolean hashToCurve, String dst, String msg, String sPx, String sPy)
    {
        // The RFC 8032 encoding of the point (given by its coordinates as big-endian hex)
        byte[] expected = new byte[Edwards448.POINT_SIZE];
        byte[] py = Arrays.reverse(Hex.decodeStrict(sPy));
        System.arraycopy(py, 0, expected, 0, py.length);
        expected[expected.length - 1] = (byte)((Hex.decodeStrict(sPx)[55] & 1) << 7);

        checkToCurve(hashToCurve, Strings.toByteArray(dst), Strings.toByteArray(msg), expected);
    }

    private static String repeat(char c, int count)
    {
        char[] cs = new char[count];
        java.util.Arrays.fill(cs, c);
        return new String(cs);
    }
}
