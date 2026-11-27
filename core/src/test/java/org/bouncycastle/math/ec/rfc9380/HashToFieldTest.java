package org.bouncycastle.math.ec.rfc9380;

import junit.framework.TestCase;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Strings;
import org.bouncycastle.util.encoders.Hex;

/**
 * In the package of {@link HashToField} itself, since that class is package-private.
 */
public class HashToFieldTest
    extends TestCase
{
    // RFC 9380 J.4.1 and J.5.1 (u[0], u[1]), J.4.2 and J.5.2 (u[0])
    public void testForCurve25519Vectors()
    {
        checkForCurve25519("QUUX-V01-CS02-with-curve25519_XMD:SHA-512_ELL2_RO_", "", new String[]{
            "005fe8a7b8fef0a16c105e6cadf5a6740b3365e18692a9c05bfbb4d97f645a6a",
            "1347edbec6a2b5d8c02e058819819bee177077c9d10a4ce165aab0fd0252261a" });
        checkForCurve25519("QUUX-V01-CS02-with-curve25519_XMD:SHA-512_ELL2_RO_", "abc", new String[]{
            "49bed021c7a3748f09fa8cdfcac044089f7829d3531066ac9e74e0994e05bc7d",
            "5c36525b663e63389d886105cee7ed712325d5a97e60e140aba7e2ce5ae851b6" });

        checkForCurve25519("QUUX-V01-CS02-with-curve25519_XMD:SHA-512_ELL2_NU_", "", new String[]{
            "608d892b641f0328523802a6603427c26e55e6f27e71a91a478148d45b5093cd" });
        checkForCurve25519("QUUX-V01-CS02-with-curve25519_XMD:SHA-512_ELL2_NU_", "abc", new String[]{
            "46f5b22494bfeaa7f232cc8d054be68561af50230234d7d1d63d1d9abeca8da5" });

        checkForCurve25519("QUUX-V01-CS02-with-edwards25519_XMD:SHA-512_ELL2_RO_", "", new String[]{
            "03fef4813c8cb5f98c6eef88fae174e6e7d5380de2b007799ac7ee712d203f3a",
            "780bdddd137290c8f589dc687795aafae35f6b674668d92bf92ae793e6a60c75" });
        checkForCurve25519("QUUX-V01-CS02-with-edwards25519_XMD:SHA-512_ELL2_RO_", "abc", new String[]{
            "5081955c4141e4e7d02ec0e36becffaa1934df4d7a270f70679c78f9bd57c227",
            "005bdc17a9b378b6272573a31b04361f21c371b256252ae5463119aa0b925b76" });

        checkForCurve25519("QUUX-V01-CS02-with-edwards25519_XMD:SHA-512_ELL2_NU_", "", new String[]{
            "7f3e7fb9428103ad7f52db32f9df32505d7b427d894c5093f7a0f0374a30641d" });
        checkForCurve25519("QUUX-V01-CS02-with-edwards25519_XMD:SHA-512_ELL2_NU_", "abc", new String[]{
            "09cfa30ad79bd59456594a0f5d3a76f6b71c6787b04de98be5cd201a556e253b" });
    }

    // Reduction of 48-byte (big-endian) values that no known message hashes to
    public void testReduce25519()
    {
        String zero = repeat('0', 96);
        checkReduce25519(zero, 0, repeat('0', 64));

        String two = repeat('0', 94) + "02";
        checkReduce25519(two, 0, repeat('0', 62) + "02");

        // p, and a larger multiple of it
        String p = repeat('0', 32) + "7f" + repeat('f', 60) + "ed";
        checkReduce25519(p, 0, repeat('0', 64));

        String kp = repeat('f', 62) + "da" + repeat('0', 32);
        checkReduce25519(kp, 0, repeat('0', 64));

        // 2^256 + 2^255 + 5 == 38 + 19 + 5
        checkReduce25519(repeat('0', 31) + "18" + repeat('0', 61) + "05", 0, repeat('0', 62) + "3e");

        // 2^384 - 1 == 19 * 2^129 - 1
        String max = repeat('f', 96);
        String maxResult = repeat('0', 30) + "25" + repeat('f', 32);
        checkReduce25519(max, 0, maxResult);

        // The second element of two
        checkReduce25519(two + max, 1, maxResult);
        checkReduce25519(max + two, 1, repeat('0', 62) + "02");
    }

    private static String decodeFieldElement(byte[] fes, int index)
    {
        // From the little-endian encoding to big-endian hex
        return Hex.toHexString(Arrays.reverse(Arrays.copyOfRange(fes, index * 32, (index + 1) * 32)));
    }

    private static void checkReduce25519(String sUniformBytes, int index, String sFe)
    {
        byte[] uniformBytes = Hex.decodeStrict(sUniformBytes);
        int count = uniformBytes.length / 48;

        byte[] fes = HashToField.reduce25519(uniformBytes, count);
        assertEquals(count * 32, fes.length);
        assertEquals(sFe, decodeFieldElement(fes, index));
    }

    private static void checkForCurve25519(String dst, String msg, String[] sFes)
    {
        byte[] dstBytes = Strings.toByteArray(dst);
        byte[] m = Strings.toByteArray(msg);

        byte[] fes = HashToField.forCurve25519(dstBytes, m, 0, m.length, sFes.length);

        assertEquals(sFes.length * 32, fes.length);
        for (int i = 0; i < sFes.length; ++i)
        {
            assertEquals("u[" + i + "]", sFes[i], decodeFieldElement(fes, i));
        }
    }

    private static String repeat(char c, int count)
    {
        char[] cs = new char[count];
        java.util.Arrays.fill(cs, c);
        return new String(cs);
    }
}
