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

    // RFC 9380 J.6.1 and J.7.1 (u[0], u[1]), J.6.2 and J.7.2 (u[0])
    public void testForCurve448Vectors()
    {
        checkForCurve448("QUUX-V01-CS02-with-curve448_XOF:SHAKE256_ELL2_RO_", "", new String[]{
            "c704c7b3d3b36614cf3eedd0324fe6fe7d1402c50efd16cff89ff63f"
            + "50938506280d3843478c08e24f7842f4e3ef45f6e3c4897f9d976148",
            "c25427dc97fff7a5ad0a78654e2c6c27b1c1127b5b53c7950cd1fd6e"
            + "dd2703646b25f341e73deedfebf022d1d3cecd02b93b4d585ead3ed7" });
        checkForCurve448("QUUX-V01-CS02-with-curve448_XOF:SHAKE256_ELL2_RO_", "abc", new String[]{
            "2dd95593dfee26fe0d218d3d9a0a23d9e1a262fd1d0b602483d08415"
            + "213e75e2db3c69b0a5bc89e71bcefc8c723d2b6a0cf263f02ad2aa70",
            "272e4c79a1290cc6d2bc4f4f9d31bf7fbe956ca303c04518f117d77c"
            + "0e9d850796fc3e1e2bcb9c75e8eaaded5e150333cae9931868047c9d" });

        checkForCurve448("QUUX-V01-CS02-with-curve448_XOF:SHAKE256_ELL2_NU_", "", new String[]{
            "242c70f74eac8184116c71630d284cf8a742fc463e710545847ff64d"
            + "8e9161cb9f599728a18a32dbd8b67c3bec5d64c9b1d2f2cde7b5888d" });
        checkForCurve448("QUUX-V01-CS02-with-curve448_XOF:SHAKE256_ELL2_NU_", "abc", new String[]{
            "ef6dcb75b696d325fb36d66b104700df1480c4c17ea9190d447eee1e"
            + "7e4c9b7f36bbfb8ba7ba7c4cb6b07fed16531c1ac7a26a3618b40b34" });

        checkForCurve448("QUUX-V01-CS02-with-edwards448_XOF:SHAKE256_ELL2_RO_", "", new String[]{
            "0847c5ebf957d3370b1f98fde499fb3e659996d9fc9b5707176ade78"
            + "5ba72cd84b8a5597c12b1024be5f510fa5ba99642c4cec7f3f69d3e7",
            "f8cbd8a7ae8c8deed071f3ac4b93e7cfcb8f1eac1645d699fd6d3881"
            + "cb295a5d3006d9449ed7cad412a77a1fe61e84a9e41d59ef384d6f9a" });
        checkForCurve448("QUUX-V01-CS02-with-edwards448_XOF:SHAKE256_ELL2_RO_", "abc", new String[]{
            "04d975cd938ab49be3e81703d6a57cca84ed80d2ff6d4756d3f22947"
            + "fb5b70ab0231f0087cbfb4b7cae73b41b0c9396b356a4831d9a14322",
            "2547ca887ac3db7b5fad3a098aa476e90078afe1358af6c63d677d6e"
            + "dfd2100bc004e0f5db94dd2560fc5b308e223241d00488c9ca6b0ef2" });

        checkForCurve448("QUUX-V01-CS02-with-edwards448_XOF:SHAKE256_ELL2_NU_", "", new String[]{
            "1368aefc0416867ea2cfc515416bcbeecc9ec81c4ecbd52ccdb91e06"
            + "996b3f359bc930eef6743c7a2dd7adb785bc7093ed044efed95086d7" });
        checkForCurve448("QUUX-V01-CS02-with-edwards448_XOF:SHAKE256_ELL2_NU_", "abc", new String[]{
            "cda3b0ecfe054c4077007d7300969ec24f4c741300b630ec9188ebab"
            + "31a5ae0065612ee22d9f793733179ffc2e10c53ca5b539057aafdc2f" });
    }

    // Reduction of 84-byte (big-endian) values that no known message hashes to
    public void testReduce448()
    {
        String zero = repeat('0', 168);
        checkReduce448(zero, 0, repeat('0', 112));

        String two = repeat('0', 167) + "2";
        checkReduce448(two, 0, repeat('0', 111) + "2");

        // p, and a larger multiple of it (2^224 * p)
        String p = repeat('0', 56) + repeat('f', 55) + "e" + repeat('f', 56);
        checkReduce448(p, 0, repeat('0', 112));

        String kp = repeat('f', 55) + "e" + repeat('f', 56) + repeat('0', 56);
        checkReduce448(kp, 0, repeat('0', 112));

        // 2^448 + 5 == 2^224 + 6
        checkReduce448(repeat('0', 55) + "1" + repeat('0', 111) + "5", 0,
            repeat('0', 55) + "1" + repeat('0', 55) + "6");

        // 2^672 - 1
        String max = repeat('f', 168);
        String maxResult = "00000000000000000000000000000000000000000000000000000002"
            + "00000000000000000000000000000000000000000000000000000000";
        checkReduce448(max, 0, maxResult);

        // The second element of two
        checkReduce448(two + max, 1, maxResult);
        checkReduce448(max + two, 1, repeat('0', 111) + "2");
    }

    private static String decodeFieldElement(byte[] fes, int index, int size)
    {
        // From the little-endian encoding to big-endian hex
        return Hex.toHexString(Arrays.reverse(Arrays.copyOfRange(fes, index * size, (index + 1) * size)));
    }

    private static void checkReduce25519(String sUniformBytes, int index, String sFe)
    {
        byte[] uniformBytes = Hex.decodeStrict(sUniformBytes);
        int count = uniformBytes.length / 48;

        byte[] fes = HashToField.reduce25519(uniformBytes, count);
        assertEquals(count * 32, fes.length);
        assertEquals(sFe, decodeFieldElement(fes, index, 32));
    }

    private static void checkForCurve25519(String dst, String msg, String[] sFes)
    {
        byte[] dstBytes = Strings.toByteArray(dst);
        byte[] m = Strings.toByteArray(msg);

        byte[] fes = HashToField.forCurve25519(dstBytes, m, 0, m.length, sFes.length);

        assertEquals(sFes.length * 32, fes.length);
        for (int i = 0; i < sFes.length; ++i)
        {
            assertEquals("u[" + i + "]", sFes[i], decodeFieldElement(fes, i, 32));
        }
    }

    private static void checkReduce448(String sUniformBytes, int index, String sFe)
    {
        byte[] uniformBytes = Hex.decodeStrict(sUniformBytes);
        int count = uniformBytes.length / 84;

        byte[] fes = HashToField.reduce448(uniformBytes, count);
        assertEquals(count * 56, fes.length);
        assertEquals(sFe, decodeFieldElement(fes, index, 56));
    }

    private static void checkForCurve448(String dst, String msg, String[] sFes)
    {
        byte[] dstBytes = Strings.toByteArray(dst);
        byte[] m = Strings.toByteArray(msg);

        byte[] fes = HashToField.forCurve448(dstBytes, m, 0, m.length, sFes.length);

        assertEquals(sFes.length * 56, fes.length);
        for (int i = 0; i < sFes.length; ++i)
        {
            assertEquals("u[" + i + "]", sFes[i], decodeFieldElement(fes, i, 56));
        }
    }

    private static String repeat(char c, int count)
    {
        char[] cs = new char[count];
        java.util.Arrays.fill(cs, c);
        return new String(cs);
    }
}
