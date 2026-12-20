package org.bouncycastle.pqc.crypto.test;

import java.math.BigInteger;

import junit.framework.TestCase;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.OutputLengthException;
import org.bouncycastle.pqc.crypto.mike.MIKEAgreement;
import org.bouncycastle.pqc.crypto.mike.MIKEKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.mike.MIKEKeyPairGenerator;
import org.bouncycastle.pqc.crypto.mike.MIKEParameters;
import org.bouncycastle.pqc.crypto.mike.MIKEPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.mike.MIKEPublicKeyParameters;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.BigIntegers;
import org.bouncycastle.util.encoders.Hex;

public class MIKETest
    extends TestCase
{
    // tensor-MIKE/mike_py e410fa14, tests/test_data.json. Alice and Bob seed
    // AES-256 CTR_DRBG with 48 copies of 00 and 01 respectively.
    public void testKnownAnswers()
    {
        checkVector(MIKEParameters.mike_fast_1,
            "93618fe99a8f9420497b246f735b27a019078a9d3ca6b2a001aec0b900",
            "4ede652ebcb53e5e68ae9feb567c182b202513a02cbed83494fa835a0b758965df7f4f2fb4231b2099a2bc2787171e05"
                + "fa828f8d07190db56e3b694bfa1d90b5c8e98a1208be7739b15e8f6fb446bf26",
            "437288916b4987cf94111f1585c656989e09241f57a3fe50476ff1c107",
            "b0fe4bd0ddef813387052ef05068eeecef5494927f8af029bce218d1fe33c3de1267a16099f3241ca1959017af134d7e"
                + "feb1719d816e2c91b61ced0b9869a2f9e3ae10c16da2d669640fe82bec679826",
            "f4b449a6930cfd65977fa7eee799df363277828cdb55218f8f914791d9913a98");
        checkVector(MIKEParameters.mike_fast_3,
            "93618fe99a8f9420497b246f735b27a019078a9d3ca6b2a001aec0b9e07e680baf4443922a119178fb8101",
            "81958e9a6ff42ef47decfc6b3e9f8120055fd1aa7f8d96e4654ae74f7b3f3e5dfe16db412e50aa0c2c33f8d4ede05712"
                + "2633e9a67f544211bd3d541d0932dc74e790ec6a04e7606f18ea5ab8911b436597ad4aca82114f823270f643b0a46cb9"
                + "a596c891e16b344af8f5fa720edaeedcb067ad53496a4559a108",
            "437288916b4987cf94111f1585c656989e09241f57a3fe50476ff1c1670db30b14f5d2cd6769a22b55b702",
            "6f3ed103a83e08e90c7962fbb9ddabac88c3e588e9a65dbd6cb7ac4301acc3761411b89d9ffb19a7082edb112b5decfe"
                + "69a898d0168e6494f10691fe05bdfe257741dcfd56a4b0eacf55e6ed2c440495b4410eb2a89525730c24b1cec183f7cd"
                + "5841fc3f4e99ecf88adfea9622a121d9d1fe6ef3c96c307e1b07",
            "0cbf9e39c26ce216280f120c59fd5d76d3d757980a997a558765687d022efec3");
        checkVector(MIKEParameters.mike_fast_5,
            "93618fe99a8f9420497b246f735b27a019078a9d3ca6b2a001aec0b9e07e680baf4443922a119178fb8191d4c9d0a58f"
                + "8c4f42410a638a320f",
            "9b93e154cd938f9d81069de16d2de5a687aba0a687b00f61f0f905eab0ff99effe1712cf3d11ee67e593a08c279b2541"
                + "309606182890fff812b3c5d3c8ee3e527095d09dbe8274d05c8e726004448e0f1f599e9b91e6d1a2825b28dd9d7471fd"
                + "2672e48e1da81a0081ed44cf15455471d9451d37dedba511a0201d353a48ba94181518ef9351ac99e4589c0ad69c1fa3"
                + "ddc49468771e6220a35b729a79b47b12",
            "437288916b4987cf94111f1585c656989e09241f57a3fe50476ff1c1670db30b14f5d2cd6769a22b55b71227595782ab"
                + "0d6e7e6a3ae3fb1606",
            "9692f4dd6d575e058fac63f5af7a6275342bcb7996e09fd1670ddf8c63b79cbd47a32d7efa4602fe85e0812bc64f8381"
                + "6fae5fdc7ea849a51a1af234552fb972ecca98afb779301545f649ddfd909913e86a7eb33e9266a8195b781b170a1156"
                + "53f33a76b1d8026d740c63cb56c26814948cb0af82e31207fe4f27f07b02d5811f5fd13b31a42b625b314466daad090b"
                + "7a2af29ee303e34f1d8990cb02e79011",
            "e0d01b78840297be2211cf9cbe0960fb2d4aabaab34aa9530015da4a3320bd0b");
        checkVector(MIKEParameters.mike_conservative_1,
            "93618fe99a8f9420497b246f735b27a019078a9d3ca6b2a001aec0b9e07e680baf4443922a119178fb8191d4c9d005",
            "ed0a51f490ec6d9d48cd816bfda9451cb674082789f689f0b6a7ce72c3abcc66eed6a982218909de2b949ea82df22515"
                + "29ad88bf84c6c3b2e4d776c6b91441c74f7f6d4397745bd3be971d2337c0b01cca43e9fc370cb1ad92990f2c3e91d11c",
            "437288916b4987cf94111f1585c656989e09241f57a3fe50476ff1c1670db30b14f5d2cd6769a22b55b71227595702",
            "7f5bb6a3e1a7d46eadaec8bc8c0d746efcb6979a84518662c51f5e6e95dae3b5174b0b31c5df8bbddd12d26959c5b311"
                + "20e9ee607841fe034d92fd6b96e4cbe383b3bd0a841ff6cba5da085321e644dc9123f1c14f7f7badec5c81961270931a",
            "8946a2a7fc1fb34c29ca14147cedf54dbf74f41c3e25b613e01a3f56c51c9a43");
        checkVector(MIKEParameters.mike_conservative_3,
            "93618fe99a8f9420497b246f735b27a019078a9d3ca6b2a001aec0b9e07e680baf4443922a119178fb8191d4c9d0a58f"
                + "8c4f42410a638a32df06fa6ea75aba6b48a499863fa606",
            "11dfac963f6c01013778b89fdec322e43ee110e98e0f75a66b465387a57fb1bc27b6399abf204fabc8a132afdf322ac3"
                + "656d8fd0509ec005188ed57d5ab16f38aee283c33d07d512f99cc49ffd6e402e481e90bda21083636f4d94fd75d8eaa3"
                + "997f79aabc0e7d9e16d7a3d962e3c430a14ef8e554442f7b81b0f819453646fa7228695728d64bbb395958ef90ba3113",
            "437288916b4987cf94111f1585c656989e09241f57a3fe50476ff1c1670db30b14f5d2cd6769a22b55b71227595782ab"
                + "0d6e7e6a3ae3fb16e60b84a5906b5496a58dee9e06ca09",
            "34beac6d45eeaacb6b7ad1cb9c891ef6055147626693d45dad798b703a0e2eaedc46b0016b2cb18cc7d0f8fb75a909f6"
                + "73d0ff369a967f067f62cfd2d2045e5d6444dd503c4dc809d0584283598820117f6426143a78c54698b1b4a2062eb75a"
                + "443f463f9f7a2424dd5436d09327f3617459873d04a675d6e622ac990a6b2e3454223d0613aa6b4be7cc826cc4c87611",
            "fc4238cd9ae0bcf27d8de5f3b34a2e4bfe6584d0ce176d5b6f8f10f50b7a01f8");
        checkVector(MIKEParameters.mike_conservative_5,
            "93618fe99a8f9420497b246f735b27a019078a9d3ca6b2a001aec0b9e07e680baf4443922a119178fb8191d4c9d0a58f"
                + "8c4f42410a638a32df06fa6ea75aba6b48a499863fa616eae133074cc4857ac793655a4635c0f375cdbab7d365fe08",
            "31b8757577d28ea85b4474c4efd1a34f11be47003d15632ae5861b9a018c6f20755ee65e8c079108884af9be92176a5d"
                + "a4dd1defa737d25a2672c1a7a5cf91e4b665611bd65fe722c9fb19db1b6ccf75c2ac98f7e51732fa4e32097ca2501b06"
                + "facaf1d489a13caee495014e5541500c7409ace1e6f1c69d593f0f65f8278f166e287b1b9997c421cfdd12fef1496b2d"
                + "16781b0b5b4047b1bd420f7c8dc74d4e2f054f9913e8152485dd59f5f5872f58f64f1db4f852e4c70ec4423283672d0a",
            "437288916b4987cf94111f1585c656989e09241f57a3fe50476ff1c1670db30b14f5d2cd6769a22b55b71227595782ab"
                + "0d6e7e6a3ae3fb16e60b84a5906b5496a58dee9e06ca0914a1155eb6497097536b2ce73a4bb6218ad875c06dda9d00",
            "b959907cabb332fb6c1bd57e11857c7c66b7407ad037855f856aaea83074521fa1f7263b283101a1fa0ff63c26516942"
                + "73fd35fb5cedf4de6ece659009e0afe88cbd8d71b0e8c1aa9f00cb7438dca45c2115dc65cfc637f4aefd2022dc63eb06"
                + "448940eb74d262f1f8c9de7c2b67d95470633ca6da5f48739b3252b3b85c441504fb2b8b11ec03205f200fe9b3ec4982"
                + "517a4d0a9df2c8d8a649cae20e6052a326ddb7dd1e5a0e4fac0f60bb090dcbfef81624be8a6c1f527c509e89c3c4cc08",
            "29c9253cde836a86679c50c1ebf6925a763bc0c4143b1975da969e99aa3cc3c6");
    }

    private void checkVector(MIKEParameters params, String skA, String pkA, String skB, String pkB, String secret)
    {
        checkParty(params, (byte)0, skA, pkA, pkB, secret);
        checkParty(params, (byte)1, skB, pkB, pkA, secret);
    }

    private void checkParty(MIKEParameters params, byte party, String sk, String pk, String peer, String secret)
    {
        byte[] seed = new byte[48];
        Arrays.fill(seed, party);
        MIKEKeyPairGenerator gen = new MIKEKeyPairGenerator();
        gen.init(new MIKEKeyGenerationParameters(new NISTSecureRandom(seed, null), params));
        AsymmetricCipherKeyPair pair = gen.generateKeyPair();
        assertEquals(params.getName(), sk, Hex.toHexString(((MIKEPrivateKeyParameters)pair.getPrivate()).getEncoded()));
        assertEquals(params.getName(), pk, Hex.toHexString(((MIKEPublicKeyParameters)pair.getPublic()).getEncoded()));

        byte[] a = Hex.decodeStrict(sk), b = Hex.decodeStrict(peer);
        MIKEPrivateKeyParameters key = new MIKEPrivateKeyParameters(params, a);
        MIKEPublicKeyParameters other = new MIKEPublicKeyParameters(params, b);
        Arrays.clear(a);
        Arrays.clear(b);
        assertEquals(peer, Hex.toHexString(other.getEncoded()));
        assertEquals(params.getName(), secret, agree(key, other));
    }

    private String agree(MIKEPrivateKeyParameters sk, MIKEPublicKeyParameters pk)
    {
        MIKEAgreement agreement = new MIKEAgreement();
        agreement.init(sk);
        assertEquals(32, agreement.getAgreementSize());
        byte[] out = new byte[34];
        agreement.calculateAgreement(pk, out, 1);
        assertEquals(0, out[0] | out[33]);
        return Hex.toHexString(out, 1, 32);
    }

    private static final MIKEParameters FAST = MIKEParameters.mike_fast_1;

    private MIKEPrivateKeyParameters smallKey(MIKEParameters params)
    {
        byte[] sk = new byte[params.getPrivateKeyLength()];
        sk[0] = 3;
        return new MIKEPrivateKeyParameters(params, sk);
    }

    public void testBoundaryScalars()
    {
        MIKEPrivateKeyParameters a = smallKey(FAST);
        byte[] b = new byte[FAST.getPrivateKeyLength()];
        Arrays.fill(b, (byte)0xFF);
        b[0] = (byte)0xFB;
        b[b.length - 1] = 15;
        MIKEPrivateKeyParameters other = new MIKEPrivateKeyParameters(FAST, b);
        // tensor-MIKE/mike_c 6057473, scalars 3 and 2^228 - 5.
        String expected = "1e78c9625e8ad2a9309890dfa93fcb56fdf917a7e0467def5d760353a4afdc69";
        assertEquals(expected, agree(a, other.generatePublicKey()));
        assertEquals(expected, agree(other, a.generatePublicKey()));
    }

    public void testPublicKeyValidation()
    {
        byte[] pk = smallKey(FAST).generatePublicKey().getEncoded();
        int n = pk.length / 2;
        rejectPublic(Arrays.copyOf(pk, pk.length - 1));
        rejectPublic(Arrays.copyOf(pk, pk.length + 1));
        rejectPublic(new byte[pk.length]);
        byte[] subfield = new byte[pk.length];
        subfield[0] = 2;
        rejectPublic(subfield);
        subfield[0] = 3;
        rejectPublic(subfield);

        BigInteger p = BigInteger.valueOf(633).shiftLeft(308).subtract(BigInteger.ONE);
        for (int off = 0; off <= n; off += n)
        {
            byte[] copy = Arrays.clone(pk);
            BigInteger x = new BigInteger(1, Arrays.reverse(Arrays.copyOfRange(pk, off, off + n)));
            replace(copy, off, p);
            rejectPublic(copy);
            replace(copy, off, p.add(x));
            rejectPublic(copy);
            replace(copy, off, p.subtract(x));
            rejectPublic(copy);
        }

        // A different Montgomery model of Alice's fast-I curve, already maximal under sign changes.
        rejectPublic(Hex.decodeStrict("42b42d0b5eeb2a78fb70839b7b7561004009b57a4ee32716b278561bd951258273e16b8aa3ece020"
            + "fc57fb0ae08f5d6141f449056714a3f7c49d84985f9d9bac616764efaa10a19aabcfe92fc89cf914"));
        pk[0] ^= 1;
        rejectPublic(pk);
    }

    public void testSharedKeys()
        throws InterruptedException
    {
        final MIKEPrivateKeyParameters key = smallKey(FAST);
        final MIKEPublicKeyParameters peer = key.generatePublicKey();
        final byte[] original = peer.getEncoded();
        final String expected = agree(key, new MIKEPublicKeyParameters(FAST, original));
        Thread[] threads = new Thread[4];
        final Throwable[] failures = new Throwable[threads.length];
        for (int i = 0; i < threads.length; ++i)
        {
            final int index = i;
            threads[i] = new Thread()
            {
                public void run()
                {
                    try
                    {
                        assertEquals(expected, agree(key, peer));
                        assertEquals(expected, agree(key, peer));
                    }
                    catch (Throwable t)
                    {
                        failures[index] = t;
                    }
                }
            };
            threads[i].start();
        }
        for (int i = 0; i < threads.length; ++i)
        {
            threads[i].join();
            assertNull("concurrent agreement failed: " + failures[i], failures[i]);
        }
        assertTrue(Arrays.areEqual(original, peer.getEncoded()));
        assertTrue(Arrays.areEqual(original, smallKey(FAST).generatePublicKey().getEncoded()));
    }

    private void replace(byte[] pk, int off, BigInteger value)
    {
        int n = pk.length / 2;
        System.arraycopy(Arrays.reverse(BigIntegers.asUnsignedByteArray(n, value)), 0, pk, off, n);
    }

    private void rejectPublic(byte[] pk)
    {
        try
        {
            new MIKEPublicKeyParameters(FAST, pk);
            fail("accepted invalid MIKE public key");
        }
        catch (IllegalArgumentException expected)
        {
        }
    }

    public void testPrivateKeyValidation()
    {
        byte[] sk = smallKey(FAST).getEncoded();
        rejectPrivate(Arrays.copyOf(sk, sk.length - 1));
        rejectPrivate(Arrays.copyOf(sk, sk.length + 1));
        sk[0] = 7;
        rejectPrivate(sk);
        sk[0] = 3;
        sk[sk.length - 1] = 16;
        rejectPrivate(sk);
    }

    private void rejectPrivate(byte[] sk)
    {
        try
        {
            new MIKEPrivateKeyParameters(FAST, sk);
            fail("accepted invalid MIKE scalar");
        }
        catch (IllegalArgumentException expected)
        {
        }
    }

    public void testAgreementErrors()
    {
        MIKEAgreement agreement = new MIKEAgreement();
        MIKEPrivateKeyParameters key = smallKey(FAST);
        MIKEPublicKeyParameters pk = key.generatePublicKey();
        byte[] out = new byte[32];
        agreement.init(key);
        try
        {
            agreement.calculateAgreement(smallKey(MIKEParameters.mike_conservative_1).generatePublicKey(), out, 0);
            fail("accepted mismatched parameters");
        }
        catch (IllegalArgumentException expected)
        {
        }
        try
        {
            agreement.calculateAgreement(pk, out, 1);
            fail("accepted short output");
        }
        catch (OutputLengthException expected)
        {
        }
        key.destroy();
        key.destroy();
        assertTrue(key.isDestroyed());
        assertSame(pk, key.generatePublicKey());
        try
        {
            agreement.calculateAgreement(pk, out, 0);
            fail("used destroyed key");
        }
        catch (IllegalStateException expected)
        {
        }
        assertTrue(Arrays.areAllZeroes(out, 0, out.length));
    }
}
