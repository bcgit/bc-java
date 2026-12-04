package org.bouncycastle.crypto.signers.xmss;

import java.security.SecureRandom;

import junit.framework.TestCase;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.Xof;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.crypto.generators.XMSSKeyPairGenerator;
import org.bouncycastle.crypto.generators.XMSSMTKeyPairGenerator;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.params.XMSSKeyGenerationParameters;
import org.bouncycastle.crypto.params.XMSSMTKeyGenerationParameters;
import org.bouncycastle.crypto.params.XMSSMTParameters;
import org.bouncycastle.crypto.params.XMSSMTPrivateKeyParameters;
import org.bouncycastle.crypto.params.XMSSMTPublicKeyParameters;
import org.bouncycastle.crypto.params.XMSSParameters;
import org.bouncycastle.crypto.params.XMSSPrivateKeyParameters;
import org.bouncycastle.crypto.params.XMSSPublicKeyParameters;
import org.bouncycastle.crypto.signers.XMSSMTSigner;
import org.bouncycastle.crypto.signers.XMSSSigner;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Pack;
import org.bouncycastle.util.Properties;
import org.bouncycastle.util.Strings;

/**
 * The two places BC 1.87 and earlier departed from SP 800-208, checked against SP 800-208's own
 * definitions written out with a plain digest: the keyed hash prefix of the n = 24 parameter sets,
 * SHA-256/192 and SHAKE256/192 (sec. 5.2 and 5.4), which is toByte(x, 4) where those releases
 * hashed toByte(x, 24); and the derivation of the WOTS+ private keys, which is
 * PRFkeygen(S_XMSS, SEED || ADRS) (sec. 6.2, Algorithm 10') where those releases computed
 * PRF(PRF(SK_SEED, ADRS), toByte(i, 32)), at every n. Every other test of this package has BC on
 * both sides of the signature, and a prefix shared by signer and verifier round-trips whichever one
 * it is, as does a key derivation, which a verifier never sees at all.
 * <p>
 * Both are recorded in a key's stored traversal state rather than in its parameter set, so a key
 * stored and read back is checked as well, and so is the verifier switch for n = 24 signatures from
 * those releases. That the switch does verify such a signature, and that a key from those releases
 * goes on signing as it did, is LegacyKeyCompatibilityTests' to show, with keys those releases
 * wrote.
 */
public class SP800208Tests
    extends TestCase
{
    /**
     * F, H, H_msg, PRF and PRFkeygen of each n = 24 set as SP 800-208 sec. 5.2 and 5.4 give them,
     * for example F(KEY, M) = T192(SHA-256(toByte(0, 4) || KEY || M)), against the functions the
     * signing engine builds for the registered parameter set. An n = 32 set of each family is
     * checked too, where the prefix stays toByte(x, 32) (sec. 5.1 and 5.3).
     */
    public void testKeyedHashFunctions()
    {
        checkKeyedHashFunctions("XMSS-SHA2_10_192",
            XMSSEngine.newWOTSPlus(XMSSParameters.lookupByOID(0x0000000d)).getKhf(), false, 24, 4);
        checkKeyedHashFunctions("XMSS-SHAKE256_10_192",
            XMSSEngine.newWOTSPlus(XMSSParameters.lookupByOID(0x00000013)).getKhf(), true, 24, 4);
        checkKeyedHashFunctions("XMSSMT-SHA2_20/2_192",
            XMSSEngine.newWOTSPlus(XMSSMTParameters.lookupByOID(0x00000021)).getKhf(), false, 24, 4);
        checkKeyedHashFunctions("XMSSMT-SHAKE256_20/2_192",
            XMSSEngine.newWOTSPlus(XMSSMTParameters.lookupByOID(0x00000031)).getKhf(), true, 24, 4);

        checkKeyedHashFunctions("XMSS-SHA2_10_256",
            XMSSEngine.newWOTSPlus(XMSSParameters.lookupByOID(0x00000001)).getKhf(), false, 32, 32);
        checkKeyedHashFunctions("XMSS-SHAKE256_10_256",
            XMSSEngine.newWOTSPlus(XMSSParameters.lookupByOID(0x00000010)).getKhf(), true, 32, 32);
    }

    /**
     * The secret values of a one-time key, as SP 800-208 sec. 6.2 and Algorithm 10' derive them -
     * sk[j] = PRFkeygen(S_XMSS, SEED || ADRS), ADRS the key's OTS hash address with chain address j
     * and hash address and key-and-mask zero - for each SP 800-208 family, and for the RFC 8391
     * families SP 800-208 does not approve, which a new key derives the same way. The legacy
     * derivation of a key of BC 1.87 and earlier, PRF(PRF(SK_SEED, ADRS), toByte(j, 32)), is written out
     * too: it is what every such key's tree was built from, so it must not move either. A layer and
     * tree address other than zero are used, so that the words an XMSS^MT layer adds are seen to
     * take part.
     */
    public void testWOTSPlusKeyDerivation()
    {
        checkKeyDerivation("XMSS-SHA2_10_256", XMSSParameters.lookupByOID(0x00000001), new SHA256Digest(), 32, 32);
        checkKeyDerivation("XMSS-SHA2_10_192", XMSSParameters.lookupByOID(0x0000000d), new SHA256Digest(), 24, 4);
        checkKeyDerivation("XMSS-SHAKE256_10_256", XMSSParameters.lookupByOID(0x00000010), new SHAKEDigest(256), 32, 32);
        checkKeyDerivation("XMSS-SHAKE256_10_192", XMSSParameters.lookupByOID(0x00000013), new SHAKEDigest(256), 24, 4);

        checkKeyDerivation("XMSS-SHA2_10_512", XMSSParameters.lookupByOID(0x00000004), new SHA512Digest(), 64, 64);
        checkKeyDerivation("XMSS-SHAKE_10_256", XMSSParameters.lookupByOID(0x00000007), new SHAKEDigest(128), 32, 32);
    }

    /**
     * With {@link Properties#XMSS_VERIFY_LEGACY_N24} set, an n = 24 signature that fails as SP 800-208
     * specifies is tried again the BC 1.87 and earlier way, so an SP 800-208 signature still verifies
     * under it, and the retry does not turn a damaged signature into a good one. That a legacy
     * signature verifies only under it is LegacyKeyCompatibilityTests' to show, with keys those
     * releases wrote. An n = 32 signature is unaffected.
     */
    public void testN24VerifiedUnderLegacyRetry()
        throws Exception
    {
        byte[] message = Strings.toByteArray("n = 24 legacy switch");

        XMSSParameters params = new XMSSParameters(4, NISTObjectIdentifiers.id_sha256, 24);
        AsymmetricCipherKeyPair kp = generateXMSS(params);
        XMSSPublicKeyParameters pub = (XMSSPublicKeyParameters)kp.getPublic();
        byte[] signature = signXMSS(kp.getPrivate(), message);

        XMSSMTParameters mtParams = new XMSSMTParameters(4, 2, NISTObjectIdentifiers.id_shake256_len, 24);
        AsymmetricCipherKeyPair mtKp = generateXMSSMT(mtParams);
        XMSSMTPublicKeyParameters mtPub = (XMSSMTPublicKeyParameters)mtKp.getPublic();
        byte[] mtSignature = signXMSSMT(mtKp.getPrivate(), message);

        AsymmetricCipherKeyPair kp32 = generateXMSS(new XMSSParameters(4, NISTObjectIdentifiers.id_sha256));
        XMSSPublicKeyParameters pub32 = (XMSSPublicKeyParameters)kp32.getPublic();
        byte[] signature32 = signXMSS(kp32.getPrivate(), message);

        assertTrue("XMSS n = 24: did not verify", verifyXMSS(pub, message, signature));
        assertTrue("XMSS^MT n = 24: did not verify", verifyXMSSMT(mtPub, message, mtSignature));

        Properties.setThreadOverride(Properties.XMSS_VERIFY_LEGACY_N24, true);
        try
        {
            assertTrue("XMSS n = 24: did not verify with retry", verifyXMSS(pub, message, signature));
            assertTrue("XMSS^MT n = 24: did not verify with retry", verifyXMSSMT(mtPub, message, mtSignature));
            assertTrue("XMSS n = 32: did not verify", verifyXMSS(pub32, message, signature32));

            byte[] damaged = Arrays.clone(signature);
            damaged[damaged.length - 1] ^= 1;
            assertFalse("XMSS n = 24: damaged signature verified", verifyXMSS(pub, message, damaged));
            byte[] mtDamaged = Arrays.clone(mtSignature);
            mtDamaged[mtDamaged.length - 1] ^= 1;
            assertFalse("XMSS^MT n = 24: damaged signature verified", verifyXMSSMT(mtPub, message, mtDamaged));
        }
        finally
        {
            Properties.removeThreadOverride(Properties.XMSS_VERIFY_LEGACY_N24);
        }
    }

    /**
     * A new key has to go on signing the SP 800-208 way once it has been stored and read back. How
     * a key derives its one-time keys, and at n = 24 which prefix it hashes with, is recorded in its
     * traversal state (version 2 of the state encoding), not in its parameter set, so a key whose
     * stored state lost that record would come back as a BC 1.87 and earlier key and sign from one-time
     * keys its tree was not built from - signatures that do not verify. The key is stored and read
     * back before every signature, and each XMSS^MT one is taken across a bottom subtree boundary,
     * where the decoded state is built on rather than only read.
     */
    public void testNewKeysSignAfterReload()
        throws Exception
    {
        checkSignsAfterReload(new XMSSParameters(4, NISTObjectIdentifiers.id_sha256, 24));
        checkSignsAfterReload(new XMSSParameters(4, NISTObjectIdentifiers.id_sha256));
        checkSignsAfterReload(new XMSSParameters(4, NISTObjectIdentifiers.id_sha512));

        checkSignsAfterReload(new XMSSMTParameters(4, 2, NISTObjectIdentifiers.id_shake256_len, 24));
        checkSignsAfterReload(new XMSSMTParameters(4, 2, NISTObjectIdentifiers.id_sha256));
    }

    private static void checkSignsAfterReload(XMSSParameters params)
        throws Exception
    {
        String label = "XMSS n = " + params.getTreeDigestSize();
        AsymmetricCipherKeyPair kp = generateXMSS(params);
        XMSSPublicKeyParameters pub = (XMSSPublicKeyParameters)kp.getPublic();
        AsymmetricKeyParameter key = kp.getPrivate();

        for (int i = 0; i != 6; i++)
        {
            XMSSPrivateKeyParameters read = new XMSSPrivateKeyParameters.Builder(params)
                .withPrivateKey(((XMSSPrivateKeyParameters)key).getEncoded()).build();
            assertFalse(label + " leaf " + i + ": read back as legacy", read.getParameters().hasLegacyKeyDerivation());

            XMSSSigner signer = new XMSSSigner();
            signer.init(true, read);
            byte[] message = Strings.toByteArray("reload " + i);
            signer.update(message, 0, message.length);
            byte[] signature = signer.generateSignature();
            assertTrue(label + " leaf " + i + ": did not verify", verifyXMSS(pub, message, signature));
            key = signer.getUpdatedPrivateKey();
        }
    }

    private static void checkSignsAfterReload(XMSSMTParameters params)
        throws Exception
    {
        String label = "XMSS^MT n = " + params.getTreeDigestSize();
        AsymmetricCipherKeyPair kp = generateXMSSMT(params);
        XMSSMTPublicKeyParameters pub = (XMSSMTPublicKeyParameters)kp.getPublic();
        AsymmetricKeyParameter key = kp.getPrivate();

        // a layer height of 2, so leaf 4 starts the second bottom subtree
        for (int i = 0; i != 6; i++)
        {
            XMSSMTPrivateKeyParameters read = new XMSSMTPrivateKeyParameters.Builder(params)
                .withPrivateKey(((XMSSMTPrivateKeyParameters)key).getEncoded()).build();
            assertFalse(label + " leaf " + i + ": read back as legacy", read.getParameters().hasLegacyKeyDerivation());

            XMSSMTSigner signer = new XMSSMTSigner();
            signer.init(true, read);
            byte[] message = Strings.toByteArray("reload " + i);
            signer.update(message, 0, message.length);
            byte[] signature = signer.generateSignature();
            assertTrue(label + " leaf " + i + ": did not verify", verifyXMSSMT(pub, message, signature));
            key = signer.getUpdatedPrivateKey();
        }
    }

    /**
     * The first len1 secret values of the one-time key at an OTS hash address of layer 1, tree 3,
     * leaf 5, under the parameter set and under the legacy form of it, against the two derivations
     * written out.
     *
     * @param prefixSize the length len of the toByte(i, len) domain separator.
     */
    private static void checkKeyDerivation(String name, XMSSParameters params, Digest digest, int n, int prefixSize)
    {
        byte[] secretKeySeed = fill(n, 0x11);
        byte[] publicSeed = fill(n, 0x22);
        byte[] address = XMSSAddress.otsHashAddress(1, 3L, 5);

        WOTSPlus wotsPlus = XMSSEngine.newWOTSPlus(params);
        assertFalse(name + ": registered parameter set is legacy", wotsPlus.getParams().hasLegacyKeyDerivation());
        byte[][] values = secretValues(wotsPlus, secretKeySeed, publicSeed, address);

        for (int j = 0; j != values.length; j++)
        {
            byte[] adrs = Arrays.clone(address);
            Pack.intToBigEndian(j, adrs, XMSSAddress.CHAIN_ADDRESS_OFFSET);

            assertTrue(name + ": sk[" + j + "]", Arrays.areEqual(
                keyedHash(digest, n, prefixSize, 4, secretKeySeed, Arrays.concatenate(publicSeed, adrs)), values[j]));
        }

        WOTSPlus legacy = new WOTSPlus(new WOTSPlusParameters(params.getTreeDigestOID(), n, true));
        values = secretValues(legacy, secretKeySeed, publicSeed, address);

        byte[] keySeed = keyedHash(digest, n, legacy.getParams().getHashPrefixSize(), 3, secretKeySeed, address);
        for (int j = 0; j != values.length; j++)
        {
            byte[] toByte = new byte[32];
            Pack.intToBigEndian(j, toByte, 28);

            assertTrue(name + ": legacy sk[" + j + "]", Arrays.areEqual(
                keyedHash(digest, n, legacy.getParams().getHashPrefixSize(), 3, keySeed, toByte), values[j]));
        }
    }

    /**
     * The first len1 secret values of the one-time key at the address, read off a signature of the
     * all-zero digest: every base-w digit of it is zero, so those blocks take no chain steps and are
     * the secret values themselves.
     */
    private static byte[][] secretValues(WOTSPlus wotsPlus, byte[] secretKeySeed, byte[] publicSeed, byte[] address)
    {
        byte[] addr = Arrays.clone(address);
        wotsPlus.importSecretKey(secretKeySeed, addr, publicSeed);

        byte[][] signature = wotsPlus.sign(new byte[wotsPlus.getParams().getTreeDigestSize()], addr);
        byte[][] values = new byte[wotsPlus.getParams().getLen1()][];
        System.arraycopy(signature, 0, values, 0, values.length);
        return values;
    }

    /**
     * @param shake256 whether the family is SHAKE256/n rather than SHA-256 truncated to n bytes.
     * @param prefixSize the length len of the toByte(i, len) domain separator.
     */
    private static void checkKeyedHashFunctions(String name, KeyedHashFunctions khf, boolean shake256, int n,
                                                int prefixSize)
    {
        byte[] key = fill(n, 0x01);
        byte[] in = fill(n, 0x02);
        byte[] in2 = fill(2 * n, 0x03);
        byte[] msgKey = fill(3 * n, 0x04);
        byte[] message = Strings.toByteArray("keyed hash prefix");
        byte[] address = fill(32, 0x05);

        byte[] out = new byte[n];
        khf.F(key, in, out);
        assertTrue(name + ": F", Arrays.areEqual(keyedHash(shake256, n, prefixSize, 0, key, in), out));

        khf.H(key, in2, out);
        assertTrue(name + ": H", Arrays.areEqual(keyedHash(shake256, n, prefixSize, 1, key, in2), out));

        assertTrue(name + ": H_msg",
            Arrays.areEqual(keyedHash(shake256, n, prefixSize, 2, msgKey, message), khf.HMsg(msgKey, message)));

        assertTrue(name + ": PRF",
            Arrays.areEqual(keyedHash(shake256, n, prefixSize, 3, key, address), khf.PRF(key, address)));

        byte[] seedAndAddress = fill(n + 32, 0x06);
        khf.PRFkeygen(key, seedAndAddress, out);
        assertTrue(name + ": PRFkeygen",
            Arrays.areEqual(keyedHash(shake256, n, prefixSize, 4, key, seedAndAddress), out));
    }

    /**
     * toByte(i, prefixSize) || key || in, hashed with SHA-256 and truncated to n bytes, or with
     * SHAKE256 to an n-byte output.
     */
    private static byte[] keyedHash(boolean shake256, int n, int prefixSize, int i, byte[] key, byte[] in)
    {
        return keyedHash(shake256 ? (Digest)new SHAKEDigest(256) : new SHA256Digest(), n, prefixSize, i, key, in);
    }

    /**
     * toByte(i, prefixSize) || key || in, hashed with the digest and truncated to n bytes, or for an
     * XOF squeezed to n bytes. The digest is reset by the hash, so one instance serves every call.
     */
    private static byte[] keyedHash(Digest digest, int n, int prefixSize, int i, byte[] key, byte[] in)
    {
        byte[] toByte = new byte[prefixSize];
        toByte[prefixSize - 1] = (byte)i;

        digest.update(toByte, 0, toByte.length);
        digest.update(key, 0, key.length);
        digest.update(in, 0, in.length);

        if (digest instanceof Xof)
        {
            byte[] out = new byte[n];
            ((Xof)digest).doFinal(out, 0, n);
            return out;
        }

        byte[] full = new byte[digest.getDigestSize()];
        digest.doFinal(full, 0);
        return Arrays.copyOfRange(full, 0, n);
    }

    private static byte[] fill(int len, int value)
    {
        byte[] b = new byte[len];
        for (int i = 0; i != len; i++)
        {
            b[i] = (byte)(value + i);
        }
        return b;
    }

    private static AsymmetricCipherKeyPair generateXMSS(XMSSParameters params)
    {
        XMSSKeyPairGenerator kpg = new XMSSKeyPairGenerator();
        kpg.init(new XMSSKeyGenerationParameters(params, new SecureRandom()));
        return kpg.generateKeyPair();
    }

    private static AsymmetricCipherKeyPair generateXMSSMT(XMSSMTParameters params)
    {
        XMSSMTKeyPairGenerator kpg = new XMSSMTKeyPairGenerator();
        kpg.init(new XMSSMTKeyGenerationParameters(params, new SecureRandom()));
        return kpg.generateKeyPair();
    }

    private static byte[] signXMSS(AsymmetricKeyParameter key, byte[] message)
    {
        XMSSSigner signer = new XMSSSigner();
        signer.init(true, key);
        signer.update(message, 0, message.length);
        return signer.generateSignature();
    }

    private static byte[] signXMSSMT(AsymmetricKeyParameter key, byte[] message)
    {
        XMSSMTSigner signer = new XMSSMTSigner();
        signer.init(true, key);
        signer.update(message, 0, message.length);
        return signer.generateSignature();
    }

    private static boolean verifyXMSS(XMSSPublicKeyParameters pub, byte[] message, byte[] signature)
    {
        XMSSSigner verifier = new XMSSSigner();
        verifier.init(false, pub);
        verifier.update(message, 0, message.length);
        return verifier.verifySignature(signature);
    }

    private static boolean verifyXMSSMT(XMSSMTPublicKeyParameters pub, byte[] message, byte[] signature)
    {
        XMSSMTSigner verifier = new XMSSMTSigner();
        verifier.init(false, pub);
        verifier.update(message, 0, message.length);
        return verifier.verifySignature(signature);
    }
}
