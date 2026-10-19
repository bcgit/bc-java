package org.bouncycastle.crypto.signers.xmss;

import java.security.SecureRandom;

import junit.framework.TestCase;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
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
import org.bouncycastle.util.Properties;
import org.bouncycastle.util.Strings;

/**
 * The keyed hash prefix of the SP 800-208 n = 24 parameter sets, SHA-256/192 and SHAKE256/192
 * (sec. 5.2 and 5.4), which is toByte(x, 4) where BC 1.85 to 1.86 hashed toByte(x, 24). Every
 * other test of this package has BC on both sides of the signature, and a prefix shared by signer
 * and verifier round-trips whichever one it is, so the keyed hash functions these parameter sets
 * are built with are checked here against the SP 800-208 definitions, written out with a plain
 * digest.
 * <p>
 * Which prefix a key hashes with is recorded in its stored traversal state rather than in its
 * parameter set, so a key stored and read back is checked as well, and so is the verifier switch
 * for signatures from those releases. That the switch does verify such a signature is
 * XMSSPromotionCompatibilityTest's to show, with keys from the deprecated package, which keeps the
 * old prefix.
 */
public class N24HashPrefixTests
    extends TestCase
{
    /**
     * F, H, H_msg and PRF of each n = 24 set as SP 800-208 sec. 5.2 and 5.4 give them, for
     * example F(KEY, M) = T192(SHA-256(toByte(0, 4) || KEY || M)), against the functions the
     * signing engine builds for the registered parameter set. An n = 32 set of each family is
     * checked too, where the prefix stays toByte(x, 32).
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
     * With {@link Properties#XMSS_VERIFY_LEGACY_N24} set, n = 24 is verified the BC 1.85 to 1.86 way
     * instead, and the switch is all or nothing: an SP 800-208 signature then fails rather than being
     * tried both ways, since a second attempt would leave the two hashings indistinguishable. The
     * switch reaches n = 24 alone, so an n = 32 signature still verifies under it.
     */
    public void testN24RejectedUnderLegacySwitch()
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
            assertFalse("XMSS n = 24: verified as legacy", verifyXMSS(pub, message, signature));
            assertFalse("XMSS^MT n = 24: verified as legacy", verifyXMSSMT(mtPub, message, mtSignature));
            assertTrue("XMSS n = 32: did not verify", verifyXMSS(pub32, message, signature32));
        }
        finally
        {
            Properties.removeThreadOverride(Properties.XMSS_VERIFY_LEGACY_N24);
        }
    }

    /**
     * A new n = 24 key has to go on signing the SP 800-208 way once it has been stored and read
     * back. Which prefix a key hashes with is recorded in its traversal state (version 2 of the
     * state encoding), not in its parameter set, so a key whose stored state lost that record would
     * come back as a BC 1.85 to 1.86 key and sign with toByte(x, 24) - signatures the default
     * verifier, held to SP 800-208 by testKeyedHashFunctions, rejects. The key is stored and read
     * back before every signature, and the XMSS^MT one is taken across a bottom subtree boundary,
     * where the decoded state is built on rather than only read.
     */
    public void testN24KeysSignAfterReload()
        throws Exception
    {
        XMSSParameters params = new XMSSParameters(4, NISTObjectIdentifiers.id_sha256, 24);
        AsymmetricCipherKeyPair kp = generateXMSS(params);
        XMSSPublicKeyParameters pub = (XMSSPublicKeyParameters)kp.getPublic();
        AsymmetricKeyParameter key = kp.getPrivate();

        for (int i = 0; i != 6; i++)
        {
            XMSSPrivateKeyParameters read = new XMSSPrivateKeyParameters.Builder(params)
                .withPrivateKey(((XMSSPrivateKeyParameters)key).getEncoded()).build();
            assertFalse("XMSS leaf " + i + ": read back as legacy", read.getParameters().hasLegacyHashPrefix());

            XMSSSigner signer = new XMSSSigner();
            signer.init(true, read);
            byte[] message = Strings.toByteArray("n = 24 reload " + i);
            signer.update(message, 0, message.length);
            byte[] signature = signer.generateSignature();
            assertTrue("XMSS leaf " + i + ": did not verify", verifyXMSS(pub, message, signature));
            key = signer.getUpdatedPrivateKey();
        }

        XMSSMTParameters mtParams = new XMSSMTParameters(4, 2, NISTObjectIdentifiers.id_shake256_len, 24);
        kp = generateXMSSMT(mtParams);
        XMSSMTPublicKeyParameters mtPub = (XMSSMTPublicKeyParameters)kp.getPublic();
        key = kp.getPrivate();

        // a layer height of 2, so leaf 4 starts the second bottom subtree
        for (int i = 0; i != 6; i++)
        {
            XMSSMTPrivateKeyParameters read = new XMSSMTPrivateKeyParameters.Builder(mtParams)
                .withPrivateKey(((XMSSMTPrivateKeyParameters)key).getEncoded()).build();
            assertFalse("XMSS^MT leaf " + i + ": read back as legacy", read.getParameters().hasLegacyHashPrefix());

            XMSSMTSigner signer = new XMSSMTSigner();
            signer.init(true, read);
            byte[] message = Strings.toByteArray("n = 24 reload " + i);
            signer.update(message, 0, message.length);
            byte[] signature = signer.generateSignature();
            assertTrue("XMSS^MT leaf " + i + ": did not verify", verifyXMSSMT(mtPub, message, signature));
            key = signer.getUpdatedPrivateKey();
        }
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
    }

    /**
     * toByte(i, prefixSize) || key || in, hashed with SHA-256 and truncated to n bytes, or with
     * SHAKE256 to an n-byte output.
     */
    private static byte[] keyedHash(boolean shake256, int n, int prefixSize, int i, byte[] key, byte[] in)
    {
        byte[] toByte = new byte[prefixSize];
        toByte[prefixSize - 1] = (byte)i;

        Digest digest = shake256 ? (Digest)new SHAKEDigest(256) : new SHA256Digest();
        digest.update(toByte, 0, toByte.length);
        digest.update(key, 0, key.length);
        digest.update(in, 0, in.length);

        if (shake256)
        {
            byte[] out = new byte[n];
            ((SHAKEDigest)digest).doFinal(out, 0, n);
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
