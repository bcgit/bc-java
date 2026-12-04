package org.bouncycastle.crypto.signers.xmss;

import java.io.IOException;
import java.io.InputStream;

import junit.framework.TestCase;
import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.Signer;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.params.XMSSMTParameters;
import org.bouncycastle.crypto.params.XMSSMTPrivateKeyParameters;
import org.bouncycastle.crypto.params.XMSSParameters;
import org.bouncycastle.crypto.params.XMSSPrivateKeyParameters;
import org.bouncycastle.crypto.signers.XMSSMTSigner;
import org.bouncycastle.crypto.signers.XMSSSigner;
import org.bouncycastle.crypto.util.PrivateKeyFactory;
import org.bouncycastle.crypto.util.PublicKeyFactory;
import org.bouncycastle.test.TestResourceFinder;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Properties;
import org.bouncycastle.util.Strings;
import org.bouncycastle.util.io.Streams;

/**
 * Keys and signatures written by released versions of BC, in bc-test-data
 * (pqc/crypto/xmss/legacy-keys, with the program that wrote them). Every key BC generated up to
 * 1.87 derives its WOTS+ private keys as PRF(PRF(SK_SEED, ADRS), toByte(i, 32)) rather than with
 * the PRFkeygen of SP 800-208 sec. 6.2, and from 1.85 to 1.87 the n = 24 sets hashed with a
 * toByte(x, 24) prefix rather than the toByte(x, 4) of SP 800-208 sec. 5.2 and 5.4. A key those
 * releases stored has to go on signing the way its published public key requires: each one here
 * was stored at index 2, and signed there by the release that wrote it, so signing with it now
 * must give that signature byte for byte - from the stored state, and from the seeds alone.
 */
public class LegacyKeyCompatibilityTests
    extends TestCase
{
    private static final String HOME = "pqc/crypto/xmss/legacy-keys";
    private static final byte[] MESSAGE = Strings.toByteArray("XMSS legacy key compatibility");

    private static final String[] RELEASES = { "1.84", "1.85", "1.87" };
    private static final String[] N32_SETS = { "XMSS-SHA2_10_256", "XMSSMT-SHA2_20-2_256" };
    private static final String[] N24_SETS = { "XMSS-SHA2_10_192", "XMSS-SHAKE256_10_192", "XMSSMT-SHA2_20-2_192" };

    public void testN32Keys()
        throws Exception
    {
        for (int r = 0; r != RELEASES.length; r++)
        {
            for (int s = 0; s != N32_SETS.length; s++)
            {
                checkKey(RELEASES[r], N32_SETS[s], false);
            }
        }
    }

    public void testN24Keys()
        throws Exception
    {
        // the n = 24 sets arrived in 1.85
        for (int r = 1; r != RELEASES.length; r++)
        {
            for (int s = 0; s != N24_SETS.length; s++)
            {
                checkKey(RELEASES[r], N24_SETS[s], true);
            }
        }
    }

    private void checkKey(String release, String set, boolean n24)
        throws Exception
    {
        String label = release + "/" + set;
        boolean mt = set.startsWith("XMSSMT");

        AsymmetricKeyParameter pub = PublicKeyFactory.createKey(read(release, set, "pub.der"));
        byte[][] sigs = new byte[][]{ read(release, set, "sig0.bin"), read(release, set, "sig1.bin"),
            read(release, set, "sig2.bin") };

        // n = 32 signatures verify as they always did; n = 24 ones only through the legacy retry
        for (int i = 0; i != sigs.length; i++)
        {
            assertEquals(label + ": sig" + i + " by default", !n24, verify(mt, pub, sigs[i]));
            assertTrue(label + ": sig" + i + " with legacy retry", verifyWithLegacyRetry(mt, pub, sigs[i]));
        }

        // the stored key is recognised as legacy and signs at index 2 as the release that wrote it did
        AsymmetricKeyParameter priv = PrivateKeyFactory.createKey(read(release, set, "priv.der"));
        if (mt)
        {
            XMSSMTPrivateKeyParameters mtPriv = (XMSSMTPrivateKeyParameters)priv;
            assertEquals(label + ": index", 2, mtPriv.getIndex());
            assertTrue(label + ": legacy derivation", mtPriv.getParameters().hasLegacyKeyDerivation());
            assertEquals(label + ": legacy prefix", n24, mtPriv.getParameters().hasLegacyHashPrefix());
        }
        else
        {
            XMSSPrivateKeyParameters xPriv = (XMSSPrivateKeyParameters)priv;
            assertEquals(label + ": index", 2, xPriv.getIndex());
            assertTrue(label + ": legacy derivation", xPriv.getParameters().hasLegacyKeyDerivation());
            assertEquals(label + ": legacy prefix", n24, xPriv.getParameters().hasLegacyHashPrefix());
        }
        assertTrue(label + ": signature from stored key", Arrays.areEqual(sigs[2], sign(mt, priv)));

        // the same key rebuilt from its seeds and root alone, with no stored state to say what it is
        AsymmetricKeyParameter rebuilt = PrivateKeyFactory.createKey(read(release, set, "priv.der"));
        if (mt)
        {
            XMSSMTPrivateKeyParameters k = (XMSSMTPrivateKeyParameters)rebuilt;
            rebuilt = new XMSSMTPrivateKeyParameters.Builder(XMSSMTParameters.lookupByOID(k.getParameters().getParameterSetOID()))
                .withIndex(k.getIndex()).withSecretKeySeed(k.getSecretKeySeed()).withSecretKeyPRF(k.getSecretKeyPRF())
                .withPublicSeed(k.getPublicSeed()).withRoot(k.getRoot()).build();
            assertTrue(label + ": rebuilt legacy", ((XMSSMTPrivateKeyParameters)rebuilt).getParameters().hasLegacyKeyDerivation());
        }
        else
        {
            XMSSPrivateKeyParameters k = (XMSSPrivateKeyParameters)rebuilt;
            rebuilt = new XMSSPrivateKeyParameters.Builder(XMSSParameters.lookupByOID(k.getParameters().getParameterSetOID()))
                .withIndex(k.getIndex()).withSecretKeySeed(k.getSecretKeySeed()).withSecretKeyPRF(k.getSecretKeyPRF())
                .withPublicSeed(k.getPublicSeed()).withRoot(k.getRoot()).build();
            assertTrue(label + ": rebuilt legacy", ((XMSSPrivateKeyParameters)rebuilt).getParameters().hasLegacyKeyDerivation());
        }
        assertTrue(label + ": signature from seeds", Arrays.areEqual(sigs[2], sign(mt, rebuilt)));
    }

    private static boolean verifyWithLegacyRetry(boolean mt, AsymmetricKeyParameter pub, byte[] sig)
    {
        Properties.setThreadOverride(Properties.XMSS_VERIFY_LEGACY_N24, true);
        try
        {
            return verify(mt, pub, sig);
        }
        finally
        {
            Properties.removeThreadOverride(Properties.XMSS_VERIFY_LEGACY_N24);
        }
    }

    private static boolean verify(boolean mt, CipherParameters pub, byte[] sig)
    {
        Signer signer = mt ? (Signer)new XMSSMTSigner() : new XMSSSigner();
        signer.init(false, pub);
        signer.update(MESSAGE, 0, MESSAGE.length);
        return signer.verifySignature(sig);
    }

    private static byte[] sign(boolean mt, CipherParameters priv)
        throws Exception
    {
        Signer signer = mt ? (Signer)new XMSSMTSigner() : new XMSSSigner();
        signer.init(true, priv);
        signer.update(MESSAGE, 0, MESSAGE.length);
        return signer.generateSignature();
    }

    private static byte[] read(String release, String set, String file)
        throws IOException
    {
        InputStream in = TestResourceFinder.findTestResource(HOME, release + "/" + set + "/" + file);
        try
        {
            return Streams.readAll(in);
        }
        finally
        {
            in.close();
        }
    }
}
