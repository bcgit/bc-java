package org.bouncycastle.crypto.signers.xmss;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.util.HashMap;
import java.util.Map;

import junit.framework.TestCase;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.Signer;
import org.bouncycastle.crypto.generators.XMSSKeyPairGenerator;
import org.bouncycastle.crypto.generators.XMSSMTKeyPairGenerator;
import org.bouncycastle.crypto.params.XMSSKeyGenerationParameters;
import org.bouncycastle.crypto.params.XMSSMTKeyGenerationParameters;
import org.bouncycastle.crypto.params.XMSSMTParameters;
import org.bouncycastle.crypto.params.XMSSMTPublicKeyParameters;
import org.bouncycastle.crypto.params.XMSSParameters;
import org.bouncycastle.crypto.params.XMSSPublicKeyParameters;
import org.bouncycastle.crypto.signers.XMSSMTSigner;
import org.bouncycastle.crypto.signers.XMSSSigner;
import org.bouncycastle.test.TestResourceFinder;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Strings;
import org.bouncycastle.util.encoders.Hex;
import org.bouncycastle.util.test.FixedSecureRandom;

/**
 * Known answers from the XMSS reference implementation (bc-test-data pqc/crypto/xmss/reference,
 * with the driver that wrote them), which derives WOTS+ private keys with PRF_keygen as SP 800-208
 * sec. 6.2 requires and hashes the n = 24 sets with the toByte(x, 4) prefix of sec. 5.2 and 5.4.
 * From the same seed a new BC key must have the same public key, and sign the same way at every
 * index - which a BC-to-BC round trip cannot show, since BC agrees with itself either way.
 */
public class ReferenceKnownAnswerTests
    extends TestCase
{
    private static final byte[] MESSAGE = Strings.toByteArray("SP 800-208 known answer");

    public void testReferenceKnownAnswers()
        throws Exception
    {
        InputStream in = TestResourceFinder.findTestResource("pqc/crypto/xmss/reference", "xmss_kat.txt");
        BufferedReader reader = new BufferedReader(new InputStreamReader(in));
        Map<String, String> kat = new HashMap<String, String>();
        int count = 0;
        String line;
        while ((line = reader.readLine()) != null)
        {
            line = line.trim();
            if (line.startsWith("#"))
            {
                continue;
            }
            if (line.length() == 0)
            {
                if (!kat.isEmpty())
                {
                    check(kat);
                    count++;
                    kat.clear();
                }
                continue;
            }
            int eq = line.indexOf(" = ");
            kat.put(line.substring(0, eq), line.substring(eq + 3));
        }
        reader.close();
        if (!kat.isEmpty())
        {
            check(kat);
            count++;
        }
        assertEquals("parameter sets checked", 10, count);
    }

    private void check(Map<String, String> kat)
        throws Exception
    {
        boolean mt = "XMSSMT".equals(kat.get("type"));
        int oid = (int)Long.parseLong((String)kat.get("oid"), 16);
        String label = kat.get("type") + " " + kat.get("oid");
        byte[] seed = Hex.decode((String)kat.get("seed"));

        AsymmetricCipherKeyPair kp;
        byte[] pk;
        if (mt)
        {
            XMSSMTKeyPairGenerator gen = new XMSSMTKeyPairGenerator();
            gen.init(new XMSSMTKeyGenerationParameters(XMSSMTParameters.lookupByOID(oid), new FixedSecureRandom(seed)));
            kp = gen.generateKeyPair();
            XMSSMTPublicKeyParameters pub = (XMSSMTPublicKeyParameters)kp.getPublic();
            pk = Arrays.concatenate(pub.getRoot(), pub.getPublicSeed());
        }
        else
        {
            XMSSKeyPairGenerator gen = new XMSSKeyPairGenerator();
            gen.init(new XMSSKeyGenerationParameters(XMSSParameters.lookupByOID(oid), new FixedSecureRandom(seed)));
            kp = gen.generateKeyPair();
            XMSSPublicKeyParameters pub = (XMSSPublicKeyParameters)kp.getPublic();
            pk = Arrays.concatenate(pub.getRoot(), pub.getPublicSeed());
        }
        assertEquals(label + ": public key", kat.get("pk"), Hex.toHexString(pk));

        Signer signer = mt ? (Signer)new XMSSMTSigner() : new XMSSSigner();
        signer.init(true, kp.getPrivate());
        Signer verifier = mt ? (Signer)new XMSSMTSigner() : new XMSSSigner();
        verifier.init(false, kp.getPublic());
        for (int i = 0; i != 3; i++)
        {
            signer.update(MESSAGE, 0, MESSAGE.length);
            byte[] sig = signer.generateSignature();
            assertEquals(label + ": sig" + i, kat.get("sig" + i), Hex.toHexString(sig));

            verifier.update(MESSAGE, 0, MESSAGE.length);
            assertTrue(label + ": sig" + i + " verifies", verifier.verifySignature(Hex.decode((String)kat.get("sig" + i))));
        }
    }
}
