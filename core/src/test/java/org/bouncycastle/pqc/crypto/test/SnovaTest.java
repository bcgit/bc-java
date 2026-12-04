package org.bouncycastle.pqc.crypto.test;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.security.SecureRandom;

import junit.framework.TestCase;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.AsymmetricCipherKeyPairGenerator;
import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.Signer;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.pqc.crypto.MessageSigner;
import org.bouncycastle.pqc.crypto.snova.SnovaKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.snova.SnovaKeyPairGenerator;
import org.bouncycastle.pqc.crypto.snova.SnovaParameters;
import org.bouncycastle.pqc.crypto.snova.SnovaPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.snova.SnovaPublicKeyParameters;
import org.bouncycastle.pqc.crypto.snova.SnovaSigner;
import org.bouncycastle.pqc.crypto.util.PrivateKeyFactory;
import org.bouncycastle.pqc.crypto.util.PrivateKeyInfoFactory;
import org.bouncycastle.pqc.crypto.util.PublicKeyFactory;
import org.bouncycastle.pqc.crypto.util.SubjectPublicKeyInfoFactory;
import org.bouncycastle.test.TestResourceFinder;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Strings;
import org.bouncycastle.util.encoders.Hex;

public class SnovaTest
    extends TestCase
{
    public static void main(String[] args)
        throws Exception
    {
        SnovaTest test = new SnovaTest();
        test.testTestVectors();
        test.testTestVectorsAes();
        test.testParameterSetLengths();
        test.testTamperedPublicKeyHash();
        test.testAlteredSignatures();
        test.testSignerReinitialisation();
        test.testFailedInitClearsKey();
        test.testSubjectPublicKeyInfoEncoding();
        test.testPrivateKeyPublicKey();
        test.testPrivateKeyInfoEncoding();
    }

    private static final SnovaParameters[] PARAMETER_SETS = new SnovaParameters[]
        {
            SnovaParameters.SNOVA_I_K,
            SnovaParameters.SNOVA_I_B,
            SnovaParameters.SNOVA_I_S,
            SnovaParameters.SNOVA_III_K,
            SnovaParameters.SNOVA_III_B,
            SnovaParameters.SNOVA_III_S,
            SnovaParameters.SNOVA_V_K,
            SnovaParameters.SNOVA_V_B,
            SnovaParameters.SNOVA_V_S,
            SnovaParameters.SNOVA_I_K_AES,
            SnovaParameters.SNOVA_I_B_AES,
            SnovaParameters.SNOVA_I_S_AES,
            SnovaParameters.SNOVA_III_K_AES,
            SnovaParameters.SNOVA_III_B_AES,
            SnovaParameters.SNOVA_III_S_AES,
            SnovaParameters.SNOVA_V_K_AES,
            SnovaParameters.SNOVA_V_B_AES,
            SnovaParameters.SNOVA_V_S_AES,
        };

    private static final String[] files = new String[]{
        "PQCsignKAT_SNOVA_I_K.rsp",
        "PQCsignKAT_SNOVA_I_B.rsp",
        "PQCsignKAT_SNOVA_I_S.rsp",
        "PQCsignKAT_SNOVA_III_K.rsp",
        "PQCsignKAT_SNOVA_III_B.rsp",
        "PQCsignKAT_SNOVA_III_S.rsp",
        "PQCsignKAT_SNOVA_V_K.rsp",
        "PQCsignKAT_SNOVA_V_B.rsp",
        "PQCsignKAT_SNOVA_V_S.rsp",
        "PQCsignKAT_SNOVA_I_K_AES.rsp",
        "PQCsignKAT_SNOVA_I_B_AES.rsp",
        "PQCsignKAT_SNOVA_I_S_AES.rsp",
        "PQCsignKAT_SNOVA_III_K_AES.rsp",
        "PQCsignKAT_SNOVA_III_B_AES.rsp",
        "PQCsignKAT_SNOVA_III_S_AES.rsp",
        "PQCsignKAT_SNOVA_V_K_AES.rsp",
        "PQCsignKAT_SNOVA_V_B_AES.rsp",
        "PQCsignKAT_SNOVA_V_S_AES.rsp",
    };

    // The public key and signature lengths of Table 5 of the round 3 specification, in the order of
    // PARAMETER_SETS; each AES set has the lengths of its SHAKE twin. liboqs's sig_snova.h gives the same.
    private static final int[][] LENGTHS = new int[][]{
        {376, 528}, {656, 388}, {1016, 272}, {912, 688}, {1416, 532}, {2032, 456}, {1216, 896}, {1891, 691},
        {2716, 591},
    };

    // The KATs are split by public-key expansion (SHAKE128, the default, or AES-128-CTR) into two
    // methods, each run from its own AllTestsSnova* suite so they can run as separate (parallel) forks.
    public void testTestVectors()
        throws Exception
    {
        runKats(false);
    }

    public void testTestVectorsAes()
        throws Exception
    {
        runKats(true);
    }

    public void testParameterSetLengths()
    {
        for (int i = 0; i != PARAMETER_SETS.length; i++)
        {
            SnovaParameters parameters = PARAMETER_SETS[i];
            int[] lengths = LENGTHS[i % LENGTHS.length];
            String name = parameters.getName();

            assertEquals(name, Strings.toUpperCase(files[i].substring("PQCsignKAT_".length(), files[i].length() - 4)));
            assertEquals(name.endsWith("_AES"), !parameters.isPkExpandShake());
            assertEquals(name, lengths[0], parameters.getPublicKeyLength());
            assertEquals(name, 96, parameters.getPrivateKeyLength());
            assertEquals(name, parameters.getO() * parameters.getL() * parameters.getR(), parameters.getM2());
            assertEquals(name, parameters.getL() * parameters.getR() + 2 * parameters.getR(), parameters.getAlpha());

            SnovaKeyPairGenerator kpGen = new SnovaKeyPairGenerator();
            kpGen.init(new SnovaKeyGenerationParameters(new SecureRandom(), parameters));
            AsymmetricCipherKeyPair kp = kpGen.generateKeyPair();

            SnovaSigner signer = new SnovaSigner();
            signer.init(true, kp.getPrivate());
            byte[] msg = Strings.toByteArray("Hello, SNOVA");
            byte[] sig = signer.generateSignature(msg);
            assertEquals(name, lengths[1], sig.length);

            signer.init(false, kp.getPublic());
            assertTrue(name, signer.verifySignature(msg, sig));
        }
    }

    /**
     * The private key carries a hash of the public key, which the signer absorbs into the signed
     * hash without checking it: a private key whose hash is altered signs, but its signatures do not
     * verify under the public key. It gives no public key either: the public key its seeds give does not
     * hash to the hash it holds.
     */
    public void testTamperedPublicKeyHash()
    {
        SnovaParameters parameters = SnovaParameters.SNOVA_I_S;
        byte[] msg = Strings.toByteArray("public key hash");

        SnovaKeyPairGenerator kpGen = new SnovaKeyPairGenerator();
        kpGen.init(new SnovaKeyGenerationParameters(new SecureRandom(), parameters));
        AsymmetricCipherKeyPair kp = kpGen.generateKeyPair();
        byte[] sk = ((SnovaPrivateKeyParameters)kp.getPrivate()).getEncoded();

        // the private key is the 16-byte public seed, the 32-byte private seed and the 48-byte hash
        for (int off = 48; off < sk.length; off += 7)
        {
            byte[] tampered = Arrays.clone(sk);
            tampered[off] ^= 0x01;

            SnovaPrivateKeyParameters tamperedKey = new SnovaPrivateKeyParameters(parameters, tampered);
            SnovaSigner signer = new SnovaSigner();
            signer.init(true, new ParametersWithRandom(tamperedKey, new SecureRandom()));
            byte[] sig = signer.generateSignature(msg);

            signer.init(false, kp.getPublic());
            assertFalse("byte " + off, signer.verifySignature(msg, sig));

            try
            {
                tamperedKey.getPublicKeyParameters();
                fail("byte " + off + ": public key derived");
            }
            catch (IllegalStateException e)
            {
                assertEquals("'privateKey' does not hold the hash of the public key its seeds give", e.getMessage());
            }
        }

        // positive control: the untampered key
        SnovaSigner signer = new SnovaSigner();
        signer.init(true, kp.getPrivate());
        byte[] sig = signer.generateSignature(msg);
        signer.init(false, kp.getPublic());
        assertTrue(signer.verifySignature(msg, sig));
    }

    /**
     * A signature of full length that is not the one signed does not verify: one nibble of the
     * variables changed, one byte of the salt changed, another message, or another key of the same
     * parameter set. The sets cover l = r = 4, l = 4 with r = 6, l = r = 5 and AES expansion.
     */
    public void testAlteredSignatures()
    {
        SnovaParameters[] sets = new SnovaParameters[]
        {
            SnovaParameters.SNOVA_I_S, SnovaParameters.SNOVA_III_B, SnovaParameters.SNOVA_V_S,
            SnovaParameters.SNOVA_V_K_AES
        };
        byte[] msg = Strings.toByteArray("altered signatures");
        SecureRandom random = new SecureRandom();

        for (int i = 0; i != sets.length; i++)
        {
            SnovaParameters parameters = sets[i];
            String name = parameters.getName();

            AsymmetricCipherKeyPair kp = generateKeyPair(parameters, random);
            SnovaSigner signer = new SnovaSigner();
            signer.init(true, new ParametersWithRandom(kp.getPrivate(), random));
            byte[] sig = signer.generateSignature(msg);

            signer.init(false, kp.getPublic());
            assertTrue(name, signer.verifySignature(msg, sig));

            // the first, a middle and the last byte of the variables, each nibble in turn
            int saltOff = sig.length - parameters.getSaltLength();
            int[] offsets = new int[]{ 0, saltOff / 2, saltOff - 1 };
            for (int j = 0; j != offsets.length; j++)
            {
                assertFalse(name + " low nibble of byte " + offsets[j],
                    signer.verifySignature(msg, alter(sig, offsets[j], 0x01)));
                assertFalse(name + " high nibble of byte " + offsets[j],
                    signer.verifySignature(msg, alter(sig, offsets[j], 0x10)));
            }

            assertFalse(name + " first salt byte", signer.verifySignature(msg, alter(sig, saltOff, 0x01)));
            assertFalse(name + " last salt byte", signer.verifySignature(msg, alter(sig, sig.length - 1, 0x80)));
            assertFalse(name + " another message", signer.verifySignature(Strings.toByteArray("another message"), sig));

            signer.init(false, generateKeyPair(parameters, random).getPublic());
            assertFalse(name + " another key", signer.verifySignature(msg, sig));
        }
    }

    /**
     * One signer, initialised in turn with keys of another parameter set and then of the first set
     * again, signs and verifies under each.
     */
    public void testSignerReinitialisation()
    {
        SnovaParameters[] sets = new SnovaParameters[]
        {
            SnovaParameters.SNOVA_I_S, SnovaParameters.SNOVA_V_S_AES, SnovaParameters.SNOVA_I_S
        };
        byte[] msg = Strings.toByteArray("reinitialisation");
        SecureRandom random = new SecureRandom();
        SnovaSigner signer = new SnovaSigner();

        for (int i = 0; i != sets.length; i++)
        {
            AsymmetricCipherKeyPair kp = generateKeyPair(sets[i], random);
            signer.init(true, new ParametersWithRandom(kp.getPrivate(), random));
            byte[] sig = signer.generateSignature(msg);

            signer.init(false, kp.getPublic());
            assertTrue(sets[i].getName(), signer.verifySignature(msg, sig));
        }
    }

    /**
     * An init that fails, here on parameters of the wrong kind, leaves the signer without a key: it
     * neither signs with nor verifies under the key of the init before it.
     */
    public void testFailedInitClearsKey()
    {
        SnovaParameters parameters = SnovaParameters.SNOVA_I_S;
        byte[] msg = Strings.toByteArray("failed init");
        SecureRandom random = new SecureRandom();
        AsymmetricCipherKeyPair kp = generateKeyPair(parameters, random);

        SnovaSigner signer = new SnovaSigner();
        signer.init(true, new ParametersWithRandom(kp.getPrivate(), random));
        byte[] sig = signer.generateSignature(msg);
        try
        {
            signer.init(true, new ParametersWithRandom(kp.getPublic(), random));
            fail("public key accepted for signing");
        }
        catch (ClassCastException e)
        {
            // expected
        }
        try
        {
            signer.generateSignature(msg);
            fail("signed with the key of the earlier init");
        }
        catch (IllegalStateException e)
        {
            assertEquals("SNOVA signer not initialised for signing", e.getMessage());
        }

        signer.init(false, kp.getPublic());
        assertTrue(signer.verifySignature(msg, sig));
        try
        {
            signer.init(false, kp.getPrivate());
            fail("private key accepted for verification");
        }
        catch (ClassCastException e)
        {
            // expected
        }
        try
        {
            signer.verifySignature(msg, sig);
            fail("verified under the key of the earlier init");
        }
        catch (IllegalStateException e)
        {
            assertEquals("SNOVA signer not initialised for verification", e.getMessage());
        }
    }

    /**
     * A SubjectPublicKeyInfo holds the public key itself as its BIT STRING, with no algorithm parameters,
     * the form oqs-provider writes under the identifiers it uses for SNOVA, for every parameter set: the
     * BIT STRING is the public key of the set's first KAT entry, of the length liboqs gives. It reads back
     * as the same key, and the key wrapped in an OCTET STRING is refused.
     */
    public void testSubjectPublicKeyInfoEncoding()
        throws Exception
    {
        for (int i = 0; i != PARAMETER_SETS.length; i++)
        {
            SnovaParameters parameters = PARAMETER_SETS[i];
            String name = parameters.getName();
            byte[] pk = katPublicKey(files[i]);
            assertEquals(name + ": KAT public key length", LENGTHS[i % LENGTHS.length][0], pk.length);

            SubjectPublicKeyInfo keyInfo = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(
                new SnovaPublicKeyParameters(parameters, pk));
            assertNull(name + ": algorithm parameters present", keyInfo.getAlgorithm().getParameters());
            assertTrue(name + ": the BIT STRING is not the public key itself",
                Arrays.areEqual(pk, keyInfo.getPublicKeyData().getOctets()));

            SnovaPublicKeyParameters decoded = (SnovaPublicKeyParameters)PublicKeyFactory.createKey(keyInfo.getEncoded());
            assertSame(name, parameters, decoded.getParameters());
            assertTrue(name, Arrays.areEqual(pk, decoded.getEncoded()));

            SubjectPublicKeyInfo wrapped = new SubjectPublicKeyInfo(keyInfo.getAlgorithm(), new DEROctetString(pk));
            try
            {
                PublicKeyFactory.createKey(wrapped);
                fail(name + ": public key wrapped in an OCTET STRING read");
            }
            catch (IllegalArgumentException e)
            {
                // expected: the wrapped key is longer than a public key
                assertEquals(name, "'publicKey' has invalid length", e.getMessage());
            }
        }
    }

    // the public key of the first entry of a KAT file
    private static byte[] katPublicKey(String file)
        throws IOException
    {
        BufferedReader bin = new BufferedReader(new InputStreamReader(
            TestResourceFinder.findTestResource("pqc/crypto/snova/round3", file)));
        try
        {
            String line;
            while ((line = bin.readLine()) != null)
            {
                line = line.trim();
                if (line.startsWith("pk = "))
                {
                    return Hex.decode(line.substring("pk = ".length()));
                }
            }
        }
        finally
        {
            bin.close();
        }
        throw new IllegalStateException(file + " has no public key");
    }

    /**
     * A private key gives its public key: the one it was constructed with, or else the one its seeds
     * give. A public key given with a private key must be its own: of the same parameter set, hashing to
     * its hash of the public key and the one its seeds give, so a private key whose private seed is
     * altered, or which is read as a key of its AES or SHAKE twin, is refused with its public key.
     */
    public void testPrivateKeyPublicKey()
    {
        SecureRandom random = new SecureRandom();

        for (int i = 0; i != PARAMETER_SETS.length; i++)
        {
            SnovaParameters parameters = PARAMETER_SETS[i];
            String name = parameters.getName();
            AsymmetricCipherKeyPair kp = generateKeyPair(parameters, random);
            SnovaPublicKeyParameters pub = (SnovaPublicKeyParameters)kp.getPublic();
            SnovaPrivateKeyParameters priv = (SnovaPrivateKeyParameters)kp.getPrivate();
            byte[] sk = priv.getEncoded();
            byte[] pk = pub.getEncoded();

            assertTrue(name, Arrays.areEqual(pk, priv.getPublicKeyParameters().getEncoded()));
            assertTrue(name + " derived", Arrays.areEqual(pk,
                new SnovaPrivateKeyParameters(parameters, sk).getPublicKeyParameters().getEncoded()));
            assertTrue(name + " given", Arrays.areEqual(pk,
                new SnovaPrivateKeyParameters(parameters, sk, pub).getPublicKeyParameters().getEncoded()));

            SnovaParameters twin = PARAMETER_SETS[(i + 9) % PARAMETER_SETS.length];
            expectMismatch(name + " twin set", parameters, sk, new SnovaPublicKeyParameters(twin, pk),
                "'publicKey' is of another parameter set");
            expectMismatch(name + " another key", parameters, sk,
                (SnovaPublicKeyParameters)generateKeyPair(parameters, random).getPublic(),
                "'publicKey' is not the public key of 'privateKey'");
            expectMismatch(name + " last byte", parameters, sk,
                new SnovaPublicKeyParameters(parameters, alter(pk, pk.length - 1, 0x01)),
                "'publicKey' is not the public key of 'privateKey'");
            // the public seed and the hash still match: only the seeds' own public key tells them apart
            for (int off = 16; off < 48; off += 5)
            {
                expectMismatch(name + " private seed byte " + off, parameters, alter(sk, off, 0x01), pub,
                    "'publicKey' is not the public key of 'privateKey'");
            }
            expectMismatch(name + " read as " + twin.getName(), twin, sk, new SnovaPublicKeyParameters(twin, pk),
                "'publicKey' is not the public key of 'privateKey'");

            // a public key whose hash a private key carries, but which another public seed starts
            byte[] other = ((SnovaPublicKeyParameters)generateKeyPair(parameters, random).getPublic()).getEncoded();
            byte[] crafted = Arrays.clone(sk);
            SHAKEDigest shake = new SHAKEDigest(256);
            shake.update(other, 0, other.length);
            shake.doFinal(crafted, 48, 48);
            expectMismatch(name + " public seed", parameters, crafted, new SnovaPublicKeyParameters(parameters, other),
                "'publicKey' is not the public key of 'privateKey'");
        }
    }

    /**
     * A PKCS#8 private key holds the 96-byte private key alone in an OCTET STRING, the form BC has always
     * written for SNOVA and the one oqs-provider writes when built with NOPUBKEY_IN_PRIVKEY, for every
     * parameter set. It is read back as the same key, which derives its public key from its seeds, and
     * writes back the same. The private key followed by the public key, the form oqs-provider's default
     * build writes, is refused, as is a private key one byte short or one byte over. Signing takes the
     * private key's hash of its public key on trust, so a private key whose seeds or hash are altered, or
     * which is read under the identifier of its AES or SHAKE twin, whose expansion of the public seed
     * gives another public key, is refused as inconsistent rather than read as a key whose signatures do
     * not verify.
     */
    public void testPrivateKeyInfoEncoding()
        throws Exception
    {
        SecureRandom random = new SecureRandom();

        for (int i = 0; i != PARAMETER_SETS.length; i++)
        {
            SnovaParameters parameters = PARAMETER_SETS[i];
            String name = parameters.getName();
            AsymmetricCipherKeyPair kp = generateKeyPair(parameters, random);
            byte[] sk = ((SnovaPrivateKeyParameters)kp.getPrivate()).getEncoded();
            byte[] pk = ((SnovaPublicKeyParameters)kp.getPublic()).getEncoded();

            PrivateKeyInfo keyInfo = PrivateKeyInfoFactory.createPrivateKeyInfo(kp.getPrivate());
            assertNull(name + ": algorithm parameters present", keyInfo.getPrivateKeyAlgorithm().getParameters());
            assertTrue(name + ": the private key is not the private key alone",
                Arrays.areEqual(sk, ASN1OctetString.getInstance(keyInfo.parsePrivateKey()).getOctets()));

            SnovaPrivateKeyParameters decoded = (SnovaPrivateKeyParameters)PrivateKeyFactory.createKey(keyInfo.getEncoded());
            assertSame(name, parameters, decoded.getParameters());
            assertTrue(name, Arrays.areEqual(sk, decoded.getEncoded()));
            assertTrue(name + ": the derived public key",
                Arrays.areEqual(pk, decoded.getPublicKeyParameters().getEncoded()));
            assertTrue(name + " written back", Arrays.areEqual(keyInfo.getEncoded(),
                PrivateKeyInfoFactory.createPrivateKeyInfo(decoded).getEncoded()));

            String invalidLength = "'privateKey' has invalid length";
            expectPrivateKeyRefused(name + ": the private key followed by the public key", keyInfo,
                Arrays.concatenate(sk, pk), invalidLength);
            expectPrivateKeyRefused(name + ": one byte short", keyInfo, Arrays.copyOfRange(sk, 0, sk.length - 1),
                invalidLength);
            expectPrivateKeyRefused(name + ": one byte over", keyInfo, Arrays.append(sk, (byte)0), invalidLength);

            // the first and last bytes of the 16-byte public seed, the 32-byte private seed and the hash
            int[] offsets = { 0, 15, 16, 47, 48, sk.length - 1 };
            for (int j = 0; j != offsets.length; j++)
            {
                expectPrivateKeyRefused(name + ": byte " + offsets[j] + " altered", keyInfo,
                    alter(sk, offsets[j], 0x01), "inconsistent " + name + " private key");
            }

            SnovaParameters twin = PARAMETER_SETS[(i + 9) % PARAMETER_SETS.length];
            PrivateKeyInfo twinInfo = PrivateKeyInfoFactory.createPrivateKeyInfo(new SnovaPrivateKeyParameters(twin, sk));
            assertFalse(name + ": test premise: the twin has its own identifier",
                keyInfo.getPrivateKeyAlgorithm().equals(twinInfo.getPrivateKeyAlgorithm()));
            expectPrivateKeyRefused(name + " read as " + twin.getName(), twinInfo,
                "inconsistent " + twin.getName() + " private key");
        }
    }

    private static void expectPrivateKeyRefused(String label, PrivateKeyInfo keyInfo, byte[] octets, String message)
        throws Exception
    {
        expectPrivateKeyRefused(label, new PrivateKeyInfo(keyInfo.getPrivateKeyAlgorithm(), new DEROctetString(octets)),
            message);
    }

    private static void expectPrivateKeyRefused(String label, PrivateKeyInfo keyInfo, String message)
        throws Exception
    {
        try
        {
            PrivateKeyFactory.createKey(keyInfo);
            fail(label + " read");
        }
        catch (IllegalArgumentException e)
        {
            assertEquals(label, message, e.getMessage());
            if (message.startsWith("inconsistent"))
            {
                // the cause says what was inconsistent
                assertEquals(label, "'privateKey' does not hold the hash of the public key its seeds give",
                    e.getCause().getMessage());
            }
        }
    }

    private static void expectMismatch(String label, SnovaParameters parameters, byte[] sk,
                                       SnovaPublicKeyParameters pub, String message)
    {
        try
        {
            new SnovaPrivateKeyParameters(parameters, sk, pub);
            fail(label + ": mismatched public key accepted");
        }
        catch (IllegalArgumentException e)
        {
            assertEquals(label, message, e.getMessage());
        }
    }

    private static byte[] alter(byte[] sig, int off, int mask)
    {
        byte[] altered = Arrays.clone(sig);
        altered[off] ^= (byte)mask;
        return altered;
    }

    private static AsymmetricCipherKeyPair generateKeyPair(SnovaParameters parameters, SecureRandom random)
    {
        SnovaKeyPairGenerator kpGen = new SnovaKeyPairGenerator();
        kpGen.init(new SnovaKeyGenerationParameters(random, parameters));
        return kpGen.generateKeyPair();
    }

    /**
     * Run the KAT files of the sets with AES-128-CTR public-key expansion, or those without.
     */
    private static void runKats(boolean aes)
        throws Exception
    {
        int n = 0;
        for (int i = 0; i != files.length; i++)
        {
            if (files[i].endsWith("_AES.rsp") == aes)
            {
                n++;
            }
        }
        final SnovaParameters[] paramSets = new SnovaParameters[n];
        String[] katFiles = new String[n];
        n = 0;
        for (int i = 0; i != files.length; i++)
        {
            if (files[i].endsWith("_AES.rsp") == aes)
            {
                paramSets[n] = PARAMETER_SETS[i];
                katFiles[n++] = files[i];
            }
        }

        long start = System.currentTimeMillis();
        TestUtils.testTestVector(true, true, false, "pqc/crypto/snova/round3", katFiles, new TestUtils.SignerOperation()
        {
            @Override
            public SecureRandom getSecureRandom(byte[] seed)
            {
                return new NISTSecureRandom(seed, null);
            }

            @Override
            public AsymmetricCipherKeyPairGenerator getAsymmetricCipherKeyPairGenerator(int fileIndex, SecureRandom random)
            {
                SnovaParameters parameters = paramSets[fileIndex];

                SnovaKeyPairGenerator kpGen = new SnovaKeyPairGenerator();
                kpGen.init(new SnovaKeyGenerationParameters(random, parameters));
                return kpGen;
            }

            @Override
            public byte[] getPublicKeyEncoded(CipherParameters pubParams)
            {
                return ((SnovaPublicKeyParameters)pubParams).getEncoded();
            }

            @Override
            public byte[] getPrivateKeyEncoded(CipherParameters privParams)
            {
                return ((SnovaPrivateKeyParameters)privParams).getEncoded();
            }

            @Override
            public Signer getSigner()
            {
                return null;
            }

            @Override
            public MessageSigner getMessageSigner()
            {
                return new SnovaSigner();
            }

            // the KAT files record the NIST crypto_sign "sm" envelope,
            // signature || message; the signer returns the bare signature.
            @Override
            public byte[] toVectorSignature(byte[] signature, byte[] message)
            {
                return Arrays.concatenate(signature, message);
            }
        });
        long end = System.currentTimeMillis();
        System.out.println("time cost: " + (end - start) + "\n");
    }
}
