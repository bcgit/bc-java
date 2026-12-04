package org.bouncycastle.pqc.crypto.test;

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
import org.bouncycastle.pqc.crypto.MessageSigner;
import org.bouncycastle.pqc.crypto.mayo.MayoKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.mayo.MayoKeyPairGenerator;
import org.bouncycastle.pqc.crypto.mayo.MayoParameters;
import org.bouncycastle.pqc.crypto.mayo.MayoPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.mayo.MayoPublicKeyParameters;
import org.bouncycastle.pqc.crypto.mayo.MayoSigner;
import org.bouncycastle.pqc.crypto.util.PrivateKeyFactory;
import org.bouncycastle.pqc.crypto.util.PrivateKeyInfoFactory;
import org.bouncycastle.pqc.crypto.util.PublicKeyFactory;
import org.bouncycastle.pqc.crypto.util.SubjectPublicKeyInfoFactory;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Strings;

public class MayoTest
    extends TestCase
{
    public static void main(String[] args)
        throws Exception
    {
        MayoTest test = new MayoTest();
        test.testTestVectors();
        test.testRandomSignVerify();
        test.testWrongModeIsRejected();
        test.testSubjectPublicKeyInfoEncoding();
        test.testPrivateKeyPublicKey();
        test.testPrivateKeyInfoEncoding();
    }

    private static final MayoParameters[] PARAMETER_SETS = new MayoParameters[]
        {
            MayoParameters.mayo1,
            MayoParameters.mayo2,
            MayoParameters.mayo3,
            MayoParameters.mayo5
        };

    private static final String[] files = new String[]{
        "PQCsignKAT_24_MAYO_1.rsp",
        "PQCsignKAT_24_MAYO_2.rsp",
        "PQCsignKAT_32_MAYO_3.rsp",
        "PQCsignKAT_40_MAYO_5.rsp",
    };


    private static TestUtils.SignerOperation operation()
    {
        return new TestUtils.SignerOperation()
        {
            @Override
            public SecureRandom getSecureRandom(byte[] seed)
            {
                return new NISTSecureRandom(seed, null);
            }

            @Override
            public AsymmetricCipherKeyPairGenerator getAsymmetricCipherKeyPairGenerator(int fileIndex, SecureRandom random)
            {
                MayoParameters parameters = PARAMETER_SETS[fileIndex];

                MayoKeyPairGenerator kpGen = new MayoKeyPairGenerator();
                kpGen.init(new MayoKeyGenerationParameters(random, parameters));
                return kpGen;
            }

            @Override
            public byte[] getPublicKeyEncoded(CipherParameters pubParams)
            {
                return ((MayoPublicKeyParameters)pubParams).getEncoded();
            }

            @Override
            public byte[] getPrivateKeyEncoded(CipherParameters privParams)
            {
                return ((MayoPrivateKeyParameters)privParams).getEncoded();
            }

            @Override
            public Signer getSigner()
            {
                return null;
            }

            @Override
            public MessageSigner getMessageSigner()
            {
                return new MayoSigner();
            }

            // the KAT files record the NIST crypto_sign "sm" envelope,
            // signature || message; the signer returns the bare signature.
            @Override
            public byte[] toVectorSignature(byte[] signature, byte[] message)
            {
                return Arrays.concatenate(signature, message);
            }
        };
    }

    public void testTestVectors()
        throws Exception
    {
        long start = System.currentTimeMillis();
        TestUtils.testTestVector(true, true, false, "pqc/crypto/mayo/round3", files, operation());
        long end = System.currentTimeMillis();
        System.out.println("time cost: " + (end - start) +"\n");
    }

    /**
     * One round trip per parameter set on a key pair and a message the run draws for itself,
     * so that the paths a signature takes differ from run to run rather than being the ones
     * the vector files fixed. See {@link TestUtils#testRandomSignVerify(boolean, int, int,
     * TestUtils.SignerOperation)}. MAYO restarts its signing attempt when the linear system it
     * builds does not solve: nine of the 400 vectors do so once, eight of MAYO-1's and one of
     * MAYO-3's, and a MAYO-1 signature drawn here does so about one time in fourteen.
     */
    public void testRandomSignVerify()
        throws Exception
    {
        TestUtils.testRandomSignVerify(false, PARAMETER_SETS.length, 1, operation());
    }

    /**
     * Signing with a signer that holds no private key, or verifying with one that holds no
     * public key, is refused with IllegalStateException rather than failing on the absent key
     * with a NullPointerException - before any init, and after an init for the other mode.
     */
    public void testWrongModeIsRejected()
    {
        MayoKeyPairGenerator kpGen = new MayoKeyPairGenerator();
        kpGen.init(new MayoKeyGenerationParameters(new SecureRandom(), MayoParameters.mayo1));
        AsymmetricCipherKeyPair kp = kpGen.generateKeyPair();
        byte[] msg = Strings.toByteArray("wrong mode");

        MayoSigner signer = new MayoSigner();
        assertSignRefused(signer, msg);
        assertVerifyRefused(signer, msg);

        signer.init(false, kp.getPublic());
        assertSignRefused(signer, msg);

        signer.init(true, kp.getPrivate());
        assertVerifyRefused(signer, msg);
        byte[] sig = signer.generateSignature(msg);

        signer.init(false, kp.getPublic());
        assertTrue(signer.verifySignature(msg, sig));
    }

    /**
     * A SubjectPublicKeyInfo holds the public key itself as its BIT STRING, the form oqs-provider
     * writes under the Open Quantum Safe identifiers, for every parameter set, and the key wrapped in an
     * OCTET STRING is refused.
     */
    public void testSubjectPublicKeyInfoEncoding()
        throws Exception
    {
        SecureRandom random = new SecureRandom();

        for (int i = 0; i != PARAMETER_SETS.length; i++)
        {
            MayoParameters parameters = PARAMETER_SETS[i];
            String name = parameters.getName();
            byte[] pk = new byte[parameters.getCpkBytes()];
            random.nextBytes(pk);

            SubjectPublicKeyInfo keyInfo = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(
                new MayoPublicKeyParameters(parameters, pk));
            assertNull(name + ": algorithm parameters present", keyInfo.getAlgorithm().getParameters());
            assertTrue(name + ": the BIT STRING is not the public key itself",
                Arrays.areEqual(pk, keyInfo.getPublicKeyData().getOctets()));

            MayoPublicKeyParameters decoded = (MayoPublicKeyParameters)PublicKeyFactory.createKey(keyInfo);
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
                assertEquals(name, "'p' has invalid length", e.getMessage());
            }
        }
    }

    /**
     * A private key gives its public key: the one it was constructed with, or else the one its seed
     * gives. A public key given with a private key must be its own: of the same parameter set and the
     * one its seed gives, so a public key with any byte altered, another key's public key, or the
     * public key with an altered seed is refused.
     */
    public void testPrivateKeyPublicKey()
    {
        SecureRandom random = new SecureRandom();

        for (int i = 0; i != PARAMETER_SETS.length; i++)
        {
            MayoParameters parameters = PARAMETER_SETS[i];
            String name = parameters.getName();
            AsymmetricCipherKeyPair kp = generateKeyPair(parameters, random);
            MayoPublicKeyParameters pub = (MayoPublicKeyParameters)kp.getPublic();
            MayoPrivateKeyParameters priv = (MayoPrivateKeyParameters)kp.getPrivate();
            byte[] sk = priv.getEncoded();
            byte[] pk = pub.getEncoded();

            assertTrue(name + " generated", Arrays.areEqual(pk, priv.getPublicKeyParameters().getEncoded()));
            MayoPrivateKeyParameters derived = new MayoPrivateKeyParameters(parameters, sk);
            assertTrue(name + " derived", Arrays.areEqual(pk, derived.getPublicKeyParameters().getEncoded()));
            assertSame(name + " derived once", derived.getPublicKeyParameters(), derived.getPublicKeyParameters());
            assertTrue(name + " given", Arrays.areEqual(pk,
                new MayoPrivateKeyParameters(parameters, sk, pub).getPublicKeyParameters().getEncoded()));
            assertTrue(name + " none given", Arrays.areEqual(pk,
                new MayoPrivateKeyParameters(parameters, sk, null).getPublicKeyParameters().getEncoded()));

            MayoParameters other = PARAMETER_SETS[(i + 1) % PARAMETER_SETS.length];
            expectMismatch(name + " other set", parameters, sk,
                (MayoPublicKeyParameters)generateKeyPair(other, random).getPublic(),
                "'publicKey' is of another parameter set");
            expectMismatch(name + " another key", parameters, sk,
                (MayoPublicKeyParameters)generateKeyPair(parameters, random).getPublic(),
                "'publicKey' is not the public key of 'seed_sk'");
            // the public seed at the head of the key, and the packed Upper(P3) after it
            for (int off = 0; off < pk.length; off += 97)
            {
                expectMismatch(name + " public key byte " + off, parameters, sk,
                    new MayoPublicKeyParameters(parameters, alter(pk, off, 0x01)),
                    "'publicKey' is not the public key of 'seed_sk'");
            }
            expectMismatch(name + " last public key byte", parameters, sk,
                new MayoPublicKeyParameters(parameters, alter(pk, pk.length - 1, 0x80)),
                "'publicKey' is not the public key of 'seed_sk'");
            for (int off = 0; off < sk.length; off++)
            {
                expectMismatch(name + " seed byte " + off, parameters, alter(sk, off, 0x01), pub,
                    "'publicKey' is not the public key of 'seed_sk'");
            }
        }
    }

    /**
     * A PKCS#8 private key holds the private seed alone in an OCTET STRING, the form BC has always written
     * and the one oqs-provider writes when built with NOPUBKEY_IN_PRIVKEY, for every parameter set. It is
     * read back as the same key, which derives its public key from the seed, and writes back the same. The
     * seed followed by the public key, the form oqs-provider's default build writes, is refused, as is a
     * seed one byte short or one byte over.
     */
    public void testPrivateKeyInfoEncoding()
        throws Exception
    {
        SecureRandom random = new SecureRandom();

        for (int i = 0; i != PARAMETER_SETS.length; i++)
        {
            MayoParameters parameters = PARAMETER_SETS[i];
            String name = parameters.getName();
            AsymmetricCipherKeyPair kp = generateKeyPair(parameters, random);
            byte[] sk = ((MayoPrivateKeyParameters)kp.getPrivate()).getEncoded();
            byte[] pk = ((MayoPublicKeyParameters)kp.getPublic()).getEncoded();

            PrivateKeyInfo keyInfo = PrivateKeyInfoFactory.createPrivateKeyInfo(kp.getPrivate());
            assertNull(name + ": algorithm parameters present", keyInfo.getPrivateKeyAlgorithm().getParameters());
            assertTrue(name + ": the private key is not the seed alone",
                Arrays.areEqual(sk, ASN1OctetString.getInstance(keyInfo.parsePrivateKey()).getOctets()));

            MayoPrivateKeyParameters decoded = (MayoPrivateKeyParameters)PrivateKeyFactory.createKey(keyInfo);
            assertSame(name, parameters, decoded.getParameters());
            assertTrue(name, Arrays.areEqual(sk, decoded.getEncoded()));
            assertTrue(name + ": the derived public key",
                Arrays.areEqual(pk, decoded.getPublicKeyParameters().getEncoded()));
            assertTrue(name + " written back", Arrays.areEqual(keyInfo.getEncoded(),
                PrivateKeyInfoFactory.createPrivateKeyInfo(decoded).getEncoded()));

            expectPrivateKeyRefused(name + ": the seed followed by the public key", keyInfo,
                Arrays.concatenate(sk, pk));
            expectPrivateKeyRefused(name + ": one byte short", keyInfo, Arrays.copyOfRange(sk, 0, sk.length - 1));
            expectPrivateKeyRefused(name + ": one byte over", keyInfo, Arrays.append(sk, (byte)0));
        }
    }

    private static void expectPrivateKeyRefused(String label, PrivateKeyInfo keyInfo, byte[] octets)
        throws Exception
    {
        try
        {
            PrivateKeyFactory.createKey(new PrivateKeyInfo(keyInfo.getPrivateKeyAlgorithm(), new DEROctetString(octets)));
            fail(label + " read");
        }
        catch (IllegalArgumentException e)
        {
            assertEquals(label, "'seed_sk' has invalid length", e.getMessage());
        }
    }

    private static void expectMismatch(String label, MayoParameters parameters, byte[] sk,
                                       MayoPublicKeyParameters pub, String message)
    {
        try
        {
            new MayoPrivateKeyParameters(parameters, sk, pub);
            fail(label + ": mismatched public key accepted");
        }
        catch (IllegalArgumentException e)
        {
            assertEquals(label, message, e.getMessage());
        }
    }

    private static byte[] alter(byte[] buf, int off, int mask)
    {
        byte[] altered = Arrays.clone(buf);
        altered[off] ^= (byte)mask;
        return altered;
    }

    private static AsymmetricCipherKeyPair generateKeyPair(MayoParameters parameters, SecureRandom random)
    {
        MayoKeyPairGenerator kpGen = new MayoKeyPairGenerator();
        kpGen.init(new MayoKeyGenerationParameters(random, parameters));
        return kpGen.generateKeyPair();
    }

    private static void assertSignRefused(MayoSigner signer, byte[] msg)
    {
        try
        {
            signer.generateSignature(msg);
            fail("generateSignature succeeded without a private key");
        }
        catch (IllegalStateException e)
        {
            assertEquals("MayoSigner not initialised for signing", e.getMessage());
        }
    }

    private static void assertVerifyRefused(MayoSigner signer, byte[] msg)
    {
        try
        {
            signer.verifySignature(msg, new byte[MayoParameters.mayo1.getSigBytes()]);
            fail("verifySignature succeeded without a public key");
        }
        catch (IllegalStateException e)
        {
            assertEquals("MayoSigner not initialised for verification", e.getMessage());
        }
    }
}
