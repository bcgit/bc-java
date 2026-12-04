package org.bouncycastle.pqc.crypto.test;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import junit.framework.Assert;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.AsymmetricCipherKeyPairGenerator;
import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.EncapsulatedSecretExtractor;
import org.bouncycastle.crypto.EncapsulatedSecretGenerator;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.Signer;
import org.bouncycastle.crypto.digests.SHA224Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA384Digest;
import org.bouncycastle.crypto.digests.SHA3Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.digests.SHA512tDigest;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.pqc.crypto.MessageSigner;
import org.bouncycastle.pqc.crypto.util.PrivateKeyFactory;
import org.bouncycastle.pqc.crypto.util.PrivateKeyInfoFactory;
import org.bouncycastle.pqc.crypto.util.PublicKeyFactory;
import org.bouncycastle.pqc.crypto.util.SubjectPublicKeyInfoFactory;
import org.bouncycastle.test.TestResourceFinder;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.encoders.Hex;

class TestUtils
{
    /**
     * Read an ACVP-derived "key = value" vector file, one map per blank-line separated block.
     */
    static List readVectors(String homeDir, String fileName)
        throws IOException
    {
        BufferedReader bin = new BufferedReader(new InputStreamReader(
            TestResourceFinder.findTestResource(homeDir, fileName)));
        List vectors = new ArrayList();
        Map buf = new HashMap();
        String line;
        while ((line = bin.readLine()) != null)
        {
            line = line.trim();
            if (line.startsWith("#"))
            {
                continue;
            }
            if (line.length() == 0)
            {
                if (!buf.isEmpty())
                {
                    vectors.add(buf);
                    buf = new HashMap();
                }
                continue;
            }
            int a = line.indexOf("=");
            if (a > -1)
            {
                buf.put(line.substring(0, a).trim(), line.substring(a + 1).trim());
            }
        }
        if (!buf.isEmpty())
        {
            vectors.add(buf);
        }
        bin.close();
        return vectors;
    }

    static byte[] preHash(String hashAlg, byte[] message)
    {
        Digest digest = createPreHashDigest(hashAlg);
        byte[] hash = new byte[digest.getDigestSize()];
        digest.update(message, 0, message.length);
        digest.doFinal(hash, 0);
        return hash;
    }

    /**
     * Map an ACVP hashAlg name to its digest.
     */
    static Digest createPreHashDigest(String acvpName)
    {
        if (acvpName.equals("SHA2-224"))
        {
            return new SHA224Digest();
        }
        if (acvpName.equals("SHA2-256"))
        {
            return new SHA256Digest();
        }
        if (acvpName.equals("SHA2-384"))
        {
            return new SHA384Digest();
        }
        if (acvpName.equals("SHA2-512"))
        {
            return new SHA512Digest();
        }
        if (acvpName.equals("SHA2-512/224"))
        {
            return new SHA512tDigest(224);
        }
        if (acvpName.equals("SHA2-512/256"))
        {
            return new SHA512tDigest(256);
        }
        if (acvpName.startsWith("SHA3-"))
        {
            return new SHA3Digest(Integer.parseInt(acvpName.substring(5)));
        }
        if (acvpName.startsWith("SHAKE-"))
        {
            return new SHAKEDigest(Integer.parseInt(acvpName.substring(6)));
        }
        throw new IllegalArgumentException("unknown ACVP hash: " + acvpName);
    }

    static boolean parseBoolean(String value)
    {
        return "true".equalsIgnoreCase(value);
    }

    public abstract static class SignerOperation
    {
        public abstract SecureRandom getSecureRandom(byte[] seed);

        public abstract AsymmetricCipherKeyPairGenerator getAsymmetricCipherKeyPairGenerator(int fileIndex, SecureRandom random);

        public abstract byte[] getPublicKeyEncoded(CipherParameters pubParams);

        public abstract byte[] getPrivateKeyEncoded(CipherParameters privParams);

        public abstract Signer getSigner();

        public abstract MessageSigner getMessageSigner();

        public CipherParameters setSignParameters(CipherParameters privParams, SecureRandom random)
        {
            return new ParametersWithRandom(privParams, random);
        }

        public CipherParameters setVerifyParameters(CipherParameters pubParams, CipherParameters privParams)
        {
            return pubParams;
        }

        /**
         * Rebuild the value the KAT file records from the signature
         * generateSignature() returned. The default is the identity - the file
         * records the signature itself. A scheme whose vectors record the NIST
         * crypto_sign "sm" (signed message) envelope overrides this to wrap the
         * signature the way the reference harness did, so that the signer itself
         * can return the bare signature. FalconTest does the same reconstruction
         * inline, Falcon's envelope being too involved to express here.
         */
        public byte[] toVectorSignature(byte[] signature, byte[] message)
        {
            return signature;
        }
    }

    public interface KeyEncapsulationOperation
    {
        SecureRandom getSecureRandom(byte[] seed);

        AsymmetricCipherKeyPairGenerator getAsymmetricCipherKeyPairGenerator(int fileIndex, SecureRandom random);

        byte[] getPublicKeyEncoded(AsymmetricKeyParameter pubParams);

        byte[] getPrivateKeyEncoded(AsymmetricKeyParameter privParams);

        EncapsulatedSecretGenerator getKEMGenerator(SecureRandom random);

        EncapsulatedSecretExtractor getKEMExtractor(AsymmetricKeyParameter privParams);

        int getSessionKeySize();
    }

    /**
     * TEMPORARY (SQIsign port): keygen-only variant. Runs the same KAT-parsing
     * loop as the full {@link #testTestVector(boolean, boolean, boolean, String,
     * String[], SignerOperation)} but stops after the pk/sk equality check.
     * Used while the SQIsign sign / verify engine is being ported piece by
     * piece. Once the engine is complete, callers should switch to the full
     * variant and this method can be removed.
     */
    public static void testTestVectorKeygenOnly(boolean sampleOnly, boolean enableFactory, String homeDir, String[] files, SignerOperation operation)
        throws Exception
    {
        for (int fileIndex = 0; fileIndex != files.length; fileIndex++)
        {
            String name = files[fileIndex];

            InputStream src = TestResourceFinder.findTestResource(homeDir, name);
            BufferedReader bin = new BufferedReader(new InputStreamReader(src));

            String line;
            HashMap<String, String> buf = new HashMap<String, String>();
            TestSampler sampler = sampleOnly ? new TestSampler() : null;
            while ((line = bin.readLine()) != null)
            {
                line = line.trim();

                if (line.startsWith("#"))
                {
                    continue;
                }
                if (line.length() == 0)
                {
                    if (buf.size() > 0)
                    {
                        String count = (String)buf.get("count");
                        if (sampler != null && sampler.skipTest(count))
                        {
                            continue;
                        }

                        byte[] seed = Hex.decode((String)buf.get("seed"));
                        byte[] pk = Hex.decode((String)buf.get("pk"));
                        byte[] sk = Hex.decode((String)buf.get("sk"));

                        SecureRandom random = operation.getSecureRandom(seed);

                        AsymmetricCipherKeyPairGenerator kpGen = operation.getAsymmetricCipherKeyPairGenerator(fileIndex, random);

                        AsymmetricCipherKeyPair kp = kpGen.generateKeyPair();
                        AsymmetricKeyParameter pubParams;
                        CipherParameters privParams;
                        if (enableFactory)
                        {
                            pubParams = PublicKeyFactory.createKey(
                                SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(kp.getPublic()));
                            privParams = PrivateKeyFactory.createKey(
                                PrivateKeyInfoFactory.createPrivateKeyInfo(kp.getPrivate()));
                        }
                        else
                        {
                            pubParams = kp.getPublic();
                            privParams = kp.getPrivate();
                        }

                        Assert.assertTrue(name + ": public key", Arrays.areEqual(pk, operation.getPublicKeyEncoded(pubParams)));
                        Assert.assertTrue(name + ": secret key", Arrays.areEqual(sk, operation.getPrivateKeyEncoded(privParams)));
                        System.out.println("Count " + count + " keygen pass");
                    }
                    buf.clear();
                    continue;
                }

                int a = line.indexOf("=");
                if (a > -1)
                {
                    buf.put(line.substring(0, a).trim(), line.substring(a + 1).trim());
                }
            }
        }
    }

    public static void testTestVector(boolean sampleOnly, boolean enableFactory, boolean isSigner, String homeDir, String[] files, SignerOperation operation)
        throws Exception
    {
        for (int fileIndex = 0; fileIndex != files.length; fileIndex++)
        {
            String name = files[fileIndex];

            InputStream src = TestResourceFinder.findTestResource(homeDir, name);
            BufferedReader bin = new BufferedReader(new InputStreamReader(src));

            String line;
            HashMap<String, String> buf = new HashMap<String, String>();
            TestSampler sampler = sampleOnly ? new TestSampler() : null;
            while ((line = bin.readLine()) != null)
            {
                line = line.trim();

                if (line.startsWith("#"))
                {
                    continue;
                }
                if (line.length() == 0)
                {
                    if (buf.size() > 0)
                    {
                        String count = (String)buf.get("count");
                        if (sampler != null && sampler.skipTest(count))
                        {
                            continue;
                        }

                        byte[] seed = Hex.decode((String)buf.get("seed"));
                        byte[] pk = Hex.decode((String)buf.get("pk"));
                        byte[] sk = Hex.decode((String)buf.get("sk"));
                        byte[] message = Hex.decode((String)buf.get("msg"));
                        byte[] signature = Hex.decode((String)(buf.get("sm") == null ? buf.get("sig") : buf.get("sm")));

                        SecureRandom random = operation.getSecureRandom(seed);

                        AsymmetricCipherKeyPairGenerator kpGen = operation.getAsymmetricCipherKeyPairGenerator(fileIndex, random);

                        //
                        // Generate keys and test.
                        //
                        AsymmetricCipherKeyPair kp = kpGen.generateKeyPair();
                        CipherParameters pubParams, privParams;
                        if (enableFactory)
                        {
                            pubParams = PublicKeyFactory.createKey(
                                SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(kp.getPublic()));
                            privParams = PrivateKeyFactory.createKey(
                                PrivateKeyInfoFactory.createPrivateKeyInfo(kp.getPrivate()));
                        }
                        else
                        {
                            pubParams = kp.getPublic();
                            privParams = kp.getPrivate();
                        }

                        Assert.assertTrue(name + ": public key", Arrays.areEqual(pk, operation.getPublicKeyEncoded(pubParams)));
                        Assert.assertTrue(name + ": secret key", Arrays.areEqual(sk, operation.getPrivateKeyEncoded(privParams)));

                        byte[] sigGenerated;
                        privParams = operation.setSignParameters(privParams, random);
                        pubParams = operation.setVerifyParameters(pubParams, privParams);
                        if (isSigner)
                        {
                            Signer signer = operation.getSigner();
                            signer.init(true, privParams);
                            signer.update(message, 0, message.length);
                            sigGenerated = signer.generateSignature();
                        }
                        else
                        {
                            MessageSigner signer = operation.getMessageSigner();
                            signer.init(true, privParams);
                            sigGenerated = signer.generateSignature(message);
                        }
//                        for (int i = 0; i < sigGenerated.length; i++)
//                        {
//                            if (sigGenerated[i] != signature[i])
//                            {
//                                System.out.println(i + " " + sigGenerated[i] + " " + signature[i]);
//                            }
//                        }
                        Assert.assertTrue(Arrays.areEqual(operation.toVectorSignature(sigGenerated, message), signature));

                        if (isSigner)
                        {
                            Signer signer = operation.getSigner();
                            signer.init(false, pubParams);
                            signer.update(message, 0, message.length);
                            Assert.assertTrue(signer.verifySignature(sigGenerated));
                        }
                        else
                        {
                            MessageSigner signer = operation.getMessageSigner();
                            signer.init(false, pubParams);
                            Assert.assertTrue(signer.verifySignature(message, sigGenerated));
                        }
                        //System.out.println("Count " + count + " pass");
                    }
                    buf.clear();
                    continue;
                }

                int a = line.indexOf("=");
                if (a > -1)
                {
                    buf.put(line.substring(0, a).trim(), line.substring(a + 1).trim());
                }
            }
        }
    }

    /**
     * A sign-and-verify round trip on a freshly generated key pair and a freshly drawn message,
     * over each of an algorithm's parameter sets.
     * <p>
     * The KAT vectors fix their seed, so each one walks the same path through the scheme on
     * every run, for as long as the file exists. What they do not reach is a branch a scheme
     * takes only occasionally - a rejection sampling that has to draw again, a signing attempt
     * that has to be restarted, a length that is one byte shorter than usual - and those are
     * exactly the branches a defect can sit in undisturbed, since every other test agrees to
     * take the same path past it. This draws a seed of its own instead, so the paths differ run
     * to run and a build server accumulates coverage of them over time.
     * <p>
     * That only helps if the one run in a thousand that fails can be worked on, and a run this
     * one drew for itself is gone as soon as it ends. So the failure carries the whole of the
     * case with it: the seed, the public and private key, the message and the signature, all in
     * hex on standard output, which is enough to write the fixed test the fix will need without
     * reproducing anything first. The seed alone reproduces the run in any case - it is the whole
     * of the run's input, the key pair, the message and its length and any randomness the signer
     * consumes all coming from {@link SignerOperation#getSecureRandom(byte[])} over it - and
     * passing it back through
     * {@link #testRandomSignVerify(boolean, int, int, byte[], SignerOperation)} does that.
     *
     * @param isSigner  whether the algorithm's operation supplies a {@link Signer} rather than a
     *                  {@link MessageSigner}, as in {@link #testTestVector}
     * @param paramSets the number of parameter sets to walk; set i is whichever one
     *                  {@code operation.getAsymmetricCipherKeyPairGenerator(i, random)} builds
     * @param runs      the number of round trips per parameter set
     * @param operation the same operation the algorithm's vector test drives
     */
    public static void testRandomSignVerify(boolean isSigner, int paramSets, int runs, SignerOperation operation)
        throws Exception
    {
        // The NIST DRBG every operation here builds its SecureRandom from is seeded with 48
        // bytes, which is also what the vector files record, so a seed printed by this test can
        // be read the same way as one of theirs.
        byte[] seed = new byte[48];

        new SecureRandom().nextBytes(seed);

        testRandomSignVerify(isSigner, paramSets, runs, seed, operation);
    }

    /**
     * {@link #testRandomSignVerify(boolean, int, int, SignerOperation)} over a seed the caller
     * supplies rather than one drawn here, which is how the seed a failure reports is replayed.
     */
    public static void testRandomSignVerify(boolean isSigner, int paramSets, int runs, byte[] seed, SignerOperation operation)
        throws Exception
    {
        String seedHex = Hex.toHexString(seed);

        System.out.println("random sign/verify seed: " + seedHex);

        SecureRandom random = operation.getSecureRandom(seed);

        for (int run = 0; run != runs; run++)
        {
            for (int set = 0; set != paramSets; set++)
            {
                String where = "seed " + seedHex + ", set " + set + ", run " + run;

                // Ten bits of the draw, so the message length varies over 0 to 1023 rather than
                // being one more thing every run agrees on. Zero is a legal message and is left
                // in deliberately.
                byte[] lengthBytes = new byte[2];
                random.nextBytes(lengthBytes);

                byte[] message = new byte[((lengthBytes[0] & 0x03) << 8) | (lengthBytes[1] & 0xFF)];
                random.nextBytes(message);

                AsymmetricCipherKeyPairGenerator kpGen = operation.getAsymmetricCipherKeyPairGenerator(set, random);

                AsymmetricCipherKeyPair kp = kpGen.generateKeyPair();

                CipherParameters privParams = operation.setSignParameters(kp.getPrivate(), random);
                CipherParameters pubParams = operation.setVerifyParameters(kp.getPublic(), privParams);

                byte[] signature = null;
                boolean verified;

                try
                {
                    if (isSigner)
                    {
                        Signer signer = operation.getSigner();
                        signer.init(true, privParams);
                        signer.update(message, 0, message.length);
                        signature = signer.generateSignature();

                        Signer verifier = operation.getSigner();
                        verifier.init(false, pubParams);
                        verifier.update(message, 0, message.length);
                        verified = verifier.verifySignature(signature);
                    }
                    else
                    {
                        MessageSigner signer = operation.getMessageSigner();
                        signer.init(true, privParams);
                        signature = signer.generateSignature(message);

                        MessageSigner verifier = operation.getMessageSigner();
                        verifier.init(false, pubParams);
                        verified = verifier.verifySignature(message, signature);
                    }
                }
                catch (Exception e)
                {
                    reportRandomCase(where + ", threw " + e, operation, kp, message, signature);
                    throw e;
                }

                if (!verified)
                {
                    reportRandomCase(where + ", signature does not verify", operation, kp, message, signature);
                    Assert.fail(where + ": signature does not verify");
                }
            }
        }
    }

    /**
     * Everything {@link #testRandomSignVerify(boolean, int, int, byte[], SignerOperation)} drew
     * for the run that has just failed, so that the run can be written down as a fixed case
     * rather than having to be found again.
     */
    private static void reportRandomCase(String what, SignerOperation operation,
                                         AsymmetricCipherKeyPair kp, byte[] message, byte[] signature)
    {
        System.out.println("random sign/verify FAILED: " + what);
        System.out.println("  msg = " + Hex.toHexString(message));
        System.out.println("  sig = " + (signature == null ? "(none, signing did not return)" : Hex.toHexString(signature)));

        // Last, and guarded: a key that cannot be encoded must not take the rest of the report
        // down with it, the failure above being the one worth reading.
        try
        {
            System.out.println("  pk  = " + Hex.toHexString(operation.getPublicKeyEncoded(kp.getPublic())));
            System.out.println("  sk  = " + Hex.toHexString(operation.getPrivateKeyEncoded(kp.getPrivate())));
        }
        catch (RuntimeException e)
        {
            System.out.println("  keys could not be encoded: " + e);
        }
    }

    public static void testTestVector(boolean alwaysFull, boolean enableFactory, String homeDir, String[] files, KeyEncapsulationOperation operation)
        throws Exception
    {
        for (int fileIndex = 0; fileIndex < files.length; fileIndex++)
        {
            String name = files[fileIndex];
            InputStream src = TestResourceFinder.findTestResource(homeDir, name);
            BufferedReader bin = new BufferedReader(new InputStreamReader(src));

            String line = null;
            HashMap<String, String> buf = new HashMap<String, String>();
            TestSampler sampler = alwaysFull ? null : new TestSampler();
            while ((line = bin.readLine()) != null)
            {
                line = line.trim();

                if (line.startsWith("#"))
                {
                    continue;
                }
                if (line.length() == 0)
                {
                    if (!buf.isEmpty())
                    {
                        String count = (String)buf.get("count");
                        if (sampler != null && sampler.skipTest(count))
                        {
                            buf.clear();
                            continue;
                        }
                        System.out.println("test case: " + count);

                        byte[] seed = Hex.decode((String)buf.get("seed")); // seed for bike secure random
                        byte[] pk = Hex.decode((String)buf.get("pk"));     // public key
                        byte[] sk = Hex.decode((String)buf.get("sk"));     // private key
                        byte[] ct = Hex.decode((String)buf.get("ct"));     // ciphertext
                        byte[] ss = Hex.decode((String)buf.get("ss"));     // session key

                        SecureRandom random = operation.getSecureRandom(seed);

                        AsymmetricCipherKeyPairGenerator kpGen = operation.getAsymmetricCipherKeyPairGenerator(fileIndex, random);

                        //
                        // Generate keys and test.
                        //
                        AsymmetricCipherKeyPair kp = kpGen.generateKeyPair();
                        AsymmetricKeyParameter pubParams = kp.getPublic();
                        ;
                        AsymmetricKeyParameter privParams = kp.getPrivate();
                        if (enableFactory)
                        {
                            pubParams = PublicKeyFactory.createKey(
                                SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(pubParams));
                            privParams = PrivateKeyFactory.createKey(
                                PrivateKeyInfoFactory.createPrivateKeyInfo(privParams));
                        }

                        Assert.assertTrue(name + " " + count + ": public key", Arrays.areEqual(pk, operation.getPublicKeyEncoded(pubParams)));
                        Assert.assertTrue(name + " " + count + ": secret key", Arrays.areEqual(sk, operation.getPrivateKeyEncoded(privParams)));

                        // KEM Encapsulation
                        EncapsulatedSecretGenerator kemGenerator = operation.getKEMGenerator(random);
                        SecretWithEncapsulation secretWithEnc = kemGenerator.generateEncapsulated(pubParams);

                        byte[] cipherText = secretWithEnc.getEncapsulation();
                        Assert.assertTrue(name + " " + count + ": cipherText", Arrays.areEqual(ct, cipherText));

                        byte[] encapSecret = secretWithEnc.getSecret();
                        Assert.assertTrue(name + " " + count + ": encapSecret", Arrays.areEqual(ss, encapSecret));

                        // KEM Decapsulation
                        EncapsulatedSecretExtractor kemExtractor = operation.getKEMExtractor(privParams);

                        byte[] decapSecret = kemExtractor.extractSecret(cipherText);
                        Assert.assertTrue(name + " " + count + ": decapSecret", Arrays.areEqual(ss, decapSecret));

                        //Assert.assertTrue(operation.getSessionKeySize() == secret.length * 8);
                    }
                    buf.clear();
                    continue;
                }
                int a = line.indexOf("=");
                if (a > -1)
                {
                    buf.put(line.substring(0, a).trim(), line.substring(a + 1).trim());
                }
            }
            // System.out.println("Testing successful!");
        }
    }
}
