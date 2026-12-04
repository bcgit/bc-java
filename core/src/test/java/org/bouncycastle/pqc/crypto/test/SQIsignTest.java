package org.bouncycastle.pqc.crypto.test;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import junit.framework.TestCase;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.pqc.crypto.sqisign.SQIsignKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.sqisign.SQIsignKeyPairGenerator;
import org.bouncycastle.pqc.crypto.sqisign.SQIsignParameters;
import org.bouncycastle.pqc.crypto.sqisign.SQIsignPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.sqisign.SQIsignPublicKeyParameters;
import org.bouncycastle.pqc.crypto.sqisign.SQIsignSigner;
import org.bouncycastle.pqc.crypto.util.PrivateKeyFactory;
import org.bouncycastle.pqc.crypto.util.PrivateKeyInfoFactory;
import org.bouncycastle.pqc.crypto.util.PublicKeyFactory;
import org.bouncycastle.pqc.crypto.util.SubjectPublicKeyInfoFactory;
import org.bouncycastle.test.TestResourceFinder;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.encoders.Hex;
import org.bouncycastle.util.test.FixedSecureRandom;

/**
 * KAT-driven tests for SQIsign: a method per level walks its KAT file, {@link TestSampler} picking about a dozen of
 * the 100 vectors (all of them with {@code -Dtest.full=true}). The vectors whose key generation or signature reaches
 * the random branch of qlapoty's first loop (p324_3 counts 42 and 77, p664_17 counts 7 and 38; no p500_27 vector
 * does) are always run; {@link TestUtils} cannot keep given vectors in its sample, so this class reads the KAT files
 * itself. Key generation and then signing, with the KAT's random source shared between them as the
 * KAT generator shares it, must give the vector's pk, sk and sm = signature || message byte for byte, and the
 * signature must verify; on the first vector, a private key whose public key does not decode, and a null message,
 * must be refused.
 *
 * <p>{@code testRandomSignVerifyLvl*} adds a few random cases, each drawn from one 48-byte seed (key pair, message of
 * 0 to 1023 bytes, signer randomness) and printed in full if it fails.</p>
 *
 * <p>Verification is also tested on its own ({@code testVerifyLvl*}): every sampled KAT signature (all of them with
 * {@code -Dtest.full=true}) must verify against the KAT public key, and on the first vector a set of altered
 * signatures, messages and keys must not. Several of the alterations would verify if one particular check were
 * missing: adding p to a coordinate of A (strict decoding), negating the matrix (its normalisation), adding
 * 2^(RESPONSE_BITS + 2) to an entry (its range) and a challenge computed for E_com = (0 : 1) (that a chain which
 * does not split ends the verification).</p>
 *
 * <p>{@code testSubjectPublicKeyInfoEncoding} and {@code testPrivateKeyInfoEncoding} check the key encodings on the
 * first KAT key of every level: the public key is the BIT STRING of its SubjectPublicKeyInfo, as oqs-provider writes
 * it under the same identifiers, and the PKCS#8 private key holds the secret key alone in an OCTET STRING.</p>
 */
public class SQIsignTest
    extends TestCase
{
    public static void main(String[] args)
        throws Exception
    {
        SQIsignTest test = new SQIsignTest();
        test.testVerifyLvl1();
        test.testVerifyLvl3();
        test.testVerifyLvl5();
        test.testTestVectorsLvl1();
        test.testTestVectorsLvl3();
        test.testTestVectorsLvl5();
        test.testRandomSignVerifyLvl1();
        test.testRandomSignVerifyLvl3();
        test.testRandomSignVerifyLvl5();
        test.testSubjectPublicKeyInfoEncoding();
        test.testPrivateKeyInfoEncoding();
    }

    private static final SQIsignParameters[] PARAMETER_SETS = new SQIsignParameters[]
        {
            SQIsignParameters.sqisign_lvl1,
            SQIsignParameters.sqisign_lvl3,
            SQIsignParameters.sqisign_lvl5
        };

    private static final String[] files = new String[]{
        "sqisign_p324_3.rsp",
        "sqisign_p500_27.rsp",
        "sqisign_p664_17.rsp",
    };

    // the layout of a signature, A(E_aux) || 4 matrix entries || challenge || hint_aux || hint_chall, per level:
    // FP_ENCODED_BYTES, RESPONSE_BYTES, CHALLENGE_BYTES and RESPONSE_BITS + 2, the width of the matrix entries.
    private static final int[] FP_BYTES = new int[]{ 41, 64, 84 };
    private static final int[] RESPONSE_BYTES = new int[]{ 25, 38, 51 };
    private static final int[] CHALLENGE_BYTES = new int[]{ 16, 24, 32 };
    private static final int[] MATRIX_BITS = new int[]{ 198, 304, 402 };

    // the primes, c * 2^f - 1
    private static final BigInteger[] PRIMES = new BigInteger[]{
        BigInteger.valueOf(3).shiftLeft(324).subtract(BigInteger.ONE),
        BigInteger.valueOf(27).shiftLeft(500).subtract(BigInteger.ONE),
        BigInteger.valueOf(17).shiftLeft(664).subtract(BigInteger.ONE)
    };

    // one method per level, run from AllTestsSQIsign / AllTestsSQIsignLvl5 so the levels,
    // each minutes of BigInteger arithmetic even sampled, run as separate (parallel) forks.
    public void testTestVectorsLvl1()
        throws Exception
    {
        runKats(0);
    }

    public void testTestVectorsLvl3()
        throws Exception
    {
        runKats(1);
    }

    public void testTestVectorsLvl5()
        throws Exception
    {
        runKats(2);
    }

    public void testVerifyLvl1()
        throws Exception
    {
        runVerify(0);
    }

    public void testVerifyLvl3()
        throws Exception
    {
        runVerify(1);
    }

    public void testVerifyLvl5()
        throws Exception
    {
        runVerify(2);
    }

    public void testRandomSignVerifyLvl1()
    {
        runRandomSignVerify(0);
    }

    public void testRandomSignVerifyLvl3()
    {
        runRandomSignVerify(1);
    }

    public void testRandomSignVerifyLvl5()
    {
        runRandomSignVerify(2);
    }

    // per level, the public and secret key lengths of liboqs's sig_sqisign.h, and the identifiers oqs-provider
    // gives the three parameter sets, Bouncy Castle's own
    private static final int[] OQS_PUBLIC_KEY_LENGTHS = new int[]{ 83, 129, 169 };
    private static final int[] OQS_SECRET_KEY_LENGTHS = new int[]{ 270, 417, 549 };
    private static final String[] OQS_OIDS = new String[]{
        "1.3.6.1.4.1.22554.2.19.1.3",
        "1.3.6.1.4.1.22554.2.19.2.3",
        "1.3.6.1.4.1.22554.2.19.3.3"
    };

    /**
     * For every parameter set, a SubjectPublicKeyInfo holds the public key itself as its BIT STRING, the form
     * oqs-provider writes under the same identifiers: the KAT public key byte for byte, at the length liboqs gives,
     * with no algorithm parameters. It reads back to the same key, and the key wrapped in an OCTET STRING is refused.
     */
    public void testSubjectPublicKeyInfoEncoding()
        throws Exception
    {
        for (int level = 0; level != PARAMETER_SETS.length; level++)
        {
            SQIsignParameters params = PARAMETER_SETS[level];
            String name = params.getName();
            byte[] pk = Hex.decode((String)((Map)readVectors(files[level]).get(0)).get("pk"));
            assertEquals(name + ": KAT public key length", OQS_PUBLIC_KEY_LENGTHS[level], pk.length);

            SubjectPublicKeyInfo keyInfo = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(
                new SQIsignPublicKeyParameters(params, pk));
            assertEquals(name + ": identifier", OQS_OIDS[level], keyInfo.getAlgorithm().getAlgorithm().getId());
            assertNull(name + ": algorithm parameters present", keyInfo.getAlgorithm().getParameters());
            assertEquals(name + ": pad bits", 0, keyInfo.getPublicKeyData().getPadBits());
            assertTrue(name + ": the BIT STRING is not the public key itself",
                Arrays.areEqual(pk, keyInfo.getPublicKeyData().getOctets()));

            // SEQUENCE { SEQUENCE { OID }, BIT STRING pk }, built here without the factory
            byte[] expected = new DERSequence(new ASN1Encodable[]{
                new DERSequence(new ASN1ObjectIdentifier(OQS_OIDS[level])), new DERBitString(pk) }).getEncoded();
            assertTrue(name + ": encoding", Arrays.areEqual(expected, keyInfo.getEncoded()));

            SQIsignPublicKeyParameters decoded = (SQIsignPublicKeyParameters)PublicKeyFactory.createKey(expected);
            assertSame(name, params, decoded.getParameters());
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

    /**
     * For every parameter set, a PKCS#8 private key keeps the form it has on main: the privateKey OCTET STRING holds
     * the secret key alone, DER encoded as an OCTET STRING, with no algorithm parameters and no public key, and it
     * reads back to the same key. oqs-provider's secret key || public key is not read.
     */
    public void testPrivateKeyInfoEncoding()
        throws Exception
    {
        for (int level = 0; level != PARAMETER_SETS.length; level++)
        {
            SQIsignParameters params = PARAMETER_SETS[level];
            String name = params.getName();
            Map vector = (Map)readVectors(files[level]).get(0);
            byte[] pk = Hex.decode((String)vector.get("pk"));
            byte[] sk = Hex.decode((String)vector.get("sk"));
            assertEquals(name + ": KAT secret key length", OQS_SECRET_KEY_LENGTHS[level], sk.length);

            PrivateKeyInfo keyInfo = PrivateKeyInfoFactory.createPrivateKeyInfo(
                new SQIsignPrivateKeyParameters(params, sk));
            assertNull(name + ": algorithm parameters present", keyInfo.getPrivateKeyAlgorithm().getParameters());
            assertFalse(name + ": public key present", keyInfo.hasPublicKey());

            // SEQUENCE { INTEGER 0, SEQUENCE { OID }, OCTET STRING { OCTET STRING sk } }, built here without the factory
            byte[] expected = new DERSequence(new ASN1Encodable[]{ new ASN1Integer(0),
                new DERSequence(new ASN1ObjectIdentifier(OQS_OIDS[level])),
                new DEROctetString(new DEROctetString(sk).getEncoded()) }).getEncoded();
            assertTrue(name + ": encoding", Arrays.areEqual(expected, keyInfo.getEncoded()));

            SQIsignPrivateKeyParameters decoded = (SQIsignPrivateKeyParameters)PrivateKeyFactory.createKey(expected);
            assertSame(name, params, decoded.getParameters());
            assertTrue(name, Arrays.areEqual(sk, decoded.getEncoded()));

            PrivateKeyInfo withPublicKey = new PrivateKeyInfo(keyInfo.getPrivateKeyAlgorithm(),
                new DEROctetString(Arrays.concatenate(sk, pk)));
            try
            {
                PrivateKeyFactory.createKey(withPublicKey);
                fail(name + ": secret key || public key read");
            }
            catch (IllegalArgumentException e)
            {
                // expected: the secret key and public key together are longer than a secret key
                assertEquals(name, "'privateKey' has invalid length", e.getMessage());
            }
        }
    }

    // per level, a small prime that as the norm of the secret ideal of the first KAT key (0: none known) brings
    // signing, with SMALL_NORM_RANDOM, to a fixed k of qlapoty's first loop that has no solution: the first attempt
    // fails, the second reaches that k
    private static final int[] SMALL_NORMS = new int[]{ 223, 0, 181 };
    private static final String SMALL_NORM_RANDOM =
        "507551526d92154ed9bf3f658db7de49b78ed5736f002bab9cec25b56b80b26d3e6835402b28c95e99d5a5d337eb3e5c"
            + "d7239f1d78d15ae4eeab03facfdb69aa4c44de2dd0f0899ec412cc772b3f1c0fdffd59b6c80378591a7cc153d01ccb1d";

    // per level, a value that as the norm and both coordinates of the secret ideal of the first KAT key (null: none
    // known) leaves every candidate of the response sampling outside its ball, signing the message 1, 2, 3 with the
    // bytes 0, 1, 2, ... as the random source: p + 1 at level 3, 2^671 at level 5
    private static final BigInteger[] EMPTY_BALL = new BigInteger[]{
        null,
        PRIMES[1].add(BigInteger.ONE),
        BigInteger.ONE.shiftLeft(671)
    };

    // the vectors whose key generation (p324_3) or signature (p664_17) reaches the random branch of qlapoty's first
    // loop (loop_one samples k): always run, so that the default sample covers that branch
    private static final int[][] ALWAYS_RUN = new int[][]{ { 42, 77 }, {}, { 7, 38 } };

    private static void runKats(int level)
        throws Exception
    {
        long start = System.currentTimeMillis();
        SQIsignParameters params = PARAMETER_SETS[level];
        String name = files[level];
        List vectors = readVectors(name);
        TestSampler sampler = new TestSampler();
        int run = 0;
        for (int i = 0; i < vectors.size(); i++)
        {
            Map vector = (Map)vectors.get(i);
            int count = Integer.parseInt((String)vector.get("count"));
            if (sampler.skipTest(count) && !alwaysRun(level, count))
            {
                continue;
            }
            String where = name + " " + count;
            SecureRandom random = new NISTSecureRandom(Hex.decode((String)vector.get("seed")), null);

            SQIsignKeyPairGenerator kpGen = new SQIsignKeyPairGenerator();
            kpGen.init(new SQIsignKeyGenerationParameters(random, params));
            AsymmetricCipherKeyPair kp = kpGen.generateKeyPair();
            assertTrue(where + ": public key", Arrays.areEqual(Hex.decode((String)vector.get("pk")),
                ((SQIsignPublicKeyParameters)kp.getPublic()).getEncoded()));
            assertTrue(where + ": secret key", Arrays.areEqual(Hex.decode((String)vector.get("sk")),
                ((SQIsignPrivateKeyParameters)kp.getPrivate()).getEncoded()));

            // signing goes on with the same random source, as in the KAT generator
            byte[] msg = Hex.decode((String)vector.get("msg"));
            SQIsignSigner signer = new SQIsignSigner();
            signer.init(true, new ParametersWithRandom(kp.getPrivate(), random));
            byte[] sig = signer.generateSignature(msg);
            assertEquals(where + ": signature length", params.getSignatureLength(), sig.length);
            assertTrue(where + ": sm", Arrays.areEqual(Hex.decode((String)vector.get("sm")),
                Arrays.concatenate(sig, msg)));

            signer.init(false, kp.getPublic());
            assertTrue(where + ": verify", signer.verifySignature(msg, sig));

            if (count == 0)
            {
                // a private key whose public key does not decode, A.re with p added, is not signed with
                byte[] sk = ((SQIsignPrivateKeyParameters)kp.getPrivate()).getEncoded();
                signer.init(true, new ParametersWithRandom(new SQIsignPrivateKeyParameters(params,
                    add(sk, 0, FP_BYTES[level], PRIMES[level])), random));
                try
                {
                    signer.generateSignature(msg);
                    fail(where + ": private key with A.re + p accepted");
                }
                catch (IllegalArgumentException e)
                {
                    assertEquals(where + ": private key with A.re + p", "SQIsign private key out of range",
                        e.getMessage());
                }

                // a null message is refused before signing starts: the random source here has nothing to give
                signer.init(true, new ParametersWithRandom(kp.getPrivate(), new FixedSecureRandom(new byte[0])));
                try
                {
                    signer.generateSignature(null);
                    fail(where + ": null message signed");
                }
                catch (NullPointerException e)
                {
                    assertEquals(where + ": null message", "'message' cannot be null", e.getMessage());
                }

                // a private key whose secret ideal has a small prime norm can lead qlapoty to a fixed k without a
                // solution: signing must end in an exception, not retry for ever
                if (SMALL_NORMS[level] != 0)
                {
                    String what = where + ": private key of norm " + SMALL_NORMS[level];
                    final SQIsignSigner smallSigner = new SQIsignSigner();
                    smallSigner.init(true, new ParametersWithRandom(new SQIsignPrivateKeyParameters(params,
                        set(sk, 2 * FP_BYTES[level] + 1, FP_BYTES[level], BigInteger.valueOf(SMALL_NORMS[level]))),
                        new FixedSecureRandom(Hex.decode(SMALL_NORM_RANDOM))));
                    final byte[] m = msg;
                    Throwable thrown = runInTime(what, new Runnable()
                    {
                        public void run()
                        {
                            smallSigner.generateSignature(m);
                        }
                    });
                    assertTrue(what + ": " + thrown, thrown instanceof IllegalStateException);
                    assertEquals(what, "SQIsign qlapoty: no solution for the fixed small k", thrown.getMessage());
                }

                // a private key whose secret ideal leaves the response sampling nothing to accept: signing must end
                // in an exception, not draw for ever
                if (EMPTY_BALL[level] != null)
                {
                    String what = where + ": private key with no response in the ball";
                    byte[] emptyBallSk = sk;
                    for (int f = 2; f <= 4; f++)
                    {
                        emptyBallSk = set(emptyBallSk, f * FP_BYTES[level] + 1, FP_BYTES[level], EMPTY_BALL[level]);
                    }
                    // enough for all eight attempts, of a 48-byte seed each
                    byte[] seeds = new byte[8 * 48];
                    for (int j = 0; j < seeds.length; j++)
                    {
                        seeds[j] = (byte)j;
                    }
                    final SQIsignSigner emptyBallSigner = new SQIsignSigner();
                    emptyBallSigner.init(true, new ParametersWithRandom(new SQIsignPrivateKeyParameters(params,
                        emptyBallSk), new FixedSecureRandom(seeds)));
                    final byte[] m = new byte[]{ 1, 2, 3 };
                    Throwable thrown = runInTime(what, new Runnable()
                    {
                        public void run()
                        {
                            emptyBallSigner.generateSignature(m);
                        }
                    });
                    assertTrue(what + ": " + thrown, thrown instanceof IllegalStateException);
                    assertEquals(what, "SQIsign sampling: no element found in the ball", thrown.getMessage());
                }
            }
            run++;
        }
        assertTrue(name + ": no vectors run", run > 0);
        System.out.println("SQIsign " + name + ": " + run + " vectors, " + (System.currentTimeMillis() - start)
            + " ms");
    }

    // random cases on top of the KAT vectors, which reach none of signing's rare paths
    private static final int RANDOM_RUNS = 2;

    private static void runRandomSignVerify(int level)
    {
        SecureRandom seeds = new SecureRandom();
        for (int i = 0; i < RANDOM_RUNS; i++)
        {
            byte[] seed = new byte[48];
            seeds.nextBytes(seed);
            randomSignVerify(PARAMETER_SETS[level], seed);
        }
    }

    /**
     * One random case: the NIST DRBG seeded with seed gives the key pair, a message of 0 to 1023 bytes and the
     * signer's randomness, in that order, so a failure is replayed by calling this with the seed it prints.
     */
    private static void randomSignVerify(SQIsignParameters params, byte[] seed)
    {
        byte[] pk = null, sk = null, msg = null, sig = null;
        try
        {
            SecureRandom random = new NISTSecureRandom(seed, null);
            SQIsignKeyPairGenerator kpGen = new SQIsignKeyPairGenerator();
            kpGen.init(new SQIsignKeyGenerationParameters(random, params));
            AsymmetricCipherKeyPair kp = kpGen.generateKeyPair();
            pk = ((SQIsignPublicKeyParameters)kp.getPublic()).getEncoded();
            sk = ((SQIsignPrivateKeyParameters)kp.getPrivate()).getEncoded();

            byte[] len = new byte[2];
            random.nextBytes(len);
            msg = new byte[((len[0] & 0x03) << 8) | (len[1] & 0xff)];
            random.nextBytes(msg);

            SQIsignSigner signer = new SQIsignSigner();
            signer.init(true, new ParametersWithRandom(kp.getPrivate(), random));
            sig = signer.generateSignature(msg);
            signer.init(false, kp.getPublic());
            if (sig.length != params.getSignatureLength() || !signer.verifySignature(msg, sig))
            {
                fail(params.getName() + ": random sign/verify failed\n" + randomCase(seed, pk, sk, msg, sig));
            }
        }
        catch (RuntimeException e)
        {
            System.err.println(params.getName() + ": random sign/verify threw " + e + "\n"
                + randomCase(seed, pk, sk, msg, sig));
            throw e;
        }
    }

    private static String randomCase(byte[] seed, byte[] pk, byte[] sk, byte[] msg, byte[] sig)
    {
        return "seed = " + hex(seed) + "\npk = " + hex(pk) + "\nsk = " + hex(sk) + "\nmsg = " + hex(msg)
            + "\nsig = " + hex(sig);
    }

    private static String hex(byte[] b)
    {
        return b == null ? "(none)" : Hex.toHexString(b);
    }

    private static boolean alwaysRun(int level, int count)
    {
        for (int i = 0; i < ALWAYS_RUN[level].length; i++)
        {
            if (ALWAYS_RUN[level][i] == count)
            {
                return true;
            }
        }
        return false;
    }

    /** The vectors of a KAT file in order, each a map from the field names (count, seed, pk, ...) to their values. */
    private static List readVectors(String name)
        throws Exception
    {
        InputStream src = TestResourceFinder.findTestResource("pqc/crypto/sqisign/kat", name);
        BufferedReader bin = new BufferedReader(new InputStreamReader(src));
        List vectors = new ArrayList();
        Map buf = new HashMap();
        String line;
        do
        {
            line = bin.readLine();
            String trimmed = line == null ? "" : line.trim();
            if (trimmed.startsWith("#"))
            {
                continue;
            }
            if (trimmed.length() > 0)
            {
                int a = trimmed.indexOf("=");
                if (a > -1)
                {
                    buf.put(trimmed.substring(0, a).trim(), trimmed.substring(a + 1).trim());
                }
                continue;
            }
            if (buf.size() > 0)
            {
                vectors.add(buf);
                buf = new HashMap();
            }
        }
        while (line != null);
        bin.close();
        return vectors;
    }

    private static void runVerify(int level)
        throws Exception
    {
        SQIsignParameters params = PARAMETER_SETS[level];
        String name = files[level];
        List vectors = readVectors(name);
        TestSampler sampler = new TestSampler();
        int verified = 0;
        boolean controlled = false;
        for (int i = 0; i < vectors.size(); i++)
        {
            Map vector = (Map)vectors.get(i);
            String count = (String)vector.get("count");
            if (sampler.skipTest(count))
            {
                continue;
            }
            String where = name + " " + count;
            byte[] pk = Hex.decode((String)vector.get("pk"));
            byte[] msg = Hex.decode((String)vector.get("msg"));
            byte[] sm = Hex.decode((String)vector.get("sm"));
            byte[] sig = Arrays.copyOfRange(sm, 0, params.getSignatureLength());
            assertTrue(where + ": sm = sig || msg", Arrays.areEqual(sm, Arrays.concatenate(sig, msg)));
            assertTrue(where + ": verify", verify(params, pk, msg, sig));
            verified++;
            if (Integer.parseInt(count) == 0)
            {
                checkRejected(where, level, pk, msg, sig);
                controlled = true;
            }
        }
        assertTrue(name + ": no vectors verified", verified > 0);
        assertTrue(name + ": no negative controls", controlled);
    }

    /** The altered signatures, messages and keys must all be rejected, without an exception. */
    private static void checkRejected(String where, int level, byte[] pk, byte[] msg, byte[] sig)
        throws InterruptedException
    {
        SQIsignParameters params = PARAMETER_SETS[level];
        BigInteger p = PRIMES[level];
        int fp = FP_BYTES[level];
        int rsp = RESPONSE_BYTES[level];
        int chl = CHALLENGE_BYTES[level];
        int e = MATRIX_BITS[level];
        int matOff = 2 * fp;
        int chlOff = matOff + 4 * rsp;
        int hintOff = chlOff + chl;
        BigInteger twoE = BigInteger.ONE.shiftLeft(e);

        // lengths, and the crypto_sign envelopes
        rejects(where + ": empty signature", params, pk, msg, new byte[0]);
        rejects(where + ": 3-byte signature", params, pk, msg, new byte[3]);
        rejects(where + ": signature - 1", params, pk, msg, Arrays.copyOfRange(sig, 0, sig.length - 1));
        rejects(where + ": signature + 1", params, pk, msg, Arrays.concatenate(sig, new byte[1]));
        rejects(where + ": signature || message", params, pk, msg, Arrays.concatenate(sig, msg));
        rejects(where + ": message || signature", params, pk, msg, Arrays.concatenate(msg, sig));
        rejects(where + ": zero signature", params, pk, msg, new byte[sig.length]);
        byte[] ones = new byte[sig.length];
        Arrays.fill(ones, (byte)0xff);
        rejects(where + ": all-ones signature", params, pk, msg, ones);

        // A(E_aux): a changed coefficient, the same coefficient encoded with p added, and the singular A = 2, -2
        rejects(where + ": A_aux bit", params, pk, msg, flipBit(sig, 0, 0));
        rejects(where + ": A_aux.re + p", params, pk, msg, add(sig, 0, fp, p));
        rejects(where + ": A_aux.im + p", params, pk, msg, add(sig, fp, fp, p));
        rejects(where + ": A_aux = 2", params, pk, msg, setFp2(sig, 0, fp, BigInteger.valueOf(2)));
        rejects(where + ": A_aux = -2", params, pk, msg, setFp2(sig, 0, fp, p.subtract(BigInteger.valueOf(2))));
        // A = (3 + i)/2, with Re(A^2) = 2, and hint 1: no candidate of the basis search the hint calls for fits, so
        // the search must give up
        BigInteger half = p.add(BigInteger.ONE).shiftRight(1);
        byte[] crafted = set(set(sig, 0, fp, half.multiply(BigInteger.valueOf(3)).mod(p)), fp, fp, half);
        crafted[hintOff] = 1;
        rejectsInTime(where + ": A_aux = (3 + i)/2, hint_aux 1", params, pk, msg, crafted);

        // the matrix: each entry +-1, the whole matrix negated, and an entry with 2^e added where the field has room
        for (int k = 0; k < 4; k++)
        {
            int off = matOff + k * rsp;
            BigInteger m = get(sig, off, rsp);
            rejects(where + ": m" + k + " + 1", params, pk, msg, set(sig, off, rsp, m.add(BigInteger.ONE).mod(twoE)));
            rejects(where + ": m" + k + " - 1", params, pk, msg,
                set(sig, off, rsp, m.subtract(BigInteger.ONE).mod(twoE)));
        }
        byte[] negated = Arrays.clone(sig);
        for (int k = 0; k < 4; k++)
        {
            int off = matOff + k * rsp;
            negated = set(negated, off, rsp, get(sig, off, rsp).negate().mod(twoE));
        }
        rejects(where + ": matrix negated", params, pk, msg, negated);
        if (8 * rsp > e)
        {
            for (int k = 0; k < 4; k++)
            {
                int off = matOff + k * rsp;
                rejects(where + ": m" + k + " + 2^e", params, pk, msg, add(sig, off, rsp, twoE));
            }
        }

        // the challenge and the hints
        rejects(where + ": challenge low bit", params, pk, msg, flipBit(sig, chlOff, 0));
        // the challenge a verifier would compute if it went on after a chain that did not split, with E_com still
        // (0 : 1): anyone can compute it, so this must be rejected by the failed chain itself
        SHAKEDigest shake = new SHAKEDigest(256);
        shake.update(new byte[]{ 'S', 'Q', 'I' }, 0, 3);
        shake.update(pk, 0, pk.length);
        shake.update(new byte[2 * fp], 0, 2 * fp);
        shake.update(msg, 0, msg.length);
        byte[] chlZero = new byte[chl];
        shake.doFinal(chlZero, 0, chl);
        rejects(where + ": challenge for E_com = 0", params, pk, msg, set(sig, chlOff, chl, get(chlZero, 0, chl)));
        rejects(where + ": challenge high bit", params, pk, msg, flipBit(sig, chlOff + chl - 1, 7));
        rejects(where + ": hint_aux bit 0", params, pk, msg, flipBit(sig, hintOff, 0));
        rejects(where + ": hint_aux bit 1", params, pk, msg, flipBit(sig, hintOff, 1));
        rejects(where + ": hint_chall bit 0", params, pk, msg, flipBit(sig, hintOff + 1, 0));
        rejects(where + ": hint_chall bit 7", params, pk, msg, flipBit(sig, hintOff + 1, 7));
        if (sig[hintOff] != sig[hintOff + 1])
        {
            byte[] swapped = Arrays.clone(sig);
            swapped[hintOff] = sig[hintOff + 1];
            swapped[hintOff + 1] = sig[hintOff];
            rejects(where + ": hints swapped", params, pk, msg, swapped);
        }

        // the message
        rejects(where + ": message + 1", params, pk, Arrays.concatenate(msg, new byte[1]), sig);
        if (msg.length > 0)
        {
            rejects(where + ": message bit", params, pk, flipBit(msg, 0, 0), sig);
            rejects(where + ": empty message", params, pk, new byte[0], sig);
        }
        rejects(where + ": null message", params, pk, null, sig);
        rejects(where + ": null signature", params, pk, msg, null);

        // the public key: A changed, A encoded with p added, the singular A = 2, the hint
        rejects(where + ": pk A bit", params, flipBit(pk, 0, 0), msg, sig);
        rejects(where + ": pk A.re + p", params, add(pk, 0, fp, p), msg, sig);
        rejects(where + ": pk A = 2", params, setFp2(pk, 0, fp, BigInteger.valueOf(2)), msg, sig);
        rejects(where + ": pk hint bit 0", params, flipBit(pk, 2 * fp, 0), msg, sig);
        rejects(where + ": pk hint bit 1", params, flipBit(pk, 2 * fp, 1), msg, sig);
        byte[] craftedPk = set(set(pk, 0, fp, half.multiply(BigInteger.valueOf(3)).mod(p)), fp, fp, half);
        craftedPk[2 * fp] = 1;
        rejectsInTime(where + ": pk A = (3 + i)/2, hint 1", params, craftedPk, msg, sig);

        // and the untouched signature still verifies
        assertTrue(where + ": verify", verify(params, pk, msg, sig));
    }

    private static boolean verify(SQIsignParameters params, byte[] pk, byte[] msg, byte[] sig)
    {
        SQIsignSigner signer = new SQIsignSigner();
        signer.init(false, new SQIsignPublicKeyParameters(params, pk));
        return signer.verifySignature(msg, sig);
    }

    private static void rejects(String what, SQIsignParameters params, byte[] pk, byte[] msg, byte[] sig)
    {
        assertFalse(what, verify(params, pk, msg, sig));
    }

    /** As {@link #rejects}, for an input that must not keep the verifier busy: it has a minute. */
    private static void rejectsInTime(String what, final SQIsignParameters params, final byte[] pk, final byte[] msg,
        final byte[] sig)
        throws InterruptedException
    {
        final boolean[] verified = new boolean[]{ true };
        Throwable thrown = runInTime(what, new Runnable()
        {
            public void run()
            {
                verified[0] = verify(params, pk, msg, sig);
            }
        });
        assertNull(what + ": " + thrown, thrown);
        assertFalse(what, verified[0]);
    }

    /** Runs task in a thread of its own and returns what it threw, or null; fails if it takes more than a minute. */
    private static Throwable runInTime(String what, final Runnable task)
        throws InterruptedException
    {
        final Throwable[] thrown = new Throwable[1];
        Thread thread = new Thread()
        {
            public void run()
            {
                try
                {
                    task.run();
                }
                catch (Throwable e)
                {
                    thrown[0] = e;
                }
            }
        };
        thread.setDaemon(true);
        thread.start();
        thread.join(60000);
        assertFalse(what + ": still running after a minute", thread.isAlive());
        return thrown[0];
    }

    /** The len bytes at off, little endian. */
    private static BigInteger get(byte[] buf, int off, int len)
    {
        byte[] be = new byte[len];
        for (int i = 0; i < len; i++)
        {
            be[len - 1 - i] = buf[off + i];
        }
        return new BigInteger(1, be);
    }

    /** A copy of buf with the len bytes at off set to v, little endian; v must fit. */
    private static byte[] set(byte[] buf, int off, int len, BigInteger v)
    {
        assertTrue(v.signum() >= 0 && v.bitLength() <= 8 * len);
        byte[] out = Arrays.clone(buf);
        for (int i = 0; i < len; i++)
        {
            out[off + i] = (byte)v.shiftRight(8 * i).intValue();
        }
        return out;
    }

    private static byte[] add(byte[] buf, int off, int len, BigInteger v)
    {
        return set(buf, off, len, get(buf, off, len).add(v));
    }

    /** A copy of buf with the element of GF(p^2) at off (two halves of fpBytes) set to re + 0 i. */
    private static byte[] setFp2(byte[] buf, int off, int fpBytes, BigInteger re)
    {
        return set(set(buf, off, fpBytes, re), off + fpBytes, fpBytes, BigInteger.ZERO);
    }

    private static byte[] flipBit(byte[] buf, int off, int bit)
    {
        byte[] out = Arrays.clone(buf);
        out[off] ^= (byte)(1 << bit);
        return out;
    }
}
