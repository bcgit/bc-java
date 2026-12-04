package org.bouncycastle.pqc.crypto.mayo;

import java.security.SecureRandom;

import junit.framework.TestCase;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.params.ParametersWithRandom;

/**
 * Regression tests for the secret-buffer cleanup in {@link MayoSigner#generateSignature(byte[])}
 * and {@link MayoKeyPairGenerator#generateKeyPair()}.
 *
 * <p>Both clear the derived secrets they build - the oil space O, the expanded central map, the
 * per-attempt intermediates - but each also held a copy of the private key's own seed, which is
 * what all of those are derived from, and left it, so every sign and every keygen ended with the
 * seed itself resident and readable in a heap or core dump. The generator's clears were also
 * plain statements at the end of the body rather than a finally, so anything thrown earlier - by
 * SHAKE, by the P1/P2 expansion, by either GF(16) multiply - skipped all of them and left the
 * secret oil space live as well.</p>
 *
 * <p>A local is not observable from outside, so the tests hand the array in: a private key whose
 * {@code getSeedSk()} keeps a reference to the copy it returned, and a {@code SecureRandom} that
 * keeps a reference to the buffer it filled.</p>
 *
 * <p>Reaching the throw needs a seam in each. The signer has one already, {@code sampleSolution}
 * being package-private so that a subclass can fail every attempt; the generator has two,
 * {@code p1TimesOPlusP2} and {@code expandSk}, package-private for this and named in their own
 * javadoc, since everything else between the seed being drawn and the method returning is either
 * a static helper or the parameter set's own constructor and so cannot be made to fail from
 * outside.</p>
 */
public class MayoZeroizationTest
    extends TestCase
{
    private static final MayoParameters[] PARAMETER_SETS = MayoTestSets.all();

    /**
     * A private key that keeps a reference to the seed copy it last handed out.
     */
    private static class SeedCapturingPrivateKey
        extends MayoPrivateKeyParameters
    {
        byte[] handedOut;

        SeedCapturingPrivateKey(MayoParameters params, byte[] seed)
        {
            super(params, seed);
        }

        public byte[] getSeedSk()
        {
            handedOut = super.getSeedSk();
            return handedOut;
        }
    }

    /**
     * A SecureRandom that keeps a reference to the buffer it last filled.
     */
    private static class SeedCapturingRandom
        extends SecureRandom
    {
        private final SecureRandom delegate = new SecureRandom();
        byte[] filled;

        public void nextBytes(byte[] bytes)
        {
            delegate.nextBytes(bytes);
            filled = bytes;
        }
    }

    /**
     * A signer whose every solve fails, so generateSignature leaves by throwing, and which counts
     * the attempts it was asked to solve.
     */
    private static class NeverSolvingSigner
        extends MayoSigner
    {
        int attempts;

        boolean sampleSolution(byte[] A, byte[] y, byte[] x, long[] packedA)
        {
            attempts++;
            return false;
        }
    }

    /**
     * A key pair generator that throws where the real one builds L, which is the first thing it
     * does after the oil space has been decoded - so O, L, P3 and the seed are all live by then,
     * and the encoded oil space is still sitting in the buffer the public key is assembled in.
     */
    private static class NeverBuildingKeyPairGenerator
        extends MayoKeyPairGenerator
    {
        void p1TimesOPlusP2(int mVecLimbs, MVecKeystream ks, byte[] O, long[] L, long[] p1Row,
                            int v, int o)
        {
            throw new IllegalStateException("no L for you");
        }
    }

    /**
     * A key pair generator whose expansion runs for real - so that the encoded oil space really
     * is sitting in the public key's tail - and then throws, and which keeps a reference to the
     * buffer that key is being assembled in.
     */
    private static class ExpandThenFailingKeyPairGenerator
        extends MayoKeyPairGenerator
    {
        byte[] cpk;

        MVecKeystream expandSk(byte[] seed_sk, byte[] cpk, byte[] O)
        {
            this.cpk = cpk;
            super.expandSk(seed_sk, cpk, O);

            throw new IllegalStateException("no keystream for you");
        }
    }

    private static void assertCleared(String what, byte[] buf)
    {
        assertNotNull(what + ": nothing was captured", buf);

        assertCleared(what, buf, 0, buf.length);
    }

    private static void assertCleared(String what, byte[] buf, int off, int len)
    {
        assertNotNull(what + ": nothing was captured", buf);

        for (int i = off; i != off + len; i++)
        {
            if (buf[i] != 0)
            {
                fail(what + ": left resident, byte " + i + " is 0x"
                    + Integer.toHexString(buf[i] & 0xFF));
            }
        }
    }

    public void testSignerClearsPrivateKeySeed()
        throws Exception
    {
        SecureRandom random = new SecureRandom();

        for (int i = 0; i != PARAMETER_SETS.length; i++)
        {
            MayoParameters parameters = PARAMETER_SETS[i];

            MayoKeyPairGenerator kpGen = new MayoKeyPairGenerator();
            kpGen.init(new MayoKeyGenerationParameters(random, parameters));
            AsymmetricCipherKeyPair kp = kpGen.generateKeyPair();

            SeedCapturingPrivateKey privKey = new SeedCapturingPrivateKey(
                parameters, ((MayoPrivateKeyParameters)kp.getPrivate()).getEncoded());

            MayoSigner signer = new MayoSigner();
            signer.init(true, new ParametersWithRandom(privKey, random));
            signer.generateSignature(("hello " + parameters.getName()).getBytes("UTF-8"));

            assertCleared(parameters.getName() + ": signing key seed", privKey.handedOut);
        }
    }

    /**
     * The cleanup has to run when the method leaves by throwing too - that is what putting it in
     * a finally, rather than at the end of the body, is for. Every attempt failing has to end in
     * an exception rather than in a signature built from the last failed attempt's state, on
     * every parameter set, and only once the loop has made all 256 of the attempts it allows:
     * MayoRetryTest holds the other side of that bound, a signature from the last of them.
     */
    public void testSignerClearsPrivateKeySeedOnFailure()
        throws Exception
    {
        SecureRandom random = new SecureRandom();

        for (int i = 0; i != PARAMETER_SETS.length; i++)
        {
            MayoParameters parameters = PARAMETER_SETS[i];

            MayoKeyPairGenerator kpGen = new MayoKeyPairGenerator();
            kpGen.init(new MayoKeyGenerationParameters(random, parameters));
            AsymmetricCipherKeyPair kp = kpGen.generateKeyPair();

            SeedCapturingPrivateKey privKey = new SeedCapturingPrivateKey(
                parameters, ((MayoPrivateKeyParameters)kp.getPrivate()).getEncoded());

            NeverSolvingSigner signer = new NeverSolvingSigner();
            signer.init(true, new ParametersWithRandom(privKey, random));

            try
            {
                signer.generateSignature("hello".getBytes("UTF-8"));
                fail(parameters.getName() + ": no exception from a signer that never solves");
            }
            catch (IllegalStateException e)
            {
                assertEquals(parameters.getName(), "unable to generate MAYO signature",
                    e.getMessage());
            }

            assertEquals(parameters.getName() + ": attempts made before giving up",
                256, signer.attempts);
            assertCleared(parameters.getName() + ": signing key seed after a failed sign",
                privKey.handedOut);
        }
    }

    /**
     * The generator's turn: its clears used to be plain statements at the end of the body, so
     * anything thrown earlier skipped all of them. This is the test that was missing when they
     * were moved into a finally - the one the signer has had since its own move.
     */
    public void testKeyPairGeneratorClearsSeedOnFailure()
        throws Exception
    {
        for (int i = 0; i != PARAMETER_SETS.length; i++)
        {
            MayoParameters parameters = PARAMETER_SETS[i];

            SeedCapturingRandom random = new SeedCapturingRandom();

            MayoKeyPairGenerator kpGen = new NeverBuildingKeyPairGenerator();
            kpGen.init(new MayoKeyGenerationParameters(random, parameters));

            try
            {
                kpGen.generateKeyPair();
                fail(parameters.getName() + ": no exception from a generator that never builds L");
            }
            catch (IllegalStateException e)
            {
                assertEquals("no L for you", e.getMessage());
            }

            assertCleared(parameters.getName() + ": generated key seed after a failed keygen",
                random.filled);
        }
    }

    /**
     * The public key doubles as the buffer the secret key expansion writes S = seed_pk ||
     * Encode(O) into, so the encoded oil space passes through the key's own tail on its way to
     * being decoded. Upper(P3) overwrites it on the way out, but only on the way out that
     * returns a key: everything between can throw, and the expansion writes that tail before it
     * decodes it, so a throw from inside the expansion can leave it there as well. Which is why
     * the clear is in a finally of its own around the call rather than at the end of the body,
     * and this is the test for that finally - the one the other cleanup fixes each got and this
     * one did not.
     */
    public void testKeyPairGeneratorClearsOilSpaceOnFailure()
        throws Exception
    {
        for (int i = 0; i != PARAMETER_SETS.length; i++)
        {
            MayoParameters parameters = PARAMETER_SETS[i];

            ExpandThenFailingKeyPairGenerator kpGen = new ExpandThenFailingKeyPairGenerator();
            kpGen.init(new MayoKeyGenerationParameters(new SecureRandom(), parameters));

            try
            {
                kpGen.generateKeyPair();
                fail(parameters.getName() + ": no exception from a generator that never expands");
            }
            catch (IllegalStateException e)
            {
                assertEquals("no keystream for you", e.getMessage());
            }

            assertCleared(parameters.getName() + ": encoded oil space left in the public key",
                kpGen.cpk, parameters.getPkSeedBytes(), parameters.getOBytes());
        }
    }

    public void testKeyPairGeneratorClearsSeed()
        throws Exception
    {
        for (int i = 0; i != PARAMETER_SETS.length; i++)
        {
            MayoParameters parameters = PARAMETER_SETS[i];

            SeedCapturingRandom random = new SeedCapturingRandom();

            MayoKeyPairGenerator kpGen = new MayoKeyPairGenerator();
            kpGen.init(new MayoKeyGenerationParameters(random, parameters));
            AsymmetricCipherKeyPair kp = kpGen.generateKeyPair();

            assertCleared(parameters.getName() + ": generated key seed", random.filled);

            // ... and the key that was returned still carries its own copy of it, and works.
            MayoPrivateKeyParameters privKey = (MayoPrivateKeyParameters)kp.getPrivate();

            assertEquals(parameters.getName() + ": private key lost its seed",
                parameters.getCskBytes(), privKey.getEncoded().length);

            byte[] message = ("keygen " + parameters.getName()).getBytes("UTF-8");

            MayoSigner signer = new MayoSigner();
            signer.init(true, new ParametersWithRandom(privKey, new SecureRandom()));
            byte[] sig = signer.generateSignature(message);

            MayoSigner verifier = new MayoSigner();
            verifier.init(false, (MayoPublicKeyParameters)kp.getPublic());

            assertTrue(parameters.getName() + ": generated key pair no longer works",
                verifier.verifySignature(message, sig));
        }
    }
}
