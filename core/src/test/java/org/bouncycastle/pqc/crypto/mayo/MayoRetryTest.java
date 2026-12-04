package org.bouncycastle.pqc.crypto.mayo;

import java.security.SecureRandom;

import junit.framework.TestCase;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.pqc.crypto.test.NISTSecureRandom;
import org.bouncycastle.util.encoders.Hex;

/**
 * Regression test for the retry path in {@link MayoSigner#generateSignature(byte[])}.
 *
 * <p>The retry loop {@code for (int ctr = 0; ctr <= 255; ctr++)} accumulates three
 * {@code long[]} buffers ({@code Mtmp}, {@code Pv}, {@code vPv}) with mulAdd-style
 * (accumulate-into) calls. All three are allocated once before the loop, so on a
 * retry they must be re-zeroed. The reference C implementation
 * (MAYO-C {@code compute_M_and_VPV}) declares {@code Pv} <em>inside</em> the function
 * as {@code uint64_t Pv[...] = {0}}, i.e. fresh per attempt, while {@code mayo_sign}
 * memsets {@code Mtmp} and the {@code VP1V} target on failure.</p>
 *
 * <p>The Java port hoisted {@code Pv}'s allocation out of the loop. Without clearing
 * {@code Pv} on retry, the second attempt computes
 * {@code Pv = P1*V0^T + P1*V1^T} (stale data carried over), corrupting the signature.
 * Nine of the 400 round-3 KAT vectors reach the retry, eight of MAYO-1's and one of MAYO-3's,
 * each signing at its second attempt, so the KAT battery sees one retry on those two sets, never
 * a second, and none at all on MAYO-2 or MAYO-5.</p>
 *
 * <p>These tests force retries by overriding {@code sampleSolution} to fail a fixed number of
 * attempts, then assert the produced signature still verifies.</p>
 *
 * <p>They hold a second thing since P1 and P2 stopped being arrays: an attempt re-derives both
 * from the keystream, through a stream positioned at each, so every attempt after the first has
 * to rewind both streams, and the row of P1 * O + P2 each row of the pass accumulates into has to
 * start from P2's row every time rather than from what the attempt before left in it. MAYO-2's
 * pass keeps the rows of P1^t * Vdec^t in that row's place, and those have to start from zero
 * every time, which they do because the pass zeroes each as it folds it in. All three are silent
 * failures, producing a signature that simply does not verify, and none is reachable without a
 * retry: none of the 400 round-3 vectors restarts a MAYO-2 signature.</p>
 */
public class MayoRetryTest
    extends TestCase
{
    /**
     * A signer that fails its first {@code fails} {@code sampleSolution} calls, forcing that many
     * runs of the retry (ctr > 0) branch.
     */
    private static class RetryForcingSigner
        extends MayoSigner
    {
        private final int fails;
        private int calls = 0;

        RetryForcingSigner(int fails)
        {
            this.fails = fails;
        }

        boolean sampleSolution(byte[] A, byte[] y, byte[] x, long[] packedA)
        {
            // Fail the first attempts so the retry else-branch executes, re-deriving V (and
            // therefore Pv) for ctr == 1 and on.
            if (calls++ < fails)
            {
                return false;
            }
            return super.sampleSolution(A, y, x, packedA);
        }
    }

    /**
     * The seed {@link #testLastAttemptProducesValidSignature()} draws its keys and salts from: the
     * entropy input the NIST KAT generator starts from, 0x00 to 0x2f.
     */
    private static final String LAST_ATTEMPT_SEED =
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
            + "202122232425262728292a2b2c2d2e2f";

    public void testRetryProducesValidSignature()
        throws Exception
    {
        checkRetries(1, new SecureRandom());
    }

    /**
     * One retry rewinds the keystream's two streams once. Several of them do it several times,
     * each from where the attempt before left them, at the ends of P1 and P2.
     */
    public void testManyRetriesProduceValidSignature()
        throws Exception
    {
        checkRetries(5, new SecureRandom());
    }

    /**
     * The last attempt the ctr loop makes, reached by failing the 255 before it: V comes from the
     * largest ctr the loop hashes, after the most rewinds of the keystream a signature can take,
     * and a loop that stopped an attempt short would throw here rather than sign.
     * <p>
     * Whether that attempt's own system solves is then part of what is being tested, and on a
     * random key and salt it is a matter of chance: MAYO-1's system is square, k * o = m = 80, and
     * a square system over GF(16) is singular about one time in fifteen. So the keys and the salts
     * come from a fixed seed, which makes it a fact about the seed - one this seed has on all four
     * parameter sets.
     */
    public void testLastAttemptProducesValidSignature()
        throws Exception
    {
        checkRetries(255, new NISTSecureRandom(Hex.decode(LAST_ATTEMPT_SEED), null));
    }

    private void checkRetries(int retries, SecureRandom random)
        throws Exception
    {
        MayoParameters[] paramSets = MayoTestSets.all();

        for (int i = 0; i < paramSets.length; i++)
        {
            MayoParameters parameters = paramSets[i];

            MayoKeyPairGenerator kpGen = new MayoKeyPairGenerator();
            kpGen.init(new MayoKeyGenerationParameters(random, parameters));
            AsymmetricCipherKeyPair kp = kpGen.generateKeyPair();

            // By name: MayoParameters keeps Object's toString, whose identity hash changes from
            // run to run, and a message that changed with it would undo the fixed seed of
            // testLastAttemptProducesValidSignature.
            byte[] message = ("message for " + parameters.getName()).getBytes("UTF-8");

            // Sign with the retry-forcing signer (exercises ctr > 0).
            RetryForcingSigner signer = new RetryForcingSigner(retries);
            signer.init(true, new ParametersWithRandom(
                (MayoPrivateKeyParameters)kp.getPrivate(), random));
            byte[] sig = signer.generateSignature(message);

            assertEquals("signature length for " + parameters.getName(),
                parameters.getSigBytes(), sig.length);

            MayoSigner verifier = new MayoSigner();
            verifier.init(false, (MayoPublicKeyParameters)kp.getPublic());

            assertTrue("signature produced after " + retries + " retries must verify for "
                + parameters.getName(), verifier.verifySignature(message, sig));
        }
    }
}
