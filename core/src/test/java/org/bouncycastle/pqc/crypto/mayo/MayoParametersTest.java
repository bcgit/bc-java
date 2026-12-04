package org.bouncycastle.pqc.crypto.mayo;

import java.security.SecureRandom;

import junit.framework.TestCase;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.math.raw.GF16;
import org.bouncycastle.util.Arrays;

/**
 * Regression tests for {@link MayoParameters}.
 *
 * <p>The four parameter sets are {@code public static final} singletons shared by every caller
 * in the JVM, and the reduction polynomial {@link MayoParameters#getFTail()} describes is
 * consulted afresh on each sign and verify. Handing out the live array therefore let any caller
 * permanently change it for every subsequent MAYO operation of that parameter set - silently,
 * and for the rest of the JVM's life. The whipping schedule is read the same way and is not
 * handed out at all.</p>
 */
public class MayoParametersTest
    extends TestCase
{
    private static final MayoParameters[] PARAMETER_SETS = MayoTestSets.all();

    /**
     * Every size the parameter set publishes, against the value the round-3 specification gives
     * for it.
     *
     * <p>The constructor derives all of these from n, m, o, k and salt_bytes rather than taking
     * them as arguments each parameter set writes out by hand, which is what stops a change to
     * n, m, o or k leaving one of them behind - round 3 revised those four for MAYO-1 and
     * MAYO-2, and every dependent size had to be edited alongside with nothing checking that it
     * had been. What derivation gives up is the specification's own numbers being visible in the
     * source, and this is where they went: a wrong formula in the constructor fails here rather
     * than reaching a KAT, and it says which size and which parameter set.</p>
     */
    public void testSizesAgreeWithSpecification()
    {
        // n, m, m_vec_limbs, o, v, A_cols, k, m_bytes, O_bytes, v_bytes, r_bytes, P1_bytes,
        // P2_bytes, csk_bytes, cpk_bytes, sig_bytes, salt_bytes, digest_bytes, pk_seed_bytes,
        // sk_seed_bytes - one row per parameter set, in the order MayoTestSets lists them.
        int[][] expected = new int[][]
            {
                {88, 80, 5, 8, 80, 81, 10, 40, 320, 40, 40, 129600, 25600, 24, 1456, 464, 24, 32, 16, 24},
                {86, 64, 4, 13, 73, 66, 5, 32, 475, 37, 33, 86432, 30368, 24, 2928, 239, 24, 32, 16, 24},
                {118, 108, 7, 10, 108, 111, 11, 54, 540, 54, 55, 317844, 58320, 32, 2986, 681, 32, 48, 16, 32},
                {154, 142, 9, 12, 142, 145, 12, 71, 852, 71, 72, 720863, 120984, 40, 5554, 964, 40, 64, 16, 40}
            };
        String[] labels = new String[]
            {
                "n", "m", "m_vec_limbs", "o", "v", "A_cols", "k", "m_bytes", "O_bytes", "v_bytes",
                "r_bytes", "P1_bytes", "P2_bytes", "csk_bytes", "cpk_bytes", "sig_bytes",
                "salt_bytes", "digest_bytes", "pk_seed_bytes", "sk_seed_bytes"
            };

        assertEquals("a parameter set has been added or removed",
            expected.length, PARAMETER_SETS.length);

        for (int i = 0; i != PARAMETER_SETS.length; i++)
        {
            MayoParameters parameters = PARAMETER_SETS[i];
            int[] actual = new int[]
                {
                    parameters.getN(), parameters.getM(), parameters.getMVecLimbs(),
                    parameters.getO(), parameters.getV(), parameters.getACols(),
                    parameters.getK(), parameters.getMBytes(), parameters.getOBytes(),
                    parameters.getVBytes(), parameters.getRBytes(), parameters.getP1Bytes(),
                    parameters.getP2Bytes(), parameters.getCskBytes(), parameters.getCpkBytes(),
                    parameters.getSigBytes(), parameters.getSaltBytes(),
                    parameters.getDigestBytes(), parameters.getPkSeedBytes(),
                    parameters.getSkSeedBytes()
                };

            assertEquals(labels.length, actual.length);

            for (int j = 0; j != actual.length; j++)
            {
                assertEquals(parameters.getName() + ": " + labels[j], expected[i][j], actual[j]);
            }
        }
    }

    public void testFTailIsNotAliased()
    {
        for (int i = 0; i != PARAMETER_SETS.length; i++)
        {
            MayoParameters parameters = PARAMETER_SETS[i];
            int[] first = parameters.getFTail();
            int[] second = parameters.getFTail();

            assertNotSame(parameters.getName() + ": getFTail() aliases the parameter set",
                first, second);

            java.util.Arrays.fill(first, 0);

            assertTrue(parameters.getName() + ": f-tail corrupted by a caller",
                Arrays.areEqual(second, parameters.getFTail()));
        }
    }

    /**
     * The table computeA reads is the tail weighted by the four powers of two, built once when
     * the parameter set is constructed. A derived copy can say something its source does not, so
     * this asserts what it holds - and that it really is one table rather than one per call,
     * which is the whole reason for it being here rather than in the signer.
     */
    public void testFTailTabAgreesWithFTail()
    {
        for (int i = 0; i != PARAMETER_SETS.length; i++)
        {
            MayoParameters parameters = PARAMETER_SETS[i];
            int[] fTail = parameters.getFTail();
            byte[] tab = parameters.fTailTab();

            assertSame(parameters.getName() + ": fTailTab() rebuilds the table",
                tab, parameters.fTailTab());

            assertEquals(parameters.getName() + ": fTailTab is the wrong length",
                fTail.length << 2, tab.length);

            for (int j = 0; j != fTail.length; j++)
            {
                for (int b = 0; b != 4; b++)
                {
                    assertEquals(parameters.getName() + ": fTailTab[" + ((j << 2) + b) + "]",
                        (byte)GF16.mul(fTail[j], 1 << b), tab[(j << 2) + b]);
                }
            }
        }
    }

    /**
     * The whipping schedule names each E_{i,j} with i >= j exactly once: k(k + 1) / 2 labels,
     * each a row and a column below k with the row no smaller than the column.
     */
    public void testWhipPosShape()
    {
        for (int i = 0; i != PARAMETER_SETS.length; i++)
        {
            MayoParameters parameters = PARAMETER_SETS[i];
            int k = parameters.getK();
            int[] whip = parameters.whipPos();
            boolean[] seen = new boolean[k * k];

            assertEquals(parameters.getName() + ": whipping schedule has the wrong size",
                k * (k + 1), whip.length);

            for (int l = 0; l != whip.length; l += 2)
            {
                int row = whip[l], col = whip[l + 1];

                assertTrue(parameters.getName() + ": label " + (l >> 1) + " out of range",
                    0 <= col && col <= row && row < k);
                assertFalse(parameters.getName() + ": E_{" + row + "," + col + "} labelled twice",
                    seen[row * k + col]);
                seen[row * k + col] = true;
            }
        }
    }

    /**
     * The end result the aliasing would have had: one caller zeroing what it got back from an
     * accessor, and every later signature of that parameter set - in any other thread - failing
     * to verify.
     */
    public void testSigningSurvivesAccessorMutation()
        throws Exception
    {
        SecureRandom random = new SecureRandom();

        for (int i = 0; i != PARAMETER_SETS.length; i++)
        {
            MayoParameters parameters = PARAMETER_SETS[i];

            MayoKeyPairGenerator kpGen = new MayoKeyPairGenerator();
            kpGen.init(new MayoKeyGenerationParameters(random, parameters));
            AsymmetricCipherKeyPair kp = kpGen.generateKeyPair();

            java.util.Arrays.fill(parameters.getFTail(), 0);

            byte[] message = ("message for " + parameters.getName()).getBytes("UTF-8");

            MayoSigner signer = new MayoSigner();
            signer.init(true, new ParametersWithRandom(
                (MayoPrivateKeyParameters)kp.getPrivate(), random));
            byte[] sig = signer.generateSignature(message);

            MayoSigner verifier = new MayoSigner();
            verifier.init(false, (MayoPublicKeyParameters)kp.getPublic());

            assertTrue(parameters.getName() + ": signature no longer verifies",
                verifier.verifySignature(message, sig));
        }
    }
}
