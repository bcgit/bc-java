package org.bouncycastle.mls.test;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import junit.framework.TestCase;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.mls.crypto.MlsCipherSuite;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Strings;

/**
 * The cipher suites are shared singletons: the wire decoders hand every caller the same instance, so their
 * signing, hashing, key derivation and AEAD must not share state between threads. When they did, one thread's
 * signer.init could land between another's init and verifySignature, so a signature verified under the wrong
 * member's key, and a hash or AEAD operation produced a wrong result.
 */
public class MlsCipherSuiteConcurrencyTest
    extends TestCase
{
    private static final long RUN_MILLIS = 1500;

    public void testSharedSuiteUnderConcurrency()
        throws Exception
    {
        final MlsCipherSuite suite = MlsCipherSuite.getSuite(MlsCipherSuite.MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519);
        assertSame(suite, MlsCipherSuite.getSuite(MlsCipherSuite.MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519));

        AsymmetricCipherKeyPair kpA = suite.generateSignatureKeyPair();
        AsymmetricCipherKeyPair kpB = suite.generateSignatureKeyPair();
        final byte[] pubA = suite.serializeSignaturePublicKey(kpA.getPublic());
        final byte[] pubB = suite.serializeSignaturePublicKey(kpB.getPublic());
        byte[] privB = suite.serializeSignaturePrivateKey(kpB.getPrivate());

        final byte[] contentA = Strings.toByteArray("content attributed to A");
        final byte[] contentB = Strings.toByteArray("content sent by B");
        final byte[] forged = suite.signWithLabel(privB, "test", contentA);    // B's signature over A's content
        final byte[] legit = suite.signWithLabel(privB, "test", contentB);

        assertFalse(suite.verifyWithLabel(pubA, "test", contentA, forged));
        assertTrue(suite.verifyWithLabel(pubB, "test", contentB, legit));

        final byte[] hashInput = Strings.toByteArray("hash input");
        final byte[] expectedHash = suite.hash(hashInput);
        final byte[] secret = new byte[32];
        final byte[] expectedExpand = suite.getKDF().expandWithLabel(secret, "label", new byte[0], 32);
        final byte[] key = new byte[suite.getAEAD().getKeySize()];
        final byte[] nonce = new byte[suite.getAEAD().getNonceSize()];
        final byte[] plaintext = Strings.toByteArray("plaintext");
        final byte[] expectedCt = suite.getAEAD().seal(key, nonce, null, plaintext);

        final AtomicInteger wrongAccepts = new AtomicInteger();
        final AtomicInteger wrongRejects = new AtomicInteger();
        final AtomicInteger wrongResults = new AtomicInteger();
        final AtomicInteger exceptions = new AtomicInteger();
        final long end = System.currentTimeMillis() + RUN_MILLIS;

        List threads = new ArrayList();
        for (int i = 0; i != 2; i++)
        {
            threads.add(new Thread()
            {
                public void run()
                {
                    while (System.currentTimeMillis() < end)
                    {
                        try
                        {
                            if (suite.verifyWithLabel(pubA, "test", contentA, forged))
                            {
                                wrongAccepts.incrementAndGet();
                            }
                        }
                        catch (Exception e)
                        {
                            exceptions.incrementAndGet();
                        }
                    }
                }
            });
        }
        for (int i = 0; i != 4; i++)
        {
            threads.add(new Thread()
            {
                public void run()
                {
                    while (System.currentTimeMillis() < end)
                    {
                        try
                        {
                            if (!suite.verifyWithLabel(pubB, "test", contentB, legit))
                            {
                                wrongRejects.incrementAndGet();
                            }
                        }
                        catch (Exception e)
                        {
                            exceptions.incrementAndGet();
                        }
                    }
                }
            });
        }
        for (int i = 0; i != 2; i++)
        {
            threads.add(new Thread()
            {
                public void run()
                {
                    while (System.currentTimeMillis() < end)
                    {
                        try
                        {
                            if (!Arrays.areEqual(expectedHash, suite.hash(hashInput))
                                || !Arrays.areEqual(expectedExpand, suite.getKDF().expandWithLabel(secret, "label", new byte[0], 32))
                                || !Arrays.areEqual(expectedCt, suite.getAEAD().seal(key, nonce, null, plaintext))
                                || !Arrays.areEqual(plaintext, suite.getAEAD().open(key, nonce, null, expectedCt)))
                            {
                                wrongResults.incrementAndGet();
                            }
                        }
                        catch (Exception e)
                        {
                            exceptions.incrementAndGet();
                        }
                    }
                }
            });
        }

        for (int i = 0; i != threads.size(); i++)
        {
            ((Thread)threads.get(i)).start();
        }
        for (int i = 0; i != threads.size(); i++)
        {
            ((Thread)threads.get(i)).join();
        }

        assertEquals("signatures accepted under the wrong key", 0, wrongAccepts.get());
        assertEquals("legitimate signatures rejected", 0, wrongRejects.get());
        assertEquals("wrong hash, KDF or AEAD results", 0, wrongResults.get());
        assertEquals("exceptions from shared suite use", 0, exceptions.get());

        // and the suite is still sound afterwards
        assertTrue(Arrays.areEqual(expectedHash, suite.hash(hashInput)));
        assertTrue(suite.verifyWithLabel(pubB, "test", contentB, legit));
    }
}
