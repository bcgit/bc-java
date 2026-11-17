package org.bouncycastle.pqc.crypto.test;

import junit.framework.Test;
import junit.framework.TestCase;
import junit.framework.TestSuite;
import org.bouncycastle.test.PrintTestResult;

public class AllTestsSnova
    extends TestCase
{
    public static void main(String[] args)
    {
        PrintTestResult.printResult(junit.textui.TestRunner.run(suite()));
    }

    public static Test suite()
    {
        TestSuite suite = new TestSuite("Lightweight SNOVA Tests");

        // the KATs of the sets with AES-128-CTR public-key expansion run from AllTestsSnovaAes, so the
        // two halves run as separate (parallel) forks.
        suite.addTest(TestSuite.createTest(SnovaTest.class, "testTestVectors"));
        suite.addTest(TestSuite.createTest(SnovaTest.class, "testParameterSetLengths"));
        suite.addTest(TestSuite.createTest(SnovaTest.class, "testTamperedPublicKeyHash"));
        suite.addTest(TestSuite.createTest(SnovaTest.class, "testAlteredSignatures"));
        suite.addTest(TestSuite.createTest(SnovaTest.class, "testSignerReinitialisation"));
        suite.addTest(TestSuite.createTest(SnovaTest.class, "testFailedInitClearsKey"));
        suite.addTest(TestSuite.createTest(SnovaTest.class, "testSubjectPublicKeyInfoEncoding"));
        suite.addTest(TestSuite.createTest(SnovaTest.class, "testPrivateKeyPublicKey"));
        suite.addTest(TestSuite.createTest(SnovaTest.class, "testPrivateKeyInfoEncoding"));
        suite.addTest(TestSuite.createTest(SnovaTest.class, "testPrivateKeyOnlyEncoding"));

        return new AllTests.BCTestSetup(suite);
    }
}
