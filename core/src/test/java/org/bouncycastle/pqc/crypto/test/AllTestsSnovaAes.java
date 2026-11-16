package org.bouncycastle.pqc.crypto.test;

import junit.framework.Test;
import junit.framework.TestCase;
import junit.framework.TestSuite;
import org.bouncycastle.test.PrintTestResult;

public class AllTestsSnovaAes
    extends TestCase
{
    public static void main(String[] args)
    {
        PrintTestResult.printResult(junit.textui.TestRunner.run(suite()));
    }

    public static Test suite()
    {
        TestSuite suite = new TestSuite("Lightweight SNOVA Tests (AES)");

        // the KATs of the sets with AES-128-CTR public-key expansion; see AllTestsSnova.
        suite.addTest(TestSuite.createTest(SnovaTest.class, "testTestVectorsAes"));

        return new AllTests.BCTestSetup(suite);
    }
}
