package org.bouncycastle.pqc.crypto.sqisign;

import junit.extensions.TestSetup;
import junit.framework.Test;
import junit.framework.TestCase;
import junit.framework.TestSuite;
import org.bouncycastle.test.PrintTestResult;
import org.bouncycastle.util.test.SimpleTestResult;

/**
 * Runs the package-private SQIsign {@code SimpleTest}s under JUnit, one test method per {@code SimpleTest}.
 */
public class AllTests
    extends TestCase
{
    public static void main(String[] args)
    {
        PrintTestResult.printResult(junit.textui.TestRunner.run(suite()));
    }

    public static Test suite()
    {
        TestSuite suite = new TestSuite("Lightweight SQIsign Internal Tests");

        suite.addTestSuite(AllTests.class);

        return new BCTestSetup(suite);
    }

    public void testSQIsignEngine()
    {
        run(new SQIsignEngineTest());
    }

    public void testFp2Field()
    {
        run(new Fp2FieldTest());
    }

    public void testFpMontgomery()
    {
        run(new FpMontgomeryTest());
    }

    public void testEc()
    {
        run(new EcTest());
    }

    public void testHd()
    {
        run(new HdTest());
    }

    public void testVerify()
    {
        run(new SQIsignVerifyTest());
    }

    public void testMp()
    {
        run(new MpTest());
    }

    public void testMpCt()
    {
        run(new MpCtTest());
    }

    public void testQuat()
    {
        run(new QuatTest());
    }

    public void testId2Iso()
    {
        run(new Id2IsoTest());
    }

    private static void run(org.bouncycastle.util.test.SimpleTest t)
    {
        SimpleTestResult r = (SimpleTestResult)t.perform();
        if (!r.isSuccessful())
        {
            if (r.getException() != null)
            {
                r.getException().printStackTrace();
            }
            fail(r.toString());
        }
    }

    static class BCTestSetup
        extends TestSetup
    {
        public BCTestSetup(Test test)
        {
            super(test);
        }

        protected void setUp()
        {
        }

        protected void tearDown()
        {
        }
    }
}
