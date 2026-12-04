package org.bouncycastle.crypto.kems.mlkem;

import junit.extensions.TestSetup;
import junit.framework.Test;
import junit.framework.TestCase;
import junit.framework.TestSuite;
import org.bouncycastle.test.PrintTestResult;

public class AllTests
    extends TestCase
{
    public static void main(String[] args)
    {
        PrintTestResult.printResult(junit.textui.TestRunner.run(suite()));
    }

    public static Test suite()
    {
        TestSuite suite = new TestSuite("ML-KEM Internal Tests");

        suite.addTestSuite(SampleNttTest.class);
        suite.addTestSuite(PlantardNttTest.class);
        suite.addTestSuite(PlantardTransformTest.class);
        suite.addTestSuite(PointwiseAccumulateTest.class);
        suite.addTestSuite(CompressTest.class);
        suite.addTestSuite(IndCpaReferenceTest.class);

        return new BCTestSetup(suite);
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
