package org.bouncycastle.math.ec.rfc9380.test;

import junit.extensions.TestSetup;
import junit.framework.Test;
import junit.framework.TestCase;
import junit.framework.TestSuite;
import org.bouncycastle.math.ec.rfc9380.HashToFieldTest;
import org.bouncycastle.test.PrintTestResult;

public class AllTests
    extends TestCase
{
    public static void main(String[] args)
        throws Exception
    {
        PrintTestResult.printResult(junit.textui.TestRunner.run(suite()));
    }

    public static Test suite()
        throws Exception
    {
        TestSuite suite = new TestSuite("RFC 9380 math tests");

        suite.addTestSuite(Curve25519Test.class);
        suite.addTestSuite(Curve448Test.class);
        suite.addTestSuite(Edwards25519Test.class);
        suite.addTestSuite(Edwards448Test.class);
        suite.addTestSuite(HashToFieldTest.class);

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
