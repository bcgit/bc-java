package org.bouncycastle.pkix.test;

import java.security.Security;

import junit.extensions.TestSetup;
import junit.framework.Test;
import junit.framework.TestCase;
import junit.framework.TestSuite;
import org.bouncycastle.test.PrintTestResult;

public class AllTests
    extends TestCase
{
    public static void main (String[] args)
    {
        PrintTestResult.printResult(junit.textui.TestRunner.run(suite()));
    }
    
    public static Test suite()
    {
        TestSuite suite = new TestSuite("PKIX Tests");
        
        suite.addTestSuite(CheckerTest.class);
        suite.addTestSuite(RevocationTest.class);
        suite.addTestSuite(CrlReasonCodeTest.class);
        suite.addTestSuite(CheckNameConstraintsTest.class);
        suite.addTestSuite(IDPRelativeNameTest.class);
        suite.addTestSuite(QcStatementReviewerTest.class);
        suite.addTestSuite(PKIXCertPathReviewerPolicyTreeTest.class);
        suite.addTestSuite(PKIXCertPathReviewerCrlReasonTest.class);
        suite.addTestSuite(PKIXCertPathReviewerCrlScopeTest.class);
        suite.addTestSuite(PKIXCertPathReviewerCrlDistPointTest.class);
        suite.addTestSuite(PKIXCertPathReviewerCrlSelectionTest.class);
        suite.addTestSuite(TrustAnchorNameConstraintsTest.class);
        suite.addTestSuite(PKIXPathLengthTest.class);
        suite.addTestSuite(PolicyMappingsExtensionTest.class);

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
            Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());
        }

        protected void tearDown()
        {
            Security.removeProvider("BC");
        }
    }
}
