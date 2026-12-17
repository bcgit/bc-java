package org.bouncycastle.jcajce.provider.test;

import junit.framework.Test;
import junit.framework.TestCase;
import junit.framework.TestSuite;
import org.bouncycastle.test.PrintTestResult;


public class AllTests11
        extends TestCase
{
    public static void main(String[] args)
    {

        PrintTestResult.printResult(junit.textui.TestRunner.run(suite()));
    }

    public static Test suite()
    {
        TestSuite suite = new TestSuite("JDK11 Provider Tests");
        suite.addTestSuite(XDHKeyTest.class);
        suite.addTestSuite(XDHKeyAgreementMRTest.class);
        suite.addTestSuite(XDHKeySpecMRTest.class);
        suite.addTestSuite(FalconNamedParameterSpecTest.class);
        suite.addTestSuite(OpenSSHKeyFactoryMRTest.class);
        suite.addTestSuite(EdECKeyFactoryMalformedMRTest.class);
        suite.addTestSuite(DRBGParametersMRTest.class);
        suite.addTestSuite(ChaCha20ParameterSpecMRTest.class);
        suite.addTestSuite(RSAExponentiationMRTest.class);
        return suite;
    }

}
