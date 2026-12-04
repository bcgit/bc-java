package org.bouncycastle.jcajce.provider.test;

import java.security.Security;

import junit.extensions.TestSetup;
import junit.framework.Test;
import junit.framework.TestCase;
import junit.framework.TestSuite;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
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
        TestSuite suite = new TestSuite("JCAJCE Provider Tests");

        suite.addTestSuite(ECAlgorithmParametersTest.class);
        suite.addTestSuite(GeneralKeyTest.class);
        suite.addTestSuite(KdfUtilTest.class);
        suite.addTestSuite(LEATest.class);
        suite.addTestSuite(HybridRandomProviderTest.class);
        suite.addTestSuite(PrivateConstructorTest.class);
        suite.addTestSuite(RandomTest.class);
        suite.addTestSuite(RFC3211WrapTest.class);
        suite.addTestSuite(SP80038GTest.class);
        suite.addTestSuite(CompositeKeyTest.class);
        suite.addTestSuite(CompositeSignaturesTest.class);
        suite.addTestSuite(CompositeMLKEMTest.class);
        suite.addTestSuite(BouncyCastleProviderTest.class);
        suite.addTestSuite(PQCSignatureTest.class);
        suite.addTestSuite(PQCKeyDestructionTest.class);
        suite.addTestSuite(ECRSAKeyDestructionTest.class);
        suite.addTestSuite(ClassicalKeyDestructionTest.class);
        suite.addTestSuite(HashBasedKeyDestructionTest.class);
        suite.addTestSuite(EdECKeyDestructionTest.class);
        suite.addTestSuite(WrapperKeyDestructionTest.class);
        suite.addTestSuite(SecretKeyUtilTest.class);
        suite.addTestSuite(PKCS12PBMAC1StoreTest.class);
        suite.addTestSuite(SignatureSetParameterTest.class);
        suite.addTestSuite(CryptoServiceConstraintsTest.class);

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
            Security.addProvider(new BouncyCastleProvider());
        }

        protected void tearDown()
        {
            Security.removeProvider("BC");
        }
    }
}
