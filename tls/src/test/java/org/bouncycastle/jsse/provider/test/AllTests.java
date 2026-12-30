package org.bouncycastle.jsse.provider.test;

import junit.extensions.TestSetup;
import junit.framework.Test;
import junit.framework.TestCase;
import junit.framework.TestSuite;

import org.bouncycastle.test.PrintTestResult;

public class AllTests
    extends TestCase
{
    public static void main(String[] args)
        throws Exception
    {
       PrintTestResult.printResult( junit.textui.TestRunner.run(suite()));
    }

    public static Test suite()
        throws Exception
    {
        TestSuite suite = new TestSuite("JSSE tests");

        suite.addTestSuite(BasicClientAuthTlsTest.class);
        suite.addTestSuite(BasicTlsTest.class);
        suite.addTestSuite(ClientAuthResumptionTest.class);
        suite.addTestSuite(ConfigTest.class);
        suite.addTestSuite(DefaultParametersTest.class);
        suite.addTestSuite(DisableExtensionsTest.class);
        suite.addTestSuite(EarlyKeyShareTest.class);
        suite.addTestSuite(ECDSACredentialsTest.class);
        suite.addTestSuite(EdDSACredentialsTest.class);
        suite.addTestSuite(FailedHandshakeTest.class);
        suite.addTestSuite(HandshakeTimeoutTest.class);
        suite.addTestSuite(InstanceTest.class);
        suite.addTestSuite(KeyManagerFactoryTest.class);
        suite.addTestSuite(MLDSACredentialsTest.class);
        suite.addTestSuite(FipsMLDSACredentialsTest.class);
        suite.addTestSuite(NamedGroupsTest.class);
        suite.addTestSuite(DefaultNamedGroupsOrderTest.class);
        suite.addTestSuite(OcspStaplingTest.class);
        suite.addTestSuite(PSSCredentialsTest.class);
        suite.addTestSuite(RequestedServerNamesTest.class);
        suite.addTestSuite(SLHDSACredentialsTest.class);
        suite.addTestSuite(SM2CredentialsTest.class);
        suite.addTestSuite(SNIServerNameValidationTest.class);
        suite.addTestSuite(SSLEngineDelegatedTaskTest.class);
        suite.addTestSuite(SSLServerSocketTest.class);
        suite.addTestSuite(SSLSocketTest.class);
        suite.addTestSuite(TlsFipsTest.class);
        suite.addTestSuite(URLConnectionUtilRedirectTest.class);
        suite.addTestSuite(UseNamedGroupsOrderTest.class);
        suite.addTestSuite(UseSignatureSchemesOrderTest.class);


        if (hasClass("javax.net.ssl.CertPathTrustManagerParameters"))
        {
            suite.addTestSuite(TrustManagerFactoryTest.class);
        }

        suite.addTest(CipherSuitesTestSuite.suite());
        suite.addTest(CipherSuitesEngineTestSuite.suite());
        suite.addTest(FipsCipherSuitesTestSuite.suite());
        suite.addTest(FipsCipherSuitesEngineTestSuite.suite());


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

    private static boolean hasClass(String name)
    {
        try
        {
            AllTests.class.getClassLoader().loadClass(name);
            return true;
        }
        catch (Exception e)
        {
            return false;
        }
    }
}
