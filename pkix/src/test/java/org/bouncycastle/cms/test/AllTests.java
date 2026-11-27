package org.bouncycastle.cms.test;

import java.security.Security;

import javax.crypto.Cipher;

import junit.extensions.TestSetup;
import junit.framework.Test;
import junit.framework.TestCase;
import junit.framework.TestSuite;
import org.bouncycastle.test.PrintTestResult;

public class AllTests
    extends TestCase
{
    public static void main (String[] args) 
        throws Exception
    {
        PrintTestResult.printResult(junit.textui.TestRunner.run(suite()));
    }
    
    public static Test suite() 
        throws Exception
    {   
        TestSuite suite = new TestSuite("CMS tests");

        suite.addTest(NewCompressedDataTest.suite());
        suite.addTest(NewSignedDataTest.suite());
        suite.addTest(NewEnvelopedDataTest.suite());
        suite.addTestSuite(ContentEncryptorRandomTest.class);
        suite.addTestSuite(FrodoKEMEnvelopedDataTest.class);
        suite.addTestSuite(CMCEEnvelopedDataTest.class);
        suite.addTestSuite(KEMUkmEnvelopedDataTest.class);
        suite.addTestSuite(KEMTokenKeyEnvelopedDataTest.class);
        suite.addTestSuite(KeyAgreeTokenKeyEnvelopedDataTest.class);
        suite.addTestSuite(CompositeKEMEnvelopedDataTest.class);
        suite.addTestSuite(CompositeMLDSASignedDataTest.class);
        suite.addTest(PQCSignedDataTest.suite());
        suite.addTestSuite(KEMAuthEnvelopedDataTest.class);
        suite.addTest(NewAuthenticatedDataTest.suite());
        suite.addTest(NewAuthenticatedDataStreamTest.suite());
        suite.addTest(NewCompressedDataStreamTest.suite());
        suite.addTest(NewSignedDataStreamTest.suite());
        suite.addTest(NewAuthEnvelopedDataStreamTest.suite());
        suite.addTest(NewEnvelopedDataStreamTest.suite());
        suite.addTest(AuthEnvelopedDataTest.suite());

        suite.addTest(MiscDataStreamTest.suite());
        suite.addTest(Rfc4134Test.suite());
        suite.addTest(ConverterTest.suite());
        suite.addTestSuite(CMSMalformedContentTest.class);

        suite.addTest(BcEnvelopedDataTest.suite());
        suite.addTest(BcSignedDataTest.suite());
        suite.addTest(CMSAuthEnvelopedDataStreamGeneratorTest.suite());
        suite.addTest(InputStreamWithMACTest.suite());
        
        suite.addTest(new CMSTestSetup(new TestSuite(GOSTR3410_2012_256CmsSignVerifyDetached.class)));

        try
        {
            Cipher.getInstance("RSA", "SunJCE");

            suite.addTest(SunProviderTest.suite());
            suite.addTest(NullProviderTest.suite());
        }
        catch (Exception e)
        {
            // ignore
        }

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
