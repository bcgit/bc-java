package org.bouncycastle.pqc.jcajce.provider.test;

import java.security.Security;

import junit.extensions.TestSetup;
import junit.framework.Test;
import junit.framework.TestCase;
import junit.framework.TestSuite;
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider;
import org.bouncycastle.test.PrintTestResult;

/**
 * Full test suite for the BCPQC provider.
 */
public class AllTests
    extends TestCase
{
    public static void main (String[] args)
    {
        PrintTestResult.printResult(junit.textui.TestRunner.run(suite()));
    }
    
    public static Test suite()
    {
        TestSuite suite = new TestSuite("PQC JCE Tests");
        
        if (Security.getProvider(BouncyCastlePQCProvider.PROVIDER_NAME) == null)
        {
            Security.addProvider(new BouncyCastlePQCProvider());
        }

        suite.addTestSuite(Sphincs256Test.class);
//        suite.addTestSuite(McElieceFujisakiCipherTest.class);
//        suite.addTestSuite(McElieceKobaraImaiCipherTest.class);
//        suite.addTestSuite(McEliecePointchevalCipherTest.class);
//        suite.addTestSuite(McElieceCipherTest.class);
//        suite.addTestSuite(McElieceKeyPairGeneratorTest.class);
//        suite.addTestSuite(McElieceCCA2KeyPairGeneratorTest.class);
        suite.addTestSuite(NewHopeTest.class);
        suite.addTestSuite(NewHopeKeyPairGeneratorTest.class);
        suite.addTestSuite(Sphincs256Test.class);
        suite.addTestSuite(Sphincs256KeyPairGeneratorTest.class);
        suite.addTestSuite(XMSSTest.class);
        suite.addTestSuite(XMSSMTTest.class);
        suite.addTestSuite(LMSTest.class);
        suite.addTestSuite(DeprecatedHashBasedKeyInterfaceTest.class);
        suite.addTestSuite(SLHDSAKeyPairGeneratorTest.class);
        suite.addTestSuite(SLHDSATest.class);
        suite.addTestSuite(CMCEKEMTest.class);
        suite.addTestSuite(FrodoKEMTest.class);
        suite.addTestSuite(XWingKEMTest.class);
        suite.addTestSuite(SABERTest.class);
        suite.addTestSuite(SABERKeyPairGeneratorTest.class);
        suite.addTestSuite(FalconTest.class);
        suite.addTestSuite(FalconKeyPairGeneratorTest.class);
        suite.addTestSuite(NTRUTest.class);
        suite.addTestSuite(NTRUKeyPairGeneratorTest.class);
        suite.addTestSuite(NTRULPRimeTest.class);
        suite.addTestSuite(NTRULPRimeKeyPairGeneratorTest.class);
        suite.addTestSuite(SNTRUPrimeTest.class);
        suite.addTestSuite(SNTRUPrimeKeyPairGeneratorTest.class);
        suite.addTestSuite(MLKEMTest.class);
        suite.addTestSuite(MLKEMKeyPairGeneratorTest.class);
        suite.addTestSuite(MLDSAKeyPairGeneratorTest.class);
        suite.addTestSuite(PQCDefaultRandomTest.class);
        suite.addTestSuite(MLDSATest.class);
        suite.addTestSuite(BIKEKeyPairGeneratorTest.class);
        suite.addTestSuite(BIKETest.class);
        suite.addTestSuite(HQCKeyPairGeneratorTest.class);
        suite.addTestSuite(HQCTest.class);
        suite.addTestSuite(NamedKeyPairGeneratorTest.class);
        suite.addTestSuite(NamedKeyFactoryTest.class);
        suite.addTestSuite(KeyAlgorithmRoundTripTest.class);
        suite.addTestSuite(KeyPairGeneratorSpecTest.class);
        suite.addTestSuite(KeyPairGeneratorStrengthTest.class);
        suite.addTestSuite(PreHashKeyInteropTest.class);
        suite.addTestSuite(SignatureSetParameterTest.class);
        suite.addTestSuite(MayoKeyPairGeneratorTest.class);
        suite.addTestSuite(MayoTest.class);
        suite.addTestSuite(SnovaTest.class);
        suite.addTestSuite(LegacyRoundOidTest.class);
        suite.addTestSuite(SDitHTest.class);
        suite.addTestSuite(FaestTest.class);
        suite.addTestSuite(QRUOVTest.class);
        suite.addTestSuite(HaetaeTest.class);
        suite.addTestSuite(UOVTest.class);
        suite.addTestSuite(MQOMTest.class);
        suite.addTestSuite(SQIsignTest.class);
        suite.addTestSuite(AIMerTest.class);
        suite.addTestSuite(ParameterSpecRoundTripTest.class);
        suite.addTestSuite(NTRUPlusTest.class);
        suite.addTestSuite(KEMKdfTest.class);
        suite.addTestSuite(NTRUPlusKeyPairGeneratorTest.class);
        suite.addTestSuite(SmaugTTest.class);
        suite.addTestSuite(KeyStoreTest.class);
        suite.addTestSuite(PQCRefusedInitTest.class);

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
            Security.addProvider(new BouncyCastlePQCProvider());
        }

        protected void tearDown()
        {
            Security.removeProvider("BCPQC");
        }
    }
}
