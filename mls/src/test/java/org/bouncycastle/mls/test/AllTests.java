package org.bouncycastle.mls.test;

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
        TestSuite suite = new TestSuite("MLS Tests");

        suite.addTestSuite(ClientVectorTest.class);
        suite.addTestSuite(ExternalCommitRemoveTest.class);
        suite.addTestSuite(GroupKeySetTest.class);
        suite.addTestSuite(LeafIndexRangeTest.class);
        suite.addTestSuite(LeafNodeX509BindingTest.class);
        suite.addTestSuite(MessageProtectionTest.class);
        suite.addTestSuite(MLSInputStreamTest.class);
        suite.addTestSuite(MlsCipherSuiteConcurrencyTest.class);
        suite.addTestSuite(NewMemberMessageNPETest.class);
        suite.addTestSuite(PQCipherSuiteTest.class);
        suite.addTestSuite(RemovedMemberTest.class);
        suite.addTestSuite(RemoveAddTest.class);
        suite.addTestSuite(ReInitWelcomeTest.class);
        suite.addTestSuite(TreeKEMParentHashTest.class);
        suite.addTestSuite(UnknownProposalReferenceTest.class);
        suite.addTestSuite(SubgroupMembershipTest.class);
        suite.addTestSuite(VectorTest.class);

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
