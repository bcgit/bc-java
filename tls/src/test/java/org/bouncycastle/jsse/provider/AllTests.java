package org.bouncycastle.jsse.provider;

import junit.extensions.TestSetup;
import junit.framework.Test;
import junit.framework.TestCase;
import junit.framework.TestSuite;

/**
 * Suite for tests that need package-private access to {@code org.bouncycastle.jsse.provider}
 * internals (e.g. {@link HostnameUtil}). The Gradle test tasks run it by its own name.
 */
public class AllTests
    extends TestCase
{
    public static void main(String[] args)
    {
        junit.textui.TestRunner.run(suite());
    }

    public static Test suite()
    {
        TestSuite suite = new TestSuite("JSSE provider internal tests");

        suite.addTestSuite(ExtensionTypeInfoTest.class);
        suite.addTestSuite(HostnameUtilTest.class);
        suite.addTestSuite(NamedGroupInfoSelectServerTest.class);
        suite.addTestSuite(OcspStapleCacheTest.class);
        suite.addTestSuite(OcspStapleHttpFetcherTest.class);
        suite.addTestSuite(ProvAlgorithmCheckerSigAlgNameTest.class);
        suite.addTestSuite(ReflectionUtilTest.class);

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
