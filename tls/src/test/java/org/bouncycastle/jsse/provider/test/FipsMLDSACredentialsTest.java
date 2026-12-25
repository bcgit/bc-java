package org.bouncycastle.jsse.provider.test;

/**
 * The {@link MLDSACredentialsTest} handshakes with the BCJSSE provider in FIPS mode. ML-DSA (FIPS 204)
 * is an approved signature scheme there, so a caller that names mldsa44, mldsa65 or mldsa87 can
 * negotiate it; it stays out of the default signature schemes in either mode.
 */
public class FipsMLDSACredentialsTest
    extends MLDSACredentialsTest
{
    protected void setUp()
    {
        super.setUp();
        FipsTestUtils.setupFipsSuite();
    }

    protected void tearDown()
    {
        FipsTestUtils.teardownFipsSuite();
        super.tearDown();
    }
}
