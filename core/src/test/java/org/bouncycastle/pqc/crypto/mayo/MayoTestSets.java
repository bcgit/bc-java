package org.bouncycastle.pqc.crypto.mayo;

/**
 * The four MAYO parameter sets, which nearly every test in this package walks.
 * <p>
 * They were written out a file at a time, so a fifth set - or a rename of one of these - meant
 * finding every copy. A method rather than a constant so that each caller gets an array of its
 * own: a shared one is mutable, and a test that sorted or shortened it would change what the
 * tests after it covered without saying so.
 */
class MayoTestSets
{
    private MayoTestSets()
    {
    }

    static MayoParameters[] all()
    {
        return new MayoParameters[]
            {
                MayoParameters.mayo1,
                MayoParameters.mayo2,
                MayoParameters.mayo3,
                MayoParameters.mayo5
            };
    }
}
