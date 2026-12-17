package org.bouncycastle.crypto.engines;

import java.math.BigInteger;

import org.bouncycastle.util.BigIntegers;

/**
 * Version hook for the private exponentiations of {@link RSACoreEngine}.
 * <p>
 * This base copy uses {@link BigIntegers#modOddPow(BigInteger, BigInteger, BigInteger)}. Its twin in
 * prov/src/main/jdk1.11 uses {@link BigInteger#modPow(BigInteger, BigInteger)} on Java 11 and later.
 * The two copies must keep the same members with the same signatures, and nothing else: callers in
 * the base tree are paired with whichever copy the runtime selects.
 * </p>
 */
class RSAExponentiation
{
    /**
     * Return x<sup>e</sup> mod m for a non-negative x and a non-negative e.
     */
    static BigInteger modPow(BigInteger x, BigInteger e, BigInteger m)
    {
        // only a malformed key has an even modulus here, and it is left to fail as it always did
        if (!m.testBit(0) || m.compareTo(BigIntegers.ONE) <= 0)
        {
            return x.modPow(e, m);
        }

        return BigIntegers.modOddPow(m, x, e);
    }
}
