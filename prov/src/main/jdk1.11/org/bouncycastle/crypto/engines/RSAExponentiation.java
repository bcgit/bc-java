package org.bouncycastle.crypto.engines;

import java.math.BigInteger;

/**
 * Version hook for the private exponentiations of {@link RSACoreEngine}.
 * <p>
 * This Java 11 copy uses {@link BigInteger#modPow(BigInteger, BigInteger)}. Its twin in
 * core/src/main/java uses BigIntegers.modOddPow. The two copies must keep the same members with
 * the same signatures, and nothing else: callers in the base tree are paired with whichever copy
 * the runtime selects.
 * </p>
 */
class RSAExponentiation
{
    /**
     * Return x<sup>e</sup> mod m for a non-negative x and a non-negative e.
     */
    static BigInteger modPow(BigInteger x, BigInteger e, BigInteger m)
    {
        return x.modPow(e, m);
    }
}
