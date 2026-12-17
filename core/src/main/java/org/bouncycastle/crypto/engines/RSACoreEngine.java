package org.bouncycastle.crypto.engines;

import java.math.BigInteger;
import java.security.SecureRandom;

import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.CryptoServicePurpose;
import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.bouncycastle.crypto.DataLengthException;
import org.bouncycastle.crypto.constraints.ConstraintUtils;
import org.bouncycastle.crypto.constraints.DefaultServiceProperties;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.params.RSAKeyParameters;
import org.bouncycastle.crypto.params.RSAPrivateCrtKeyParameters;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.BigIntegers;
import org.bouncycastle.util.Properties;

/**
 * this does your basic RSA algorithm.
 * <p>
 * When a private key is used through its CRT values, the two half-size exponents are blinded with a fresh random
 * multiple of p - 1 and q - 1 on every operation. A private key with no CRT values (modulus and private
 * exponent only) cannot be blinded this way and is used as given. The private exponentiations go through
 * {@link RSAExponentiation}: on Java 8, and wherever the Java 11 classes of the multi-release jar are not
 * used, they are done with {@link BigIntegers#modOddPow(BigInteger, BigInteger, BigInteger)}.
 * </p>
 */
class RSACoreEngine
{
    static final String NO_LENSTRA_CHECK = "org.bouncycastle.rsa.no_lenstra_check";

    static final int EXPONENT_BLIND_BITS = 64;

    private RSAKeyParameters key;
    private boolean forEncryption;
    private SecureRandom random;

    /**
     * initialise the RSA engine.
     *
     * @param forEncryption true if we are encrypting, false otherwise.
     * @param param         the necessary RSA key parameters.
     */
    public void init(boolean forEncryption, CipherParameters parameters)
    {
        SecureRandom providedRandom = null;
        if (parameters instanceof ParametersWithRandom)
        {
            ParametersWithRandom withRandom = (ParametersWithRandom)parameters;
            providedRandom = withRandom.getRandom();
            parameters = withRandom.getParameters();
        }

        this.forEncryption = forEncryption;
        this.key = (RSAKeyParameters)parameters;

        int bitsOfSecurity = ConstraintUtils.bitsOfSecurityFor(key.getModulus());
        CryptoServicePurpose purpose = getPurpose(key.isPrivate(), forEncryption);
        CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties("RSA", bitsOfSecurity, key, purpose));

        // only CRT private keys use the random, for exponent blinding
        this.random = (key instanceof RSAPrivateCrtKeyParameters)
            ? CryptoServicesRegistrar.getSecureRandom(providedRandom) : null;
    }

    /**
     * Return the maximum size for an input block to this engine.
     * For RSA this is always one byte less than the key size on
     * encryption, and the same length as the key size on decryption.
     *
     * @return maximum size for an input block.
     */
    public int getInputBlockSize()
    {
        int bitSize = key.getModulus().bitLength();

        if (forEncryption)
        {
            return (bitSize + 7) / 8 - 1;
        }
        else
        {
            return (bitSize + 7) / 8;
        }
    }

    /**
     * Return the maximum size for an output block to this engine.
     * For RSA this is always one byte less than the key size on
     * decryption, and the same length as the key size on encryption.
     *
     * @return maximum size for an output block.
     */
    public int getOutputBlockSize()
    {
        int bitSize = key.getModulus().bitLength();

        if (forEncryption)
        {
            return (bitSize + 7) / 8;
        }
        else
        {
            return (bitSize + 7) / 8 - 1;
        }
    }

    public BigInteger convertInput(
        byte[] in,
        int inOff,
        int inLen)
    {
        if (inLen > (getInputBlockSize() + 1))
        {
            throw new DataLengthException("input too large for RSA cipher.");
        }
        else if (inLen == (getInputBlockSize() + 1) && !forEncryption)
        {
            throw new DataLengthException("input too large for RSA cipher.");
        }

        byte[] block;

        if (inOff != 0 || inLen != in.length)
        {
            block = new byte[inLen];

            System.arraycopy(in, inOff, block, 0, inLen);
        }
        else
        {
            block = in;
        }

        BigInteger res = new BigInteger(1, block);
        if (res.compareTo(key.getModulus()) >= 0)
        {
            throw new DataLengthException("input too large for RSA cipher.");
        }

        return res;
    }

    public byte[] convertOutput(
        BigInteger result)
    {
        byte[] output = result.toByteArray();

        if (forEncryption)
        {
            if (output[0] == 0 && output.length > getOutputBlockSize())        // have ended up with an extra zero byte, copy down.
            {
                byte[] tmp = new byte[output.length - 1];

                System.arraycopy(output, 1, tmp, 0, tmp.length);

                return tmp;
            }

            if (output.length < getOutputBlockSize())     // have ended up with less bytes than normal, lengthen
            {
                byte[] tmp = new byte[getOutputBlockSize()];

                System.arraycopy(output, 0, tmp, tmp.length - output.length, output.length);

                return tmp;
            }

            return output;
        }
        else
        {
            byte[] rv;
            if (output[0] == 0)        // have ended up with an extra zero byte, copy down.
            {
                rv = new byte[output.length - 1];

                System.arraycopy(output, 1, rv, 0, rv.length);
            }
            else        // maintain decryption time
            {
                rv = new byte[output.length];

                System.arraycopy(output, 0, rv, 0, rv.length);
            }

            Arrays.fill(output, (byte)0);

            return rv;
        }
    }

    public BigInteger processBlock(BigInteger input)
    {
        if (key instanceof RSAPrivateCrtKeyParameters)
        {
            //
            // we have the extra factors, use the Chinese Remainder Theorem - the author
            // wishes to express his thanks to Dirk Bonekaemper at rtsffm.com for
            // advice regarding the expression of this.
            //
            RSAPrivateCrtKeyParameters crtKey = (RSAPrivateCrtKeyParameters)key;

            BigInteger e = crtKey.getPublicExponent();
            if (e != null || Properties.isOverrideSet(NO_LENSTRA_CHECK))   // can't apply fault-attack countermeasure without public exponent
            {
                BigInteger p = crtKey.getP();
                BigInteger q = crtKey.getQ();
                BigInteger dP = crtKey.getDP();
                BigInteger dQ = crtKey.getDQ();
                BigInteger qInv = crtKey.getQInv();

                BigInteger mP, mQ, h, m;

                // mP = ((input mod p) ^ dP)) mod p, with dP blinded by a random multiple of p - 1
                mP = RSAExponentiation.modPow(input, blindExponent(dP, p.subtract(BigIntegers.ONE), random), p);

                // mQ = ((input mod q) ^ dQ)) mod q, with dQ blinded by a random multiple of q - 1
                mQ = RSAExponentiation.modPow(input, blindExponent(dQ, q.subtract(BigIntegers.ONE), random), q);

                // h = qInv * (mP - mQ) mod p
                h = mP.subtract(mQ);
                h = h.multiply(qInv);
                h = h.mod(p);               // mod (in Java) returns the positive residual

                // m = h * q + mQ
                m = h.multiply(q).add(mQ);

                if (e != null)
                {
                    // defence against Arjen Lenstra's CRT attack
                    BigInteger check = m.modPow(e, crtKey.getModulus());
                    if (!check.equals(input))
                    {
                        throw new IllegalStateException("RSA engine faulty decryption/signing detected");
                    }
                }

                return m;
            }
            else
            {
                if (key.getExponent() == null)
                {
                    throw new IllegalStateException("null exponent, should \"org.bouncycastle.rsa.no_lenstra_check\" be enabled?");
                }
            }
        }

        if (key.isPrivate())
        {
            return RSAExponentiation.modPow(input, key.getExponent(), key.getModulus());
        }

        return input.modPow(key.getExponent(), key.getModulus());
    }

    /**
     * Return exponent + r * order for a fresh random r of exactly {@link #EXPONENT_BLIND_BITS} bits.
     * For a prime p and order p - 1 the result gives the same power as exponent for every base,
     * including multiples of p, while a different exponent is used on every call.
     *
     * @param exponent the secret exponent.
     * @param order the group exponent, p - 1 for a prime p.
     * @param random the source of the blinding value.
     * @return the blinded exponent.
     */
    static BigInteger blindExponent(BigInteger exponent, BigInteger order, SecureRandom random)
    {
        BigInteger r = BigIntegers.createRandomBigInteger(EXPONENT_BLIND_BITS - 1, random)
            .setBit(EXPONENT_BLIND_BITS - 1);

        return exponent.add(r.multiply(order));
    }

    private CryptoServicePurpose getPurpose(boolean isPrivate, boolean forEncryption)
    {
        boolean isSigning = isPrivate && forEncryption;
        boolean isEncryption = !isPrivate && forEncryption;
        boolean isVerifying = !isPrivate && !forEncryption;

        if (isSigning)
        {
            return CryptoServicePurpose.SIGNING;
        }
        if (isEncryption)
        {
            return CryptoServicePurpose.ENCRYPTION;
        }
        if (isVerifying)
        {
            return CryptoServicePurpose.VERIFYING;
        }

        return CryptoServicePurpose.DECRYPTION;
    }
}
