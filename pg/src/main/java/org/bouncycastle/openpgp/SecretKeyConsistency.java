package org.bouncycastle.openpgp;

import java.math.BigInteger;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.cryptlib.CryptlibObjectIdentifiers;
import org.bouncycastle.asn1.edec.EdECObjectIdentifiers;
import org.bouncycastle.asn1.x9.ECNamedCurveTable;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.bcpg.BCPGKey;
import org.bouncycastle.bcpg.DSAPublicBCPGKey;
import org.bouncycastle.bcpg.DSASecretBCPGKey;
import org.bouncycastle.bcpg.ECPublicBCPGKey;
import org.bouncycastle.bcpg.ECSecretBCPGKey;
import org.bouncycastle.bcpg.EdSecretBCPGKey;
import org.bouncycastle.bcpg.ElGamalPublicBCPGKey;
import org.bouncycastle.bcpg.ElGamalSecretBCPGKey;
import org.bouncycastle.bcpg.MLDSACompositePublicBCPGKey;
import org.bouncycastle.bcpg.MLDSACompositeSecretBCPGKey;
import org.bouncycastle.bcpg.MLKEMCompositePublicBCPGKey;
import org.bouncycastle.bcpg.MLKEMCompositeSecretBCPGKey;
import org.bouncycastle.bcpg.OctetArrayBCPGKey;
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags;
import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.bcpg.RSAPublicBCPGKey;
import org.bouncycastle.bcpg.RSASecretBCPGKey;
import org.bouncycastle.math.ec.ECPoint;
import org.bouncycastle.math.ec.FixedPointCombMultiplier;
import org.bouncycastle.math.ec.rfc7748.X25519;
import org.bouncycastle.math.ec.rfc7748.X448;
import org.bouncycastle.math.ec.rfc8032.Ed25519;
import org.bouncycastle.math.ec.rfc8032.Ed448;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.BigIntegers;
import org.bouncycastle.util.Properties;

/**
 * Checks that a decrypted secret key belongs to the public key stored beside it.
 * <p>
 * The public key fields of a Secret-Key packet are covered by neither the encryption nor the
 * checksum of a key protected with S2K usage 254 or 255 (or not protected at all), so someone able
 * to modify the stored key can replace them, and the key still unlocks. The secret would then be
 * used with parameters it was never generated for, which can leak it (RFC 9580 sec. 13.7; Bruseghini,
 * Paterson and Huigens, "Victory by KO", CCS 2022). AEAD protection (usage 253) authenticates the
 * public key, so such keys do not need this check.
 * <p>
 * For a composite key only the traditional half is checked: the ML-DSA and ML-KEM halves are
 * stored as seeds and the operations expand them, never reading the stored public half.
 */
class SecretKeyConsistency
{
    private SecretKeyConsistency()
    {
    }

    /**
     * Throw a PGPException if the secret key material does not match the public key packet.
     *
     * @param pubPk the public key packet stored with the secret key.
     * @param secKey the decrypted secret key material.
     * @throws PGPException if they do not match.
     */
    static void check(PublicKeyPacket pubPk, BCPGKey secKey)
        throws PGPException
    {
        checkSize(pubPk);

        boolean consistent;
        try
        {
            consistent = isConsistent(pubPk, secKey);
        }
        catch (RuntimeException e)
        {
            // a malformed public key (an unknown curve, an invalid point) cannot match either
            consistent = false;
        }

        if (!consistent)
        {
            throw new PGPException("secret key does not match its public key");
        }
    }

    /**
     * The check exponentiates modulo the stored p, which a modified key file controls and an MPI lets
     * run to 65535 bits, so p is held to the bound core applies to the same public keys
     * ({@link Properties#DH_MAX_SIZE}, {@link Properties#DSA_MAX_SIZE}); a DSA q must be shorter than
     * p, as it divides p - 1, before it is exponentiated with or tested for primality.
     */
    private static void checkSize(PublicKeyPacket pubPk)
        throws PGPException
    {
        switch (pubPk.getAlgorithm())
        {
        case PublicKeyAlgorithmTags.ELGAMAL_ENCRYPT:
        case PublicKeyAlgorithmTags.ELGAMAL_GENERAL:
            if (((ElGamalPublicBCPGKey)pubPk.getKey()).getP().bitLength() > Properties.asInteger(Properties.DH_MAX_SIZE, 16384))
            {
                throw new PGPException("ElGamal modulus out of range");
            }
            break;
        case PublicKeyAlgorithmTags.DSA:
        {
            DSAPublicBCPGKey dsaPub = (DSAPublicBCPGKey)pubPk.getKey();
            if (dsaPub.getP().bitLength() > Properties.asInteger(Properties.DSA_MAX_SIZE, 16384))
            {
                throw new PGPException("DSA modulus out of range");
            }
            if (dsaPub.getQ().bitLength() >= dsaPub.getP().bitLength())
            {
                throw new PGPException("DSA subgroup order out of range");
            }
            break;
        }
        default:
            break;
        }
    }

    /**
     * Return true if keys of this algorithm are checked, false if the check passes them unexamined.
     *
     * @param algorithm a public key algorithm tag.
     * @return true if the algorithm is checked.
     */
    static boolean isChecked(int algorithm)
    {
        switch (algorithm)
        {
        case PublicKeyAlgorithmTags.RSA_ENCRYPT:
        case PublicKeyAlgorithmTags.RSA_GENERAL:
        case PublicKeyAlgorithmTags.RSA_SIGN:
        case PublicKeyAlgorithmTags.DSA:
        case PublicKeyAlgorithmTags.ELGAMAL_ENCRYPT:
        case PublicKeyAlgorithmTags.ELGAMAL_GENERAL:
        case PublicKeyAlgorithmTags.ECDH:
        case PublicKeyAlgorithmTags.ECDSA:
        case PublicKeyAlgorithmTags.EDDSA_LEGACY:
        case PublicKeyAlgorithmTags.X25519:
        case PublicKeyAlgorithmTags.X448:
        case PublicKeyAlgorithmTags.Ed25519:
        case PublicKeyAlgorithmTags.Ed448:
        case PublicKeyAlgorithmTags.MLDSA65_Ed25519:
        case PublicKeyAlgorithmTags.MLDSA87_Ed448:
        case PublicKeyAlgorithmTags.MLKEM768_X25519:
        case PublicKeyAlgorithmTags.MLKEM1024_X448:
        case PublicKeyAlgorithmTags.SLHDSA_SHAKE_128s:
        case PublicKeyAlgorithmTags.SLHDSA_SHAKE_128f:
        case PublicKeyAlgorithmTags.SLHDSA_SHAKE_256s:
            return true;
        default:
            return false;
        }
    }

    private static boolean isConsistent(PublicKeyPacket pubPk, BCPGKey secKey)
    {
        BCPGKey pubKey = pubPk.getKey();

        switch (pubPk.getAlgorithm())
        {
        case PublicKeyAlgorithmTags.RSA_ENCRYPT:
        case PublicKeyAlgorithmTags.RSA_GENERAL:
        case PublicKeyAlgorithmTags.RSA_SIGN:
            return isConsistentRSA((RSAPublicBCPGKey)pubKey, (RSASecretBCPGKey)secKey);
        case PublicKeyAlgorithmTags.DSA:
            return isConsistentDSA((DSAPublicBCPGKey)pubKey, ((DSASecretBCPGKey)secKey).getX());
        case PublicKeyAlgorithmTags.ELGAMAL_ENCRYPT:
        case PublicKeyAlgorithmTags.ELGAMAL_GENERAL:
        {
            ElGamalPublicBCPGKey elPub = (ElGamalPublicBCPGKey)pubKey;
            BigInteger x = ((ElGamalSecretBCPGKey)secKey).getX();

            // x may be at or above p: given l == bitLength(p) a generator draws any l-bit value (PKCS#3 sec. 7.1)
            return x.signum() > 0 && x.bitLength() <= elPub.getP().bitLength()
                && elPub.getG().modPow(x, elPub.getP()).equals(elPub.getY());
        }
        case PublicKeyAlgorithmTags.ECDH:
        {
            ECPublicBCPGKey ecPub = (ECPublicBCPGKey)pubKey;
            ASN1ObjectIdentifier curveOID = ecPub.getCurveOID();
            BigInteger x = ((ECSecretBCPGKey)secKey).getX();

            // legacy X25519 and X448 store the native scalar byte reversed, the point prefixed with 0x40
            if (curveOID.equals(CryptlibObjectIdentifiers.curvey25519) || curveOID.equals(EdECObjectIdentifiers.id_X25519))
            {
                byte[] k = Arrays.reverseInPlace(BigIntegers.asUnsignedByteArray(X25519.SCALAR_SIZE, x));
                byte[] r = new byte[X25519.POINT_SIZE];
                X25519.scalarMultBase(k, 0, r, 0);
                Arrays.clear(k);
                return Arrays.constantTimeAreEqual(Arrays.prepend(r, (byte)0x40), encodedPoint(ecPub));
            }
            if (curveOID.equals(EdECObjectIdentifiers.id_X448))
            {
                byte[] k = Arrays.reverseInPlace(BigIntegers.asUnsignedByteArray(X448.SCALAR_SIZE, x));
                byte[] r = new byte[X448.POINT_SIZE];
                X448.scalarMultBase(k, 0, r, 0);
                Arrays.clear(k);
                return Arrays.constantTimeAreEqual(Arrays.prepend(r, (byte)0x40), encodedPoint(ecPub));
            }
            return isConsistentEC(ecPub, x);
        }
        case PublicKeyAlgorithmTags.ECDSA:
            return isConsistentEC((ECPublicBCPGKey)pubKey, ((ECSecretBCPGKey)secKey).getX());
        case PublicKeyAlgorithmTags.EDDSA_LEGACY:
        {
            ECPublicBCPGKey edPub = (ECPublicBCPGKey)pubKey;
            BigInteger x = ((EdSecretBCPGKey)secKey).getX();
            byte[] pEnc = encodedPoint(edPub);
            byte[] point = (pEnc.length > 0 && pEnc[0] == 0x40) ? Arrays.copyOfRange(pEnc, 1, pEnc.length) : pEnc;

            if (edPub.getCurveOID().equals(EdECObjectIdentifiers.id_Ed448))
            {
                return isConsistentEd448(BigIntegers.asUnsignedByteArray(Ed448.SECRET_KEY_SIZE, x), point);
            }
            return isConsistentEd25519(BigIntegers.asUnsignedByteArray(Ed25519.SECRET_KEY_SIZE, x), point);
        }
        case PublicKeyAlgorithmTags.X25519:
            return isConsistentX25519(((OctetArrayBCPGKey)secKey).getKey(), ((OctetArrayBCPGKey)pubKey).getKey());
        case PublicKeyAlgorithmTags.X448:
            return isConsistentX448(((OctetArrayBCPGKey)secKey).getKey(), ((OctetArrayBCPGKey)pubKey).getKey());
        case PublicKeyAlgorithmTags.Ed25519:
            return isConsistentEd25519(((OctetArrayBCPGKey)secKey).getKey(), ((OctetArrayBCPGKey)pubKey).getKey());
        case PublicKeyAlgorithmTags.Ed448:
            return isConsistentEd448(((OctetArrayBCPGKey)secKey).getKey(), ((OctetArrayBCPGKey)pubKey).getKey());
        case PublicKeyAlgorithmTags.MLDSA65_Ed25519:
        {
            byte[] sk = ((MLDSACompositeSecretBCPGKey)secKey).getEdDSASecretKey();
            return isConsistentEd25519(sk, ((MLDSACompositePublicBCPGKey)pubKey).getEdDSAPublicKey());
        }
        case PublicKeyAlgorithmTags.MLDSA87_Ed448:
        {
            byte[] sk = ((MLDSACompositeSecretBCPGKey)secKey).getEdDSASecretKey();
            return isConsistentEd448(sk, ((MLDSACompositePublicBCPGKey)pubKey).getEdDSAPublicKey());
        }
        case PublicKeyAlgorithmTags.MLKEM768_X25519:
        {
            byte[] sk = ((MLKEMCompositeSecretBCPGKey)secKey).getECDHSecretKey();
            return isConsistentX25519(sk, ((MLKEMCompositePublicBCPGKey)pubKey).getECDHPublicKey());
        }
        case PublicKeyAlgorithmTags.MLKEM1024_X448:
        {
            byte[] sk = ((MLKEMCompositeSecretBCPGKey)secKey).getECDHSecretKey();
            return isConsistentX448(sk, ((MLKEMCompositePublicBCPGKey)pubKey).getECDHPublicKey());
        }
        case PublicKeyAlgorithmTags.SLHDSA_SHAKE_128s:
        case PublicKeyAlgorithmTags.SLHDSA_SHAKE_128f:
        case PublicKeyAlgorithmTags.SLHDSA_SHAKE_256s:
        {
            // SK.seed || SK.prf || PK.seed || PK.root, the public key being PK.seed || PK.root
            byte[] sk = ((OctetArrayBCPGKey)secKey).getKey();
            byte[] pk = ((OctetArrayBCPGKey)pubKey).getKey();
            return sk.length == 2 * pk.length
                && Arrays.constantTimeAreEqual(pk, Arrays.copyOfRange(sk, pk.length, sk.length));
        }
        default:
            return true;
        }
    }

    private static boolean isConsistentRSA(RSAPublicBCPGKey pub, RSASecretBCPGKey sec)
    {
        BigInteger p = sec.getPrimeP();
        BigInteger q = sec.getPrimeQ();
        BigInteger e = pub.getPublicExponent();

        // n = p * q, and e inverts the CRT exponents the private operation uses
        return pub.getModulus().equals(p.multiply(q))
            && e.multiply(sec.getPrimeExponentP()).mod(p.subtract(BigIntegers.ONE)).equals(BigIntegers.ONE)
            && e.multiply(sec.getPrimeExponentQ()).mod(q.subtract(BigIntegers.ONE)).equals(BigIntegers.ONE);
    }

    private static boolean isConsistentDSA(DSAPublicBCPGKey pub, BigInteger x)
    {
        BigInteger p = pub.getP();
        BigInteger q = pub.getQ();
        BigInteger g = pub.getG();

        // y = g^x fixes p and g; q must also be the prime order of g, as signing works modulo q
        return isInRange(x, q)
            && g.compareTo(BigIntegers.ONE) > 0 && g.compareTo(p) < 0
            && g.modPow(q, p).equals(BigIntegers.ONE)
            && q.isProbablePrime(100)
            && g.modPow(x, p).equals(pub.getY());
    }

    private static boolean isConsistentEC(ECPublicBCPGKey pub, BigInteger d)
    {
        X9ECParameters x9 = ECNamedCurveTable.getByOID(pub.getCurveOID());
        if (x9 == null || !isInRange(d, x9.getN()))
        {
            return false;
        }

        ECPoint q = x9.getCurve().decodePoint(BigIntegers.asUnsignedByteArray(pub.getEncodedPoint()));
        ECPoint computed = new FixedPointCombMultiplier().multiply(x9.getG(), d);

        return computed.equals(q);
    }

    private static boolean isConsistentX25519(byte[] sk, byte[] pk)
    {
        byte[] r = new byte[X25519.POINT_SIZE];
        X25519.scalarMultBase(sk, 0, r, 0);
        return Arrays.constantTimeAreEqual(r, pk);
    }

    private static boolean isConsistentX448(byte[] sk, byte[] pk)
    {
        byte[] r = new byte[X448.POINT_SIZE];
        X448.scalarMultBase(sk, 0, r, 0);
        return Arrays.constantTimeAreEqual(r, pk);
    }

    private static boolean isConsistentEd25519(byte[] sk, byte[] pk)
    {
        byte[] r = new byte[Ed25519.PUBLIC_KEY_SIZE];
        Ed25519.generatePublicKey(sk, 0, r, 0);
        return Arrays.constantTimeAreEqual(r, pk);
    }

    private static boolean isConsistentEd448(byte[] sk, byte[] pk)
    {
        byte[] r = new byte[Ed448.PUBLIC_KEY_SIZE];
        Ed448.generatePublicKey(sk, 0, r, 0);
        return Arrays.constantTimeAreEqual(r, pk);
    }

    private static byte[] encodedPoint(ECPublicBCPGKey pub)
    {
        return BigIntegers.asUnsignedByteArray(pub.getEncodedPoint());
    }

    private static boolean isInRange(BigInteger x, BigInteger bound)
    {
        return x.signum() > 0 && x.compareTo(bound) < 0;
    }
}
