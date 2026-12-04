package org.bouncycastle.pqc.crypto.sqisign;

import java.math.BigInteger;

import org.bouncycastle.util.Arrays;

/**
 * The byte encodings of keys and signatures: port of {@code src/verification/ref/lvlx/encode_public.c} and
 * {@code src/signature/ref/lvlx/encode_secret.c} (Chapter 6 of the specification).
 * <p>
 * A public key is A(E_pk) || hint_pk, a signature A(E_aux) || m00 || m01 || m10 || m11 || chl || hint_aux ||
 * hint_chall, a secret key the public key || N || x || y || m00 || m01 || m10 || m11 with (x, y, N) the secret ideal
 * and m its matrix. Elements of GF(p^2) are re then im, each FP_ENCODED_BYTES bytes little endian; the matrix entries
 * (RESPONSE_BYTES each in a signature, CHALLENGE_BYTES in a secret key), the challenge (CHALLENGE_BYTES) and the
 * ideal (FP_ENCODED_BYTES each) are unsigned little-endian integers, the hints one byte each.
 * </p>
 * <p>
 * A half of a GF(p^2) element must be below p, as the specification has it: the decoders return false for a value
 * of p or more.
 * </p>
 */
final class SQIsignEncode
{
    private final SQIsignEngine engine;
    private final Fp2Field gf;

    SQIsignEncode(SQIsignEngine engine)
    {
        this.engine = engine;
        this.gf = engine.gf;
    }

    /** {@code encode_digits}: the low nbytes bytes of x, little endian. */
    static void encodeDigits(byte[] enc, int off, BigInteger x, int nbytes)
    {
        for (int i = 0; i < nbytes; i++)
        {
            enc[off + i] = (byte)x.shiftRight(8 * i).intValue();
        }
    }

    /**
     * {@code decode_digits}: nbytes little-endian bytes as a non-negative integer. The bytes can be those of a private
     * key, so the big-endian copy made of them is cleared before this returns.
     */
    static BigInteger decodeDigits(byte[] enc, int off, int nbytes)
    {
        byte[] be = new byte[nbytes];
        for (int i = 0; i < nbytes; i++)
        {
            be[nbytes - 1 - i] = enc[off + i];
        }
        BigInteger x = new BigInteger(1, be);
        Arrays.fill(be, (byte)0);
        return x;
    }

    /** {@code proj_to_bytes}: x / z, which z must be non-zero for; returns the offset after it. */
    private int projToBytes(byte[] enc, int off, Fp2 x, Fp2 z)
    {
        Fp2 tmp = new Fp2();
        gf.fp2Copy(tmp, z);
        gf.fp2Inv(tmp);
        gf.fp2Mul(tmp, x, tmp);
        gf.fp2Encode(enc, off, tmp);
        return off + engine.fp2EncodedBytes;
    }

    /**
     * {@code ec_curve_from_bytes}: curve = (A : 1) with A24 = (0 : 0), not computed (C clears the whole curve first).
     * Returns false if a half of A is not below p.
     */
    private boolean curveFromBytes(EcCurve curve, byte[] enc, int off)
    {
        gf.fp2SetZero(curve.A24.x);
        gf.fp2SetZero(curve.A24.z);
        curve.isA24ComputedAndNormalized = false;
        int canonical = gf.fp2Decode(curve.A, enc, off);
        gf.fp2SetOne(curve.C);
        return canonical != 0;
    }

    /** {@code public_key_to_bytes}: PUBLICKEY_BYTES bytes at off. */
    void publicKeyToBytes(byte[] enc, int off, SQIsignPublicKeyData pk)
    {
        off = projToBytes(enc, off, pk.curve.A, pk.curve.C);
        enc[off] = (byte)pk.hintPk;
    }

    /** {@code public_key_from_bytes}: PUBLICKEY_BYTES bytes at off. Returns false if A is not canonical. */
    boolean publicKeyFromBytes(SQIsignPublicKeyData pk, byte[] enc, int off)
    {
        boolean canonical = curveFromBytes(pk.curve, enc, off);
        pk.hintPk = enc[off + engine.fp2EncodedBytes] & 0xFF;
        return canonical;
    }

    /**
     * {@code secret_key_to_bytes}: SECRETKEY_BYTES bytes at off, pk's encoding first. The integers are non-negative,
     * as C requires; each is written as its low bytes, so a matrix entry of 2^lambda is written as 0.
     */
    void secretKeyToBytes(byte[] enc, int off, SQIsignSecretKeyData sk, SQIsignPublicKeyData pk)
    {
        publicKeyToBytes(enc, off, pk);
        off += engine.publicKeyBytes;

        encodeDigits(enc, off, sk.secretIdeal.norm.v, engine.fpEncodedBytes);
        off += engine.fpEncodedBytes;
        encodeDigits(enc, off, sk.secretIdeal.x.v, engine.fpEncodedBytes);
        off += engine.fpEncodedBytes;
        encodeDigits(enc, off, sk.secretIdeal.y.v, engine.fpEncodedBytes);
        off += engine.fpEncodedBytes;

        for (int i = 0; i < 2; i++)
        {
            for (int j = 0; j < 2; j++)
            {
                encodeDigits(enc, off, sk.matBAcanToBA0Two[i][j].v, engine.challengeBytes);
                off += engine.challengeBytes;
            }
        }
    }

    /**
     * {@code secret_key_from_bytes}: SECRETKEY_BYTES bytes at off into sk and pk (sk's curve is pk's). Each integer
     * gets the bound C's decoding gives it, 64 times its number of 64-bit words plus 1. Returns false if A of the
     * public key is not canonical.
     */
    boolean secretKeyFromBytes(SQIsignSecretKeyData sk, SQIsignPublicKeyData pk, byte[] enc, int off)
    {
        boolean canonical = publicKeyFromBytes(pk, enc, off);
        off += engine.publicKeyBytes;

        off = ibzFromBytes(sk.secretIdeal.norm, enc, off, engine.fpEncodedBytes);
        off = ibzFromBytes(sk.secretIdeal.x, enc, off, engine.fpEncodedBytes);
        off = ibzFromBytes(sk.secretIdeal.y, enc, off, engine.fpEncodedBytes);

        for (int i = 0; i < 2; i++)
        {
            for (int j = 0; j < 2; j++)
            {
                off = ibzFromBytes(sk.matBAcanToBA0Two[i][j], enc, off, engine.challengeBytes);
            }
        }

        EcCurve.copy(sk.curve, pk.curve);
        return canonical;
    }

    /** {@code sig_ibz_from_bytes}: x = nbytes unsigned little-endian bytes at off; returns the offset after them. */
    private int ibzFromBytes(Ibz x, byte[] enc, int off, int nbytes)
    {
        int ndigits = (nbytes + 7) / 8;
        engine.mp.copyBits(x, decodeDigits(enc, off, nbytes), 64 * ndigits);
        return off + nbytes;
    }

    /** {@code signature_to_bytes}: SIGNATURE_BYTES bytes at off. */
    void signatureToBytes(byte[] enc, int off, SQIsignSignature sig)
    {
        gf.fp2Encode(enc, off, sig.eAuxA);
        off += engine.fp2EncodedBytes;

        for (int i = 0; i < 2; i++)
        {
            for (int j = 0; j < 2; j++)
            {
                encodeDigits(enc, off, sig.matBchallCanToBChall[i][j], engine.responseBytes);
                off += engine.responseBytes;
            }
        }

        encodeDigits(enc, off, sig.challCoeff, engine.challengeBytes);
        off += engine.challengeBytes;

        enc[off++] = (byte)sig.hintAux;
        enc[off] = (byte)sig.hintChall;
    }

    /** {@code signature_from_bytes}: SIGNATURE_BYTES bytes at off. Returns false if A(E_aux) is not canonical. */
    boolean signatureFromBytes(SQIsignSignature sig, byte[] enc, int off)
    {
        boolean canonical = gf.fp2Decode(sig.eAuxA, enc, off) != 0;
        off += engine.fp2EncodedBytes;

        for (int i = 0; i < 2; i++)
        {
            for (int j = 0; j < 2; j++)
            {
                sig.matBchallCanToBChall[i][j] = decodeDigits(enc, off, engine.responseBytes);
                off += engine.responseBytes;
            }
        }

        sig.challCoeff = decodeDigits(enc, off, engine.challengeBytes);
        off += engine.challengeBytes;

        sig.hintAux = enc[off++] & 0xFF;
        sig.hintChall = enc[off] & 0xFF;
        return canonical;
    }
}
