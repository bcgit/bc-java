package org.bouncycastle.pqc.crypto.sqisign;

import java.math.BigInteger;
import java.util.Random;

import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.test.SimpleTest;

/**
 * Checks {@link SQIsignEncode} (public keys, secret keys and signatures) and the parts of {@link SQIsignVerify} that
 * can be tested without a signature (the KAT signatures and the altered ones are verified through the public API by
 * {@code pqc.crypto.test.SQIsignTest}).
 * <p>
 * The matrix check is compared with an independent statement of what it must accept: entries in [0, 2^e), and the
 * matrix no larger than its negative modulo 2^e when both are read as the tuples (m00, m01, m10, m11) - the
 * specification's NormalizeMatrix picks, of the two matrices that give the same points up to sign, the one whose
 * first entry other than 0 and 2^(e - 1) is below 2^(e - 1). It runs over every matrix with entries from a set of
 * boundary values and over random ones. The decoders must reject a coordinate of p or more and keep everything
 * else, and give a secret key's integers the bounds C's decoding gives them; the hash must be SHAKE256("SQI" || pk ||
 * A || message).
 * </p>
 */
public class SQIsignVerifyTest
    extends SimpleTest
{
    public String getName()
    {
        return "SQIsignVerify";
    }

    public void performTest()
    {
        SQIsignEngine[] engines = SQIsignEngineTest.engines();
        for (int s = 0; s < engines.length; s++)
        {
            SQIsignEngine e = engines[s];
            Random rand = new Random(0x5351490000L + s);
            checkMatrixBoundaries(e);
            checkMatrixRandom(e, rand);
            checkEncodings(e, rand);
            checkHash(e, rand);
        }
    }

    /** Whether the check must accept M: entries in range, and M is the smaller of M and -M (mod 2^e). */
    private static boolean expectedCanonical(BigInteger[] m, int e)
    {
        BigInteger bound = BigInteger.ONE.shiftLeft(e);
        for (int k = 0; k < 4; k++)
        {
            if (m[k].signum() < 0 || m[k].compareTo(bound) >= 0)
            {
                return false;
            }
        }
        for (int k = 0; k < 4; k++)
        {
            int c = m[k].compareTo(m[k].negate().mod(bound));
            if (c != 0)
            {
                return c < 0;
            }
        }
        return true;
    }

    private static SQIsignSignature withMatrix(BigInteger[] m)
    {
        SQIsignSignature sig = new SQIsignSignature();
        sig.matBchallCanToBChall[0][0] = m[0];
        sig.matBchallCanToBChall[0][1] = m[1];
        sig.matBchallCanToBChall[1][0] = m[2];
        sig.matBchallCanToBChall[1][1] = m[3];
        return sig;
    }

    private void checkMatrixBoundaries(SQIsignEngine e)
    {
        int bits = e.responseBits + SQIsignEngine.HD_EXTRA_TORSION;
        BigInteger mid = BigInteger.ONE.shiftLeft(bits - 1);
        BigInteger bound = mid.shiftLeft(1);
        BigInteger[] values = { BigInteger.ZERO, BigInteger.ONE, mid.subtract(BigInteger.ONE), mid,
            mid.add(BigInteger.ONE), bound.subtract(BigInteger.ONE), bound, bound.add(BigInteger.ONE) };
        int n = values.length;
        int accepted = 0;
        BigInteger[] m = new BigInteger[4];
        for (int i = 0; i < n * n * n * n; i++)
        {
            m[0] = values[i % n];
            m[1] = values[(i / n) % n];
            m[2] = values[(i / (n * n)) % n];
            m[3] = values[i / (n * n * n)];
            boolean expected = expectedCanonical(m, bits);
            boolean actual = e.verify.checkCanonicalBasisChangeMatrix(withMatrix(m));
            if (expected != actual)
            {
                fail(e.name + ": matrix check " + actual + " for " + m[0].toString(16) + " " + m[1].toString(16) + " "
                    + m[2].toString(16) + " " + m[3].toString(16));
            }
            if (actual)
            {
                accepted++;
            }
        }
        // the six in-range values: 0 and mid are their own negatives, the other four pair up; so the accepted
        // matrices are the 2^4 with entries in {0, mid} and half of the remaining 6^4 - 2^4
        isTrue(e.name + ": accepted " + accepted, accepted == 16 + (1296 - 16) / 2);
    }

    private void checkMatrixRandom(SQIsignEngine e, Random rand)
    {
        int bits = e.responseBits + SQIsignEngine.HD_EXTRA_TORSION;
        BigInteger bound = BigInteger.ONE.shiftLeft(bits);
        BigInteger[] m = new BigInteger[4], neg = new BigInteger[4];
        for (int i = 0; i < 500; i++)
        {
            for (int k = 0; k < 4; k++)
            {
                // some entries zero, so the decision falls to a later entry
                m[k] = rand.nextInt(4) == 0 ? BigInteger.ZERO : new BigInteger(bits, rand);
                neg[k] = m[k].negate().mod(bound);
            }
            boolean a = e.verify.checkCanonicalBasisChangeMatrix(withMatrix(m));
            boolean b = e.verify.checkCanonicalBasisChangeMatrix(withMatrix(neg));
            isTrue(e.name + ": random matrix", a == expectedCanonical(m, bits) && b == expectedCanonical(neg, bits));
            isTrue(e.name + ": exactly one of M, -M", a != b || Arrays.areEqual(m, neg));
        }
    }

    private Fp randomFp(SQIsignEngine e, Random rand)
    {
        return e.gf.fpFromBigInteger(new BigInteger(e.p.bitLength() + 8, rand).mod(e.p));
    }

    private void checkEncodings(SQIsignEngine e, Random rand)
    {
        Fp2Field gf = e.gf;
        int fp = e.fpEncodedBytes;
        BigInteger top = BigInteger.ONE.shiftLeft(8 * fp).subtract(BigInteger.ONE);
        BigInteger[] nonCanonical = { e.p, e.p.add(BigInteger.ONE), top };

        // digits: little endian, truncated to the field as C's encode_digits truncates
        byte[] buf = new byte[e.responseBytes];
        SQIsignEncode.encodeDigits(buf, 0, BigInteger.valueOf(0x0102), e.responseBytes);
        isTrue(e.name + ": digits", buf[0] == 0x02 && buf[1] == 0x01 && buf[2] == 0);
        SQIsignEncode.encodeDigits(buf, 0, BigInteger.ONE.shiftLeft(8 * e.responseBytes).add(BigInteger.ONE),
            e.responseBytes);
        isTrue(e.name + ": digits truncated", SQIsignEncode.decodeDigits(buf, 0, e.responseBytes).equals(
            BigInteger.ONE));

        for (int i = 0; i < 20; i++)
        {
            // public key round trip
            SQIsignPublicKeyData pk = new SQIsignPublicKeyData(e.gf);
            e.gf.fpCopy(pk.curve.A.re, randomFp(e, rand));
            e.gf.fpCopy(pk.curve.A.im, randomFp(e, rand));
            pk.hintPk = rand.nextInt(256);
            byte[] enc = new byte[e.publicKeyBytes];
            e.encode.publicKeyToBytes(enc, 0, pk);
            SQIsignPublicKeyData pk2 = new SQIsignPublicKeyData(e.gf);
            isTrue(e.name + ": pk decodes", e.encode.publicKeyFromBytes(pk2, enc, 0));
            isTrue(e.name + ": pk round trip", gf.fp2IsEqual(pk.curve.A, pk2.curve.A) != 0 && gf.fp2IsOne(pk2.curve.C)
                != 0 && pk2.hintPk == pk.hintPk && !pk2.curve.isA24ComputedAndNormalized);

            // a projective curve is encoded as A / C
            Fp2 seven = new Fp2();
            gf.fp2SetSmall(seven, 7);
            gf.fp2Mul(pk.curve.A, pk.curve.A, seven);
            gf.fp2Copy(pk.curve.C, seven);
            byte[] enc7 = new byte[e.publicKeyBytes];
            e.encode.publicKeyToBytes(enc7, 0, pk);
            isTrue(e.name + ": pk is A / C", Arrays.areEqual(enc, enc7));

            // secret key round trip: the public key first, then N, x, y and the matrix; each integer decodes with the
            // bound C's ibz_copy_digits gives it, 64 times its number of 64-bit words plus 1, and the curve is pk's
            SQIsignSecretKeyData sk = new SQIsignSecretKeyData(e.gf);
            Ibz[] skInts = new Ibz[]{ sk.secretIdeal.norm, sk.secretIdeal.x, sk.secretIdeal.y,
                sk.matBAcanToBA0Two[0][0], sk.matBAcanToBA0Two[0][1], sk.matBAcanToBA0Two[1][0],
                sk.matBAcanToBA0Two[1][1] };
            for (int k = 0; k < skInts.length; k++)
            {
                skInts[k].v = new BigInteger(k < 3 ? 8 * fp : e.lambda, rand);
            }
            byte[] skEnc = new byte[e.secretKeyBytes];
            e.encode.secretKeyToBytes(skEnc, 0, sk, pk);
            isTrue(e.name + ": sk starts with pk", Arrays.areEqual(Arrays.copyOfRange(skEnc, 0, e.publicKeyBytes),
                enc));
            SQIsignSecretKeyData sk2 = new SQIsignSecretKeyData(e.gf);
            SQIsignPublicKeyData pkOfSk = new SQIsignPublicKeyData(e.gf);
            isTrue(e.name + ": sk decodes", e.encode.secretKeyFromBytes(sk2, pkOfSk, skEnc, 0));
            Ibz[] skInts2 = new Ibz[]{ sk2.secretIdeal.norm, sk2.secretIdeal.x, sk2.secretIdeal.y,
                sk2.matBAcanToBA0Two[0][0], sk2.matBAcanToBA0Two[0][1], sk2.matBAcanToBA0Two[1][0],
                sk2.matBAcanToBA0Two[1][1] };
            for (int k = 0; k < skInts.length; k++)
            {
                int bytes = k < 3 ? fp : e.challengeBytes;
                isTrue(e.name + ": sk integer " + k, skInts2[k].v.equals(skInts[k].v)
                    && skInts2[k].bitlen == 64 * ((bytes + 7) / 8) + 1);
            }
            // (pk itself is (7A : 7) by now; pk2 is its decoding)
            isTrue(e.name + ": sk curve", gf.fp2IsEqual(sk2.curve.A, pk2.curve.A) != 0 && gf.fp2IsOne(sk2.curve.C)
                != 0 && !sk2.curve.isA24ComputedAndNormalized && gf.fp2IsEqual(pkOfSk.curve.A, pk2.curve.A) != 0
                && pkOfSk.hintPk == pk.hintPk);
            byte[] skEnc2 = new byte[e.secretKeyBytes];
            e.encode.secretKeyToBytes(skEnc2, 0, sk2, pkOfSk);
            isTrue(e.name + ": sk re-encodes", Arrays.areEqual(skEnc, skEnc2));
            // a matrix entry of 2^lambda (NormalizeMatrix negating a zero entry) is written as its low bytes, 0
            sk.matBAcanToBA0Two[1][1].v = BigInteger.ONE.shiftLeft(e.lambda);
            e.encode.secretKeyToBytes(skEnc2, 0, sk, pk);
            isTrue(e.name + ": sk entry 2^lambda", SQIsignEncode.decodeDigits(skEnc2,
                e.secretKeyBytes - e.challengeBytes, e.challengeBytes).signum() == 0);

            // signature round trip
            SQIsignSignature sig = new SQIsignSignature();
            e.gf.fpCopy(sig.eAuxA.re, randomFp(e, rand));
            e.gf.fpCopy(sig.eAuxA.im, randomFp(e, rand));
            for (int k = 0; k < 4; k++)
            {
                sig.matBchallCanToBChall[k / 2][k % 2] = new BigInteger(8 * e.responseBytes, rand);
            }
            sig.challCoeff = new BigInteger(8 * e.challengeBytes, rand);
            sig.hintAux = rand.nextInt(256);
            sig.hintChall = rand.nextInt(256);
            byte[] sigEnc = new byte[e.signatureBytes];
            e.encode.signatureToBytes(sigEnc, 0, sig);
            SQIsignSignature sig2 = new SQIsignSignature();
            isTrue(e.name + ": sig decodes", e.encode.signatureFromBytes(sig2, sigEnc, 0));
            boolean same = gf.fp2IsEqual(sig.eAuxA, sig2.eAuxA) != 0 && sig.challCoeff.equals(sig2.challCoeff)
                && sig.hintAux == sig2.hintAux && sig.hintChall == sig2.hintChall;
            for (int k = 0; k < 4; k++)
            {
                same &= sig.matBchallCanToBChall[k / 2][k % 2].equals(sig2.matBchallCanToBChall[k / 2][k % 2]);
            }
            isTrue(e.name + ": sig round trip", same);
            byte[] sigEnc2 = new byte[e.signatureBytes];
            e.encode.signatureToBytes(sigEnc2, 0, sig2);
            isTrue(e.name + ": sig re-encodes", Arrays.areEqual(sigEnc, sigEnc2));

            // a coordinate of p or more makes the encoding invalid, whichever half it is in
            for (int half = 0; half < 2; half++)
            {
                for (int k = 0; k < nonCanonical.length; k++)
                {
                    byte[] bad = Arrays.clone(enc);
                    SQIsignEncode.encodeDigits(bad, half * fp, nonCanonical[k], fp);
                    isTrue(e.name + ": non-canonical pk",
                        !e.encode.publicKeyFromBytes(new SQIsignPublicKeyData(e.gf), bad, 0));
                    byte[] badSig = Arrays.clone(sigEnc);
                    SQIsignEncode.encodeDigits(badSig, half * fp, nonCanonical[k], fp);
                    isTrue(e.name + ": non-canonical sig", !e.encode.signatureFromBytes(new SQIsignSignature(), badSig,
                        0));
                }
                byte[] edge = Arrays.clone(enc);
                SQIsignEncode.encodeDigits(edge, half * fp, e.p.subtract(BigInteger.ONE), fp);
                isTrue(e.name + ": p - 1 is canonical",
                    e.encode.publicKeyFromBytes(new SQIsignPublicKeyData(e.gf), edge, 0));
            }
        }
    }

    private void checkHash(SQIsignEngine e, Random rand)
    {
        SQIsignPublicKeyData pk = new SQIsignPublicKeyData(e.gf);
        e.gf.fpCopy(pk.curve.A.re, randomFp(e, rand));
        e.gf.fpCopy(pk.curve.A.im, randomFp(e, rand));
        pk.hintPk = rand.nextInt(256);
        EcCurve com = new EcCurve(e.gf);
        e.gf.fpCopy(com.A.re, randomFp(e, rand));
        e.gf.fpCopy(com.A.im, randomFp(e, rand));
        byte[] msg = new byte[rand.nextInt(100)];
        rand.nextBytes(msg);

        byte[] pkEnc = new byte[e.publicKeyBytes];
        e.encode.publicKeyToBytes(pkEnc, 0, pk);
        byte[] aEnc = new byte[e.fp2EncodedBytes];
        e.gf.fp2Encode(aEnc, 0, com.A);
        SHAKEDigest d = new SHAKEDigest(256);
        d.update(new byte[]{ 'S', 'Q', 'I' }, 0, 3);
        d.update(pkEnc, 0, pkEnc.length);
        d.update(aEnc, 0, aEnc.length);
        d.update(msg, 0, msg.length);
        byte[] out = new byte[e.challengeBytes];
        d.doFinal(out, 0, out.length);
        isTrue(e.name + ": hash", e.verify.hashToChallenge(pk, com, msg).equals(SQIsignEncode.decodeDigits(out, 0,
            out.length)));
    }

    public static void main(String[] args)
    {
        runTest(new SQIsignVerifyTest());
    }
}
