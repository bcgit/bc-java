package org.bouncycastle.pqc.crypto.sqisign;

import java.math.BigInteger;
import java.util.Random;

import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Strings;
import org.bouncycastle.util.encoders.Hex;
import org.bouncycastle.util.test.SimpleTest;

/**
 * Checks {@link Fp2Field} against the C reference and against the field axioms.
 * <p>
 * The battery runs every GF(p) and GF(p^2) operation the protocol code uses over 60 elements per parameter set:
 * twelve special values (0, 1, i, -1, 2, -2, 3, -i, -1 - i, 2i, -1/2 + i/2, -1 + i) and 48 elements derived from
 * SHAKE256, each paired with another element of the list. The results, in a fixed order, are hashed with SHAKE256,
 * and the digest must equal the one the C reference produces from the same battery (a small program linked
 * against the v3 reference's {@code gf} library, radix 64). This pins the operations whose result the
 * mathematics leaves open: which square root {@code fp2_sqrt} returns and what it returns for a non-square, the
 * order {@code fp2_less_than} defines, the sign conventions of {@code fp2_mul_by_i}, the low-bit rule of
 * {@code fp_cswap} and the decoding of out-of-range encodings, half by half.
 * </p>
 */
public class Fp2FieldTest
    extends SimpleTest
{
    // SHAKE256 of the battery's results as the C reference computes them, per parameter set
    private static final String[] C_DIGESTS = {
        "6fee55070813b66aeab62c05b722b8af90dc78282653f91b6cd8b39cd94ddcca",
        "88d3a453ae8012f85567b00c232c2182a6d9655ce95d5561bcbacfedf6db9fcb",
        "92a3437f540cd467b24d47d6cba37ee0b8bc705f9d6b54d20b46204d5f5f168d"
    };

    private static final int NSPECIAL = 12;
    private static final int NRANDOM = 48;
    private static final int NALL = NSPECIAL + NRANDOM;

    public String getName()
    {
        return "Fp2Field";
    }

    public void performTest()
    {
        SQIsignEngine[] engines = SQIsignEngineTest.engines();
        for (int s = 0; s < engines.length; s++)
        {
            SQIsignEngine e = engines[s];
            byte[] digest = battery(e, null);
            if (!Arrays.areEqual(Hex.decode(C_DIGESTS[s]), digest))
            {
                fail(e.name + " battery digest " + Hex.toHexString(digest) + " differs from the C reference");
            }
            checkAxioms(e);
        }
    }

    /**
     * Runs the battery and returns the SHAKE256 digest of its results; when {@code lines} is not null it also
     * receives one line {@code "<k> <op> <hex>"} per result, in the format the C program prints.
     */
    static byte[] battery(SQIsignEngine e, StringBuffer lines)
    {
        Fp2Field gf = e.gf;
        BigInteger p = e.p;
        BigInteger pm1 = p.subtract(BigInteger.ONE);
        Sink out = new Sink(lines);

        BigInteger[][] special = {
            { BigInteger.ZERO, BigInteger.ZERO }, { BigInteger.ONE, BigInteger.ZERO },
            { BigInteger.ZERO, BigInteger.ONE }, { pm1, BigInteger.ZERO },
            { BigInteger.valueOf(2), BigInteger.ZERO }, { p.subtract(BigInteger.valueOf(2)), BigInteger.ZERO },
            { BigInteger.valueOf(3), BigInteger.ZERO }, { BigInteger.ZERO, pm1 },
            { pm1, pm1 }, { BigInteger.ZERO, BigInteger.valueOf(2) },
            { pm1.shiftRight(1), p.add(BigInteger.ONE).shiftRight(1) }, { pm1, BigInteger.ONE }
        };
        Fp2[] all = new Fp2[NALL];
        for (int i = 0; i < NSPECIAL; i++)
        {
            all[i] = new Fp2(gf.fpFromBigInteger(special[i][0]), gf.fpFromBigInteger(special[i][1]));
        }
        byte[] tag = Strings.toByteArray("SQIsign v3 GF test vectors" + e.name);
        int width = e.fpEncodedBytes + 16;
        for (int i = 0; i < NRANDOM; i++)
        {
            byte[] in = Arrays.concatenate(tag,
                new byte[]{ (byte)i, (byte)(i >>> 8), (byte)(i >>> 16), (byte)(i >>> 24) });
            byte[] buf = new byte[2 * width];
            SHAKEDigest shake = new SHAKEDigest(256);
            shake.update(in, 0, in.length);
            shake.doFinal(buf, 0, buf.length);
            all[NSPECIAL + i] = new Fp2(gf.fpFromBigInteger(le(buf, 0, width).mod(p)),
                gf.fpFromBigInteger(le(buf, width, width).mod(p)));
        }

        BigInteger cofactor = BigInteger.valueOf(e.pCofactorFor2f);
        BigInteger e2 = BigInteger.valueOf(5).shiftLeft(64).add(new BigInteger("0123456789abcdef", 16));

        for (int k = 0; k < NALL; k++)
        {
            Fp2 a = all[k];
            Fp2 b = all[(7 * k + 3) % NALL];
            Fp2 r = new Fp2(), s = new Fp2();
            Fp f = new Fp();

            out.fp2(gf, k, "in", a);
            gf.fp2Add(r, a, b);
            out.fp2(gf, k, "add", r);
            gf.fp2Sub(r, a, b);
            out.fp2(gf, k, "sub", r);
            gf.fp2Neg(r, a);
            out.fp2(gf, k, "neg", r);
            gf.fp2Mul(r, a, b);
            out.fp2(gf, k, "mul", r);
            gf.fp2Sqr(r, a);
            out.fp2(gf, k, "sqr", r);
            gf.fp2Copy(r, a);
            gf.fp2Inv(r);
            out.fp2(gf, k, "inv", r);
            gf.fp2Half(r, a);
            out.fp2(gf, k, "half", r);
            gf.fp2MulSmall(r, a, 3);
            out.fp2(gf, k, "mul_small3", r);
            gf.fp2MulSmall(r, a, 0x7fffffff);
            out.fp2(gf, k, "mul_small_max", r);
            gf.fp2AddOne(r, a);
            out.fp2(gf, k, "add_one", r);
            gf.fp2MulByI(r, a, 0);
            out.fp2(gf, k, "mul_by_i0", r);
            gf.fp2MulByI(r, a, 1);
            out.fp2(gf, k, "mul_by_i1", r);
            gf.fp2Frob(r, a);
            out.fp2(gf, k, "frob", r);

            out.mask(k, "is_square", gf.fp2IsSquare(a));
            gf.fp2Copy(r, a);
            gf.fp2Sqrt(r);
            out.fp2(gf, k, "sqrt", r);
            gf.fp2Copy(r, a);
            out.mask(k, "sqrt_verify", gf.fp2SqrtVerify(r));
            out.fp2(gf, k, "sqrt_verify_out", r);
            gf.fp2Sqr(r, a);
            gf.fp2Sqrt(r);
            out.fp2(gf, k, "sqrt_of_sqr", r);

            out.mask(k, "lt_ab", gf.fp2LessThan(a, b));
            out.mask(k, "lt_ba", gf.fp2LessThan(b, a));
            out.mask(k, "lt_aa", gf.fp2LessThan(a, a));
            out.mask(k, "is_zero", gf.fp2IsZero(a));
            out.mask(k, "is_one", gf.fp2IsOne(a));
            out.mask(k, "is_equal_ab", gf.fp2IsEqual(a, b));
            out.mask(k, "is_equal_aa", gf.fp2IsEqual(a, a));

            out.mask(k, "fp_is_square", gf.fpIsSquare(a.re));
            gf.fpCopy(f, a.re);
            gf.fpSqrt(f);
            out.fp(gf, k, "fp_sqrt", f);
            gf.fpCopy(f, a.re);
            gf.fpInv(f);
            out.fp(gf, k, "fp_inv", f);
            gf.fpExp3Div4(f, a.re);
            out.fp(gf, k, "fp_exp3div4", f);
            gf.fpHalf(f, a.re);
            out.fp(gf, k, "fp_half", f);
            gf.fpMul(f, a.re, a.im);
            out.fp(gf, k, "fp_mul", f);
            gf.fpSqr(f, a.im);
            out.fp(gf, k, "fp_sqr", f);

            gf.fp2PowVartime(r, a, cofactor);
            out.fp2(gf, k, "pow_cofactor", r);
            gf.fp2PowVartime(r, a, e2);
            out.fp2(gf, k, "pow_e2", r);

            byte[] enc = new byte[gf.fp2EncodedBytes];
            gf.fp2Encode(enc, 0, a);
            out.mask(k, "decode_mask", gf.fp2Decode(r, enc, 0));
            out.fp2(gf, k, "decode", r);

            gf.fp2Select(r, a, b, 0);
            out.fp2(gf, k, "select0", r);
            gf.fp2Select(r, a, b, 0xFFFFFFFF);
            out.fp2(gf, k, "select1", r);
            gf.fp2Copy(r, a);
            gf.fp2Copy(s, b);
            gf.fp2Cswap(r, s, 2);
            out.fp2(gf, k, "cswap2_a", r);
            out.fp2(gf, k, "cswap2_b", s);
            gf.fp2Cswap(r, s, 0xFFFFFFFF);
            out.fp2(gf, k, "cswapm1_a", r);
            out.fp2(gf, k, "cswapm1_b", s);
        }

        Fp2[] v = new Fp2[NRANDOM];
        for (int i = 0; i < NRANDOM; i++)
        {
            v[i] = new Fp2();
            gf.fp2Copy(v[i], all[NSPECIAL + i]);
        }
        gf.fp2BatchedInv(v, NRANDOM);
        for (int i = 0; i < NRANDOM; i++)
        {
            out.fp2(gf, i, "batched_inv", v[i]);
        }
        gf.fp2SetZero(v[0]);
        gf.fp2BatchedInv(v, 1);
        out.fp2(gf, 0, "batched_inv_zero", v[0]);

        // decoding boundaries: p - 1, p, all ones, zero, and fp2 encodings with one half out of range, of which
        // the other half is still decoded
        byte[] enc = new byte[gf.fp2EncodedBytes];
        Fp d = new Fp(), minusOne = gf.fpFromBigInteger(pm1);
        Fp2 d2 = new Fp2();
        gf.fpEncode(enc, 0, minusOne);
        out.mask(0, "fp_decode_pm1_mask", gf.fpDecode(d, enc, 0));
        out.fp(gf, 0, "fp_decode_pm1", d);
        enc[0]++;
        out.mask(0, "fp_decode_p_mask", gf.fpDecode(d, enc, 0));
        out.fp(gf, 0, "fp_decode_p", d);
        Arrays.fill(enc, 0, gf.encodedBytes, (byte)0xff);
        out.mask(0, "fp_decode_ones_mask", gf.fpDecode(d, enc, 0));
        out.fp(gf, 0, "fp_decode_ones", d);
        Arrays.fill(enc, 0, gf.encodedBytes, (byte)0);
        out.mask(0, "fp_decode_zero_mask", gf.fpDecode(d, enc, 0));
        out.fp(gf, 0, "fp_decode_zero", d);
        gf.fpEncode(enc, 0, minusOne);
        gf.fpEncode(enc, gf.encodedBytes, minusOne);
        enc[gf.encodedBytes]++;
        out.mask(0, "fp2_decode_badim_mask", gf.fp2Decode(d2, enc, 0));
        out.fp2(gf, 0, "fp2_decode_badim", d2);
        gf.fpEncode(enc, 0, minusOne);
        enc[0]++;
        gf.fpEncode(enc, gf.encodedBytes, minusOne);
        out.mask(0, "fp2_decode_badre_mask", gf.fp2Decode(d2, enc, 0));
        out.fp2(gf, 0, "fp2_decode_badre", d2);

        return out.digest();
    }

    private static BigInteger le(byte[] buf, int off, int len)
    {
        byte[] be = new byte[len];
        for (int i = 0; i < len; i++)
        {
            be[len - 1 - i] = buf[off + i];
        }
        return new BigInteger(1, be);
    }

    /** Collects the battery's results: hashes them and, optionally, prints them as the C program does. */
    private static final class Sink
    {
        private final SHAKEDigest digest = new SHAKEDigest(256);
        private final StringBuffer lines;

        Sink(StringBuffer lines)
        {
            this.lines = lines;
        }

        void emit(int k, String op, byte[] buf)
        {
            digest.update(buf, 0, buf.length);
            if (lines != null)
            {
                lines.append(k).append(' ').append(op).append(' ').append(Hex.toHexString(buf)).append('\n');
            }
        }

        void fp2(Fp2Field gf, int k, String op, Fp2 a)
        {
            byte[] buf = new byte[gf.fp2EncodedBytes];
            gf.fp2Encode(buf, 0, a);
            emit(k, op, buf);
        }

        void fp(Fp2Field gf, int k, String op, Fp a)
        {
            byte[] buf = new byte[gf.encodedBytes];
            gf.fpEncode(buf, 0, a);
            emit(k, op, buf);
        }

        void mask(int k, String op, int m)
        {
            emit(k, op, new byte[]{ (byte)m, (byte)(m >>> 8), (byte)(m >>> 16), (byte)(m >>> 24) });
        }

        byte[] digest()
        {
            byte[] out = new byte[32];
            digest.doFinal(out, 0, out.length);
            return out;
        }
    }

    /** The field axioms and the defining properties of the operations, on pseudo-random elements. */
    private void checkAxioms(SQIsignEngine e)
    {
        Fp2Field gf = e.gf;
        Random rnd = new Random(e.lambda);
        Fp2 one = new Fp2(), i = new Fp2();
        gf.fp2SetOne(one);
        gf.fp2SetZero(i);
        gf.fpSetOne(i.im);
        int squares = 0;
        for (int n = 0; n < 64; n++)
        {
            Fp2 a = random(gf, rnd), b = random(gf, rnd);
            Fp2 r = new Fp2(), s = new Fp2(), t = new Fp2();

            // sqrt: a root of every square; fp2_sqrt_verify agrees with fp2_is_square
            gf.fp2Copy(r, a);
            int verify = gf.fp2SqrtVerify(r);
            isTrue(e.name + " sqrt_verify mask", verify == gf.fp2IsSquare(a));
            if (verify != 0)
            {
                squares++;
                gf.fp2Sqr(s, r);
                isTrue(e.name + " sqrt", gf.fp2IsEqual(s, a) != 0);
            }
            gf.fp2Sqr(s, a);
            gf.fp2Sqrt(s);
            gf.fp2Sqr(s, s);
            gf.fp2Sqr(t, a);
            isTrue(e.name + " sqrt of a square", gf.fp2IsEqual(s, t) != 0);

            // mul_by_i: ctl = 1 multiplies by i, ctl = 0 by -i
            gf.fp2MulByI(r, a, 1);
            gf.fp2Mul(s, a, i);
            isTrue(e.name + " mul_by_i(1)", gf.fp2IsEqual(r, s) != 0);
            gf.fp2MulByI(s, r, 0);
            isTrue(e.name + " mul_by_i(0)", gf.fp2IsEqual(s, a) != 0);

            // frob: an involution, and a * frob(a) is the norm, in GF(p)
            gf.fp2Frob(r, a);
            gf.fp2Mul(s, a, r);
            isTrue(e.name + " norm in GF(p)", gf.fpIsZero(s.im) != 0);
            gf.fp2Frob(r, r);
            isTrue(e.name + " frob^2", gf.fp2IsEqual(r, a) != 0);

            // inverse and half
            gf.fp2Copy(r, a);
            gf.fp2Inv(r);
            gf.fp2Mul(r, r, a);
            isTrue(e.name + " inverse", gf.fp2IsEqual(r, one) != 0);
            gf.fp2Half(r, a);
            gf.fp2Add(r, r, r);
            isTrue(e.name + " half", gf.fp2IsEqual(r, a) != 0);

            // (a + b)^2 = a^2 + 2ab + b^2
            gf.fp2Add(r, a, b);
            gf.fp2Sqr(r, r);
            gf.fp2Mul(s, a, b);
            gf.fp2Add(s, s, s);
            gf.fp2Sqr(t, a);
            gf.fp2Add(s, s, t);
            gf.fp2Sqr(t, b);
            gf.fp2Add(s, s, t);
            isTrue(e.name + " binomial", gf.fp2IsEqual(r, s) != 0);

            // less_than is a strict total order
            int ab = gf.fp2LessThan(a, b), ba = gf.fp2LessThan(b, a), eq = gf.fp2IsEqual(a, b);
            isTrue(e.name + " trichotomy", ((ab & 1) + (ba & 1) + (eq & 1)) == 1);

            // encode and decode
            byte[] enc = new byte[gf.fp2EncodedBytes];
            gf.fp2Encode(enc, 0, a);
            isTrue(e.name + " decode", gf.fp2Decode(r, enc, 0) == 0xFFFFFFFF && gf.fp2IsEqual(r, a) != 0);
        }
        isTrue(e.name + " squares sampled", squares > 0 && squares < 64);
    }

    private static Fp2 random(Fp2Field gf, Random rnd)
    {
        return new Fp2(gf.fpFromBigInteger(new BigInteger(gf.p.bitLength() + 64, rnd).mod(gf.p)),
            gf.fpFromBigInteger(new BigInteger(gf.p.bitLength() + 64, rnd).mod(gf.p)));
    }

    public static void main(String[] args)
    {
        runTest(new Fp2FieldTest());
    }
}
