package org.bouncycastle.crypto.kems.mlkem;

import junit.framework.TestCase;
import org.bouncycastle.util.Arrays;

/**
 * Checks that the compressions give the same bytes, for every coefficient in the range their callers
 * may pass, as for the coefficient mod q: [-1667, 3331] for 4, 5, 10 and 11 bits, and [0, q] for the
 * message.
 */
public class CompressTest
    extends TestCase
{
    private static final int N = MLKEMEngine.N;
    private static final int Q = MLKEMEngine.Q;

    private static int mod(int x)
    {
        return ((x % Q) + Q) % Q;
    }

    /**
     * The values lo, lo + 1, ..., hi, repeating hi up to a whole number of polynomials, or these values
     * mod q.
     */
    private static short[][] values(int lo, int hi, boolean reduced)
    {
        int count = (hi - lo + N) / N;
        short[][] r = new short[count][N];
        for (int i = 0; i < count * N; i++)
        {
            int x = Math.min(lo + i, hi);
            r[i / N][i % N] = (short)(reduced ? mod(x) : x);
        }
        return r;
    }

    private static Poly poly(short[] coeffs)
    {
        Poly p = new Poly();
        System.arraycopy(coeffs, 0, p.getCoeffs(), 0, N);
        return p;
    }

    public void testCompressPoly()
    {
        short[][] x = values(-1667, 3331, false), y = values(-1667, 3331, true);
        for (int n = 0; n < x.length; n++)
        {
            assertTrue("4 bits, block " + n, Arrays.areEqual(poly(y[n]).compressPoly128(), poly(x[n]).compressPoly128()));
            assertTrue("5 bits, block " + n, Arrays.areEqual(poly(y[n]).compressPoly160(), poly(x[n]).compressPoly160()));
        }
    }

    public void testToMsg()
    {
        short[][] x = values(0, Q, false), y = values(0, Q, true);
        for (int n = 0; n < x.length; n++)
        {
            byte[] a = new byte[N / 8], b = new byte[N / 8];
            poly(x[n]).toMsg(a);
            poly(y[n]).toMsg(b);
            assertTrue("block " + n, Arrays.areEqual(b, a));
        }
    }

    public void testCompressPolyVec()
    {
        checkPolyVec(2, -1667, 3331);
        checkPolyVec(3, -1667, 3331);
        checkPolyVec(4, -1667, 3331);
    }

    /**
     * The 11-bit compression that k = 4 uses once multiplied by 645084 / 2^31, which is exact on [0, q] but
     * not at -625, so its callers had to reduce first. Its result must match the definition,
     * round(2^11 x / q) mod 2^11, at every point of [-1667, 3331].
     */
    public void testCompress11Exact()
    {
        PolyVec a = new PolyVec(4);
        byte[] r = new byte[4 * 352];
        for (int x = -1667; x <= 3331; x++)
        {
            for (int i = 0; i < 4; i++)
            {
                Arrays.fill(a.getVectorIndex(i).getCoeffs(), (short)x);
            }
            a.compressPolyVec(r, 0);
            int expected = (int)((((long)mod(x) << 11) + Q / 2) / Q) & 0x7ff;
            // the first 11 bits of the output are the first coefficient
            int got = (r[0] & 0xff) | ((r[1] & 0x07) << 8);
            assertEquals("x = " + x, expected, got);
        }
    }

    private static void checkPolyVec(int k, int lo, int hi)
    {
        short[][] x = values(lo, hi, false), y = values(lo, hi, true);
        int bytes = k * (k == 4 ? 352 : 320);
        for (int n = 0; n < x.length; n += k)
        {
            PolyVec a = new PolyVec(k), b = new PolyVec(k);
            for (int i = 0; i < k; i++)
            {
                int m = (n + i) % x.length;
                System.arraycopy(x[m], 0, a.getVectorIndex(i).getCoeffs(), 0, N);
                System.arraycopy(y[m], 0, b.getVectorIndex(i).getCoeffs(), 0, N);
            }
            byte[] ra = new byte[bytes], rb = new byte[bytes];
            a.compressPolyVec(ra, 0);
            b.compressPolyVec(rb, 0);
            assertTrue("k = " + k + ", block " + n, Arrays.areEqual(rb, ra));
        }
    }
}
