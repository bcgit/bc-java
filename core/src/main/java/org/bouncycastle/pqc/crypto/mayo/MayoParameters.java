package org.bouncycastle.pqc.crypto.mayo;

import org.bouncycastle.math.raw.GF16;
import org.bouncycastle.util.Arrays;

public class MayoParameters
{
    /*
     * Whipping schedules. The schedule for k is a symmetric k x k matrix whose entries are the
     * k*(k+1)/2 labels 0 .. k*(k+1)/2 - 1, each appearing once as an unordered pair {i,j}: label l
     * is the exponent of z used for the E_{i,j} whose position is given by the table. A table holds
     * one (row, column) pair per label, so it has k*(k+1) entries and table[2*l] >= table[2*l + 1].
     *
     * Round 3 made these explicit; round 2 derived the label from the position as
     * l(i,j) = i*k - i*(i+1)/2 + j. The new schedules are MDS - every square submatrix of Z has
     * full rank - which denies the claw-finding attacks that the low-rank submatrices of the old
     * implicit assignment permitted.
     */

    // k = 5 (MAYO-2)
    private static final int[] WHIP_POS_5 = {
        1, 1, 3, 2, 4, 1, 2, 0, 3, 0, 4, 2, 4, 0, 4, 4,
        2, 2, 4, 3, 3, 1, 0, 0, 3, 3, 1, 0, 2, 1
    };

    // k = 10 (MAYO-1)
    private static final int[] WHIP_POS_10 = {
        5, 1, 6, 4, 8, 5, 8, 8, 9, 2, 8, 0, 1, 1, 2, 0,
        7, 2, 9, 7, 0, 0, 6, 1, 6, 0, 5, 5, 7, 1, 3, 3,
        3, 2, 7, 5, 9, 4, 4, 1, 7, 6, 8, 2, 4, 4, 8, 3,
        5, 0, 1, 0, 5, 3, 9, 0, 9, 9, 8, 7, 5, 2, 9, 8,
        7, 0, 5, 4, 9, 3, 7, 4, 6, 6, 8, 1, 7, 7, 4, 3,
        4, 0, 8, 4, 4, 2, 9, 6, 3, 0, 2, 1, 6, 5, 9, 5,
        6, 3, 8, 6, 3, 1, 2, 2, 9, 1, 6, 2, 7, 3
    };

    // k = 11 (MAYO-3)
    private static final int[] WHIP_POS_11 = {
        5, 4, 9, 6, 10, 8, 8, 5, 4, 0, 4, 3, 2, 2, 5, 0,
        10, 5, 9, 8, 7, 3, 3, 1, 9, 1, 1, 0, 7, 0, 3, 2,
        6, 2, 10, 6, 3, 3, 5, 1, 10, 1, 5, 3, 5, 5, 10, 4,
        9, 3, 8, 8, 7, 7, 6, 5, 6, 3, 7, 4, 8, 6, 10, 3,
        3, 0, 10, 10, 7, 2, 0, 0, 8, 1, 6, 6, 4, 4, 2, 0,
        6, 0, 10, 7, 2, 1, 8, 0, 8, 2, 7, 6, 9, 2, 5, 2,
        9, 5, 7, 1, 10, 2, 8, 3, 8, 7, 9, 9, 8, 4, 1, 1,
        6, 4, 4, 2, 6, 1, 9, 7, 9, 4, 7, 5, 9, 0, 4, 1,
        10, 0, 10, 9
    };

    // k = 12 (MAYO-5)
    private static final int[] WHIP_POS_12 = {
        5, 0, 9, 5, 7, 4, 11, 9, 8, 4, 6, 3, 6, 4, 1, 1,
        10, 3, 9, 1, 7, 2, 10, 2, 7, 0, 11, 10, 6, 6, 11, 1,
        4, 3, 9, 3, 7, 3, 11, 2, 9, 0, 10, 5, 6, 5, 8, 5,
        4, 0, 6, 0, 3, 2, 5, 4, 9, 9, 7, 6, 1, 0, 6, 1,
        11, 0, 8, 8, 9, 2, 8, 1, 10, 8, 2, 1, 11, 4, 10, 7,
        8, 2, 4, 4, 8, 3, 4, 1, 8, 6, 5, 2, 10, 9, 7, 1,
        11, 5, 7, 5, 10, 10, 9, 4, 2, 0, 3, 0, 6, 2, 3, 1,
        11, 7, 10, 0, 7, 7, 9, 7, 5, 3, 3, 3, 0, 0, 5, 5,
        2, 2, 9, 6, 11, 11, 8, 7, 10, 4, 10, 1, 5, 1, 8, 0,
        11, 6, 9, 8, 11, 8, 11, 3, 4, 2, 10, 6
    };

    public static final MayoParameters mayo1 = new MayoParameters(
        "MAYO-1",           // name
        88,                 // n
        80,                 // m
        8,                  // o
        10,                 // k
        new int[]{2, 0, 4, 2},  // F_TAIL_80
        WHIP_POS_10,        // whipping schedule for k = 10
        24,                 // csk_bytes
        24,                 // salt_bytes
        32,                 // digest_bytes
        24                  // sk_seed_bytes
    );

    public static final MayoParameters mayo2 = new MayoParameters(
        "MAYO-2",           // name
        86,                 // n
        64,                 // m
        13,                 // o
        5,                  // k
        new int[]{8, 0, 2, 8},  // F_TAIL_64
        WHIP_POS_5,         // whipping schedule for k = 5
        24,                 // csk_bytes
        24,                 // salt_bytes
        32,                 // digest_bytes
        24                  // sk_seed_bytes
    );

    public static final MayoParameters mayo3 = new MayoParameters(
        "MAYO-3",           // name
        118,                // n
        108,                // m
        10,                 // o
        11,                 // k
        new int[]{8, 0, 1, 7},  // F_TAIL_108
        WHIP_POS_11,        // whipping schedule for k = 11
        32,                 // csk_bytes
        32,                 // salt_bytes
        48,                 // digest_bytes
        32                  // sk_seed_bytes
    );

    public static final MayoParameters mayo5 = new MayoParameters(
        "MAYO-5",           // name
        154,                // n
        142,                // m
        12,                 // o
        12,                 // k
        new int[]{4, 0, 8, 1},  // F_TAIL_142
        WHIP_POS_12,        // whipping schedule for k = 12
        40,                 // csk_bytes
        40,                 // salt_bytes
        64,                 // digest_bytes
        40                  // sk_seed_bytes
    );

    private final String name;
    private final int n;
    private final int m;
    private final int mVecLimbs;
    private final int o;
    private final int v;
    private final int ACols;
    private final int k;
    //private final int q; q = 16
    private final int mBytes;
    private final int OBytes;
    private final int vBytes;
    private final int rBytes;
    private final int P1Bytes;
    private final int P2Bytes;
    private final int cskBytes;
    private final int cpkBytes;
    private final int sigBytes;
    private final int[] fTail;
    private final byte[] fTailTab;
    private final int[] whipPos;
    private final int saltBytes;
    private final int digestBytes;
    private static final int pkSeedBytes = 16;
    private final int skSeedBytes;

    private MayoParameters(String name, int n, int m, int o, int k, int[] fTail, int[] whipPos,
                           int cskBytes, int saltBytes, int digestBytes, int skSeedBytes)
    {
        this.name = name;
        this.n = n;
        this.m = m;
        this.o = o;
        this.k = k;
        this.fTail = fTail;
        this.fTailTab = fTailTab(fTail);
        this.whipPos = whipPos;
        this.cskBytes = cskBytes;
        this.saltBytes = saltBytes;
        this.digestBytes = digestBytes;
        this.skSeedBytes = skSeedBytes;

        // derived sizes, checked against the spec by MayoParametersTest; m must be even (m / 2 packed bytes)
        if ((m & 1) != 0)
        {
            throw new IllegalArgumentException("m must be even: " + name);
        }

        int v = n - o;
        int mBytes = (m + 1) >> 1;

        // the v vinegar variables, and A's columns: one per oil variable of each of the k vectors, plus the constant
        this.v = v;
        this.ACols = k * o + 1;
        // an m-vector is m nibbles bit-sliced into ceil(m / 16) limbs, m / 2 bytes packed
        this.mVecLimbs = (m + 15) >> 4;
        this.mBytes = mBytes;
        // a nibble per GF(16) element, rounded up to whole bytes
        this.OBytes = (v * o + 1) >> 1;
        this.vBytes = (v + 1) >> 1;
        this.rBytes = (k * o + 1) >> 1;
        // P1: v x v upper triangle, P2: v x o, P3: o x o upper triangle; signature: k * n nibbles, salt
        this.P1Bytes = ((v * (v + 1)) >> 1) * mBytes;
        this.P2Bytes = v * o * mBytes;
        this.cpkBytes = pkSeedBytes + ((o * (o + 1)) >> 1) * mBytes;
        this.sigBytes = ((k * n + 1) >> 1) + saltBytes;
    }

    public String getName()
    {
        return name;
    }

    public int getN()
    {
        return n;
    }

    public int getM()
    {
        return m;
    }

    public int getMVecLimbs()
    {
        return mVecLimbs;
    }

    public int getO()
    {
        return o;
    }

    /**
     * The number of vinegar variables, n - o.
     */
    public int getV()
    {
        return v;
    }

    /**
     * The number of columns of the linear system solved when signing, k * o + 1.
     */
    public int getACols()
    {
        return ACols;
    }

    public int getK()
    {
        return k;
    }

    public int getMBytes()
    {
        return mBytes;
    }

    public int getOBytes()
    {
        return OBytes;
    }

    public int getVBytes()
    {
        return vBytes;
    }

    public int getRBytes()
    {
        return rBytes;
    }

    /**
     * The size of packed P1, {@code v(v + 1) / 2} m-vectors of {@code m_bytes} each - 129600 bytes
     * for MAYO-1. Note this is not the bound for an array of P1's limbs, which is
     * {@link #getP1Limbs()}: the two differ whenever m is not a multiple of 16, an m-vector's last
     * limb then being only partly filled.
     *
     * @deprecated the library neither produces nor accepts a packed P1 - the keystream
     * {@code MVecKeystream} derives P1 from the public seed a chunk at a time, writing limbs - so
     * there is nothing this size describes, and no replacement for it.
     */
    @Deprecated
    public int getP1Bytes()
    {
        return P1Bytes;
    }

    /**
     * The size of packed P2, {@code v * o} m-vectors of {@code m_bytes} each - 25600 bytes for
     * MAYO-1. Note this is not the bound for an array of P2's limbs, which is
     * {@link #getP2Limbs()}: the two differ whenever m is not a multiple of 16, an m-vector's last
     * limb then being only partly filled.
     *
     * @deprecated the library neither produces nor accepts a packed P2 - the keystream
     * {@code MVecKeystream} derives P2 from the public seed a chunk at a time, writing limbs - so
     * there is nothing this size describes, and no replacement for it.
     */
    @Deprecated
    public int getP2Bytes()
    {
        return P2Bytes;
    }

    public int getCskBytes()
    {
        return cskBytes;
    }

    public int getCpkBytes()
    {
        return cpkBytes;
    }

    public int getSigBytes()
    {
        return sigBytes;
    }

    /**
     * The tail of the reduction polynomial f(z), lowest coefficient first. Returns a copy: the
     * four parameter sets are process-wide singletons, so handing out the live array would let
     * any caller change the field BC reduces by for every subsequent signature.
     */
    public int[] getFTail()
    {
        return Arrays.clone(fTail);
    }

    /**
     * The array {@link #getFTail()} hands out a copy of, for a caller inside this package.
     * <p>
     * To be read and never written, for the reason that accessor copies: the parameter sets are
     * process-wide singletons, so a caller that changed this would change what BC reduces by for
     * every subsequent signature. The signer reads it in computeRHS, so once per ctr attempt,
     * and has no use for a copy of four ints; computeA reads {@link #fTailTab()} instead. Both
     * take the tail's length from this array rather than assuming the four every parameter set
     * has.
     */
    int[] fTail()
    {
        return fTail;
    }

    /**
     * The tail of f(z) weighted by the four powers of two, on the terms {@link #fTail()} gives:
     * entry {@code 4 * i + j} is {@code fTail[i]} times {@code 1 << j} in GF(16), which is what
     * the last pass of MayoSigner.computeA multiplies a nibble's four bits by. Four products to
     * a coefficient of the tail, of the parameter set and nothing else, so they are computed here
     * rather than on every ctr attempt of every signature.
     */
    byte[] fTailTab()
    {
        return fTailTab;
    }

    private static byte[] fTailTab(int[] fTail)
    {
        byte[] tab = new byte[fTail.length << 2];

        for (int i = 0, idx = 0; i != fTail.length; i++)
        {
            tab[idx++] = (byte)GF16.mul(fTail[i], 1);
            tab[idx++] = (byte)GF16.mul(fTail[i], 2);
            tab[idx++] = (byte)GF16.mul(fTail[i], 4);
            tab[idx++] = (byte)GF16.mul(fTail[i], 8);
        }

        return tab;
    }

    /**
     * The whipping schedule for this parameter set's k: {@code table[2 * l]} and
     * {@code table[2 * l + 1]} are the row and column of the E_{i,j} carrying label l, with
     * {@code table[2 * l] >= table[2 * l + 1]}.
     * <p>
     * To be read and never written, on the terms {@link #fTail()} gives; unlike the tail it has
     * no public accessor, nothing outside this package having a use for it. It is the larger of
     * the two - 110 ints for MAYO-1, 30 for MAYO-2, 132 for MAYO-3 and 156 for MAYO-5 - and is
     * read in the same two places.
     */
    int[] whipPos()
    {
        return whipPos;
    }

    public int getSaltBytes()
    {
        return saltBytes;
    }

    public int getDigestBytes()
    {
        return digestBytes;
    }

    public int getPkSeedBytes()
    {
        return pkSeedBytes;
    }

    public int getSkSeedBytes()
    {
        return skSeedBytes;
    }

    /**
     * Computes: (v * (v + 1) / 2) * mVecLimbs
     */
    public int getP1Limbs()
    {
        return ((v * (v + 1)) >> 1) * mVecLimbs;
    }

    /**
     * Computes: v * o * mVecLimbs
     */
    public int getP2Limbs()
    {
        return v * o * mVecLimbs;
    }

    /**
     * Computes: (o * (o + 1) / 2) * mVecLimbs
     */
    public int getP3Limbs()
    {
        return ((o * (o + 1)) >> 1) * mVecLimbs;
    }
}

