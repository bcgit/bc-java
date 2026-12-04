package org.bouncycastle.pqc.crypto.mayo;

import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.math.raw.Nat;
import org.bouncycastle.util.Pack;

/**
 * The AES-128-CTR keystream P1 and P2 are unpacked from, handed out a run of m-vectors at a time
 * so that a consumer reading them in the order they are produced need not hold them. The key
 * generator is one: its P1 * O walks the upper triangle row by row, which is the order the
 * triangle is stored in, so a row is all of P1 that has to exist at once. So is the signer, whose
 * row pass over P1 * V^t walks it the same way in either of its forms - it reads the whole of P1
 * and P2 once per ctr attempt, which is what {@link #reset()} is for.
 * <p>
 * A chunk holds a multiple of lcm(m_bytes, AES block size) bytes, so it is simultaneously a whole
 * number of AES blocks and a whole number of m-vectors and no vector straddles a chunk boundary;
 * that keeps the staging buffer at about a kilobyte and each chunk is unpacked while it is still
 * in cache. Unlike a one-shot expansion the last chunk is not shortened to the bytes still wanted
 * - a whole one is always produced, the surplus simply never handed out - so a stream reading from
 * the start of P1 stays block-aligned throughout and never assembles a partial block.
 * <p>
 * A stream may instead begin at an m-vector part way in, which is how verification and signing
 * read P2 while a second stream is still working through P1: P2 begins v(v+1)/2 m-vectors in, a
 * byte offset that is a whole number of AES blocks for MAYO-1 and MAYO-2 but four bytes past one
 * for MAYO-3 and fifteen for MAYO-5. Such a stream keeps the unused remainder of the straddled
 * block in {@code spill}. One 16-byte buffer serves for the life of the stream: a chunk is a
 * whole number of blocks, so every chunk of a given stream begins the same distance into a block,
 * and each block is still encrypted exactly once. Both of the branches that use it are dead for a
 * stream that starts at zero, which is the only kind key generation makes.
 * <p>
 * The keystream itself is the same construction UOVEngine's aesCtrPrng produces, down to
 * encrypting the counter block straight into the destination rather than running a CTR stream
 * cipher over zeros, and the counter is advanced here the way that method advances its own: the
 * block index written big-endian into the last four bytes of an otherwise zero block. What
 * differs is the shape, and it is why there is a second implementation rather than a shared one -
 * that method expands a whole span into an array it returns, while this hands out one run at a
 * time, resumes where it left off, rewinds, and may begin part way into a block. There is no
 * package below the exported API that both could take a helper from, and the four lines they
 * would share are not worth minting one for.
 */
final class MVecKeystream
{
    /**
     * Size the keystream chunk is grown to, from the smallest chunk that holds whole AES blocks
     * and whole m-vectors alike. Large enough that the per-chunk work disappears against the AES
     * calls, small enough to stay in L1.
     */
    private static final int CHUNK_TARGET_BYTES = 1024;

    private final BlockCipher aesEngine;
    private final byte[] counter;
    private final byte[] chunk;
    private final byte[] spill;
    private final int bytesPerVec;
    private final int m;
    private final int mVecLimbs;
    private final int vecsPerChunk;
    private final int partial;
    private final int blockIndex0;
    private int blockIndex;
    private int spillOff;
    private int nextVec;

    /**
     * A stream positioned at the first m-vector of P1.
     */
    MVecKeystream(MayoParameters p, byte[] seed_pk)
    {
        this(p, seed_pk, 0);
    }

    /**
     * A stream positioned {@code vecOff} m-vectors in, counting from the first m-vector of P1.
     */
    MVecKeystream(MayoParameters p, byte[] seed_pk, int vecOff)
    {
        this(keySchedule(p, seed_pk), p.getM(), p.getMVecLimbs(), vecOff);
    }

    /**
     * A second stream over the same keystream as {@code src}, positioned {@code vecOff} m-vectors
     * in. Verification and signing each open one: both read a row of P1 and the matching row of
     * P2 together, and those are far apart in the one keystream the public seed produces. The
     * vector size is {@code src}'s, so the two cannot disagree about where an m-vector ends.
     * <p>
     * The two share an AES key schedule, since it is the same seed and building it twice is two
     * key expansions and the objects that carry them for one key. Nothing else is shared - the
     * counter, the chunk and the spill block are each stream's own - and the engine holds no
     * state between blocks, so the two may be read in any interleaving, which is what the row
     * loop does.
     */
    MVecKeystream(MVecKeystream src, int vecOff)
    {
        this(src.aesEngine, src.m, src.mVecLimbs, vecOff);
    }

    private MVecKeystream(BlockCipher aesEngine, int m, int mVecLimbs, int vecOff)
    {
        this.aesEngine = aesEngine;
        this.m = m;
        this.mVecLimbs = mVecLimbs;
        bytesPerVec = m >> 1;

        int blockSize = aesEngine.getBlockSize(); // 16 bytes for AES
        // the counter block: its first blockSize - 4 bytes are the zero nonce and never change
        counter = new byte[blockSize];
        spill = new byte[blockSize];

        // chunk = lcm(bytesPerVec, blockSize), grown to CHUNK_TARGET_BYTES, so chunks align to both
        int gcd = bytesPerVec & -bytesPerVec;
        if (gcd > blockSize)
        {
            gcd = blockSize;
        }
        int chunkBytes = (bytesPerVec / gcd) * blockSize;
        while (chunkBytes < CHUNK_TARGET_BYTES)
        {
            chunkBytes <<= 1;
        }
        chunk = new byte[chunkBytes];
        vecsPerChunk = chunkBytes / bytesPerVec;

        // The block holding the requested m-vector, and how far into that block it begins.
        int byteOff = vecOff * bytesPerVec;
        blockIndex0 = byteOff / blockSize;
        partial = byteOff % blockSize;

        reset();
    }

    /**
     * An AES-128 engine keyed on the public seed.
     * <p>
     * The keystream is AES-128-CTR with an all-zero IV, so the counter starts at zero and
     * increments big-endian; and because CTR's plaintext is all zeros the keystream is simply
     * AES(counter), which is why the counter block is encrypted straight into the chunk rather
     * than run through a CTR stream cipher and XOR-ed with zeros - that would also force a
     * per-block copy. Byte-identical to SIC-mode CTR over zeros.
     */
    private static BlockCipher keySchedule(MayoParameters p, byte[] seed_pk)
    {
        BlockCipher aesEngine = AESEngine.newInstance();

        aesEngine.init(true, new KeyParameter(seed_pk, 0, p.getPkSeedBytes()));

        return aesEngine;
    }

    /**
     * Positions the stream at the m-vector it was made at, so that a caller with a use for the
     * same run of the keystream more than once re-derives it rather than holding it: the signer
     * reads the whole of P1 and P2 once per ctr attempt and keeps a row of each. Nothing but the
     * position is reset - the AES key schedule is the one the constructor built - so this costs an
     * assignment and, for a stream that begins part way into a block, the one encryption of that
     * block.
     */
    void reset()
    {
        blockIndex = blockIndex0;
        spillOff = counter.length;
        if (partial != 0)
        {
            nextBlock(spill, 0);
            spillOff = partial;
        }
        nextVec = vecsPerChunk;                   // empty, so the next call fills it
    }

    /**
     * Unpacks the next {@code vecs} m-vectors of the keystream into {@code out}, starting at its
     * first limb. Every caller wants the run at the head of a buffer of its own - a row of P1, a
     * window of P2's rows - so where in {@code out} the run lands is not a parameter.
     */
    void next(long[] out, int vecs)
    {
        int outOff = 0;
        while (vecs > 0)
        {
            if (nextVec == vecsPerChunk)
            {
                fill();
            }
            int take = Math.min(vecs, vecsPerChunk - nextVec);
            Utils.unpackMVecs(chunk, nextVec * bytesPerVec, out, outOff, take, m);
            nextVec += take;
            outOff += take * mVecLimbs;
            vecs -= take;
        }
    }

    /**
     * Exclusive-ors the next {@code runs * vecs} m-vectors of the keystream into {@code out},
     * in the order the keystream produces them, taking them {@code vecs} at a time through
     * {@code scratch}.
     * <p>
     * This is how the key generator adds P2 into L: what follows P1's upper triangle in the
     * keystream is the whole of P2, v rows of o m-vectors, and it lands in the v * o m-vectors of
     * L in that order. The run length is the caller's buffer and nothing else - a row of P1 is at
     * most v m-vectors, so that is the buffer it holds, and P2 goes through it as o runs of v -
     * which is why this loops rather than taking the whole of P2 in one call.
     *
     * @param scratch a buffer of at least {@code vecs} m-vectors
     * @param vecs    how many m-vectors to take at a time
     * @param runs    how many such runs
     * @param out     the accumulator, {@code runs * vecs} m-vectors of it from its first limb
     */
    void xorNextTo(long[] scratch, int vecs, int runs, long[] out)
    {
        int runLimbs = vecs * mVecLimbs;

        for (int i = 0, dst = 0; i < runs; i++, dst += runLimbs)
        {
            next(scratch, vecs);
            Nat.xorTo64(runLimbs, scratch, 0, out, dst);
        }
    }

    private void fill()
    {
        int blockSize = counter.length;
        int off = 0;
        if (spillOff != blockSize)
        {
            off = blockSize - spillOff;
            System.arraycopy(spill, spillOff, chunk, 0, off);
            spillOff = blockSize;
        }
        for (int end = chunk.length - blockSize; off <= end; off += blockSize)
        {
            nextBlock(chunk, off);
        }
        if (off != chunk.length)
        {
            nextBlock(spill, 0);
            spillOff = chunk.length - off;
            System.arraycopy(spill, 0, chunk, off, spillOff);
        }
        nextVec = 0;
    }

    /**
     * The next block of the keystream, encrypted straight into {@code out}.
     * <p>
     * The counter is the block index written big-endian into the last four bytes of the block,
     * which is where a CTR counter incremented that many times from zero stands, and which is how
     * UOVEngine's aesCtrPrng writes its own. Four bytes is more than this scheme can reach: the
     * longest expansion is MAYO-5's P1 and P2, 841847 bytes, which even rounded up to whole
     * chunks is under 53000 blocks against the 2^32 an index of this width holds.
     */
    private void nextBlock(byte[] out, int outOff)
    {
        Pack.intToBigEndian(blockIndex++, counter, counter.length - 4);
        aesEngine.processBlock(counter, 0, out, outOff);
    }
}
