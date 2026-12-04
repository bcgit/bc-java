package org.bouncycastle.pqc.crypto.mayo;

import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.math.raw.GF16;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Pack;

class Utils
{
    /**
     * Bytes of SHAKE256 output squeezed after the encoded target t to seed the linear term
     * Lambda: a 16-byte AES-128 key followed by a 16-byte IV.
     */
    static final int LAMBDA_SEED_BYTES = 32;

    public static void unpackMVecs(byte[] in, int inOff, long[] out, int outOff, int vecs, int m)
    {
        int mVecLimbs = (m + 15) >> 4;
        int bytesToCopy = m >> 1; // Number of bytes to copy per vector
        // bytes of the last limb used, 1 to 8 as m is even (MayoParameters rejects an odd m)
        int lastblockLen = 8 - (mVecLimbs << 3) + bytesToCopy;
        int last = mVecLimbs - 1;
        // Process vectors in reverse order
        for (int i = vecs - 1, outOff2 = outOff + i * mVecLimbs, inOff2 = inOff + i * bytesToCopy;
             i >= 0; i--, outOff2 -= mVecLimbs, inOff2 -= bytesToCopy)
        {
            // The whole limbs, then whatever part of a limb the vector's tail occupies.
            Pack.littleEndianToLong(in, inOff2, out, outOff2, last);
            out[outOff2 + last] = Pack.littleEndianToLong_Low(in, inOff2 + (last << 3), lastblockLen);
        }
    }

    /**
     * Packs m-vectors from an array of 64-bit limbs into a packed byte array.
     *
     * @param in   the input long array containing the m-vectors
     * @param out  the output byte array that will contain the packed data
     * @param vecs the number of vectors
     * @param m    the m parameter (used to compute m_vec_limbs and copy lengths)
     */
    public static void packMVecs(long[] in, byte[] out, int outOff, int vecs, int m)
    {
        int mVecLimbs = (m + 15) >> 4;
        int bytesToCopy = m >> 1; // Number of bytes per vector to write
        // Between one and eight, and never zero, for the reason given in unpackMVecs.
        int lastBlockLen = 8 - (mVecLimbs << 3) + bytesToCopy;
        int last = mVecLimbs - 1;
        // Process each vector in order
        for (int i = 0, inOff = 0; i < vecs; i++, outOff += bytesToCopy, inOff += mVecLimbs)
        {
            // The whole limbs, then whatever part of a limb the vector's tail occupies.
            Pack.longToLittleEndian(in, inOff, last, out, outOff);
            Pack.longToLittleEndian_Low(in[inOff + last], out, outOff + (last << 3), lastBlockLen);
        }
    }

    /**
     * Expands a compact secret key (mayo.c mayo_expand_sk): S = SHAKE256(seed_sk) is the public
     * seed followed by the encoded oil space, which is decoded into O, and the public seed opens
     * the keystream P1 and P2 are unpacked from, positioned at P1's first m-vector.
     * <p>
     * S is secret, and it is nothing to the caller: it is built here, read here, and cleared here
     * however this method leaves, so it is neither reachable nor uncleared once it has returned.
     * That is why it is not a parameter, and it is the only difference in this respect from the
     * overload below, whose caller does have a use for S - the key generator passes the buffer it
     * assembles the public key in, the public seed being the first thing that key carries. What
     * the returned stream keeps of S is the public seed alone, in the AES key schedule its
     * constructor built: that seed is what the public key publishes, so holding it is not holding
     * a secret. O is the caller's, and it clears it.
     *
     * @param p       Mayo parameters
     * @param seed_sk the compact secret key
     * @param O       buffer of v * o, holding the decoded oil space on return
     * @return the keystream P1 and P2 are unpacked from
     */
    static MVecKeystream expandSkStreamed(MayoParameters p, byte[] seed_sk, byte[] O)
    {
        byte[] S = new byte[p.getPkSeedBytes() + p.getOBytes()];
        try
        {
            return expandSkStreamed(p, seed_sk, S, O);
        }
        finally
        {
            Arrays.fill(S, (byte)0);
        }
    }

    /**
     * Expands a compact secret key as the overload above does, but takes the buffer S is built
     * in from the caller, for a caller that has a use for S: the key generator passes the public
     * key it is assembling, whose first field is that same public seed.
     *
     * @param p       Mayo parameters
     * @param seed_sk the compact secret key
     * @param seed_pk buffer of at least pk_seed_bytes + O_bytes, holding S at its head on return;
     *                the caller owns it, and its tail is secret until the caller overwrites or
     *                clears it
     * @param O       buffer of v * o, holding the decoded oil space on return
     * @return the keystream P1 and P2 are unpacked from
     */
    static MVecKeystream expandSkStreamed(MayoParameters p, byte[] seed_sk, byte[] seed_pk, byte[] O)
    {
        int pkSeedBytes = p.getPkSeedBytes();

        SHAKEDigest shake = new SHAKEDigest(256);
        shake.update(seed_sk, 0, seed_sk.length);
        shake.doFinal(seed_pk, 0, pkSeedBytes + p.getOBytes());

        GF16.decode(seed_pk, pkSeedBytes, O, 0, O.length);

        return new MVecKeystream(p, seed_pk);
    }

    /**
     * Expands the linear term Lambda from the 32 bytes that follow the encoded target in the
     * SHAKE256 stream, and unpacks it into an array of 64-bit limbs.
     * <p>
     * The seed is split into a 16-byte AES-128 key and a 16-byte IV, so all 256 bits feed every
     * byte of the keystream. Block j is AES-128(key, IV xor j) with the 32-bit block index written
     * big-endian into the last four bytes of the IV and <b>exclusive-ored</b> in. That is not what
     * CTR mode computes: a CTR counter is <i>added</i> to the IV with carry propagation, and the
     * two coincide only when the IV's low bytes are zero. {@link MVecKeystream} can therefore be a
     * plain CTR keystream (its IV is all zeros) while Lambda, whose IV is 16 seed bytes, cannot -
     * hence the counter block is built here and encrypted with a bare AES engine.
     *
     * <p>
     * The counter is exclusive-ored into the seed's own IV half and taken back out around each
     * block rather than into a copy of it, so the IV never exists anywhere but in the caller's
     * buffer and that buffer is left exactly as it was found - however this method leaves, which
     * is what the finally around the block is for. Both callers hand it a buffer they go on to
     * use: signing's holds the encoded target and clears it at the end of the signature,
     * verification's is compared against nothing but is read again.
     *
     * @param p       Mayo parameters
     * @param seed    buffer holding the 32-byte Lambda seed
     * @param seedOff offset of the seed within {@code seed}
     * @param lambda  output limbs, at least {@code n * m_vec_limbs} of them
     */
    static void deriveLambda(MayoParameters p, byte[] seed, int seedOff, long[] lambda)
    {
        int n = p.getN();
        int m = p.getM();
        int nbytes = n * (m >> 1);

        BlockCipher aesEngine = AESEngine.newInstance();
        aesEngine.init(true, new KeyParameter(seed, seedOff, 16));

        int blockSize = aesEngine.getBlockSize(); // 16 bytes for AES
        // whole blocks, so the last is encrypted in place; the padding is never read
        byte[] ks = new byte[((nbytes + blockSize - 1) / blockSize) * blockSize];

        lambdaKeystream(aesEngine, seed, seedOff + 16, ks, nbytes);

        unpackMVecs(ks, 0, lambda, 0, n, m);

        Arrays.fill(ks, (byte)0);
    }

    /**
     * The counter-block loop {@link #deriveLambda} expands Lambda with: block j of {@code ks} is
     * {@code aesEngine} applied to the sixteen bytes at {@code ivOff}, with j exclusive-ored into
     * the last four of them big-endian and taken back out again straight afterwards.
     * <p>
     * The counter goes into the caller's own IV rather than into a copy of it, so the IV exists
     * nowhere but there, and the finally is what makes taking it back out unconditional. It is a
     * method of its own so that the finally stays next to the exclusive-or it undoes: inlined,
     * the two would sit either side of the unpack and the clear that follow them in
     * {@link #deriveLambda}, and the pairing is the whole of what makes the borrowing safe.
     *
     * @param aesEngine a block cipher already keyed for encryption
     * @param seed      the buffer holding the IV, which this leaves exactly as it found it
     * @param ivOff     the offset of the sixteen-byte IV within {@code seed}
     * @param ks        the keystream, whole blocks of it
     * @param nbytes    how much of {@code ks} is wanted; the last block is filled either way
     */
    static void lambdaKeystream(BlockCipher aesEngine, byte[] seed, int ivOff, byte[] ks,
                                int nbytes)
    {
        int blockSize = aesEngine.getBlockSize();

        for (int ctr = 0, offset = 0; offset < nbytes; ctr++, offset += blockSize)
        {
            xorCounter(seed, ivOff, ctr);
            try
            {
                aesEngine.processBlock(seed, ivOff, ks, offset);
            }
            finally
            {
                xorCounter(seed, ivOff, ctr);
            }
        }
    }

    /**
     * Exclusive-ors the 32-bit block index into the last four bytes of the IV, big-endian.
     * Its own inverse, which is how {@link #lambdaKeystream} takes it back out again.
     */
    private static void xorCounter(byte[] seed, int ivOff, int ctr)
    {
        seed[ivOff + 12] ^= (byte)(ctr >>> 24);
        seed[ivOff + 13] ^= (byte)(ctr >>> 16);
        seed[ivOff + 14] ^= (byte)(ctr >>> 8);
        seed[ivOff + 15] ^= (byte)ctr;
    }
}
