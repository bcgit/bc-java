package org.bouncycastle.pqc.crypto.sqisign;

import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Strings;

/**
 * The randomness of one key generation or signature: port of {@code src/common/generic/prng.c}.
 * <p>
 * Each operation takes one 48-byte root seed from the caller's random source; every random choice after that comes
 * from one of four SHAKE256 streams derived from it, {@code SHAKE256(seed || d)} for the 3-byte separators "key",
 * "com", "res" and "def", each squeezed incrementally. "def" is the stream the C code reads through its thread-local
 * {@code PRNG_default_domain}: the Las Vegas subroutines (the random witnesses of the primality test, the non-residue
 * of Tonelli-Shanks, qlapoty's first loop, the short equivalent ideals of the response). Here it is passed explicitly
 * instead; every {@link Domain} knows the "def" stream of its operation.
 * </p>
 */
final class SQIsignPrng
{
    /** {@code PRNG_SEED_BYTES}. */
    static final int SEED_BYTES = 48;

    static final String KEYGEN = "key";
    static final String COMMITMENT = "com";
    static final String RESPONSE = "res";
    static final String DEFAULT = "def";

    private final byte[] seed;

    /** {@code PRNG_default_domain}. */
    final Domain def;

    /** The streams {@link #domain} has derived, for {@link #clear}. */
    private Domain[] derived = new Domain[2];
    private int derivedCount = 0;

    /** {@code prng_seed} with the 48 bytes the caller drew. */
    SQIsignPrng(byte[] seed)
    {
        if (seed.length != SEED_BYTES)
        {
            throw new IllegalArgumentException("seed must be " + SEED_BYTES + " bytes");
        }
        this.seed = Arrays.clone(seed);
        this.def = new Domain(this.seed, DEFAULT, null);
    }

    /**
     * {@code prng_domain_seed}: a fresh stream for the separator {@code sep}. Deriving the same separator twice gives
     * the same stream from its start, as in the C code.
     */
    Domain domain(String sep)
    {
        Domain d = new Domain(seed, sep, def);
        if (derivedCount == derived.length)
        {
            Domain[] grown = new Domain[2 * derived.length];
            System.arraycopy(derived, 0, grown, 0, derivedCount);
            derived = grown;
        }
        derived[derivedCount++] = d;
        return d;
    }

    /**
     * {@code prng_clear}: zeroise the root seed, the "def" stream and every stream {@link #domain} derived, whether or
     * not its user has cleared it already.
     */
    void clear()
    {
        Arrays.fill(seed, (byte)0);
        def.clear();
        for (int i = 0; i < derivedCount; i++)
        {
            derived[i].clear();
        }
    }

    /** {@code prng_domain_ctx_t}: one SHAKE256 stream. */
    static final class Domain
    {
        private final SHAKEDigest shake;
        /** The "def" stream of the same operation (this one, for "def" itself). */
        final Domain def;

        private Domain(byte[] seed, String sep, Domain def)
        {
            byte[] d = Strings.toByteArray(sep);
            if (d.length != 3)
            {
                throw new IllegalArgumentException("domain separator must be 3 characters");
            }
            this.shake = new SHAKEDigest(256);
            shake.update(seed, 0, seed.length);
            shake.update(d, 0, d.length);
            this.def = (def == null) ? this : def;
        }

        /** {@code prng_random_bytes}: the next len bytes of the stream. */
        void randomBytes(byte[] out, int off, int len)
        {
            shake.doOutput(out, off, len);
        }

        /** {@code prng_domain_clear}: zeroise the stream's state (it starts over from an empty input after this). */
        void clear()
        {
            shake.reset();
        }
    }
}
