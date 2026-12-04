package org.bouncycastle.pqc.crypto.sqisign;

import java.security.SecureRandom;

import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.pqc.crypto.MessageSigner;
import org.bouncycastle.util.Arrays;

/**
 * SQIsign signer.
 * <p>
 * Each signature takes 48 bytes from the random source and derives every random choice of the signing from them, as the
 * reference implementation does, so the NIST KAT generator's random source reproduces its signatures. The source must
 * not repeat itself: two signatures of different messages made from the same 48 bytes share their commitment, which
 * compromises the private key, as a repeated nonce does in ECDSA. Signing can fail, with negligible probability for a
 * key pair from {@link SQIsignKeyPairGenerator}; the signer then takes another 48 bytes and starts over, which is what
 * a caller of the reference implementation's {@code crypto_sign} would do, and gives up with an
 * {@link IllegalStateException} after eight attempts. Three steps throw an {@link IllegalStateException} at once
 * instead, also with negligible probability: the ideal-to-isogeny translation finding no solution, where the reference
 * implementation aborts; the sampling of the response, after 4096 candidates in a row are rejected; and the search for
 * a point of a torsion basis, when it gives up. A private key whose public-key part does not decode (a coordinate of p
 * or more) is rejected with an {@link IllegalArgumentException}. Beyond that a private key is not checked, as for the
 * other PQC signers: one that did not come from key generation can make signing throw another unchecked exception,
 * such as an {@link ArithmeticException}, or give a signature that does not verify.
 * </p>
 * <p>
 * <b>Side channels.</b> Signing is constant time only in part, as in the reference implementation: its field, curve,
 * pairing and isogeny arithmetic and its lattice reductions are, conversions at their boundary aside, but the
 * ideal-to-isogeny translation and the sampling in signing vary with the secret, so how long signing takes depends on
 * the private key. The package documentation gives the details. Over many signatures under the same key the timing can
 * accumulate toward the key, so this signer should not be exposed where an adversary can measure how long signing
 * takes: for example a service that signs messages on request with an observable response time, or a host shared with
 * untrusted code that can observe cache or other micro-architectural timing. Verification works on public values only.
 * </p>
 * <p>
 * <b>Signature malleability.</b> A SQIsign signature is <em>not</em> a unique encoding of (key, message). The verifier
 * requires the entries of the basis-change matrix to be canonical (below 2^(RESPONSE_BITS + 2)) and the matrix to be
 * normalised against its negative, but the chain of (2, 2)-isogenies it runs does not pin down the top two bits of the
 * entries: of the 255 matrices that differ from the signer's only there, 15 verify as they are and 16 more verify once
 * negated, which is how the normalisation has them written - 31 other matrices in all, for every
 * KAT signature tried. Nor is the auxiliary curve required to be in normal form: given by any of the five other
 * Montgomery coefficients of its isomorphism class, with the hint and the matrix that go with it, a signature still
 * verifies. Nor are the torsion-basis hints canonical: the verifier accepts any hint that yields a valid basis, not
 * only the smallest, which is the one the signer writes, and with the matrix re-expressed in the basis another hint
 * gives, a signature still verifies (a level 1 signature with auxiliary hint 2 also verified with 12 and with 14). So
 * at least 192 distinct byte strings, and more through the hints, verify for a signature this signer produces. This
 * is a property of the scheme rather than of the port - SQIsign is proved EUF-CMA but not strongly unforgeable, and
 * the two-dimensional response encoding has further, deeper sources of non-uniqueness (see
 * <a href="https://eprint.iacr.org/2026/1305">eprint 2026/1305</a>, which shows that canonicalising the matrix would
 * not be sufficient). So unlike MAYO, SNOVA and QR-UOV, whose encodings this library does pin down, SQIsign signature
 * bytes must not be used as a unique identifier for a signature - do not key a replay cache, a de-duplication table or
 * an audit record on them.
 * </p>
 */
public class SQIsignSigner
    implements MessageSigner
{
    /** The number of attempts {@link #generateSignature(byte[])} makes before it gives up. */
    private static final int MAX_SIGN_ATTEMPTS = 8;

    private SQIsignParameters params;
    private SQIsignPublicKeyParameters pubKey;
    private SQIsignPrivateKeyParameters privKey;
    private SecureRandom random;

    public void init(boolean forSigning, CipherParameters param)
    {
        if (forSigning)
        {
            pubKey = null;
            if (param instanceof ParametersWithRandom)
            {
                ParametersWithRandom withRandom = (ParametersWithRandom)param;
                privKey = (SQIsignPrivateKeyParameters)withRandom.getParameters();
                random = withRandom.getRandom();
            }
            else
            {
                privKey = (SQIsignPrivateKeyParameters)param;
                random = CryptoServicesRegistrar.getSecureRandom();
            }
            params = privKey.getParameters();
        }
        else
        {
            pubKey = (SQIsignPublicKeyParameters)param;
            params = pubKey.getParameters();
            privKey = null;
            random = null;
        }
    }

    public byte[] generateSignature(byte[] message)
    {
        if (privKey == null)
        {
            throw new IllegalStateException("SQIsign signer not initialized for signing");
        }
        if (message == null)
        {
            // checked here rather than left to the hash of the message, which comes only after the commitment
            throw new NullPointerException("'message' cannot be null");
        }

        SQIsignEngine engine = params.getEngine();
        SQIsignPublicKeyData pk = new SQIsignPublicKeyData(engine.gf);
        SQIsignSecretKeyData sk = new SQIsignSecretKeyData(engine.gf);
        byte[] skEnc = privKey.getPrivateKey();
        try
        {
            if (!engine.encode.secretKeyFromBytes(sk, pk, skEnc, 0))
            {
                throw new IllegalArgumentException("SQIsign private key out of range");
            }
        }
        finally
        {
            Arrays.fill(skEnc, (byte)0);
        }

        SQIsignSignature sig = new SQIsignSignature();
        byte[] seed = new byte[SQIsignPrng.SEED_BYTES];
        try
        {
            for (int attempt = 0; attempt < MAX_SIGN_ATTEMPTS; attempt++)
            {
                random.nextBytes(seed);
                if (engine.sign.sign(sig, pk, sk, message, seed))
                {
                    byte[] signature = new byte[engine.signatureBytes];
                    engine.encode.signatureToBytes(signature, 0, sig);
                    return signature;
                }
            }
        }
        finally
        {
            Arrays.fill(seed, (byte)0);
        }
        throw new IllegalStateException("SQIsign signing failed " + MAX_SIGN_ATTEMPTS + " times");
    }

    /**
     * Return whether signature is a valid signature of message. A signature of the wrong length, or one that does not
     * decode (a coordinate of p or more), is reported as invalid, not with an exception, and so is a null message or
     * signature.
     */
    public boolean verifySignature(byte[] message, byte[] signature)
    {
        if (pubKey == null)
        {
            throw new IllegalStateException("SQIsign signer not initialized for verification");
        }
        if (message == null || signature == null)
        {
            // a null message is refused here, before the isogeny chain, rather than by the hash that follows it
            return false;
        }

        return params.getEngine().verify.verifySignature(pubKey.getPublicKey(), message, signature);
    }
}
