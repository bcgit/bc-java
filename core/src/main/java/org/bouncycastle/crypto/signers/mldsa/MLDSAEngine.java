package org.bouncycastle.crypto.signers.mldsa;

import java.security.SecureRandom;

import org.bouncycastle.crypto.CryptoServicePurpose;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.util.Arrays;

/**
 * Lightweight ML-DSA (FIPS 204) engine — key generation, signing and verification.
 * <p>
 * <b>Constant-time note.</b> ML-DSA is designed to admit a constant-time implementation,
 * and this engine keeps the secret-sensitive arithmetic branchless and free of
 * secret-indexed memory access: the NTT ({@link MergedLayerNtt}), the Montgomery/Barrett reductions
 * and {@code conditionalAddQ} ({@link Reduce}), {@link Rounding#decompose} and
 * {@code power2RoundAll} all operate over public loop bounds with mask-select rather than
 * data-dependent branches, and ML-DSA uses no secret-indexed table lookups.
 * <p>
 * The following operations are deliberately <i>variable-time</i>. Each matches the
 * FIPS 204 / pq-crystals reference and its accepted side-channel model — do not "simplify"
 * them into a shape that leaks more:
 * <ul>
 * <li><b>Rejection sampling of {@code s1}/{@code s2}</b> ({@link Poly#uniformEta}): the number
 * of SHAKE bytes consumed depends on the secret seed, but only the reject <i>count</i> between
 * accepted coefficients leaks — never an accepted coefficient value. Whether a candidate is accepted
 * is added to the count rather than branched on; only the checks of the count against the slots left
 * depend on it. Matches reference {@code rej_eta}.</li>
 * <li><b>The Fiat-Shamir-with-aborts loop</b> ({@link #generateSignature}): the iteration count
 * and which {@code checkNorm}/{@code makeHint} bound triggered the restart leak through timing.
 * A rejected attempt discards {@code y} and resamples, so this reveals nothing about the long-term key.</li>
 * <li><b>{@link Poly#checkNorm}</b> early-returns on the first out-of-bound coefficient. The absolute
 * value is computed <i>branchlessly first</i> so a secret coefficient's sign never leaks — only the
 * rejection event does, exactly as the reference {@code poly_chknorm} intends.</li>
 * <li><b>{@link Rounding#makeHint}</b> branches on its inputs, but the result is the hint bit that
 * ships in the signature — information-equivalent to public output.</li>
 * <li><b>{@link Poly#challenge} (SampleInBall)</b> has a data-dependent rejection loop and {@code c[b]}
 * access, but {@code b} derives from the public commitment hash c~ (part of the signature / recomputed
 * by the verifier), so no secret is involved.</li>
 * </ul>
 * The performance refactor of this package (in-place NTT, fused pointwise-accumulate, direct
 * coefficient access, packed {@code decompose}) preserves all of the above: it adds no
 * secret-dependent branch, memory index, or variable-latency operation.
 */
public class MLDSAEngine
{
    private final SecureRandom random;
    final SHAKEDigest shake256Digest = new SHAKEDigest(256, CryptoServicePurpose.INTERNAL);

    public final static int DilithiumN = 256;
    public final static int DilithiumQ = 8380417;
    public final static int DilithiumQinv = 58728449; // q^(-1) mod 2^32
    public final static int DilithiumD = 13;
    //public final static int DilithiumRootOfUnity = 1753;
    public final static int SeedBytes = 32;
    public final static int CrhBytes = 64;
    public final static int RndBytes = 32;
    public final static int TrBytes = 64;

    public final static int DilithiumPolyT1PackedBytes = 320;
    public final static int DilithiumPolyT0PackedBytes = 416;

    private final int DilithiumPolyVecHPackedBytes;

    private final int DilithiumPolyZPackedBytes;
    private final int DilithiumPolyW1PackedBytes;
    private final int DilithiumPolyEtaPackedBytes;

    private final int DilithiumK;
    private final int DilithiumL;
    private final int DilithiumEta;
    private final int DilithiumTau;
    private final int DilithiumBeta;
    private final int DilithiumGamma1;
    private final int DilithiumGamma2;
    private final int DilithiumOmega;
    private final int DilithiumCTilde;

    private final int CryptoPublicKeyBytes;
//    private final int CryptoSecretKeyBytes;
    private final int CryptoBytes;

    private final int PolyUniformGamma1NBlocks;

    private final Symmetric symmetric;

    protected Symmetric GetSymmetric()
    {
        return symmetric;
    }

    int getDilithiumPolyZPackedBytes()
    {
        return DilithiumPolyZPackedBytes;
    }

    int getDilithiumPolyW1PackedBytes()
    {
        return DilithiumPolyW1PackedBytes;
    }

    public int getDilithiumPolyEtaPackedBytes()
    {
        return DilithiumPolyEtaPackedBytes;
    }

    public int getDilithiumK()
    {
        return DilithiumK;
    }

    public int getDilithiumL()
    {
        return DilithiumL;
    }

    int getDilithiumEta()
    {
        return DilithiumEta;
    }

    int getDilithiumTau()
    {
        return DilithiumTau;
    }

    int getDilithiumBeta()
    {
        return DilithiumBeta;
    }

    int getDilithiumGamma1()
    {
        return DilithiumGamma1;
    }

    int getDilithiumGamma2()
    {
        return DilithiumGamma2;
    }

    int getDilithiumOmega()
    {
        return DilithiumOmega;
    }

    int getDilithiumCTilde()
    {
        return DilithiumCTilde;
    }

    int getCryptoPublicKeyBytes()
    {
        return CryptoPublicKeyBytes;
    }

    int getPolyUniformGamma1NBlocks()
    {
        return this.PolyUniformGamma1NBlocks;
    }

    public static MLDSAEngine getInstance(MLDSAParameters mldsaParameters, SecureRandom random)
    {
        return new MLDSAEngine(mldsaParameters.getK(), random);
    }

    private MLDSAEngine(int mode, SecureRandom random)
    {
        switch (mode)
        {
        case 2:
            this.DilithiumK = 4;
            this.DilithiumL = 4;
            this.DilithiumEta = 2;
            this.DilithiumTau = 39;
            this.DilithiumBeta = 78;
            this.DilithiumGamma1 = (1 << 17);
            this.DilithiumGamma2 = ((DilithiumQ - 1) / 88);
            this.DilithiumOmega = 80;
            this.DilithiumPolyZPackedBytes = 576;
            this.DilithiumPolyW1PackedBytes = 192;
            this.DilithiumPolyEtaPackedBytes = 96;
            this.DilithiumCTilde = 32;
            break;
        case 3:
            this.DilithiumK = 6;
            this.DilithiumL = 5;
            this.DilithiumEta = 4;
            this.DilithiumTau = 49;
            this.DilithiumBeta = 196;
            this.DilithiumGamma1 = (1 << 19);
            this.DilithiumGamma2 = ((DilithiumQ - 1) / 32);
            this.DilithiumOmega = 55;
            this.DilithiumPolyZPackedBytes = 640;
            this.DilithiumPolyW1PackedBytes = 128;
            this.DilithiumPolyEtaPackedBytes = 128;
            this.DilithiumCTilde = 48;
            break;
        case 5:
            this.DilithiumK = 8;
            this.DilithiumL = 7;
            this.DilithiumEta = 2;
            this.DilithiumTau = 60;
            this.DilithiumBeta = 120;
            this.DilithiumGamma1 = (1 << 19);
            this.DilithiumGamma2 = ((DilithiumQ - 1) / 32);
            this.DilithiumOmega = 75;
            this.DilithiumPolyZPackedBytes = 640;
            this.DilithiumPolyW1PackedBytes = 128;
            this.DilithiumPolyEtaPackedBytes = 96;
            this.DilithiumCTilde = 64;
            break;
        default:
            throw new IllegalArgumentException("The mode " + mode + "is not supported by Crystals Dilithium!");
        }

        this.symmetric = new Symmetric.ShakeSymmetric();

        this.random = random;
        this.DilithiumPolyVecHPackedBytes = this.DilithiumOmega + this.DilithiumK;
        this.CryptoPublicKeyBytes = SeedBytes + this.DilithiumK * DilithiumPolyT1PackedBytes;
        this.CryptoBytes = DilithiumCTilde + DilithiumL * this.DilithiumPolyZPackedBytes + this.DilithiumPolyVecHPackedBytes;

        if (this.DilithiumGamma1 == (1 << 17))
        {
            this.PolyUniformGamma1NBlocks = ((576 + symmetric.stream256BlockBytes - 1) / symmetric.stream256BlockBytes);
        }
        else if (this.DilithiumGamma1 == (1 << 19))
        {
            this.PolyUniformGamma1NBlocks = ((640 + symmetric.stream256BlockBytes - 1) / symmetric.stream256BlockBytes);
        }
        else
        {
            throw new RuntimeException("Wrong Dilithium Gamma1!");
        }
    }

    //Internal functions are deterministic. No randomness is sampled inside them
    public byte[][] generateKeyPairInternal(byte[] seed)
    {
        byte[] buf = new byte[2 * SeedBytes + CrhBytes];
        byte[] tr = new byte[TrBytes];

        byte[] rho = new byte[SeedBytes],
            rhoPrime = new byte[CrhBytes],
            key = new byte[SeedBytes];

        PolyVecMatrix aMatrix = new PolyVecMatrix(this);

        PolyVec s1 = new PolyVec(this, DilithiumL), s1hat;
        PolyVec s2 = new PolyVec(this, DilithiumK), t1 = new PolyVec(this, DilithiumK), t0 = new PolyVec(this, DilithiumK);


        shake256Digest.update(seed, 0, SeedBytes);

        //Domain separation
        shake256Digest.update((byte)DilithiumK);
        shake256Digest.update((byte)DilithiumL);

        shake256Digest.doFinal(buf, 0, 2 * SeedBytes + CrhBytes);
        // System.out.print("buf = ");
        // Helper.printByteArray(buf);

        System.arraycopy(buf, 0, rho, 0, SeedBytes);
        System.arraycopy(buf, SeedBytes, rhoPrime, 0, CrhBytes);
        System.arraycopy(buf, SeedBytes + CrhBytes, key, 0, SeedBytes);
        // System.out.println("key = ");
        // Helper.printByteArray(key);

        aMatrix.expandMatrix(rho);
        // System.out.print(aMatrix.toString("aMatrix"));

        // System.out.println("rhoPrime = ");
        // Helper.printByteArray(rhoPrime);
        s1.uniformEta(rhoPrime, (short)0);
        // System.out.println(s1.toString("s1"));

        s2.uniformEta(rhoPrime, (short)DilithiumL);

        s1hat = new PolyVec(this, DilithiumL);

        s1.copyTo(s1hat);
        s1hat.polyVecNtt();

        aMatrix.pointwiseMontgomery(t1, s1hat);

        // t1 is in (-q, q), the inverse NTT's input range, and so is its inverse NTT with s2 added:
        // conditionalAddQ below gives the representative in [0, q) without a reduction first
        t1.invNttToMont();

        t1.addPolyVec(s2);
        t1.conditionalAddQ();
        t1.power2Round(t0);

        // System.out.println(t1.toString("t1"));
        // System.out.println(t0.toString("t0"));


        byte[] encT1 = Packing.packPublicKey(t1, this);
        // System.out.println("pk engine = ");
        // Helper.printByteArray(pk);

        shake256Digest.update(rho, 0, rho.length);
        shake256Digest.update(encT1, 0, encT1.length);
        shake256Digest.doFinal(tr, 0, TrBytes);

        byte[][] sk = Packing.packSecretKey(rho, tr, key, t0, s1, s2, this);

        // sk holds rho and key; buf and rhoPrime hold rhoPrime, the seed of s1 and s2
        Arrays.clear(buf);
        Arrays.clear(rhoPrime);
        symmetric.stream256reset();
        s1.clear();
        s1hat.clear();
        s2.clear();
        t0.clear();

        return new byte[][]{sk[0], sk[1], sk[2], sk[3], sk[4], sk[5], encT1, seed};
    }

    public byte[] deriveT1(byte[] rho, byte[] key, byte[] tr, byte[] s1Enc, byte[] s2Enc, byte[] t0Enc)
    {
        PolyVecMatrix aMatrix = new PolyVecMatrix(this);

        PolyVec s1 = new PolyVec(this, DilithiumL), s1hat;
        PolyVec s2 = new PolyVec(this, DilithiumK), t1 = new PolyVec(this, DilithiumK), t0 = new PolyVec(this, DilithiumK);

        Packing.unpackSecretKey(t0, s1, s2, t0Enc, s1Enc, s2Enc, this);

        // System.out.print("rho = ");
        // Helper.printByteArray(rho);

        // System.out.println("key = ");
        // Helper.printByteArray(key);

        aMatrix.expandMatrix(rho);

        s1hat = new PolyVec(this, DilithiumL);

        s1.copyTo(s1hat);
        s1hat.polyVecNtt();

        aMatrix.pointwiseMontgomery(t1, s1hat);

        // t1 is in (-q, q), the inverse NTT's input range, and so is its inverse NTT with s2 added:
        // conditionalAddQ below gives the representative in [0, q) without a reduction first
        t1.invNttToMont();

        t1.addPolyVec(s2);
        t1.conditionalAddQ();
        t1.power2Round(t0);

        byte[] encT1 = Packing.packPublicKey(t1, this);
        // System.out.println("enc t1 = ");
        // Helper.printByteArray(encT1);

        s1.clear();
        s1hat.clear();
        s2.clear();
        t0.clear();

        return encT1;
    }

    public byte[] deriveTr(byte[] rho, byte[] encT1)
    {
        byte[] tr = new byte[TrBytes];

        shake256Digest.update(rho, 0, rho.length);
        shake256Digest.update(encT1, 0, encT1.length);
        shake256Digest.doFinal(tr, 0, TrBytes);

        return tr;
    }

    public SHAKEDigest getShake256Digest()
    {
        return new SHAKEDigest(shake256Digest);
    }

    public void initSign(byte[] tr, boolean isPreHash, byte[] ctx)
    {
        shake256Digest.update(tr, 0, TrBytes);
        absorbCtx(isPreHash, ctx);
    }

    public void initVerify(byte[] rho, byte[] encT1, boolean isPreHash, byte[] ctx)
    {
        byte[] mu = new byte[TrBytes];

        shake256Digest.update(rho, 0, rho.length);
        shake256Digest.update(encT1, 0, encT1.length);
        shake256Digest.doFinal(mu, 0, TrBytes);

        shake256Digest.update(mu, 0, TrBytes);
        absorbCtx(isPreHash, ctx);
    }

    void absorbCtx(boolean isPreHash, byte[] ctx)
    {
        if (ctx != null)
        {
            shake256Digest.update(isPreHash ? (byte)1 : (byte)0);
            shake256Digest.update((byte)ctx.length);
            shake256Digest.update(ctx, 0, ctx.length);
        }
    }

    public byte[] signInternal(byte[] msg, int msglen, byte[] rho, byte[] key, byte[] t0Enc, byte[] s1Enc, byte[] s2Enc, byte[] rnd)
    {
        SHAKEDigest shake256 = new SHAKEDigest(shake256Digest);

        shake256.update(msg, 0, msglen);

        return generateSignature(generateMu(shake256), shake256, rho, key, t0Enc, s1Enc, s2Enc, rnd);
    }

    public byte[] generateMu(SHAKEDigest shake256Digest)
    {
        byte[] mu = new byte[CrhBytes];

        shake256Digest.doFinal(mu, 0, CrhBytes);
        return mu;
    }

    /**
     * Sign mu, with at most 1000 attempts.
     *
     * @return the signature, or null if none of the 1000 attempts passed the checks. This should not happen
     * with a valid key; {@code MLDSASigner} and {@code HashMLDSASigner} throw a CryptoException instead.
     */
    public byte[] generateSignature(byte[] mu, SHAKEDigest shake256Digest, byte[] rho, byte[] key, byte[] t0Enc, byte[] s1Enc, byte[] s2Enc, byte[] rnd)
    {
        byte[] outSig = new byte[CryptoBytes];
        byte[] rhoPrime = new byte[CrhBytes];
        short nonce = 0;
        PolyVec s1 = new PolyVec(this, DilithiumL), y = new PolyVec(this, DilithiumL), z = new PolyVec(this, DilithiumL);
        PolyVec t0 = new PolyVec(this, DilithiumK), s2 = new PolyVec(this, DilithiumK), w1 = new PolyVec(this, DilithiumK), w0 = new PolyVec(this, DilithiumK), h = new PolyVec(this, DilithiumK);
        Poly cp = new Poly(this);
        PolyVecMatrix aMatrix = new PolyVecMatrix(this);

        Packing.unpackSecretKey(t0, s1, s2, t0Enc, s1Enc, s2Enc, this);

        byte[] keyMu = Arrays.copyOf(key, SeedBytes + RndBytes + CrhBytes);
        System.arraycopy(rnd, 0, keyMu, SeedBytes, RndBytes);
        System.arraycopy(mu, 0, keyMu, SeedBytes + RndBytes, CrhBytes);
        shake256Digest.update(keyMu, 0, SeedBytes + RndBytes + CrhBytes);
        shake256Digest.doFinal(rhoPrime, 0, CrhBytes);

        aMatrix.expandMatrix(rho);

        s1.polyVecNtt();
        s2.polyVecNtt();

        t0.polyVecNtt();

        boolean signed = false;
        int count = 0;
        while (count < 1000)
        {
            count++;
            // Sample intermediate vector
            y.uniformGamma1(rhoPrime, nonce++);

            y.copyTo(z);
            z.polyVecNtt();

            // Matrix-vector multiplication. w1 is in (-q, q), the inverse NTT's input range, and so is
            // its inverse NTT: conditionalAddQ below gives the representative in [0, q) without a
            // reduction first
            aMatrix.pointwiseMontgomery(w1, z);
            w1.invNttToMont();

            // Decompose w and call the random oracle
            w1.conditionalAddQ();
            w1.decompose(w0);

            w1.packW1(this, outSig, 0);

            shake256Digest.update(mu, 0, CrhBytes);
            shake256Digest.update(outSig, 0, DilithiumK * DilithiumPolyW1PackedBytes);
            shake256Digest.doFinal(outSig, 0, DilithiumCTilde);

            cp.challenge(outSig, 0, DilithiumCTilde);
            cp.polyNtt();

            // c * s1 and c * s2 have coefficients of at most tau * 11 in absolute value whatever the
            // encoded s1 and s2 (beta for a valid key), and c * t0 of at most tau * 2^12. The inverse NTT
            // ends with a Montgomery multiplication by 41978, so its results are within q / 2 + 20,989
            // of 0, where these values have no other representative: they come out exact, and z, w0 and
            // h below are within 2^22 of 0, where a reduction would leave them unchanged.

            // Compute z, reject if it reveals secret
            z.pointwisePolyMontgomery(cp, s1);
            z.invNttToMont();
            z.addPolyVec(y);
            if (z.checkNorm(DilithiumGamma1 - DilithiumBeta))
            {
                continue;
            }

            h.pointwisePolyMontgomery(cp, s2);
            h.invNttToMont();
            w0.subtract(h);
            if (w0.checkNorm(DilithiumGamma2 - DilithiumBeta))
            {
                continue;
            }

            h.pointwisePolyMontgomery(cp, t0);
            h.invNttToMont();
            if (h.checkNorm(DilithiumGamma2))
            {
                continue;
            }

            w0.addPolyVec(h);
            w0.conditionalAddQ();
            int n = h.makeHint(w0, w1);
            if (n > DilithiumOmega)
            {
                continue;
            }

            Packing.packSignature(outSig, z, h, this);
            signed = true;
            break;
        }

        // Everything here but the matrix, w1, cp and outSig holds secret data, or data from which secret data
        // can be computed: y and z give c * s1, for example.
        Arrays.clear(keyMu);
        Arrays.clear(rhoPrime);
        symmetric.stream256reset();
        s1.clear();
        s2.clear();
        t0.clear();
        y.clear();
        z.clear();
        w0.clear();
        h.clear();

        return signed ? outSig : null;
    }

    public boolean verifyInternalMuSignature(byte[] mu, byte[] sig, int siglen, SHAKEDigest shake256Digest, byte[] rho, byte[] encT1)
    {
        byte[] buf = new byte[Math.max(CrhBytes + DilithiumK * DilithiumPolyW1PackedBytes, DilithiumCTilde)];

        // Mu
        System.arraycopy(mu, 0, buf, 0, mu.length);

        return doVerifyInternal(buf, sig, siglen, shake256Digest, rho, encT1);
    }

    public boolean verifyInternal(byte[] sig, int siglen, SHAKEDigest shake256Digest, byte[] rho, byte[] encT1)
    {
        byte[] buf = new byte[Math.max(CrhBytes + DilithiumK * DilithiumPolyW1PackedBytes, DilithiumCTilde)];

        // Mu
        shake256Digest.doFinal(buf, 0);

        return doVerifyInternal(buf, sig, siglen, shake256Digest, rho, encT1);
    }

    private boolean doVerifyInternal(byte[] buf, byte[] sig, int siglen, SHAKEDigest shake256Digest, byte[] rho, byte[] encT1)
    {
        if (siglen != CryptoBytes)
        {
            return false;
        }

        PolyVec h = new PolyVec(this, DilithiumK);
        PolyVec z = new PolyVec(this, DilithiumL);

        if (!Packing.unpackSignature(z, h, sig, this))
        {
            return false;
        }

        if (z.checkNorm(getDilithiumGamma1() - getDilithiumBeta()))
        {
            return false;
        }

        Poly cp = new Poly(this);
        PolyVecMatrix aMatrix = new PolyVecMatrix(this);
        PolyVec t1 = new PolyVec(this, DilithiumK), w1 = new PolyVec(this, DilithiumK);

        t1 = Packing.unpackPublicKey(t1, encT1, this);

        // Matrix-vector multiplication; compute Az - c2^dt1
        cp.challenge(sig, 0, DilithiumCTilde);

        aMatrix.expandMatrix(rho);

        z.polyVecNtt();
        aMatrix.pointwiseMontgomery(w1, z);

        cp.polyNtt();

        t1.shiftLeft();
        t1.polyVecNtt();
        t1.pointwisePolyMontgomery(cp, t1);

        w1.subtract(t1);
        w1.reduce();
        w1.invNttToMont();

        w1.conditionalAddQ();
        w1.useHint(w1, h);

        w1.packW1(this, buf, CrhBytes);

        shake256Digest.update(buf, 0, CrhBytes + DilithiumK * DilithiumPolyW1PackedBytes);
        shake256Digest.doFinal(buf, 0, DilithiumCTilde);

        return Arrays.constantTimeAreEqual(DilithiumCTilde, sig, 0, buf, 0);
    }

    public byte[][] generateKeyPair()
    {
        byte[] seedBuf = new byte[SeedBytes];
        random.nextBytes(seedBuf);
        return generateKeyPairInternal(seedBuf);
    }
}
