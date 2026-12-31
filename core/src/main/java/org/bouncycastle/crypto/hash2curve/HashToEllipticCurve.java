package org.bouncycastle.crypto.hash2curve;

import java.math.BigInteger;

import org.bouncycastle.crypto.bls.BLS12_381G1;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA384Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.digests.SM3Digest;
import org.bouncycastle.crypto.hash2curve.data.AffineXY;
import org.bouncycastle.crypto.hash2curve.impl.BLS12_381G1CurveProcessor;
import org.bouncycastle.crypto.hash2curve.impl.BLS12_381G1MapToCurve;
import org.bouncycastle.crypto.hash2curve.impl.Elligator2MapToCurve;
import org.bouncycastle.crypto.hash2curve.impl.MontgomeryCurveProcessor;
import org.bouncycastle.crypto.hash2curve.impl.NistCurveProcessor;
import org.bouncycastle.crypto.hash2curve.impl.SimplifiedShallueVanDeWoestijneMapToCurve;
import org.bouncycastle.crypto.hash2curve.impl.XmdMessageExpansion;
import org.bouncycastle.math.ec.ECCurve;
import org.bouncycastle.math.ec.ECPoint;
import org.bouncycastle.math.ec.custom.djb.Curve25519;
import org.bouncycastle.math.ec.custom.gm.SM2P256V1Curve;
import org.bouncycastle.math.ec.custom.sec.SecP256R1Curve;
import org.bouncycastle.math.ec.custom.sec.SecP384R1Curve;
import org.bouncycastle.math.ec.custom.sec.SecP521R1Curve;
import org.bouncycastle.util.Strings;

/**
 * Main class for implementing hash to elliptic curve according to RFC 9380
 * <p>
 * <code>
 * Steps: 1. u = hash_to_field(msg, 2) 2. Q0 = map_to_curve(u[0]) 3. Q1 = map_to_curve(u[1]) 4. R = Q0 + Q1
 * # Point addition 5. P = clear_cofactor(R) 6. return P
 * </code>
 */
public class HashToEllipticCurve
{
    protected final HashToField hashToField;
    protected final MapToCurve mapToCurve;
    protected final CurveProcessor curveProcessor;

    protected HashToEllipticCurve(final HashToField hashToField, final MapToCurve mapToCurve,
        final CurveProcessor curveProcessor)
    {
        this.curveProcessor = curveProcessor;
        this.hashToField = hashToField;
        this.mapToCurve = mapToCurve;
    }

    public static HashToEllipticCurve getInstance(final HashToCurveProfile profile, String dst)
    {
        byte[] dstBytes = Strings.toUTF8ByteArray(dst);
        ECCurve curve;
        switch (profile)
        {
        case P256_XMD_SHA_256:
            curve = new SecP256R1Curve();
            return new HashToEllipticCurve(
                new HashToField(dstBytes, curve, new XmdMessageExpansion(new SHA256Digest(), profile.getK()),
                    profile.getL()),
                new SimplifiedShallueVanDeWoestijneMapToCurve(curve, profile.getZ()), new NistCurveProcessor());
        case P384_XMD_SHA_384:
            curve = new SecP384R1Curve();
            return new HashToEllipticCurve(
                new HashToField(dstBytes, curve, new XmdMessageExpansion(new SHA384Digest(), profile.getK()),
                    profile.getL()),
                new SimplifiedShallueVanDeWoestijneMapToCurve(curve, profile.getZ()), new NistCurveProcessor());
        case P521_XMD_SHA_512:
            curve = new SecP521R1Curve();
            return new HashToEllipticCurve(
                new HashToField(dstBytes, curve, new XmdMessageExpansion(new SHA512Digest(), profile.getK()),
                    profile.getL()),
                new SimplifiedShallueVanDeWoestijneMapToCurve(curve, profile.getZ()), new NistCurveProcessor());
        case CURVE25519W_XMD_SHA_512_ELL2:
            curve = new Curve25519();
            return new HashToEllipticCurve(
                new HashToField(dstBytes, curve, new XmdMessageExpansion(new SHA512Digest(), profile.getK()),
                    profile.getL()),
                new Elligator2MapToCurve(curve, profile.getZ(), BigInteger.valueOf(profile.getmJ()),
                    BigInteger.valueOf(profile.getmK())),
                new MontgomeryCurveProcessor(curve, profile.getmJ(), profile.getmK(), profile.getH()));
        case BLS12_381_G1_XMD_SHA_256_SSWU_RO:
            curve = BLS12_381G1.createCurve();
            return new HashToEllipticCurve(
                new HashToField(dstBytes, curve, new XmdMessageExpansion(new SHA256Digest(), profile.getK()),
                    profile.getL()),
                new BLS12_381G1MapToCurve(curve), new BLS12_381G1CurveProcessor());
        case SM2_XMD_SM3:
            curve = new SM2P256V1Curve();
            return new HashToEllipticCurve(
                new HashToField(dstBytes, curve, new XmdMessageExpansion(new SM3Digest(), profile.getK()),
                    profile.getL()),
                new SimplifiedShallueVanDeWoestijneMapToCurve(curve, profile.getZ()), new NistCurveProcessor());
        default:
            throw new IllegalArgumentException("Unsupported profile: " + profile);
        }
    }

    /**
     * Hashes a message to an elliptic curve point using the RFC 9380 hash_to_curve function. This
     * function provides a uniform distribution of resulting points.
     *
     * @param message the message to be hashed
     * @return the resulting elliptic curve point P
     */
    public ECPoint hashToCurve(final byte[] message)
    {
        final BigInteger[][] u = this.hashToField.process(message, 2);
        final ECPoint Q0 = this.mapToCurve.process(u[0][0]);
        final ECPoint Q1 = this.mapToCurve.process(u[1][0]);
        final ECPoint R = curveProcessor.add(Q0, Q1);
        return this.curveProcessor.clearCofactor(R);
    }

    /**
     * Encode a message to an elliptic curve point using the RFC 9380 encode_to_curve function. This
     * function does not provide a uniform distribution of resulting points. This function MUST NOT be
     * used when uniform distribution is a security requirement.
     *
     * @param message the message to be hashed
     * @return the resulting elliptic curve point P
     */
    public ECPoint encodeToCurve(final byte[] message)
    {
        final BigInteger[][] u = this.hashToField.process(message, 1);
        final ECPoint Q0 = this.mapToCurve.process(u[0][0]);
        return this.curveProcessor.clearCofactor(Q0);
    }

    /**
     * Converts an elliptic-curve point into the affine (x, y) coordinate representation defined by the
     * hash-to-curve suite.
     *
     * <p>
     * The returned coordinates are intended for serialization, testing, and interoperability with the
     * reference outputs defined in RFC 9380. For most Weierstrass curves, this is simply the affine (x,
     * y) coordinates of the given point. For curves that use a different coordinate model in the
     * specification (e.g. Montgomery curves such as curve25519), this method applies the appropriate
     * coordinate transformation.
     * </p>
     *
     * <p>
     * This method does <em>not</em> change the underlying group element represented by the point. It
     * only changes how that point is expressed as field elements. The input point is expected to be a
     * valid point on the curve used by the implementation.
     * </p>
     * 
     * @param point point on the chosen ECCurve for the selected hash2Curve profile
     * @return AffineXY coordinates for the point on the curve defined in RFC 9380 for the selected
     * profile
     */
    public AffineXY getAffineXY(ECPoint point)
    {
        return curveProcessor.mapToAffineXY(point);
    }
}
