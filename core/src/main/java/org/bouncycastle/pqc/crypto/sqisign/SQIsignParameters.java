package org.bouncycastle.pqc.crypto.sqisign;

/**
 * Parameter sets for SQIsign (Short Quaternion and Isogeny Signature) version 3.0, the NIST PQC
 * additional-signatures candidate based on isogenies of supersingular elliptic curves. The three parameter sets
 * are those of the reference implementation for NIST security categories I, III and V, named here by level; the
 * reference implementation names them by their prime:
 * <ul>
 * <li>{@code sqisign_lvl1}: p324_3, p = 3 * 2^324 - 1;</li>
 * <li>{@code sqisign_lvl3}: p500_27, p = 27 * 2^500 - 1;</li>
 * <li>{@code sqisign_lvl5}: p664_17, p = 17 * 2^664 - 1.</li>
 * </ul>
 * <p>
 * Byte sizes are taken from {@code src/nistapi/<prime>/api.h} of the reference C implementation.
 * </p>
 */
public class SQIsignParameters
{
    public static final SQIsignParameters sqisign_lvl1 = new SQIsignParameters("sqisign_lvl1", 1,
        PrecompP324.PUBLICKEY_BYTES, PrecompP324.SECRETKEY_BYTES, PrecompP324.SIGNATURE_BYTES);
    public static final SQIsignParameters sqisign_lvl3 = new SQIsignParameters("sqisign_lvl3", 3,
        PrecompP500.PUBLICKEY_BYTES, PrecompP500.SECRETKEY_BYTES, PrecompP500.SIGNATURE_BYTES);
    public static final SQIsignParameters sqisign_lvl5 = new SQIsignParameters("sqisign_lvl5", 5,
        PrecompP664.PUBLICKEY_BYTES, PrecompP664.SECRETKEY_BYTES, PrecompP664.SIGNATURE_BYTES);

    private final String name;
    private final int level;
    private final int publicKeyBytes;
    private final int secretKeyBytes;
    private final int signatureBytes;

    private SQIsignParameters(String name, int level, int publicKeyBytes, int secretKeyBytes, int signatureBytes)
    {
        this.name = name;
        this.level = level;
        this.publicKeyBytes = publicKeyBytes;
        this.secretKeyBytes = secretKeyBytes;
        this.signatureBytes = signatureBytes;
    }

    public String getName()
    {
        return name;
    }

    public int getPublicKeyLength()
    {
        return publicKeyBytes;
    }

    public int getPrivateKeyLength()
    {
        return secretKeyBytes;
    }

    public int getSignatureLength()
    {
        return signatureBytes;
    }

    /** The engine of this parameter set, built the first time any caller asks for it. */
    SQIsignEngine getEngine()
    {
        switch (level)
        {
        case 1:
            return SQIsignEngine.p324();
        case 3:
            return SQIsignEngine.p500();
        default:
            return SQIsignEngine.p664();
        }
    }
}
