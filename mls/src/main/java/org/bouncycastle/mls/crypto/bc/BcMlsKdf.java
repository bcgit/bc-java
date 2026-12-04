package org.bouncycastle.mls.crypto.bc;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.crypto.util.DigestFactory;
import org.bouncycastle.mls.codec.MLSOutputStream;
import org.bouncycastle.mls.crypto.MlsKdf;

public class BcMlsKdf
    implements MlsKdf
{
    // a suite, and so its KDF, is shared between threads: this digest is only a template, never updated,
    // and each operation works on a clone of it
    private final Digest digest;

    public BcMlsKdf(Digest digest)
    {
        this.digest = digest;
    }

    private HKDFBytesGenerator createKdf()
    {
        return new HKDFBytesGenerator(DigestFactory.cloneDigest(digest));
    }

    @Override
    public Digest getDigest()
    {
        return DigestFactory.cloneDigest(digest);
    }

    @Override
    public int getHashLength()
    {
        return digest.getDigestSize();
    }

    @Override
    public byte[] extract(byte[] salt, byte[] ikm)
    {
        return createKdf().extractPRK(salt, ikm);
    }

    @Override
    public byte[] expand(byte[] prk, byte[] info, int length)
    {
        byte[] okm = new byte[length];
        HKDFBytesGenerator kdf = createKdf();
        kdf.init(HKDFParameters.skipExtractParameters(prk, info));
        kdf.generateBytes(okm, 0, okm.length);
        return okm;
    }

    @Override
    public byte[] expandWithLabel(byte[] secret, String label, byte[] context, int length)
        throws IOException
    {
        MLSOutputStream stream = new MLSOutputStream();
        stream.write((short)length);
        stream.writeOpaque(("MLS 1.0 " + label).getBytes(StandardCharsets.UTF_8));
        stream.writeOpaque(context);
        byte[] kdfLabel = stream.toByteArray();
        return expand(secret, kdfLabel, length);
    }

}
