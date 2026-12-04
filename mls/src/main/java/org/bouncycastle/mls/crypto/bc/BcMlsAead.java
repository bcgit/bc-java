package org.bouncycastle.mls.crypto.bc;

import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.hpke.HPKE;
import org.bouncycastle.crypto.modes.AEADCipher;
import org.bouncycastle.crypto.modes.ChaCha20Poly1305;
import org.bouncycastle.crypto.modes.GCMBlockCipher;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithIV;
import org.bouncycastle.mls.crypto.MlsAead;
import org.bouncycastle.util.Arrays;

public class BcMlsAead
    implements MlsAead
{
    private final short aeadId;

    public BcMlsAead(short aeadId)
    {
        this.aeadId = aeadId;
    }

    // a suite, and so its AEAD, is shared between threads: the cipher is created per operation, never kept
    private AEADCipher createCipher()
    {
        switch (aeadId)
        {
        case HPKE.aead_AES_GCM128:
        case HPKE.aead_AES_GCM256:
            return GCMBlockCipher.newInstance(AESEngine.newInstance());
        case HPKE.aead_CHACHA20_POLY1305:
            return new ChaCha20Poly1305();
        case HPKE.aead_EXPORT_ONLY:
        default:
            throw new IllegalStateException("no AEAD cipher for an export-only suite");
        }
    }

    public int getKeySize()
    {
        switch (aeadId)
        {
        case HPKE.aead_AES_GCM128:
            return 16;
        case HPKE.aead_AES_GCM256:
        case HPKE.aead_CHACHA20_POLY1305:
            return 32;
        }
        return -1;
    }

    public int getNonceSize()
    {
        switch (aeadId)
        {
        case HPKE.aead_AES_GCM128:
        case HPKE.aead_AES_GCM256:
        case HPKE.aead_CHACHA20_POLY1305:
            return 12;
        }
        return -1;
    }

    public byte[] open(byte[] key, byte[] nonce, byte[] aad, byte[] ct)
        throws InvalidCipherTextException
    {
        return crypt(false, key, nonce, aad, ct);
    }

    public byte[] seal(byte[] key, byte[] nonce, byte[] aad, byte[] pt)
        throws InvalidCipherTextException
    {
        return crypt(true, key, nonce, aad, pt);
    }

    private byte[] crypt(boolean forEncryption, byte[] key, byte[] nonce, byte[] aad, byte[] input)
        throws InvalidCipherTextException
    {
        AEADCipher cipher = createCipher();
        cipher.init(forEncryption, new ParametersWithIV(new KeyParameter(key), nonce));

        if (aad != null)
        {
            cipher.processAADBytes(aad, 0, aad.length);
        }

        byte[] output = new byte[cipher.getOutputSize(input.length)];
        int len = cipher.processBytes(input, 0, input.length, output, 0);
        len += cipher.doFinal(output, len);

        if (len < output.length)
        {
            return Arrays.copyOf(output, len);
        }

        return output;
    }
}
