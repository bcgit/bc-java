package org.bouncycastle.pqc.jcajce.provider.snova;

import java.io.IOException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.KeySpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.HashSet;
import java.util.Set;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.bc.BCObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.pqc.jcajce.provider.util.BaseKeyFactorySpi;

public class SnovaKeyFactorySpi
    extends BaseKeyFactorySpi
{
    private static final Set<ASN1ObjectIdentifier> keyOids = new HashSet<ASN1ObjectIdentifier>();

    static
    {
        keyOids.add(BCObjectIdentifiers.snova_I_K);
        keyOids.add(BCObjectIdentifiers.snova_I_B);
        keyOids.add(BCObjectIdentifiers.snova_I_S);
        keyOids.add(BCObjectIdentifiers.snova_III_K);
        keyOids.add(BCObjectIdentifiers.snova_III_B);
        keyOids.add(BCObjectIdentifiers.snova_III_S);
        keyOids.add(BCObjectIdentifiers.snova_V_K);
        keyOids.add(BCObjectIdentifiers.snova_V_B);
        keyOids.add(BCObjectIdentifiers.snova_V_S);
        keyOids.add(BCObjectIdentifiers.snova_I_K_aes);
        keyOids.add(BCObjectIdentifiers.snova_I_B_aes);
        keyOids.add(BCObjectIdentifiers.snova_I_S_aes);
        keyOids.add(BCObjectIdentifiers.snova_III_K_aes);
        keyOids.add(BCObjectIdentifiers.snova_III_B_aes);
        keyOids.add(BCObjectIdentifiers.snova_III_S_aes);
        keyOids.add(BCObjectIdentifiers.snova_V_K_aes);
        keyOids.add(BCObjectIdentifiers.snova_V_B_aes);
        keyOids.add(BCObjectIdentifiers.snova_V_S_aes);
    }

    public SnovaKeyFactorySpi()
    {
        super(keyOids);
    }

    public SnovaKeyFactorySpi(ASN1ObjectIdentifier keyOid)
    {
        super(keyOid);
    }

    public final KeySpec engineGetKeySpec(Key key, Class keySpec)
        throws InvalidKeySpecException
    {
        if (key instanceof BCSnovaPrivateKey)
        {
            if (PKCS8EncodedKeySpec.class.isAssignableFrom(keySpec))
            {
                return new PKCS8EncodedKeySpec(key.getEncoded());
            }
        }
        else if (key instanceof BCSnovaPublicKey)
        {
            if (X509EncodedKeySpec.class.isAssignableFrom(keySpec))
            {
                return new X509EncodedKeySpec(key.getEncoded());
            }
        }
        else
        {
            throw new InvalidKeySpecException("Unsupported key type: "
                + key.getClass() + ".");
        }

        throw new InvalidKeySpecException("Unknown key specification: "
            + keySpec + ".");
    }

    public final Key engineTranslateKey(Key key)
        throws InvalidKeyException
    {
        if (key instanceof BCSnovaPrivateKey || key instanceof BCSnovaPublicKey)
        {
            return key;
        }

        throw new InvalidKeyException("Unsupported key type");
    }

    public PrivateKey generatePrivate(PrivateKeyInfo keyInfo)
        throws IOException
    {
        return new BCSnovaPrivateKey(keyInfo);
    }

    public PublicKey generatePublic(SubjectPublicKeyInfo keyInfo)
        throws IOException
    {
        return new BCSnovaPublicKey(keyInfo);
    }

    public static class SNOVA_I_K
        extends SnovaKeyFactorySpi
    {
        public SNOVA_I_K()
        {
            super(BCObjectIdentifiers.snova_I_K);
        }
    }

    public static class SNOVA_I_B
        extends SnovaKeyFactorySpi
    {
        public SNOVA_I_B()
        {
            super(BCObjectIdentifiers.snova_I_B);
        }
    }

    public static class SNOVA_I_S
        extends SnovaKeyFactorySpi
    {
        public SNOVA_I_S()
        {
            super(BCObjectIdentifiers.snova_I_S);
        }
    }

    public static class SNOVA_III_K
        extends SnovaKeyFactorySpi
    {
        public SNOVA_III_K()
        {
            super(BCObjectIdentifiers.snova_III_K);
        }
    }

    public static class SNOVA_III_B
        extends SnovaKeyFactorySpi
    {
        public SNOVA_III_B()
        {
            super(BCObjectIdentifiers.snova_III_B);
        }
    }

    public static class SNOVA_III_S
        extends SnovaKeyFactorySpi
    {
        public SNOVA_III_S()
        {
            super(BCObjectIdentifiers.snova_III_S);
        }
    }

    public static class SNOVA_V_K
        extends SnovaKeyFactorySpi
    {
        public SNOVA_V_K()
        {
            super(BCObjectIdentifiers.snova_V_K);
        }
    }

    public static class SNOVA_V_B
        extends SnovaKeyFactorySpi
    {
        public SNOVA_V_B()
        {
            super(BCObjectIdentifiers.snova_V_B);
        }
    }

    public static class SNOVA_V_S
        extends SnovaKeyFactorySpi
    {
        public SNOVA_V_S()
        {
            super(BCObjectIdentifiers.snova_V_S);
        }
    }

    public static class SNOVA_I_K_AES
        extends SnovaKeyFactorySpi
    {
        public SNOVA_I_K_AES()
        {
            super(BCObjectIdentifiers.snova_I_K_aes);
        }
    }

    public static class SNOVA_I_B_AES
        extends SnovaKeyFactorySpi
    {
        public SNOVA_I_B_AES()
        {
            super(BCObjectIdentifiers.snova_I_B_aes);
        }
    }

    public static class SNOVA_I_S_AES
        extends SnovaKeyFactorySpi
    {
        public SNOVA_I_S_AES()
        {
            super(BCObjectIdentifiers.snova_I_S_aes);
        }
    }

    public static class SNOVA_III_K_AES
        extends SnovaKeyFactorySpi
    {
        public SNOVA_III_K_AES()
        {
            super(BCObjectIdentifiers.snova_III_K_aes);
        }
    }

    public static class SNOVA_III_B_AES
        extends SnovaKeyFactorySpi
    {
        public SNOVA_III_B_AES()
        {
            super(BCObjectIdentifiers.snova_III_B_aes);
        }
    }

    public static class SNOVA_III_S_AES
        extends SnovaKeyFactorySpi
    {
        public SNOVA_III_S_AES()
        {
            super(BCObjectIdentifiers.snova_III_S_aes);
        }
    }

    public static class SNOVA_V_K_AES
        extends SnovaKeyFactorySpi
    {
        public SNOVA_V_K_AES()
        {
            super(BCObjectIdentifiers.snova_V_K_aes);
        }
    }

    public static class SNOVA_V_B_AES
        extends SnovaKeyFactorySpi
    {
        public SNOVA_V_B_AES()
        {
            super(BCObjectIdentifiers.snova_V_B_aes);
        }
    }

    public static class SNOVA_V_S_AES
        extends SnovaKeyFactorySpi
    {
        public SNOVA_V_S_AES()
        {
            super(BCObjectIdentifiers.snova_V_S_aes);
        }
    }
}


