package org.bouncycastle.openpgp.test;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.security.AlgorithmParameterGenerator;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.spec.DSAParameterSpec;
import java.util.Date;

import org.bouncycastle.bcpg.BCPGInputStream;
import org.bouncycastle.bcpg.BCPGKey;
import org.bouncycastle.bcpg.DSAPublicBCPGKey;
import org.bouncycastle.bcpg.ElGamalPublicBCPGKey;
import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags;
import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.bcpg.SecretKeyPacket;
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags;
import org.bouncycastle.jce.interfaces.ElGamalPublicKey;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jce.spec.ElGamalParameterSpec;
import org.bouncycastle.jce.spec.ElGamalPrivateKeySpec;
import org.bouncycastle.jce.spec.ElGamalPublicKeySpec;
import org.bouncycastle.jce.spec.ECNamedCurveGenParameterSpec;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPKeyPair;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.bouncycastle.openpgp.operator.PBESecretKeyDecryptor;
import org.bouncycastle.openpgp.operator.PBESecretKeyEncryptor;
import org.bouncycastle.openpgp.operator.PGPDigestCalculator;
import org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator;
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPDigestCalculatorProviderBuilder;
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPKeyPair;
import org.bouncycastle.openpgp.operator.jcajce.JcePBESecretKeyDecryptorBuilder;
import org.bouncycastle.openpgp.operator.jcajce.JcePBESecretKeyEncryptorBuilder;
import org.bouncycastle.util.BigIntegers;
import org.bouncycastle.util.Properties;
import org.bouncycastle.util.test.SimpleTest;

/**
 * A CFB protected secret key (S2K usage 254) does not protect the public key stored with it, so
 * unlocking checks that the decrypted secret matches it (RFC 9580 sec. 13.7, "Victory by KO").
 */
public class SecretKeyConsistencyTest
    extends SimpleTest
{
    private static final char[] PASSPHRASE = "hello world".toCharArray();
    private static final String MISMATCH = "secret key does not match its public key";

    public String getName()
    {
        return "SecretKeyConsistencyTest";
    }

    public void performTest()
        throws Exception
    {
        checkAlgorithm("RSA", null, PublicKeyAlgorithmTags.RSA_GENERAL, 2048);
        checkAlgorithm("DSA", null, PublicKeyAlgorithmTags.DSA, 2048);
        checkAlgorithm("ElGamal", null, PublicKeyAlgorithmTags.ELGAMAL_ENCRYPT, 1024);
        checkAlgorithm("EC", "P-256", PublicKeyAlgorithmTags.ECDSA, 0);
        checkAlgorithm("EC", "brainpoolP256r1", PublicKeyAlgorithmTags.ECDH, 0);
        checkAlgorithm("Ed25519", null, PublicKeyAlgorithmTags.EDDSA_LEGACY, 0);
        checkAlgorithm("Ed448", null, PublicKeyAlgorithmTags.EDDSA_LEGACY, 0);
        checkAlgorithm("X25519", null, PublicKeyAlgorithmTags.ECDH, 0);
        checkAlgorithm("X448", null, PublicKeyAlgorithmTags.ECDH, 0);
        checkAlgorithm("Ed25519", null, PublicKeyAlgorithmTags.Ed25519, 0);
        checkAlgorithm("Ed448", null, PublicKeyAlgorithmTags.Ed448, 0);
        checkAlgorithm("X25519", null, PublicKeyAlgorithmTags.X25519, 0);
        checkAlgorithm("X448", null, PublicKeyAlgorithmTags.X448, 0);

        checkDSAGroupSubstitution();
        checkElGamalXAtLeastP();
        checkModulusSize();
    }

    // an intact key unlocks; the same encrypted secret beside another key's public key does not
    private void checkAlgorithm(String jcaName, String curve, int algorithm, int size)
        throws Exception
    {
        String label = jcaName + "/" + algorithm;
        KeyPairGenerator kpGen = KeyPairGenerator.getInstance(jcaName, "BC");
        if (curve != null)
        {
            kpGen.initialize(new ECNamedCurveGenParameterSpec(curve));
        }
        else if (size != 0)
        {
            kpGen.initialize(size);
        }

        Date now = new Date();
        PGPKeyPair victim = new JcaPGPKeyPair(PublicKeyPacket.VERSION_4, algorithm, kpGen.generateKeyPair(), now);
        PGPKeyPair other = new JcaPGPKeyPair(PublicKeyPacket.VERSION_4, algorithm, kpGen.generateKeyPair(), now);

        PGPSecretKey secKey = protect(victim);
        isTrue(label + ": intact key", secKey.extractPrivateKey(decryptor()) != null);

        PGPSecretKey tampered = withPublicKey(secKey, other.getPublicKey().getPublicKeyPacket().getKey());
        expectMismatch(label, tampered);
    }

    // p, q and g from another group with y and the secret left alone; and q alone replaced
    private void checkDSAGroupSubstitution()
        throws Exception
    {
        KeyPairGenerator kpGen = KeyPairGenerator.getInstance("DSA", "BC");
        kpGen.initialize(2048);
        Date now = new Date();
        PGPKeyPair victim = new JcaPGPKeyPair(PublicKeyPacket.VERSION_4, PublicKeyAlgorithmTags.DSA, kpGen.generateKeyPair(), now);
        // the generator's default 2048-bit group is fixed, so make a fresh one
        AlgorithmParameterGenerator paramGen = AlgorithmParameterGenerator.getInstance("DSA", "BC");
        paramGen.init(2048);
        KeyPairGenerator otherGen = KeyPairGenerator.getInstance("DSA", "BC");
        otherGen.initialize(paramGen.generateParameters().getParameterSpec(DSAParameterSpec.class));
        PGPKeyPair other = new JcaPGPKeyPair(PublicKeyPacket.VERSION_4, PublicKeyAlgorithmTags.DSA, otherGen.generateKeyPair(), now);

        DSAPublicBCPGKey vPub = (DSAPublicBCPGKey)victim.getPublicKey().getPublicKeyPacket().getKey();
        DSAPublicBCPGKey oPub = (DSAPublicBCPGKey)other.getPublicKey().getPublicKeyPacket().getKey();
        isTrue("fresh group", !vPub.getP().equals(oPub.getP()) && !vPub.getQ().equals(oPub.getQ()));
        PGPSecretKey secKey = protect(victim);

        expectMismatch("DSA group", withPublicKey(secKey, new DSAPublicBCPGKey(oPub.getP(), oPub.getQ(), oPub.getG(), vPub.getY())));

        BigInteger otherQ = vPub.getQ().add(BigIntegers.TWO);
        while (!otherQ.isProbablePrime(100))
        {
            otherQ = otherQ.add(BigIntegers.TWO);
        }
        expectMismatch("DSA q", withPublicKey(secKey, new DSAPublicBCPGKey(vPub.getP(), otherQ, vPub.getG(), vPub.getY())));
    }

    // with l == bitLength(p) a generator may produce x >= p (PKCS#3 sec. 7.1); such a key is valid, a longer x is not
    private void checkElGamalXAtLeastP()
        throws Exception
    {
        KeyPairGenerator kpGen = KeyPairGenerator.getInstance("ElGamal", "BC");
        kpGen.initialize(1024);
        ElGamalPublicKey base = (ElGamalPublicKey)kpGen.generateKeyPair().getPublic();
        BigInteger p = base.getParameters().getP();
        BigInteger g = base.getParameters().getG();
        Date now = new Date();

        BigInteger x = p.add(BigIntegers.ONE);
        isTrue("x fits bitLength(p)", x.bitLength() == p.bitLength());
        PGPKeyPair victim = elGamalKeyPair(p, g, x, now);
        PGPSecretKey secKey = protect(victim);
        isTrue("ElGamal x >= p: intact key", secKey.extractPrivateKey(decryptor()) != null);

        PGPKeyPair other = new JcaPGPKeyPair(PublicKeyPacket.VERSION_4, PublicKeyAlgorithmTags.ELGAMAL_ENCRYPT, kpGen.generateKeyPair(), now);
        expectMismatch("ElGamal x >= p", withPublicKey(secKey, other.getPublicKey().getPublicKeyPacket().getKey()));

        // an x longer than p is refused even though g^x == y
        BigInteger longX = x.setBit(p.bitLength());
        expectMismatch("ElGamal long x", protect(elGamalKeyPair(p, g, longX, now)));
    }

    // the stored p is the attacker's, so it is held to the core DH/DSA size bound before any exponentiation
    private void checkModulusSize()
        throws Exception
    {
        Date now = new Date();
        BigInteger bigP = BigIntegers.ONE.shiftLeft(16384).add(BigIntegers.ONE);

        KeyPairGenerator elGen = KeyPairGenerator.getInstance("ElGamal", "BC");
        elGen.initialize(1024);
        PGPSecretKey elKey = protect(new JcaPGPKeyPair(PublicKeyPacket.VERSION_4, PublicKeyAlgorithmTags.ELGAMAL_ENCRYPT, elGen.generateKeyPair(), now));
        ElGamalPublicBCPGKey elPub = (ElGamalPublicBCPGKey)elKey.getPublicKey().getPublicKeyPacket().getKey();
        expectException("ElGamal big p", "ElGamal modulus out of range",
            withPublicKey(elKey, new ElGamalPublicBCPGKey(bigP, elPub.getG(), elPub.getY())));

        // the bound is the configurable core one
        System.setProperty(Properties.DH_MAX_SIZE, "1023");
        try
        {
            expectException("ElGamal p over property", "ElGamal modulus out of range", elKey);
        }
        finally
        {
            System.getProperties().remove(Properties.DH_MAX_SIZE);
        }
        isTrue("ElGamal intact after property", elKey.extractPrivateKey(decryptor()) != null);

        KeyPairGenerator dsaGen = KeyPairGenerator.getInstance("DSA", "BC");
        dsaGen.initialize(2048);
        PGPSecretKey dsaKey = protect(new JcaPGPKeyPair(PublicKeyPacket.VERSION_4, PublicKeyAlgorithmTags.DSA, dsaGen.generateKeyPair(), now));
        DSAPublicBCPGKey dsaPub = (DSAPublicBCPGKey)dsaKey.getPublicKey().getPublicKeyPacket().getKey();
        expectException("DSA big p", "DSA modulus out of range",
            withPublicKey(dsaKey, new DSAPublicBCPGKey(bigP, dsaPub.getQ(), dsaPub.getG(), dsaPub.getY())));
        expectException("DSA big q", "DSA subgroup order out of range",
            withPublicKey(dsaKey, new DSAPublicBCPGKey(dsaPub.getP(), BigIntegers.ONE.shiftLeft(65000).add(BigIntegers.ONE), dsaPub.getG(), dsaPub.getY())));
    }

    private void expectException(String label, String message, PGPSecretKey key)
        throws Exception
    {
        try
        {
            key.extractPrivateKey(decryptor());
            fail(label + ": accepted on unlock");
        }
        catch (PGPException e)
        {
            isEquals(label, message, e.getMessage());
        }
    }

    private static PGPKeyPair elGamalKeyPair(BigInteger p, BigInteger g, BigInteger x, Date now)
        throws Exception
    {
        KeyFactory kf = KeyFactory.getInstance("ElGamal", "BC");
        ElGamalParameterSpec spec = new ElGamalParameterSpec(p, g);
        KeyPair kp = new KeyPair(kf.generatePublic(new ElGamalPublicKeySpec(g.modPow(x, p), spec)),
            kf.generatePrivate(new ElGamalPrivateKeySpec(x, spec)));
        return new JcaPGPKeyPair(PublicKeyPacket.VERSION_4, PublicKeyAlgorithmTags.ELGAMAL_ENCRYPT, kp, now);
    }

    private void expectMismatch(String label, PGPSecretKey tampered)
        throws Exception
    {
        try
        {
            tampered.extractPrivateKey(decryptor());
            fail(label + ": substituted public key accepted on unlock");
        }
        catch (PGPException e)
        {
            isEquals(label, MISMATCH, e.getMessage());
        }

        // re-protecting must not carry the substituted public key over either
        try
        {
            PGPSecretKey.copyWithNewPassword(tampered, decryptor(), encryptor(), sha1());
            fail(label + ": substituted public key accepted on change of password");
        }
        catch (PGPException e)
        {
            isEquals(label, MISMATCH, e.getMessage());
        }
    }

    private PGPSecretKey protect(PGPKeyPair kp)
        throws Exception
    {
        PGPSecretKey secKey = new PGPSecretKey(kp.getPrivateKey(), kp.getPublicKey(), sha1(), true, encryptor());
        isEquals(SecretKeyPacket.USAGE_SHA1, secKey.getS2KUsage());
        return secKey;
    }

    // the stored packet with its public key replaced and the encrypted secret kept byte for byte
    private static PGPSecretKey withPublicKey(PGPSecretKey secKey, BCPGKey newPubKey)
        throws Exception
    {
        SecretKeyPacket sp = (SecretKeyPacket)new BCPGInputStream(
            new ByteArrayInputStream(secKey.getEncoded())).readPacket();
        PublicKeyPacket pp = sp.getPublicKeyPacket();
        PublicKeyPacket newPp = new PublicKeyPacket(pp.getVersion(), pp.getAlgorithm(), pp.getTime(), newPubKey);
        SecretKeyPacket newSp = new SecretKeyPacket(newPp, sp.getEncAlgorithm(), sp.getS2KUsage(), sp.getS2K(),
            sp.getIV(), sp.getSecretKeyData());

        return new PGPSecretKey(newSp, new PGPPublicKey(newPp, new JcaKeyFingerprintCalculator()));
    }

    private static PGPDigestCalculator sha1()
        throws Exception
    {
        return new JcaPGPDigestCalculatorProviderBuilder().build().get(HashAlgorithmTags.SHA1);
    }

    private static PBESecretKeyEncryptor encryptor()
        throws Exception
    {
        return new JcePBESecretKeyEncryptorBuilder(SymmetricKeyAlgorithmTags.AES_256, sha1())
            .setProvider("BC").build(PASSPHRASE);
    }

    private static PBESecretKeyDecryptor decryptor()
        throws Exception
    {
        return new JcePBESecretKeyDecryptorBuilder().setProvider("BC").build(PASSPHRASE);
    }

    public static void main(String[] args)
    {
        Security.addProvider(new BouncyCastleProvider());

        runTest(new SecretKeyConsistencyTest());
    }
}
