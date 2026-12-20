package org.bouncycastle.jce.provider.test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.Security;
import java.security.cert.X509Certificate;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.DERBMPString;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.pkcs.AuthenticatedSafe;
import org.bouncycastle.asn1.pkcs.CertBag;
import org.bouncycastle.asn1.pkcs.ContentInfo;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.Pfx;
import org.bouncycastle.asn1.pkcs.SafeBag;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.Properties;
import org.bouncycastle.util.test.SimpleTest;

/**
 * A PKCS#12 file loaded with a password but carrying no MacData is accepted only if all its content is
 * under authenticated encryption (AES-GCM/CCM); otherwise anyone able to modify the file could, for
 * example, strip the MAC and append a certificate the store then reports as trusted.
 */
public class PKCS12NoMacTest
    extends SimpleTest
{
    private static final char[] PASSWD = "hello world".toCharArray();
    private static final String NO_MAC_MESSAGE = "PKCS12 key store has no MAC and content not protected by authenticated encryption";

    private static final String[] MAC_TYPES = { "PKCS12", "PKCS12-AES256-AES128", "PKCS12-PBMAC1" };
    private static final String GCM_TYPE = "PKCS12-AES256-AES128-GCM";

    public String getName()
    {
        return "PKCS12NoMac";
    }

    public void performTest()
        throws Exception
    {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA", "BC");
        kpg.initialize(2048);

        KeyPair rootKp = kpg.generateKeyPair();
        X509Certificate root = TestUtils.generateRootCert(rootKp);
        KeyPair entityKp = kpg.generateKeyPair();
        X509Certificate entity = TestUtils.generateEndEntityCert(entityKp.getPublic(), rootKp.getPrivate(), root);
        X509Certificate attacker = TestUtils.generateRootCert(kpg.generateKeyPair());

        for (int i = 0; i != MAC_TYPES.length; i++)
        {
            String type = MAC_TYPES[i];
            byte[] owner = ownerStore(type, entityKp, entity, root);

            isTrue(type + ": store written without MacData", Pfx.getInstance(owner).getMacData() != null);
            isTrue(type + ": original refused", load(type, owner) != null);

            expectRefused(type + " tampered, MAC kept", type, tamper(owner, attacker, true, true),
                "PKCS12 key store mac invalid - wrong password or corrupted file");
            expectRefused(type + " tampered, MAC removed", type, tamper(owner, attacker, false, true), NO_MAC_MESSAGE);
            expectRefused(type + " MAC removed", type, tamper(owner, attacker, false, false), NO_MAC_MESSAGE);

            // with the opt-in the file loads, injected certificate and all: that is what the opt-in accepts
            Properties.setThreadOverride(Properties.PKCS12_ALLOW_UNAUTHENTICATED_NO_MAC, true);
            try
            {
                KeyStore ks = load(type, tamper(owner, attacker, false, true));
                isTrue(type + ": opt-in did not load the file", ks != null && ks.isCertificateEntry("attacker-ca"));
            }
            finally
            {
                Properties.removeThreadOverride(Properties.PKCS12_ALLOW_UNAUTHENTICATED_NO_MAC);
            }
        }

        // the GCM store type writes no MacData: all its content is authenticated, so it loads...
        byte[] gcm = ownerStore(GCM_TYPE, entityKp, entity, root);
        isTrue(GCM_TYPE + ": store written with MacData", Pfx.getInstance(gcm).getMacData() == null);
        KeyStore gcmStore = load(GCM_TYPE, gcm);
        isTrue(GCM_TYPE + ": original refused", gcmStore != null && gcmStore.isKeyEntry("service")
            && gcmStore.isCertificateEntry("corp-root"));

        // ... but not with a plaintext bag added to it
        expectRefused(GCM_TYPE + " tampered", GCM_TYPE, tamper(gcm, attacker, false, true), NO_MAC_MESSAGE);
    }

    private static byte[] ownerStore(String type, KeyPair entityKp, X509Certificate entity, X509Certificate root)
        throws Exception
    {
        KeyStore ks = KeyStore.getInstance(type, "BC");
        ks.load(null, null);
        ks.setKeyEntry("service", entityKp.getPrivate(), PASSWD, new X509Certificate[]{ entity, root });
        ks.setCertificateEntry("corp-root", root);

        ByteArrayOutputStream bOut = new ByteArrayOutputStream();
        ks.store(bOut, PASSWD);
        return bOut.toByteArray();
    }

    /**
     * What someone without the password can do to a file: keep or drop its MacData, and append a plain
     * data ContentInfo holding a certBag.
     */
    private static byte[] tamper(byte[] file, X509Certificate cert, boolean keepMac, boolean addCert)
        throws Exception
    {
        Pfx pfx = Pfx.getInstance(file);
        ContentInfo[] infos = AuthenticatedSafe.getInstance(
            ASN1OctetString.getInstance(pfx.getAuthSafe().getContent()).getOctets()).getContentInfo();

        if (addCert)
        {
            SafeBag bag = new SafeBag(PKCSObjectIdentifiers.certBag,
                new CertBag(PKCSObjectIdentifiers.x509Certificate, new DEROctetString(cert.getEncoded())),
                new DERSet(new DERSequence(new ASN1Encodable[]{ PKCSObjectIdentifiers.pkcs_9_at_friendlyName,
                    new DERSet(new DERBMPString("attacker-ca")) })));

            ContentInfo[] extended = new ContentInfo[infos.length + 1];
            System.arraycopy(infos, 0, extended, 0, infos.length);
            extended[infos.length] = new ContentInfo(PKCSObjectIdentifiers.data,
                new DEROctetString(new DERSequence(bag).getEncoded(ASN1Encoding.DER)));
            infos = extended;
        }

        ContentInfo authSafe = new ContentInfo(PKCSObjectIdentifiers.data,
            new DEROctetString(new AuthenticatedSafe(infos).getEncoded(ASN1Encoding.DER)));

        return new Pfx(authSafe, keepMac ? pfx.getMacData() : null).getEncoded(ASN1Encoding.DER);
    }

    private static KeyStore load(String type, byte[] file)
        throws Exception
    {
        KeyStore ks = KeyStore.getInstance(type, "BC");
        ks.load(new ByteArrayInputStream(file), PASSWD);
        return ks;
    }

    private void expectRefused(String label, String type, byte[] file, String message)
        throws Exception
    {
        try
        {
            load(type, file);
            fail(label + ": accepted");
        }
        catch (IOException e)
        {
            isEquals(label + ": unexpected message", message, e.getMessage());
        }
    }

    public static void main(String[] args)
    {
        Security.addProvider(new BouncyCastleProvider());

        runTest(new PKCS12NoMacTest());
    }
}
