package org.bouncycastle.cert.crmf.test;

import java.io.IOException;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.util.Date;

import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.security.auth.x500.X500Principal;

import junit.framework.Test;
import junit.framework.TestCase;
import junit.framework.TestSuite;
import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.cmp.CMPObjectIdentifiers;
import org.bouncycastle.asn1.cmp.PBMParameter;
import org.bouncycastle.asn1.iana.IANAObjectIdentifiers;
import org.bouncycastle.asn1.oiw.OIWObjectIdentifiers;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.crmf.*;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.ntt.NTTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.pkcs.RSAESOAEPparams;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v1CertificateBuilder;
import org.bouncycastle.cert.crmf.CRMFException;
import org.bouncycastle.cert.crmf.CertificateRequestMessage;
import org.bouncycastle.cert.crmf.CertificateRequestMessageBuilder;
import org.bouncycastle.cert.crmf.EncryptedValueBuilder;
import org.bouncycastle.cert.crmf.EncryptedValuePadder;
import org.bouncycastle.cert.crmf.EncryptedValueParser;
import org.bouncycastle.cert.crmf.Control;
import org.bouncycastle.cert.crmf.PKIArchiveControl;
import org.bouncycastle.cert.crmf.OldCertIDControl;
import org.bouncycastle.cert.crmf.PKMACBuilder;
import org.bouncycastle.cert.crmf.PKIPublicationInfoControl;
import org.bouncycastle.cert.crmf.ProtocolEncrKeyControl;
import org.bouncycastle.cert.crmf.ValueDecryptorGenerator;
import org.bouncycastle.cert.crmf.bc.BcCRMFEncryptorBuilder;
import org.bouncycastle.cert.crmf.bc.BcEncryptedValueBuilder;
import org.bouncycastle.cert.crmf.bc.BcFixedLengthMGF1Padder;
import org.bouncycastle.cert.crmf.jcajce.JcaCertificateRequestMessage;
import org.bouncycastle.cert.crmf.jcajce.JcaCertificateRequestMessageBuilder;
import org.bouncycastle.cert.crmf.jcajce.JcaEncryptedValueBuilder;
import org.bouncycastle.cert.crmf.jcajce.JcaOldCertIDControl;
import org.bouncycastle.cert.crmf.jcajce.JcaPKIArchiveControlBuilder;
import org.bouncycastle.cert.crmf.jcajce.JcaProtocolEncrKeyControl;
import org.bouncycastle.cert.crmf.jcajce.JceAsymmetricValueDecryptorGenerator;
import org.bouncycastle.cert.crmf.jcajce.JceCRMFEncryptorBuilder;
import org.bouncycastle.cert.crmf.jcajce.JcePKMACValuesCalculator;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v1CertificateBuilder;
import org.bouncycastle.cms.CMSAlgorithm;
import org.bouncycastle.cms.CMSEnvelopedData;
import org.bouncycastle.cms.CMSEnvelopedDataGenerator;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.Recipient;
import org.bouncycastle.cms.RecipientId;
import org.bouncycastle.cms.RecipientInformation;
import org.bouncycastle.cms.RecipientInformationStore;
import org.bouncycastle.cms.jcajce.JceCMSContentEncryptorBuilder;
import org.bouncycastle.cms.jcajce.JceKeyAgreeEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKeyAgreeRecipientId;
import org.bouncycastle.cms.jcajce.JceKeyAgreeRecipientInfoGenerator;
import org.bouncycastle.cms.jcajce.JceKeyTransEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKeyTransRecipientId;
import org.bouncycastle.cms.jcajce.JceKeyTransRecipientInfoGenerator;
import org.bouncycastle.crypto.util.PrivateKeyFactory;
import org.bouncycastle.crypto.util.PublicKeyFactory;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.OutputEncryptor;
import org.bouncycastle.operator.bc.BcRSAAsymmetricKeyWrapper;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.operator.jcajce.JceAsymmetricKeyWrapper;
import org.bouncycastle.util.Arrays;

public class AllTests
    extends TestCase
{
    private static final byte[] TEST_DATA = "Hello world!".getBytes();
    private static final String BC = BouncyCastleProvider.PROVIDER_NAME;
    private static final String PASSPHRASE = "hello world";

    /*
     *
     *  INFRASTRUCTURE
     *
     */

    public AllTests(String name)
    {
        super(name);
    }

    public static void main(String args[])
    {
        junit.textui.TestRunner.run(AllTests.class);
    }

    public static Test suite()
    {
        return new TestSuite(AllTests.class);
    }

    public void setUp()
    {
        Security.addProvider(new BouncyCastleProvider());
    }

    public void tearDown()
    {

    }

    public void testPKMACIterationCountCeiling()
        throws Exception
    {
        AlgorithmIdentifier owf = new AlgorithmIdentifier(OIWObjectIdentifiers.idSHA1);
        AlgorithmIdentifier mac = new AlgorithmIdentifier(IANAObjectIdentifiers.hmacSHA1, DERNull.INSTANCE);
        byte[] salt = new byte[20];

        // A PKMACBuilder with no explicit ceiling must still reject an attacker-declared iteration
        // count (from an untrusted CMP PBMParameter) before the iterated hash runs.
        PBMParameter hostile = new PBMParameter(salt, owf, Integer.MAX_VALUE, mac);
        try
        {
            new PKMACBuilder(new JcePKMACValuesCalculator()).setParameters(hostile);
            fail("no exception on oversized iteration count");
        }
        catch (IllegalArgumentException e)
        {
            assertTrue(e.getMessage().startsWith("iteration count exceeds limit"));
        }

        // A legitimate count is still accepted.
        PBMParameter benign = new PBMParameter(salt, owf, 1000, mac);
        new PKMACBuilder(new JcePKMACValuesCalculator()).setParameters(benign);

        // A count that is not positive, or does not fit an int, must be refused too: the iterated hash's
        // do-while runs about 2^31 times for Integer.MIN_VALUE, which is not above any ceiling.
        org.bouncycastle.asn1.ASN1Integer[] badCounts = new org.bouncycastle.asn1.ASN1Integer[]{
            new org.bouncycastle.asn1.ASN1Integer(Integer.MIN_VALUE),
            new org.bouncycastle.asn1.ASN1Integer(-1),
            new org.bouncycastle.asn1.ASN1Integer(0),
            new org.bouncycastle.asn1.ASN1Integer(BigInteger.valueOf(1).shiftLeft(40)) };
        for (int i = 0; i != badCounts.length; i++)
        {
            PBMParameter bad = new PBMParameter(new org.bouncycastle.asn1.DEROctetString(salt), owf, badCounts[i], mac);
            try
            {
                new PKMACBuilder(new JcePKMACValuesCalculator()).setParameters(bad);
                fail("no exception on iteration count " + badCounts[i].getValue());
            }
            catch (IllegalArgumentException e)
            {
                assertEquals("iteration count out of range", e.getMessage());
            }

            // the path a CMP responder takes when verifying password-based MAC protection
            try
            {
                new PKMACBuilder(new JcePKMACValuesCalculator()).get(
                    new AlgorithmIdentifier(CMPObjectIdentifiers.passwordBasedMac, bad), "secret".toCharArray());
                fail("no exception from get() on iteration count " + badCounts[i].getValue());
            }
            catch (IllegalArgumentException e)
            {
                assertEquals("iteration count out of range", e.getMessage());
            }
        }
    }

    public void testBasicMessage()
        throws Exception
    {
        KeyPairGenerator kGen = KeyPairGenerator.getInstance("RSA", BC);

        kGen.initialize(512);

        KeyPair kp = kGen.generateKeyPair();

        JcaCertificateRequestMessageBuilder certReqBuild = new JcaCertificateRequestMessageBuilder(BigInteger.ONE);

        certReqBuild.setSubject(new X500Principal("CN=Test"))
                    .setPublicKey(kp.getPublic())
                    .setProofOfPossessionSigningKeySigner(new JcaContentSignerBuilder("SHA1withRSA").setProvider(BC).build(kp.getPrivate()));

        JcaCertificateRequestMessage certReqMsg = new JcaCertificateRequestMessage(certReqBuild.build()).setProvider(BC);


        POPOSigningKey popoSign = POPOSigningKey.getInstance(certReqMsg.toASN1Structure().getPop().getObject());

        Signature sig = Signature.getInstance("SHA1withRSA", "BC");

        sig.initVerify(certReqMsg.getPublicKey());

        // this is the original approach in RFC 2511 - there's a typo in RFC 4211, the standard contradicts itself
        // between 4.1. 3 and then a couple of paragraphs later.
        sig.update(certReqMsg.toASN1Structure().getCertReq().getEncoded(ASN1Encoding.DER));

        TestCase.assertTrue(sig.verify(popoSign.getSignature().getOctets()));

        TestCase.assertEquals(new X500Principal("CN=Test"), certReqMsg.getSubjectX500Principal());
        TestCase.assertEquals(kp.getPublic(), certReqMsg.getPublicKey());
    }

    public void testBasicMessageWithRegInfo()
            throws Exception
    {
        KeyPairGenerator kGen = KeyPairGenerator.getInstance("RSA", BC);

        kGen.initialize(512);

        KeyPair kp = kGen.generateKeyPair();

        AttributeTypeAndValue regInfoATaV = new AttributeTypeAndValue(
                CMPObjectIdentifiers.regInfo_utf8Pairs,
                new DERUTF8String("CertType?Server%"));
        AttributeTypeAndValue[] atavArr = new AttributeTypeAndValue[1];
        atavArr[0] = regInfoATaV;

        JcaCertificateRequestMessageBuilder certReqBuild = new JcaCertificateRequestMessageBuilder(BigInteger.ONE);

        certReqBuild.setSubject(new X500Principal("CN=Test"))
                .setPublicKey(kp.getPublic())
                .setRegInfo(atavArr)
                .setProofOfPossessionSigningKeySigner(new JcaContentSignerBuilder("SHA1withRSA").setProvider(BC).build(kp.getPrivate()));

        JcaCertificateRequestMessage certReqMsg = new JcaCertificateRequestMessage(certReqBuild.build()).setProvider(BC);


        POPOSigningKey popoSign = POPOSigningKey.getInstance(certReqMsg.toASN1Structure().getPop().getObject());

        Signature sig = Signature.getInstance("SHA1withRSA", "BC");

        sig.initVerify(certReqMsg.getPublicKey());

        // this is the original approach in RFC 2511 - there's a typo in RFC 4211, the standard contradicts itself
        // between 4.1. 3 and then a couple of paragraphs later.
        sig.update(certReqMsg.toASN1Structure().getCertReq().getEncoded(ASN1Encoding.DER));

        TestCase.assertTrue(sig.verify(popoSign.getSignature().getOctets()));

        TestCase.assertEquals(new X500Principal("CN=Test"), certReqMsg.getSubjectX500Principal());
        TestCase.assertEquals(kp.getPublic(), certReqMsg.getPublicKey());

        CertReqMsg certReqMsgASN1 = certReqMsg.toASN1Structure();
        TestCase.assertEquals(1, certReqMsgASN1.getRegInfo().length);
        TestCase.assertEquals(atavArr[0], certReqMsgASN1.getRegInfo()[0]);
    }

    public void testBasicMessageWithProtocolEncrKeyControl()
        throws Exception
    {
        KeyPairGenerator kGen = KeyPairGenerator.getInstance("RSA", BC);

        kGen.initialize(512);

        KeyPair kp = kGen.generateKeyPair();
        SubjectPublicKeyInfo publicKeyInfo = SubjectPublicKeyInfo.getInstance(kp.getPublic().getEncoded());

        JcaCertificateRequestMessageBuilder certReqBuild = new JcaCertificateRequestMessageBuilder(BigInteger.ONE);

        certReqBuild.setSubject(new X500Principal("CN=Test"))
            .setPublicKey(kp.getPublic())
            .addControl(new ProtocolEncrKeyControl(publicKeyInfo));

        CertificateRequestMessage certReqMsg = certReqBuild.build();

        checkCertReqMsgWithProtocolEncrKeyControl(certReqMsg, publicKeyInfo);
        checkCertReqMsgWithProtocolEncrKeyControl(new CertificateRequestMessage(certReqMsg.getEncoded()), publicKeyInfo);
    }

    private void checkCertReqMsgWithProtocolEncrKeyControl(CertificateRequestMessage certReqMsg,
        SubjectPublicKeyInfo publicKeyInfo)
    {
        TestCase.assertTrue(certReqMsg.hasControl(CRMFObjectIdentifiers.id_regCtrl_protocolEncrKey));

        ProtocolEncrKeyControl protocolEncrKeyControl = (ProtocolEncrKeyControl)certReqMsg.getControl(
            CRMFObjectIdentifiers.id_regCtrl_protocolEncrKey);

        TestCase.assertEquals(CRMFObjectIdentifiers.id_regCtrl_protocolEncrKey, protocolEncrKeyControl.getType());
        TestCase.assertEquals(publicKeyInfo, protocolEncrKeyControl.getValue());
    }

    public void testBasicMessageWithPublicationInfoControl()
        throws Exception
    {
        KeyPairGenerator kGen = KeyPairGenerator.getInstance("RSA", BC);

        kGen.initialize(512);

        KeyPair kp = kGen.generateKeyPair();

        SinglePubInfo pubInfo = new SinglePubInfo(SinglePubInfo.x500, new GeneralName(new X500Name("CN=Test CA")));

        JcaCertificateRequestMessageBuilder certReqBuild = new JcaCertificateRequestMessageBuilder(BigInteger.ONE);

        certReqBuild.setSubject(new X500Principal("CN=Test"))
            .setPublicKey(kp.getPublic())
            .addControl(new PKIPublicationInfoControl(new SinglePubInfo[]{pubInfo}));

        CertificateRequestMessage certReqMsg = certReqBuild.build();

        checkCertReqMsgWithPublicationInfoControl(certReqMsg, pubInfo);
        checkCertReqMsgWithPublicationInfoControl(new CertificateRequestMessage(certReqMsg.getEncoded()), pubInfo);

        // asking for no publication at all carries the action on its own
        certReqBuild = new JcaCertificateRequestMessageBuilder(BigInteger.ONE);

        certReqBuild.setSubject(new X500Principal("CN=Test"))
            .setPublicKey(kp.getPublic())
            .addControl(PKIPublicationInfoControl.dontPublish());

        certReqMsg = new CertificateRequestMessage(certReqBuild.build().getEncoded());

        PKIPublicationInfoControl control = (PKIPublicationInfoControl)certReqMsg.getControl(
            CRMFObjectIdentifiers.id_regCtrl_pkiPublicationInfo);

        TestCase.assertEquals(PKIPublicationInfo.dontPublish, control.getPublicationInfo().getAction());
        TestCase.assertNull(control.getPublicationInfo().getPubInfos());

        // and "don't care" is the pleasePublish action with no locations
        certReqBuild = new JcaCertificateRequestMessageBuilder(BigInteger.ONE);

        certReqBuild.setSubject(new X500Principal("CN=Test"))
            .setPublicKey(kp.getPublic())
            .addControl(new PKIPublicationInfoControl((SinglePubInfo[])null));

        certReqMsg = new CertificateRequestMessage(certReqBuild.build().getEncoded());

        control = (PKIPublicationInfoControl)certReqMsg.getControl(
            CRMFObjectIdentifiers.id_regCtrl_pkiPublicationInfo);

        TestCase.assertEquals(PKIPublicationInfo.pleasePublish, control.getPublicationInfo().getAction());
        TestCase.assertNull(control.getPublicationInfo().getPubInfos());
    }

    private void checkCertReqMsgWithPublicationInfoControl(CertificateRequestMessage certReqMsg, SinglePubInfo pubInfo)
    {
        TestCase.assertTrue(certReqMsg.hasControl(CRMFObjectIdentifiers.id_regCtrl_pkiPublicationInfo));

        PKIPublicationInfoControl control = (PKIPublicationInfoControl)certReqMsg.getControl(
            CRMFObjectIdentifiers.id_regCtrl_pkiPublicationInfo);

        TestCase.assertEquals(CRMFObjectIdentifiers.id_regCtrl_pkiPublicationInfo, control.getType());
        TestCase.assertEquals(PKIPublicationInfo.pleasePublish, control.getPublicationInfo().getAction());
        TestCase.assertEquals(1, control.getPublicationInfo().getPubInfos().length);
        TestCase.assertEquals(pubInfo, control.getPublicationInfo().getPubInfos()[0]);
    }

    public void testBasicMessageWithOldCertIDControl()
        throws Exception
    {
        KeyPairGenerator kGen = KeyPairGenerator.getInstance("RSA", BC);

        kGen.initialize(512);

        KeyPair kp = kGen.generateKeyPair();
        X509Certificate oldCert = makeV1Certificate(kp, "CN=Old Cert", kp, "CN=Old Cert");

        JcaCertificateRequestMessageBuilder certReqBuild = new JcaCertificateRequestMessageBuilder(BigInteger.ONE);

        certReqBuild.setSubject(new X500Principal("CN=Test"))
            .setPublicKey(kp.getPublic())
            .addControl(new JcaOldCertIDControl(oldCert));

        CertificateRequestMessage certReqMsg = certReqBuild.build();

        CertId expected = new CertId(new GeneralName(X500Name.getInstance(oldCert.getIssuerX500Principal().getEncoded())),
            oldCert.getSerialNumber());

        checkCertReqMsgWithOldCertIDControl(certReqMsg, expected);
        checkCertReqMsgWithOldCertIDControl(new CertificateRequestMessage(certReqMsg.getEncoded()), expected);

        // the three ways of naming the same certificate agree
        TestCase.assertEquals(expected, new OldCertIDControl(
            X500Name.getInstance(oldCert.getIssuerX500Principal().getEncoded()), oldCert.getSerialNumber()).getValue());
        TestCase.assertEquals(expected, new JcaOldCertIDControl(
            oldCert.getIssuerX500Principal(), oldCert.getSerialNumber()).getValue());
    }

    private void checkCertReqMsgWithOldCertIDControl(CertificateRequestMessage certReqMsg, CertId expected)
    {
        TestCase.assertTrue(certReqMsg.hasControl(CRMFObjectIdentifiers.id_regCtrl_oldCertID));

        OldCertIDControl control = (OldCertIDControl)certReqMsg.getControl(CRMFObjectIdentifiers.id_regCtrl_oldCertID);

        TestCase.assertEquals(CRMFObjectIdentifiers.id_regCtrl_oldCertID, control.getType());
        TestCase.assertEquals(expected, control.getCertId());
    }

    public void testGetControlValue()
        throws Exception
    {
        final ASN1ObjectIdentifier unknownControl = new ASN1ObjectIdentifier("1.2.3.4.5.6.7.8.9");

        KeyPairGenerator kGen = KeyPairGenerator.getInstance("RSA", BC);

        kGen.initialize(512);

        KeyPair kp = kGen.generateKeyPair();
        SubjectPublicKeyInfo publicKeyInfo = SubjectPublicKeyInfo.getInstance(kp.getPublic().getEncoded());

        JcaCertificateRequestMessageBuilder certReqBuild = new JcaCertificateRequestMessageBuilder(BigInteger.ONE);

        certReqBuild.setSubject(new X500Principal("CN=Test"))
            .setPublicKey(kp.getPublic())
            .addControl(new JcaProtocolEncrKeyControl(kp.getPublic()))
            .addControl(new Control()
            {
                public ASN1ObjectIdentifier getType()
                {
                    return unknownControl;
                }

                public ASN1Encodable getValue()
                {
                    return new DERUTF8String("a control this class has no implementation for");
                }
            });

        CertificateRequestMessage certReqMsg = new CertificateRequestMessage(certReqBuild.build().getEncoded());

        // the JCA convenience names the same key the SubjectPublicKeyInfo form does
        TestCase.assertEquals(publicKeyInfo,
            certReqMsg.getControlValue(CRMFObjectIdentifiers.id_regCtrl_protocolEncrKey));

        // a control with no Control implementation can still be read, where getControl() gives null
        TestCase.assertTrue(certReqMsg.hasControl(unknownControl));
        TestCase.assertNull(certReqMsg.getControl(unknownControl));
        TestCase.assertEquals(new DERUTF8String("a control this class has no implementation for"),
            certReqMsg.getControlValue(unknownControl));

        // an absent control reads as null either way
        TestCase.assertFalse(certReqMsg.hasControl(CRMFObjectIdentifiers.id_regCtrl_oldCertID));
        TestCase.assertNull(certReqMsg.getControlValue(CRMFObjectIdentifiers.id_regCtrl_oldCertID));
    }

    public void testBasicMessageWithArchiveControl()
        throws Exception
    {
        KeyPairGenerator kGen = KeyPairGenerator.getInstance("RSA", BC);

        kGen.initialize(512);

        KeyPair kp = kGen.generateKeyPair();
        X509Certificate cert = makeV1Certificate(kp, "CN=Test", kp, "CN=Test");

        JcaCertificateRequestMessageBuilder certReqBuild = new JcaCertificateRequestMessageBuilder(BigInteger.ONE);

        certReqBuild.setSubject(new X500Principal("CN=Test"))
                    .setPublicKey(kp.getPublic());

        certReqBuild.addControl(new JcaPKIArchiveControlBuilder(kp.getPrivate(), new X500Principal("CN=Test"))
            .addRecipientGenerator(new JceKeyTransRecipientInfoGenerator(cert).setProvider(BC))
            .build(new JceCMSContentEncryptorBuilder(new ASN1ObjectIdentifier(CMSEnvelopedDataGenerator.AES128_CBC)).setProvider(BC).build()));

        JcaCertificateRequestMessage certReqMsg = new JcaCertificateRequestMessage(certReqBuild.build()).setProvider(BC);

        TestCase.assertEquals(new X500Principal("CN=Test"), certReqMsg.getSubjectX500Principal());
        TestCase.assertEquals(kp.getPublic(), certReqMsg.getPublicKey());

        checkCertReqMsgWithArchiveControl(kp, kp.getPrivate(), cert, certReqMsg);
        checkCertReqMsgWithArchiveControl(kp, kp.getPrivate(), cert, new JcaCertificateRequestMessage(certReqMsg.getEncoded()));
    }

    public void testECBasicMessageWithArchiveControl()
        throws Exception
    {
        KeyPairGenerator kGen = KeyPairGenerator.getInstance("EC", BC);

        kGen.initialize(256);

        KeyPair clientKp = kGen.generateKeyPair();
        KeyPair serverKp = kGen.generateKeyPair();
        X509Certificate serverCert = makeV1Certificate(serverKp, "CN=Test Server", serverKp, "CN=Test Server");

        JcaCertificateRequestMessageBuilder certReqBuild = new JcaCertificateRequestMessageBuilder(BigInteger.ONE);

        certReqBuild.setSubject(new X500Principal("CN=Test"))
                    .setPublicKey(clientKp.getPublic());

        certReqBuild.addControl(new JcaPKIArchiveControlBuilder(clientKp.getPrivate(), new X500Principal("CN=Test"))
            .addRecipientGenerator(new JceKeyAgreeRecipientInfoGenerator(
                        CMSAlgorithm.ECCDH_SHA256KDF,
                        clientKp.getPrivate(), clientKp.getPublic(),
                        CMSAlgorithm.AES256_WRAP)
                        .addRecipient(serverCert)
                        .setProvider(BC))
            .build(new JceCMSContentEncryptorBuilder(new ASN1ObjectIdentifier(CMSEnvelopedDataGenerator.AES128_CBC)).setProvider(BC).build()));

        JcaCertificateRequestMessage certReqMsg = new JcaCertificateRequestMessage(certReqBuild.build()).setProvider(BC);

        TestCase.assertEquals(new X500Principal("CN=Test"), certReqMsg.getSubjectX500Principal());
        TestCase.assertEquals(clientKp.getPublic(), certReqMsg.getPublicKey());

        checkCertReqMsgWithArchiveControl(clientKp, serverKp.getPrivate(), serverCert, certReqMsg);
        checkCertReqMsgWithArchiveControl(clientKp, serverKp.getPrivate(), serverCert, new JcaCertificateRequestMessage(certReqMsg.getEncoded()));
    }

    private void checkCertReqMsgWithArchiveControl(KeyPair kp, PrivateKey recipientKey, X509Certificate cert, JcaCertificateRequestMessage certReqMsg)
        throws CRMFException, CMSException, IOException
    {
        PKIArchiveControl archiveControl = (PKIArchiveControl)certReqMsg.getControl(CRMFObjectIdentifiers.id_regCtrl_pkiArchiveOptions);

        TestCase.assertEquals(PKIArchiveControl.encryptedPrivKey, archiveControl.getArchiveType());

        TestCase.assertTrue(archiveControl.isEnvelopedData());

        CMSEnvelopedData envelopedData = archiveControl.getEnvelopedData();

        RecipientInformationStore recips = envelopedData.getRecipientInfos();

        RecipientId recipientId = new JceKeyTransRecipientId(cert);

        RecipientInformation recipientInformation = recips.get(recipientId);

        Recipient recipient;
        if (recipientInformation == null)
        {
            recipientId = new JceKeyAgreeRecipientId(cert);
            recipientInformation = recips.get(recipientId);
            recipient = new JceKeyAgreeEnvelopedRecipient(recipientKey).setProvider(BC);
            TestCase.assertEquals(CMSAlgorithm.ECCDH_SHA256KDF, recipientInformation.getKeyEncryptionAlgorithm().getAlgorithm());
        }
        else
        {
            recipient = new JceKeyTransEnvelopedRecipient(recipientKey).setProvider(BC);
            TestCase.assertEquals(PKCSObjectIdentifiers.rsaEncryption, recipientInformation.getKeyEncryptionAlgorithm().getAlgorithm());
        }

        TestCase.assertNotNull(recipientInformation);

        EncKeyWithID encKeyWithID = EncKeyWithID.getInstance(recipientInformation.getContent(recipient));

        TestCase.assertTrue(encKeyWithID.hasIdentifier());
        TestCase.assertFalse(encKeyWithID.isIdentifierUTF8String());

        TestCase.assertEquals(new GeneralName(X500Name.getInstance(new X500Principal("CN=Test").getEncoded())), encKeyWithID.getIdentifier());
        TestCase.assertTrue(Arrays.areEqual(kp.getPrivate().getEncoded(), encKeyWithID.getPrivateKey().getEncoded()));
    }

    public void testArchiveControlWithoutEnvelopedData()
        throws Exception
    {
        EncryptedValue encValue = new EncryptedValue(null, new AlgorithmIdentifier(NISTObjectIdentifiers.id_aes128_CBC),
            new DERBitString(new byte[16]), null, null, new DERBitString(new byte[32]));

        checkArchiveControlWithoutEnvelopedData(PKIArchiveControl.keyGenParameters,
            new PKIArchiveOptions(new DEROctetString(new byte[8])));
        checkArchiveControlWithoutEnvelopedData(PKIArchiveControl.archiveRemGenPrivKey,
            new PKIArchiveOptions(true));
        checkArchiveControlWithoutEnvelopedData(PKIArchiveControl.encryptedPrivKey,
            new PKIArchiveOptions(new EncryptedKey(encValue)));
    }

    private void checkArchiveControlWithoutEnvelopedData(int archiveType, PKIArchiveOptions options)
        throws Exception
    {
        checkArchiveControlWithoutEnvelopedData(archiveType, new PKIArchiveControl(options));
        checkArchiveControlWithoutEnvelopedData(archiveType,
            new PKIArchiveControl(PKIArchiveOptions.getInstance(ASN1Primitive.fromByteArray(options.getEncoded()))));
    }

    private void checkArchiveControlWithoutEnvelopedData(int archiveType, PKIArchiveControl archiveControl)
    {
        TestCase.assertEquals(archiveType, archiveControl.getArchiveType());
        TestCase.assertFalse(archiveControl.isEnvelopedData());

        try
        {
            archiveControl.getEnvelopedData();
            fail("no exception");
        }
        catch (CRMFException e)
        {
            TestCase.assertEquals("archive control does not contain enveloped data", e.getMessage());
        }
    }

    public void testProofOfPossessionWithoutSender()
        throws Exception
    {
        KeyPairGenerator kGen = KeyPairGenerator.getInstance("RSA", BC);

        kGen.initialize(512);

        KeyPair kp = kGen.generateKeyPair();
        X509Certificate cert = makeV1Certificate(kp, "CN=Test", kp, "CN=Test");

        JcaCertificateRequestMessageBuilder certReqBuild = new JcaCertificateRequestMessageBuilder(BigInteger.ONE);

        certReqBuild.setPublicKey(kp.getPublic())
                    .setAuthInfoPKMAC(new PKMACBuilder(new JcePKMACValuesCalculator()), "fred".toCharArray())
                    .setProofOfPossessionSigningKeySigner(new JcaContentSignerBuilder("SHA1withRSA").setProvider(BC).build(kp.getPrivate()));

        certReqBuild.addControl(new JcaPKIArchiveControlBuilder(kp.getPrivate(), new X500Principal("CN=test"))
            .addRecipientGenerator(new JceKeyTransRecipientInfoGenerator(cert).setProvider(BC))
            .build(new JceCMSContentEncryptorBuilder(new ASN1ObjectIdentifier(CMSEnvelopedDataGenerator.AES128_CBC)).setProvider(BC).build()));

        JcaCertificateRequestMessage certReqMsg = new JcaCertificateRequestMessage(certReqBuild.build().getEncoded()).setProvider(BC);

        // check that internal check on popo signing is working okay
        try
        {
            certReqMsg.isValidSigningKeyPOP(new JcaContentVerifierProviderBuilder().setProvider(BC).build(kp.getPublic()));
            TestCase.fail("IllegalStateException not thrown");
        }
        catch (IllegalStateException e)
        {
            // ignore
        }

        TestCase.assertTrue(certReqMsg.isValidSigningKeyPOP(new JcaContentVerifierProviderBuilder().setProvider(BC).build(kp.getPublic()), new PKMACBuilder(new JcePKMACValuesCalculator().setProvider(BC)), "fred".toCharArray()));

        TestCase.assertEquals(kp.getPublic(), certReqMsg.getPublicKey());

        certReqMsg = new JcaCertificateRequestMessage(certReqBuild.build()).setProvider(BC);

                // check that internal check on popo signing is working okay
        try
        {
            certReqMsg.isValidSigningKeyPOP(new JcaContentVerifierProviderBuilder().setProvider(BC).build(kp.getPublic()));
            TestCase.fail("IllegalStateException not thrown");
        }
        catch (IllegalStateException e)
        {
            // ignore
        }

        TestCase.assertTrue(certReqMsg.isValidSigningKeyPOP(new JcaContentVerifierProviderBuilder().setProvider(BC).build(kp.getPublic()), new PKMACBuilder(new JcePKMACValuesCalculator().setProvider(BC)), "fred".toCharArray()));

        TestCase.assertEquals(kp.getPublic(), certReqMsg.getPublicKey());
    }

    public void testHasSigningKeyPOPWithPKMACIsTotal()
        throws Exception
    {
        // hasSigningKeyProofOfPossessionWithPKMAC() is a predicate: it must answer false, not throw a
        // NullPointerException, when the POP is absent (POP is OPTIONAL) or when a signing-key POP omits
        // poposkInput (which is [0] OPTIONAL and, per RFC 4211, omitted for a direct-over-certReq POP).
        CertTemplate template = new CertTemplateBuilder().build();
        CertRequest certReq = new CertRequest(1, template, null);
        AlgorithmIdentifier sigAlg = new AlgorithmIdentifier(
            org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers.sha256WithRSAEncryption);

        // no POP present
        CertificateRequestMessage noPop = new CertificateRequestMessage(new CertReqMsg(certReq, null, null));
        assertFalse(noPop.hasSigningKeyProofOfPossessionWithPKMAC());

        // signing-key POP with no poposkInput (direct signature over certReq) => no PKMAC
        POPOSigningKey popoSign = new POPOSigningKey(
            null, sigAlg, new org.bouncycastle.asn1.DERBitString(new byte[]{1, 2, 3, 4}));
        CertificateRequestMessage signPop = new CertificateRequestMessage(
            new CertReqMsg(certReq, new ProofOfPossession(popoSign), null));
        assertFalse(signPop.hasSigningKeyProofOfPossessionWithPKMAC());
    }

    public void testEncryptedValueWithKey()
        throws Exception
    {
        KeyPairGenerator kGen = KeyPairGenerator.getInstance("RSA", BC);

        kGen.initialize(512);

        KeyPair kp = kGen.generateKeyPair();

        JcaEncryptedValueBuilder build = new JcaEncryptedValueBuilder(new JceAsymmetricKeyWrapper(kp.getPublic()).setProvider(BC), new JceCRMFEncryptorBuilder(CMSAlgorithm.AES128_CBC).setProvider(BC).build());

        EncryptedValue value = build.build(kp.getPrivate());

        ValueDecryptorGenerator decGen = new JceAsymmetricValueDecryptorGenerator(kp.getPrivate()).setProvider(BC);

        EncryptedValueParser  parser = new EncryptedValueParser(value);

        PrivateKeyInfo privInfo = parser.readPrivateKeyInfo(decGen);

        TestCase.assertEquals(privInfo.getPrivateKeyAlgorithm(), parser.getIntendedAlg());

        TestCase.assertTrue(Arrays.areEqual(privInfo.getEncoded(), kp.getPrivate().getEncoded()));
    }

    public void testBcEncryptedValueWithKey()
        throws Exception
    {
        KeyPairGenerator kGen = KeyPairGenerator.getInstance("RSA", BC);

        kGen.initialize(512);

        KeyPair kp = kGen.generateKeyPair();

        BcEncryptedValueBuilder build = new BcEncryptedValueBuilder(new BcRSAAsymmetricKeyWrapper(
            new AlgorithmIdentifier(PKCSObjectIdentifiers.rsaEncryption, DERNull.INSTANCE),
            PublicKeyFactory.createKey(SubjectPublicKeyInfo.getInstance(kp.getPublic().getEncoded()))),
            new BcCRMFEncryptorBuilder(CMSAlgorithm.AES128_CBC).build());

        EncryptedValue value = build.build(
            PrivateKeyFactory.createKey(PrivateKeyInfo.getInstance(kp.getPrivate().getEncoded())));

        ValueDecryptorGenerator decGen = new JceAsymmetricValueDecryptorGenerator(kp.getPrivate()).setProvider(BC);

        EncryptedValueParser  parser = new EncryptedValueParser(value);

        PrivateKeyInfo privInfo = parser.readPrivateKeyInfo(decGen);

        TestCase.assertEquals(privInfo.getPrivateKeyAlgorithm(), parser.getIntendedAlg());

        TestCase.assertTrue(Arrays.areEqual(privInfo.getEncoded(), kp.getPrivate().getEncoded()));
    }

    public void testProofOfPossessionWithSender()
        throws Exception
    {
        KeyPairGenerator kGen = KeyPairGenerator.getInstance("RSA", BC);

        kGen.initialize(512);

        KeyPair kp = kGen.generateKeyPair();
        X509Certificate cert = makeV1Certificate(kp, "CN=Test", kp, "CN=Test");

        JcaCertificateRequestMessageBuilder certReqBuild = new JcaCertificateRequestMessageBuilder(BigInteger.ONE);

        certReqBuild.setPublicKey(kp.getPublic())
                    .setAuthInfoSender(new X500Principal("CN=Test"))
                    .setProofOfPossessionSigningKeySigner(new JcaContentSignerBuilder("SHA1withRSA").setProvider(BC).build(kp.getPrivate()));

        certReqBuild.addControl(new JcaPKIArchiveControlBuilder(kp.getPrivate(), new X500Principal("CN=test"))
                                      .addRecipientGenerator(new JceKeyTransRecipientInfoGenerator(cert).setProvider(BC))
                                      .build(new JceCMSContentEncryptorBuilder(new ASN1ObjectIdentifier(CMSEnvelopedDataGenerator.AES128_CBC)).setProvider(BC).build()));

        JcaCertificateRequestMessage certReqMsg = new JcaCertificateRequestMessage(certReqBuild.build().getEncoded());

        // check that internal check on popo signing is working okay
        try
        {
            certReqMsg.isValidSigningKeyPOP(new JcaContentVerifierProviderBuilder().setProvider(BC).build(kp.getPublic()), new PKMACBuilder(new JcePKMACValuesCalculator().setProvider(BC)), "fred".toCharArray());

            fail("IllegalStateException not thrown");
        }
        catch (IllegalStateException e)
        {
            // ignore
        }


        assertTrue(certReqMsg.isValidSigningKeyPOP(new JcaContentVerifierProviderBuilder().setProvider(BC).build(kp.getPublic())));

        assertEquals(kp.getPublic(), certReqMsg.getPublicKey());
    }

    public void testProofOfPossessionWithTemplate()
        throws Exception
    {
        KeyPairGenerator kGen = KeyPairGenerator.getInstance("RSA", BC);

        kGen.initialize(512);

        KeyPair kp = kGen.generateKeyPair();
        X509Certificate cert = makeV1Certificate(kp, "CN=Test", kp, "CN=Test");

        JcaCertificateRequestMessageBuilder certReqBuild = new JcaCertificateRequestMessageBuilder(BigInteger.ONE);

        certReqBuild.setPublicKey(kp.getPublic())
                    .setSubject(new X500Principal("CN=Test"))
                    .setAuthInfoSender(new X500Principal("CN=Test"))
                    .setProofOfPossessionSigningKeySigner(new JcaContentSignerBuilder("SHA1withRSA").setProvider(BC).build(kp.getPrivate()));

        certReqBuild.addControl(new JcaPKIArchiveControlBuilder(kp.getPrivate(), new X500Principal("CN=test"))
                                      .addRecipientGenerator(new JceKeyTransRecipientInfoGenerator(cert).setProvider(BC))
                                      .build(new JceCMSContentEncryptorBuilder(new ASN1ObjectIdentifier(CMSEnvelopedDataGenerator.AES128_CBC)).setProvider(BC).build()));

        JcaCertificateRequestMessage certReqMsg = new JcaCertificateRequestMessage(certReqBuild.build().getEncoded());

        assertTrue(certReqMsg.isValidSigningKeyPOP(new JcaContentVerifierProviderBuilder().setProvider(BC).build(kp.getPublic())));

        assertEquals(kp.getPublic(), certReqMsg.getPublicKey());
    }

    public void testProofOfPossessionSigningKeyIncomplete()
        throws Exception
    {
        // a signing key POP the builder cannot form must be refused with a CRMFException, not a NullPointerException
        KeyPairGenerator kGen = KeyPairGenerator.getInstance("RSA", BC);

        kGen.initialize(512);

        KeyPair kp = kGen.generateKeyPair();
        ContentSigner signer = new JcaContentSignerBuilder("SHA1withRSA").setProvider(BC).build(kp.getPrivate());

        String noPublicKey = "signing key proof of possession requires a public key in the certificate template";
        String noAuthInfo = "signing key proof of possession without a subject in the certificate template requires an authInfo sender or PKMAC";

        // no public key, sender set
        checkIncompleteSigningKeyPOP(new JcaCertificateRequestMessageBuilder(BigInteger.ONE)
            .setSubject(new X500Principal("CN=Test"))
            .setAuthInfoSender(new X500Principal("CN=Test"))
            .setProofOfPossessionSigningKeySigner(signer), noPublicKey);

        // no public key, PKMAC set
        checkIncompleteSigningKeyPOP(new JcaCertificateRequestMessageBuilder(BigInteger.ONE)
            .setAuthInfoPKMAC(new PKMACBuilder(new JcePKMACValuesCalculator()), "fred".toCharArray())
            .setProofOfPossessionSigningKeySigner(signer), noPublicKey);

        // no public key, no subject, no authInfo
        checkIncompleteSigningKeyPOP(new JcaCertificateRequestMessageBuilder(BigInteger.ONE)
            .setProofOfPossessionSigningKeySigner(signer), noPublicKey);

        // public key, no subject, neither sender nor PKMAC
        checkIncompleteSigningKeyPOP(new JcaCertificateRequestMessageBuilder(BigInteger.ONE)
            .setPublicKey(kp.getPublic())
            .setProofOfPossessionSigningKeySigner(signer), noAuthInfo);
    }

    private void checkIncompleteSigningKeyPOP(CertificateRequestMessageBuilder certReqBuild, String expectedMessage)
    {
        try
        {
            certReqBuild.build();
            fail("no exception");
        }
        catch (CRMFException e)
        {
            assertEquals(expectedMessage, e.getMessage());
        }
    }

    public void testKeySizes()
        throws Exception
    {
        verifyKeySize(NISTObjectIdentifiers.id_aes128_CBC, 128);
        verifyKeySize(NISTObjectIdentifiers.id_aes192_CBC, 192);
        verifyKeySize(NISTObjectIdentifiers.id_aes256_CBC, 256);

        verifyKeySize(NTTObjectIdentifiers.id_camellia128_cbc, 128);
        verifyKeySize(NTTObjectIdentifiers.id_camellia192_cbc, 192);
        verifyKeySize(NTTObjectIdentifiers.id_camellia256_cbc, 256);

        verifyKeySize(PKCSObjectIdentifiers.des_EDE3_CBC, 192);
    }

    private void verifyKeySize(ASN1ObjectIdentifier oid, int keySize)
        throws Exception
    {
        JceCRMFEncryptorBuilder encryptorBuilder = new JceCRMFEncryptorBuilder(oid).setProvider(BC);

        OutputEncryptor outputEncryptor = encryptorBuilder.build();

        assertEquals(keySize / 8, ((byte[])(outputEncryptor.getKey().getRepresentation())).length);
    }

    public void testEncryptedValue()
        throws Exception
    {
        KeyPairGenerator kGen = KeyPairGenerator.getInstance("RSA", BC);

        kGen.initialize(512);

        KeyPair kp = kGen.generateKeyPair();
        X509Certificate cert = makeV1Certificate(kp, "CN=Test", kp, "CN=Test");

        JcaEncryptedValueBuilder build = new JcaEncryptedValueBuilder(new JceAsymmetricKeyWrapper(cert.getPublicKey()).setProvider(BC), new JceCRMFEncryptorBuilder(CMSAlgorithm.AES128_CBC).setProvider(BC).build());
        EncryptedValue value = build.build(cert);
        ValueDecryptorGenerator decGen = new JceAsymmetricValueDecryptorGenerator(kp.getPrivate()).setProvider(BC);

        // try direct
        encryptedValueParserTest(value, decGen, cert);

        // try indirect
        encryptedValueParserTest(EncryptedValue.getInstance(value.getEncoded()), decGen, cert);
    }

    public void testEncryptedValueOAEP1()
        throws Exception
    {
        KeyPairGenerator kGen = KeyPairGenerator.getInstance("RSA", BC);

        kGen.initialize(2048);

        KeyPair kp = kGen.generateKeyPair();
        X509Certificate cert = makeV1Certificate(kp, "CN=Test", kp, "CN=Test");

        AlgorithmIdentifier sha256 = new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256, DERNull.INSTANCE);

        JcaEncryptedValueBuilder build = new JcaEncryptedValueBuilder(new JceAsymmetricKeyWrapper(
            new AlgorithmIdentifier(PKCSObjectIdentifiers.id_RSAES_OAEP,
                new RSAESOAEPparams(sha256, new AlgorithmIdentifier(PKCSObjectIdentifiers.id_mgf1, sha256),
                    RSAESOAEPparams.DEFAULT_P_SOURCE_ALGORITHM)),
            cert.getPublicKey()).setProvider(BC),
            new JceCRMFEncryptorBuilder(CMSAlgorithm.AES128_CBC).setProvider(BC).build());

        EncryptedValue value = build.build(cert);
        ValueDecryptorGenerator decGen = new JceAsymmetricValueDecryptorGenerator(kp.getPrivate()).setProvider(BC);

        // try direct
        encryptedValueParserTest(value, decGen, cert);

        // try indirect
        encryptedValueParserTest(EncryptedValue.getInstance(value.getEncoded()), decGen, cert);
    }

    public void testEncryptedValueOAEP2()
        throws Exception
    {
        KeyPairGenerator kGen = KeyPairGenerator.getInstance("RSA", BC);

        kGen.initialize(2048);

        KeyPair kp = kGen.generateKeyPair();
        X509Certificate cert = makeV1Certificate(kp, "CN=Test", kp, "CN=Test");

        JcaEncryptedValueBuilder build = new JcaEncryptedValueBuilder(new JceAsymmetricKeyWrapper(
            new OAEPParameterSpec("SHA-256", "MGF1", new MGF1ParameterSpec("SHA-256"), new PSource.PSpecified(new byte[2])),
            cert.getPublicKey()).setProvider(BC),
            new JceCRMFEncryptorBuilder(CMSAlgorithm.AES128_CBC).setProvider(BC).build());

        EncryptedValue value = build.build(cert);

        assertEquals(PKCSObjectIdentifiers.id_RSAES_OAEP, value.getKeyAlg().getAlgorithm());
        assertEquals(NISTObjectIdentifiers.id_sha256, RSAESOAEPparams.getInstance(value.getKeyAlg().getParameters()).getHashAlgorithm().getAlgorithm());
        assertEquals(new DEROctetString(new byte[2]), RSAESOAEPparams.getInstance(value.getKeyAlg().getParameters()).getPSourceAlgorithm().getParameters());

        ValueDecryptorGenerator decGen = new JceAsymmetricValueDecryptorGenerator(kp.getPrivate()).setProvider(BC);

        // try direct
        encryptedValueParserTest(value, decGen, cert);

        // try indirect
        encryptedValueParserTest(EncryptedValue.getInstance(value.getEncoded()), decGen, cert);
    }

    private void encryptedValueParserTest(EncryptedValue value, ValueDecryptorGenerator decGen, X509Certificate cert)
        throws Exception
    {
        EncryptedValueParser  parser = new EncryptedValueParser(value);

        X509CertificateHolder holder = parser.readCertificateHolder(decGen);

        assertTrue(Arrays.areEqual(cert.getEncoded(), holder.getEncoded()));
    }

    public void testEncryptedValuePassphrase()
        throws Exception
    {
        char[] passphrase = PASSPHRASE.toCharArray();
        KeyPairGenerator kGen = KeyPairGenerator.getInstance("RSA", BC);

        kGen.initialize(512);

        KeyPair kp = kGen.generateKeyPair();
        X509Certificate cert = makeV1Certificate(kp, "CN=Test", kp, "CN=Test");

        EncryptedValueBuilder build = new EncryptedValueBuilder(new JceAsymmetricKeyWrapper(cert.getPublicKey()).setProvider(BC), new JceCRMFEncryptorBuilder(CMSAlgorithm.AES128_CBC).setProvider(BC).build());
        EncryptedValue value = build.build(passphrase);
        ValueDecryptorGenerator decGen = new JceAsymmetricValueDecryptorGenerator(kp.getPrivate()).setProvider(BC);

        // try direct
        encryptedValuePassphraseParserTest(value, null, decGen, cert);

        // try indirect
        encryptedValuePassphraseParserTest(EncryptedValue.getInstance(value.getEncoded()), null, decGen, cert);
    }

    public void testEncryptedValuePassphraseWithPadding()
        throws Exception
    {
        char[] passphrase = PASSPHRASE.toCharArray();
        KeyPairGenerator kGen = KeyPairGenerator.getInstance("RSA", BC);

        kGen.initialize(512);

        KeyPair kp = kGen.generateKeyPair();
        X509Certificate cert = makeV1Certificate(kp, "CN=Test", kp, "CN=Test");

        BcFixedLengthMGF1Padder mgf1Padder = new BcFixedLengthMGF1Padder(200, new SecureRandom());
        EncryptedValueBuilder build = new EncryptedValueBuilder(new JceAsymmetricKeyWrapper(cert.getPublicKey()).setProvider(BC), new JceCRMFEncryptorBuilder(CMSAlgorithm.AES128_CBC).setProvider(BC).build(), mgf1Padder);
        EncryptedValue value = build.build(passphrase);
        ValueDecryptorGenerator decGen = new JceAsymmetricValueDecryptorGenerator(kp.getPrivate()).setProvider(BC);

        // try direct
        encryptedValuePassphraseParserTest(value, mgf1Padder, decGen, cert);

        // try indirect
        encryptedValuePassphraseParserTest(EncryptedValue.getInstance(value.getEncoded()), mgf1Padder, decGen, cert);
    }

    private void encryptedValuePassphraseParserTest(EncryptedValue value, EncryptedValuePadder padder, ValueDecryptorGenerator decGen, X509Certificate cert)
        throws Exception
    {
        EncryptedValueParser  parser = new EncryptedValueParser(value, padder);

        assertTrue(Arrays.areEqual(PASSPHRASE.toCharArray(), parser.readPassphrase(decGen)));
    }

    private static X509Certificate makeV1Certificate(KeyPair subKP, String _subDN, KeyPair issKP, String _issDN)
        throws GeneralSecurityException, IOException, OperatorCreationException
    {

        PublicKey subPub  = subKP.getPublic();
        PrivateKey issPriv = issKP.getPrivate();
        PublicKey  issPub  = issKP.getPublic();

        X509v1CertificateBuilder v1CertGen = new JcaX509v1CertificateBuilder(
            new X500Name(_issDN),
            BigInteger.valueOf(System.currentTimeMillis()),
            new Date(System.currentTimeMillis()),
            new Date(System.currentTimeMillis() + (1000L * 60 * 60 * 24 * 100)),
            new X500Name(_subDN),
            subPub);

        JcaContentSignerBuilder signerBuilder = null;

        if (issPub instanceof RSAPublicKey)
        {
            signerBuilder = new JcaContentSignerBuilder("SHA1WithRSA");
        }
        else if (issPub.getAlgorithm().equals("DSA"))
        {
            signerBuilder = new JcaContentSignerBuilder("SHA1withDSA");
        }
        else if (issPub.getAlgorithm().equals("EC"))
        {
            signerBuilder = new JcaContentSignerBuilder("SHA256withECDSA");
        }
        else if (issPub.getAlgorithm().equals("ECDSA"))
        {
            signerBuilder = new JcaContentSignerBuilder("SHA1withECDSA");
        }
        else if (issPub.getAlgorithm().equals("ECGOST3410"))
        {
            signerBuilder = new JcaContentSignerBuilder("GOST3411withECGOST3410");
        }
        else
        {
            signerBuilder = new JcaContentSignerBuilder("GOST3411WithGOST3410");
        }

        signerBuilder.setProvider(BC);

        X509Certificate _cert = new JcaX509CertificateConverter().setProvider(BC).getCertificate(v1CertGen.build(signerBuilder.build(issPriv)));

        _cert.checkValidity(new Date());
        _cert.verify(issPub);

        return _cert;
    }
}