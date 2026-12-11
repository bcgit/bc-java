package org.bouncycastle.tsp.test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Date;
import java.util.HashSet;
import java.util.LinkedList;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.Random;

import junit.framework.TestCase;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.tsp.ArchiveTimeStamp;
import org.bouncycastle.asn1.tsp.ArchiveTimeStampChain;
import org.bouncycastle.asn1.tsp.ArchiveTimeStampSequence;
import org.bouncycastle.asn1.tsp.EvidenceRecord;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoGeneratorBuilder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.DigestCalculator;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.bc.BcDigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TSPException;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampRequestGenerator;
import org.bouncycastle.tsp.TimeStampResponse;
import org.bouncycastle.tsp.TimeStampResponseGenerator;
import org.bouncycastle.tsp.TimeStampToken;
import org.bouncycastle.tsp.TimeStampTokenGenerator;
import org.bouncycastle.tsp.ers.ArchiveTimeStampValidationException;
import org.bouncycastle.tsp.ers.ERSArchiveTimeStamp;
import org.bouncycastle.tsp.ers.ERSArchiveTimeStampGenerator;
import org.bouncycastle.tsp.ers.ERSByteData;
import org.bouncycastle.tsp.ers.ERSData;
import org.bouncycastle.tsp.ers.ERSDataGroup;
import org.bouncycastle.tsp.ers.ERSDirectoryDataGroup;
import org.bouncycastle.tsp.ers.ERSEvidenceRecord;
import org.bouncycastle.tsp.ers.ERSEvidenceRecordGenerator;
import org.bouncycastle.tsp.ers.ERSEvidenceRecordSelector;
import org.bouncycastle.tsp.ers.ERSEvidenceRecordStore;
import org.bouncycastle.tsp.ers.ERSException;
import org.bouncycastle.tsp.ers.ERSFileData;
import org.bouncycastle.tsp.ers.ERSInputStreamData;
import org.bouncycastle.tsp.ers.SortedHashList;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Store;
import org.bouncycastle.util.Strings;
import org.bouncycastle.util.encoders.Base64;
import org.bouncycastle.util.encoders.Hex;
import org.bouncycastle.util.io.Streams;

public class ERSTest
    extends TestCase
{
    private static final String BC = BouncyCastleProvider.PROVIDER_NAME;
    public static final byte[] H1_DATA = Strings.toByteArray("This is H1");
    public static final byte[] H2_DATA = Strings.toByteArray("This is H2");
    public static final byte[] H3A_DATA = Strings.toByteArray("This is H3A");
    public static final byte[] H3B_DATA = Strings.toByteArray("This is H3B");
    public static final byte[] H3C_DATA = Strings.toByteArray("This is H3C");
    public static final byte[] H4_DATA = Strings.toByteArray("This is H4");
    public static final byte[] H5A_DATA = Strings.toByteArray("This is H5A");
    public static final byte[] H5B_DATA = Strings.toByteArray("This is H5B");
    public static final byte[] H5C_DATA = Strings.toByteArray("This is H5C");

    public void setUp()
    {
        Security.addProvider(new BouncyCastleProvider());
    }

    /**
     * Some TSAs - DigiCert among them - name the imprint digest with an explicit NULL parameters
     * field where BC's own DigestCalculator leaves it absent. Both encodings name the same digest
     * and RFC 5754 sec. 2 requires a receiver to accept either ("Implementations MUST accept SHA2
     * AlgorithmIdentifiers with absent parameters. Implementations MUST accept SHA2
     * AlgorithmIdentifiers with NULL parameters."), but the generator compared the two
     * AlgorithmIdentifiers with equals(), which compares the encodings, and rejected the response
     * with "time stamp imprint for wrong algorithm" (github #2379).
     */
    public void testTsaWithNullDigestParameters()
        throws Exception
    {
        DigestCalculatorProvider digestCalculatorProvider = new JcaDigestCalculatorProviderBuilder().build();
        DigestCalculator digestCalculator = digestCalculatorProvider.get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256));

        assertNull("test needs a calculator with absent parameters",
            digestCalculator.getAlgorithmIdentifier().getParameters());

        ERSArchiveTimeStampGenerator ersGen = new ERSArchiveTimeStampGenerator(digestCalculator);

        ersGen.addData(new ERSByteData(H1_DATA));
        ersGen.addData(new ERSByteData(H2_DATA));

        TimeStampRequestGenerator tspReqGen = new TimeStampRequestGenerator();
        tspReqGen.setCertReq(true);

        // ask for the timestamp naming SHA-256 the way such a TSA does, with NULL parameters
        TimeStampRequest tspReq = new TimeStampRequestGenerator().generate(
            new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256, DERNull.INSTANCE),
            ersGen.generateTimeStampRequest(tspReqGen).getMessageImprintDigest());

        assertNotNull("request should carry NULL parameters",
            tspReq.getMessageImprintAlgID().getParameters());

        String signDN = "O=Bouncy Castle, C=AU";
        KeyPair signKP = TSPTestUtil.makeKeyPair();
        X509Certificate signCert = TSPTestUtil.makeCACertificate(signKP, signDN, signKP, signDN);

        String origDN = "CN=Eric H. Echidna, E=eric@bouncycastle.org, O=Bouncy Castle, C=AU";
        KeyPair origKP = TSPTestUtil.makeKeyPair();
        X509Certificate origCert = TSPTestUtil.makeCertificate(origKP, origDN, signKP, signDN);

        List certList = new ArrayList();
        certList.add(origCert);
        certList.add(signCert);

        JcaSignerInfoGeneratorBuilder infoGeneratorBuilder =
            new JcaSignerInfoGeneratorBuilder(new JcaDigestCalculatorProviderBuilder().setProvider(BC).build());

        TimeStampTokenGenerator tsTokenGen = new TimeStampTokenGenerator(
            infoGeneratorBuilder.build(new JcaContentSignerBuilder("SHA256withRSA").setProvider(BC).build(origKP.getPrivate()), origCert),
            new SHA1DigestCalculator(), new ASN1ObjectIdentifier("1.2.3"));
        tsTokenGen.addCertificates(new JcaCertStore(certList));

        TimeStampResponseGenerator tsRespGen = new TimeStampResponseGenerator(tsTokenGen, TSPAlgorithms.ALLOWED);
        TimeStampResponse tsResp = tsRespGen.generateGrantedResponse(tspReq, new BigInteger("23"), new Date());

        assertNotNull("response imprint should carry NULL parameters",
            tsResp.getTimeStampToken().getTimeStampInfo().toASN1Structure()
                .getMessageImprint().getHashAlgorithm().getParameters());

        // the generator must take it: same digest, differently spelled
        List<ERSArchiveTimeStamp> atss = ersGen.generateArchiveTimeStamps(tsResp);

        assertEquals(2, atss.size());
        ((ERSArchiveTimeStamp)atss.get(0)).validatePresent(new ERSByteData(H1_DATA), new Date());
    }

    public void testBasicBuild()
        throws Exception
    {
        ERSData h1Doc = new ERSByteData(H1_DATA);
        ERSData h2Doc = new ERSByteData(H2_DATA);
        ERSDataGroup h3Docs = new ERSDataGroup(
            new ERSData[]{new ERSByteData(H3A_DATA),
                new ERSByteData(H3B_DATA),
                new ERSByteData(H3C_DATA)});

        DigestCalculatorProvider digestCalculatorProvider = new JcaDigestCalculatorProviderBuilder().build();
        DigestCalculator digestCalculator = digestCalculatorProvider.get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256));

        ERSArchiveTimeStampGenerator ersGen = new ERSArchiveTimeStampGenerator(digestCalculator);

        ersGen.addData(h1Doc);
        ersGen.addData(h2Doc);
        ersGen.addData(h3Docs);

        TimeStampRequestGenerator tspReqGen = new TimeStampRequestGenerator();

        tspReqGen.setCertReq(true);

        TimeStampRequest tspReq = ersGen.generateTimeStampRequest(tspReqGen);

        assertTrue(Arrays.areEqual(Hex.decode("98fbf91c1aebdfec514d4a76532ec95f27ebcf4c8b6f7e2947afcbbfe7084cd4"),
            tspReq.getMessageImprintDigest()));

        String signDN = "O=Bouncy Castle, C=AU";
        KeyPair signKP = TSPTestUtil.makeKeyPair();
        X509Certificate signCert = TSPTestUtil.makeCACertificate(signKP,
            signDN, signKP, signDN);

        String origDN = "CN=Eric H. Echidna, E=eric@bouncycastle.org, O=Bouncy Castle, C=AU";
        KeyPair origKP = TSPTestUtil.makeKeyPair();
        X509Certificate origCert = TSPTestUtil.makeCertificate(origKP,
            origDN, signKP, signDN);

        List certList = new ArrayList();
        certList.add(origCert);
        certList.add(signCert);

        Store certs = new JcaCertStore(certList);

        JcaSignerInfoGeneratorBuilder infoGeneratorBuilder = new JcaSignerInfoGeneratorBuilder(new JcaDigestCalculatorProviderBuilder().setProvider(BC).build());

        TimeStampTokenGenerator tsTokenGen = new TimeStampTokenGenerator(infoGeneratorBuilder.build(new JcaContentSignerBuilder("MD5withRSA").setProvider(BC).build(origKP.getPrivate()), origCert), new SHA1DigestCalculator(), new ASN1ObjectIdentifier("1.2.3"));

        tsTokenGen.addCertificates(certs);

        TimeStampResponseGenerator tsRespGen = new TimeStampResponseGenerator(tsTokenGen, TSPAlgorithms.ALLOWED);

        TimeStampResponse tsResp;

        try
        {
            tsResp = tsRespGen.generateGrantedResponse(tspReq, new BigInteger("23"), new Date());
        }
        catch (TSPException e)
        {
            tsResp = tsRespGen.generateRejectedResponse(e);
        }

        List<ERSArchiveTimeStamp> atss = ersGen.generateArchiveTimeStamps(tsResp);

        ERSArchiveTimeStamp ats = new ERSArchiveTimeStamp(((ERSArchiveTimeStamp)atss.get(2)).getEncoded(), digestCalculatorProvider);

        ats.validatePresent(h3Docs, new Date());
        checkAbsent(ats, h2Doc);
        checkAbsent(ats, h1Doc);

        ats = new ERSArchiveTimeStamp(((ERSArchiveTimeStamp)atss.get(0)).getEncoded(), digestCalculatorProvider);

        ats.validatePresent(h1Doc, new Date());
        checkAbsent(ats, h3Docs);
        checkAbsent(ats, h2Doc);

        ats = new ERSArchiveTimeStamp(((ERSArchiveTimeStamp)atss.get(1)).getEncoded(), digestCalculatorProvider);

        ats.validatePresent(h2Doc, new Date());
        checkAbsent(ats, h3Docs);
        checkAbsent(ats, h1Doc);

        // check for individual sub-documents
        ats = (ERSArchiveTimeStamp)atss.get(2);
        List<byte[]> h3Hashes = h3Docs.getHashes(digestCalculator, null);
        for (int i = 0; i != h3Hashes.size(); i++)
        {
            ats.validatePresent(false, (byte[])h3Hashes.get(i), new Date());
        }

        X509CertificateHolder tspCert = ats.getSigningCertificate();

        ats.validate(new JcaSimpleSignerInfoVerifierBuilder().build(tspCert));

        ats = (ERSArchiveTimeStamp)atss.get(1);
        ats.validate(new JcaSimpleSignerInfoVerifierBuilder().build(tspCert));

        ats = (ERSArchiveTimeStamp)atss.get(2);
        ats.validate(new JcaSimpleSignerInfoVerifierBuilder().build(tspCert));
    }

    public void testBuildMultiGroups()
        throws Exception
    {
        ERSData h1Doc = new ERSByteData(H1_DATA);
        ERSData h2Doc = new ERSByteData(H2_DATA);
        ERSDataGroup h3Docs = new ERSDataGroup(
            new ERSData[]{new ERSByteData(H3A_DATA),
                new ERSByteData(H3B_DATA),
                new ERSByteData(H3C_DATA)});
        ERSDataGroup h5Docs = new ERSDataGroup(
            new ERSData[]{new ERSByteData(H5A_DATA),
                new ERSByteData(H5B_DATA),
                new ERSByteData(H5C_DATA)});

        DigestCalculatorProvider digestCalculatorProvider = new JcaDigestCalculatorProviderBuilder().build();
        DigestCalculator digestCalculator = digestCalculatorProvider.get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256));

        ERSArchiveTimeStampGenerator ersGen = new ERSArchiveTimeStampGenerator(digestCalculator);

        ersGen.addData(h1Doc);
        ersGen.addData(h2Doc);
        ersGen.addData(h3Docs);
        ersGen.addData(h5Docs);

        TimeStampRequestGenerator tspReqGen = new TimeStampRequestGenerator();

        tspReqGen.setCertReq(true);

        TimeStampRequest tspReq = ersGen.generateTimeStampRequest(tspReqGen);

        assertTrue(Arrays.areEqual(Hex.decode("06836dfdec4b556e05535d5696b0e4add5cee7d765bcba1f4c1613ddb9176813"),
            tspReq.getMessageImprintDigest()));

        String signDN = "O=Bouncy Castle, C=AU";
        KeyPair signKP = TSPTestUtil.makeKeyPair();
        X509Certificate signCert = TSPTestUtil.makeCACertificate(signKP,
            signDN, signKP, signDN);

        String origDN = "CN=Eric H. Echidna, E=eric@bouncycastle.org, O=Bouncy Castle, C=AU";
        KeyPair origKP = TSPTestUtil.makeKeyPair();
        X509Certificate origCert = TSPTestUtil.makeCertificate(origKP,
            origDN, signKP, signDN);

        List certList = new ArrayList();
        certList.add(origCert);
        certList.add(signCert);

        Store certs = new JcaCertStore(certList);

        JcaSignerInfoGeneratorBuilder infoGeneratorBuilder = new JcaSignerInfoGeneratorBuilder(new JcaDigestCalculatorProviderBuilder().setProvider(BC).build());

        TimeStampTokenGenerator tsTokenGen = new TimeStampTokenGenerator(infoGeneratorBuilder.build(new JcaContentSignerBuilder("MD5withRSA").setProvider(BC).build(origKP.getPrivate()), origCert), new SHA1DigestCalculator(), new ASN1ObjectIdentifier("1.2.3"));

        tsTokenGen.addCertificates(certs);

        TimeStampResponseGenerator tsRespGen = new TimeStampResponseGenerator(tsTokenGen, TSPAlgorithms.ALLOWED);

        TimeStampResponse tsResp;

        try
        {
            tsResp = tsRespGen.generateGrantedResponse(tspReq, new BigInteger("23"), new Date());
        }
        catch (TSPException e)
        {
            tsResp = tsRespGen.generateRejectedResponse(e);
        }

        List<ERSArchiveTimeStamp> atss = ersGen.generateArchiveTimeStamps(tsResp);

        assertEquals(4, atss.size());

        ERSArchiveTimeStamp ats = new ERSArchiveTimeStamp(((ERSArchiveTimeStamp)atss.get(2)).getEncoded(), digestCalculatorProvider);

        ats.validatePresent(h3Docs, new Date());
        checkAbsent(ats, h2Doc);
        checkAbsent(ats, h1Doc);
        checkAbsent(ats, h5Docs);

        ats = new ERSArchiveTimeStamp(((ERSArchiveTimeStamp)atss.get(3)).getEncoded(), digestCalculatorProvider);

        ats.validatePresent(new ERSByteData(H5A_DATA), new Date());
        ats.validatePresent(new ERSByteData(H5B_DATA), new Date());
        ats.validatePresent(h5Docs, new Date());
        checkAbsent(ats, h3Docs);
        checkAbsent(ats, h1Doc);
        checkAbsent(ats, h2Doc);

        ats = new ERSArchiveTimeStamp(((ERSArchiveTimeStamp)atss.get(0)).getEncoded(), digestCalculatorProvider);

        ats.validatePresent(h1Doc, new Date());
        checkAbsent(ats, h3Docs);
        checkAbsent(ats, h2Doc);
        checkAbsent(ats, h5Docs);

        ats = new ERSArchiveTimeStamp(((ERSArchiveTimeStamp)atss.get(1)).getEncoded(), digestCalculatorProvider);

        ats.validatePresent(h2Doc, new Date());
        checkAbsent(ats, h3Docs);
        checkAbsent(ats, h1Doc);
        checkAbsent(ats, h5Docs);

        // check for individual sub-documents
        ats = (ERSArchiveTimeStamp)atss.get(2);
        List<byte[]> h3Hashes = h3Docs.getHashes(digestCalculator, null);
        for (int i = 0; i != h3Hashes.size(); i++)
        {
            ats.validatePresent(false, (byte[])h3Hashes.get(i), new Date());
        }

        X509CertificateHolder tspCert = ats.getSigningCertificate();

        ats.validate(new JcaSimpleSignerInfoVerifierBuilder().build(tspCert));

        ats = (ERSArchiveTimeStamp)atss.get(1);
        ats.validate(new JcaSimpleSignerInfoVerifierBuilder().build(tspCert));

        ats = (ERSArchiveTimeStamp)atss.get(2);
        ats.validate(new JcaSimpleSignerInfoVerifierBuilder().build(tspCert));
    }

    public void testBuildMulti()
        throws Exception
    {
        ERSData h1Doc = new ERSByteData(H1_DATA);
        ERSData h2Doc = new ERSByteData(H2_DATA);
        ERSDataGroup h3Docs = new ERSDataGroup(
            new ERSData[]{new ERSByteData(H3A_DATA),
                new ERSByteData(H3B_DATA),
                new ERSByteData(H3C_DATA)});
        ERSData h4Doc = new ERSByteData(H4_DATA);
        ERSDataGroup h5Docs = new ERSDataGroup(
            new ERSData[]{new ERSByteData(H5A_DATA),
                new ERSByteData(H5B_DATA),
                new ERSByteData(H5C_DATA)});

        DigestCalculatorProvider digestCalculatorProvider = new JcaDigestCalculatorProviderBuilder().build();
        DigestCalculator digestCalculator = digestCalculatorProvider.get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256));

        ERSArchiveTimeStampGenerator ersGen = new ERSArchiveTimeStampGenerator(digestCalculator);

        ersGen.addData(h1Doc);
        ersGen.addData(h2Doc);
        ersGen.addData(h3Docs);
        ersGen.addData(h4Doc);
        ersGen.addData(h5Docs);

        TimeStampRequestGenerator tspReqGen = new TimeStampRequestGenerator();

        tspReqGen.setCertReq(true);

        TimeStampRequest tspReq = ersGen.generateTimeStampRequest(tspReqGen);

        assertTrue(Arrays.areEqual(Hex.decode("b7efd5e742df672584e69b36ba5592748f841cc400ef989180aa2a69e43499e8"),
            tspReq.getMessageImprintDigest()));

        String signDN = "O=Bouncy Castle, C=AU";
        KeyPair signKP = TSPTestUtil.makeKeyPair();
        X509Certificate signCert = TSPTestUtil.makeCACertificate(signKP,
            signDN, signKP, signDN);

        String origDN = "CN=Eric H. Echidna, E=eric@bouncycastle.org, O=Bouncy Castle, C=AU";
        KeyPair origKP = TSPTestUtil.makeKeyPair();
        X509Certificate origCert = TSPTestUtil.makeCertificate(origKP,
            origDN, signKP, signDN);

        List certList = new ArrayList();
        certList.add(origCert);
        certList.add(signCert);

        Store certs = new JcaCertStore(certList);

        JcaSignerInfoGeneratorBuilder infoGeneratorBuilder = new JcaSignerInfoGeneratorBuilder(new JcaDigestCalculatorProviderBuilder().setProvider(BC).build());

        TimeStampTokenGenerator tsTokenGen = new TimeStampTokenGenerator(infoGeneratorBuilder.build(new JcaContentSignerBuilder("MD5withRSA").setProvider(BC).build(origKP.getPrivate()), origCert), new SHA1DigestCalculator(), new ASN1ObjectIdentifier("1.2.3"));

        tsTokenGen.addCertificates(certs);

        TimeStampResponseGenerator tsRespGen = new TimeStampResponseGenerator(tsTokenGen, TSPAlgorithms.ALLOWED);

        TimeStampResponse tsResp;

        try
        {
            tsResp = tsRespGen.generateGrantedResponse(tspReq, new BigInteger("23"), new Date());
        }
        catch (TSPException e)
        {
            tsResp = tsRespGen.generateRejectedResponse(e);
        }

        List<ERSArchiveTimeStamp> atss = ersGen.generateArchiveTimeStamps(tsResp);

        assertEquals(5, atss.size());

        ERSArchiveTimeStamp ats = new ERSArchiveTimeStamp(((ERSArchiveTimeStamp)atss.get(2)).getEncoded(), digestCalculatorProvider);

        ats.validatePresent(h3Docs, new Date());
        checkAbsent(ats, h2Doc);
        checkAbsent(ats, h1Doc);
        checkAbsent(ats, h5Docs);

        ats = new ERSArchiveTimeStamp(((ERSArchiveTimeStamp)atss.get(3)).getEncoded(), digestCalculatorProvider);

        ats.validatePresent(h4Doc, new Date());
        checkAbsent(ats, h3Docs);
        checkAbsent(ats, h2Doc);
        checkAbsent(ats, h5Docs);

        ats = new ERSArchiveTimeStamp(((ERSArchiveTimeStamp)atss.get(4)).getEncoded(), digestCalculatorProvider);

        ats.validatePresent(new ERSByteData(H5A_DATA), new Date());
        ats.validatePresent(new ERSByteData(H5B_DATA), new Date());
        ats.validatePresent(h5Docs, new Date());
        checkAbsent(ats, h3Docs);
        checkAbsent(ats, h1Doc);
        checkAbsent(ats, h2Doc);

        ats = new ERSArchiveTimeStamp(((ERSArchiveTimeStamp)atss.get(0)).getEncoded(), digestCalculatorProvider);

        ats.validatePresent(h1Doc, new Date());
        checkAbsent(ats, h3Docs);
        checkAbsent(ats, h2Doc);
        checkAbsent(ats, h5Docs);

        // check for individual sub-documents
        ats = (ERSArchiveTimeStamp)atss.get(2);
        List<byte[]> h3Hashes = h3Docs.getHashes(digestCalculator, null);
        for (int i = 0; i != h3Hashes.size(); i++)
        {
            ats.validatePresent(false, (byte[])h3Hashes.get(i), new Date());
        }

        X509CertificateHolder tspCert = ats.getSigningCertificate();

        ats.validate(new JcaSimpleSignerInfoVerifierBuilder().build(tspCert));

        ats = (ERSArchiveTimeStamp)atss.get(1);
        ats.validate(new JcaSimpleSignerInfoVerifierBuilder().build(tspCert));

        ats = (ERSArchiveTimeStamp)atss.get(2);
        ats.validate(new JcaSimpleSignerInfoVerifierBuilder().build(tspCert));
    }

    private void checkAbsent(ERSArchiveTimeStamp ats, ERSData data)
        throws OperatorCreationException, ERSException
    {
        try
        {
            ats.validatePresent(data, new Date());
            fail();
        }
        catch (ArchiveTimeStampValidationException e)
        {
            assertEquals(e.getMessage(), "object hash not found");
        }
    }

    public void testMonteMulti()
        throws Exception
    {
        DigestCalculatorProvider digestCalculatorProvider = new JcaDigestCalculatorProviderBuilder().build();
        DigestCalculator digestCalculator = digestCalculatorProvider.get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256));

        ERSArchiveTimeStampGenerator ersGen = new ERSArchiveTimeStampGenerator(digestCalculator);

        for (int i = 0; i != 101; i++)
        {
            ersGen.addData(new ERSByteData(new byte[]{(byte)i}));
        }

        TimeStampRequestGenerator tspReqGen = new TimeStampRequestGenerator();

        tspReqGen.setCertReq(true);

        TimeStampRequest tspReq = ersGen.generateTimeStampRequest(tspReqGen);

        String signDN = "O=Bouncy Castle, C=AU";
        KeyPair signKP = TSPTestUtil.makeKeyPair();
        X509Certificate signCert = TSPTestUtil.makeCACertificate(signKP,
            signDN, signKP, signDN);

        String origDN = "CN=Eric H. Echidna, E=eric@bouncycastle.org, O=Bouncy Castle, C=AU";
        KeyPair origKP = TSPTestUtil.makeKeyPair();
        X509Certificate origCert = TSPTestUtil.makeCertificate(origKP,
            origDN, signKP, signDN);

        List certList = new ArrayList();
        certList.add(origCert);
        certList.add(signCert);

        Store certs = new JcaCertStore(certList);

        JcaSignerInfoGeneratorBuilder infoGeneratorBuilder = new JcaSignerInfoGeneratorBuilder(new JcaDigestCalculatorProviderBuilder().setProvider(BC).build());

        TimeStampTokenGenerator tsTokenGen = new TimeStampTokenGenerator(infoGeneratorBuilder.build(new JcaContentSignerBuilder("MD5withRSA").setProvider(BC).build(origKP.getPrivate()), origCert), new SHA1DigestCalculator(), new ASN1ObjectIdentifier("1.2.3"));

        tsTokenGen.addCertificates(certs);

        TimeStampResponseGenerator tsRespGen = new TimeStampResponseGenerator(tsTokenGen, TSPAlgorithms.ALLOWED);

        TimeStampResponse tsResp;

        try
        {
            tsResp = tsRespGen.generateGrantedResponse(tspReq, new BigInteger("23"), new Date());
        }
        catch (TSPException e)
        {
            tsResp = tsRespGen.generateRejectedResponse(e);
        }

        List<ERSArchiveTimeStamp> atss = ersGen.generateArchiveTimeStamps(tsResp);

        int count = 0;
        for (int j = 0; j != 101; j++)
        {
            for (int i = 0; i != atss.size(); i++)
            {
                try
                {
                    ((ERSArchiveTimeStamp)atss.get(i)).validatePresent(new ERSByteData(new byte[]{(byte)j}), new Date());
                    count++;
                    break;
                }
                catch (Exception e)
                {
                    // ignore
                }
            }
        }
        assertEquals(atss.size(), count);
    }

    private void checkAbsent(ERSEvidenceRecord ats, ERSData data)
        throws OperatorCreationException, ERSException
    {
        try
        {
            ats.validatePresent(data, new Date());
            fail();
        }
        catch (ArchiveTimeStampValidationException e)
        {
            assertEquals(e.getMessage(), "object hash not found");
        }
    }

    public void testSingleTimeStamp()
        throws Exception
    {
        ERSData h1Doc = new ERSByteData(H1_DATA);
        ERSData h2Doc = new ERSByteData(H2_DATA);

        DigestCalculator digestCalculator = new JcaDigestCalculatorProviderBuilder().build().get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256));

        ERSArchiveTimeStampGenerator ersGen = new ERSArchiveTimeStampGenerator(digestCalculator);

        ersGen.addData(h1Doc);

        TimeStampRequestGenerator tspReqGen = new TimeStampRequestGenerator();

        tspReqGen.setCertReq(true);

        TimeStampRequest tspReq = ersGen.generateTimeStampRequest(tspReqGen);

        String signDN = "O=Bouncy Castle, C=AU";
        KeyPair signKP = TSPTestUtil.makeKeyPair();
        X509Certificate signCert = TSPTestUtil.makeCACertificate(signKP,
            signDN, signKP, signDN);

        String origDN = "CN=Eric H. Echidna, E=eric@bouncycastle.org, O=Bouncy Castle, C=AU";
        KeyPair origKP = TSPTestUtil.makeKeyPair();
        X509Certificate origCert = TSPTestUtil.makeCertificate(origKP,
            origDN, signKP, signDN);


        List certList = new ArrayList();
        certList.add(origCert);
        certList.add(signCert);

        Store certs = new JcaCertStore(certList);

        JcaSignerInfoGeneratorBuilder infoGeneratorBuilder = new JcaSignerInfoGeneratorBuilder(new JcaDigestCalculatorProviderBuilder().setProvider(BC).build());

        TimeStampTokenGenerator tsTokenGen = new TimeStampTokenGenerator(infoGeneratorBuilder.build(new JcaContentSignerBuilder("MD5withRSA").setProvider(BC).build(origKP.getPrivate()), origCert), new SHA1DigestCalculator(), new ASN1ObjectIdentifier("1.2.3"));

        tsTokenGen.addCertificates(certs);

        TimeStampResponseGenerator tsRespGen = new TimeStampResponseGenerator(tsTokenGen, TSPAlgorithms.ALLOWED);

        TimeStampResponse tsResp;

        try
        {
            tsResp = tsRespGen.generateGrantedResponse(tspReq, new BigInteger("23"), new Date());
        }
        catch (TSPException e)
        {
            tsResp = tsRespGen.generateRejectedResponse(e);
        }

        ERSArchiveTimeStamp ats = ersGen.generateArchiveTimeStamp(tsResp);

        ats.validatePresent(h1Doc, new Date());

        try
        {
            ats.validatePresent(h2Doc, new Date());
            fail();
        }
        catch (ArchiveTimeStampValidationException e)
        {
            assertEquals("object hash not found in wrapped timestamp", e.getMessage());
        }
    }

    public void testBasicBuildEvidenceRecord()
        throws Exception
    {
        ERSData h1Doc = new ERSByteData(H1_DATA);
        ERSData h2Doc = new ERSByteData(H2_DATA);
        ERSDataGroup h3Docs = new ERSDataGroup(
            new ERSData[]{new ERSByteData(H3A_DATA),
                new ERSByteData(H3B_DATA),
                new ERSByteData(H3C_DATA)});

        DigestCalculatorProvider digestCalculatorProvider = new JcaDigestCalculatorProviderBuilder().build();
        DigestCalculator digestCalculator = digestCalculatorProvider.get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256));

        ERSArchiveTimeStampGenerator ersGen = new ERSArchiveTimeStampGenerator(digestCalculator);

        ersGen.addData(h1Doc);
        ersGen.addData(h2Doc);
        ersGen.addData(h3Docs);

        TimeStampRequestGenerator tspReqGen = new TimeStampRequestGenerator();

        tspReqGen.setCertReq(true);

        TimeStampRequest tspReq = ersGen.generateTimeStampRequest(tspReqGen);

        assertTrue(Arrays.areEqual(Hex.decode("98fbf91c1aebdfec514d4a76532ec95f27ebcf4c8b6f7e2947afcbbfe7084cd4"),
            tspReq.getMessageImprintDigest()));


        String signDN = "O=Bouncy Castle, C=AU";
        KeyPair signKP = TSPTestUtil.makeKeyPair();
        X509Certificate signCert = TSPTestUtil.makeCACertificate(signKP,
            signDN, signKP, signDN);

        String origDN = "CN=Eric H. Echidna, E=eric@bouncycastle.org, O=Bouncy Castle, C=AU";
        KeyPair origKP = TSPTestUtil.makeKeyPair();
        X509Certificate origCert = TSPTestUtil.makeCertificate(origKP,
            origDN, signKP, signDN);


        List certList = new ArrayList();
        certList.add(origCert);
        certList.add(signCert);

        Store certs = new JcaCertStore(certList);

        JcaSignerInfoGeneratorBuilder infoGeneratorBuilder = new JcaSignerInfoGeneratorBuilder(new JcaDigestCalculatorProviderBuilder().setProvider(BC).build());

        TimeStampTokenGenerator tsTokenGen = new TimeStampTokenGenerator(infoGeneratorBuilder.build(new JcaContentSignerBuilder("MD5withRSA").setProvider(BC).build(origKP.getPrivate()), origCert), new SHA1DigestCalculator(), new ASN1ObjectIdentifier("1.2.3"));

        tsTokenGen.addCertificates(certs);

        TimeStampResponseGenerator tsRespGen = new TimeStampResponseGenerator(tsTokenGen, TSPAlgorithms.ALLOWED);

        TimeStampResponse tsResp;

        try
        {
            tsResp = tsRespGen.generateGrantedResponse(tspReq, new BigInteger("23"), new Date());
        }
        catch (TSPException e)
        {
            tsResp = tsRespGen.generateRejectedResponse(e);
        }

        List<ERSArchiveTimeStamp> ats = ersGen.generateArchiveTimeStamps(tsResp);

        ERSEvidenceRecordGenerator evGen = new ERSEvidenceRecordGenerator(digestCalculatorProvider);

        List<ERSEvidenceRecord> evs = evGen.generate(ats);

        checkAbsent((ERSEvidenceRecord)evs.get(2), h1Doc);
        checkAbsent((ERSEvidenceRecord)evs.get(2), h2Doc);
        ((ERSEvidenceRecord)evs.get(2)).validatePresent(h3Docs, new Date());

        ((ERSEvidenceRecord)evs.get(0)).validatePresent(h1Doc, new Date());
        checkAbsent((ERSEvidenceRecord)evs.get(0), h2Doc);
        checkAbsent((ERSEvidenceRecord)evs.get(0), h3Docs);

        checkAbsent((ERSEvidenceRecord)evs.get(1), h1Doc);
        ((ERSEvidenceRecord)evs.get(1)).validatePresent(h2Doc, new Date());
        checkAbsent((ERSEvidenceRecord)evs.get(1), h3Docs);

        assertTrue(((ERSEvidenceRecord)evs.get(0)).isRelatedTo((ERSEvidenceRecord)evs.get(1)));
        assertTrue(((ERSEvidenceRecord)evs.get(0)).isRelatedTo((ERSEvidenceRecord)evs.get(2)));
        assertTrue(((ERSEvidenceRecord)evs.get(1)).isRelatedTo((ERSEvidenceRecord)evs.get(2)));

        assertTrue(Arrays.areEqual(((ERSEvidenceRecord)evs.get(0)).getPrimaryRootHash(), ((ERSEvidenceRecord)evs.get(1)).getPrimaryRootHash()));
        assertTrue(Arrays.areEqual(((ERSEvidenceRecord)evs.get(0)).getPrimaryRootHash(), ((ERSEvidenceRecord)evs.get(2)).getPrimaryRootHash()));
        assertTrue(Arrays.areEqual(((ERSEvidenceRecord)evs.get(2)).getPrimaryRootHash(), ((ERSEvidenceRecord)evs.get(1)).getPrimaryRootHash()));

        ERSEvidenceRecord ev = (ERSEvidenceRecord)evs.get(2);

        // check for individual sub-documents
        List<byte[]> h3Hashes = h3Docs.getHashes(digestCalculator, null);
        for (int i = 0; i != h3Hashes.size(); i++)
        {
            ev.validatePresent(false, (byte[])h3Hashes.get(i), new Date());
        }

        X509CertificateHolder tspCert = ev.getSigningCertificate();

        ev.validate(new JcaSimpleSignerInfoVerifierBuilder().build(tspCert));

        ERSEvidenceRecord ev2 = new ERSEvidenceRecord(ev.getEncoded(), digestCalculatorProvider);

        tspCert = ev2.getSigningCertificate();

        ev2.validate(new JcaSimpleSignerInfoVerifierBuilder().build(tspCert));

        ev2.validatePresent(h3Docs, new Date());

        ERSEvidenceRecordStore store = new ERSEvidenceRecordStore(evs);

        Collection<ERSEvidenceRecord> recs = store.getMatches(new ERSEvidenceRecordSelector(h3Docs));

        assertEquals(1, recs.size());
        ERSEvidenceRecord r1 = (ERSEvidenceRecord)recs.iterator().next();

        recs = store.getMatches(new ERSEvidenceRecordSelector(new ERSByteData(H3A_DATA)));

        assertEquals(1, recs.size());
        ERSEvidenceRecord r2 = (ERSEvidenceRecord)recs.iterator().next();

        assertTrue(r2 == r1);
    }

    private void checkPresent(ERSEvidenceRecord ev, ERSData data)
        throws ERSException
    {
        ev.validatePresent(data, new Date());
    }

    public void testTimeStampRenewal()
        throws Exception
    {
        String signDN = "O=Bouncy Castle, C=AU";
        KeyPair signKP = TSPTestUtil.makeKeyPair();
        X509Certificate signCert = TSPTestUtil.makeCACertificate(signKP,
            signDN, signKP, signDN);

        String origDN = "CN=Eric H. Echidna, E=eric@bouncycastle.org, O=Bouncy Castle, C=AU";
        KeyPair origKP = TSPTestUtil.makeKeyPair();
        X509Certificate origCert = TSPTestUtil.makeCertificate(origKP,
            origDN, signKP, signDN);

        List certList = new ArrayList();
        certList.add(origCert);
        certList.add(signCert);

        Store certs = new JcaCertStore(certList);

        ERSData h1Doc = new ERSByteData(H1_DATA);
        ERSData h2Doc = new ERSByteData(H2_DATA);
        ERSDataGroup h3Docs = new ERSDataGroup(
            new ERSData[]{new ERSByteData(H3A_DATA),
                new ERSByteData(H3B_DATA),
                new ERSByteData(H3C_DATA)});

        DigestCalculatorProvider digestCalculatorProvider = new JcaDigestCalculatorProviderBuilder().build();
        DigestCalculator digestCalculator = digestCalculatorProvider.get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256));

        ERSArchiveTimeStampGenerator ersGen = new ERSArchiveTimeStampGenerator(digestCalculator);

        ersGen.addData(h1Doc);
        ersGen.addData(h2Doc);
        ersGen.addData(h3Docs);

        TimeStampRequestGenerator tspReqGen = new TimeStampRequestGenerator();

        tspReqGen.setCertReq(true);

        TimeStampRequest tspReq = ersGen.generateTimeStampRequest(tspReqGen);

        TimeStampResponse tspResp = doTimeStamp(origKP.getPrivate(), origCert, certs, tspReq);

        List<ERSArchiveTimeStamp> ats = ersGen.generateArchiveTimeStamps(tspResp);

        // simple renewal of timestamp, same hash, same data.

        ERSEvidenceRecordGenerator evGen = new ERSEvidenceRecordGenerator(digestCalculatorProvider);

        List<ERSEvidenceRecord> evs = evGen.generate(ats);

        checkPresent((ERSEvidenceRecord)evs.get(0), h1Doc);
        checkPresent((ERSEvidenceRecord)evs.get(1), h2Doc);
        checkPresent((ERSEvidenceRecord)evs.get(2), h3Docs);

        ERSEvidenceRecord ev = (ERSEvidenceRecord)evs.get(2);

        tspReq = ev.generateTimeStampRenewalRequest(tspReqGen);

        signKP = TSPTestUtil.makeKeyPair();
        signCert = TSPTestUtil.makeCACertificate(signKP,
            signDN, signKP, signDN);

        origKP = TSPTestUtil.makeKeyPair();
        origCert = TSPTestUtil.makeCertificate(origKP,
            origDN, signKP, signDN);

        certList = new ArrayList();
        certList.add(origCert);
        certList.add(signCert);

        certs = new JcaCertStore(certList);

        tspResp = doTimeStamp(origKP.getPrivate(), origCert, certs, tspReq);

        ev = ev.renewTimeStamp(tspResp);

//        ev.validatePresent(h1Doc, new Date());
//        ev.validatePresent(h2Doc, new Date());
        ev.validatePresent(h3Docs, new Date());

        ev.validate(new JcaSimpleSignerInfoVerifierBuilder().build(origCert));

        // as the time stamp is shared between records we should be able to reuse the response
        ERSEvidenceRecord ev1 = ((ERSEvidenceRecord)evs.get(0)).renewTimeStamp(tspResp);

        ev1.validatePresent(h1Doc, new Date());
        checkAbsent(ev1, h2Doc);
        checkAbsent(ev1, h3Docs);

        ev1.validate(new JcaSimpleSignerInfoVerifierBuilder().build(origCert));

        assertEquals(2, ev.toASN1Structure().getArchiveTimeStampSequence().getArchiveTimeStampChains()[0].getArchiveTimestamps().length);
        assertEquals(2, ev1.toASN1Structure().getArchiveTimeStampSequence().getArchiveTimeStampChains()[0].getArchiveTimestamps().length);

        tspReq = ev.generateTimeStampRenewalRequest(tspReqGen);

        signKP = TSPTestUtil.makeKeyPair();
        signCert = TSPTestUtil.makeCACertificate(signKP,
            signDN, signKP, signDN);

        origKP = TSPTestUtil.makeKeyPair();
        origCert = TSPTestUtil.makeCertificate(origKP,
            origDN, signKP, signDN);

        certList = new ArrayList();
        certList.add(origCert);
        certList.add(signCert);

        certs = new JcaCertStore(certList);

        tspResp = doTimeStamp(origKP.getPrivate(), origCert, certs, tspReq);

        ev = ev.renewTimeStamp(tspResp);

        checkAbsent(ev, h1Doc);
        checkAbsent(ev, h2Doc);
        ev.validatePresent(h3Docs, new Date());

        ev.validate(new JcaSimpleSignerInfoVerifierBuilder().build(origCert));

        assertEquals(3, ev.toASN1Structure().getArchiveTimeStampSequence().getArchiveTimeStampChains()[0].getArchiveTimestamps().length);

        // check validation on loading.
        ev = new ERSEvidenceRecord(ev.getEncoded(), digestCalculatorProvider);
    }

    public void testHashRenewal()
        throws Exception
    {
        String signDN = "O=Bouncy Castle, C=AU";
        KeyPair signKP = TSPTestUtil.makeKeyPair();
        X509Certificate signCert = TSPTestUtil.makeCACertificate(signKP,
            signDN, signKP, signDN);

        String origDN = "CN=Eric H. Echidna, E=eric@bouncycastle.org, O=Bouncy Castle, C=AU";
        KeyPair origKP = TSPTestUtil.makeKeyPair();
        X509Certificate origCert = TSPTestUtil.makeCertificate(origKP,
            origDN, signKP, signDN);

        List certList = new ArrayList();
        certList.add(origCert);
        certList.add(signCert);

        Store certs = new JcaCertStore(certList);

        ERSData h1Doc = new ERSByteData(H1_DATA);
        ERSData h2Doc = new ERSByteData(H2_DATA);
        ERSDataGroup h3Docs = new ERSDataGroup(
            new ERSData[]{new ERSByteData(H3A_DATA),
                new ERSByteData(H3B_DATA),
                new ERSByteData(H3C_DATA)});

        DigestCalculatorProvider digestCalculatorProvider = new JcaDigestCalculatorProviderBuilder().build();
        DigestCalculator digestCalculator = digestCalculatorProvider.get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256));

        ERSArchiveTimeStampGenerator ersGen = new ERSArchiveTimeStampGenerator(digestCalculator);

        ersGen.addData(h1Doc);
        ersGen.addData(h2Doc);
        ersGen.addData(h3Docs);

        TimeStampRequestGenerator tspReqGen = new TimeStampRequestGenerator();

        tspReqGen.setCertReq(true);

        TimeStampRequest tspReq = ersGen.generateTimeStampRequest(tspReqGen);

        TimeStampResponse tspResp = doTimeStamp(origKP.getPrivate(), origCert, certs, tspReq);

        List<ERSArchiveTimeStamp> ats = ersGen.generateArchiveTimeStamps(tspResp);

        // simple renewal of timestamp, same hash, same data.

        ERSEvidenceRecordGenerator evGen = new ERSEvidenceRecordGenerator(digestCalculatorProvider);

        List<ERSEvidenceRecord> evs = evGen.generate(ats);

        ((ERSEvidenceRecord)evs.get(0)).validatePresent(h1Doc, new Date());
        ((ERSEvidenceRecord)evs.get(1)).validatePresent(h2Doc, new Date());
        ((ERSEvidenceRecord)evs.get(2)).validatePresent(h3Docs, new Date());

        DigestCalculator newDigCalc = digestCalculatorProvider.get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha512));

        ersGen = new ERSArchiveTimeStampGenerator(digestCalculator);

        ersGen.addData(h3Docs);

        ERSEvidenceRecord ev = (ERSEvidenceRecord)evs.get(2);
        tspReq = ev.generateHashRenewalRequest(newDigCalc, h3Docs, tspReqGen);

        signKP = TSPTestUtil.makeKeyPair();
        signCert = TSPTestUtil.makeCACertificate(signKP,
            signDN, signKP, signDN);

        origKP = TSPTestUtil.makeKeyPair();
        origCert = TSPTestUtil.makeCertificate(origKP,
            origDN, signKP, signDN);

        certList = new ArrayList();
        certList.add(origCert);
        certList.add(signCert);

        certs = new JcaCertStore(certList);

        tspResp = doTimeStamp(origKP.getPrivate(), origCert, certs, tspReq);

        ev = ev.renewHash(newDigCalc, h3Docs, tspResp);

        ev.validatePresent(h3Docs, new Date());

        ev.validate(new JcaSimpleSignerInfoVerifierBuilder().build(origCert));

        assertEquals(2, ev.toASN1Structure().getArchiveTimeStampSequence().size());

        tspReq = ev.generateTimeStampRenewalRequest(tspReqGen);

        signKP = TSPTestUtil.makeKeyPair();
        signCert = TSPTestUtil.makeCACertificate(signKP,
            signDN, signKP, signDN);

        origKP = TSPTestUtil.makeKeyPair();
        origCert = TSPTestUtil.makeCertificate(origKP,
            origDN, signKP, signDN);

        certList = new ArrayList();
        certList.add(origCert);
        certList.add(signCert);

        certs = new JcaCertStore(certList);

        tspResp = doTimeStamp(origKP.getPrivate(), origCert, certs, tspReq);

        ev = ev.renewTimeStamp(tspResp);

        ev.validatePresent(h3Docs, new Date());

        ev.validate(new JcaSimpleSignerInfoVerifierBuilder().build(origCert));

        assertEquals(2, ev.toASN1Structure().getArchiveTimeStampSequence().getArchiveTimeStampChains()[1].getArchiveTimestamps().length);

        assertTrue(Arrays.areEqual(((ERSEvidenceRecord)evs.get(0)).getPrimaryRootHash(), ev.getPrimaryRootHash()));

        try
        {
            tspReq = ev.generateHashRenewalRequest(newDigCalc, h1Doc, tspReqGen);
        }
        catch (ERSException e)
        {
            assertEquals("attempt to hash renew on invalid data", e.getMessage());
        }

        // check validation on loading.
        ev = new ERSEvidenceRecord(ev.getEncoded(), digestCalculatorProvider);
    }

    public void testTSPConversion()
        throws Exception
    {
        ERSData h1Doc = new ERSByteData(H1_DATA);
        ERSData h2Doc = new ERSByteData(H2_DATA);

        MessageDigest sha1 = MessageDigest.getInstance("SHA1");

        String signDN = "O=Bouncy Castle, C=AU";
        KeyPair signKP = TSPTestUtil.makeKeyPair();
        X509Certificate signCert = TSPTestUtil.makeCACertificate(signKP,
            signDN, signKP, signDN);

        String origDN = "CN=Eric H. Echidna, E=eric@bouncycastle.org, O=Bouncy Castle, C=AU";
        KeyPair origKP = TSPTestUtil.makeKeyPair();
        X509Certificate origCert = TSPTestUtil.makeCertificate(origKP,
            origDN, signKP, signDN);

        List certList = new ArrayList();
        certList.add(origCert);
        certList.add(signCert);

        Store certs = new JcaCertStore(certList);

        TimeStampTokenGenerator tsTokenGen = new TimeStampTokenGenerator(
            new JcaSimpleSignerInfoGeneratorBuilder().build("SHA256withRSA", origKP.getPrivate(), origCert), new SHA1DigestCalculator(), new ASN1ObjectIdentifier("1.2"));

        tsTokenGen.addCertificates(certs);

        TimeStampRequestGenerator reqGen = new TimeStampRequestGenerator();
        TimeStampRequest request = reqGen.generate(TSPAlgorithms.SHA1, sha1.digest(H1_DATA), BigInteger.valueOf(100));

        TimeStampResponseGenerator tsRespGen = new TimeStampResponseGenerator(tsTokenGen, TSPAlgorithms.ALLOWED);

        TimeStampResponse tsResp = tsRespGen.generate(request, new BigInteger("23"), new Date());

        tsResp = new TimeStampResponse(tsResp.getEncoded());

        TimeStampToken tsToken = tsResp.getTimeStampToken();

        tsToken.validate(new JcaSimpleSignerInfoVerifierBuilder().setProvider(BC).build(origCert));

        ERSArchiveTimeStamp ersAts = ERSArchiveTimeStamp.fromTimeStampToken(tsToken, new JcaDigestCalculatorProviderBuilder().build());

        ersAts.validatePresent(h1Doc, new Date());

        try
        {
            ersAts.validatePresent(h2Doc, new Date());
            fail("no exception");
        }
        catch (ArchiveTimeStampValidationException e)
        {
            assertEquals("object hash not found in wrapped timestamp", e.getMessage());
        }

    }

    private TimeStampResponse doTimeStamp(PrivateKey tspKey, X509Certificate tspCert, Store certs, TimeStampRequest tspReq)
        throws Exception
    {
        JcaSignerInfoGeneratorBuilder infoGeneratorBuilder = new JcaSignerInfoGeneratorBuilder(new JcaDigestCalculatorProviderBuilder().setProvider(BC).build());

        TimeStampTokenGenerator tsTokenGen = new TimeStampTokenGenerator(infoGeneratorBuilder.build(new JcaContentSignerBuilder("MD5withRSA").setProvider(BC).build(tspKey), tspCert), new SHA1DigestCalculator(), new ASN1ObjectIdentifier("1.2.3"));

        tsTokenGen.addCertificates(certs);

        TimeStampResponseGenerator tsRespGen = new TimeStampResponseGenerator(tsTokenGen, TSPAlgorithms.ALLOWED);

        TimeStampResponse tsResp;

        try
        {
            tsResp = tsRespGen.generateGrantedResponse(tspReq, new BigInteger("23"), new Date());
        }
        catch (TSPException e)
        {
            tsResp = tsRespGen.generateRejectedResponse(e);
        }

        return tsResp;
    }

    public void test4NodeBuild()
        throws Exception
    {
        ERSData h1Doc = new ERSByteData(H1_DATA);
        ERSData h2Doc = new ERSByteData(H2_DATA);
        ERSDataGroup h3Docs = new ERSDataGroup(
            new ERSData[]{new ERSByteData(H3A_DATA),
                new ERSByteData(H3B_DATA),
                new ERSByteData(H3C_DATA)});
        ERSData h4Doc = new ERSByteData(H4_DATA);

        DigestCalculatorProvider digestCalculatorProvider = new JcaDigestCalculatorProviderBuilder().build();
        DigestCalculator digestCalculator = digestCalculatorProvider.get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256));

        ERSArchiveTimeStampGenerator ersGen = new ERSArchiveTimeStampGenerator(digestCalculator);

        ersGen.addData(h1Doc);
        ersGen.addData(h2Doc);
        ersGen.addData(h3Docs);
        ersGen.addData(h4Doc);

        TimeStampRequestGenerator tspReqGen = new TimeStampRequestGenerator();

        tspReqGen.setCertReq(true);

        TimeStampRequest tspReq = ersGen.generateTimeStampRequest(tspReqGen);

        assertTrue(Arrays.areEqual(Hex.decode("d82fea0eaff4b12925a201dff2332965953ca38c1eef6c9e31b55bbce4ce2984"),
            tspReq.getMessageImprintDigest()));

        ersGen = new ERSArchiveTimeStampGenerator(digestCalculator);

        List<ERSData> dataList = new ArrayList<ERSData>();

        dataList.add(h1Doc);
        dataList.add(h2Doc);
        dataList.add(h3Docs);
        dataList.add(h4Doc);

        ersGen.addAllData(dataList);

        tspReqGen = new TimeStampRequestGenerator();

        tspReqGen.setCertReq(true);

        tspReq = ersGen.generateTimeStampRequest(tspReqGen);

        assertTrue(Arrays.areEqual(Hex.decode("d82fea0eaff4b12925a201dff2332965953ca38c1eef6c9e31b55bbce4ce2984"),
            tspReq.getMessageImprintDigest()));
    }

    public void testDirUtil()
        throws Exception
    {
        try
        {
            // java.nio.file.Files is JDK 1.7+; skip on older JREs.
            Class.forName("java.nio.file.Files");
        }
        catch (ClassNotFoundException e)
        {
            return;
        }

        File rootDir = Files.createTempDirectory("ers.dir").toFile();
        try
        {
            DigestCalculatorProvider digestCalculatorProvider = new JcaDigestCalculatorProviderBuilder().build();
            DigestCalculator digestCalculator = digestCalculatorProvider.get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256));

            File h1 = new File(rootDir, "h1");
            OutputStream fOut = new FileOutputStream(h1);
            fOut.write(H1_DATA);
            fOut.close();

            File h2 = new File(rootDir, "h2");
            fOut = new FileOutputStream(h2);
            fOut.write(H2_DATA);
            fOut.close();

            File h3 = new File(rootDir, "h3");
            h3.mkdir();
            fOut = new FileOutputStream(new File(h3, "a"));
            fOut.write(H3A_DATA);
            fOut.close();
            fOut = new FileOutputStream(new File(h3, "b"));
            fOut.write(H3B_DATA);
            fOut.close();
            fOut = new FileOutputStream(new File(h3, "c"));
            fOut.write(H3C_DATA);
            fOut.close();

            ERSArchiveTimeStampGenerator ersGen = new ERSArchiveTimeStampGenerator(digestCalculator);

            ersGen.addData(new ERSFileData(h1));
            ersGen.addData(new ERSFileData(h2));
            ersGen.addData(new ERSDirectoryDataGroup(h3));

            TimeStampRequestGenerator tspReqGen = new TimeStampRequestGenerator();

            tspReqGen.setCertReq(true);

            TimeStampRequest tspReq = ersGen.generateTimeStampRequest(tspReqGen);

            assertTrue(Arrays.areEqual(Hex.decode("98fbf91c1aebdfec514d4a76532ec95f27ebcf4c8b6f7e2947afcbbfe7084cd4"),
                tspReq.getMessageImprintDigest()));
        }
        finally
        {
            deleteDirectory(rootDir);
        }
    }

    public void testBSIData()
        throws Exception
    {
        ERSEvidenceRecord ers = new ERSEvidenceRecord(Streams.readAll(getClass().getResourceAsStream("BIN_ER.ers")), new JcaDigestCalculatorProviderBuilder().build());

        ers.validate(new JcaSimpleSignerInfoVerifierBuilder().build(ers.getSigningCertificate()));

        ers.validatePresent(new ERSInputStreamData(getClass().getResourceAsStream("BIN.bin")), new Date());
    }

    public void testBSIDataXML()
        throws Exception
    {
        ERSEvidenceRecord ers = new ERSEvidenceRecord(Base64.decode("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"), new JcaDigestCalculatorProviderBuilder().build());

        ers.validate(new JcaSimpleSignerInfoVerifierBuilder().build(ers.getSigningCertificate()));

        ers.validatePresent(false, Hex.decode("9CE2D7D350F9418407439F0CA11DCC12AB9F7CDB15F9ECC5ECA935482602B872"), new Date());
        ers.validatePresent(false, Hex.decode("EECC4D3352C0E965FD88795EDFD1A60C5AC09B3C1100C052EBB6AE0BD3432B26"), new Date());

        // look for data group
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(Arrays.concatenate(
            Hex.decode("9CE2D7D350F9418407439F0CA11DCC12AB9F7CDB15F9ECC5ECA935482602B872"),
            Hex.decode("EECC4D3352C0E965FD88795EDFD1A60C5AC09B3C1100C052EBB6AE0BD3432B26")));

        ers.validatePresent(true, digest, new Date());
    }

    private void deleteDirectory(File directory)
    {
        File[] files = directory.listFiles();
        if (files != null)
        {
            for (int i = 0; i != files.length; i++)
            {
                deleteDirectory(files[i]);
            }
        }
        directory.delete();
    }

    public void testSort()
        throws Exception
    {
        ERSDataGroup h3Docs = new ERSDataGroup(
            new ERSData[]{new ERSByteData(H1_DATA),
                new ERSByteData(H2_DATA)}
        );

        DigestCalculatorProvider digestCalculatorProvider = new JcaDigestCalculatorProviderBuilder().build();

        trySort(h3Docs, NISTObjectIdentifiers.id_sha256, digestCalculatorProvider);

        h3Docs = new ERSDataGroup(
            new ERSData[]{new ERSByteData(H2_DATA),
                new ERSByteData(H1_DATA)}
        );

        trySort(h3Docs, NISTObjectIdentifiers.id_sha256, digestCalculatorProvider);

        h3Docs = new ERSDataGroup(
            new ERSData[]{new ERSByteData(H1_DATA),
                new ERSByteData(H2_DATA),
                new ERSByteData(H3A_DATA),
                new ERSByteData(H3B_DATA),
                new ERSByteData(H3C_DATA),
                new ERSByteData(H4_DATA)}
        );
        trySort(h3Docs, NISTObjectIdentifiers.id_sha256, digestCalculatorProvider);
        trySort(h3Docs, NISTObjectIdentifiers.id_sha224, digestCalculatorProvider);
        trySort(h3Docs, NISTObjectIdentifiers.id_sha384, digestCalculatorProvider);
    }

    private void trySort(ERSDataGroup h3Docs, ASN1ObjectIdentifier sha, DigestCalculatorProvider digestCalculatorProvider)
        throws OperatorCreationException
    {
        List<byte[]> hashes = h3Docs.getHashes(digestCalculatorProvider.get(
            new AlgorithmIdentifier(sha)), null);
        for (int i = 0; i != hashes.size() - 1; i++)
        {
            assertTrue(compare((byte[])hashes.get(i), (byte[])hashes.get(i + 1)) < 0);
        }
    }

    private int compare(byte[] a, byte[] b)
    {
        return new BigInteger(1, a).compareTo(new BigInteger(1, b));
    }

    /**
     * SortedHashList used to find each hash's insertion point by walking a LinkedList with
     * get(index). The order it produced is the one recorded in every existing evidence record,
     * so it is reproduced here from the original algorithm and compared against the list's
     * output, over pseudo-random input including duplicates and arrays of differing lengths.
     */
    public void testSortedHashListOrder()
    {
        Random random = new Random(0x5eed);
        List<byte[]> input = new ArrayList<byte[]>();

        for (int i = 0; i != 1000; i++)
        {
            byte[] value = new byte[random.nextInt(33)];
            random.nextBytes(value);
            input.add(value);
        }
        // duplicates, and values sharing a prefix with a longer one
        for (int i = 0; i != 100; i++)
        {
            input.add((byte[])input.get(i));
            input.add(Arrays.copyOfRange((byte[])input.get(i + 100), 0, ((byte[])input.get(i + 100)).length / 2));
        }

        SortedHashList list = new SortedHashList();
        for (int i = 0; i != input.size(); i++)
        {
            list.add((byte[])input.get(i));
        }

        List<byte[]> expected = insertionSorted(input);
        List<byte[]> actual = list.toList();

        assertEquals(input.size(), list.size());
        assertEquals(expected.size(), actual.size());
        for (int i = 0; i != expected.size(); i++)
        {
            assertTrue("differs at " + i, Arrays.areEqual((byte[])expected.get(i), (byte[])actual.get(i)));
        }
        assertTrue(Arrays.areEqual((byte[])expected.get(0), list.getFirst()));
    }

    /**
     * The order SortedHashList produced before sorting was deferred to the accessors.
     */
    private List<byte[]> insertionSorted(List<byte[]> hashes)
    {
        LinkedList<byte[]> baseList = new LinkedList<byte[]>();

        for (int h = 0; h != hashes.size(); h++)
        {
            byte[] hash = (byte[])hashes.get(h);

            if (baseList.size() == 0)
            {
                baseList.addFirst(hash);
            }
            else if (compareUnsigned(hash, (byte[])baseList.get(0)) < 0)
            {
                baseList.addFirst(hash);
            }
            else
            {
                int index = 1;
                while (index < baseList.size() && compareUnsigned((byte[])baseList.get(index), hash) <= 0)
                {
                    index++;
                }

                if (index == baseList.size())
                {
                    baseList.add(hash);
                }
                else
                {
                    baseList.add(index, hash);
                }
            }
        }

        return baseList;
    }

    private int compareUnsigned(byte[] left, byte[] right)
    {
        for (int i = 0; i < left.length && i < right.length; i++)
        {
            int a = (left[i] & 0xff);
            int b = (right[i] & 0xff);

            if (a != b)
            {
                return a - b;
            }
        }
        return left.length - right.length;
    }

    /**
     * toList() sorts a copy, so the list handed back belongs to the caller and the accessors can
     * be interleaved with add() in any order. getFirst() answers without sorting at all.
     */
    public void testSortedHashListAccessors()
    {
        SortedHashList list = new SortedHashList();

        assertEquals(0, list.size());
        assertTrue(list.toList().isEmpty());

        try
        {
            list.getFirst();
            fail("no exception on empty list");
        }
        catch (NoSuchElementException e)
        {
            // expected - as LinkedList.getFirst() did
        }

        byte[] three = Hex.decode("03");
        byte[] oneA = Hex.decode("01");
        byte[] two = Hex.decode("02");
        byte[] oneB = Hex.decode("01");

        byte[][] values = new byte[][]{three, oneA, two, oneB};
        for (int i = 0; i != values.length; i++)
        {
            list.add(values[i]);
        }

        List<byte[]> first = list.toList();

        assertEquals(4, first.size());
        // equal hashes come back in the order they were added in
        assertTrue(oneA == first.get(0));
        assertTrue(oneB == first.get(1));
        assertTrue(two == first.get(2));
        assertTrue(three == first.get(3));
        assertTrue(oneA == list.getFirst());

        // the caller owns the list returned, and the one before it
        first.clear();

        List<byte[]> second = list.toList();

        assertEquals(4, list.size());
        assertEquals(4, second.size());
        assertTrue(oneA == second.get(0));

        byte[] zero = Hex.decode("00");

        list.add(zero);

        assertEquals(5, list.size());
        assertTrue(zero == list.getFirst());
        assertTrue(zero == list.toList().get(0));
    }

    /**
     * A reduced hash tree over a large number of data objects, reaching both sorted lists -
     * SortedIndexedHashList from ERSArchiveTimeStampGenerator.getPartialHashtrees(), and
     * SortedHashList from BinaryTreeRootCalculator.computeRootHash(). Finding each insertion
     * point by walking a LinkedList made this cubic in the number of data objects; the root is
     * also checked to be independent of the order the objects were added in, which is what the
     * sorting is there for.
     */
    public void testLargeDataObjectSet()
        throws Exception
    {
        DigestCalculatorProvider digestCalculatorProvider = new JcaDigestCalculatorProviderBuilder().build();

        List<ERSData> dataObjects = new ArrayList<ERSData>();
        for (int i = 0; i != 2000; i++)
        {
            dataObjects.add(new ERSByteData(Strings.toByteArray("document " + i)));
        }

        byte[] ascending = rootOf(dataObjects, digestCalculatorProvider);

        List<ERSData> reversed = new ArrayList<ERSData>(dataObjects);
        Collections.reverse(reversed);

        assertTrue(Arrays.areEqual(ascending, rootOf(reversed, digestCalculatorProvider)));
    }

    private byte[] rootOf(List<ERSData> dataObjects, DigestCalculatorProvider digestCalculatorProvider)
        throws Exception
    {
        ERSArchiveTimeStampGenerator ersGen = new ERSArchiveTimeStampGenerator(
            digestCalculatorProvider.get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256)));

        for (int i = 0; i != dataObjects.size(); i++)
        {
            ersGen.addData((ERSData)dataObjects.get(i));
        }

        TimeStampRequestGenerator tspReqGen = new TimeStampRequestGenerator();

        tspReqGen.setCertReq(true);

        return ersGen.generateTimeStampRequest(tspReqGen).getMessageImprintDigest();
    }

    /**
     * The leaves are built once and kept, so adding data after a request has been generated has
     * to discard them - the generator is otherwise still describing the data it was asked about
     * the first time.
     */
    public void testDataAddedAfterRequest()
        throws Exception
    {
        DigestCalculatorProvider digestCalculatorProvider = new JcaDigestCalculatorProviderBuilder().build();

        ERSData doc1 = new ERSByteData(Strings.toByteArray("document 1"));
        ERSData doc2 = new ERSByteData(Strings.toByteArray("document 2"));
        ERSData doc3 = new ERSByteData(Strings.toByteArray("document 3"));

        List<ERSData> two = new ArrayList<ERSData>();
        two.add(doc1);
        two.add(doc2);

        List<ERSData> three = new ArrayList<ERSData>(two);
        three.add(doc3);

        ERSArchiveTimeStampGenerator ersGen = new ERSArchiveTimeStampGenerator(
            digestCalculatorProvider.get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256)));

        ersGen.addData(doc1);
        ersGen.addData(doc2);

        TimeStampRequestGenerator tspReqGen = new TimeStampRequestGenerator();

        tspReqGen.setCertReq(true);

        byte[] twoRoot = ersGen.generateTimeStampRequest(tspReqGen).getMessageImprintDigest();

        assertTrue(Arrays.areEqual(rootOf(two, digestCalculatorProvider), twoRoot));

        // a repeat request over unchanged data gives the same root
        assertTrue(Arrays.areEqual(twoRoot, ersGen.generateTimeStampRequest(tspReqGen).getMessageImprintDigest()));

        ersGen.addData(doc3);

        byte[] threeRoot = ersGen.generateTimeStampRequest(tspReqGen).getMessageImprintDigest();

        assertFalse(Arrays.areEqual(twoRoot, threeRoot));
        assertTrue(Arrays.areEqual(rootOf(three, digestCalculatorProvider), threeRoot));

        // and the same by way of addAllData()
        ERSArchiveTimeStampGenerator allGen = new ERSArchiveTimeStampGenerator(
            digestCalculatorProvider.get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256)));

        allGen.addData(doc1);

        assertTrue(Arrays.areEqual(rootOf(Collections.singletonList(doc1), digestCalculatorProvider),
            allGen.generateTimeStampRequest(tspReqGen).getMessageImprintDigest()));

        List<ERSData> rest = new ArrayList<ERSData>();
        rest.add(doc2);
        rest.add(doc3);

        allGen.addAllData(rest);

        assertTrue(Arrays.areEqual(threeRoot, allGen.generateTimeStampRequest(tspReqGen).getMessageImprintDigest()));
    }

    /**
     * A data group's hash is the digest of its members' hashes in ascending order, and it comes
     * from the cache ERSCachingData provides, as every other ERSData's does.
     */
    public void testDataGroupHash()
        throws Exception
    {
        DigestCalculatorProvider digestCalculatorProvider = new JcaDigestCalculatorProviderBuilder().build();
        DigestCalculator digestCalculator = digestCalculatorProvider.get(
            new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256));

        ERSData doc1 = new ERSByteData(Strings.toByteArray("document 1"));
        ERSData doc2 = new ERSByteData(Strings.toByteArray("document 2"));
        ERSData doc3 = new ERSByteData(Strings.toByteArray("document 3"));

        ERSDataGroup group = new ERSDataGroup(new ERSData[]{doc1, doc2, doc3});

        List<byte[]> hashes = group.getHashes(digestCalculator, null);

        assertEquals(3, hashes.size());

        MessageDigest digest = MessageDigest.getInstance("SHA-256", "BC");

        for (int i = 0; i != hashes.size(); i++)
        {
            digest.update((byte[])hashes.get(i));
        }

        assertTrue(Arrays.areEqual(digest.digest(), group.getHash(digestCalculator, null)));

        // the group hash is cached, so the same value comes back rather than being recomputed
        assertTrue(group.getHash(digestCalculator, null) == group.getHash(digestCalculator, null));

        // a group of one is the hash of its member
        ERSDataGroup single = new ERSDataGroup(doc1);

        assertTrue(Arrays.areEqual(doc1.getHash(digestCalculator, null), single.getHash(digestCalculator, null)));
    }

    public void testReducedHashTrees()
        throws Exception
    {
        /*checkReducedHashTree(
                // data objects
                new byte[]{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09},
                // reduced hash tree
                new byte[][][]{
                        // 0x01
                        new byte[][]{
                                Hex.decode("01000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                                Hex.decode("02000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                                Hex.decode("03040000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                                Hex.decode("05060708000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                                Hex.decode("09000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                        },
                        // 0x02
                        new byte[][]{
                                Hex.decode("02000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                                Hex.decode("01000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                                Hex.decode("03040000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                                Hex.decode("05060708000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                                Hex.decode("09000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                        },
                        // 0x03
                        new byte[][]{
                                Hex.decode("03000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                                Hex.decode("04000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                                Hex.decode("01020000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                                Hex.decode("05060708000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                                Hex.decode("09000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                        },
                        // 0x04
                        new byte[][]{
                                Hex.decode("04000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                                Hex.decode("03000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                                Hex.decode("01020000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                                Hex.decode("05060708000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                                Hex.decode("09000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                        },
                        // 0x05
                        new byte[][]{
                                Hex.decode("05000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                                Hex.decode("06000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                                Hex.decode("07080000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                                Hex.decode("01020304000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                                Hex.decode("09000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                        },
                        // 0x06
                        new byte[][]{
                                Hex.decode("06000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                                Hex.decode("05000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                                Hex.decode("07080000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                                Hex.decode("01020304000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                                Hex.decode("09000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                        },
                        // 0x07
                        new byte[][]{
                                Hex.decode("07000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                                Hex.decode("08000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                                Hex.decode("05060000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                                Hex.decode("01020304000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                                Hex.decode("09000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                        },
                        // 0x08
                        new byte[][]{
                                Hex.decode("08000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                                Hex.decode("07000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                                Hex.decode("05060000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                                Hex.decode("01020304000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                                Hex.decode("09000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                        },
                        // 0x09
                        new byte[][]{
                                Hex.decode("09000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                                Hex.decode("01020304050607080000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                        },
                }
        );*/

        checkReducedHashTree(
            // data objects
            new byte[]{0x05, 0x07, 0x03, 0x04, 0x01, 0x06, 0x02, 0x09, 0x08},
            // reduced hash tree
            new byte[][][]{
                // 0x05
                new byte[][]{
                    Hex.decode("05000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                    Hex.decode("06000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                    Hex.decode("07080000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                    Hex.decode("01020304000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                    Hex.decode("09000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                },
                // 0x07
                new byte[][]{
                    Hex.decode("07000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                    Hex.decode("08000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                    Hex.decode("05060000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                    Hex.decode("01020304000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                    Hex.decode("09000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                },
                // 0x03
                new byte[][]{
                    Hex.decode("03000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                    Hex.decode("04000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                    Hex.decode("01020000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                    Hex.decode("05060708000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                    Hex.decode("09000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                },
                // 0x04
                new byte[][]{
                    Hex.decode("04000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                    Hex.decode("03000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                    Hex.decode("01020000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                    Hex.decode("05060708000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                    Hex.decode("09000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                },
                // 0x01
                new byte[][]{
                    Hex.decode("01000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                    Hex.decode("02000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                    Hex.decode("03040000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                    Hex.decode("05060708000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                    Hex.decode("09000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                },
                // 0x06
                new byte[][]{
                    Hex.decode("06000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                    Hex.decode("05000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                    Hex.decode("07080000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                    Hex.decode("01020304000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                    Hex.decode("09000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                },
                // 0x02
                new byte[][]{
                    Hex.decode("02000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                    Hex.decode("01000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                    Hex.decode("03040000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                    Hex.decode("05060708000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                    Hex.decode("09000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                },
                // 0x09
                new byte[][]{
                    Hex.decode("09000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                    Hex.decode("01020304050607080000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                },
                // 0x08
                new byte[][]{
                    Hex.decode("08000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                    Hex.decode("07000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                    Hex.decode("05060000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                    Hex.decode("01020304000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                    Hex.decode("09000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
                },
            }
        );

    }

    private void checkReducedHashTree(byte[] dataObjects, byte[][][] reducedHashTree)
        throws Exception
    {
        // warning: length of dataObjects has to be <= 64

        assertEquals(dataObjects.length, reducedHashTree.length);

        final DigestCalculator identityDigestCalculator = new DigestCalculator()
        {
            // fake SHA512 OID
            private final ASN1ObjectIdentifier algorithm = NISTObjectIdentifiers.id_sha512;
            private final ByteArrayOutputStream bOut = new ByteArrayOutputStream();

            public AlgorithmIdentifier getAlgorithmIdentifier()
            {
                return new AlgorithmIdentifier(algorithm);
            }

            public OutputStream getOutputStream()
            {
                return bOut;
            }
            
            public byte[] getDigest()
            {
                final byte[] bytes = bOut.toByteArray();
                bOut.reset();
                // fake of SHA512
                return Arrays.copyOf(trimBytes(bytes), 64);
            }

            private byte[] trimBytes(byte[] bytes)
            {
                ByteArrayOutputStream bOut = new ByteArrayOutputStream(bytes.length);
                for (int i = 0; i != bytes.length; i++)
                {
                    if (bytes[i] == '\0')
                    {
                        continue;
                    }
                    bOut.write(bytes[i]);
                }
                return bOut.toByteArray();
            }
        };

        final ERSArchiveTimeStampGenerator ersArchiveTimeStampGenerator = new ERSArchiveTimeStampGenerator(identityDigestCalculator);

        for (int i = 0; i < dataObjects.length; i++)
        {
            ersArchiveTimeStampGenerator.addData(new ERSByteData(BigInteger.valueOf(dataObjects[i]).toByteArray()));
        }

        final TimeStampRequestGenerator timeStampRequestGenerator = new TimeStampRequestGenerator();
        timeStampRequestGenerator.setCertReq(true);

        final TimeStampRequest timeStampRequest = ersArchiveTimeStampGenerator.generateTimeStampRequest(timeStampRequestGenerator);


        //assertTrue(Arrays.areEqual(Hex.decode("b7efd5e742df672584e69b36ba5592748f841cc400ef989180aa2a69e43499e8"),
        //       tspReq.getMessageImprintDigest()));

        final String signDN = "O=Bouncy Castle, C=AU";
        final KeyPair signKP = TSPTestUtil.makeKeyPair();
        final X509Certificate signCert = TSPTestUtil.makeCACertificate(signKP, signDN, signKP, signDN);

        final String origDN = "CN=Eric H. Echidna, E=eric@bouncycastle.org, O=Bouncy Castle, C=AU";
        final KeyPair origKP = TSPTestUtil.makeKeyPair();
        final X509Certificate origCert = TSPTestUtil.makeCertificate(origKP, origDN, signKP, signDN);

        final List<X509Certificate> certList = new ArrayList<X509Certificate>();
        certList.add(origCert);
        certList.add(signCert);

        final JcaCertStore certs = new JcaCertStore(certList);

        final JcaSignerInfoGeneratorBuilder infoGeneratorBuilder = new JcaSignerInfoGeneratorBuilder(new JcaDigestCalculatorProviderBuilder().setProvider(BC).build());

        final TimeStampTokenGenerator tsTokenGen = new TimeStampTokenGenerator(infoGeneratorBuilder.build(new JcaContentSignerBuilder("MD5withRSA").setProvider(BC).build(origKP.getPrivate()), origCert), new SHA1DigestCalculator(), new ASN1ObjectIdentifier("1.2.3"));

        tsTokenGen.addCertificates(certs);

        final TimeStampResponseGenerator timeStampResponseGenerator = new TimeStampResponseGenerator(tsTokenGen, new HashSet<ASN1ObjectIdentifier>(Collections.singleton(identityDigestCalculator.getAlgorithmIdentifier().getAlgorithm()))  /*TSPAlgorithms.ALLOWED*/);

        TimeStampResponse tsResp;

        try
        {
            tsResp = timeStampResponseGenerator.generateGrantedResponse(timeStampRequest, new BigInteger("23"), new Date());
        }
        catch (final TSPException e)
        {
            tsResp = timeStampResponseGenerator.generateRejectedResponse(e);
        }

        final List<ERSArchiveTimeStamp> ersArchiveTimeStamps = ersArchiveTimeStampGenerator.generateArchiveTimeStamps(tsResp);
        assertEquals(dataObjects.length, ersArchiveTimeStamps.size());


        final DigestCalculatorProvider digestCalculatorProvider = new DigestCalculatorProvider()
        {
            public DigestCalculator get(AlgorithmIdentifier digestAlgorithmIdentifier)
                throws OperatorCreationException
            {
                return identityDigestCalculator;
            }
        };

        final ERSEvidenceRecordGenerator ersEvidenceRecordGenerator = new ERSEvidenceRecordGenerator(digestCalculatorProvider);

        final List<ERSEvidenceRecord> ersEvidenceRecords = ersEvidenceRecordGenerator.generate(ersArchiveTimeStamps);
        assertEquals(dataObjects.length, ersEvidenceRecords.size());

        final ERSEvidenceRecordStore ersEvidenceRecordStore = new ERSEvidenceRecordStore(ersEvidenceRecords);

        for (int i = 0; i < dataObjects.length; i++)
        {

            final Collection<ERSEvidenceRecord> ersEvidenceRecordMatches = ersEvidenceRecordStore.getMatches(
                new ERSEvidenceRecordSelector(new ERSByteData(new byte[]{dataObjects[i]}), new Date()));
            assertEquals(1, ersEvidenceRecordMatches.size());

            final ERSEvidenceRecord ersEvidenceRecord = (ERSEvidenceRecord)ersEvidenceRecordMatches.iterator().next();
            final org.bouncycastle.asn1.tsp.PartialHashtree[] ht = ersEvidenceRecord.toASN1Structure().getArchiveTimeStampSequence().getArchiveTimeStampChains()[0].getArchiveTimestamps()[0].getReducedHashTree();

//            System.out.println(
//                    "// 0x"+ Hex.toHexString(BigInteger.valueOf(dataObjects[i]).toByteArray())+"\n" +
//                    "new byte[][]{");
//            for (int j = 0; j < ht.length; j++) {
//                System.out.println("Hex.decode(\"" + Hex.toHexString(ht[j].getValues()[0]) + "\"),");
//            }
//            System.out.println("},");

            for (int j = 0; j < reducedHashTree[i].length; j++)
            {
                assertTrue(Arrays.areEqual(reducedHashTree[i][j], ht[j].getValues()[0]));
            }

        }

    }

    public void testCompareStreamAndByteData () throws TSPException, ERSException, OperatorCreationException, IOException,
        NoSuchAlgorithmException
    {
        // ER for the String "foo" using SHA-256 and a dummy cert/key.
        String evidenceRecordBase64 = "MIIDCgIBATANMAsGCWCGSAFlAwQCATCCAvQwggLwMIIC7DCCAugGCSqGSI"
            + "b3DQEHAqCCAtkwggLVAgEDMQ0wCwYJYIZIAWUDBAIDMG0GCyqGSIb3DQEJEAEEoF4EXDBaAgEBBgYEA"
            + "I9nAQEwLzALBglghkgBZQMEAgEEICwmtGto/8aP+ZtFPB0wQTQTQi1wZIO/oPmKXohiZueuAgEBGA8y"
            + "MDI0MTAwMjIzMDAzNloCCFO56J9TFmGGMYICUDCCAkwCAQEwBTAAAgEAMAsGCWCGSAFlAwQCA6CCAR4"
            + "wGgYJKoZIhvcNAQkDMQ0GCyqGSIb3DQEJEAEEMBwGCSqGSIb3DQEJBTEPFw0yNDEwMDIyMzAwMzZaMC"
            + "sGCSqGSIb3DQEJNDEeMBwwCwYJYIZIAWUDBAIDoQ0GCSqGSIb3DQEBDQUAME8GCSqGSIb3DQEJBDFCB"
            + "EDPPkk9PN5EGrAvZyjv9wJR77tQCIwoA3xWwqESBGICShZxNjt6YU3LZor99ARJ4As+yiIjW/hTg5v3"
            + "vqbTrfSIMGQGCyqGSIb3DQEJEAIvMVUwUzBRME8wCwYJYIZIAWUDBAIDBEAPvi2mNblzqqI91nWRM9s"
            + "ocS7TJfpyQsx4ZcBVeGK1XjCW6BQ5KmrPFCc+IefB5FB/ZQsPwdyYv6umJzCYK0SzMA0GCSqGSIb3DQ"
            + "EBDQUABIIBALWgWcjxzY5QEOlK92GNf9kjBflbO65dYkAKxrrgcwQ6Dz+ablUwsG01ILDUUnSL9wTQC"
            + "OkYKb1oEFNrd9lbHWBOqlu5/lMjhZcWnYzbK3rzQRuoPwXYD/GWgiO0wLmF3FQ9xaum1Oui+Y075OS4"
            + "7fXfLlSe2wMPlnoDb/IFAgHGBK/3zJ7w7n9OCa1U6qwTYCpw9MTXsOI/PbNw2h3cHTVgbY+HCTB4oJC"
            + "GpY9bbEMuJboe4DkQx2Eqpq1pVaMKRxsjhrnbH8QlkUGtuGztqnZa5AoCth79x70Ch7WhdDcxG3wiFi"
            + "29pw69obUCh3c61Q2WKl+MKW/tqq7EGYu5+jE=";
        DigestCalculatorProvider digestProvider = new BcDigestCalculatorProvider();
        ERSEvidenceRecord ersEvidenceRecord = new ERSEvidenceRecord(
            Base64.decode(evidenceRecordBase64), digestProvider);

        // Sanity check, make sure root hash of ER is what we expect.
        byte[] sourceData = Strings.toUTF8ByteArray("foo");
        byte[] sourceSha256 = MessageDigest.getInstance("SHA-256").digest(sourceData);
        assertTrue(Arrays.areEqual(sourceSha256, ersEvidenceRecord.getPrimaryRootHash()));


        // Generate hash renewal request using ERSInputStreamData.
        ERSData ersStreamData = new ERSInputStreamData(new ByteArrayInputStream(sourceData));
        TimeStampRequest streamDataReq = ersEvidenceRecord.generateHashRenewalRequest(
            digestProvider.get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha512)),
            ersStreamData,
            new TimeStampRequestGenerator(),
            BigInteger.ZERO);


        // Generate hash renewal request using ERSByteData to compare against.
        ERSData ersByteData = new ERSByteData(sourceData);
        TimeStampRequest byteDataReq = ersEvidenceRecord.generateHashRenewalRequest(
            digestProvider.get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha512)),
            ersByteData,
            new TimeStampRequestGenerator(),
            BigInteger.ZERO);


        // check ERSByteData and ERSInputStreamData produce same output
        assertTrue(Arrays.areEqual(byteDataReq.getMessageImprintDigest(),
            streamDataReq.getMessageImprintDigest()));


        // Generate the digest we expect to see in the requests and compare.
        byte[] expectedDigest = generateExpectedRequestDigest(sourceData, ersEvidenceRecord,
            MessageDigest.getInstance("SHA-512"));
        assertTrue(Arrays.areEqual(byteDataReq.getMessageImprintDigest(), expectedDigest));
        assertTrue(Arrays.areEqual(streamDataReq.getMessageImprintDigest(), expectedDigest));
    }

    /** Based on RFC 4998 section 5.2. */
    private static byte[] generateExpectedRequestDigest (byte[] sourceData,
                                                         ERSEvidenceRecord evidenceRecord, MessageDigest digest) throws IOException
    {
        byte[] atsci = evidenceRecord.toASN1Structure().getArchiveTimeStampSequence().getEncoded(ASN1Encoding.DER);
        byte[] hi = digest.digest(sourceData);
        byte[] hai = digest.digest(atsci);
        byte[] hihai;
        ByteArrayOutputStream outputStream = new ByteArrayOutputStream();
            outputStream.write(hi);
            outputStream.write(hai);
            hihai = outputStream.toByteArray();

        byte[] hiprime = digest.digest(hihai);
        return hiprime;
    }

    // Regression: a malformed EvidenceRecord whose ArchiveTimeStampSequence has zero
    // ArchiveTimeStampChains, or whose chain has zero ArchiveTimeStamps, previously leaked an
    // unchecked ArrayIndexOutOfBoundsException out of the ERSEvidenceRecord constructor; it must
    // now report the contracted ERSException.
    public void testEmptyArchiveTimeStampSequence()
        throws Exception
    {
        // A known-good evidence record (from testCompareStreamAndByteData) used as a source of a
        // real, non-empty ArchiveTimeStampChain.
        String evidenceRecordBase64 = "MIIDCgIBATANMAsGCWCGSAFlAwQCATCCAvQwggLwMIIC7DCCAugGCSqGSI"
            + "b3DQEHAqCCAtkwggLVAgEDMQ0wCwYJYIZIAWUDBAIDMG0GCyqGSIb3DQEJEAEEoF4EXDBaAgEBBgYEA"
            + "I9nAQEwLzALBglghkgBZQMEAgEEICwmtGto/8aP+ZtFPB0wQTQTQi1wZIO/oPmKXohiZueuAgEBGA8y"
            + "MDI0MTAwMjIzMDAzNloCCFO56J9TFmGGMYICUDCCAkwCAQEwBTAAAgEAMAsGCWCGSAFlAwQCA6CCAR4"
            + "wGgYJKoZIhvcNAQkDMQ0GCyqGSIb3DQEJEAEEMBwGCSqGSIb3DQEJBTEPFw0yNDEwMDIyMzAwMzZaMC"
            + "sGCSqGSIb3DQEJNDEeMBwwCwYJYIZIAWUDBAIDoQ0GCSqGSIb3DQEBDQUAME8GCSqGSIb3DQEJBDFCB"
            + "EDPPkk9PN5EGrAvZyjv9wJR77tQCIwoA3xWwqESBGICShZxNjt6YU3LZor99ARJ4As+yiIjW/hTg5v3"
            + "vqbTrfSIMGQGCyqGSIb3DQEJEAIvMVUwUzBRME8wCwYJYIZIAWUDBAIDBEAPvi2mNblzqqI91nWRM9s"
            + "ocS7TJfpyQsx4ZcBVeGK1XjCW6BQ5KmrPFCc+IefB5FB/ZQsPwdyYv6umJzCYK0SzMA0GCSqGSIb3DQ"
            + "EBDQUABIIBALWgWcjxzY5QEOlK92GNf9kjBflbO65dYkAKxrrgcwQ6Dz+ablUwsG01ILDUUnSL9wTQC"
            + "OkYKb1oEFNrd9lbHWBOqlu5/lMjhZcWnYzbK3rzQRuoPwXYD/GWgiO0wLmF3FQ9xaum1Oui+Y075OS4"
            + "7fXfLlSe2wMPlnoDb/IFAgHGBK/3zJ7w7n9OCa1U6qwTYCpw9MTXsOI/PbNw2h3cHTVgbY+HCTB4oJC"
            + "GpY9bbEMuJboe4DkQx2Eqpq1pVaMKRxsjhrnbH8QlkUGtuGztqnZa5AoCth79x70Ch7WhdDcxG3wiFi"
            + "29pw69obUCh3c61Q2WKl+MKW/tqq7EGYu5+jE=";
        DigestCalculatorProvider digestProvider = new BcDigestCalculatorProvider();

        EvidenceRecord template = EvidenceRecord.getInstance(Base64.decode(evidenceRecordBase64));
        AlgorithmIdentifier[] digestAlgs = template.getDigestAlgorithms();
        ArchiveTimeStampChain goodChain = template.getArchiveTimeStampSequence().getArchiveTimeStampChains()[0];

        // 1. zero chains in the sequence.
        EvidenceRecord noChains = new EvidenceRecord(digestAlgs, null, null,
            new ArchiveTimeStampSequence(new ArchiveTimeStampChain[0]));
        try
        {
            new ERSEvidenceRecord(noChains.getEncoded(), digestProvider);
            fail("no exception on empty ArchiveTimeStampSequence");
        }
        catch (ERSException e)
        {
            assertEquals("EvidenceRecord must contain at least one ArchiveTimeStampChain", e.getMessage());
        }

        // 2. first (and only) chain has zero ArchiveTimeStamps.
        EvidenceRecord emptyFirstChain = new EvidenceRecord(digestAlgs, null, null,
            new ArchiveTimeStampSequence(new ArchiveTimeStampChain[]{new ArchiveTimeStampChain(new ArchiveTimeStamp[0])}));
        try
        {
            new ERSEvidenceRecord(emptyFirstChain.getEncoded(), digestProvider);
            fail("no exception on empty leading ArchiveTimeStampChain");
        }
        catch (ERSException e)
        {
            assertEquals("ArchiveTimeStampChain must contain at least one ArchiveTimeStamp", e.getMessage());
        }

        // 3. good leading chain, but a trailing chain with zero ArchiveTimeStamps - this exercises
        // the per-chain guard in validateChains.
        EvidenceRecord emptyTrailingChain = new EvidenceRecord(digestAlgs, null, null,
            new ArchiveTimeStampSequence(new ArchiveTimeStampChain[]{goodChain, new ArchiveTimeStampChain(new ArchiveTimeStamp[0])}));
        try
        {
            new ERSEvidenceRecord(emptyTrailingChain.getEncoded(), digestProvider);
            fail("no exception on empty trailing ArchiveTimeStampChain");
        }
        catch (ERSException e)
        {
            assertEquals("ArchiveTimeStampChain must contain at least one ArchiveTimeStamp", e.getMessage());
        }
    }

    // Regression (R-ERS-1): the ERSEvidenceRecord(byte[]) / ERSEvidenceRecord(InputStream) /
    // ERSArchiveTimeStamp(byte[]) constructors parse untrusted DER via EvidenceRecord.getInstance /
    // ArchiveTimeStamp.getInstance and declare only TSPException / ERSException (plus IOException on
    // the stream form). Malformed input must surface as the contracted ERSException, not as an
    // unchecked IllegalArgumentException, ArrayIndexOutOfBoundsException (a sequence shorter than
    // three elements) or IllegalStateException (an optional tagged field carrying a primitive
    // encoding where the implicit constructed form is required - "unexpected implicit primitive
    // encoding"). The empty-SEQUENCE case also ensures a lower-layer sequence-size failure is
    // converted here.
    public void testMalformedByteInputRejectedCleanly()
        throws Exception
    {
        DigestCalculatorProvider digestProvider = new BcDigestCalculatorProvider();

        byte[][] malformed = new byte[][]
        {
            Hex.decode("3000"),     // empty SEQUENCE - short EvidenceRecord
            Hex.decode("300100"),   // SEQUENCE with truncated/invalid contents
            Hex.decode("020105"),   // an INTEGER, not a SEQUENCE at all
            Hex.decode("300a02010130008001003000"),                // cryptoInfos [0] as a primitive - IllegalStateException in EvidenceRecord
            Hex.decode("3010800100300b06092a864886f70d010701"),    // digestAlgorithm [0] as a primitive - IllegalStateException in ArchiveTimeStamp
        };

        for (int i = 0; i != malformed.length; i++)
        {
            try
            {
                new ERSEvidenceRecord(malformed[i], digestProvider);
                fail("no exception on malformed ERSEvidenceRecord input " + i);
            }
            catch (ERSException e)
            {
                // expected: malformed input reported cleanly as the contracted exception
                assertNotNull(e.getCause());
            }

            try
            {
                new ERSEvidenceRecord(new ByteArrayInputStream(malformed[i]), digestProvider);
                fail("no exception on malformed ERSEvidenceRecord stream input " + i);
            }
            catch (ERSException e)
            {
                // expected: the stream constructor guards the same parse as the byte[] one
                assertNotNull(e.getCause());
            }

            try
            {
                new ERSArchiveTimeStamp(malformed[i], digestProvider);
                fail("no exception on malformed ERSArchiveTimeStamp input " + i);
            }
            catch (ERSException e)
            {
                // expected: malformed input reported cleanly as the contracted exception
                assertNotNull(e.getCause());
            }
        }
    }

    // RFC 4998 sec. 4: an EvidenceRecord is a SEQUENCE of 3 to 5 elements - version,
    // digestAlgorithms and archiveTimeStampSequence mandatory, cryptoInfos [0] and
    // encryptionInfo [1] optional. The size guard was written "< 3 && > 5", which can
    // never hold, so it never fired: a sequence shorter than three elements reached
    // getObjectAt(0) / getObjectAt(1) and raised ArrayIndexOutOfBoundsException instead.
    public void testEvidenceRecordSequenceSizeGuard()
        throws Exception
    {
        for (int size = 0; size != 8; size++)
        {
            ASN1EncodableVector v = new ASN1EncodableVector();
            for (int i = 0; i != size; i++)
            {
                v.add(new ASN1Integer(i == 0 ? 1 : i));
            }

            if (size >= 3 && size <= 5)
            {
                continue;       // legal arity - rejected later, on content, not on size
            }

            try
            {
                EvidenceRecord.getInstance(new DERSequence(v));
                fail("no exception on EvidenceRecord of size " + size);
            }
            catch (IllegalArgumentException e)
            {
                assertEquals("wrong sequence size in constructor: " + size, e.getMessage());
            }
        }
    }

    // RFC 4998 5.2/5.3: a time-stamp renewal need only cover the time-stamp before it. A SHA-256 record with one
    // chain of three ArchiveTimeStamps, each renewal covering only its predecessor (made by another implementation).
    private static final byte[] chainOfThreeCert = Hex.decode(
            "3082019d30820143a00302010202021001300a06082a8648ce3d04030230163114301206035504030c0b545350207465" +
            "7374204341301e170d3236313231303136313432355a170d3436313230353136313432355a301f311d301b0603550403" +
            "0c145453502074657374205453412028502d323536293059301306072a8648ce3d020106082a8648ce3d030107034200" +
            "043d869e30001d9aaade59e1e9677c5a8f22b82dc1ee2b38337c2c1eb5f9f356f0861b0cc85120ff9858723ebdf88fcf" +
            "b433f51aba5c07ade5a504be6d93a973d7a3783076300c0603551d130101ff04023000300e0603551d0f0101ff040403" +
            "02078030160603551d250101ff040c300a06082b06010505070308301d0603551d0e04160414539676545343a547e236" +
            "495b1b8941913fa0342c301f0603551d23041830168014a9eaeefa5decaeac0c5d649341d8643f9264c830300a06082a" +
            "8648ce3d040302034800304502206bbb0608138b9ee7afa4d45218a2153ae462ae3c40c1376ebb202ddc56493bf20221" +
            "00d990f501262d4300a0a1498a8bbf371bb6e103c088d9b433d20186e977e3b0cc");

    private static final byte[] chainOfThreeRecord = Hex.decode(
            "30820a5c020101300d300b060960864801650304020130820a4630820a42308203a0a00b0609608648016503040201a2" +
            "46304404203fc4ccfe745870e2c0d99f71f30ff0656c8dedd41cc1d7d3d376b0dbe685e2f304207692c3ad3540bb803c" +
            "020b3aee66cd8887123234ea0c6e7143c0add73ff431ed3082034706092a864886f70d010702a0820338308203340201" +
            "03310d300b06096086480165030402013067060b2a864886f70d0109100104a05804563054020101060a2b0601040181" +
            "b01a0501302f300b060960864801650304020104200c7c01f86ff8722e93c1b9e7437ec11de17d63304f8bb22eec9e50" +
            "b077f4754c020101180f32303236313231303137303030305aa08201a13082019d30820143a00302010202021001300a" +
            "06082a8648ce3d04030230163114301206035504030c0b5453502074657374204341301e170d32363132313031363134" +
            "32355a170d3436313230353136313432355a301f311d301b06035504030c145453502074657374205453412028502d32" +
            "3536293059301306072a8648ce3d020106082a8648ce3d030107034200043d869e30001d9aaade59e1e9677c5a8f22b8" +
            "2dc1ee2b38337c2c1eb5f9f356f0861b0cc85120ff9858723ebdf88fcfb433f51aba5c07ade5a504be6d93a973d7a378" +
            "3076300c0603551d130101ff04023000300e0603551d0f0101ff04040302078030160603551d250101ff040c300a0608" +
            "2b06010505070308301d0603551d0e04160414539676545343a547e236495b1b8941913fa0342c301f0603551d230418" +
            "30168014a9eaeefa5decaeac0c5d649341d8643f9264c830300a06082a8648ce3d040302034800304502206bbb060813" +
            "8b9ee7afa4d45218a2153ae462ae3c40c1376ebb202ddc56493bf2022100d990f501262d4300a0a1498a8bbf371bb6e1" +
            "03c088d9b433d20186e977e3b0cc318201103082010c020101301c30163114301206035504030c0b5453502074657374" +
            "20434102021001300b0609608648016503040201a08186301a06092a864886f70d010903310d060b2a864886f70d0109" +
            "100104302f06092a864886f70d0109043122042010ff2eefbdbc507af2faa6c7f86b119b9fc6c5e527756686f08903f9" +
            "3da7531f3037060b2a864886f70d010910022f31283026302430220420b69e93dd874a123ea877cc2bc7e0dfd70575bd" +
            "c3aa2a228261877d1e1eefb0d1300a06082a8648ce3d040302044730450220037cc6baba78eae916a272af5c8fceb934" +
            "d3c73ad3aacf7630f5dc6b13c935cd02210089ae71d8f75524ac05a5f6f22375186dfa9a723e2eb9e573b080bdde086e" +
            "d2ac3082034b3082034706092a864886f70d010702a082033830820334020103310d300b060960864801650304020130" +
            "67060b2a864886f70d0109100104a05804563054020101060a2b0601040181b01a0501302f300b060960864801650304" +
            "02010420cc8ae739fe1f80993240e7b6ef21557abe66275f5b4a5a25ab61248e719bb5ab020102180f32303236313231" +
            "303137303130305aa08201a13082019d30820143a00302010202021001300a06082a8648ce3d04030230163114301206" +
            "035504030c0b5453502074657374204341301e170d3236313231303136313432355a170d343631323035313631343235" +
            "5a301f311d301b06035504030c145453502074657374205453412028502d323536293059301306072a8648ce3d020106" +
            "082a8648ce3d030107034200043d869e30001d9aaade59e1e9677c5a8f22b82dc1ee2b38337c2c1eb5f9f356f0861b0c" +
            "c85120ff9858723ebdf88fcfb433f51aba5c07ade5a504be6d93a973d7a3783076300c0603551d130101ff0402300030" +
            "0e0603551d0f0101ff04040302078030160603551d250101ff040c300a06082b06010505070308301d0603551d0e0416" +
            "0414539676545343a547e236495b1b8941913fa0342c301f0603551d23041830168014a9eaeefa5decaeac0c5d649341" +
            "d8643f9264c830300a06082a8648ce3d040302034800304502206bbb0608138b9ee7afa4d45218a2153ae462ae3c40c1" +
            "376ebb202ddc56493bf2022100d990f501262d4300a0a1498a8bbf371bb6e103c088d9b433d20186e977e3b0cc318201" +
            "103082010c020101301c30163114301206035504030c0b545350207465737420434102021001300b0609608648016503" +
            "040201a08186301a06092a864886f70d010903310d060b2a864886f70d0109100104302f06092a864886f70d01090431" +
            "220420bb097fd5604b9b24109dd83e0d346cf8ea660e77042c8022b0ebec82cea7864b3037060b2a864886f70d010910" +
            "022f31283026302430220420b69e93dd874a123ea877cc2bc7e0dfd70575bdc3aa2a228261877d1e1eefb0d1300a0608" +
            "2a8648ce3d04030204473045022100eed025a3f83d3e4c4ca4f00e424f4be21ea7b9e61c9f1f2374de50bff0ebbd3302" +
            "207205a7748194ea149a9ce2d38bbddf40a4e07d32380c8e0954d3a16cbcd594573082034b3082034706092a864886f7" +
            "0d010702a082033830820334020103310d300b06096086480165030402013067060b2a864886f70d0109100104a05804" +
            "563054020101060a2b0601040181b01a0501302f300b0609608648016503040201042053d2d9da4c96e074fbd30be0c0" +
            "4ded75bf10047e08830343e5fcdf1de01d8c7d020103180f32303236313231303137303230305aa08201a13082019d30" +
            "820143a00302010202021001300a06082a8648ce3d04030230163114301206035504030c0b5453502074657374204341" +
            "301e170d3236313231303136313432355a170d3436313230353136313432355a301f311d301b06035504030c14545350" +
            "2074657374205453412028502d323536293059301306072a8648ce3d020106082a8648ce3d030107034200043d869e30" +
            "001d9aaade59e1e9677c5a8f22b82dc1ee2b38337c2c1eb5f9f356f0861b0cc85120ff9858723ebdf88fcfb433f51aba" +
            "5c07ade5a504be6d93a973d7a3783076300c0603551d130101ff04023000300e0603551d0f0101ff0404030207803016" +
            "0603551d250101ff040c300a06082b06010505070308301d0603551d0e04160414539676545343a547e236495b1b8941" +
            "913fa0342c301f0603551d23041830168014a9eaeefa5decaeac0c5d649341d8643f9264c830300a06082a8648ce3d04" +
            "0302034800304502206bbb0608138b9ee7afa4d45218a2153ae462ae3c40c1376ebb202ddc56493bf2022100d990f501" +
            "262d4300a0a1498a8bbf371bb6e103c088d9b433d20186e977e3b0cc318201103082010c020101301c30163114301206" +
            "035504030c0b545350207465737420434102021001300b0609608648016503040201a08186301a06092a864886f70d01" +
            "0903310d060b2a864886f70d0109100104302f06092a864886f70d0109043122042035d7c4d2f8906c3dc35114ca127e" +
            "b991b163cf475beb29ff7abb3a22e70fbf743037060b2a864886f70d010910022f31283026302430220420b69e93dd87" +
            "4a123ea877cc2bc7e0dfd70575bdc3aa2a228261877d1e1eefb0d1300a06082a8648ce3d04030204473045022039ba08" +
            "1423c317216e768d8527601de6d11e7f66edcf4d9bde023f481c21cf47022100ccb5823a14bd118884492f8c114d528b" +
            "006fd5e9558c9d9dab83a479306217e6");

    public void testRenewalCoveringOnlyPreviousTimeStamp()
        throws Exception
    {
        X509Certificate cert = (X509Certificate)java.security.cert.CertificateFactory.getInstance("X.509", BC)
            .generateCertificate(new ByteArrayInputStream(chainOfThreeCert));
        DigestCalculatorProvider digestCalculatorProvider = new JcaDigestCalculatorProviderBuilder().setProvider(BC).build();

        ERSEvidenceRecord ers = new ERSEvidenceRecord(chainOfThreeRecord, digestCalculatorProvider);

        ArchiveTimeStampChain[] chains = ers.toASN1Structure().getArchiveTimeStampSequence().getArchiveTimeStampChains();
        assertEquals(1, chains.length);
        assertEquals(3, chains[0].getArchiveTimestamps().length);

        ers.validate(new JcaSimpleSignerInfoVerifierBuilder().setProvider(BC).build(cert));
        ers.validatePresent(new ERSByteData(Strings.toByteArray("two")), new Date(1800000000000L));
    }

    // the same record with its chain rearranged so that a time-stamp no longer covers the one before it
    public void testRenewalNotCoveringPreviousTimeStamp()
        throws Exception
    {
        DigestCalculatorProvider digestCalculatorProvider = new JcaDigestCalculatorProviderBuilder().setProvider(BC).build();
        EvidenceRecord record = EvidenceRecord.getInstance(chainOfThreeRecord);
        ArchiveTimeStamp[] ats = record.getArchiveTimeStampSequence().getArchiveTimeStampChains()[0].getArchiveTimestamps();

        // last does not cover its predecessor: the second time-stamp only covers the first
        checkChainRejected(record, new ArchiveTimeStamp[]{ ats[0], ats[1], ats[1] }, digestCalculatorProvider);
        // last covers an earlier time-stamp, but not the one before it
        checkChainRejected(record, new ArchiveTimeStamp[]{ ats[1], ats[0], ats[2] }, digestCalculatorProvider);
        // middle does not cover the first
        checkChainRejected(record, new ArchiveTimeStamp[]{ ats[1], ats[1], ats[2] }, digestCalculatorProvider);
    }

    private void checkChainRejected(EvidenceRecord record, ArchiveTimeStamp[] chain, DigestCalculatorProvider digestCalculatorProvider)
        throws Exception
    {
        assertEquals(3, chain.length);

        ASN1EncodableVector v = new ASN1EncodableVector();
        v.add(new ASN1Integer(1));
        v.add(new DERSequence(record.getDigestAlgorithms()));
        v.add(new ArchiveTimeStampSequence(new ArchiveTimeStampChain(chain)));

        try
        {
            new ERSEvidenceRecord(new DERSequence(v).getEncoded(), digestCalculatorProvider);
            fail("no exception");
        }
        catch (ERSException e)
        {
            assertTrue(e.getMessage(), e.getMessage().startsWith("invalid timestamp renewal found: object hash not found"));
        }
    }
}
