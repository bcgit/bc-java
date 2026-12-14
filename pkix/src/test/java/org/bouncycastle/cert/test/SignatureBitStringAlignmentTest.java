package org.bouncycastle.cert.test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.cert.CRLException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.util.Date;

import junit.framework.TestCase;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERIA5String;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.bc.SignatureCheck;
import org.bouncycastle.asn1.cmp.PKIBody;
import org.bouncycastle.asn1.cmp.PKIHeader;
import org.bouncycastle.asn1.cmp.PKIMessage;
import org.bouncycastle.asn1.cms.IssuerAndSerialNumber;
import org.bouncycastle.asn1.cms.RequesterCertificate;
import org.bouncycastle.asn1.crmf.POPOSigningKey;
import org.bouncycastle.asn1.mozilla.SignedPublicKeyAndChallenge;
import org.bouncycastle.asn1.ocsp.BasicOCSPResponse;
import org.bouncycastle.asn1.ocsp.Signature;
import org.bouncycastle.asn1.pkcs.CertificationRequest;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AltSignatureValue;
import org.bouncycastle.asn1.x509.AttributeCertificate;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.asn1.x509.CertificateList;
import org.bouncycastle.asn1.x509.DeltaCertificateDescriptor;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.AttributeCertificateHolder;
import org.bouncycastle.cert.AttributeCertificateIssuer;
import org.bouncycastle.cert.X509AttributeCertificateHolder;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509CertificateReviewer;
import org.bouncycastle.cert.X509v2AttributeCertificateBuilder;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cert.ocsp.BasicOCSPResp;
import org.bouncycastle.cert.ocsp.BasicOCSPRespBuilder;
import org.bouncycastle.cert.ocsp.RespID;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.bouncycastle.util.BigIntegers;

/**
 * A signature value BIT STRING with unused bits cannot hold a signature, so the signed structures reject it
 * at parse time rather than failing later with an unchecked exception from ASN1BitString.getOctets().
 */
public class SignatureBitStringAlignmentTest
    extends TestCase
{
    private static final String BC = BouncyCastleProvider.PROVIDER_NAME;
    private static final String MESSAGE = "signature BIT STRING not octet aligned";

    private KeyPair keyPair;
    private ContentSigner signer;

    public void setUp()
        throws Exception
    {
        if (Security.getProvider(BC) == null)
        {
            Security.addProvider(new BouncyCastleProvider());
        }
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC", BC);
        kpg.initialize(256);
        keyPair = kpg.generateKeyPair();
        signer = new JcaContentSignerBuilder("SHA256withECDSA").setProvider(BC).build(keyPair.getPrivate());
    }

    public void testCertificate()
        throws Exception
    {
        X500Name name = new X500Name("CN=Test");
        Date now = new Date();
        X509CertificateHolder valid = new JcaX509v3CertificateBuilder(name, BigIntegers.ONE, now,
            new Date(now.getTime() + 60000L), name, keyPair.getPublic()).build(signer);
        ASN1Sequence tampered = unaligned(valid.toASN1Structure(), 2);
        byte[] encoding = tampered.getEncoded();

        checkRejected(new Parse()
        {
            public void parse(ASN1Encodable obj)
            {
                Certificate.getInstance(obj);
            }
        }, tampered);

        try
        {
            new X509CertificateHolder(encoding);
            fail("unaligned signature accepted by X509CertificateHolder");
        }
        catch (IOException e)
        {
            assertTrue(e.getMessage().endsWith(MESSAGE));
        }

        try
        {
            CertificateFactory.getInstance("X.509", BC).generateCertificate(new ByteArrayInputStream(encoding));
            fail("unaligned signature accepted by CertificateFactory");
        }
        catch (CertificateException e)
        {
            assertTrue(e.getMessage().endsWith(MESSAGE));
        }

        X509CertificateReviewer.Review review = X509CertificateReviewer.reviewStructure(encoding);
        assertNull(review.getCertificate());
        assertEquals(1, review.getFindings().size());
        X509CertificateReviewer.Finding finding = (X509CertificateReviewer.Finding)review.getFindings().get(0);
        assertEquals("signature", finding.getLocation());
        assertEquals(MESSAGE, finding.getMessage());
    }

    public void testCRL()
        throws Exception
    {
        X509CRLHolder valid = new X509v2CRLBuilder(new X500Name("CN=Test"), new Date()).build(signer);
        ASN1Sequence tampered = unaligned(valid.toASN1Structure(), 2);

        checkRejected(new Parse()
        {
            public void parse(ASN1Encodable obj)
            {
                CertificateList.getInstance(obj);
            }
        }, tampered);

        try
        {
            CertificateFactory.getInstance("X.509", BC).generateCRL(new ByteArrayInputStream(tampered.getEncoded()));
            fail("unaligned signature accepted by CertificateFactory");
        }
        catch (CRLException e)
        {
            assertTrue(e.getMessage().indexOf(MESSAGE) >= 0);
        }
    }

    public void testAttributeCertificate()
        throws Exception
    {
        X500Name name = new X500Name("CN=Test");
        Date now = new Date();
        X509AttributeCertificateHolder valid = new X509v2AttributeCertificateBuilder(
            new AttributeCertificateHolder(name), new AttributeCertificateIssuer(name), BigIntegers.ONE, now,
            new Date(now.getTime() + 60000L)).build(signer);

        checkRejected(new Parse()
        {
            public void parse(ASN1Encodable obj)
            {
                AttributeCertificate.getInstance(obj);
            }
        }, unaligned(valid.toASN1Structure(), 2));
    }

    public void testCertificationRequest()
        throws Exception
    {
        PKCS10CertificationRequest valid = new JcaPKCS10CertificationRequestBuilder(new X500Name("CN=Test"),
            keyPair.getPublic()).build(signer);
        ASN1Sequence tampered = unaligned(valid.toASN1Structure(), 2);

        checkRejected(new Parse()
        {
            public void parse(ASN1Encodable obj)
            {
                CertificationRequest.getInstance(obj);
            }
        }, tampered);
        checkRejected(new Parse()
        {
            public void parse(ASN1Encodable obj)
            {
                org.bouncycastle.asn1.cmc.CertificationRequest.getInstance(obj);
            }
        }, tampered);
    }

    public void testBasicOCSPResponse()
        throws Exception
    {
        BasicOCSPResp valid = new BasicOCSPRespBuilder(new RespID(new X500Name("CN=Test")))
            .build(signer, null, new Date());

        checkRejected(new Parse()
        {
            public void parse(ASN1Encodable obj)
            {
                BasicOCSPResponse.getInstance(obj);
            }
        }, unaligned(ASN1Sequence.getInstance(valid.getEncoded()), 2));
    }

    public void testSimpleSignatureStructures()
        throws Exception
    {
        SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(keyPair.getPublic().getEncoded());
        ASN1Encodable algId = signer.getAlgorithmIdentifier();
        DERBitString bits = new DERBitString(new byte[]{ 1, 2, 3 }, 1);

        checkRejected(new Parse()
        {
            public void parse(ASN1Encodable obj)
            {
                Signature.getInstance(obj);
            }
        }, new DERSequence(new ASN1Encodable[]{ algId, bits }));
        checkRejected(new Parse()
        {
            public void parse(ASN1Encodable obj)
            {
                POPOSigningKey.getInstance(obj);
            }
        }, new DERSequence(new ASN1Encodable[]{ algId, bits }));
        checkRejected(new Parse()
        {
            public void parse(ASN1Encodable obj)
            {
                SignatureCheck.getInstance(obj);
            }
        }, new DERSequence(new ASN1Encodable[]{ algId, bits }));
        checkRejected(new Parse()
        {
            public void parse(ASN1Encodable obj)
            {
                AltSignatureValue.getInstance(obj);
            }
        }, bits);
        checkRejected(new Parse()
        {
            public void parse(ASN1Encodable obj)
            {
                DeltaCertificateDescriptor.getInstance(obj);
            }
        }, new DERSequence(new ASN1Encodable[]{ new ASN1Integer(1), spki, bits }));
        checkRejected(new Parse()
        {
            public void parse(ASN1Encodable obj)
            {
                RequesterCertificate.getInstance(obj);
            }
        }, new DERSequence(new ASN1Encodable[]{ new IssuerAndSerialNumber(new X500Name("CN=Test"), BigInteger.valueOf(1)),
            new ASN1Integer(1), new DERSequence(new DERIA5String("http://example.com")), bits }));
        checkRejected(new Parse()
        {
            public void parse(ASN1Encodable obj)
            {
                SignedPublicKeyAndChallenge.getInstance(obj);
            }
        }, new DERSequence(new ASN1Encodable[]{ new DERSequence(new ASN1Encodable[]{ spki, new DERIA5String("challenge") }),
            algId, bits }));
    }

    public void testPKIMessageProtection()
        throws Exception
    {
        GeneralName name = new GeneralName(new X500Name("CN=Test"));
        ASN1Sequence message = new DERSequence(new ASN1Encodable[]{ new PKIHeader(PKIHeader.CMP_2000, name, name),
            new PKIBody(PKIBody.TYPE_CONFIRM, DERNull.INSTANCE), new DERTaggedObject(true, 0, new DERBitString(new byte[]{ 1 }, 1)) });

        try
        {
            PKIMessage.getInstance(message);
            fail("unaligned protection accepted");
        }
        catch (IllegalArgumentException e)
        {
            assertEquals("protection BIT STRING not octet aligned", e.getMessage());
        }
    }

    private static ASN1Sequence unaligned(ASN1Encodable structure, int index)
    {
        ASN1Sequence seq = ASN1Sequence.getInstance(structure);
        ASN1EncodableVector v = new ASN1EncodableVector(seq.size());
        for (int i = 0; i != seq.size(); i++)
        {
            if (i == index)
            {
                byte[] octets = DERBitString.getInstance(seq.getObjectAt(i)).getOctets();
                // same octets, but the last bit declared unused
                v.add(new DERBitString(octets, 1));
            }
            else
            {
                v.add(seq.getObjectAt(i));
            }
        }
        return new DERSequence(v);
    }

    private static void checkRejected(Parse parser, ASN1Encodable obj)
    {
        try
        {
            parser.parse(obj);
            fail("unaligned signature accepted");
        }
        catch (IllegalArgumentException e)
        {
            assertEquals(MESSAGE, e.getMessage());
        }
    }

    private interface Parse
    {
        void parse(ASN1Encodable obj);
    }
}
