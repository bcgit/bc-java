package org.bouncycastle.pkix.test;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.cert.CertPath;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;

import junit.framework.TestCase;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CertPolicyId;
import org.bouncycastle.asn1.x509.CertificatePolicies;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.PolicyInformation;
import org.bouncycastle.asn1.x509.PolicyMappings;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/**
 * RFC 5280 sec. 4.2.1.5: PolicyMappings is a SEQUENCE SIZE (1..MAX), so a critical policyMappings
 * extension with an empty SEQUENCE cannot be processed and the certificate has to be rejected. The
 * path validator and both PKIXCertPathReviewer copies used to accept it (github #2635).
 */
public class PolicyMappingsExtensionTest
    extends TestCase
{
    private static final String BC = BouncyCastleProvider.PROVIDER_NAME;

    private static final ASN1ObjectIdentifier POLICY_A = new ASN1ObjectIdentifier("1.3.6.1.4.1.55555.1");
    private static final ASN1ObjectIdentifier POLICY_B = new ASN1ObjectIdentifier("1.3.6.1.4.1.55555.2");

    private static final PolicyMappings A_TO_B = new PolicyMappings(
        CertPolicyId.getInstance(POLICY_A), CertPolicyId.getInstance(POLICY_B));

    private KeyPair rootKp;
    private KeyPair caKp;
    private KeyPair eeKp;
    private X509Certificate rootCert;

    public void setUp()
        throws Exception
    {
        if (Security.getProvider(BC) == null)
        {
            Security.addProvider(new BouncyCastleProvider());
        }

        rootKp = rsa();
        caKp = rsa();
        eeKp = rsa();
        rootCert = makeCert("CN=Root", rootKp.getPublic(), "CN=Root", rootKp.getPrivate(), true, null, false, null);
    }

    public void testIntermediate()
        throws Exception
    {
        checkIntermediate(A_TO_B, true, true);
        checkIntermediate(new DERSequence(), true, false);
        checkIntermediate(new DERSequence(), false, false);
        checkIntermediate(DERNull.INSTANCE, true, false);
    }

    public void testLastCertificate()
        throws Exception
    {
        checkLast(A_TO_B, true, true);
        checkLast(new DERSequence(), true, false);
        checkLast(DERNull.INSTANCE, true, false);
        // the extension is not used in the last certificate, so it may be ignored if it is not critical
        checkLast(new DERSequence(), false, true);
    }

    private void checkIntermediate(ASN1Encodable mappings, boolean isCritical, boolean isValid)
        throws Exception
    {
        X509Certificate ca = makeCert("CN=CA", caKp.getPublic(), "CN=Root", rootKp.getPrivate(), true,
            POLICY_A, isCritical, mappings);
        X509Certificate ee = makeCert("CN=EE", eeKp.getPublic(), "CN=CA", caKp.getPrivate(), false,
            POLICY_B, false, null);

        checkPath(new X509Certificate[]{ ee, ca }, isValid);
    }

    private void checkLast(ASN1Encodable mappings, boolean isCritical, boolean isValid)
        throws Exception
    {
        X509Certificate ca = makeCert("CN=CA", caKp.getPublic(), "CN=Root", rootKp.getPrivate(), true,
            POLICY_A, isCritical, mappings);

        checkPath(new X509Certificate[]{ ca }, isValid);
    }

    private void checkPath(X509Certificate[] certs, boolean isValid)
        throws Exception
    {
        CertPath path = CertificateFactory.getInstance("X.509", BC).generateCertPath(Arrays.asList(certs));
        PKIXParameters params = new PKIXParameters(Collections.singleton(new TrustAnchor(rootCert, null)));
        params.setRevocationEnabled(false);

        try
        {
            CertPathValidator.getInstance("PKIX", BC).validate(path, params);
            assertTrue("path validator accepted the path", isValid);
        }
        catch (CertPathValidatorException e)
        {
            assertFalse("path validator refused the path: " + e.getMessage(), isValid);
            assertEquals("Policy mappings extension could not be decoded.", e.getMessage());
            assertEquals(certs.length - 1, e.getIndex());
        }

        org.bouncycastle.pkix.jcajce.PKIXCertPathReviewer reviewer =
            new org.bouncycastle.pkix.jcajce.PKIXCertPathReviewer();
        reviewer.init(path, params);
        assertEquals("pkix reviewer", isValid, reviewer.isValidCertPath());

        org.bouncycastle.x509.PKIXCertPathReviewer legacy = new org.bouncycastle.x509.PKIXCertPathReviewer();
        legacy.init(path, params);
        assertEquals("legacy reviewer", isValid, legacy.isValidCertPath());
    }

    private static X509Certificate makeCert(String subjectDn, PublicKey subjectKey, String issuerDn,
        PrivateKey issuerKey, boolean isCA, ASN1ObjectIdentifier policy, boolean isCritical, ASN1Encodable mappings)
        throws Exception
    {
        long now = System.currentTimeMillis();
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
            new X500Name(issuerDn), BigInteger.valueOf(now),
            new Date(now - 3600000L), new Date(now + 3600000L),
            new X500Name(subjectDn), subjectKey);

        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(isCA));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(
            isCA ? (KeyUsage.keyCertSign | KeyUsage.cRLSign) : KeyUsage.digitalSignature));
        if (policy != null)
        {
            builder.addExtension(Extension.certificatePolicies, true,
                new CertificatePolicies(new PolicyInformation(policy)));
        }
        if (mappings != null)
        {
            builder.addExtension(Extension.policyMappings, isCritical, mappings);
        }

        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").setProvider(BC).build(issuerKey);
        return new JcaX509CertificateConverter().setProvider(BC).getCertificate(builder.build(signer));
    }

    private static KeyPair rsa()
        throws Exception
    {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA", BC);
        kpg.initialize(2048);
        return kpg.generateKeyPair();
    }
}
