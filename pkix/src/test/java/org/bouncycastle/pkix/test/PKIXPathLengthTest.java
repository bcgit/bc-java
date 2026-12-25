package org.bouncycastle.pkix.test;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.cert.CertPath;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.List;

import junit.framework.TestCase;
import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cert.path.CertPathValidation;
import org.bouncycastle.cert.path.validations.BasicConstraintsValidation;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/**
 * Checks that every path validation API interprets a pathLenConstraint the same way: one too large for an int, which
 * RFC 5280 permits and which used to fail with an ArithmeticException, sets no effective limit, and a negative one,
 * which used to be read as a large positive value (github #2612), makes the certificate invalid.
 */
public class PKIXPathLengthTest
    extends TestCase
{
    private static final String BC = BouncyCastleProvider.PROVIDER_NAME;

    private int serial = 1;

    public void setUp()
    {
        if (Security.getProvider(BC) == null)
        {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    public void testPathLenConstraint()
        throws Exception
    {
        checkPath(null, Integer.MAX_VALUE, true);
        checkPath(BigInteger.valueOf(0), 0, false);
        checkPath(BigInteger.valueOf(1), 1, true);
        checkPath(BigInteger.valueOf(Integer.MAX_VALUE), Integer.MAX_VALUE, true);
    }

    public void testLargePathLenConstraint()
        throws Exception
    {
        checkPath(BigInteger.valueOf(1).shiftLeft(31), Integer.MAX_VALUE, true);
        checkPath(BigInteger.valueOf(1).shiftLeft(32), Integer.MAX_VALUE, true);
        checkPath(BigInteger.valueOf(1).shiftLeft(100), Integer.MAX_VALUE, true);
    }

    public void testNegativePathLenConstraint()
        throws Exception
    {
        BigInteger minInt = BigInteger.valueOf(Integer.MIN_VALUE);

        checkNegative(BigInteger.valueOf(-1));
        checkNegative(BigInteger.valueOf(-300));
        checkNegative(minInt);
        checkNegative(minInt.subtract(BigInteger.valueOf(1)));
    }

    private void checkPath(BigInteger pathLenConstraint, int expectedBasicConstraints, boolean expectedDeeperValid)
        throws Exception
    {
        checkChain(pathLenConstraint, expectedBasicConstraints, chain(pathLenConstraint, false), true);
        checkChain(pathLenConstraint, expectedBasicConstraints, chain(pathLenConstraint, true), expectedDeeperValid);
    }

    private void checkChain(BigInteger pathLenConstraint, int expectedBasicConstraints, X509CertificateHolder[] chain,
        boolean expectedValid)
        throws Exception
    {
        String label = "pathLenConstraint " + pathLenConstraint + ", chain of " + chain.length;

        List certs = load(chain, BC);
        int ca1 = certs.size() - 2;

        assertEquals(label, expectedBasicConstraints, ((X509Certificate)certs.get(ca1)).getBasicConstraints());

        // a path too long is failed at CA 2, the certificate that exceeds the limit
        checkValidators(label, certs, BC, 1, expectedValid);
        checkBasicConstraintsValidation(label, chain, expectedValid);
    }

    private void checkNegative(BigInteger pathLenConstraint)
        throws Exception
    {
        checkNegative(pathLenConstraint, chain(pathLenConstraint, false));
        checkNegative(pathLenConstraint, chain(pathLenConstraint, true));
    }

    private void checkNegative(BigInteger pathLenConstraint, X509CertificateHolder[] chain)
        throws Exception
    {
        String label = "pathLenConstraint " + pathLenConstraint + ", chain of " + chain.length;

        checkBasicConstraintsValidation(label, chain, false);

        try
        {
            load(chain, BC);
            fail(label + ": loaded by BC");
        }
        catch (CertificateException e)
        {
            // expected
        }

        // so only a certificate from another provider can bring one to the validators
        List certs;
        try
        {
            certs = load(chain, "SUN");
        }
        catch (CertificateException e)
        {
            // the JDK refuses some of these values itself
            return;
        }

        checkValidators(label, certs, "SUN", certs.size() - 2, false);
    }

    // expectedIndex is the index in the path of the certificate the CertPathValidator should fail
    private void checkValidators(String label, List certs, String certProvider, int expectedIndex, boolean expectedValid)
        throws Exception
    {
        int rootIndex = certs.size() - 1;
        CertPath certPath = CertificateFactory.getInstance("X.509", certProvider).generateCertPath(
            new ArrayList(certs.subList(0, rootIndex)));
        PKIXParameters params = new PKIXParameters(
            Collections.singleton(new TrustAnchor((X509Certificate)certs.get(rootIndex), null)));
        params.setRevocationEnabled(false);

        try
        {
            CertPathValidator.getInstance("PKIX", BC).validate(certPath, params);
            assertTrue(label + " (CertPathValidator)", expectedValid);
        }
        catch (CertPathValidatorException e)
        {
            assertFalse(label + " (CertPathValidator): " + e.getMessage(), expectedValid);
            assertEquals(label + " (CertPathValidator)", expectedIndex, e.getIndex());
        }

        assertEquals(label + " (pkix PKIXCertPathReviewer)", expectedValid,
            new org.bouncycastle.pkix.jcajce.PKIXCertPathReviewer(certPath, params).isValidCertPath());
        assertEquals(label + " (prov PKIXCertPathReviewer)", expectedValid,
            new org.bouncycastle.x509.PKIXCertPathReviewer(certPath, params).isValidCertPath());
    }

    private void checkBasicConstraintsValidation(String label, X509CertificateHolder[] chain, boolean expectedValid)
    {
        assertEquals(label + " (BasicConstraintsValidation)", expectedValid,
            new org.bouncycastle.cert.path.CertPath(chain).validate(
                new CertPathValidation[]{ new BasicConstraintsValidation() }).isValid());
    }

    private List load(X509CertificateHolder[] chain, String provider)
        throws Exception
    {
        CertificateFactory certFact = CertificateFactory.getInstance("X.509", provider);
        List certs = new ArrayList();
        for (int i = 0; i != chain.length; i++)
        {
            certs.add(certFact.generateCertificate(new ByteArrayInputStream(chain[i].getEncoded())));
        }
        return certs;
    }

    // root -> CA 1 (pathLenConstraint) -> [CA 2, if deeper] -> end entity, in reverse order
    private X509CertificateHolder[] chain(BigInteger pathLenConstraint, boolean deeper)
        throws Exception
    {
        KeyPairGenerator kpGen = KeyPairGenerator.getInstance("EC", BC);
        kpGen.initialize(256);
        KeyPair rootKp = kpGen.generateKeyPair();
        KeyPair ca1Kp = kpGen.generateKeyPair();
        KeyPair ca2Kp = kpGen.generateKeyPair();
        KeyPair eeKp = kpGen.generateKeyPair();

        X509CertificateHolder root = cert("Root", rootKp, "Root", rootKp, true, null);
        X509CertificateHolder ca1 = cert("Root", rootKp, "CA 1", ca1Kp, true, pathLenConstraint);
        if (!deeper)
        {
            return new X509CertificateHolder[]{ cert("CA 1", ca1Kp, "EE", eeKp, false, null), ca1, root };
        }

        return new X509CertificateHolder[]{
            cert("CA 2", ca2Kp, "EE", eeKp, false, null),
            cert("CA 1", ca1Kp, "CA 2", ca2Kp, true, null),
            ca1,
            root
        };
    }

    private X509CertificateHolder cert(String issuer, KeyPair issuerKp, String subject, KeyPair subjectKp, boolean isCA,
        BigInteger pathLenConstraint)
        throws Exception
    {
        long now = System.currentTimeMillis();
        X509v3CertificateBuilder bldr = new JcaX509v3CertificateBuilder(new X500Name("CN=Path Length " + issuer),
            BigInteger.valueOf(serial++), new Date(now - 3600000L), new Date(now + 3600000L),
            new X500Name("CN=Path Length " + subject), subjectKp.getPublic());

        // BasicConstraints has no constructor for a pathLenConstraint larger than an int
        ASN1EncodableVector v = new ASN1EncodableVector(2);
        if (isCA)
        {
            v.add(ASN1Boolean.TRUE);
        }
        if (pathLenConstraint != null)
        {
            v.add(new ASN1Integer(pathLenConstraint));
        }
        bldr.addExtension(Extension.basicConstraints, true, new DERSequence(v));

        return bldr.build(new JcaContentSignerBuilder("SHA256withECDSA").setProvider(BC).build(issuerKp.getPrivate()));
    }
}
