package org.bouncycastle.cbor.c509.test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.util.Date;

import junit.framework.TestCase;
import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.edec.EdECObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.PolicyConstraints;
import org.bouncycastle.asn1.x509.TBSCertificate;
import org.bouncycastle.test.TestResourceFinder;
import org.bouncycastle.cbor.CBORDecoder;
import org.bouncycastle.cbor.CBOREncoder;
import org.bouncycastle.cbor.c509.C509AttributeType;
import org.bouncycastle.cbor.c509.C509Certificate;
import org.bouncycastle.cbor.c509.C509ConversionOptions;
import org.bouncycastle.cbor.c509.C509ExtensionType;
import org.bouncycastle.cbor.c509.C509Extensions;
import org.bouncycastle.cbor.c509.C509PublicKeyAlgorithm;
import org.bouncycastle.cbor.c509.C509SignatureAlgorithm;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.signers.DSADigestSigner;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.asn1.x9.ECNamedCurveTable;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Strings;
import org.bouncycastle.util.encoders.Hex;
import org.bouncycastle.util.io.Streams;

/**
 * Tests driven by the worked examples in Appendix A of
 * draft-ietf-cose-cbor-encoded-cert-21. The A.1 and A.2 C509 encodings are given in
 * the draft itself; the A.3, A.4 and A.5 expected encodings were generated from the
 * appendix's CBOR diagnostic notation and match the certificate sizes the draft
 * documents (836 and 1296 bytes for A.3 and A.4).
 */
public class C509CertificateTest
    extends TestCase
{
    private static byte[] vector(String name)
        throws IOException
    {
        InputStream in = TestResourceFinder.findTestResource("c509", name + ".hex");
        return Hex.decode(Strings.fromByteArray(Streams.readAll(in)).trim());
    }

    private void checkReencoding(String name, C509ConversionOptions options)
        throws IOException
    {
        byte[] der = vector(name + "_x509");
        byte[] expected = vector(name + "_c509_reencoded");

        // DER -> C509 must match the draft's expected encoding exactly
        C509Certificate c509 = C509Certificate.fromX509Certificate(
            Certificate.getInstance(der), options);
        assertTrue(name + ": C509 encoding differs", Arrays.areEqual(expected, c509.getEncoded()));

        // C509 -> DER must reproduce the original certificate byte for byte
        C509Certificate parsed = C509Certificate.getInstance(expected);
        assertTrue(name + ": reconstructed DER differs",
            Arrays.areEqual(der, parsed.toX509Certificate().getEncoded(org.bouncycastle.asn1.ASN1Encoding.DER)));

        // parse and re-encode is the identity
        assertTrue(name + ": re-encoding differs", Arrays.areEqual(expected, parsed.getEncoded()));
    }

    public void testA1RFC7925Profile()
        throws Exception
    {
        checkReencoding("a1", C509ConversionOptions.DEFAULT);

        C509Certificate cert = C509Certificate.getInstance(vector("a1_c509_reencoded"));
        assertEquals(C509Certificate.TYPE_REENCODED_X509, cert.getCertificateType());
        assertEquals(BigInteger.valueOf(128269), cert.getSerialNumber());
        assertEquals(Integer.valueOf(C509SignatureAlgorithm.ECDSA_WITH_SHA256),
            cert.getIssuerSignatureAlgorithm().getRegistryValue());
        assertEquals("CN=RFC test CA", cert.getIssuer().toString());
        assertEquals(1672531200L, cert.getNotBefore());
        assertEquals(1767225600L, cert.getNotAfter());
        assertEquals("CN=01-23-45-FF-FE-67-89-AB", cert.getSubject().toString());
        assertEquals(Integer.valueOf(C509PublicKeyAlgorithm.EC_SECP256R1),
            cert.getSubjectPublicKeyAlgorithm().getRegistryValue());
        assertEquals(1, cert.getExtensions().size());
        assertEquals(Long.valueOf(C509ExtensionType.KEY_USAGE),
            cert.getExtensions().getExtension(0).getRegistryValue());
        assertFalse(cert.getExtensions().getExtension(0).isCritical());

        // the decompressed public key must equal the DER original's
        Certificate x509 = Certificate.getInstance(vector("a1_x509"));
        assertTrue(Arrays.areEqual(x509.getTBSCertificate().getSubjectPublicKeyInfo().getEncoded(),
            cert.getSubjectPublicKeyInfo().getEncoded()));
    }

    public void testA1NativeCertificate()
        throws Exception
    {
        byte[] encoding = vector("a1_c509_native");
        C509Certificate cert = C509Certificate.getInstance(encoding);

        assertEquals(C509Certificate.TYPE_NATIVE, cert.getCertificateType());
        assertEquals(BigInteger.valueOf(128269), cert.getSerialNumber());
        assertTrue(Arrays.areEqual(encoding, cert.getEncoded()));

        // a native certificate's signature is over the TBSCertificate CBOR sequence:
        // the whole encoding minus the leading array header (1 byte) and the trailing
        // signature value item
        byte[] tbs = cert.getTBSCertificateEncoded();
        assertTrue(Arrays.areEqual(Arrays.copyOfRange(encoding, 1, encoding.length - 66), tbs));

        // verify the signature with the issuer public key of Appendix A.1.4
        X9ECParameters p256 = ECNamedCurveTable.getByName("P-256");
        ECDomainParameters domain = new ECDomainParameters(p256.getCurve(), p256.getG(), p256.getN(), p256.getH());
        ECPublicKeyParameters issuerKey = new ECPublicKeyParameters(
            p256.getCurve().decodePoint(Hex.decode(
                "02AE4CDB01F614DEFC7121285FDC7F5C6D1D42C95647F061BA0080DF678867845E")),
            domain);
        DSADigestSigner verifier = new DSADigestSigner(new ECDSASigner(), new SHA256Digest());
        verifier.init(false, issuerKey);
        verifier.update(tbs, 0, tbs.length);
        assertTrue("native signature must verify over the TBS CBOR sequence",
            verifier.verifySignature(cert.getSignature()));

        // and the re-encoded (type 3) A.1 certificate's signature must verify over
        // the reconstructed DER TBSCertificate
        C509Certificate reencoded = C509Certificate.getInstance(vector("a1_c509_reencoded"));
        byte[] derTbs = reencoded.toX509Certificate().getTBSCertificate()
            .getEncoded(org.bouncycastle.asn1.ASN1Encoding.DER);
        verifier.init(false, issuerKey);
        verifier.update(derTbs, 0, derTbs.length);
        assertTrue("re-encoded signature must verify over the reconstructed DER",
            verifier.verifySignature(reencoded.getSignature()));
    }

    public void testA2IEEE8021ARProfile()
        throws Exception
    {
        checkReencoding("a2", C509ConversionOptions.DEFAULT);

        C509Certificate cert = C509Certificate.getInstance(vector("a2_c509_reencoded"));
        // no expiration date (GeneralizedTime 99991231235959Z encoded as null)
        assertEquals(C509Certificate.NO_EXPIRATION_DATE, cert.getNotAfter());
        assertEquals(5, cert.getExtensions().size());
        // hardwareModuleName otherName in the subject alternative name survives
        assertEquals(Long.valueOf(C509ExtensionType.SUBJECT_ALT_NAME),
            cert.getExtensions().getExtension(4).getRegistryValue());
    }

    public void testA3CABBaselineECDSA()
        throws Exception
    {
        byte[] expected = vector("a3_c509_reencoded");
        assertEquals("draft documents 836 bytes for the A.3 encoding", 836, expected.length);
        checkReencoding("a3", C509ConversionOptions.DEFAULT);
    }

    public void testA4CABBaselineRSA()
        throws Exception
    {
        byte[] expected = vector("a4_c509_reencoded");
        assertEquals("draft documents 1296 bytes for the A.4 encoding", 1296, expected.length);
        checkReencoding("a4", C509ConversionOptions.DEFAULT);

        C509Certificate cert = C509Certificate.getInstance(expected);
        assertEquals(Integer.valueOf(C509SignatureAlgorithm.RSASSA_PKCS1_V15_WITH_SHA256),
            cert.getIssuerSignatureAlgorithm().getRegistryValue());
        assertEquals(Integer.valueOf(C509PublicKeyAlgorithm.RSA),
            cert.getSubjectPublicKeyAlgorithm().getRegistryValue());
    }

    public void testA5IPAddrBlocks()
        throws Exception
    {
        // the A.5 example is encoded without point compression
        checkReencoding("a5", C509ConversionOptions.DEFAULT.withPointCompression(false));

        C509Certificate cert = C509Certificate.getInstance(vector("a5_c509_reencoded"));
        assertTrue(cert.isSelfIssued());
        assertEquals(cert.getSubject(), cert.getIssuer());
        assertEquals(3, cert.getExtensions().size());
        assertEquals(Long.valueOf(C509ExtensionType.IP_ADDR_BLOCKS),
            cert.getExtensions().getExtension(1).getRegistryValue());
        assertEquals(Long.valueOf(C509ExtensionType.IP_ADDR_BLOCKS_V2),
            cert.getExtensions().getExtension(2).getRegistryValue());
    }

    public void testRegistryLookups()
        throws Exception
    {
        assertEquals(Long.valueOf(C509AttributeType.COMMON_NAME),
            C509AttributeType.getValue(C509AttributeType.getOID(C509AttributeType.COMMON_NAME)));
        assertEquals("2.5.4.3", C509AttributeType.getOID(C509AttributeType.COMMON_NAME).getId());
        assertEquals("2.5.29.15", C509ExtensionType.getOID(C509ExtensionType.KEY_USAGE).getId());
        assertNull(C509ExtensionType.getOID(23));
        assertEquals("1.2.840.10045.4.3.2",
            C509SignatureAlgorithm.getAlgorithmIdentifier(C509SignatureAlgorithm.ECDSA_WITH_SHA256)
                .getAlgorithm().getId());
        assertNull(C509SignatureAlgorithm.getAlgorithmIdentifier(100));
        assertEquals("1.2.840.10045.2.1",
            C509PublicKeyAlgorithm.getAlgorithmIdentifier(C509PublicKeyAlgorithm.EC_SECP256R1)
                .getAlgorithm().getId());
        assertTrue(C509PublicKeyAlgorithm.isWeierstrassPoint(C509PublicKeyAlgorithm.EC_BRAINPOOLP384R1));
        assertFalse(C509PublicKeyAlgorithm.isWeierstrassPoint(C509PublicKeyAlgorithm.ED25519));
    }

    /*
     * Section 3.3: PolicyConstraints = [ requireExplicitPolicy: uint / null, inhibitPolicyMapping: uint / null ].
     * The encoder wrote the two items without the enclosing array, so the value never
     * decoded back and every policy constraints extension fell through to the generic
     * ~oid form.
     */
    public void testPolicyConstraintsIntCoded()
        throws Exception
    {
        checkPolicyConstraints(BigInteger.valueOf(0), BigInteger.valueOf(3), "3006800100810103");
        checkPolicyConstraints(BigInteger.valueOf(5), null, "3003800105");
        checkPolicyConstraints(null, BigInteger.valueOf(0), "3003810100");
        checkPolicyConstraints(BigInteger.valueOf(128), BigInteger.valueOf(Long.MAX_VALUE),
            "300e8002008081087fffffffffffffff");

        // a CBOR uint goes up to 2^64-1
        BigInteger two64 = BigInteger.valueOf(1).shiftLeft(64);
        checkPolicyConstraints(two64.shiftRight(1), two64.subtract(BigInteger.valueOf(1)),
            "301680090080000000000000008109" + "00ffffffffffffffff");

        // 2^64 needs the generic form
        Extensions x509Extensions = new Extensions(new Extension(Extension.policyConstraints, true,
            new PolicyConstraints(null, two64).getEncoded(ASN1Encoding.DER)));
        C509Extensions extensions = C509Extensions.fromX509Extensions(x509Extensions);
        assertNull(extensions.getExtension(0).getRegistryValue());
        assertEquals(x509Extensions, extensions.toX509Extensions());

        checkPolicyConstraintsRejected(BigInteger.valueOf(-1));
        checkPolicyConstraintsRejected(two64.negate());
    }

    private void checkPolicyConstraintsRejected(BigInteger require)
        throws Exception
    {
        ByteArrayOutputStream bOut = new ByteArrayOutputStream();
        CBOREncoder out = new CBOREncoder(bOut);
        out.writeArrayHeader(2);
        out.writeInteger(require);
        out.writeNull();

        try
        {
            C509Certificate.create(extensionTBS(C509ExtensionType.POLICY_CONSTRAINTS, bOut.toByteArray()),
                new byte[64]);
            fail("PolicyConstraints value accepted: " + require);
        }
        catch (IOException e)
        {
            assertEquals("CBOR major type 0 expected, found 1", e.getMessage());
        }
    }

    /*
     * Section 3.3: InhibitAnyPolicy = uint, so the int-coded form goes up to 2^64-1.
     */
    public void testInhibitAnyPolicyIntCoded()
        throws Exception
    {
        checkInhibitAnyPolicy("00", "020100");
        checkInhibitAnyPolicy("1880", "02020080");
        checkInhibitAnyPolicy("1b7fffffffffffffff", "02087fffffffffffffff");
        checkInhibitAnyPolicy("1b8000000000000000", "0209008000000000000000");
        checkInhibitAnyPolicy("1bffffffffffffffff", "020900ffffffffffffffff");

        // 2^64 needs the generic form
        Extensions x509Extensions = new Extensions(new Extension(Extension.inhibitAnyPolicy, true,
            Hex.decode("0209010000000000000000")));
        C509Extensions extensions = C509Extensions.fromX509Extensions(x509Extensions);
        assertNull(extensions.getExtension(0).getRegistryValue());
        assertEquals(x509Extensions, extensions.toX509Extensions());

        try
        {
            C509Certificate.create(extensionTBS(C509ExtensionType.INHIBIT_ANY_POLICY, Hex.decode("20")), new byte[64]);
            fail("negative InhibitAnyPolicy value accepted");
        }
        catch (IOException e)
        {
            assertEquals("CBOR major type 0 expected, found 1", e.getMessage());
        }
    }

    private void checkInhibitAnyPolicy(String cborValue, String expectedDER)
        throws Exception
    {
        // RFC 5280 sec. 4.2.1.14: the extension MUST be critical
        Extensions x509Extensions = new Extensions(new Extension(Extension.inhibitAnyPolicy, true,
            Hex.decode(expectedDER)));

        C509Extensions extensions = C509Extensions.fromX509Extensions(x509Extensions);
        assertEquals(Long.valueOf(C509ExtensionType.INHIBIT_ANY_POLICY), extensions.getExtension(0).getRegistryValue());
        assertEquals(x509Extensions, extensions.toX509Extensions());

        byte[] tbsEncoding = extensionTBS(C509ExtensionType.INHIBIT_ANY_POLICY, Hex.decode(cborValue));
        assertTrue(Arrays.areEqual(tbsEncoding, nativeTBS(x509Extensions)));

        C509Certificate cert = C509Certificate.create(tbsEncoding, new byte[64]);
        assertEquals(x509Extensions, C509Certificate.getInstance(cert.getEncoded()).getExtensions().toX509Extensions());
    }

    private void checkPolicyConstraints(BigInteger require, BigInteger inhibit, String expectedDER)
        throws Exception
    {
        // the codec builds the value with PolicyConstraints too, so pin the DER independently
        byte[] extnValue = new PolicyConstraints(require, inhibit).getEncoded(ASN1Encoding.DER);
        assertEquals(expectedDER, Hex.toHexString(extnValue));

        // RFC 5280 sec. 4.2.1.11: the extension MUST be critical
        Extensions x509Extensions = new Extensions(new Extension(Extension.policyConstraints, true, extnValue));

        C509Extensions extensions = C509Extensions.fromX509Extensions(x509Extensions);
        assertEquals(Long.valueOf(C509ExtensionType.POLICY_CONSTRAINTS), extensions.getExtension(0).getRegistryValue());
        assertEquals(x509Extensions, extensions.toX509Extensions());

        byte[] tbsEncoding = nativeTBS(x509Extensions);

        // the extensions field is the last of the ten TBS items: [ -28, [ uint / null, uint / null ] ]
        CBORDecoder in = new CBORDecoder(tbsEncoding);
        for (int i = 0; i != 9; i++)
        {
            in.readEncodedItem();
        }
        assertEquals(2, in.readArrayHeader());
        assertEquals(-C509ExtensionType.POLICY_CONSTRAINTS, in.readInteger());
        assertEquals(2, in.readArrayHeader());
        checkUintOrNull(in, require);
        checkUintOrNull(in, inhibit);
        in.expectEnd();

        C509Certificate cert = C509Certificate.create(tbsEncoding, new byte[64]);
        assertEquals(x509Extensions, C509Certificate.getInstance(cert.getEncoded()).getExtensions().toX509Extensions());
    }

    private void checkUintOrNull(CBORDecoder in, BigInteger value)
        throws IOException
    {
        if (value == null)
        {
            in.readNull();
        }
        else
        {
            assertEquals(value, in.readBigInteger());
        }
    }

    /*
     * Section 3.3: BasicConstraints = int, so a pathLenConstraint has the int-coded form up
     * to 2^64-1. One beyond the range of a Java int used to be written in the generic ~oid
     * form, which a natively signed certificate may not use, and a certificate carrying it
     * int-coded was refused.
     */
    public void testBasicConstraintsIntCoded()
        throws Exception
    {
        BigInteger two64 = BigInteger.valueOf(1).shiftLeft(64);

        checkBasicConstraints(new DERSequence(), BigInteger.valueOf(-2));
        checkBasicConstraints(new DERSequence(ASN1Boolean.TRUE), BigInteger.valueOf(-1));
        checkPathLenConstraint(BigInteger.valueOf(0));
        checkPathLenConstraint(BigInteger.valueOf(Integer.MAX_VALUE));
        checkPathLenConstraint(BigInteger.valueOf(1L << 31));
        checkPathLenConstraint(BigInteger.valueOf(Long.MAX_VALUE));
        checkPathLenConstraint(two64.subtract(BigInteger.valueOf(1)));

        // no CBOR int can carry 2^64, so it still takes the generic form
        Extensions x509Extensions = basicConstraints(new DERSequence(ASN1Boolean.TRUE, new ASN1Integer(two64)));
        C509Extensions extensions = C509Extensions.fromX509Extensions(x509Extensions);
        assertNull(extensions.getExtension(0).getRegistryValue());
        assertEquals(x509Extensions, extensions.toX509Extensions());
        // which a natively signed certificate may not use for a registered extension
        try
        {
            nativeTBS(x509Extensions);
            fail("natively signed certificate with a pathLenConstraint of 2^64 accepted");
        }
        catch (IOException e)
        {
            assertEquals("extension 2.5.29.19 cannot use its specific CBOR encoding and so cannot appear"
                + " in a natively signed certificate", e.getMessage());
        }

        // negative values other than -1 and -2 have no meaning, including one that narrows to -1 as an int
        checkBasicConstraintsRejected(BigInteger.valueOf(-3));
        checkBasicConstraintsRejected(BigInteger.valueOf(-1 - (1L << 32)));
        checkBasicConstraintsRejected(two64.negate());
    }

    private void checkPathLenConstraint(BigInteger pathLen)
        throws Exception
    {
        checkBasicConstraints(new DERSequence(ASN1Boolean.TRUE, new ASN1Integer(pathLen)), pathLen);
    }

    private void checkBasicConstraints(DERSequence value, BigInteger expected)
        throws Exception
    {
        Extensions x509Extensions = basicConstraints(value);

        C509Extensions extensions = C509Extensions.fromX509Extensions(x509Extensions);
        assertEquals(Long.valueOf(C509ExtensionType.BASIC_CONSTRAINTS), extensions.getExtension(0).getRegistryValue());
        assertEquals(x509Extensions, extensions.toX509Extensions());

        // built by hand, so that the encoder and the decoder are each checked against the draft's form
        byte[] tbsEncoding = basicConstraintsTBS(expected);
        assertTrue(Arrays.areEqual(tbsEncoding, nativeTBS(x509Extensions)));

        C509Certificate cert = C509Certificate.create(tbsEncoding, new byte[64]);
        assertEquals(x509Extensions, C509Certificate.getInstance(cert.getEncoded()).getExtensions().toX509Extensions());
    }

    private void checkBasicConstraintsRejected(BigInteger value)
        throws Exception
    {
        try
        {
            C509Certificate.create(basicConstraintsTBS(value), new byte[64]);
            fail("BasicConstraints value accepted: " + value);
        }
        catch (IOException e)
        {
            assertEquals("malformed C509 BasicConstraints value: " + value, e.getMessage());
        }
    }

    private Extensions basicConstraints(DERSequence value)
        throws IOException
    {
        return new Extensions(new Extension(Extension.basicConstraints, true, value.getEncoded(ASN1Encoding.DER)));
    }

    private byte[] basicConstraintsTBS(BigInteger value)
        throws Exception
    {
        ByteArrayOutputStream bOut = new ByteArrayOutputStream();
        new CBOREncoder(bOut).writeInteger(value);
        return extensionTBS(C509ExtensionType.BASIC_CONSTRAINTS, bOut.toByteArray());
    }

    /*
     * The TBS items with an extensions field of [ -type, value ]: a single critical, int-coded extension.
     */
    private byte[] extensionTBS(int type, byte[] value)
        throws Exception
    {
        ByteArrayOutputStream bOut = new ByteArrayOutputStream();
        CBOREncoder out = new CBOREncoder(bOut);
        CBORDecoder in = new CBORDecoder(nativeTBS(basicConstraints(new DERSequence())));
        for (int i = 0; i != 9; i++)
        {
            out.writeEncoded(in.readEncodedItem());
        }
        out.writeArrayHeader(2);
        out.writeInteger(-type);
        out.writeEncoded(value);
        return bOut.toByteArray();
    }

    /*
     * The A.1 certificate's fields under Ed25519, whose signature is a plain 64-byte string.
     */
    private byte[] nativeTBS(Extensions x509Extensions)
        throws Exception
    {
        TBSCertificate tbs = Certificate.getInstance(vector("a1_x509")).getTBSCertificate();
        return C509Certificate.createTBSCertificate(C509Certificate.TYPE_NATIVE,
            tbs.getSerialNumber().getValue(), new AlgorithmIdentifier(EdECObjectIdentifiers.id_Ed25519),
            tbs.getIssuer(), tbs.getStartDate().getDate(),
            tbs.getEndDate().getDate(), tbs.getSubject(), tbs.getSubjectPublicKeyInfo(), x509Extensions,
            C509ConversionOptions.DEFAULT);
    }

    public void testMalformedCertificatesRejected()
        throws Exception
    {
        byte[] good = vector("a1_c509_reencoded");

        // truncated at every prefix length must fail cleanly with an IOException
        for (int len = 0; len != good.length; len++)
        {
            byte[] truncated = Arrays.copyOfRange(good, 0, len);
            try
            {
                C509Certificate.getInstance(truncated);
                fail("truncated certificate accepted at length " + len);
            }
            catch (IOException e)
            {
                // expected
            }
        }

        // trailing garbage
        expectRejected(Arrays.append(good, (byte)0), "trailing data");

        // unknown certificate type (array with first element 4)
        byte[] wrongType = Arrays.clone(good);
        wrongType[1] = 0x04;
        expectRejected(wrongType, "unknown certificate type");

        // serial number with a leading zero octet is not a valid ~biguint
        byte[] paddedSerial = Hex.decode(
            "8B" + "03" + "440001F50D" + Hex.toHexString(Arrays.copyOfRange(good, 6, good.length)));
        expectRejected(paddedSerial, "serial number with leading zero");
    }

    public void testNotAfterMustUseNullFor9999()
        throws Exception
    {
        // take the A.2 vector (which has notAfter = null) and replace the null with
        // the equivalent uint 253402300799 (0x3AFFF44080FF... actually 1B 0000003AFFF4417F)
        byte[] good = vector("a2_c509_reencoded");
        int nullIndex = -1;
        // the notAfter null is the byte 0xF6 following the 5-byte notBefore item
        // (1A 5C 52 DC 0C); find that pattern
        byte[] pattern = Hex.decode("1A5C52DC0CF6");
        for (int i = 0; i < good.length - pattern.length; i++)
        {
            boolean match = true;
            for (int j = 0; j != pattern.length; j++)
            {
                if (good[i + j] != pattern[j])
                {
                    match = false;
                    break;
                }
            }
            if (match)
            {
                nullIndex = i + 5;
                break;
            }
        }
        assertTrue(nullIndex > 0);
        byte[] modified = new byte[good.length + 8];
        System.arraycopy(good, 0, modified, 0, nullIndex);
        byte[] uint9999 = Hex.decode("1B0000003AFFF4417F");
        System.arraycopy(uint9999, 0, modified, nullIndex, uint9999.length);
        System.arraycopy(good, nullIndex + 1, modified, nullIndex + uint9999.length,
            good.length - nullIndex - 1);
        expectRejected(modified, "notAfter 99991231235959Z as uint");
    }

    public void testValidityOutsideX509TimeDomainRejected()
        throws Exception
    {
        byte[] good = vector("a1_c509_reencoded");
        C509Certificate cert = C509Certificate.getInstance(good);

        // adding 2^61 seconds moves a validity value by 125 * 2^64 milliseconds, so an
        // accepted value would convert to the very millisecond the original did: the
        // reconstructed X.509 date, the signed DER TBSCertificate and the issuer
        // signature would all be unchanged, while a validity decision taken on the raw
        // seconds saw an expiry roughly 73 billion years out
        long wrapDelta = 1L << 61;
        assertEquals(0L, wrapDelta * 1000);
        expectRejected(withValidityField(good, 5, cert.getNotAfter() + wrapDelta),
            "notAfter displaced by 2^61 seconds");
        expectRejected(withValidityField(good, 4, cert.getNotBefore() + wrapDelta),
            "notBefore displaced by 2^61 seconds");

        // one second past 99991231235959Z is the first value with no X.509 meaning
        expectRejected(withValidityField(good, 4, C509Certificate.NO_EXPIRATION_DATE + 1),
            "notBefore after 99991231235959Z");
        expectRejected(withValidityField(good, 5, C509Certificate.NO_EXPIRATION_DATE + 1),
            "notAfter after 99991231235959Z");

        // the largest value CBOR can carry, and the largest a Java long can hold
        expectRejected(withValidityField(good, 5, Long.MAX_VALUE), "notAfter of 2^63-1");

        // 99991231235959Z itself stays representable as a notBefore; as a notAfter it
        // must take the null encoding, which testNotAfterMustUseNullFor9999 covers.
        // The draft states no ordering requirement, so notBefore > notAfter is left to
        // the validity decision, which simply never holds.
        C509Certificate atLimit = C509Certificate.getInstance(
            withValidityField(good, 4, C509Certificate.NO_EXPIRATION_DATE));
        assertEquals(C509Certificate.NO_EXPIRATION_DATE, atLimit.getNotBefore());
        assertEquals(253402300799000L, C509Certificate.toDate(C509Certificate.NO_EXPIRATION_DATE).getTime());
    }

    public void testGeneratedValidityBoundedToX509TimeDomain()
        throws Exception
    {
        // the generation path applies the same bound, so no caller can mint a validity
        // value the parse path would refuse to read back
        TBSCertificate tbs = Certificate.getInstance(vector("a1_x509")).getTBSCertificate();
        try
        {
            C509Certificate.createTBSCertificate(C509Certificate.TYPE_REENCODED_X509,
                tbs.getSerialNumber().getValue(), tbs.getSignature(), tbs.getIssuer(),
                new Date((C509Certificate.NO_EXPIRATION_DATE + 1) * 1000L), tbs.getEndDate().getDate(),
                tbs.getSubject(), tbs.getSubjectPublicKeyInfo(), tbs.getExtensions(),
                C509ConversionOptions.DEFAULT);
            fail("accepted a validityNotBefore after 99991231235959Z");
        }
        catch (IOException e)
        {
            assertEquals("validityNotBefore must not be after 9999-12-31T23:59:59Z", e.getMessage());
        }

        try
        {
            C509Certificate.toDate(C509Certificate.NO_EXPIRATION_DATE + 1);
            fail("converted a validity value outside the X.509 time domain");
        }
        catch (IllegalArgumentException e)
        {
            assertEquals("validity value outside the X.509 time domain: 253402300800", e.getMessage());
        }
    }

    /**
     * Re-encode a C509 certificate with the CBOR item at the given index of the
     * certificate array replaced by an unsigned integer, leaving every other item,
     * including the issuer signature, exactly as it was.
     */
    private static byte[] withValidityField(byte[] encoding, int index, long seconds)
        throws IOException
    {
        CBORDecoder in = new CBORDecoder(encoding);
        int count = in.readArrayHeader();
        byte[][] items = new byte[count][];
        for (int i = 0; i != count; i++)
        {
            items[i] = in.readEncodedItem();
        }
        in.expectEnd();

        ByteArrayOutputStream bOut = new ByteArrayOutputStream();
        CBOREncoder out = new CBOREncoder(bOut);
        out.writeArrayHeader(count);
        for (int i = 0; i != count; i++)
        {
            if (i == index)
            {
                out.writeUnsignedInteger(seconds);
            }
            else
            {
                out.writeEncoded(items[i]);
            }
        }
        return bOut.toByteArray();
    }

    public void testCertificationRequestTemplateRoundTrip()
        throws Exception
    {
        // no worked example exists in the draft appendices yet, so this pins the
        // encode/parse round trip of a template exercising every field form
        org.bouncycastle.cbor.c509.C509CertificationRequestTemplate template =
            new org.bouncycastle.cbor.c509.C509CertificationRequestTemplate(
                org.bouncycastle.cbor.c509.C509CertificationRequestTemplate.TYPE_SIMPLE,
                new int[]{ 2, 3 },
                new org.bouncycastle.cbor.c509.C509AlgorithmIdentifier[]
                    { org.bouncycastle.cbor.c509.C509AlgorithmIdentifier.forSignatureAlgorithm(
                        C509SignatureAlgorithm.getAlgorithmIdentifier(C509SignatureAlgorithm.ECDSA_WITH_SHA256)) },
                new org.bouncycastle.cbor.c509.C509CertificationRequestTemplate.RDNAttributeTemplate[]
                    {
                        new org.bouncycastle.cbor.c509.C509CertificationRequestTemplate.RDNAttributeTemplate(
                            C509AttributeType.COMMON_NAME, 1, 1, null),
                        new org.bouncycastle.cbor.c509.C509CertificationRequestTemplate.RDNAttributeTemplate(
                            C509AttributeType.ORGANIZATION, 0, 1, Hex.decode("6161")) // the CBOR text string "a"
                    },
                new org.bouncycastle.cbor.c509.C509AlgorithmIdentifier[]
                    { org.bouncycastle.cbor.c509.C509AlgorithmIdentifier.forPublicKeyAlgorithm(
                        C509PublicKeyAlgorithm.getAlgorithmIdentifier(C509PublicKeyAlgorithm.EC_SECP256R1)) },
                new org.bouncycastle.cbor.c509.C509CertificationRequestTemplate.ExtensionTemplate[]
                    {
                        new org.bouncycastle.cbor.c509.C509CertificationRequestTemplate.ExtensionTemplate(
                            C509ExtensionType.KEY_USAGE, false, Hex.decode("01"))
                    });

        byte[] encoding = template.getEncoded();
        org.bouncycastle.cbor.c509.C509CertificationRequestTemplate parsed =
            org.bouncycastle.cbor.c509.C509CertificationRequestTemplate.getInstance(encoding);
        assertTrue(Arrays.areEqual(encoding, parsed.getEncoded()));
        assertEquals(2, parsed.getCertificationRequestTypes().length);
        assertEquals(2, parsed.getSubjectTemplate().length);
        assertNull(parsed.getSubjectTemplate()[0].getValueEncoding());
        assertEquals(1, parsed.getExtensionsTemplate().length);
        assertFalse(parsed.getExtensionsTemplate()[0].isOptional());
    }

    public void testMalformedECDSASignatureComponents()
        throws Exception
    {
        // an ECDSA-declared certificate whose signature SEQUENCE holds a non-INTEGER
        // element must be reported by the signature value codec itself, not leak an
        // unchecked exception to the outer conversion boundary
        Certificate good = Certificate.getInstance(vector("a1_x509"));
        org.bouncycastle.asn1.ASN1EncodableVector v;
        v = new org.bouncycastle.asn1.ASN1EncodableVector();
        v.add(good.getTBSCertificate());
        v.add(good.getSignatureAlgorithm());
        v.add(new org.bouncycastle.asn1.DERBitString(new org.bouncycastle.asn1.DERSequence(
            new org.bouncycastle.asn1.ASN1Encodable[]{
                new org.bouncycastle.asn1.DEROctetString(new byte[4]),
                new org.bouncycastle.asn1.ASN1Integer(1) }).getEncoded()));
        byte[] malformed = new org.bouncycastle.asn1.DERSequence(v).getEncoded();

        try
        {
            C509Certificate.fromX509Certificate(malformed);
            fail("malformed ECDSA signature accepted");
        }
        catch (IOException e)
        {
            assertEquals("malformed ECDSA signature value", e.getMessage());
        }

        // and a negative r: per RFC 3279 sec. 2.2.3 the components are INTEGERs, so a
        // negative one must be rejected as malformed rather than reinterpreted unsigned
        v = new org.bouncycastle.asn1.ASN1EncodableVector();
        v.add(good.getTBSCertificate());
        v.add(good.getSignatureAlgorithm());
        v.add(new org.bouncycastle.asn1.DERBitString(new org.bouncycastle.asn1.DERSequence(
            new org.bouncycastle.asn1.ASN1Encodable[]{
                new org.bouncycastle.asn1.ASN1Integer(-1),
                new org.bouncycastle.asn1.ASN1Integer(1) }).getEncoded()));
        byte[] negativeR = new org.bouncycastle.asn1.DERSequence(v).getEncoded();

        try
        {
            C509Certificate.fromX509Certificate(negativeR);
            fail("negative ECDSA signature component accepted");
        }
        catch (IOException e)
        {
            assertEquals("malformed ECDSA signature value", e.getMessage());
        }

        // r = 0 is structurally well-formed DER but can never be a valid ECDSA
        // component (r, s >= 1): rejected at the transcoding boundary rather than
        // left for a verifier to discover
        v = new org.bouncycastle.asn1.ASN1EncodableVector();
        v.add(good.getTBSCertificate());
        v.add(good.getSignatureAlgorithm());
        v.add(new org.bouncycastle.asn1.DERBitString(new org.bouncycastle.asn1.DERSequence(
            new org.bouncycastle.asn1.ASN1Encodable[]{
                new org.bouncycastle.asn1.ASN1Integer(0),
                new org.bouncycastle.asn1.ASN1Integer(1) }).getEncoded()));
        byte[] zeroR = new org.bouncycastle.asn1.DERSequence(v).getEncoded();

        try
        {
            C509Certificate.fromX509Certificate(zeroR);
            fail("zero ECDSA signature component accepted");
        }
        catch (IOException e)
        {
            assertEquals("malformed ECDSA signature value", e.getMessage());
        }

        // and the decode direction: a C509 certificate whose r || s halves are zero
        // must be rejected on parse
        byte[] zeroSig = vector("a1_c509_reencoded");
        java.util.Arrays.fill(zeroSig, zeroSig.length - 64, zeroSig.length, (byte)0);
        try
        {
            C509Certificate.getInstance(zeroSig);
            fail("zero r || s halves accepted");
        }
        catch (IOException e)
        {
            assertEquals("malformed ECDSA signature value", e.getMessage());
        }
    }

    public void testMutationalRobustness()
        throws Exception
    {
        // every random single-byte mutation of a valid certificate must either parse
        // or be rejected with an IOException - never any other exception type
        String[] names = new String[]{ "a1_c509_reencoded", "a1_c509_native", "a2_c509_reencoded",
            "a3_c509_reencoded", "a4_c509_reencoded", "a5_c509_reencoded" };
        java.util.Random random = new java.util.Random(1234567L);
        for (int n = 0; n != names.length; n++)
        {
            byte[] good = vector(names[n]);
            for (int iter = 0; iter != 2000; iter++)
            {
                byte[] mutated = Arrays.clone(good);
                int mutations = 1 + random.nextInt(4);
                for (int m = 0; m != mutations; m++)
                {
                    mutated[random.nextInt(mutated.length)] = (byte)random.nextInt(256);
                }
                try
                {
                    C509Certificate cert = C509Certificate.getInstance(mutated);
                    // accepted mutations must still re-encode to themselves
                    assertTrue(Arrays.areEqual(mutated, cert.getEncoded()));
                }
                catch (IOException e)
                {
                    // the only acceptable failure at a decode boundary
                }
            }
        }
    }

    private void expectRejected(byte[] encoding, String description)
    {
        try
        {
            C509Certificate.getInstance(encoding);
            fail("accepted " + description);
        }
        catch (IOException e)
        {
            // expected
        }
    }
}
