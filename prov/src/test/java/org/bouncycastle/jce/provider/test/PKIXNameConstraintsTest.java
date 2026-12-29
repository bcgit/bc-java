package org.bouncycastle.jce.provider.test;

import java.math.BigInteger;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DERIA5String;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.RFC4519Style;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralSubtree;
import org.bouncycastle.asn1.x509.OtherName;
import org.bouncycastle.jce.provider.PKIXNameConstraintValidator;
import org.bouncycastle.jce.provider.PKIXNameConstraintValidatorException;
import org.bouncycastle.util.Properties;
import org.bouncycastle.util.test.SimpleTest;

/**
 * Test class for {@link PKIXNameConstraintValidator}.
 * <p>
 * The field testXYZ is the name to test.
 * <p>
 * The field testXYZIsConstraint must be tested if it is permitted and excluded.
 * <p>
 * The field testXYZIsNotConstraint must be tested if it is not permitted and
 * not excluded.
 * <p>
 * Furthermore there are tests for the intersection and union of test names.
 * 
 */
public class PKIXNameConstraintsTest
    extends SimpleTest
{

    private final static String testEmail = "test@abc.test.com";

    private final static String testEmailIsConstraint[] =
    { "test@abc.test.com", "abc.test.com", ".test.com" };

    private final static String testEmailIsNotConstraint[] =
    { ".abc.test.com", "www.test.com", "test1@abc.test.com", "bc.test.com" };

    private final static String email1[] =
    { "test@test.com", "test@test.com", "test@test.com", "test@abc.test.com",
            "test@test.com", "test@test.com", ".test.com", ".test.com",
            ".test.com", ".test.com", "test.com", "abc.test.com",
            "abc.test1.com", "test.com", "test.com", ".test.com" };

    private final static String email2[] =
    { "test@test.abc.com", "test@test.com", ".test.com", ".test.com",
            "test.com", "test1.com", "test@test.com", ".test.com",
            ".test1.com", "test.com", "test.com", ".test.com", ".test.com",
            "test1.com", ".test.com", "abc.test.com" };

    private final static String emailintersect[] =
    { null, "test@test.com", null, "test@abc.test.com", "test@test.com", null,
            null, ".test.com", null, null, "test.com", "abc.test.com", null,
            null, null, "abc.test.com" };

    private final static String emailunion[][] =
    {
    { "test@test.com", "test@test.abc.com" },
    { "test@test.com" },
    { "test@test.com", ".test.com" },
    { ".test.com" },
    { "test.com" },
    { "test@test.com", "test1.com" },
    { ".test.com", "test@test.com" },
    { ".test.com" },
    { ".test.com", ".test1.com" },
    { ".test.com", "test.com" },
    { "test.com" },
    { ".test.com" },
    { ".test.com", "abc.test1.com" },
    { "test1.com", "test.com" },
    { ".test.com", "test.com" },
    { ".test.com" } };

    private final static String[] dn1 =
    { "O=test org, OU=test org unit, CN=John Doe" };

    private final static String[] dn2 =
    { "O=test org, OU=test org unit" };

    private final static String[][] dnUnion =
    {
    { "O=test org, OU=test org unit" } };

    private final static String[] dnIntersection =
    { "O=test org, OU=test org unit, CN=John Doe" };

    // Note: In BC text conversion is ISO format - IETF starts at the back.
    private final static String testDN = "O=test org, OU=test org unit, CN=John Doe";

    private final static String testDNIsConstraint[] =
    {
        "O=test org, OU=test org unit",
        "O=test org, OU=test org unit, CN=John Doe",
    };

    private final static String testDNIsNotConstraint[] =
    {
        "O=test org, OU=test org unit, CN=John Doe2",
        "O=test org, OU=test org unit2",
        "O=test org, OU=test org unit, CN=John Doe, L=USA"
    };

    private final static String testDNS = "abc.test.com";

    private final static String testDNSIsConstraint[] =
    { "test.com", "abc.test.com", "test.com" };

    private final static String testDNSIsNotConstraint[] =
    { "wwww.test.com", "ww.test.com", "www.test.com" };

    private final static String dns1[] =
    { "www.test.de", "www.test1.de", "www.test.de" };

    private final static String dns2[] =
    { "test.de", "www.test.de", "www.test.de" };

    private final static String dnsintersect[] =
    { "www.test.de", null, "www.test.de" };

    private final static String dnsunion[][] =
    {
    { "test.de" },
    { "www.test1.de", "www.test.de" },
    { "www.test.de" } };

    private final static String testURI = "http://karsten:password@abc.test.com:8080";

    private final static String testURIIsConstraint[] =
    { "abc.test.com", ".test.com" };

    private final static String testURIIsNotConstraint[] =
    { "xyz.test.com", ".abc.test.com" };

    private final static String uri1[] =
    { "www.test.de", ".test.de", "test1.de", ".test.de" };

    private final static String uri2[] =
    { "test.de", "www.test.de", "test1.de", ".test.de" };

    private final static String uriintersect[] =
    { null, "www.test.de", "test1.de", ".test.de" };

    private final static String uriunion[][] =
    {
    { "www.test.de", "test.de" },
    { ".test.de" },
    { "test1.de" },
    { ".test.de" } };

    private final static byte[] testIP =

    { (byte) 192, (byte) 168, 1, 2 };

    private final static byte[][] testIPIsConstraint =
    {
    { (byte) 192, (byte) 168, 1, 1, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, 0 },
    { (byte) 192, (byte) 168, 1, 1, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, 4 } };

    private final static byte[][] testIPIsNotConstraint =
    {
    { (byte) 192, (byte) 168, 3, 1, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, 2 },
    { (byte) 192, (byte) 168, 1, 1, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, 3 } };

    private final static byte[][] ip1 =
    {
            { (byte) 192, (byte) 168, 1, 1, (byte) 0xFF, (byte) 0xFF,
                    (byte) 0xFE, (byte) 0xFF },
            { (byte) 192, (byte) 168, 1, 1, (byte) 0xFF, (byte) 0xFF,
                    (byte) 0xFF, (byte) 0xFF },
            { (byte) 192, (byte) 168, 1, 1, (byte) 0xFF, (byte) 0xFF,
                    (byte) 0xFF, (byte) 0x00 } };

    private final static byte[][] ip2 =
    {
            { (byte) 192, (byte) 168, 0, 1, (byte) 0xFF, (byte) 0xFF,
                    (byte) 0xFC, 3 },
            { (byte) 192, (byte) 168, 1, 1, (byte) 0xFF, (byte) 0xFF,
                    (byte) 0xFF, (byte) 0xFF },
            { (byte) 192, (byte) 168, 0, 1, (byte) 0xFF, (byte) 0xFF,
                    (byte) 0xFF, (byte) 0x00 } };

    private final static byte[][] ipintersect =
    {
            { (byte) 192, (byte) 168, 0, 1, (byte) 0xFF, (byte) 0xFF,
                    (byte) 0xFE, (byte) 0xFF },
            { (byte) 192, (byte) 168, 1, 1, (byte) 0xFF, (byte) 0xFF,
                    (byte) 0xFF, (byte) 0xFF }, null };

    private final static byte[][][] ipunion =
    {
            {
                    { (byte) 192, (byte) 168, 1, 1, (byte) 0xFF, (byte) 0xFF,
                            (byte) 0xFE, (byte) 0xFF },
                    { (byte) 192, (byte) 168, 0, 1, (byte) 0xFF, (byte) 0xFF,
                            (byte) 0xFC, 3 } },
            {
            { (byte) 192, (byte) 168, 1, 1, (byte) 0xFF, (byte) 0xFF,
                    (byte) 0xFF, (byte) 0xFF } },
            {
                    { (byte) 192, (byte) 168, 1, 1, (byte) 0xFF, (byte) 0xFF,
                            (byte) 0xFF, (byte) 0x00 },
                    { (byte) 192, (byte) 168, 0, 1, (byte) 0xFF, (byte) 0xFF,
                            (byte) 0xFF, (byte) 0x00 } } };

    public String getName()
    {
        return "PKIXNameConstraintsTest";
    }

    public void performTest() throws Exception
    {
        testConstraints(GeneralName.rfc822Name, testEmail,
            testEmailIsConstraint, testEmailIsNotConstraint, email1, email2,
            emailunion, emailintersect);
        testConstraints(GeneralName.dNSName, testDNS, testDNSIsConstraint,
            testDNSIsNotConstraint, dns1, dns2, dnsunion, dnsintersect);
        testConstraints(GeneralName.directoryName, testDN, testDNIsConstraint,
            testDNIsNotConstraint, dn1, dn2, dnUnion, dnIntersection);
        testConstraints(GeneralName.uniformResourceIdentifier, testURI,
            testURIIsConstraint, testURIIsNotConstraint, uri1, uri2, uriunion,
            uriintersect);
        testConstraints(GeneralName.iPAddress, testIP, testIPIsConstraint,
            testIPIsNotConstraint, ip1, ip2, ipunion, ipintersect);

        PKIXNameConstraintValidator constraintValidator = new PKIXNameConstraintValidator();
        constraintValidator.intersectPermittedSubtree(new GeneralSubtree(
            new GeneralName(GeneralName.directoryName, new X500Name(RFC4519Style.INSTANCE, "ou=permittedSubtree1, o=Test Certificates 2011, c=US"))));
        constraintValidator.checkPermitted(new GeneralName(GeneralName.directoryName, new X500Name(RFC4519Style.INSTANCE, "cn=Valid DN nameConstraints EE Certificate Test1, ou=permittedSubtree1, o=Test Certificates 2011, c=US")));

        GeneralName name = new GeneralName(GeneralName.otherName, new OtherName(new ASN1ObjectIdentifier("1.1"), DERNull.INSTANCE));
        GeneralSubtree subtree = new GeneralSubtree(name);

        PKIXNameConstraintValidator validator = new PKIXNameConstraintValidator();
        validator.intersectPermittedSubtree(subtree);

        name = new GeneralName(GeneralName.otherName, new OtherName(new ASN1ObjectIdentifier("1.1"), DERNull.INSTANCE));
        subtree = new GeneralSubtree(name);

        validator = new PKIXNameConstraintValidator();
        validator.intersectPermittedSubtree(subtree);
        validator.addExcludedSubtree(subtree);

        try
        {
            validator.checkExcluded(name);
        }
        catch (PKIXNameConstraintValidatorException e)
        {
            isEquals("OtherName is from an excluded subtree.", e.getMessage());
        }

        try
        {
            validator.checkPermitted(name);
        }
        catch (PKIXNameConstraintValidatorException e)
        {
            fail(e.getMessage());
        }

        testTrailingDotBypass();
        testDirectoryNamePrefixBypass();
        testUriHostExtractionBypass();
        testIPv4MappedAddressBypass();
        testQuotedLocalPartEmailBypass();
        testSmtpUTF8MailboxEmailConstraints();
        testEmptyLabelRefused();
        testEmailNotAMailboxRefused();
        testWildcardExcludedDNS();
        testWildcardURIHostRefused();
        testPermittedIPRangesBounded();
        testMinimumAndMaximum();

        testSGP22LegacySerialNumber();
        testSGP22NameConstraints();
    }

    /**
     * RFC 1034 sec. 3.1 root-label trailing dot. A trailing '.' is legal in an rfc822Name, a dNSName
     * (RFC 5280 sec. 4.2.1.6) and a uniformResourceIdentifier host, and must be canonicalized away
     * uniformly across all three so it can't misalign the per-label compare and let a name escape an
     * excluded subtree.
     */
    private void testTrailingDotBypass() throws Exception
    {
        // rfc822Name: a trailing dot on the mail host must not escape the excluded bank.com subtree.
        isTrue("trailing-dot email must be caught by the excluded bank.com subtree",
            isExcluded(emailName("bank.com"), emailName("ceo@bank.com.")));

        // dNSName: exact and subdomain forms, including a dot-prefixed constraint.
        isTrue("exact host with a trailing dot must be caught",
            isExcluded(dnsName("example.com"), dnsName("example.com.")));
        isTrue("subdomain with a trailing dot must be caught",
            isExcluded(dnsName("example.com"), dnsName("foo.example.com.")));
        isTrue("subdomain with a trailing dot must be caught by a dot-prefixed constraint",
            isExcluded(dnsName(".example.com"), dnsName("foo.example.com.")));
        isTrue("a sibling domain must not be caught", !isExcluded(dnsName("example.com"), dnsName("notexample.com.")));

        // uniformResourceIdentifier: the host trailing dot is stripped like the dNSName path.
        isTrue("trailing-dot URI host must be caught by the excluded competitor.example subtree",
            isExcluded(uriName("competitor.example"), uriName("https://competitor.example./")));
    }

    /**
     * Each certificate's permitted iPAddress subtrees are intersected with those already held. Equal ranges
     * used to stay apart (a HashSet of byte arrays compares identity), so a chain whose CAs each permitted
     * m host-bit variants of one range grew the set as m to the power of the depth until memory ran out.
     * Equal ranges now collapse, and a set of distinct ranges is capped.
     */
    private void testPermittedIPRangesBounded() throws Exception
    {
        int m = 16;
        GeneralSubtree[] variants = new GeneralSubtree[m];
        for (int i = 0; i != m; i++)
        {
            // 10.0.0.i/255.0.0.0: host bits differ, every intersection is 10.0.0.0/8
            variants[i] = new GeneralSubtree(new GeneralName(GeneralName.iPAddress,
                new DEROctetString(new byte[]{ 10, 0, 0, (byte)i, (byte)255, 0, 0, 0 })));
        }

        PKIXNameConstraintValidator validator = new PKIXNameConstraintValidator();
        for (int level = 0; level != 6; level++)
        {
            validator.intersectPermittedSubtree(variants);
            // the first level stores the subtrees as given; from then on every intersection is 10.0.0.0/8
            isEquals("level " + level, level == 0 ? m : 1, permittedIPCount(validator));
        }
        validator.checkPermitted(new GeneralName(GeneralName.iPAddress, new DEROctetString(new byte[]{ 10, 1, 2, 3 })));

        // distinct ranges beyond the default cap of 4096 fail rather than grow
        GeneralSubtree[] distinct = new GeneralSubtree[4097];
        for (int i = 0; i != distinct.length; i++)
        {
            distinct[i] = new GeneralSubtree(new GeneralName(GeneralName.iPAddress,
                new DEROctetString(new byte[]{ 10, 0, (byte)(i >> 8), (byte)i, (byte)255, (byte)255, (byte)255, (byte)255 })));
        }
        try
        {
            new PKIXNameConstraintValidator().intersectPermittedSubtree(distinct);
            fail("4097 distinct permitted ranges accepted");
        }
        catch (IllegalStateException e)
        {
            isEquals("permitted iPAddress name constraints exceed 4096 ranges", e.getMessage());
        }

        // the cap follows the property, and a value that is not a positive integer falls back to the default
        System.setProperty(Properties.X509_MAX_NAME_CONSTRAINT_IP_RANGES, "10");
        try
        {
            GeneralSubtree[] eleven = new GeneralSubtree[11];
            System.arraycopy(distinct, 0, eleven, 0, 11);
            try
            {
                new PKIXNameConstraintValidator().intersectPermittedSubtree(eleven);
                fail("11 distinct permitted ranges accepted with a cap of 10");
            }
            catch (IllegalStateException e)
            {
                isEquals("permitted iPAddress name constraints exceed 10 ranges", e.getMessage());
            }

            System.setProperty(Properties.X509_MAX_NAME_CONSTRAINT_IP_RANGES, "-1");
            new PKIXNameConstraintValidator().intersectPermittedSubtree(eleven);
        }
        finally
        {
            System.getProperties().remove(Properties.X509_MAX_NAME_CONSTRAINT_IP_RANGES);
        }
    }

    private static int permittedIPCount(PKIXNameConstraintValidator validator) throws Exception
    {
        java.lang.reflect.Field delegate = PKIXNameConstraintValidator.class.getDeclaredField("validator");
        delegate.setAccessible(true);
        Object core = delegate.get(validator);
        java.lang.reflect.Field ips = core.getClass().getDeclaredField("permittedSubtreesIP");
        ips.setAccessible(true);
        return ((java.util.Set)ips.get(core)).size();
    }

    /**
     * RFC 5280 sec. 4.2.1.10: the minimum of a GeneralSubtree must be zero and its maximum absent. If
     * other values are given for a name form that appears in a subsequent certificate, they have to be
     * processed or the certificate rejected. They used to be ignored.
     */
    private void testMinimumAndMaximum() throws Exception
    {
        GeneralName[] names = new GeneralName[]{
            new GeneralName(GeneralName.otherName, new OtherName(new ASN1ObjectIdentifier("1.1"), DERNull.INSTANCE)),
            new GeneralName(GeneralName.rfc822Name, "user@example.test"),
            new GeneralName(GeneralName.dNSName, "example.test"),
            new GeneralName(new X500Name("CN=example")),
            new GeneralName(GeneralName.uniformResourceIdentifier, "http://example.test/"),
            new GeneralName(GeneralName.iPAddress, new DEROctetString(new byte[]{ 10, 0, 0, 1 }))
        };
        GeneralName[] permitted = new GeneralName[]{
            names[0],
            names[1],
            names[2],
            names[3],
            new GeneralName(GeneralName.uniformResourceIdentifier, "example.test"),
            new GeneralName(GeneralName.iPAddress,
                new DEROctetString(new byte[]{ 10, 0, 0, 0, (byte)255, 0, 0, 0 }))
        };
        GeneralName[] excluded = new GeneralName[]{
            new GeneralName(GeneralName.otherName, new OtherName(new ASN1ObjectIdentifier("1.2"), DERNull.INSTANCE)),
            new GeneralName(GeneralName.rfc822Name, "other.test"),
            new GeneralName(GeneralName.dNSName, "other.test"),
            new GeneralName(new X500Name("CN=other")),
            new GeneralName(GeneralName.uniformResourceIdentifier, "other.test"),
            new GeneralName(GeneralName.iPAddress,
                new DEROctetString(new byte[]{ 11, 0, 0, 0, (byte)255, 0, 0, 0 }))
        };
        BigInteger zero = BigInteger.valueOf(0);
        BigInteger one = BigInteger.valueOf(1);

        for (int i = 0; i != names.length; i++)
        {
            // control: the default, given or not
            checkDistance(names[i], new GeneralSubtree(permitted[i]), new GeneralSubtree(excluded[i]), true);
            checkDistance(names[i], new GeneralSubtree(permitted[i], zero, null),
                new GeneralSubtree(excluded[i], zero, null), true);

            checkDistance(names[i], new GeneralSubtree(permitted[i], one, null), null, false);
            checkDistance(names[i], new GeneralSubtree(permitted[i], null, zero), null, false);
            checkDistance(names[i], new GeneralSubtree(permitted[i], zero, one), null, false);
            checkDistance(names[i], null, new GeneralSubtree(excluded[i], one, null), false);
            checkDistance(names[i], null, new GeneralSubtree(excluded[i], null, one), false);

            // names of another form are not affected
            int other = (i + 1) % names.length;
            checkDistance(names[other], new GeneralSubtree(permitted[i], one, null),
                new GeneralSubtree(excluded[i], one, null), true);
        }

        // the email constraints also apply to an SmtpUTF8Mailbox
        GeneralName mailbox = new GeneralName(GeneralName.otherName,
            new OtherName(new ASN1ObjectIdentifier("1.3.6.1.5.5.7.8.9"), new DERUTF8String("user@example.test")));
        checkDistance(mailbox, new GeneralSubtree(permitted[1]), new GeneralSubtree(excluded[1]), true);
        checkDistance(mailbox, new GeneralSubtree(permitted[1], one, null), null, false);
        checkDistance(mailbox, null, new GeneralSubtree(excluded[1], one, null), false);

        // the subject and an email address in it
        PKIXNameConstraintValidator validator = new PKIXNameConstraintValidator();
        validator.intersectPermittedSubtree(new GeneralSubtree[]{
            new GeneralSubtree(permitted[1], one, null), new GeneralSubtree(permitted[3], one, null) });
        // an empty subject is not a name
        validator.checkExcludedDN(new DERSequence());
        try
        {
            validator.checkPermittedDN(ASN1Sequence.getInstance(names[3].getName()));
            fail("subject accepted with a minimum");
        }
        catch (PKIXNameConstraintValidatorException e)
        {
            isEquals("Name constraints with a minimum or maximum are not supported.", e.getMessage());
        }
        try
        {
            validator.checkPermittedEmail("user@example.test");
            fail("email accepted with a minimum");
        }
        catch (PKIXNameConstraintValidatorException e)
        {
            isEquals("Name constraints with a minimum or maximum are not supported.", e.getMessage());
        }

        isTrue("minimum not part of equals", !validator.equals(new PKIXNameConstraintValidator()));
    }

    private void checkDistance(GeneralName name, GeneralSubtree permitted, GeneralSubtree excluded, boolean accepted)
        throws Exception
    {
        PKIXNameConstraintValidator validator = new PKIXNameConstraintValidator();
        if (permitted != null)
        {
            validator.intersectPermittedSubtree(permitted);
        }
        if (excluded != null)
        {
            validator.addExcludedSubtree(excluded);
        }

        try
        {
            validator.checkPermitted(name);
            validator.checkExcluded(name);
            isTrue("name of type " + name.getTagNo() + " accepted with a minimum or maximum", accepted);
        }
        catch (PKIXNameConstraintValidatorException e)
        {
            isTrue("name of type " + name.getTagNo() + " refused: " + e.getMessage(), !accepted);
            isEquals("Name constraints with a minimum or maximum are not supported.", e.getMessage());
        }
    }

    /**
     * A dNSName with a wildcard in its leftmost label stands for every host one label below its
     * base, so it must not escape an excluded host constraint at that level: hostname matching would
     * otherwise accept the certificate for the excluded host. Partial wildcards ("b*", "*r", "b*r")
     * are matched by hostname checking too, so they are covered as well.
     */
    private void testWildcardExcludedDNS() throws Exception
    {
        GeneralName bar = dnsName("bar.example.com");
        String[] covering = new String[]{
            "*.example.com", "b*.example.com", "*r.example.com", "b*r.example.com",
            "*.EXAMPLE.com", "B*.Example.Com", "*.example.com.", "b*r.example.com." };
        for (int i = 0; i != covering.length; i++)
        {
            isTrue(covering[i] + " must be caught by excluded bar.example.com",
                isExcluded(bar, dnsName(covering[i])));
        }
        isTrue("*.example.com must be caught by excluded bar.example.com.",
            isExcluded(dnsName("bar.example.com."), dnsName("*.example.com")));
        isTrue("*.example.com must be caught by excluded BAR.EXAMPLE.COM",
            isExcluded(dnsName("BAR.EXAMPLE.COM"), dnsName("*.example.com")));

        // the excluded host one label below a deeper wildcard base
        isTrue("*.bar.example.com must be caught by excluded a.bar.example.com",
            isExcluded(dnsName("a.bar.example.com"), dnsName("*.bar.example.com")));

        // a wildcard cannot reach two labels down, and a ".domain" constraint excludes only
        // subdomains of bar.example.com, which a single-label wildcard over example.com does not name
        isTrue("*.example.com must not be caught by excluded a.bar.example.com",
            !isExcluded(dnsName("a.bar.example.com"), dnsName("*.example.com")));
        isTrue("b*.example.com must not be caught by excluded a.bar.example.com",
            !isExcluded(dnsName("a.bar.example.com"), dnsName("b*.example.com")));
        isTrue("*.example.com must not be caught by excluded .bar.example.com",
            !isExcluded(dnsName(".bar.example.com"), dnsName("*.example.com")));
        // a '*' outside the leftmost label is not a wildcard
        isTrue("bar.*.com must not be caught by excluded bar.example.com",
            !isExcluded(bar, dnsName("bar.*.com")));
        // a wildcard over a different base, and a plain sibling, are unaffected
        isTrue("*.example.org must not be caught by excluded bar.example.com",
            !isExcluded(bar, dnsName("*.example.org")));
        isTrue("foo.example.com must not be caught by excluded bar.example.com",
            !isExcluded(bar, dnsName("foo.example.com")));

        // unchanged: an excluded base or above still excludes the wildcard
        isTrue("*.example.com must be caught by excluded example.com",
            isExcluded(dnsName("example.com"), dnsName("*.example.com")));
        // unchanged: the permitted side still refuses a wildcard wider than the permitted host
        isTrue("*.example.com must not be permitted by bar.example.com",
            !isPermitted(bar, dnsName("*.example.com")));
    }

    /**
     * RFC 5280 sec. 4.2.1.10: a URI subject to a name constraint must carry a host specified as a
     * fully qualified domain name. A wildcard host such as "https://*.forbidden.example/path" is
     * not one, and a literal compare would let it escape an excluded "forbidden.example" subtree,
     * so it is refused in both directions while a URI constraint is in force.
     */
    private void testWildcardURIHostRefused() throws Exception
    {
        isTrue("wildcard URI host must be caught by the excluded forbidden.example subtree",
            isExcluded(uriName("forbidden.example"), uriName("https://*.forbidden.example/path")));
        isTrue("partial-wildcard URI host must be refused",
            isExcluded(uriName("forbidden.example"), uriName("https://b*.forbidden.example/path")));
        isTrue("a wildcard URI host under an unrelated domain must be refused too",
            isExcluded(uriName("forbidden.example"), uriName("https://*.example.org/path")));
        isTrue("a wildcard URI host must not be permitted",
            !isPermitted(uriName(".forbidden.example"), uriName("https://*.forbidden.example/path")));
        // other spellings of a host that a literal compare does not recognise
        String[] notHosts = new String[]
        {
            "https://forbidden%2Eexample/",
            "https://%66orbidden.example/",
            "https://forbidden.example%2F/",
            "https://forbidden.example:443:80/",
            "https://forbidden.example\t/",
            "https://forbidden.example\\@safe.example/",
        };
        for (int i = 0; i != notHosts.length; i++)
        {
            isTrue("excluded: " + notHosts[i], isExcluded(uriName("forbidden.example"), uriName(notHosts[i])));
            isTrue("permitted: " + notHosts[i], !isPermitted(uriName("safe.example"), uriName(notHosts[i])));
            isTrue("no URI constraint: " + notHosts[i], !isExcluded(dnsName("forbidden.example"), uriName(notHosts[i])));
        }
        isTrue("percent-encoding outside the host is not affected",
            isPermitted(uriName("safe.example"), uriName("https://us%40er@safe.example:8443/a%2Fb?c=*")));
        isTrue("a well-formed URI host is still permitted",
            isPermitted(uriName(".forbidden.example"), uriName("https://www.forbidden.example/path")));
        isTrue("an unrelated well-formed URI host must not be caught",
            !isExcluded(uriName("forbidden.example"), uriName("https://safe.example/path")));
    }

    /**
     * Only the single root-label dot of RFC 1034 sec. 3.1 is canonicalized away. A host carrying any
     * other empty label - a second trailing dot, a doubled dot, a leading dot - is not a name
     * RFC 5280 sec. 4.2.1.6 admits, and stripping the extra dots would decide on the caller's behalf
     * that "example.com.." names example.com. It is refused instead, in both directions, so it can
     * neither escape an excluded subtree nor be admitted by a permitted one.
     */
    private void testEmptyLabelRefused() throws Exception
    {
        // dNSName: every shape of empty label is refused, whichever domain the name appears to carry.
        isTrue("two trailing dots must be refused",
            isExcluded(dnsName("example.com"), dnsName("example.com..")));
        isTrue("three trailing dots must be refused",
            isExcluded(dnsName("example.com"), dnsName("example.com...")));
        isTrue("a doubled inner dot must be refused",
            isExcluded(dnsName("example.com"), dnsName("foo..example.com")));
        isTrue("a leading dot must be refused",
            isExcluded(dnsName("example.com"), dnsName(".example.com")));
        isTrue("a sibling domain with an empty label must be refused too",
            isExcluded(dnsName("example.com"), dnsName("notexample.com..")));

        // the permitted direction refuses it as well, so canonicalizing has not admitted anything new.
        isTrue("an empty label must not be permitted",
            !isPermitted(dnsName("example.com"), dnsName("example.com..")));
        isTrue("a well-formed name is still permitted",
            isPermitted(dnsName("example.com"), dnsName("example.com.")));

        // rfc822Name and URI share the guard, applied to the host.
        isTrue("two trailing dots on a mail host must be refused",
            isExcluded(emailName("bank.com"), emailName("ceo@bank.com..")));
        isTrue("two trailing dots on a URI host must be refused",
            isExcluded(uriName("competitor.example"), uriName("https://competitor.example../")));

        // the guard is scoped to the host: a quoted local part may legally carry a doubled dot.
        isTrue("a doubled dot in a quoted local part must not be refused, and the host still matches",
            isExcluded(emailName("bank.com"), emailName("\"a..b\"@bank.com")));

        // a bare "." is the root label, not an empty one: it is not refused as malformed, it is simply
        // outside the subtree in both directions. (bc-csharp fails it closed as a tested name; aligning
        // that is deferred to a broader constraint-name vs tested-name rework.)
        isTrue("a bare root label as a tested name must not be refused",
            !isExcluded(dnsName("example.com"), dnsName(".")));
        isTrue("a bare root label as a tested name must not be permitted",
            !isPermitted(dnsName("example.com"), dnsName(".")));

        // nothing is refused where no constraint of that type is in force.
        isTrue("an empty label is immaterial with no dNSName constraint",
            !isExcluded(emailName("bank.com"), dnsName("example.com..")));
    }

    /**
     * A tested rfc822Name with more than one '@' is ambiguous - a quoted local part may legally contain
     * '@' (RFC 5321 sec. 4.1.2), so the domain is after the LAST '@', not the first. Rather than split at
     * the first '@' into a wrong host that could evade a constraint, such a name is rejected fail-closed
     * when email constraints are present; with none, it is tolerated (strict-when-constrained).
     */
    private void testQuotedLocalPartEmailBypass() throws Exception
    {
        // A genuine evil.com mailbox with a quoted local part; a first-'@' split yields host b"@evil.com,
        // which would slip past the excluded evil.com subtree.
        isTrue("an ambiguous multi-'@' rfc822Name must be caught (fail-closed) by an excluded constraint",
            isExcluded(emailName("evil.com"), emailName("\"a@b\"@evil.com")));

        // The exact PoC vector from the feedback-crypto report: effective domain (after the last '@') is
        // excluded.example.com, but a first-'@' split compared evil.com"@excluded.example.com and missed it.
        isTrue("the reported quoted-local-part vector must be caught by the excluded subtree",
            isExcluded(emailName("excluded.example.com"), emailName("\"user@evil.com\"@excluded.example.com")));

        // Any multi-'@' tested name fails closed under a permitted constraint too.
        isTrue("an ambiguous multi-'@' rfc822Name must not satisfy a permitted constraint",
            !isPermitted(emailName("bank.com"), emailName("\"a@b\"@bank.com")));

        // Strict-when-constrained: with no email constraints in play, the ambiguous name is tolerated.
        try
        {
            PKIXNameConstraintValidator validator = new PKIXNameConstraintValidator();
            validator.checkPermitted(emailName("\"a@b\"@evil.com"));
            validator.checkExcluded(emailName("\"a@b\"@evil.com"));
        }
        catch (PKIXNameConstraintValidatorException e)
        {
            fail("an ambiguous email must be tolerated when no email constraints are present");
        }

        // A normal single-'@' address is unaffected.
        isTrue("a normal single-'@' address must not be affected",
            !isExcluded(emailName("evil.com"), emailName("user@safe.com")));

        // The safety valve restores the legacy lenient parsing: the ambiguous name is no longer rejected
        // (it falls back to the first-'@' split and simply fails to match, as it did before the fix).
        System.setProperty(Properties.X509_ALLOW_LENIENT_RFC822_NAME, "true");
        try
        {
            isTrue("the lenient valve must disable the ambiguity rejection",
                !isExcluded(emailName("evil.com"), emailName("\"a@b\"@evil.com")));
        }
        finally
        {
            System.getProperties().remove(Properties.X509_ALLOW_LENIENT_RFC822_NAME);
        }
    }

    /**
     * An rfc822Name is a Mailbox: no phrase before it, no comment after it and no angle brackets around it
     * (RFC 5280 sec. 4.2.1.6). The text past the '@' of any other form is not the host, so where an email
     * constraint is in force such a name is refused rather than compared.
     */
    private void testEmailNotAMailboxRefused() throws Exception
    {
        String[] notMailboxes = new String[]
        {
            "Alice <alice@example.com>",
            "\"Alice\" <alice@example.com>",
            "<alice@example.com>",
            "alice@example.com (Alice)",
            "alice@example.com ",
            "(Alice)alice@example.com",
            "Alice alice@example.com",
            "\"Alice\" alice@example.com",
            "alice@example.com:",
            "alice@example.com]",
            "alice@example.com/",
            "alice@example.com?",
            "alice@[example.com",
            "alice@example%2Ecom",
        };
        for (int i = 0; i != notMailboxes.length; i++)
        {
            GeneralName name = emailName(notMailboxes[i]);
            isTrue("excluded host: " + notMailboxes[i], isExcluded(emailName("example.com"), name));
            isTrue("excluded mailbox: " + notMailboxes[i], isExcluded(emailName("alice@example.com"), name));
            isTrue("permitted host: " + notMailboxes[i], !isPermitted(emailName("example.com"), name));

            // nothing is refused where no constraint of that type is in force.
            isTrue("no email constraint: " + notMailboxes[i], !isExcluded(dnsName("example.com"), name));
        }

        // a quoted local part may carry any of these characters
        GeneralName quoted = emailName("\"Alice (a) <b>\"@example.com");
        isTrue("quoted local part in the excluded subtree", isExcluded(emailName("example.com"), quoted));
        isTrue("quoted local part outside the excluded subtree", !isExcluded(emailName("other.com"), quoted));
        isTrue("quoted local part in the permitted subtree", isPermitted(emailName("example.com"), quoted));

        // the other characters of an unquoted local part
        GeneralName plain = emailName("a.b+c_d-e!#$%&'*/=?^`{|}~@example.com");
        isTrue("plain mailbox in the permitted subtree", isPermitted(emailName("example.com"), plain));
        isTrue("plain mailbox outside the excluded subtree", !isExcluded(emailName("other.com"), plain));

        // the domain forms that are compared
        isTrue("underscore in the host", isExcluded(emailName(".example.com"), emailName("a@x_y.example.com")));
        isTrue("address literal elsewhere", !isExcluded(emailName("example.com"), emailName("a@[192.0.2.1]")));
        isTrue("IPv6 address literal elsewhere", !isExcluded(emailName("example.com"), emailName("a@[IPv6:2001:db8::1]")));

        System.setProperty(Properties.X509_ALLOW_LENIENT_RFC822_NAME, "true");
        try
        {
            isTrue("the lenient valve must disable the mailbox check",
                !isExcluded(emailName("example.com"), emailName("Alice <alice@example.com>")));
        }
        finally
        {
            System.getProperties().remove(Properties.X509_ALLOW_LENIENT_RFC822_NAME);
        }
    }

    /**
     * RFC 8398 sec. 6 extends rfc822Name constraints to SmtpUTF8Mailbox otherNames, compared on the
     * domain. A non-ASCII domain would need IDNA2008 conversion, so under email constraints it is
     * refused rather than compared; with no email constraints the otherName is left alone.
     */
    private void testSmtpUTF8MailboxEmailConstraints() throws Exception
    {
        // the reported chain: permitted partner.example and excluded example.com on the CA
        PKIXNameConstraintValidator validator = new PKIXNameConstraintValidator();
        validator.intersectPermittedSubtree(new GeneralSubtree(emailName("partner.example")));
        validator.addExcludedSubtree(new GeneralSubtree(emailName("example.com")));
        try
        {
            validator.checkPermitted(smtpUTF8Name("admin@example.com"));
            fail("SmtpUTF8Mailbox outside the permitted email subtree accepted");
        }
        catch (PKIXNameConstraintValidatorException e)
        {
            isEquals("Subject email address is not from a permitted subtree.", e.getMessage());
        }
        try
        {
            validator.checkExcluded(smtpUTF8Name("admin@example.com"));
            fail("SmtpUTF8Mailbox in the excluded email subtree accepted");
        }
        catch (PKIXNameConstraintValidatorException e)
        {
            isEquals("Email address is from an excluded subtree.", e.getMessage());
        }

        // permitted: host, subdomain and a non-ASCII local part
        isTrue("mailbox on the permitted host", isPermitted(emailName("partner.example"), smtpUTF8Name("admin@partner.example")));
        isTrue("non-ASCII local part on the permitted host", isPermitted(emailName("partner.example"), smtpUTF8Name("\u00fcser@partner.example")));
        isTrue("mailbox in a permitted subdomain", isPermitted(emailName(".partner.example"), smtpUTF8Name("admin@mail.partner.example")));
        isTrue("host constraint excludes subdomains", !isPermitted(emailName("partner.example"), smtpUTF8Name("admin@mail.partner.example")));

        // excluded: case-insensitive host, subdomain; other domains pass
        isTrue("excluded host, mixed case", isExcluded(emailName("example.com"), smtpUTF8Name("\u00fcser@EXAMPLE.com")));
        isTrue("excluded subdomain", isExcluded(emailName(".example.com"), smtpUTF8Name("admin@mail.example.com")));
        isTrue("trailing dot does not escape", isExcluded(emailName("example.com"), smtpUTF8Name("admin@example.com.")));
        isTrue("other domain not excluded", !isExcluded(emailName("example.com"), smtpUTF8Name("admin@other.com")));

        // an empty permitted email set admits no mailbox
        validator = new PKIXNameConstraintValidator();
        validator.intersectEmptyPermittedSubtree(GeneralName.rfc822Name);
        try
        {
            validator.checkPermitted(smtpUTF8Name("admin@partner.example"));
            fail("SmtpUTF8Mailbox accepted under an empty permitted email subtree");
        }
        catch (PKIXNameConstraintValidatorException e)
        {
            // expected
        }

        // fail closed: non-ASCII domain, not a UTF8String, no local part or domain
        GeneralName idnMailbox = smtpUTF8Name("admin@b\u00fccher.example");
        isTrue("non-ASCII domain refused under a permitted constraint", !isPermitted(emailName("xn--bcher-kva.example"), idnMailbox));
        isTrue("non-ASCII domain refused under an excluded constraint", isExcluded(emailName("other.com"), idnMailbox));
        isTrue("IA5String value refused", !isPermitted(emailName("partner.example"),
            new GeneralName(GeneralName.otherName, new OtherName(id_on_SmtpUTF8Mailbox, new DERIA5String("admin@partner.example")))));
        isTrue("mailbox without '@' refused", !isPermitted(emailName("partner.example"), smtpUTF8Name("partner.example")));
        isTrue("mailbox without local part refused", isExcluded(emailName("other.com"), smtpUTF8Name("@partner.example")));
        isTrue("mailbox without domain refused", !isPermitted(emailName("partner.example"), smtpUTF8Name("admin@")));

        // no email constraints: SmtpUTF8Mailbox, even with a non-ASCII domain, is unaffected
        validator = new PKIXNameConstraintValidator();
        validator.intersectPermittedSubtree(new GeneralSubtree(dnsName("partner.example")));
        validator.addExcludedSubtree(new GeneralSubtree(dnsName("example.com")));
        try
        {
            validator.checkPermitted(idnMailbox);
            validator.checkExcluded(idnMailbox);
            validator.checkPermitted(smtpUTF8Name("admin@example.com"));
            validator.checkExcluded(smtpUTF8Name("admin@example.com"));
        }
        catch (PKIXNameConstraintValidatorException e)
        {
            fail("SmtpUTF8Mailbox refused with no email constraints: " + e.getMessage());
        }

        // other otherName types are not email addresses
        GeneralName upn = new GeneralName(GeneralName.otherName,
            new OtherName(new ASN1ObjectIdentifier("1.3.6.1.4.1.311.20.2.3"), new DERUTF8String("admin@example.com")));
        isTrue("other otherName type ignored by email permitted", isPermitted(emailName("partner.example"), upn));
        isTrue("other otherName type ignored by email excluded", !isExcluded(emailName("example.com"), upn));
    }

    /**
     * directoryName constraints must match as an INITIAL PREFIX of the subject (RFC 5280 sec.
     * 4.2.1.10 / 7.1), not as a subsequence at an arbitrary offset. Prepending an RDN ahead of the
     * permitted sequence must not satisfy the constraint.
     */
    private void testDirectoryNamePrefixBypass() throws Exception
    {
        GeneralName permittedDN = new GeneralName(GeneralName.directoryName,
            new X500Name(RFC4519Style.INSTANCE, "ou=permittedSubtree1, o=Test Certificates 2011, c=US"));
        GeneralName prefixSubject = new GeneralName(GeneralName.directoryName,
            new X500Name(RFC4519Style.INSTANCE, "cn=Valid DN nameConstraints EE Certificate Test1, ou=permittedSubtree1, o=Test Certificates 2011, c=US"));
        GeneralName prependedSubject = new GeneralName(GeneralName.directoryName,
            new X500Name(RFC4519Style.INSTANCE, "cn=Valid DN nameConstraints EE Certificate Test1, ou=permittedSubtree1, o=Test Certificates 2011, c=US, o=Injected"));

        isTrue("prefix subject must be permitted", isPermitted(permittedDN, prefixSubject));
        isTrue("subject with an RDN prepended before the permitted sequence must NOT be permitted",
            !isPermitted(permittedDN, prependedSubject));
    }

    /**
     * uniformResourceIdentifier host-extraction edge cases (RFC 3986 sec. 3.2 authority). These
     * exercise <c>ExtractHostFromURL</c> indirectly: a bracketed IPv6 literal (whose ':' separators
     * must not be read as a port delimiter), userinfo stripping, and the path/query/fragment
     * terminator being applied BEFORE the userinfo '@' so an '@' in the path or fragment can't be
     * mistaken for a userinfo delimiter and swap in an attacker-chosen host.
     */
    private void testUriHostExtractionBypass() throws Exception
    {
        // Bracketed IPv6 host: the ':' inside the literal must not truncate at a phantom port, however
        // the port/userinfo are dressed up around it.
        isTrue("bracketed IPv6 host with a port must be caught by the excluded 2001:db8::1 subtree",
            isExcluded(uriName("2001:db8::1"), uriName("https://[2001:db8::1]:8443/x")));
        isTrue("bracketed IPv6 host without a port must be caught",
            isExcluded(uriName("2001:db8::1"), uriName("https://[2001:db8::1]/x")));
        isTrue("bracketed IPv6 host behind userinfo must be caught",
            isExcluded(uriName("2001:db8::1"), uriName("https://user:pw@[2001:db8::1]:8443/x")));

        // An '@' after the path/query/fragment terminator must NOT be read as userinfo; otherwise the
        // host would become the attacker-chosen authority after the '@' and escape the constraint.
        isTrue("'@' in the query must not be treated as userinfo",
            isExcluded(uriName("competitor.example"), uriName("https://competitor.example?u=x@evil.example")));
        isTrue("'@' in the fragment must not be treated as userinfo",
            isExcluded(uriName("competitor.example"), uriName("https://competitor.example#@evil.example")));

        // A genuine userinfo '@' before the host is still stripped.
        isTrue("userinfo before the host must be stripped",
            isExcluded(uriName("host.example"), uriName("https://user@host.example/")));

        // Sanity: an unrelated host is not caught (extraction isn't over-matching).
        isTrue("an unrelated URI host must not be caught",
            !isExcluded(uriName("competitor.example"), uriName("https://safe.example/")));
    }

    /**
     * IPv4-mapped IPv6 (RFC 4291 sec. 2.5.5.2, <c>::ffff:0:0/96</c>) iPAddress normalization. A SAN
     * that encodes an IPv4 address in the 16-byte mapped form must not slip past an 8-byte IPv4
     * constraint (or vice versa) via the address-family length mismatch; and a constraint whose mask
     * is narrower than /96 is a genuine IPv6 range that must not be collapsed to IPv4.
     */
    public void testIPv4MappedAddressBypass() throws Exception
    {
        // 192.0.2.0/24 as an 8-byte IPv4 constraint (address || mask).
        byte[] ipv4Cidr24 = bytes(new int[]{ 192, 0, 2, 0, 0xFF, 0xFF, 0xFF, 0x00 });

        // The same /24 as a 32-byte IPv4-mapped IPv6 constraint (all-ones across the /96 prefix).
        byte[] mappedCidr24 = bytes(new int[]{
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 192, 0, 2, 0,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00 });

        // mapped SAN vs IPv4 constraint: caught (16-byte SAN normalizes to 4-byte 192.0.2.5).
        isTrue("IPv4-mapped SAN must be caught by the excluded IPv4 /24 constraint",
            isExcluded(ipName(ipv4Cidr24), ipName(ipv4Mapped(192, 0, 2, 5))));

        // IPv4 SAN vs mapped constraint: caught (32-byte constraint normalizes to the /24).
        isTrue("IPv4 SAN must be caught by the excluded IPv4-mapped /24 constraint",
            isExcluded(ipName(mappedCidr24), ipName(bytes(new int[]{ 192, 0, 2, 5 }))));

        // Out-of-range mapped SAN must NOT be caught (normalization isn't over-matching).
        isTrue("a mapped SAN outside the /24 must not be caught",
            !isExcluded(ipName(ipv4Cidr24), ipName(ipv4Mapped(198, 51, 100, 5))));

        // A mapped-address constraint with a mask narrower than /96 (here /64) is a genuine IPv6 range
        // and must NOT be collapsed to IPv4, so an IPv4 SAN must not match it.
        byte[] mappedNarrowMask = bytes(new int[]{
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 192, 0, 2, 0,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0 });
        isTrue("an IPv6-range constraint (mask < /96) must not be collapsed to match an IPv4 SAN",
            !isExcluded(ipName(mappedNarrowMask), ipName(bytes(new int[]{ 192, 0, 2, 5 }))));
    }

    /**
     * GSMA SGP.22 v2.5 relaxed directoryName name-constraint matching (github #2327): gated behind
     * {@link Properties#X509_SGP22_NAME_CONSTRAINTS}, off by default. With the flag set, additional
     * subject attributes are tolerated and serialNumber is matched with a startsWith comparison
     * wherever it appears; with the flag clear the strict RFC 5280 matching is unchanged.
     */
    private void testSGP22NameConstraints()
    {
        GeneralName subtreeExtra = directoryName("O=VALID, serialNumber=89034011");
        GeneralName subjectExtra = directoryName("C=ES, O=VALID, CN=VALID EUICC CD, OU=VALID, serialNumber=89034011026140000000000000001332");

        GeneralName subtreeSnFirst = directoryName("serialNumber=89034011, O=VALID");
        GeneralName subjectSnFirst = directoryName("serialNumber=89034011026140000000000000001332, O=VALID");

        // default (flag off): RFC 5280 strict prefix matching rejects both SGP.22 cases
        isTrue("SGP.22 extra-attributes should be rejected by default", !isPermitted(subtreeExtra, subjectExtra));
        isTrue("SGP.22 leading serialNumber should be rejected by default", !isPermitted(subtreeSnFirst, subjectSnFirst));

        System.setProperty(Properties.X509_SGP22_NAME_CONSTRAINTS, "true");
        try
        {
            // failure 1: subject carries extra attributes around the constrained O / serialNumber
            isTrue("SGP.22 extra-attributes should be permitted when enabled", isPermitted(subtreeExtra, subjectExtra));

            // failure 2: serialNumber is the leading RDN and must match via startsWith
            isTrue("SGP.22 leading serialNumber should be permitted when enabled", isPermitted(subtreeSnFirst, subjectSnFirst));

            // negative: a required organization that does not match is still rejected
            isTrue("mismatched organization must still be rejected",
                !isPermitted(subtreeExtra, directoryName("O=OTHER, serialNumber=89034011026140000000000000001332")));

            // negative: a serialNumber that is not a prefix is still rejected
            isTrue("non-prefix serialNumber must still be rejected",
                !isPermitted(subtreeExtra, directoryName("O=VALID, serialNumber=12340000000000000000000000000000")));

            // negative: a required attribute missing entirely is rejected
            isTrue("missing required serialNumber must be rejected",
                !isPermitted(subtreeExtra, directoryName("C=ES, O=VALID, CN=VALID EUICC CD")));
        }
        finally
        {
            System.getProperties().remove(Properties.X509_SGP22_NAME_CONSTRAINTS);
        }
    }

    /**
     * Regression test pinning the lone-serialNumber matching of a directoryName subtree. Before
     * github #2327 this GSMA SGP.22 startsWith concession ran ungated in the strict path; it is now
     * gated behind {@link Properties#X509_SGP22_NAME_CONSTRAINTS}, so default validation applies the
     * RFC 5280 sec. 7.1 equality comparison and the startsWith behaviour returns only with the flag.
     */
    private void testSGP22LegacySerialNumber()
    {
        GeneralName subtree = directoryName("serialNumber=89034011");
        GeneralName exact = directoryName("serialNumber=89034011");
        GeneralName prefix = directoryName("serialNumber=89034011026140000000000000001332");

        // default (flag off): RFC 5280 equality - an exact value matches, a longer value does not
        isTrue("exact serialNumber must match by default", isPermitted(subtree, exact));
        isTrue("prefix serialNumber must not match by default", !isPermitted(subtree, prefix));

        System.setProperty(Properties.X509_SGP22_NAME_CONSTRAINTS, "true");
        try
        {
            // flag on: the legacy GSMA SGP.22 startsWith comparison applies again
            isTrue("exact serialNumber must match when enabled", isPermitted(subtree, exact));
            isTrue("prefix serialNumber must match when enabled", isPermitted(subtree, prefix));
        }
        finally
        {
            System.getProperties().remove(Properties.X509_SGP22_NAME_CONSTRAINTS);
        }
    }

    private static GeneralName directoryName(String name)
    {
        return new GeneralName(GeneralName.directoryName, new X500Name(name));
    }

    private static boolean isPermitted(GeneralName permitted, GeneralName subject)
    {
        PKIXNameConstraintValidator validator = new PKIXNameConstraintValidator();
        validator.intersectPermittedSubtree(new GeneralSubtree(permitted));
        try
        {
            validator.checkPermitted(subject);
            return true;
        }
        catch (PKIXNameConstraintValidatorException e)
        {
            return false;
        }
    }

    private static boolean isExcluded(GeneralName excluded, GeneralName name)
    {
        PKIXNameConstraintValidator validator = new PKIXNameConstraintValidator();
        validator.addExcludedSubtree(new GeneralSubtree(excluded));
        try
        {
            validator.checkExcluded(name);
            return false;
        }
        catch (PKIXNameConstraintValidatorException e)
        {
            return true;
        }
    }

    private static GeneralName uriName(String uri)
    {
        return new GeneralName(GeneralName.uniformResourceIdentifier, uri);
    }

    private static GeneralName dnsName(String dns)
    {
        return new GeneralName(GeneralName.dNSName, dns);
    }

    private static final ASN1ObjectIdentifier id_on_SmtpUTF8Mailbox = new ASN1ObjectIdentifier("1.3.6.1.5.5.7.8.9");

    private static GeneralName smtpUTF8Name(String mailbox)
    {
        return new GeneralName(GeneralName.otherName, new OtherName(id_on_SmtpUTF8Mailbox, new DERUTF8String(mailbox)));
    }

    private static GeneralName emailName(String email)
    {
        return new GeneralName(GeneralName.rfc822Name, email);
    }

    private static GeneralName ipName(byte[] ip)
    {
        return new GeneralName(GeneralName.iPAddress, new DEROctetString(ip));
    }

    // ::ffff:a.b.c.d - a 16-byte IPv4-mapped IPv6 address (RFC 4291 sec. 2.5.5.2).
    private static byte[] ipv4Mapped(int a, int b, int c, int d)
    {
        return bytes(new int[]{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, a, b, c, d });
    }

    private static byte[] bytes(int[] values)
    {
        byte[] result = new byte[values.length];
        for (int i = 0; i < values.length; i++)
        {
            result[i] = (byte)values[i];
        }
        return result;
    }

    /**
     * Tests string based GeneralNames for inclusion or exclusion.
     * 
     * @param nameType The {@link GeneralName} type to test.
     * @param testName The name to test.
     * @param testNameIsConstraint The names where <code>testName</code> must
     *            be included and excluded.
     * @param testNameIsNotConstraint The names where <code>testName</code>
     *            must not be excluded and included.
     * @param testNames1 Operand 1 of test names to use for union and
     *            intersection testing.
     * @param testNames2 Operand 2 of test names to use for union and
     *            intersection testing.
     * @param testUnion The union results.
     * @param testInterSection The intersection results.
     * @throws Exception If an unexpected exception occurs.
     */
    private void testConstraints(
        int nameType,
        String testName,
        String[] testNameIsConstraint,
        String[] testNameIsNotConstraint,
        String[] testNames1,
        String[] testNames2,
        String[][] testUnion,
        String[] testInterSection) throws Exception
    {
        for (int i = 0; i < testNameIsConstraint.length; i++)
        {
            PKIXNameConstraintValidator constraintValidator = new PKIXNameConstraintValidator();
            constraintValidator.intersectPermittedSubtree(new GeneralSubtree(
                new GeneralName(nameType, testNameIsConstraint[i])));
            constraintValidator.checkPermitted(new GeneralName(nameType, testName));
        }
        for (int i = 0; i < testNameIsNotConstraint.length; i++)
        {
            PKIXNameConstraintValidator constraintValidator = new PKIXNameConstraintValidator();
            constraintValidator.intersectPermittedSubtree(new GeneralSubtree(
                new GeneralName(nameType, testNameIsNotConstraint[i])));
            try
            {
                constraintValidator.checkPermitted(new GeneralName(nameType, testName));
                fail("not permitted name allowed: " + nameType);
            }
            catch (PKIXNameConstraintValidatorException e)
            {
                // expected
            }
        }
        for (int i = 0; i < testNameIsConstraint.length; i++)
        {
            PKIXNameConstraintValidator constraintValidator = new PKIXNameConstraintValidator();
            constraintValidator.addExcludedSubtree(new GeneralSubtree(new GeneralName(
                nameType, testNameIsConstraint[i])));
            try
            {
                constraintValidator.checkExcluded(new GeneralName(nameType, testName));
                fail("excluded name missed: " + nameType);
            }
            catch (PKIXNameConstraintValidatorException e)
            {
                // expected
            }
        }
        for (int i = 0; i < testNameIsNotConstraint.length; i++)
        {
            PKIXNameConstraintValidator constraintValidator = new PKIXNameConstraintValidator();
            constraintValidator.addExcludedSubtree(new GeneralSubtree(new GeneralName(
                nameType, testNameIsNotConstraint[i])));
            constraintValidator.checkExcluded(new GeneralName(nameType, testName));
        }
        for (int i = 0; i < testNames1.length; i++)
        {
            PKIXNameConstraintValidator constraintValidator = new PKIXNameConstraintValidator();
            constraintValidator.addExcludedSubtree(new GeneralSubtree(new GeneralName(
                nameType, testNames1[i])));
            constraintValidator.addExcludedSubtree(new GeneralSubtree(new GeneralName(
                nameType, testNames2[i])));
            PKIXNameConstraintValidator constraints2 = new PKIXNameConstraintValidator();
            for (int j = 0; j < testUnion[i].length; j++)
            {
                constraints2.addExcludedSubtree(new GeneralSubtree(
                    new GeneralName(nameType, testUnion[i][j])));
            }
            if (!constraints2.equals(constraintValidator))
            {
                fail("union wrong: " + nameType);
            }
            constraintValidator = new PKIXNameConstraintValidator();
            constraintValidator.intersectPermittedSubtree(new GeneralSubtree(
                new GeneralName(nameType, testNames1[i])));
            constraintValidator.intersectPermittedSubtree(new GeneralSubtree(
                new GeneralName(nameType, testNames2[i])));
            constraints2 = new PKIXNameConstraintValidator();
            if (testInterSection[i] != null)
            {
                constraints2.intersectPermittedSubtree(new GeneralSubtree(
                    new GeneralName(nameType, testInterSection[i])));
            }
            else
            {
                constraints2.intersectEmptyPermittedSubtree(nameType);
            }
            if (!constraints2.equals(constraintValidator))
            {
                fail("intersection wrong: " + nameType);
            }
        }
    }

    /**
     * Tests byte array based GeneralNames for inclusion or exclusion.
     * 
     * @param nameType The {@link GeneralName} type to test.
     * @param testName The name to test.
     * @param testNameIsConstraint The names where <code>testName</code> must
     *            be included and excluded.
     * @param testNameIsNotConstraint The names where <code>testName</code>
     *            must not be excluded and included.
     * @param testNames1 Operand 1 of test names to use for union and
     *            intersection testing.
     * @param testNames2 Operand 2 of test names to use for union and
     *            intersection testing.
     * @param testUnion The union results.
     * @param testInterSection The intersection results.
     * @throws Exception If an unexpected exception occurs.
     */
    private void testConstraints(
        int nameType,
        byte[] testName,
        byte[][] testNameIsConstraint,
        byte[][] testNameIsNotConstraint,
        byte[][] testNames1,
        byte[][] testNames2,
        byte[][][] testUnion,
        byte[][] testInterSection) throws Exception
    {
        for (int i = 0; i < testNameIsConstraint.length; i++)
        {
            PKIXNameConstraintValidator constraintValidator = new PKIXNameConstraintValidator();
            constraintValidator.intersectPermittedSubtree(new GeneralSubtree(
                new GeneralName(nameType, new DEROctetString(
                    testNameIsConstraint[i]))));
            constraintValidator.checkPermitted(new GeneralName(nameType,
                new DEROctetString(testName)));
        }
        for (int i = 0; i < testNameIsNotConstraint.length; i++)
        {
            PKIXNameConstraintValidator constraintValidator = new PKIXNameConstraintValidator();
            constraintValidator.intersectPermittedSubtree(new GeneralSubtree(
                new GeneralName(nameType, new DEROctetString(
                    testNameIsNotConstraint[i]))));
            try
            {
                constraintValidator.checkPermitted(new GeneralName(nameType,
                    new DEROctetString(testName)));
                fail("not permitted name allowed: " + nameType);
            }
            catch (PKIXNameConstraintValidatorException e)
            {
                // expected
            }
        }
        for (int i = 0; i < testNameIsConstraint.length; i++)
        {
            PKIXNameConstraintValidator constraintValidator = new PKIXNameConstraintValidator();
            constraintValidator.addExcludedSubtree(new GeneralSubtree(new GeneralName(
                nameType, new DEROctetString(testNameIsConstraint[i]))));
            try
            {
                constraintValidator.checkExcluded(new GeneralName(nameType,
                    new DEROctetString(testName)));
                fail("excluded name missed: " + nameType);
            }
            catch (PKIXNameConstraintValidatorException e)
            {
                // expected
            }
        }
        for (int i = 0; i < testNameIsNotConstraint.length; i++)
        {
            PKIXNameConstraintValidator constraintValidator = new PKIXNameConstraintValidator();
            constraintValidator.addExcludedSubtree(new GeneralSubtree(new GeneralName(
                nameType, new DEROctetString(testNameIsNotConstraint[i]))));
            constraintValidator.checkExcluded(new GeneralName(nameType,
                new DEROctetString(testName)));
        }
        for (int i = 0; i < testNames1.length; i++)
        {
            PKIXNameConstraintValidator constraintValidator = new PKIXNameConstraintValidator();
            constraintValidator.addExcludedSubtree(new GeneralSubtree(new GeneralName(
                nameType, new DEROctetString(testNames1[i]))));
            constraintValidator.addExcludedSubtree(new GeneralSubtree(new GeneralName(
                nameType, new DEROctetString(testNames2[i]))));
            PKIXNameConstraintValidator constraints2 = new PKIXNameConstraintValidator();
            for (int j = 0; j < testUnion[i].length; j++)
            {
                constraints2.addExcludedSubtree(new GeneralSubtree(
                    new GeneralName(nameType, new DEROctetString(
                        testUnion[i][j]))));
            }
            if (!constraints2.equals(constraintValidator))
            {
                fail("union wrong: " + nameType);
            }
            constraintValidator = new PKIXNameConstraintValidator();
            constraintValidator.intersectPermittedSubtree(new GeneralSubtree(
                new GeneralName(nameType, new DEROctetString(testNames1[i]))));
            constraintValidator.intersectPermittedSubtree(new GeneralSubtree(
                new GeneralName(nameType, new DEROctetString(testNames2[i]))));
            constraints2 = new PKIXNameConstraintValidator();
            if (testInterSection[i] != null)
            {
                constraints2.intersectPermittedSubtree(new GeneralSubtree(
                new GeneralName(nameType, new DEROctetString(
                    testInterSection[i]))));
            }
            else
            {
                constraints2.intersectEmptyPermittedSubtree(nameType);
            }

            if (!constraints2.equals(constraintValidator))
            {
                fail("intersection wrong: " + nameType);
            }
        }
    }

    public static void main(String[] args)
    {
        runTest(new PKIXNameConstraintsTest());
    }
}
