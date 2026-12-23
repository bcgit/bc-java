package org.bouncycastle.asn1.test;

import java.io.IOException;
import java.math.BigInteger;

import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.util.encoders.Hex;
import org.bouncycastle.util.test.SimpleTest;

public class BasicConstraintsTest
    extends SimpleTest
{
    public String getName()
    {
        return "BasicConstraints";
    }

    public void performTest()
        throws IOException
    {
        // RFC 5280 4.2.1.9: pathLenConstraint is INTEGER (0..MAX), so a
        // negative value must be rejected rather than read as unsigned.
        checkNegativeRejected(-1);
        checkNegativeRejected(-128);
        checkNegativeRejected(-256);

        BasicConstraints zero = checkAccepted(0);
        if (!zero.isCA() || !BigInteger.ZERO.equals(zero.getPathLenConstraint()))
        {
            fail("pathLenConstraint 0 not preserved");
        }

        BasicConstraints two = checkAccepted(2);
        if (!two.isCA() || !BigInteger.valueOf(2).equals(two.getPathLenConstraint()))
        {
            fail("pathLenConstraint 2 not preserved");
        }

        try
        {
            new BasicConstraints(-1);
            fail("negative pathLenConstraint constructor argument accepted");
        }
        catch (IllegalArgumentException e)
        {
            // expected
        }

        // the fields constructor: a pathLenConstraint of any size
        checkFields(ASN1Boolean.TRUE, BigInteger.valueOf(0), "30060101ff020100");
        checkFields(ASN1Boolean.TRUE, BigInteger.valueOf(Integer.MAX_VALUE), "30090101ff02047fffffff");
        checkFields(ASN1Boolean.TRUE, BigInteger.valueOf(1L << 31), "300a0101ff02050080000000");
        checkFields(ASN1Boolean.TRUE, BigInteger.valueOf(1).shiftLeft(64), "300e0101ff0209010000000000000000");

        // pathLenConstraint is OPTIONAL
        checkFields(ASN1Boolean.TRUE, null, "30030101ff");

        // cA is DEFAULT FALSE, so a FALSE is held but left out of the encoding
        checkFields(ASN1Boolean.FALSE, null, "3000");
        checkFields(ASN1Boolean.FALSE, BigInteger.valueOf(5), "3003020105");
        isTrue("3000", areEqual(Hex.decode("3000"), new BasicConstraints(false).getEncoded(ASN1Encoding.DER)));
        isTrue("30030101ff",
            areEqual(Hex.decode("30030101ff"), new BasicConstraints(true).getEncoded(ASN1Encoding.DER)));

        // and one that was encoded is not written back
        checkReencoded("3003010100", "3000");
        checkReencoded("3006010100020105", "3003020105");
        checkReencoded("3000", "3000");
        checkReencoded("3003020105", "3003020105");
        checkReencoded("30060101ff020105", "30060101ff020105");

        // nor is one that arrived in BER, which is where a non-DER value is most likely to come from
        checkReencoded("30800101000000", "3000");
        checkReencoded("30800101000201050000", "3003020105");
        checkReencoded("30800101ff0201050000", "30060101ff020105");

        try
        {
            new BasicConstraints(ASN1Boolean.TRUE, new ASN1Integer(-1));
            fail("negative pathLenConstraint accepted by the fields constructor");
        }
        catch (IllegalArgumentException e)
        {
            isEquals("pathLenConstraint cannot be negative", e.getMessage());
        }

        // a null cA stands for its DEFAULT value
        checkFields(null, null, "3000");
        checkFields(null, BigInteger.valueOf(5), "3003020105");

        // a pathLenConstraint must be the last element
        checkRejected("3006020105020105", "wrong sequence in constructor");
        checkRejected("30060201050101ff", "wrong sequence in constructor");
    }

    private void checkReencoded(String encoding, String expected)
        throws IOException
    {
        BasicConstraints bc = BasicConstraints.getInstance(Hex.decode(encoding));
        isTrue("DER of " + encoding, areEqual(Hex.decode(expected), bc.getEncoded(ASN1Encoding.DER)));
        isTrue("encoding of " + encoding, areEqual(Hex.decode(expected), bc.getEncoded()));
        isEquals(bc, BasicConstraints.getInstance(Hex.decode(expected)));
    }

    private void checkRejected(String encoding, String message)
    {
        try
        {
            BasicConstraints.getInstance(Hex.decode(encoding));
            fail("accepted: " + encoding);
        }
        catch (IllegalArgumentException e)
        {
            isEquals(message, e.getMessage());
        }
    }

    private void checkFields(ASN1Boolean cA, BigInteger pathLenConstraint, String expected)
        throws IOException
    {
        BasicConstraints bc = new BasicConstraints(cA,
            pathLenConstraint == null ? null : new ASN1Integer(pathLenConstraint));
        isEquals("cA of " + expected, cA != null && cA.isTrue(), bc.isCA());
        isEquals("pathLenConstraint of " + expected, pathLenConstraint, bc.getPathLenConstraint());

        byte[] encoding = bc.getEncoded(ASN1Encoding.DER);
        isTrue("encoding, expected " + expected, areEqual(Hex.decode(expected), encoding));
        isEquals(bc, BasicConstraints.getInstance(encoding));
    }

    private BasicConstraints checkAccepted(int pathLenConstraint)
    {
        ASN1EncodableVector v = new ASN1EncodableVector(2);
        v.add(ASN1Boolean.getInstance(true));
        v.add(ASN1Integer.valueOf(pathLenConstraint));

        return BasicConstraints.getInstance(new DERSequence(v));
    }

    private void checkNegativeRejected(int pathLenConstraint)
    {
        try
        {
            checkAccepted(pathLenConstraint);
            fail("negative pathLenConstraint " + pathLenConstraint + " accepted");
        }
        catch (IllegalArgumentException e)
        {
            // expected
        }
    }

    public static void main(
        String[]    args)
    {
        runTest(new BasicConstraintsTest());
    }
}
