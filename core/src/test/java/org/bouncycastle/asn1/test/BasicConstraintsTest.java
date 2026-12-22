package org.bouncycastle.asn1.test;

import java.math.BigInteger;

import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.util.test.SimpleTest;

public class BasicConstraintsTest
    extends SimpleTest
{
    public String getName()
    {
        return "BasicConstraints";
    }

    public void performTest()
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
