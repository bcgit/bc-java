package org.bouncycastle.asn1.test;

import java.math.BigInteger;

import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtensionUtil;
import org.bouncycastle.util.test.SimpleTest;

public class ExtensionUtilTest
    extends SimpleTest
{
    public String getName()
    {
        return "ExtensionUtil";
    }

    public void performTest()
    {
        BigInteger maxInt = BigInteger.valueOf(Integer.MAX_VALUE);

        // not a CA, so any pathLenConstraint is ignored
        isEquals("no extension", -1, ExtensionUtil.getPathLenConstraint(null));
        checkPathLen("not a CA", -1, false, null);
        checkPathLen("not a CA, constraint 3", -1, false, BigInteger.valueOf(3));

        checkPathLen("no constraint", Integer.MAX_VALUE, true, null);
        checkPathLen("constraint 0", 0, true, BigInteger.valueOf(0));
        checkPathLen("constraint 255", 255, true, BigInteger.valueOf(255));
        checkPathLen("constraint 2^31 - 2", Integer.MAX_VALUE - 1, true, maxInt.subtract(BigInteger.valueOf(1)));

        // capped at Integer.MAX_VALUE
        checkPathLen("constraint 2^31 - 1", Integer.MAX_VALUE, true, maxInt);
        checkPathLen("constraint 2^31", Integer.MAX_VALUE, true, BigInteger.valueOf(1).shiftLeft(31));
        checkPathLen("constraint 2^32", Integer.MAX_VALUE, true, BigInteger.valueOf(1).shiftLeft(32));
        checkPathLen("constraint 2^100", Integer.MAX_VALUE, true, BigInteger.valueOf(1).shiftLeft(100));
    }

    private void checkPathLen(String label, int expected, boolean isCA, BigInteger pathLenConstraint)
    {
        ASN1EncodableVector v = new ASN1EncodableVector(2);
        if (isCA)
        {
            v.add(ASN1Boolean.TRUE);
        }
        if (pathLenConstraint != null)
        {
            v.add(new ASN1Integer(pathLenConstraint));
        }

        isEquals(label, expected, ExtensionUtil.getPathLenConstraint(BasicConstraints.getInstance(new DERSequence(v))));
    }

    public static void main(
        String[]    args)
    {
        runTest(new ExtensionUtilTest());
    }
}
