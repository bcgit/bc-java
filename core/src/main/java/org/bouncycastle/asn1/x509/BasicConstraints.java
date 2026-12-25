package org.bouncycastle.asn1.x509;

import java.math.BigInteger;

import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1Object;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.DERSequence;

public class BasicConstraints
    extends ASN1Object
{
    private final ASN1Boolean cA;
    private final ASN1Integer pathLenConstraint;

    public static BasicConstraints getInstance(
        ASN1TaggedObject obj,
        boolean          explicit)
    {
        return getInstance(ASN1Sequence.getInstance(obj, explicit));
    }

    public static BasicConstraints getInstance(
        Object  obj)
    {
        if (obj instanceof BasicConstraints)
        {
            return (BasicConstraints)obj;
        }
        if (obj instanceof X509Extension)
        {
            return getInstance(X509Extension.convertValueToObject((X509Extension)obj));
        }
        if (obj != null)
        {
            return new BasicConstraints(ASN1Sequence.getInstance(obj));
        }

        return null;
    }

    public static BasicConstraints fromExtensions(Extensions extensions)
    {
        return getInstance(Extensions.getExtensionParsedValue(extensions, Extension.basicConstraints));
    }

    private BasicConstraints(
        ASN1Sequence   seq)
    {
        if (seq.size() > 2)
        {
            throw new IllegalArgumentException("Bad sequence size: " + seq.size());
        }

        int pos = 0;

        // cA is always held; when absent it has its DEFAULT value
        if (pos < seq.size() && seq.getObjectAt(pos) instanceof ASN1Boolean)
        {
            this.cA = ASN1Boolean.getInstance(seq.getObjectAt(pos++));
        }
        else
        {
            this.cA = ASN1Boolean.FALSE;
        }

        if (pos < seq.size())
        {
            this.pathLenConstraint = ASN1Integer.getInstance(seq.getObjectAt(pos++));
        }
        else
        {
            this.pathLenConstraint = null;
        }

        if (pos != seq.size())
        {
            throw new IllegalArgumentException("wrong sequence in constructor");
        }

        if (pathLenConstraint != null && pathLenConstraint.isNegative())
        {
            throw new IllegalArgumentException("pathLenConstraint cannot be negative");
        }
    }

    public BasicConstraints(
        boolean cA)
    {
        this.cA = ASN1Boolean.getInstance(cA);
        this.pathLenConstraint = null;
    }

    /**
     * create a cA=true object for the given path length constraint.
     * 
     * @param pathLenConstraint
     */
    public BasicConstraints(
        int     pathLenConstraint)
    {
        if (pathLenConstraint < 0)
        {
            throw new IllegalArgumentException("pathLenConstraint cannot be negative");
        }
        this.cA = ASN1Boolean.getInstance(true);
        this.pathLenConstraint = ASN1Integer.valueOf(pathLenConstraint);
    }

    /**
     * create an object from its fields.
     *
     * @param cA the cA field, which is always part of the value: null stands for FALSE, its DEFAULT
     *            value, which is left out of the encoding.
     * @param pathLenConstraint the path length constraint, which must be non-negative and may be
     *            of any size, or null for none.
     */
    public BasicConstraints(
        ASN1Boolean cA,
        ASN1Integer pathLenConstraint)
    {
        if (pathLenConstraint != null && pathLenConstraint.isNegative())
        {
            throw new IllegalArgumentException("pathLenConstraint cannot be negative");
        }
        this.cA = cA == null ? ASN1Boolean.FALSE : cA;
        this.pathLenConstraint = pathLenConstraint;
    }

    public boolean isCA()
    {
        return cA.isTrue();
    }

    public BigInteger getPathLenConstraint()
    {
        if (pathLenConstraint != null)
        {
            return pathLenConstraint.getValue();
        }

        return null;
    }

    public ASN1Integer getPathLenConstraintInteger()
    {
        return pathLenConstraint;
    }

    /**
     * Produce an object suitable for an ASN1OutputStream.
     * <pre>
     * BasicConstraints := SEQUENCE {
     *    cA                  BOOLEAN DEFAULT FALSE,
     *    pathLenConstraint   INTEGER (0..MAX) OPTIONAL
     * }
     * </pre>
     * A cA of FALSE, the DEFAULT value, is left out.
     */
    public ASN1Primitive toASN1Primitive()
    {
        ASN1EncodableVector v = new ASN1EncodableVector(2);

        if (cA.isTrue())
        {
            v.add(cA);
        }

        if (pathLenConstraint != null)  // yes some people actually do this when cA is false...
        {
            v.add(pathLenConstraint);
        }

        return new DERSequence(v);
    }

    public String toString()
    {
        if (pathLenConstraint == null)
        {
            return "BasicConstraints: isCa(" + this.isCA() + ")";
        }
        return "BasicConstraints: isCa(" + this.isCA() + "), pathLenConstraint = " + pathLenConstraint.getValue();
    }
}
