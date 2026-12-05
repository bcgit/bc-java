package org.bouncycastle.asn1.ess;

import org.bouncycastle.asn1.ASN1Object;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.x509.PolicyInformation;

public class SigningCertificateV2
    extends ASN1Object
{
    ASN1Sequence certs;
    ASN1Sequence policies;

    public static SigningCertificateV2 getInstance(Object o)
    {
        if (o instanceof SigningCertificateV2)
        {
            return (SigningCertificateV2)o;
        }
        else if (o != null)
        {
            return new SigningCertificateV2(ASN1Sequence.getInstance(o));
        }

        return null;
    }

    private SigningCertificateV2(ASN1Sequence seq)
    {
        if (seq.size() < 1 || seq.size() > 2)
        {
            throw new IllegalArgumentException("Bad sequence size: " + seq.size());
        }

        this.certs = ASN1Sequence.getInstance(seq.getObjectAt(0));

        if (seq.size() > 1)
        {
            this.policies = ASN1Sequence.getInstance(seq.getObjectAt(1));
        }
    }

    public SigningCertificateV2(
        ESSCertIDv2 cert)
    {
        this.certs = new DERSequence(cert);
    }

    public SigningCertificateV2(
        ESSCertIDv2[] certs)
    {
        this(certs, null);
    }

    public SigningCertificateV2(
        ESSCertIDv2[] certs,
        PolicyInformation[] policies)
    {
        this.certs = new DERSequence(certs);

        if (policies != null)
        {
            this.policies = new DERSequence(policies);
        }
    }

    public ESSCertIDv2[] getCerts()
    {
        ESSCertIDv2[] cs = new ESSCertIDv2[certs.size()];
        for (int i = 0; i != certs.size(); i++)
        {
            cs[i] = ESSCertIDv2.getInstance(certs.getObjectAt(i));
        }
        return cs;
    }

    public PolicyInformation[] getPolicies()
    {
        if (policies == null)
        {
            return null;
        }

        PolicyInformation[] ps = new PolicyInformation[policies.size()];
        for (int i = 0; i != policies.size(); i++)
        {
            ps[i] = PolicyInformation.getInstance(policies.getObjectAt(i));
        }
        return ps;
    }

    /**
     * <pre>
     * SigningCertificateV2 ::=  SEQUENCE {
     *      certs        SEQUENCE OF ESSCertIDv2,
     *      policies     SEQUENCE OF PolicyInformation OPTIONAL
     * }
     * </pre>
     */
    public ASN1Primitive toASN1Primitive()
    {
        return policies == null
            ? new DERSequence(certs)
            : new DERSequence(certs, policies);
    }
}
