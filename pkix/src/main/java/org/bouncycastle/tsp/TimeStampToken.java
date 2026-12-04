package org.bouncycastle.tsp;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.util.Collection;
import java.util.Date;
import java.util.HashSet;
import java.util.Iterator;
import java.util.NoSuchElementException;
import java.util.Set;

import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.cmp.PKIFailureInfo;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.Time;
import org.bouncycastle.asn1.ess.ESSCertID;
import org.bouncycastle.asn1.ess.ESSCertIDv2;
import org.bouncycastle.asn1.ess.SigningCertificate;
import org.bouncycastle.asn1.ess.SigningCertificateV2;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.tsp.TSTInfo;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.IssuerSerial;
import org.bouncycastle.cert.X509AttributeCertificateHolder;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.CMSProcessable;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerId;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.SignerInformationVerifier;
import org.bouncycastle.operator.DefaultDigestAlgorithmIdentifierFinder;
import org.bouncycastle.operator.DigestCalculator;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Properties;
import org.bouncycastle.util.Store;

/**
 * Carrier class for an RFC 3161 time-stamp token - the {@code SignedData} (CMS) structure, with
 * content type id-ct-TSTInfo, signed by the TSA. Provides access to the embedded
 * {@link TimeStampTokenInfo} and the means to verify the token against the signing certificate
 * (see {@link #validate(SignerInformationVerifier)}).
 * <p>
 * Construction checks the token's structure: the content type is id-ct-TSTInfo, there is exactly one
 * signer, and a signing-certificate signed attribute is present. Whether the token can be trusted is
 * decided by {@link #validate(SignerInformationVerifier, Set)}, which also checks that a signing-time
 * signed attribute, if present, agrees with the TSTInfo genTime to within the token's accuracy (plus a
 * one minute allowance); that check can be disabled with {@link Properties#TSP_ALLOW_INCONSISTENT_SIGNING_TIME}.
 */
public class TimeStampToken
{
    private static final long SIGNING_TIME_ALLOWANCE = 60 * 1000L;
    private static final DefaultDigestAlgorithmIdentifierFinder DIGEST_FINDER = new DefaultDigestAlgorithmIdentifierFinder();

    CMSSignedData tsToken;

    SignerInformation tsaSignerInfo;

    TimeStampTokenInfo tstInfo;
    
    ESSCertIDv2 certID;

    public TimeStampToken(ContentInfo contentInfo)
        throws TSPException, IOException
    {
        this(getSignedData(contentInfo));
    }

    private static CMSSignedData getSignedData(ContentInfo contentInfo)
        throws TSPException
    {
        try
        {
            return new CMSSignedData(contentInfo);
        }
        catch (CMSException e)
        {
            throw new TSPException("TSP parsing error: " + e.getMessage(), e.getCause());
        }
    }

    public TimeStampToken(CMSSignedData signedData)
        throws TSPException, IOException
    {
        this.tsToken = signedData;

        if (!this.tsToken.getSignedContentTypeOID().equals(PKCSObjectIdentifiers.id_ct_TSTInfo.getId()))
        {
            throw new TSPValidationException("ContentInfo object not for a time stamp.");
        }

        Collection<SignerInformation> signers = tsToken.getSignerInfos().getSigners();

        if (signers.size() != 1)
        {
            throw new TSPValidationException("Time-stamp token signed by "
                    + signers.size()
                    + " signers, but it must contain just the TSA signature.");
        }

        tsaSignerInfo = (SignerInformation)signers.iterator().next();

        try
        {
            CMSProcessable content = tsToken.getSignedContent();
            ByteArrayOutputStream bOut = new ByteArrayOutputStream();

            content.write(bOut);

            this.tstInfo = new TimeStampTokenInfo(TSTInfo.getInstance(bOut.toByteArray()));

            // A time-stamp token must carry the SigningCertificate(V2) as a *signed* attribute; a token
            // whose SignerInfo has no signed attributes at all (getSignedAttributes() == null) has none,
            // so reject it cleanly rather than NPE on the following .get(...) — a raw NullPointerException
            // would escape this ctor's declared throws TSPException, IOException contract.
            AttributeTable signedAttr = tsaSignerInfo.getSignedAttributes();

            if (signedAttr == null)
            {
                throw new TSPValidationException("no signing certificate attribute found, time stamp invalid.");
            }

            Attribute attr = signedAttr.get(PKCSObjectIdentifiers.id_aa_signingCertificate);

            if (attr != null)
            {
                if (attr.getAttrValues().size() < 1)
                {
                    throw new TSPException("signing certificate attribute MUST contain at least one AttributeValue");
                }

                SigningCertificate signCert = SigningCertificate.getInstance(attr.getAttrValues().getObjectAt(0));

                if (signCert.getCerts().length < 1)
                {
                    throw new TSPException("signing certificate attribute MUST contain at least one ESSCertID");
                }

                this.certID = ESSCertIDv2.from(ESSCertID.getInstance(signCert.getCerts()[0]));
            }
            else
            {
                attr = signedAttr.get(PKCSObjectIdentifiers.id_aa_signingCertificateV2);

                if (attr == null)
                {
                    throw new TSPValidationException("no signing certificate attribute found, time stamp invalid.");
                }

                if (attr.getAttrValues().size() < 1)
                {
                    throw new TSPException("signing certificate v2 attribute MUST contain at least one AttributeValue");
                }

                SigningCertificateV2 signCertV2 = SigningCertificateV2.getInstance(attr.getAttrValues().getObjectAt(0));

                if (signCertV2.getCerts().length < 1)
                {
                    throw new TSPException("signing certificate v2 attribute MUST contain at least one ESSCertIDv2");
                }

                this.certID = ESSCertIDv2.getInstance(signCertV2.getCerts()[0]);
            }
        }
        catch (CMSException e)
        {
            throw new TSPException(e.getMessage(), e.getUnderlyingException());
        }
        catch (IllegalArgumentException e)
        {
            throw new TSPException("malformed timestamp token: " + e, e);
        }
        catch (ClassCastException e)
        {
            throw new TSPException("malformed timestamp token: " + e, e);
        }
        catch (NoSuchElementException e)
        {
            throw new TSPException("malformed timestamp token: " + e, e);
        }
    }

    /**
     * A signing-time signed attribute (RFC 5652 sec. 11.3) on a time-stamp token is, like genTime, the TSA's
     * statement of when it produced the token; a token in which the two disagree was not produced as RFC 3161
     * describes and fails validation unless {@link Properties#TSP_ALLOW_INCONSISTENT_SIGNING_TIME} is set.
     */
    private void checkSigningTime()
        throws TSPValidationException
    {
        Attribute attr = tsaSignerInfo.getSignedAttributes().get(CMSAttributes.signingTime);

        if (attr == null || Properties.isOverrideSet(Properties.TSP_ALLOW_INCONSISTENT_SIGNING_TIME))
        {
            return;
        }

        if (attr.getAttrValues().size() != 1)
        {
            throw new TSPValidationException("signing-time attribute MUST contain exactly one value.");
        }

        Date signingTime = Time.getInstance(attr.getAttrValues().getObjectAt(0)).getDate();
        Date genTime = tstInfo.getGenTime();

        long allowance = SIGNING_TIME_ALLOWANCE;
        GenTimeAccuracy accuracy = tstInfo.getGenTimeAccuracy();
        if (accuracy != null)
        {
            allowance += accuracy.getSeconds() * 1000L + accuracy.getMillis() + 1;
        }

        long difference = signingTime.getTime() - genTime.getTime();
        if (difference > allowance || difference < -allowance)
        {
            throw new TSPValidationException("signing-time attribute does not agree with genTime.");
        }
    }

    /**
     * @return the parsed TSTInfo carried by this token.
     */
    public TimeStampTokenInfo getTimeStampInfo()
    {
        return tstInfo;
    }

    /**
     * @return the identifier of the signer (the TSA) of this token.
     */
    public SignerId getSID()
    {
        return tsaSignerInfo.getSID();
    }

    /**
     * @return the table of signed (authenticated) attributes on the token.
     */
    public AttributeTable getSignedAttributes()
    {
        return tsaSignerInfo.getSignedAttributes();
    }

    /**
     * @return the table of unsigned attributes on the token, null if there are none.
     */
    public AttributeTable getUnsignedAttributes()
    {
        return tsaSignerInfo.getUnsignedAttributes();
    }

    /**
     * @return a Store of the X.509 certificates carried by the token.
     */
    public Store<X509CertificateHolder> getCertificates()
    {
        return tsToken.getCertificates();
    }

    /**
     * @return a Store of the CRLs carried by the token.
     */
    public Store<X509CRLHolder> getCRLs()
    {
        return tsToken.getCRLs();
    }

    /**
     * @return a Store of the X.509 attribute certificates carried by the token.
     */
    public Store<X509AttributeCertificateHolder> getAttributeCertificates()
    {
        return tsToken.getAttributeCertificates();
    }

    /**
     * Validate the time stamp token.
     * <p>
     * To be valid the token must be signed by the passed in certificate and
     * the certificate must be the one referred to by the SigningCertificate
     * attribute included in the hashed attributes of the token. The
     * certificate must also have the ExtendedKeyUsageExtension with only
     * KeyPurposeId.id_kp_timeStamping and have been valid at the time the
     * timestamp was created.
     * </p>
     * <p>
     * The message imprint must also use a hash algorithm in {@link TSPAlgorithms#ALLOWED}, or in the list
     * given by {@link Properties#TSP_ALLOWED_IMPRINT_ALGORITHMS} if it is set.
     * </p>
     * <p>
     * A signing-time signed attribute, if present, must agree with the TSTInfo genTime to within the token's
     * accuracy plus one minute, unless {@link Properties#TSP_ALLOW_INCONSISTENT_SIGNING_TIME} is set.
     * </p>
     * <p>
     * A successful call to validate means all the above are true.
     * </p>
     *
     * @param sigVerifier the content verifier create the objects required to verify the CMS object in the timestamp.
     * @throws TSPException if an exception occurs in processing the token, or the imprint algorithm property
     * names an unknown digest.
     * @throws TSPValidationException if the certificate or signature fail to be valid, or the signing-time
     * attribute disagrees with genTime.
     * @throws IllegalArgumentException if the sigVerifierProvider has no associated certificate.
     */
    public void validate(
        SignerInformationVerifier sigVerifier)
        throws TSPException, TSPValidationException
    {
        validate(sigVerifier, getDefaultImprintAlgorithms());
    }

    private static Set getDefaultImprintAlgorithms()
        throws TSPException
    {
        Set names = Properties.asKeySet(Properties.TSP_ALLOWED_IMPRINT_ALGORITHMS);
        Set algorithms = new HashSet();

        for (Iterator it = names.iterator(); it.hasNext();)
        {
            String name = (String)it.next();
            if (name.length() != 0)
            {
                try
                {
                    algorithms.add(DIGEST_FINDER.find(name).getAlgorithm());
                }
                catch (IllegalArgumentException e)
                {
                    throw new TSPException("unknown digest algorithm in " + Properties.TSP_ALLOWED_IMPRINT_ALGORITHMS + ": " + name, e);
                }
            }
        }

        return algorithms.isEmpty() ? TSPAlgorithms.ALLOWED : algorithms;
    }

    /**
     * Validate the time stamp token, as for {@link #validate(SignerInformationVerifier)}, but accepting a
     * message imprint calculated with any of the passed in hash algorithms.
     *
     * @param sigVerifier the content verifier create the objects required to verify the CMS object in the timestamp.
     * @param allowedImprintAlgorithms the OIDs of the hash algorithms acceptable for the message imprint.
     * @throws TSPException if an exception occurs in processing the token.
     * @throws TSPValidationException if the imprint algorithm is not allowed (failure code badAlg), the
     * signing-time attribute disagrees with genTime, or the certificate or signature fail to be valid.
     * @throws IllegalArgumentException if the sigVerifierProvider has no associated certificate.
     */
    public void validate(
        SignerInformationVerifier sigVerifier,
        Set allowedImprintAlgorithms)
        throws TSPException, TSPValidationException
    {
        if (!allowedImprintAlgorithms.contains(tstInfo.getMessageImprintAlgOID()))
        {
            throw new TSPValidationException("message imprint algorithm not allowed.", PKIFailureInfo.badAlg);
        }

        checkSigningTime();

        if (!sigVerifier.hasAssociatedCertificate())
        {
            throw new IllegalArgumentException("verifier provider needs an associated certificate");
        }

        try
        {
            X509CertificateHolder certHolder = sigVerifier.getAssociatedCertificate();
            DigestCalculator calc = sigVerifier.getDigestCalculator(certID.getHashAlgorithm());

            OutputStream cOut = calc.getOutputStream();
            cOut.write(certHolder.getEncoded());
            cOut.close();

            if (!Arrays.constantTimeAreEqual(certID.getCertHashObject().getOctets(), calc.getDigest()))
            {
                throw new TSPValidationException("certificate hash does not match certID hash.");
            }

            IssuerSerial issuerSerial = certID.getIssuerSerial();
            if (issuerSerial != null)
            {
                Certificate c = certHolder.toASN1Structure();

                if (!issuerSerial.getSerial().equals(c.getSerialNumber()))
                {
                    throw new TSPValidationException("certificate serial number does not match certID for signature.");
                }

                GeneralName[] names = issuerSerial.getIssuer().getNames();
                boolean found = false;

                for (int i = 0; i != names.length; i++)
                {
                    if (names[i].getTagNo() == GeneralName.directoryName &&
                        X500Name.getInstance(names[i].getName()).equals(c.getIssuer()))
                    {
                        found = true;
                        break;
                    }
                }

                if (!found)
                {
                    throw new TSPValidationException("certificate name does not match certID for signature. ");
                }
            }

            TSPUtil.validateCertificate(certHolder);

            if (!certHolder.isValidOn(tstInfo.getGenTime()))
            {
                throw new TSPValidationException("certificate not valid when time stamp created.");
            }

            if (!tsaSignerInfo.verify(sigVerifier))
            {
                throw new TSPValidationException("signature not created by certificate.");
            }
        }
        catch (CMSException e)
        {
            if (e.getUnderlyingException() != null)
            {
                throw new TSPException(e.getMessage(), e.getUnderlyingException());
            }
            else
            {
                throw new TSPException("CMS exception: " + e, e);
            }
        }
        catch (IOException e)
        {
            throw new TSPException("problem processing certificate: " + e, e);
        }
        catch (OperatorCreationException e)
        {
            throw new TSPException("unable to create digest: " + e.getMessage(), e);
        }
    }

    /**
     * Return true if the signature on time stamp token is valid.
     * <p>
     * Note: this is a much weaker proof of correctness than calling validate(); in particular it does not check
     * the certificate binding, or that a signing-time attribute agrees with the TSTInfo genTime.
     * </p>
     *
     * @param sigVerifier the content verifier create the objects required to verify the CMS object in the timestamp.
     * @return true if the signature matches, false otherwise.
     * @throws TSPException if the signature cannot be processed or the provider cannot match the algorithm.
     */
    public boolean isSignatureValid(
        SignerInformationVerifier sigVerifier)
        throws TSPException
    {
        try
        {
            return tsaSignerInfo.verify(sigVerifier);
        }
        catch (CMSException e)
        {
            if (e.getUnderlyingException() != null)
            {
                throw new TSPException(e.getMessage(), e.getUnderlyingException());
            }
            else
            {
                throw new TSPException("CMS exception: " + e, e);
            }
        }
    }

    /**
     * Return the underlying CMSSignedData object.
     * 
     * @return the underlying CMS structure.
     */
    public CMSSignedData toCMSSignedData()
    {
        return tsToken;
    }
    
    /**
     * Return a ASN.1 encoded byte stream representing the encoded object.
     * 
     * @throws IOException if encoding fails.
     */
    public byte[] getEncoded() 
        throws IOException
    {
        return tsToken.getEncoded(ASN1Encoding.DL);
    }

    /**
     * return the ASN.1 encoded representation of this object using the specified encoding.
     *
     * @param encoding the ASN.1 encoding format to use ("BER", "DL", or "DER").
     */
    public byte[] getEncoded(String encoding)
        throws IOException
    {
        return tsToken.getEncoded(encoding);
    }
}
