package org.bouncycastle.cms;

import java.io.IOException;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.Iterator;
import java.util.List;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.cms.CMSAlgorithmProtection;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.cms.IssuerAndSerialNumber;
import org.bouncycastle.asn1.cms.SignerIdentifier;
import org.bouncycastle.asn1.cms.SignerInfo;
import org.bouncycastle.asn1.cms.Time;
import org.bouncycastle.asn1.oiw.OIWObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.DigestInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.operator.ContentVerifier;
import org.bouncycastle.operator.DigestCalculator;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.RawContentVerifier;
import org.bouncycastle.operator.RuntimeOperatorException;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.io.TeeOutputStream;

/**
 * an expanded SignerInfo block from a CMS Signed message
 */
public class SignerInformation
{
    private final SignerId sid;
    private final CMSProcessable content;
    private final byte[] signature;
    private final ASN1ObjectIdentifier contentType;
    private final boolean isCounterSignature;

    // Derived
    private AttributeTable signedAttributeTable;
    private AttributeTable unsignedAttributeTable;
    private byte[] resultDigest;
    private ContentDigestCache digestCache;

    protected final SignerInfo info;
    protected final AlgorithmIdentifier digestAlgorithm;
    protected final AlgorithmIdentifier encryptionAlgorithm;
    protected final ASN1Set signedAttributeSet;
    protected final ASN1Set unsignedAttributeSet;

    SignerInformation(
        SignerInfo info,
        ASN1ObjectIdentifier contentType,
        CMSProcessable content,
        byte[] resultDigest)
    {
        this(info, contentType, content, resultDigest, null);
    }

    /**
     * @param digestCache the content digests shared with the other signers of the same message, or null.
     */
    SignerInformation(
        SignerInfo info,
        ASN1ObjectIdentifier contentType,
        CMSProcessable content,
        byte[] resultDigest,
        ContentDigestCache digestCache)
    {
        this.info = info;
        this.contentType = contentType;
        this.isCounterSignature = contentType == null;

        SignerIdentifier s = info.getSID();

        if (s.isTagged())
        {
            ASN1OctetString octs = ASN1OctetString.getInstance(s.getId());

            sid = new SignerId(octs.getOctets());
        }
        else
        {
            IssuerAndSerialNumber iAnds = IssuerAndSerialNumber.getInstance(s.getId());

            sid = new SignerId(iAnds.getName(), iAnds.getSerialNumber().getValue());
        }

        this.digestAlgorithm = info.getDigestAlgorithm();
        this.signedAttributeSet = info.getAuthenticatedAttributes();
        this.unsignedAttributeSet = info.getUnauthenticatedAttributes();
        this.encryptionAlgorithm = info.getDigestEncryptionAlgorithm();
        this.signature = info.getEncryptedDigest().getOctets();

        this.content = content;
        this.resultDigest = resultDigest;
        this.digestCache = digestCache;
    }

    /**
     * Protected constructor. In some cases clients have their own idea about how to encode
     * the signed attributes and calculate the signature. This constructor is to allow developers
     * to deal with that by extending off the class and overriding methods like getSignedAttributes().
     *
     * @param baseInfo the SignerInformation to base this one on.
     */
    protected SignerInformation(SignerInformation baseInfo)
    {
        this(baseInfo, baseInfo.info);
    }

    /**
     * Protected constructor. In some cases clients also have their own ideas about what
     * goes in various SignerInfo fields. This constructor is to allow developers to deal with
     * that by also tweaking the SignerInfo so that these issues can be dealt with.
     *
     * @param baseInfo the SignerInformation to base this one on.
     * @param info     the SignerInfo to associate with the existing baseInfo data.
     */
    protected SignerInformation(SignerInformation baseInfo, SignerInfo info)
    {
        this.info = info;
        this.contentType = baseInfo.contentType;
        this.isCounterSignature = baseInfo.isCounterSignature();
        this.sid = baseInfo.getSID();
        this.digestAlgorithm = info.getDigestAlgorithm();
        this.signedAttributeSet = info.getAuthenticatedAttributes();
        this.unsignedAttributeSet = info.getUnauthenticatedAttributes();
        this.encryptionAlgorithm = info.getDigestEncryptionAlgorithm();
        this.signature = info.getEncryptedDigest().getOctets();
        this.content = baseInfo.content;
        this.resultDigest = baseInfo.resultDigest;
        this.digestCache = baseInfo.digestCache;
        this.signedAttributeTable = getSignedAttributes();
        this.unsignedAttributeTable = getUnsignedAttributes();
    }

    public boolean isCounterSignature()
    {
        return isCounterSignature;
    }

    public ASN1ObjectIdentifier getContentType()
    {
        return this.contentType;
    }

    public SignerId getSID()
    {
        return sid;
    }

    /**
     * return the version number for this objects underlying SignerInfo structure.
     */
    public int getVersion()
    {
        return info.getVersion().intValueExact();
    }

    public AlgorithmIdentifier getDigestAlgorithmID()
    {
        return digestAlgorithm;
    }

    /**
     * return the object identifier for the signature.
     */
    public String getDigestAlgOID()
    {
        return digestAlgorithm.getAlgorithm().getId();
    }

    /**
     * return the signature parameters, or null if there aren't any.
     */
    public byte[] getDigestAlgParams()
    {
        try
        {
            return CMSUtils.encodeObj(digestAlgorithm.getParameters());
        }
        catch (Exception e)
        {
            throw new RuntimeException("exception getting digest parameters " + e);
        }
    }

    /**
     * return the content digest that was calculated during verification.
     */
    public byte[] getContentDigest()
    {
        if (resultDigest == null)
        {
            throw new IllegalStateException("method can only be called after verify.");
        }

        return Arrays.clone(resultDigest);
    }

    /**
     * return the object identifier for the signature.
     */
    public String getEncryptionAlgOID()
    {
        return encryptionAlgorithm.getAlgorithm().getId();
    }

    /**
     * return the signature/encryption algorithm parameters, or null if
     * there aren't any.
     */
    public byte[] getEncryptionAlgParams()
    {
        try
        {
            return CMSUtils.encodeObj(encryptionAlgorithm.getParameters());
        }
        catch (Exception e)
        {
            throw new RuntimeException("exception getting encryption parameters " + e);
        }
    }

    /**
     * return a table of the signed attributes - indexed by
     * the OID of the attribute.
     */
    public AttributeTable getSignedAttributes()
    {
        if (signedAttributeSet != null && signedAttributeTable == null)
        {
            signedAttributeTable = new AttributeTable(signedAttributeSet);
        }

        return signedAttributeTable;
    }

    /**
     * return a table of the unsigned attributes indexed by
     * the OID of the attribute.
     */
    public AttributeTable getUnsignedAttributes()
    {
        if (unsignedAttributeSet != null && unsignedAttributeTable == null)
        {
            unsignedAttributeTable = new AttributeTable(unsignedAttributeSet);
        }

        return unsignedAttributeTable;
    }

    /**
     * return the encoded signature
     */
    public byte[] getSignature()
    {
        return Arrays.clone(signature);
    }

    /**
     * Return a SignerInformationStore containing the counter signatures attached to this
     * signer. If no counter signatures are present an empty store is returned.
     */
    public SignerInformationStore getCounterSignatures()
    {
        // TODO There are several checks implied by the RFC3852 comments that are missing

        /*
        The countersignature attribute MUST be an unsigned attribute; it MUST
        NOT be a signed attribute, an authenticated attribute, an
        unauthenticated attribute, or an unprotected attribute.
        */
        AttributeTable unsignedAttributeTable = getUnsignedAttributes();
        if (unsignedAttributeTable == null)
        {
            return new SignerInformationStore(new ArrayList(0));
        }

        List counterSignatures = new ArrayList();

        /*
        The UnsignedAttributes syntax is defined as a SET OF Attributes.  The
        UnsignedAttributes in a signerInfo may include multiple instances of
        the countersignature attribute.
        */
        ASN1EncodableVector allCSAttrs = unsignedAttributeTable.getAll(CMSAttributes.counterSignature);

        for (int i = 0; i < allCSAttrs.size(); ++i)
        {
            Attribute counterSignatureAttribute = (Attribute)allCSAttrs.get(i);            

            /*
            A countersignature attribute can have multiple attribute values.  The
            syntax is defined as a SET OF AttributeValue, and there MUST be one
            or more instances of AttributeValue present.
            */
            ASN1Set values = counterSignatureAttribute.getAttrValues();
            if (values.size() < 1)
            {
                // TODO Throw an appropriate exception?
            }

            for (Enumeration en = values.getObjects(); en.hasMoreElements(); )
            {
                /*
                Countersignature values have the same meaning as SignerInfo values
                for ordinary signatures, except that:

                   1. The signedAttributes field MUST NOT contain a content-type
                      attribute; there is no content type for countersignatures.

                   2. The signedAttributes field MUST contain a message-digest
                      attribute if it contains any other attributes.

                   3. The input to the message-digesting process is the contents
                      octets of the DER encoding of the signatureValue field of the
                      SignerInfo value with which the attribute is associated.
                */
                SignerInfo si = SignerInfo.getInstance(en.nextElement());

                counterSignatures.add(new SignerInformation(si, null, new CMSProcessableByteArray(getSignature()), null));
            }
        }

        return new SignerInformationStore(counterSignatures);
    }

    /**
     * return the DER encoding of the signed attributes.
     *
     * @throws IOException if an encoding error occurs.
     */
    public byte[] getEncodedSignedAttributes()
        throws IOException
    {
        if (signedAttributeSet != null)
        {
            return signedAttributeSet.getEncoded(ASN1Encoding.DER);
        }

        return null;
    }

    private boolean doVerify(
        SignerInformationVerifier verifier)
        throws CMSException
    {
        // the "pure" signature algorithms restrict which digest algorithm a SignerInfo may name
        CMSSignedHelper.checkDigestAlgorithm(encryptionAlgorithm, info.getDigestAlgorithm(), signedAttributeSet != null);

        AlgorithmIdentifier realDigestAlgorithm = signedAttributeSet != null ?
            info.getDigestAlgorithm() : translateBrokenRSAPkcs7(encryptionAlgorithm, info.getDigestAlgorithm());
        ContentVerifier contentVerifier;

        try
        {
            contentVerifier = verifier.getContentVerifier(encryptionAlgorithm, realDigestAlgorithm);
        }
        catch (OperatorCreationException e)
        {
            throw new CMSException("can't create content verifier: " + e.getMessage(), e);
        }

        try
        {
            OutputStream sigOut = contentVerifier.getOutputStream();

            if (resultDigest == null && content != null && digestCache != null)
            {
                // another signer of the message may already have digested the content under this algorithm
                resultDigest = digestCache.get(realDigestAlgorithm);
            }

            if (resultDigest == null)
            {
                if (content != null && digestCache != null)
                {
                    digestCache.checkRoom(realDigestAlgorithm);
                }

                DigestCalculator calc = verifier.getDigestCalculator(realDigestAlgorithm);
                if (content != null)
                {
                    OutputStream digOut = calc.getOutputStream();

                    if (signedAttributeSet == null)
                    {
                        if (contentVerifier instanceof RawContentVerifier)
                        {
                            content.write(digOut);
                        }
                        else
                        {
                            OutputStream cOut = new TeeOutputStream(digOut, sigOut);

                            content.write(cOut);

                            cOut.close();
                        }
                    }
                    else
                    {
                        content.write(digOut);
                        sigOut.write(this.getEncodedSignedAttributes());
                    }

                    digOut.close();
                }
                else if (signedAttributeSet != null)
                {
                    sigOut.write(this.getEncodedSignedAttributes());
                }
                else
                {
                    // TODO Get rid of this exception and just treat content==null as empty not missing?
                    throw new CMSException("data not encapsulated in signature - use detached constructor.");
                }

                resultDigest = calc.getDigest();

                if (content != null && digestCache != null)
                {
                    digestCache.put(realDigestAlgorithm, resultDigest);
                }
            }
            else
            {
                if (signedAttributeSet == null)
                {
                    if (content != null)
                    {
                        content.write(sigOut);
                    }
                }
                else
                {
                    sigOut.write(this.getEncodedSignedAttributes());
                }
            }

            sigOut.close();
        }
        catch (IOException e)
        {
            throw new CMSException("can't process mime object to create signature.", e);
        }
        catch (OperatorCreationException e)
        {
            throw new CMSException("can't create digest calculator: " + e.getMessage(), e);
        }

        // RFC 3852 11.1 Check the content-type attribute is correct
        verifyContentTypeAttributeValue();

        // RFC 6211 Validate Algorithm Protection attribute if present
        verifyAlgorithmProtectionAttribute();

        // RFC 3852 11.2 Check the message-digest attribute is correct
        verifyMessageDigestAttribute();

        // RFC 3852 11.4 Validate countersignature attribute(s)
        verifyCounterSignatureAttribute();

        try
        {
            if (signedAttributeSet == null && resultDigest != null)
            {
                if (contentVerifier instanceof RawContentVerifier)
                {
                    RawContentVerifier rawVerifier = (RawContentVerifier)contentVerifier;

                    if (CMSSignedHelper.INSTANCE.isRSASigAlg(encryptionAlgorithm))
                    {
                        DigestInfo digInfo = new DigestInfo(new AlgorithmIdentifier(realDigestAlgorithm.getAlgorithm(), DERNull.INSTANCE), resultDigest);

                        return rawVerifier.verify(digInfo.getEncoded(ASN1Encoding.DER), this.getSignature());
                    }

                    return rawVerifier.verify(resultDigest, this.getSignature());
                }
            }

            return contentVerifier.verify(this.getSignature());
        }
        catch (IOException e)
        {
            throw new CMSException("can't process mime object to create signature.", e);
        }
        catch (RuntimeOperatorException e)
        {
            // a verifier's verify() declares no checked exception, so one whose Signature refuses the
            // signature bytes - a DSA or ECDSA signature that does not decode, say - reports it unchecked
            throw new CMSException("unable to verify signature: " + e.getMessage(), e);
        }
    }

    /**
     * RFC 3852 11.1 Check the content-type attribute is correct
     *
     * @throws CMSException when content-type was invalid.
     */
    private void verifyContentTypeAttributeValue()
        throws CMSException
    {
        ASN1Encodable validContentType = getSingleValuedSignedAttribute(CMSAttributes.contentType, "content-type");
        if (validContentType == null)
        {
            if (!isCounterSignature && signedAttributeSet != null)
            {
                throw new CMSException("The content-type attribute type MUST be present whenever signed attributes are present in signed-data");
            }
        }
        else
        {
            if (isCounterSignature)
            {
                throw new CMSException("[For counter signatures,] the signedAttributes field MUST NOT contain a content-type attribute");
            }

            if (!(validContentType instanceof ASN1ObjectIdentifier))
            {
                throw new CMSException("content-type attribute value not of ASN.1 type 'OBJECT IDENTIFIER'");
            }

            ASN1ObjectIdentifier signedContentType = (ASN1ObjectIdentifier)validContentType;

            if (!signedContentType.equals(contentType))
            {
                throw new CMSException("content-type attribute value does not match eContentType");
            }
        }
    }

    /**
     * RFC 3852 11.2 Check the message-digest attribute is correct
     *
     * @throws CMSException when message-digest attribute was rejected
     */
    private void verifyMessageDigestAttribute()
        throws CMSException
    {
        ASN1Encodable validMessageDigest = getSingleValuedSignedAttribute(CMSAttributes.messageDigest,
            "message-digest");
        if (validMessageDigest == null)
        {
            if (signedAttributeSet != null)
            {
                throw new CMSException("the message-digest signed attribute type MUST be present when there are any signed attributes present");
            }
        }
        else
        {
            if (!(validMessageDigest instanceof ASN1OctetString))
            {
                throw new CMSException("message-digest attribute value not of ASN.1 type 'OCTET STRING'");
            }

            ASN1OctetString signedMessageDigest = (ASN1OctetString)validMessageDigest;

            if (!Arrays.constantTimeAreEqual(resultDigest, signedMessageDigest.getOctets()))
            {
                throw new CMSSignerDigestMismatchException("message-digest attribute value does not match calculated value");
            }
        }
    }

    /**
     * RFC 6211 Validate Algorithm Protection attribute if present
     *
     * @throws CMSException when cmsAlgorithmProtect attribute was rejected
     */
    private void verifyAlgorithmProtectionAttribute()
        throws CMSException
    {
        // RFC 6211 gives 1.2.840.113549.1.9.52, the IANA registry 1.2.840.113549.1.9.16.2.52; accept either, but only one.
        ASN1Encodable validAlgorithmProtection = getSingleValuedSignedAttribute(CMSAttributes.cmsAlgorithmProtect,
            "cmsAlgorithmProtect");
        ASN1Encodable ianaAlgorithmProtection = getSingleValuedSignedAttribute(CMSAttributes.cmsAlgorithmProtectIANA,
            "cmsAlgorithmProtect");
        if (ianaAlgorithmProtection != null)
        {
            if (validAlgorithmProtection != null)
            {
                throw new CMSException("The SignedAttributes in a SignerInfo MUST NOT include multiple instances of the cmsAlgorithmProtect attribute");
            }
            validAlgorithmProtection = ianaAlgorithmProtection;
        }
        if (validAlgorithmProtection != null)
        {
            CMSAlgorithmProtection algorithmProtection = CMSAlgorithmProtection.getInstance(validAlgorithmProtection);

            if (!CMSUtils.isEquivalent(algorithmProtection.getDigestAlgorithm(), info.getDigestAlgorithm()))
            {
                throw new CMSException("CMS Algorithm Protection check failed for digestAlgorithm");
            }

            if (!CMSUtils.isEquivalent(algorithmProtection.getSignatureAlgorithm(),
                info.getDigestEncryptionAlgorithm()))
            {
                throw new CMSException("CMS Algorithm Protection check failed for signatureAlgorithm");
            }
        }
    }

    /**
     * RFC 3852 11.4 Validate countersignature attribute(s)
     *
     * @throws CMSException when countersignature attribute was rejected
     */
    private void verifyCounterSignatureAttribute()
        throws CMSException
    {
        AttributeTable signedAttrTable = getSignedAttributes();
        if (signedAttrTable != null && signedAttrTable.hasAny(CMSAttributes.counterSignature))
        {
            throw new CMSException("A countersignature attribute MUST NOT be a signed attribute");
        }

        AttributeTable unsignedAttrTable = this.getUnsignedAttributes();
        if (unsignedAttrTable != null)
        {
            ASN1EncodableVector csAttrs = unsignedAttrTable.getAll(CMSAttributes.counterSignature);
            for (int i = 0; i < csAttrs.size(); ++i)
            {
                Attribute csAttr = Attribute.getInstance(csAttrs.get(i));
                if (csAttr.getAttrValues().size() < 1)
                {
                    throw new CMSException("A countersignature attribute MUST contain at least one AttributeValue");
                }

                // Note: We don't recursively validate the countersignature value
            }
        }
    }

    /**
     * Verify that the given verifier can successfully verify the signature on
     * this SignerInformation object.
     *
     * @param verifier a suitably configured SignerInformationVerifier.
     * @return true if the signer information is verified, false otherwise.
     * @throws org.bouncycastle.cms.CMSVerifierCertificateNotValidException if the provider has an associated certificate and the certificate is not valid at the time given as the SignerInfo's signing time.
     * @throws org.bouncycastle.cms.CMSException if the verifier is unable to create a ContentVerifiers or DigestCalculators.
     */
    public boolean verify(SignerInformationVerifier verifier)
        throws CMSException
    {
        Time signingTime = getSigningTime();   // has to be validated if present.

        if (verifier.hasAssociatedCertificate())
        {
            if (signingTime != null)
            {
                X509CertificateHolder dcv = verifier.getAssociatedCertificate();

                if (!dcv.isValidOn(signingTime.getDate()))
                {
                    throw new CMSVerifierCertificateNotValidException("verifier not valid at signingTime");
                }
            }
        }

        return doVerify(verifier);
    }

    /**
     * Return the underlying ASN.1 object defining this SignerInformation object.
     *
     * @return a SignerInfo.
     */
    public SignerInfo toASN1Structure()
    {
        return info;
    }

    private ASN1Encodable getSingleValuedSignedAttribute(ASN1ObjectIdentifier attrOID, String printableName)
        throws CMSException
    {
        AttributeTable unsignedAttrTable = getUnsignedAttributes();
        if (unsignedAttrTable != null && unsignedAttrTable.hasAny(attrOID))
        {
            throw new CMSException("The " + printableName + " attribute MUST NOT be an unsigned attribute");
        }

        AttributeTable signedAttrTable = getSignedAttributes();
        if (signedAttrTable == null)
        {
            return null;
        }

        ASN1EncodableVector v = signedAttrTable.getAll(attrOID);
        switch (v.size())
        {
        case 0:
            return null;
        case 1:
        {
            Attribute t = (Attribute)v.get(0);
            ASN1Set attrValues = t.getAttrValues();
            if (attrValues.size() != 1)
            {
                throw new CMSException("A " + printableName + " attribute MUST have a single attribute value");
            }

            return attrValues.getObjectAt(0);
        }
        default:
            throw new CMSException("The SignedAttributes in a SignerInfo MUST NOT include multiple instances of the "
                + printableName + " attribute");
        }
    }

    private Time getSigningTime()
        throws CMSException
    {
        ASN1Encodable validSigningTime = getSingleValuedSignedAttribute(CMSAttributes.signingTime, "signing-time");
        if (validSigningTime == null)
        {
            return null;
        }

        try
        {
            return Time.getInstance(validSigningTime);
        }
        catch (IllegalArgumentException e)
        {
            throw new CMSException("signing-time attribute value not a valid 'Time' structure");
        }
    }

    /**
     * Return a signer information object with the passed in unsigned
     * attributes replacing the ones that are current associated with
     * the object passed in.
     *
     * @param signerInformation  the signerInfo to be used as the basis.
     * @param unsignedAttributes the unsigned attributes to add.
     * @return a copy of the original SignerInformationObject with the changed attributes.
     */
    public static SignerInformation replaceUnsignedAttributes(
        SignerInformation signerInformation,
        AttributeTable unsignedAttributes)
    {
        SignerInfo sInfo = signerInformation.info;
        ASN1Set unsignedAttr = null;

        if (unsignedAttributes != null)
        {
            unsignedAttr = new DERSet(unsignedAttributes.toASN1EncodableVector());
        }

        return new SignerInformation(
            new SignerInfo(sInfo.getSID(), sInfo.getDigestAlgorithm(),
                sInfo.getAuthenticatedAttributes(), sInfo.getDigestEncryptionAlgorithm(), sInfo.getEncryptedDigest(), unsignedAttr),
            signerInformation.contentType, signerInformation.content, null);
    }

    /**
     * Return a signer information object with passed in SignerInformationStore representing counter
     * signatures attached as an unsigned attribute. The supplied counter-signers become peers of any
     * counter-signers already attached to <code>signerInformation</code> &mdash; to nest a counter-
     * signature underneath an existing counter-signer (a counter-counter-signature) use the
     * three-argument overload that takes a target SignerId.
     *
     * @param signerInformation the signerInfo to be used as the basis.
     * @param counterSigners    signer info objects carrying counter signature.
     * @return a copy of the original SignerInformationObject with the changed attributes.
     */
    public static SignerInformation addCounterSigners(
        SignerInformation signerInformation,
        SignerInformationStore counterSigners)
    {
        // TODO Perform checks from RFC 3852 11.4

        SignerInfo sInfo = signerInformation.info;
        AttributeTable unsignedAttr = signerInformation.getUnsignedAttributes();
        ASN1EncodableVector v;

        if (unsignedAttr != null)
        {
            v = unsignedAttr.toASN1EncodableVector();
        }
        else
        {
            v = new ASN1EncodableVector();
        }

        ASN1EncodableVector sigs = new ASN1EncodableVector();

        for (Iterator it = counterSigners.getSigners().iterator(); it.hasNext(); )
        {
            sigs.add(((SignerInformation)it.next()).toASN1Structure());
        }

        v.add(new Attribute(CMSAttributes.counterSignature, new DERSet(sigs)));

        return new SignerInformation(
            new SignerInfo(sInfo.getSID(), sInfo.getDigestAlgorithm(),
                sInfo.getAuthenticatedAttributes(), sInfo.getDigestEncryptionAlgorithm(), sInfo.getEncryptedDigest(), new DERSet(v)),
            signerInformation.contentType, signerInformation.content, null);
    }

    /**
     * Return a signer information object with the supplied counter-signers attached as an unsigned
     * attribute of the counter-signer (anywhere in the counter-signature subtree of
     * <code>signerInformation</code>) whose SID matches <code>targetCounterSigner</code>. The
     * containing SignerInfos are rebuilt on the way back up; counter-signatures live in
     * unsignedAttributes which is not covered by the enclosing signer's signature, so no
     * re-signing is performed and all existing signatures remain valid.
     * <p>
     * If multiple counter-signers in the subtree match the SID, the supplied counter-signers are
     * appended to each of them.
     *
     * @param signerInformation   the signerInfo whose counter-signature subtree is to be enriched.
     * @param targetCounterSigner SID identifying the counter-signer to attach to.
     * @param counterSigners      signer info objects carrying counter-signatures to nest under the target.
     * @return a copy of <code>signerInformation</code> with the change applied.
     * @throws IllegalArgumentException if no counter-signer in the subtree matches <code>targetCounterSigner</code>.
     */
    public static SignerInformation addCounterSigners(
        SignerInformation signerInformation,
        SignerId targetCounterSigner,
        SignerInformationStore counterSigners)
    {
        SignerInformation result = rewriteCounterSignatures(signerInformation, targetCounterSigner, counterSigners);
        if (result == null)
        {
            throw new IllegalArgumentException("no counter-signer matches the supplied SignerId");
        }
        return result;
    }

    private static SignerInformation rewriteCounterSignatures(
        SignerInformation signer,
        SignerId target,
        SignerInformationStore newCounterSigners)
    {
        SignerInformationStore existing = signer.getCounterSignatures();
        if (existing.size() == 0)
        {
            return null;
        }

        List rebuilt = new ArrayList();
        boolean modified = false;
        for (Iterator it = existing.getSigners().iterator(); it.hasNext();)
        {
            SignerInformation cs = (SignerInformation)it.next();
            if (target.match(cs))
            {
                rebuilt.add(addCounterSigners(cs, newCounterSigners));
                modified = true;
            }
            else
            {
                SignerInformation deeper = rewriteCounterSignatures(cs, target, newCounterSigners);
                if (deeper != null)
                {
                    rebuilt.add(deeper);
                    modified = true;
                }
                else
                {
                    rebuilt.add(cs);
                }
            }
        }
        if (!modified)
        {
            return null;
        }

        return replaceCounterSignatures(signer, rebuilt);
    }

    private static SignerInformation replaceCounterSignatures(
        SignerInformation signer,
        List newCounterSigners)
    {
        SignerInfo sInfo = signer.info;
        AttributeTable unsignedAttr = signer.getUnsignedAttributes();
        ASN1EncodableVector v = new ASN1EncodableVector();

        if (unsignedAttr != null)
        {
            ASN1EncodableVector all = unsignedAttr.toASN1EncodableVector();
            for (int i = 0; i < all.size(); i++)
            {
                Attribute attr = (Attribute)all.get(i);
                if (!CMSAttributes.counterSignature.equals(attr.getAttrType()))
                {
                    v.add(attr);
                }
            }
        }

        ASN1EncodableVector sigs = new ASN1EncodableVector();
        for (Iterator it = newCounterSigners.iterator(); it.hasNext();)
        {
            sigs.add(((SignerInformation)it.next()).toASN1Structure());
        }
        v.add(new Attribute(CMSAttributes.counterSignature, new DERSet(sigs)));

        return new SignerInformation(
            new SignerInfo(sInfo.getSID(), sInfo.getDigestAlgorithm(),
                sInfo.getAuthenticatedAttributes(), sInfo.getDigestEncryptionAlgorithm(), sInfo.getEncryptedDigest(), new DERSet(v)),
            signer.contentType, signer.content, null);
    }

    private static AlgorithmIdentifier translateBrokenRSAPkcs7(AlgorithmIdentifier encryptionAlgorithm, AlgorithmIdentifier digestAlgorithm)
    {
        if (PKCSObjectIdentifiers.rsaEncryption.equals(encryptionAlgorithm.getAlgorithm()))
        {
            // Yes, some people really did this.
            if (OIWObjectIdentifiers.sha1WithRSA.equals(digestAlgorithm.getAlgorithm())
                || PKCSObjectIdentifiers.sha1WithRSAEncryption.equals(digestAlgorithm.getAlgorithm()))
            {
                return new AlgorithmIdentifier(OIWObjectIdentifiers.idSHA1, DERNull.INSTANCE);
            }
        }

        return digestAlgorithm;
    }
}
