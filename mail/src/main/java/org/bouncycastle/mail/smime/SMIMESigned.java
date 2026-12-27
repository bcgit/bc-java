package org.bouncycastle.mail.smime;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.AccessController;
import java.security.PrivilegedAction;

import javax.activation.CommandMap;
import javax.activation.MailcapCommandMap;
import javax.mail.BodyPart;
import javax.mail.MessagingException;
import javax.mail.Part;
import javax.mail.Session;
import javax.mail.internet.MimeBodyPart;
import javax.mail.internet.MimeMessage;
import javax.mail.internet.MimeMultipart;
import javax.mail.internet.MimePart;

import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.CMSProcessable;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.mail.smime.util.CRLFOutputStream;

/**
 * general class for handling a pkcs7-signature message.
 * <p>
 * (SMIMESignedParser may be preferred e.g. for large files, since it avoids loading all the data at once).
 * <p>
 * A simple example of usage - note, in the example below the validity of
 * the certificate isn't verified, just the fact that one of the certs 
 * matches the given signer...
 * <p>
 * <pre>
 *  CertStore               certs = s.getCertificates("Collection", "BC");
 *  SignerInformationStore  signers = s.getSignerInfos();
 *  Collection              c = signers.getSigners();
 *  Iterator                it = c.iterator();
 *  
 *  while (it.hasNext())
 *  {
 *      SignerInformation   signer = (SignerInformation)it.next();
 *      Collection          certCollection = certs.getCertificates(signer.getSID());
 *  
 *      Iterator        certIt = certCollection.iterator();
 *      X509Certificate cert = (X509Certificate)certIt.next();
 *  
 *      if (signer.verify(cert.getPublicKey()))
 *      {
 *          verified++;
 *      }   
 *  }
 * </pre>
 * <p>
 * Note: if you are using this class with AS2 or some other protocol
 * that does not use 7bit as the default content transfer encoding you
 * will need to use the constructor that allows you to specify the default
 * content transfer encoding, such as "binary".
 * </p>
 */
public class SMIMESigned
    extends CMSSignedData
{
    Object                  message;
    MimeBodyPart            content;

    static
    {
        final MailcapCommandMap mc = (MailcapCommandMap)CommandMap.getDefaultCommandMap();

        mc.addMailcap("application/pkcs7-signature;; x-java-content-handler=org.bouncycastle.mail.smime.handlers.pkcs7_signature");
        mc.addMailcap("application/pkcs7-mime;; x-java-content-handler=org.bouncycastle.mail.smime.handlers.pkcs7_mime");
        mc.addMailcap("application/x-pkcs7-signature;; x-java-content-handler=org.bouncycastle.mail.smime.handlers.x_pkcs7_signature");
        mc.addMailcap("application/x-pkcs7-mime;; x-java-content-handler=org.bouncycastle.mail.smime.handlers.x_pkcs7_mime");
        mc.addMailcap("multipart/signed;; x-java-content-handler=org.bouncycastle.mail.smime.handlers.multipart_signed");
        
        AccessController.doPrivileged(new PrivilegedAction()
        {
            public Object run()
            {
                CommandMap.setDefaultCommandMap(mc);

                return null;
            }
        });
    }
    
    /**
     * base constructor using a defaultContentTransferEncoding of 7bit
     *
     * @throws MessagingException on an error extracting the signature or
     * otherwise processing the message.
     * @throws CMSException if some other problem occurs.
     */
    public SMIMESigned(
        MimeMultipart message) 
        throws MessagingException, CMSException
    {
        super(SignedPart.read(message.getBodyPart(0), "7bit"), SMIMEUtil.getInputStreamNoMultipartSigned(message.getBodyPart(1)));

        fillMessageAndContent(message);
    }

    /**
     * Internal constructor used by getSafeInstance. 
     * Handles signature extraction for multipart messages.
     */
    SMIMESigned(MimeMultipart message, InputStream sigStream) 
        throws MessagingException, CMSException 
    {
        super(SignedPart.read(message.getBodyPart(0), "7bit"), sigStream);
        fillMessageAndContent(message);
    }

    /**
     * Internal constructor used by getSafeInstance.
     * Allows specifying a default content transfer encoding.
     */
    SMIMESigned(MimeMultipart message, String defaultEncoding, InputStream sigStream) 
        throws MessagingException, CMSException 
    {
        super(SignedPart.read(message.getBodyPart(0), defaultEncoding), sigStream);
        fillMessageAndContent(message);
    }

    /**
     * Internal constructor used by getSafeInstance for Part-based (encapsulated) messages.
     */
    SMIMESigned(Part message, InputStream sigStream) 
        throws MessagingException, CMSException, SMIMEException
    {
        super(sigStream);
        fillMessageAndContent(message);
    }

    /**
     * Create a new SMIMESigned object from a MimeMultipart.
     * <p>
     * Note: This method ensures that if the input stream is a PipedInputStream (e.g. from JavaMail),
     * it will be closed immediately if construction fails, preventing a thread hang.
     * </p>
     * @param message the multipart message containing the content and the signature.
     * @throws MessagingException on an error extracting the signature or otherwise processing the message.
     * @throws CMSException if some other problem occurs.
     */
    public static SMIMESigned getSafeInstance(final MimeMultipart message) 
        throws MessagingException, CMSException 
    {
        final InputStream sigStream = SMIMEUtil.getInputStreamNoMultipartSigned(message.getBodyPart(1));
        return (SMIMESigned) SMIMEUtil.createSafe(sigStream, new SMIMEUtil.SafeCreator()
        {
            public Object create() throws Exception
            {
                return new SMIMESigned(message, sigStream);
            }
        });
    }

    /**
     * Create a new SMIMESigned object from a MimeMultipart with a default content transfer encoding.
     * <p>
     * Note: This method ensures that if the input stream is a PipedInputStream,
     * it will be closed immediately if construction fails.
     * </p>
     * @param message the multipart message containing the content and the signature.
     * @param defaultEncoding the default encoding to use for the message content.
     * @throws MessagingException on an error extracting the signature or otherwise processing the message.
     * @throws CMSException if some other problem occurs.
     */
    public static SMIMESigned getSafeInstance(final MimeMultipart message, final String defaultEncoding) 
        throws MessagingException, CMSException 
    {
        final InputStream sigStream = SMIMEUtil.getInputStreamNoMultipartSigned(message.getBodyPart(1));
        return (SMIMESigned) SMIMEUtil.createSafe(sigStream, new SMIMEUtil.SafeCreator()
        {
            public Object create() throws Exception
            {
                return new SMIMESigned(message, defaultEncoding, sigStream);
            }
        });
    }

    /**
     * Create a new SMIMESigned object from a Part.
     * <p>
     * Note: This method ensures that if the input stream is a PipedInputStream,
     * it will be closed immediately if construction fails.
     * </p>
     * @param message the message part containing the signed data.
     * @throws MessagingException on an error extracting the signature or otherwise processing the message.
     * @throws CMSException if some other problem occurs.
     */
    public static SMIMESigned getSafeInstance(final Part message) 
        throws MessagingException, CMSException 
    {
        final InputStream sigStream = SMIMEUtil.getInputStreamNoMultipartSigned(message);
        return (SMIMESigned) SMIMEUtil.createSafe(sigStream, new SMIMEUtil.SafeCreator()
        {
            public Object create() throws Exception
            {
                return new SMIMESigned(message, sigStream);
            }
        });
    }

    private void fillMessageAndContent(Part pMessage) throws CMSException, SMIMEException
    {
        SMIMEUtil.checkSignedContentType(this.getSignedContentTypeOID());

        this.message = pMessage;
        CMSProcessable  cont = this.getSignedContent();
        if (cont != null)
        {
            byte[]  contBytes = (byte[])cont.getContent();
            
            this.content = SMIMEUtil.toMimeBodyPart(contBytes);
        }
    }

    private void fillMessageAndContent(MimeMultipart pMessage) throws CMSException
    {
        SMIMEUtil.checkSignedContentType(this.getSignedContentTypeOID());

        this.message = pMessage;
        this.content = (MimeBodyPart)this.getSignedContent().getContent();
    }

    /**
     * base constructor with settable contentTransferEncoding
     *
     * @param message the signed message
     * @param defaultContentTransferEncoding new default to use
     * @throws MessagingException on an error extracting the signature or
     * otherwise processing the message.
     * @throws CMSException if some other problem occurs.
     */
    public SMIMESigned(
        MimeMultipart message,
        String        defaultContentTransferEncoding) 
        throws MessagingException, CMSException
    {
        super(SignedPart.read(message.getBodyPart(0), defaultContentTransferEncoding), SMIMEUtil.getInputStreamNoMultipartSigned(message.getBodyPart(1)));

        fillMessageAndContent(message);
    }
    
    /**
     * base constructor for a signed message with encapsulated content.
     *
     * @throws MessagingException on an error extracting the signature or
     * otherwise processing the message.
     * @throws SMIMEException if the body part encapsulated in the message cannot be extracted.
     * @throws CMSException if some other problem occurs.
     */
    public SMIMESigned(
        Part message) 
        throws MessagingException, CMSException, SMIMEException
    {
        super(SMIMEUtil.getInputStreamNoMultipartSigned(message));

        fillMessageAndContent(message);
    }

    /**
     * Return the content that was signed. For a multipart message this is a copy of what was read from
     * the message on construction, which is what the signers verify, whatever the message passed in
     * returns later.
     */
    public MimeBodyPart getContent()
    {
        return content;
    }

    /**
     * Return the content that was signed as a mime message.
     *
     * @param session
     * @return a MimeMessage holding the content.
     * @throws MessagingException
     */
    public MimeMessage getContentAsMimeMessage(Session session)
        throws MessagingException, IOException
    {
        Object content = getSignedContent().getContent();
        byte[] contentBytes = null;

        if (content instanceof byte[])
        {
            contentBytes = (byte[])content;
        }
        else if (content instanceof MimePart)
        {
            MimePart part = (MimePart)content;
            ByteArrayOutputStream out;
            
            if (part.getSize() > 0)
            {
                out = new ByteArrayOutputStream(part.getSize());
            }
            else
            {
                out = new ByteArrayOutputStream();
            }
            
            part.writeTo(out);
            contentBytes = out.toByteArray();
        }
        else
        {
            String type = "<null>";
            if (content != null)
            {
                type = content.getClass().getName();
            }

            throw new MessagingException(
                "Could not transfrom content of type "
                    + type
                    + " into MimeMessage.");
        }

        if (contentBytes != null)
        {
            ByteArrayInputStream in = new ByteArrayInputStream(contentBytes);

            return new MimeMessage(session, in);
        }

        return null;
    }

    /**
     * return the content that was signed - depending on whether this was
     * unencapsulated or not it will return a MimeMultipart or a MimeBodyPart.
     * <p>
     * This is the object passed in on construction. If it is backed by a mail server, reading it may
     * fetch the content again, so use getContent() for the content the signers verify.
     */
    public Object getContentWithSignature()
    {
        return message;
    }

    /**
     * The signed part of a multipart message, read once so that what is verified is what is returned: a
     * part backed by a mail server may give different data each time it is read.
     */
    private static class SignedPart
        implements CMSProcessable
    {
        private final byte[] encoding;
        private final boolean isTextMode;
        private final MimeBodyPart part;

        private SignedPart(byte[] encoding, boolean isTextMode)
            throws MessagingException
        {
            this.encoding = encoding;
            this.isTextMode = isTextMode;
            this.part = new MimeBodyPart(new ByteArrayInputStream(encoding));
        }

        static SignedPart read(BodyPart bodyPart, String defaultContentTransferEncoding)
            throws MessagingException
        {
            try
            {
                ByteArrayOutputStream bOut = new ByteArrayOutputStream();

                boolean isTextMode = SMIMEUtil.outputAsRead(bOut, bodyPart, defaultContentTransferEncoding);

                return new SignedPart(bOut.toByteArray(), isTextMode);
            }
            catch (IOException e)
            {
                throw new MessagingException("can't read signed body part: " + e, e);
            }
        }

        public void write(OutputStream out)
            throws IOException
        {
            if (isTextMode)
            {
                out = new CRLFOutputStream(out);
            }

            out.write(encoding);
            out.flush();
        }

        public Object getContent()
        {
            return part;
        }
    }
}
