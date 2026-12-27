package org.bouncycastle.mail.smime;

import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.lang.ref.PhantomReference;
import java.lang.ref.Reference;
import java.lang.ref.ReferenceQueue;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

import javax.mail.BodyPart;
import javax.mail.MessagingException;
import javax.mail.internet.SharedInputStream;

import org.bouncycastle.mail.smime.util.CRLFOutputStream;

/**
 * The signed part of a multipart message, read from the message once and held in a file, so that what
 * is verified is what is returned: a part backed by a mail server may give different data each time it
 * is read.
 * <p>
 * All the streams made from one another read through a single open file, which is deleted as soon as it
 * has been opened. Where the platform does not delete an open file (Windows) it is deleted once none of
 * the streams can be reached, on a later call to {@link #create}, or else when the JVM exits.
 * </p>
 */
class SignedPartStream
    extends InputStream
    implements SharedInputStream
{
    private static final int BUF_SIZE = 8192;

    private static final ReferenceQueue unreachable = new ReferenceQueue();
    private static final Set cleaners = Collections.synchronizedSet(new HashSet());

    private final Source source;
    private final boolean isTextMode;
    private final long start;
    private final long end;

    private final byte[] buf = new byte[BUF_SIZE];
    private int bufOff;
    private int bufLen;
    private long filePos;       // where in the file the next buffer is read from
    private long markedPos;

    private SignedPartStream(Source source, boolean isTextMode, long start, long end)
    {
        this.source = source;
        this.isTextMode = isTextMode;
        this.start = start;
        this.end = end;
        this.filePos = start;
        this.markedPos = start;
    }

    /**
     * Write bodyPart to backingFile and return a stream on it.
     */
    static SignedPartStream create(BodyPart bodyPart, String defaultContentTransferEncoding, File backingFile)
        throws MessagingException
    {
        cleanUp();

        try
        {
            boolean isTextMode;
            OutputStream out = new BufferedOutputStream(new FileOutputStream(backingFile));
            try
            {
                isTextMode = SMIMEUtil.outputAsRead(out, bodyPart, defaultContentTransferEncoding);
            }
            finally
            {
                out.close();
            }

            RandomAccessFile file = new RandomAccessFile(backingFile, "r");
            Source source = new Source(file);

            boolean deleted = backingFile.delete();
            if (!deleted)
            {
                backingFile.deleteOnExit();
            }

            // once deleted the path may be in use again for another file
            cleaners.add(new Cleaner(source, file, deleted ? null : backingFile));

            return new SignedPartStream(source, isTextMode, 0, file.length());
        }
        catch (IOException e)
        {
            throw new MessagingException("can't extract input stream: " + e, e);
        }
    }

    private static void cleanUp()
    {
        Reference ref;
        while ((ref = unreachable.poll()) != null)
        {
            cleaners.remove(ref);
            ((Cleaner)ref).clean();
        }
    }

    /**
     * Return a stream of the form of the part that signatures are calculated over.
     */
    InputStream getSignedStream()
    {
        InputStream in = newStream(0, -1);

        return isTextMode ? new CRLFInputStream(in) : in;
    }

    public long getPosition()
    {
        return filePos - (bufLen - bufOff) - start;
    }

    public InputStream newStream(long start, long end)
    {
        return new SignedPartStream(source, isTextMode, this.start + start, end < 0 ? this.end : this.start + end);
    }

    public int read()
        throws IOException
    {
        return fill() ? buf[bufOff++] & 0xff : -1;
    }

    public int read(byte[] b, int off, int len)
        throws IOException
    {
        if (len == 0)
        {
            return 0;
        }
        if (!fill())
        {
            return -1;
        }

        int count = Math.min(len, bufLen - bufOff);
        System.arraycopy(buf, bufOff, b, off, count);
        bufOff += count;
        return count;
    }

    public int available()
    {
        return (int)Math.min(Integer.MAX_VALUE, end - start - getPosition());
    }

    public boolean markSupported()
    {
        return true;
    }

    public synchronized void mark(int readLimit)
    {
        markedPos = start + getPosition();
    }

    public synchronized void reset()
    {
        filePos = markedPos;
        bufOff = bufLen = 0;
    }

    private boolean fill()
        throws IOException
    {
        if (bufOff == bufLen)
        {
            int count = source.read(filePos, buf, (int)Math.min(buf.length, end - filePos));

            bufOff = 0;
            bufLen = count;
            filePos += count;
        }

        return bufLen > 0;
    }

    private static class CRLFInputStream
        extends InputStream
    {
        private final InputStream in;
        private final byte[] inBuf = new byte[BUF_SIZE];
        private final ByteArrayOutputStream bOut = new ByteArrayOutputStream();
        private final OutputStream crlfOut = new CRLFOutputStream(bOut);

        private ByteArrayInputStream converted = new ByteArrayInputStream(new byte[0]);

        CRLFInputStream(InputStream in)
        {
            this.in = in;
        }

        public int read()
            throws IOException
        {
            return fill() ? converted.read() : -1;
        }

        public int read(byte[] b, int off, int len)
            throws IOException
        {
            if (len == 0)
            {
                return 0;
            }

            return fill() ? converted.read(b, off, len) : -1;
        }

        private boolean fill()
            throws IOException
        {
            int count;
            while (converted.available() == 0 && (count = in.read(inBuf, 0, inBuf.length)) >= 0)
            {
                bOut.reset();
                crlfOut.write(inBuf, 0, count);
                crlfOut.flush();
                converted = new ByteArrayInputStream(bOut.toByteArray());
            }

            return converted.available() > 0;
        }
    }

    private static class Source
    {
        private final RandomAccessFile file;

        Source(RandomAccessFile file)
        {
            this.file = file;
        }

        synchronized int read(long pos, byte[] buf, int len)
            throws IOException
        {
            if (len <= 0)
            {
                return 0;
            }

            file.seek(pos);
            file.readFully(buf, 0, len);
            return len;
        }
    }

    private static class Cleaner
        extends PhantomReference
    {
        private final RandomAccessFile file;
        private final File backingFile;

        Cleaner(Source source, RandomAccessFile file, File backingFile)
        {
            super(source, unreachable);
            this.file = file;
            this.backingFile = backingFile;
        }

        void clean()
        {
            try
            {
                file.close();
            }
            catch (IOException e)
            {
                // ignore
            }

            if (backingFile != null)
            {
                backingFile.delete();
            }
        }
    }
}
