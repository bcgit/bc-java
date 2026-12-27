package org.bouncycastle.gpg;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PushbackInputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Set;

import org.bouncycastle.openpgp.PGPExtendedKeyAttribute;
import org.bouncycastle.openpgp.PGPRuntimeOperationException;
import org.bouncycastle.util.Characters;
import org.bouncycastle.util.Strings;
import org.bouncycastle.util.encoders.Hex;
import org.bouncycastle.util.io.Streams;

public class SExpression
{
    //TODO  make immutable.

    private static final Set<Character> labelStop = new HashSet<Character>()
    {{
        add(Characters.valueOf(' '));
        add(Characters.valueOf(')'));
        add(Characters.valueOf('('));
        add(Characters.valueOf('#'));
        add(Characters.valueOf('\"'));
        add(Characters.valueOf(':'));
    }};

    private static final Set<String> stringLabels = new HashSet<String>()
    {
        {
            add("protected");
            add("protected-at");
            add("curve");
        }
    };
    private final ArrayList<Object> values = new ArrayList<Object>();
    private boolean canonical = false;

    private boolean parseCanonical = false;

    public SExpression(List<Object> values)
    {
        this.values.addAll(values);
    }


    public SExpression()
    {

    }

    public static SExpression parse(byte[] src, int maxDepth)
        throws IOException
    {
        return parse(new ByteArrayInputStream(src), maxDepth);
    }

    /**
     * Parser for canonical and normal S-Expressions
     *
     * @param _src     Input
     * @param maxDepth maximum recursion depth before failing
     * @return An SExpression
     * @throws IOException
     */
    public static SExpression parse(InputStream _src, int maxDepth)
        throws IOException
    {
        return parseExpression(new PushbackInputStream(_src, 2), null, new ByteArrayOutputStream(), maxDepth);
    }

    private static SExpression parseExpression(PushbackInputStream src, SExpression expr, ByteArrayOutputStream accumulator, int maxDepth)
        throws IOException
    {
        if (accumulator == null)
        {
            accumulator = new ByteArrayOutputStream();
        }
        try
        {
            //
            // While we are using the callstack we want to artificially limit depth so
            // a malformed message cannot cause a denial service via the callstack.
            //
            maxDepth--;
            if (maxDepth < 0)
            {
                throw new IllegalStateException("S-Expression exceeded maximum depth");
            }

            int c;
            for (; ; )
            {
                // eg (d\n #ABAB#)
                c = consumeUntilSkipCRorLF(src, accumulator, labelStop);

                if (c == ':')
                {
                    if (expr == null)
                    {
                        throw new IOException("invalid input stream at ':'");
                    }
                    try
                    {
                        int len = Integer.parseInt(Strings.fromByteArray(accumulator.toByteArray()));
                        if (len < 0)
                        {
                            throw new IOException("invalid negative length in S-Expression");
                        }
                        // Read the declared length incrementally rather than pre-allocating
                        // new byte[len]: a hostile length (up to Integer.MAX_VALUE) would otherwise
                        // drive a large allocation from a few input bytes. See github #2338.
                        byte[] b = Streams.readLenBytesFully(src, len);
                        if (expr.parseCanonical)
                        {
                            int size = expr.values.size();
                            if (size > 0)
                            {
                                Object object = expr.values.get(size - 1);
                                if (object instanceof String && stringLabels.contains(object))
                                {
                                    expr.addValue(Strings.fromUTF8ByteArray(b));
                                }
                                else
                                {
                                    expr.addValue(b);
                                }
                            }
                            else
                            {
                                expr.addValue(Strings.fromUTF8ByteArray(b));
                            }
                        }
                        else
                        {
                            expr.addValue(b);
                            expr.setCanonical(true);
                        }
                    }
                    catch (NumberFormatException e)
                    {
                        expr.addValue(accumulator.toByteArray());
                    }
                    continue;
                }

                if (accumulator.size() > 0)
                {
                    if (expr == null)
                    {
                        throw new IOException("invalid input stream");
                    }

                    expr.addValue(Strings.fromByteArray(accumulator.toByteArray()));
                }

                if (c == '(')
                {
                    if (expr == null)
                    {
                        expr = new SExpression();
                        parseExpression(src, expr, accumulator, maxDepth);
                        return expr;
                    }
                    else
                    {
                        SExpression subExpression = new SExpression();
                        subExpression.parseCanonical = expr.parseCanonical;
                        expr.addValue(parseExpression(src, subExpression, accumulator, maxDepth));
                    }
                }
                else if (c == '#')
                {
                    if (expr == null)
                    {
                        throw new IOException("invalid input stream at '#'");
                    }
                    consumeUntilSkipWhiteSpace(src, accumulator, '#');
                    try
                    {
                        expr.addValue(Hex.decode(accumulator.toByteArray()));
                    }
                    catch (RuntimeException e)
                    {
                        throw new IOException("invalid hex data in S-Expression");
                    }
                }
                else if (c == '"')
                {
                    if (expr == null)
                    {
                        throw new IOException("invalid input stream at '\"'");
                    }
                    expr.addValue(new SExpression.QuotedString(Strings.fromByteArray(readQuotedString(src))));
                }
                else if (c == ')')
                {
                    return expr;
                }
                else if (c == -1)
                {
                    break;
                }
            }
        }
        finally
        {
            maxDepth++;
        }

        return expr;

    }

    /**
     * Read one canonical expression, leaving what follows it unread: a decrypted protected key is
     * followed by random padding, which must not be parsed.
     */
    static SExpression parseCanonical(InputStream _src, int maxDepth)
        throws IOException
    {
        int c;
        do
        {
            c = _src.read();
        }
        while (c > -1 && c <= ' ');
        if (c != '(')
        {
            throw new IOException("canonical S-Expression does not start with '('");
        }

        SExpression expr = new SExpression();
        expr.parseCanonical = true;
        return parseExpression(new PushbackInputStream(_src, 2), expr, new ByteArrayOutputStream(), maxDepth - 1);
    }

    /**
     * Read a quoted string, the opening quote having been consumed, up to its closing quote, decoding
     * the escapes libgcrypt writes in advanced format: the C style single letter ones, \xHH and up to
     * three octal digits. The result is the byte sequence the string stands for, as libgcrypt prints
     * any byte value (a salt, a nonce, a point) this way when its bytes look like text.
     */
    private static byte[] readQuotedString(PushbackInputStream src)
        throws IOException
    {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int c;
        while ((c = readUnfolded(src)) > -1)
        {
            if (c == '"')
            {
                return out.toByteArray();
            }
            if (c != '\\')
            {
                out.write(c);
                continue;
            }
            c = readUnfolded(src);
            switch (c)
            {
            case 'b':
                out.write('\b');
                break;
            case 't':
                out.write('\t');
                break;
            case 'v':
                out.write(0x0B);
                break;
            case 'n':
                out.write('\n');
                break;
            case 'f':
                out.write('\f');
                break;
            case 'r':
                out.write('\r');
                break;
            case 'x':
            {
                int value = 0;
                int digits = 0;
                int h;
                while (digits < 2 && (h = readUnfolded(src)) > -1)
                {
                    int digit = Character.digit((char)h, 16);
                    if (digit < 0)
                    {
                        src.unread(h);
                        break;
                    }
                    value = (value << 4) | digit;
                    digits++;
                }
                if (digits == 0)
                {
                    throw new IOException("invalid hex escape in quoted string in S-Expression");
                }
                out.write(value);
                break;
            }
            default:
                if (c >= '0' && c <= '7')
                {
                    int value = c - '0';
                    int digits = 1;
                    int o;
                    while (digits < 3 && (o = readUnfolded(src)) > -1)
                    {
                        if (o < '0' || o > '7')
                        {
                            src.unread(o);
                            break;
                        }
                        value = (value << 3) | (o - '0');
                        digits++;
                    }
                    if (value > 0xFF)
                    {
                        throw new IOException("invalid octal escape in quoted string in S-Expression");
                    }
                    out.write(value);
                }
                else if (c > -1)
                {
                    // \" and \\ (and any other escaped character) stand for the character itself.
                    out.write(c);
                }
                break;
            }
        }
        throw new IOException("unterminated quoted string in S-Expression");
    }

    /**
     * Read a byte with GnuPG's line folding undone: a long line of a key file is broken by a line end and
     * one space, which can fall anywhere, including inside a string or an escape. A line end that is part
     * of a string's value is always written as an escape.
     */
    private static int readUnfolded(PushbackInputStream src)
        throws IOException
    {
        int c = src.read();
        while (c == '\n' || c == '\r')
        {
            int next = src.read();
            if (c == '\r' && next != '\n')
            {
                if (next > -1)
                {
                    src.unread(next);
                }
                return c;
            }
            // a CRLF leaves the LF for the next pass; after a LF one space or tab goes too
            c = (c == '\n' && (next == ' ' || next == '\t')) ? src.read() : next;
        }
        return c;
    }

//    private static void consumeUntil(InputStream src, ByteArrayOutputStream accumulator, char item)
//        throws IOException
//    {
//        accumulator.reset();
//        int c;
//        while ((c = src.read()) > -1)
//        {
//            if (c == item)
//            {
//                return;
//            }
//            accumulator.write(c);
//        }
//    }

    private static void consumeUntilSkipWhiteSpace(InputStream src, ByteArrayOutputStream accumulator, char item)
        throws IOException
    {
        accumulator.reset();
        int c;
        while ((c = src.read()) > -1)
        {
            if (c <= ' ')
            {
                continue;
            }
            if (c == item)
            {
                return;
            }
            accumulator.write(c);
        }
    }

    private static int consumeUntilSkipCRorLF(InputStream src, ByteArrayOutputStream accumulator, Set<Character> characterSet)
        throws IOException
    {
        accumulator.reset();
        int c;
        boolean lineEnd = false;
        while ((c = src.read()) > -1)
        {
            if (lineEnd && c <= 32)
            {
                lineEnd = false;
                continue;
            }

            if (c == '\n')
            {
                lineEnd = true;
                continue;
            }
            if (characterSet.contains(Characters.valueOf((char)c)))
            {
                return c;
            }

            accumulator.write(c);
        }
        return -1;
    }

    public static Builder builder()
    {
        return new Builder();
    }

    public void addValue(Object value)
    {
        this.values.add(value);
    }

    public Object getValue(int i)
    {
        return values.get(i);
    }

    public String getString(int i)
    {
        Object val = values.get(i);
        if (val instanceof byte[])
        {
            return Strings.fromUTF8ByteArray((byte[])val);
        }

        return values.get(i).toString();
    }

    public int getInt(int i)
    {
        return Integer.parseInt(getString(i));
    }

    public byte[] getBytes(int i)
    {
        Object val = values.get(i);
        if (val instanceof QuotedString)
        {
            // libgcrypt prints a byte value as a quoted string when its bytes look like
            // text; the string holds those bytes, one char per byte. See github #2628.
            return Strings.toByteArray(((QuotedString)val).value);
        }
        return (byte[])val;
    }

    public SExpression getExpression(int i)
    {
        return (SExpression)values.get(i);
    }

    public List<Object> getValues()
    {
        return values;
    }

    public boolean isCanonical()
    {
        return canonical;
    }

    private void setCanonical(boolean canonical)
    {
        this.canonical = canonical;
    }

    public PGPExtendedKeyAttribute toAttribute()
    {

        PGPExtendedKeyAttribute.Builder builder = PGPExtendedKeyAttribute.builder();
        for (Iterator it = values.iterator(); it.hasNext(); )
        {
            builder.addAttribute(it.next());
        }
        return builder.build();
    }

    public SExpression filterOut(String... keys)
    {

        HashSet<String> set = new HashSet<String>();
        set.addAll(Arrays.asList(keys));

        SExpression expr = new SExpression();
        for (Iterator it = values.iterator(); it.hasNext(); )
        {
            Object item = it.next();
            if (set.contains(item.toString()))
            {
                continue;
            }

            if (item instanceof SExpression)
            {
                if (!((SExpression)item).values.isEmpty())
                {
                    String label = ((SExpression)item).values.get(0).toString();
                    if (set.contains(label))
                    {
                        continue;
                    }
                }
                expr.values.add(((SExpression)item).filterOut(keys));
            }
            else
            {
                expr.values.add(item);
            }
        }
        return expr;
    }

    /**
     * This function expects the labels is in order
     */
    static SExpression buildExpression(SExpression expression, String[] labels)
    {
        SExpression rlt = new SExpression();
        rlt.addValue(labels[0]);
        for (int i = 1; i < labels.length; ++i)
        {
            SExpression item = expression.getExpressionWithLabel(labels[i]);
            if (item != null)
            {
                rlt.values.add(item);
            }
        }
        return rlt;
    }

    static SExpression buildExpression(SExpression expr1, SExpression expr2, String[] labels)
    {
        SExpression rlt = new SExpression();
        rlt.addValue(labels[0]);
        for (int i = 1; i < labels.length; ++i)
        {
            SExpression item = expr1.getExpressionWithLabel(labels[i]);
            if (item != null)
            {
                rlt.values.add(item);
            }
            else
            {
                item = expr2.getExpressionWithLabel(labels[i]);
                if (item != null)
                {
                    rlt.values.add(item);
                }
            }
        }
        return rlt;
    }

    public SExpression filterIn(String... keys)
    {

        HashSet<String> set = new HashSet<String>();
        set.addAll(Arrays.asList(keys));

        SExpression expr = new SExpression();
        for (Iterator it = values.iterator(); it.hasNext(); )
        {
            Object item = it.next();
            if (item instanceof SExpression)
            {
                if (!((SExpression)item).values.isEmpty())
                {
                    String label = ((SExpression)item).values.get(0).toString();
                    if (!set.contains(label))
                    {
                        continue;
                    }
                }
                expr.values.add(item);
            }
            else
            {

                if (!set.contains(item.toString()))
                {
                    continue;
                }


                expr.values.add(item);
            }
        }
        return expr;
    }

    public byte[] toCanonicalForm()
    {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try
        {
            toCanonicalForm(bos);
        }
        catch (Exception ex)
        {
            throw new PGPRuntimeOperationException(ex.getMessage(), ex);
        }
        return bos.toByteArray();
    }

    public void toCanonicalForm(OutputStream out)
        throws IOException
    {
        out.write('(');
        for (Iterator it = values.iterator(); it.hasNext(); )
        {
            Object value = it.next();
            if (value instanceof QuotedString)
            {
                byte[] b = Strings.toByteArray(((QuotedString)value).value);
                out.write(Strings.toByteArray(Integer.toString(b.length)));
                out.write(':');
                out.write(b);
            }
            else if (value instanceof String)
            {
                String s = (String)value;
                out.write(Strings.toByteArray(Integer.toString(s.length())));
                out.write(':');
                out.write(Strings.toUTF8ByteArray(s));
            }
            else if (value instanceof byte[])
            {
                byte[] b = ((byte[])value);
                out.write(Strings.toByteArray(Integer.toString(b.length)));
                out.write(':');
                out.write(b);
            }
            else if (value instanceof SExpression)
            {
                ((SExpression)value).toCanonicalForm(out);
            }
            else
            {
                throw new IllegalStateException("unhandled type " + value.getClass().getName() + " in value list");
            }
        }
        out.write(')');
        out.flush();
    }

    /**
     * Return true if this expression's first value is the passed in label.
     *
     * @param label the label to look for.
     * @return true if the first value is a string, quoted string or octet string equal to label, false otherwise,
     * including when the expression is empty or starts with a nested expression.
     */
    public boolean hasLabel(String label)
    {
        if (values.isEmpty())
        {
            return false;
        }
        Object val = values.get(0);
        if (val instanceof String || val instanceof QuotedString)
        {
            return val.toString().equals(label);
        }
        if (val instanceof byte[])
        {
            return Strings.fromByteArray((byte[])val).equals(label);
        }
        return false;
    }

    public SExpression getExpressionWithLabel(String label)
    {
        for (Iterator it = values.iterator(); it.hasNext(); )
        {
            Object o = it.next();
            if (o instanceof SExpression)
            {
                if (((SExpression)o).hasLabel(label))
                {
                    return (SExpression)o;
                }
            }
        }
        return null;
    }

    public SExpression getExpressionWithLabelOrFail(String label)
    {
        for (Iterator it = values.iterator(); it.hasNext(); )
        {
            Object o = it.next();
            if (o instanceof SExpression)
            {
                if (((SExpression)o).hasLabel(label))
                {
                    return (SExpression)o;
                }
            }
        }
        throw new IllegalArgumentException("label " + label + " was not found");
    }

    public static class QuotedString
    {
        private final String value;

        public QuotedString(String value)
        {
            this.value = value;
        }

        public String toString()
        {
            return value;
        }
    }

    public static class Builder
    {
        List<Object> values = new ArrayList<Object>();

        public Builder addValue(Object value)
        {
            values.add(value);
            return this;
        }

        public SExpression build()
        {
            return new SExpression(values);
        }

        public Builder addContent(SExpression other)
        {
            for (Iterator it = other.values.iterator(); it.hasNext(); )
            {
                values.add(it.next());
            }

            return this;
        }

    }
}
