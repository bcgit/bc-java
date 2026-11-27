package org.bouncycastle.jsse.provider;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.Collection;
import java.util.Collections;
import java.util.Iterator;
import java.util.NoSuchElementException;

import org.bouncycastle.jsse.BCSNIHostName;
import org.bouncycastle.util.Strings;

import junit.framework.TestCase;

/**
 * A reflective call made through {@link ReflectionUtil} stands in for a direct call that an older
 * JDK cannot link, so it has to fail the way the direct call does: an unchecked exception or an
 * error thrown by the method comes out as itself, not wrapped.
 */
public class ReflectionUtilTest
    extends TestCase
{
    public static class TestError
        extends Error
    {
        private static final long serialVersionUID = 1L;
    }

    /**
     * Target for {@link #testInvokeMethodRethrowsError()}.
     */
    public static Object raiseTestError()
    {
        throw new TestError();
    }

    public void testInvokeMethodRethrowsUncheckedException()
        throws Exception
    {
        Method parseInt = Integer.class.getMethod("parseInt", String.class);

        assertEquals(Integer.valueOf(17), ReflectionUtil.invokeMethod(null, parseInt, "17"));

        try
        {
            ReflectionUtil.invokeMethod(null, parseInt, "not a number");
            fail("expected NumberFormatException");
        }
        catch (NumberFormatException e)
        {
            // expected: what Integer.parseInt itself throws
        }
    }

    public void testInvokeMethodRethrowsError()
        throws Exception
    {
        Method raiseTestError = ReflectionUtilTest.class.getMethod("raiseTestError");

        try
        {
            ReflectionUtil.invokeMethod(null, raiseTestError);
            fail("expected TestError");
        }
        catch (TestError e)
        {
            // expected: Method.invoke wraps an Error like any other Throwable, and it must not stay wrapped
        }
    }

    public void testInvokeMethodWrapsCheckedException()
        throws Exception
    {
        Method forName = Class.class.getMethod("forName", String.class);

        try
        {
            ReflectionUtil.invokeMethod(null, forName, "org.bouncycastle.no.such.Type");
            fail("expected RuntimeException");
        }
        catch (RuntimeException e)
        {
            // a checked exception cannot be rethrown as is, so it stays wrapped
            assertTrue(e.getCause() instanceof InvocationTargetException);
            assertTrue(e.getCause().getCause() instanceof ClassNotFoundException);
        }
    }

    public void testInvokeGetterRethrowsUncheckedException()
        throws Exception
    {
        Method next = Iterator.class.getMethod("next");

        try
        {
            ReflectionUtil.invokeGetter(Collections.emptyList().iterator(), next);
            fail("expected NoSuchElementException");
        }
        catch (NoSuchElementException e)
        {
            // expected
        }
    }

    public void testInvokeSetterRethrowsUncheckedException()
        throws Exception
    {
        Method add = Collection.class.getMethod("add", Object.class);

        try
        {
            ReflectionUtil.invokeSetter(Collections.emptyList(), add, "x");
            fail("expected UnsupportedOperationException");
        }
        catch (UnsupportedOperationException e)
        {
            // expected
        }
    }

    /**
     * The case that showed the problem: outside the multi-release jar's Java 9+ classes,
     * {@link IDNUtil} reaches <code>java.net.IDN</code> reflectively, and BCSNIHostName has to throw
     * the IllegalArgumentException that <code>javax.net.ssl.SNIHostName</code> documents.
     */
    public void testInvalidSNIHostNameIsIllegalArgument()
    {
        String[] invalid = { "bad_name.example.org", "not a host name", "", "example.org." };

        for (int i = 0; i < invalid.length; ++i)
        {
            String name = invalid[i];

            try
            {
                new BCSNIHostName(name);
                fail("expected IllegalArgumentException for '" + name + "'");
            }
            catch (IllegalArgumentException e)
            {
                // expected
            }

            try
            {
                new BCSNIHostName(Strings.toUTF8ByteArray(name));
                fail("expected IllegalArgumentException for encoding of '" + name + "'");
            }
            catch (IllegalArgumentException e)
            {
                // expected
            }
        }

        assertEquals("www.example.org", new BCSNIHostName("www.example.org").getAsciiName());
    }
}
