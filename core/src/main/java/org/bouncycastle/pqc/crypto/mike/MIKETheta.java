package org.bouncycastle.pqc.crypto.mike;

import org.bouncycastle.crypto.CryptoServicePurpose;
import org.bouncycastle.crypto.digests.SHA3Digest;
import org.bouncycastle.math.raw.Nat;
import org.bouncycastle.pqc.crypto.mike.MIKEField.Fp;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Integers;

/** Level-two theta coordinates over Fp. All points, including null points, are projective. */
final class MIKETheta
{
    private final MIKEField field;
    private final int[] product, sum;

    MIKETheta(MIKEField field)
    {
        this.field = field;
        this.product = field.product;
        this.sum = field.temporary().x;
    }

    static Fp[] hadamard(Fp[] x)
    {
        Fp[] y = x.clone();
        for (int step = 1; step < y.length; step *= 2)
        {
            for (int i = 0; i < y.length; i += 2 * step)
            {
                for (int j = i; j < i + step; ++j)
                {
                    Fp a = y[j], b = y[j + step];
                    y[j] = a.add(b);
                    y[j + step] = a.sub(b);
                }
            }
        }
        return y;
    }

    static Fp[] mul(Fp[] x, Fp[] y)
    {
        Fp[] z = new Fp[x.length];
        for (int i = 0; i < z.length; ++i)
        {
            z[i] = x[i].mul(y[i]);
        }
        return z;
    }

    static Fp[] square(Fp[] x)
    {
        Fp[] z = new Fp[x.length];
        for (int i = 0; i < z.length; ++i)
        {
            z[i] = x[i].sqr();
        }
        return z;
    }

    static Fp[] dual(Fp[] x)
    {
        return hadamard(square(x));
    }

    // Projective reciprocal. Each output is the product of all the other entries.
    static Fp[] inverse(Fp[] x)
    {
        int last = x.length - 1;
        Fp[] z = new Fp[x.length];
        z[1] = x[0];
        for (int i = 2; i <= last; ++i)
        {
            z[i] = z[i - 1].mul(x[i - 1]);
        }
        Fp suffix = x[last];
        for (int i = last - 1; i > 0; --i)
        {
            z[i] = z[i].mul(suffix);
            suffix = suffix.mul(x[i]);
        }
        z[0] = suffix;
        return z;
    }

    // Inverse dual null point from the two 8-torsion lifts. Walk the ratios
    // 0,4,6,14,15,11,9,1,5 with a shared denominator, then use symmetry.
    private static Fp[] codomain(Fp[] p, Fp[] q)
    {
        Fp[] a = { p[0], p[2], q[6], q[7], p[15], p[13], q[9], p[1] };
        Fp[] b = { p[4], p[6], q[14], q[15], p[11], p[9], q[1], p[5] };
        int[] index = { 0, 4, 6, 14, 15, 11, 9, 1, 5 };
        Fp[] z = new Fp[16];
        z[5] = p[12];
        for (int i = 7; i >= 0; --i)
        {
            z[index[i]] = z[index[i + 1]].mul(b[i]);
        }
        Fp prefix = a[0];
        for (int i = 1; i < 7; ++i)
        {
            z[index[i]] = z[index[i]].mul(prefix);
            prefix = prefix.mul(a[i]);
        }
        z[1] = z[1].mul(prefix);
        z[5] = z[5].mul(prefix).mul(a[7]);
        z[3] = z[12] = p[8].mul(p[5]).mul(prefix);
        z[2] = z[4];
        z[7] = z[14];
        z[8] = z[1];
        z[10] = z[5];
        z[13] = z[11];
        return z;
    }

    // The hot loop works in place on private copies of the 16 coordinates.
    // Both doubling and isogeny evaluation start with H(S(P)). Doubling
    // squares once more before the second transform and scales the result.
    private void evaluate(Fp[] t, Fp[] ratios, Fp[] inverse)
    {
        for (int i = 0; i < 16; ++i)
        {
            squareInPlace(t[i].x);
        }
        transform(t);
        for (int i = 0; i < 16; ++i)
        {
            if (inverse != null)
            {
                squareInPlace(t[i].x);
            }
            multiplyInPlace(t[i].x, ratios[i].x);
        }
        transform(t);
        if (inverse != null)
        {
            for (int i = 0; i < 16; ++i)
            {
                multiplyInPlace(t[i].x, inverse[i].x);
            }
        }
    }

    private void squareInPlace(int[] x)
    {
        Nat.square(field.n, x, product);
        field.reduce(product, x);
    }

    private void multiplyInPlace(int[] x, int[] y)
    {
        Nat.mul(field.n, x, y, product);
        field.reduce(product, x);
    }

    private void transform(Fp[] t)
    {
        for (int step = 1; step < 16; step *= 2)
        {
            for (int i = 0; i < 16; ++i)
            {
                if ((i & step) == 0)
                {
                    int[] x = t[i].x, y = t[i + step].x;
                    field.add(x, y, sum);
                    field.sub(x, y, y);
                    System.arraycopy(sum, 0, x, 0, field.n);
                }
            }
        }
    }

    private void copy(Fp[] src, Fp[] dst)
    {
        for (int i = 0; i < 16; ++i)
        {
            System.arraycopy(src[i].x, 0, dst[i].x, 0, field.n);
        }
    }

    // Balanced chain of (2,2,2,2)-isogenies. Only the public remaining
    // lengths determine which points are doubled and which are pushed through.
    Fp[] chain(Fp[] origin, Fp[] p, Fp[] q, int steps)
    {
        int[] order = new int[Integers.bitLength(steps) + 1];
        Fp[][] stack = new Fp[2 * order.length][16];
        for (int i = 0; i < stack.length; ++i)
        {
            for (int j = 0; j < 16; ++j)
            {
                stack[i][j] = field.temporary();
            }
        }
        copy(p, stack[0]);
        copy(q, stack[1]);
        int mark = field.mark();
        order[0] = steps;
        int top = 0;
        for (int step = 0; step < steps; ++step)
        {
            if (order[top] > 1)
            {
                Fp[] inv = inverse(origin), invDual = inverse(dual(origin));
                while (order[top] > 1)
                {
                    int m = order[top] / 2;
                    for (int j = 2 * top; j < 2 * top + 2; ++j)
                    {
                        copy(stack[j], stack[j + 2]);
                        for (int i = 0; i < m; ++i)
                        {
                            evaluate(stack[j + 2], invDual, inv);
                        }
                    }
                    order[top + 1] = order[top] - m;
                    ++top;
                }
            }
            Fp[] ratios = codomain(dual(stack[2 * top]), dual(stack[2 * top + 1]));
            // The input origin is a fresh Hadamard image with distinct coordinates.
            copy(hadamard(inverse(ratios)), origin);
            for (int j = 0; j < 2 * top; ++j)
            {
                evaluate(stack[j], ratios, null);
            }
            for (int j = 0; j < top; ++j)
            {
                --order[j];
            }
            --top;
            field.rewind(mark);
        }
        return origin;
    }

    // Normalise the nine special moduli, then hash the four power sums J2,...,J5.
    static void hash(MIKEField field, Fp[] x, byte[] out, int off)
    {
        Fp[] s = square(hadamard(new Fp[]{ x[0], x[6], x[9], x[15] }));
        Fp[] u = hadamard(s);
        Fp t = x[3].mul(x[5]).twice().twice().twice().twice();
        Fp[] sums = { field.zero, field.zero, field.zero, field.zero };
        Fp scale = s[0].inv();
        for (int i = 1; i < 4; ++i)
        {
            Fp[] values = { s[i].twice(), u[i].add(t), u[i].sub(t) };
            for (int j = 0; j < 3; ++j)
            {
                Fp v = values[j].mul(scale);
                Fp v2 = v.sqr(), v4 = v2.sqr();
                sums[0] = sums[0].add(v2);
                sums[1] = sums[1].add(v2.mul(v));
                sums[2] = sums[2].add(v4);
                sums[3] = sums[3].add(v4.mul(v));
            }
        }
        SHA3Digest digest = new SHA3Digest(256, CryptoServicePurpose.INTERNAL);
        byte[] buf = new byte[field.bytes];
        try
        {
            for (int i = 0; i < sums.length; ++i)
            {
                sums[i].encode(buf, 0);
                digest.update(buf, 0, buf.length);
            }
            // Finish the full computation before reporting a zero normalising denominator.
            int len = digest.doFinal(buf, 0);
            if (s[0].isZero())
            {
                throw new IllegalStateException("degenerate MIKE codomain");
            }
            System.arraycopy(buf, 0, out, off, len);
        }
        finally
        {
            Arrays.clear(buf);
        }
    }
}
