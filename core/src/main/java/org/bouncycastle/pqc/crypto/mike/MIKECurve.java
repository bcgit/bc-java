package org.bouncycastle.pqc.crypto.mike;

import org.bouncycastle.pqc.crypto.mike.MIKEField.Fp;
import org.bouncycastle.pqc.crypto.mike.MIKEField.Fp2;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Bytes;
import org.bouncycastle.util.Integers;

/** Montgomery curve y^2 = x(x^2 + Ax + 1). */
final class MIKECurve
{
    private final MIKEParameters params;
    private final MIKEField field;
    private final Fp2 a;
    private final XZ a24;

    MIKECurve(MIKEParameters params, MIKEField field, Fp2 a)
    {
        this.params = params;
        this.field = field;
        this.a = field.copy(a);
        this.a24 = affine(this.a.add(field.one2.twice()).half().half());
    }

    private XZ affine(Fp2 x)
    {
        return new XZ(x, field.one2);
    }

    // Independent coordinates for the live points carried across a scratch rewind.
    private XZ copy(XZ src)
    {
        return new XZ(field.copy(src.x), field.copy(src.z));
    }

    private static final class XZ
    {
        final Fp2 x, z;

        XZ(Fp2 x, Fp2 z)
        {
            this.x = x;
            this.z = z;
        }

        void set(XZ src)
        {
            x.set(src.x);
            z.set(src.z);
        }

        void cswap(XZ b, int bit)
        {
            x.cswap(b.x, bit);
            z.cswap(b.z, bit);
        }

        XZ twice(XZ curve)
        {
            Fp2 u = x.add(z).sqr(), v = x.sub(z).sqr(), d = u.sub(v);
            v = v.mul(curve.z);
            return new XZ(u.mul(v), d.mul(v.add(d.mul(curve.x))));
        }

        XZ add(XZ q, XZ difference)
        {
            Fp2 u = x.add(z).mul(q.x.sub(q.z));
            Fp2 v = x.sub(z).mul(q.x.add(q.z));
            return new XZ(difference.z.mul(u.add(v).sqr()), difference.x.mul(u.sub(v).sqr()));
        }

        XZ isogeny(Fp2 c0, Fp2 c1, Fp2 c2)
        {
            Fp2 s = x.add(z), d = x.sub(z);
            Fp2 u = s.mul(d).mul(c0);
            s = s.mul(c1);
            d = d.mul(c2);
            Fp2 v = s.add(d).sqr(), w = s.sub(d).sqr();
            return new XZ(v.add(u).mul(v), w.sub(u).mul(w));
        }
    }

    // Three-point ladder, least significant bit first. Combine the swap at the
    // end of each step with the swap at the start of the next one.
    byte[] publicKey(byte[] scalar)
    {
        XZ q = copy(affine(params.xq)), p = copy(affine(params.xp)), r = copy(affine(params.xpq));
        int mark = field.mark(), previous = 0;
        for (int i = 0; i < params.e; ++i)
        {
            int bit = (scalar[i >>> 3] >>> (i & 7)) & 1;
            p.cswap(r, previous ^ bit);
            r.set(q.add(r, p));
            q.set(q.twice(a24));
            previous = bit;
            field.rewind(mark);
        }
        p.cswap(r, previous);

        // p = P + [scalar]Q. Keep the extra two bits of order through the balanced
        // chain of 4-isogenies to obtain a 4-torsion point on the final curve.
        XZ[] stack = new XZ[Integers.bitLength(params.e) + 1];
        int[] order = new int[stack.length];
        int top = 0;
        stack[0] = p;
        order[0] = params.e / 2 + 1;
        XZ curve = copy(a24);
        for (int i = 1; i < stack.length; ++i)
        {
            stack[i] = copy(p);
        }
        mark = field.mark();
        while (order[0] > 1)
        {
            while (order[top] > 1)
            {
                int m = order[top] / 2;
                XZ t = stack[top + 1];
                t.set(stack[top]);
                for (int i = 0; i < 2 * m; ++i)
                {
                    t.set(t.twice(curve));
                    field.rewind(mark);
                }
                order[top + 1] = order[top] - m;
                ++top;
            }
            XZ k = stack[top--];
            Fp2 c0 = k.z.sqr().twice(), c1 = k.x.sub(k.z), c2 = k.x.add(k.z);
            curve.set(new XZ(k.x.sqr().twice().sqr(), c0.sqr()));
            c0 = c0.twice();
            for (int j = 0; j <= top; ++j)
            {
                stack[j].set(stack[j].isogeny(c0, c1, c2));
                --order[j];
            }
            field.rewind(mark);
        }
        return canonical(stack[0]);
    }

    // Maximise (imaginary, real) over three models, their negatives and conjugates.
    // Negation and conjugation allow the two signs to be chosen independently.
    private byte[] canonical(XZ p4)
    {
        Fp2 u = p4.x.add(p4.z), v = p4.x.sub(p4.z);
        XZ[] models = { p4, new XZ(u, v), new XZ(u.mulI().add(v), v.mulI().add(u)) };
        byte[] best = new byte[params.getPublicKeyLength()];
        byte[] candidate = new byte[best.length];
        for (int i = 0; i < models.length; ++i)
        {
            Fp2 x = models[i].x.sqr().sqr(), z = models[i].z.sqr().sqr();
            Fp2 b = x.add(z).twice().mul(x.sub(z).inv());
            Fp2 neg = b.neg();
            for (int j = 0; j < 4; ++j)
            {
                ((j & 1) == 0 ? b.re : neg.re).encode(candidate, 0);
                ((j & 2) == 0 ? b.im : neg.im).encode(candidate, field.bytes);
                int borrow = 0;
                for (int k = 0; k < best.length; ++k)
                {
                    borrow = (borrow + (best[k] & 255) - (candidate[k] & 255)) >> 8;
                }
                Bytes.cmov(best.length, borrow, candidate, best);
            }
        }
        return best;
    }

    private Fp2 rhs(Fp2 x)
    {
        return x.mul(x.mul(x.add(a)).add(field.one2));
    }

    // Adjacent multiples [k]P, [k+1]P. The bit range is public.
    private XZ[] ladder(Fp2 x, byte[] scalar, int bits, int skip)
    {
        XZ d = affine(x);
        XZ l = copy(new XZ(field.one2, field.zero2)), r = copy(d);
        int mark = field.mark(), previous = 0;
        for (int i = bits - 1; i >= skip; --i)
        {
            int bit = (scalar[i >>> 3] >>> (i & 7)) & 1;
            l.cswap(r, previous ^ bit);
            r.set(l.add(r, d));
            l.set(l.twice(a24));
            previous = bit;
            field.rewind(mark);
        }
        l.cswap(r, previous);
        return new XZ[]{ l, r };
    }

    final class Point
    {
        final Fp2 x, y;

        Point(Fp2 x, Fp2 y)
        {
            this.x = x;
            this.y = y;
        }

        Point neg()
        {
            return new Point(x, y.neg());
        }

        // All additions here are between distinct x-coordinates.
        Point add(Point q)
        {
            return translate(q.x, y.sub(q.y).mul(x.sub(q.x).inv()));
        }

        Point twice()
        {
            Fp2 slope = x.sqr().add(x.mul(x.add(a)).twice()).add(field.one2).mul(y.twice().inv());
            return translate(x, slope);
        }

        private Point translate(Fp2 other, Fp2 slope)
        {
            Fp2 t = slope.sqr().sub(a).sub(x).sub(other);
            return new Point(t, slope.mul(x.sub(t)).sub(y));
        }

        // Recover y([k]P) from x([k]P) and x([k+1]P) by the chord equation.
        private Point recover(Fp2 u, Fp2 next)
        {
            Fp2 v = rhs(u).add(y.sqr()).sub(next.add(a).add(x).add(u).mul(x.sub(u).sqr()));
            return new Point(u, v.mul(y.twice().inv()));
        }

        Point[] multiples(byte[] scalar, int bits)
        {
            // s = (scalar - 1)/2 is 1 mod 4. Neither s nor s+1 kills P, even at order 32.
            XZ[] pair = ladder(x, scalar, bits, 1);
            Fp2 u = pair[0].x.mul(pair[0].z.inv()), v = pair[1].x.mul(pair[1].z.inv());
            return new Point[]{ neg().recover(v, u), recover(u, v) };
        }

        // For the Scholten map, x(P +/- Q) = (u -/+ v)/w.
        Fp2[] components(Point q)
        {
            Fp2 w = x.sub(q.x).sqr();
            Fp2 u = y.sqr().add(q.y.sqr()).sub(a.add(x).add(q.x).mul(w));
            return new Fp2[]{ u, y.mul(q.y).twice(), w };
        }
    }

    // Everything below runs solely on the public key, before any private scalar is used.
    private Point clearCofactor(Fp2 x)
    {
        byte[] c = { (byte)field.c, (byte)(field.c >>> 8) };
        XZ t = ladder(x, c, Integers.bitLength(field.c), 0)[0];
        for (int i = params.e + 2; i < field.f; ++i)
        {
            t = t.twice(a24);
        }
        require(!t.z.isZero());
        Fp2 u = t.x.mul(t.z.inv()), v = rhs(u).sqrt();
        require(v != null && !v.isZero());
        return new Point(u, v);
    }

    private Point toOrder32(Point p)
    {
        XZ d = affine(p.x), u = d, v = d.twice(a24);
        for (int i = 0; i < params.e - 3; ++i)
        {
            v = u.add(v, d);
            u = u.twice(a24);
        }
        require(!u.z.isZero() && !v.z.isZero());
        Point t = p.recover(u.x.mul(u.z.inv()), v.x.mul(v.z.inv()));
        require(t.y.sqr().sub(rhs(t.x)).isZero());
        return t;
    }

    private XZ orderFour(Point t, boolean aboveZero)
    {
        XZ r = affine(t.x);
        for (int i = 0; i < 3; ++i)
        {
            r = r.twice(a24);
        }
        XZ two = r.twice(a24);
        require(!two.z.isZero() && two.x.isZero() == aboveZero && two.twice(a24).z.isZero());
        return r;
    }

    Point[] validate(byte[] encoding)
    {
        // This excludes singular curves (A = +/-2) and the unsupported subfield curves.
        require(!a.im.isZero());
        boolean square = a.norm().sqrt() != null;
        Fp2 x = a;
        // Bound the public search even for malformed inputs.
        for (int h = 1; h <= 1024; ++h)
        {
            if (square)
            {
                if (field.small(1 + h * h).sqrt() != null)
                {
                    continue;
                }
                x = a.neg().mul(field.new Fp2(field.one, field.small(h)).inv());
            }
            else if (h > 1)
            {
                x = x.add(a);
            }
            if (rhs(x).norm().sqrt() == null)
            {
                continue;
            }

            Point p = clearCofactor(x), r = clearCofactor(x.add(a).neg());
            require(!p.x.sub(r.x).isZero());
            Point q = p.add(r.neg());
            Point p32 = toOrder32(p), q32 = toOrder32(q);

            // Two independent points of exact order 2^(e+2) force supersingularity
            // by the Hasse bound. The gluing also needs Q above (0,0).
            XZ p4 = orderFour(p32, false);
            orderFour(q32, true);
            require(Arrays.areEqual(encoding, canonical(p4)));
            return new Point[]{ p, q, p32, q32 };
        }
        throw new IllegalArgumentException("invalid MIKE torsion basis");
    }

    private static void require(boolean valid)
    {
        if (!valid)
        {
            throw new IllegalArgumentException("invalid MIKE public key");
        }
    }
}
