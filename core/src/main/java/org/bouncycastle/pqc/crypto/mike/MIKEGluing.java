package org.bouncycastle.pqc.crypto.mike;

import org.bouncycastle.pqc.crypto.mike.MIKECurve.Point;
import org.bouncycastle.pqc.crypto.mike.MIKEField.Fp;
import org.bouncycastle.pqc.crypto.mike.MIKEField.Fp2;

/** The three initial isogenies from the elliptic curve to a dimension-four theta structure. */
final class MIKEGluing
{
    private final MIKEField field;
    private final Point shift;
    private final Fp a, b, c, d, e, j0, j1;

    private MIKEGluing(MIKEField field, Point p8, Point q8)
    {
        this.field = field;
        this.shift = p8;

        // Symmetric change of basis at P4 and the two independent coordinates of J.
        Fp2 x = p8.twice().x;
        Fp norm = x.norm();
        Fp m0 = norm.add(field.one), m1 = x.re.twice(), m2 = field.one.sub(norm), m3 = x.im.twice();
        Fp[] p = theta(p8.x, m0, m1, m2, m3), q = theta(q8.x, m0, m1, m2, m3);
        j0 = p[2].mul(q[0]);
        j1 = p[0].mul(q[2]);
        a = m1.sqr().add(m2.sqr());
        b = m0.sqr().sub(m1.sqr());
        c = m0.sqr().sub(m2.sqr());
        d = m0.mul(m1).twice().twice();
        e = m2.mul(m3).twice().twice();
    }

    private Fp[] theta(Fp2 x, Fp m0, Fp m1, Fp m2, Fp m3)
    {
        Fp n = x.norm(), u = n.add(field.one), v = n.sub(field.one);
        Fp r = x.re.twice(), s = x.im.twice();
        return MIKETheta.hadamard(new Fp[]{
            m0.mul(u).sub(m1.mul(r)).sqr(), m0.mul(r).sub(m1.mul(u)).sqr(),
            m2.mul(v).sub(m3.mul(s)).sqr(), field.zero.sub(m2.mul(s).add(m3.mul(v)).sqr()) });
    }

    // Scholten image of (P, conjugate(P)), expressed entirely over Fp after taking norms.
    private Fp[] scholten(Point p)
    {
        Fp2[] uvw = p.components(shift);
        Fp2 u = uvw[0], v = uvw[1], w = uvw[2];
        Fp2 diff = u.sqr().sub(v.sqr()), w2 = w.sqr(), plus = diff.add(w2);
        Fp2 product = plus.mul(u.mul(w).conj());
        Fp n = plus.norm(), w4 = w.norm().twice().twice(), t = u.norm().mul(w4);
        Fp r = d.mul(product.re), s = e.mul(product.im);
        Fp alpha = a.mul(n).add(c.mul(t)).sub(r).sub(s);
        Fp beta = b.mul(diff.sub(w2).norm());
        Fp gamma = c.mul(n).add(a.mul(t)).sub(r).add(s);
        Fp delta = field.zero.sub(b.mul(v.norm()).mul(w4));
        return MIKETheta.hadamard(new Fp[]{ alpha.mul(j0), beta.mul(j0), gamma.mul(j1), delta.mul(j1) });
    }

    private Fp[] changeBasis(Fp[] v)
    {
        return MIKETheta.hadamard(new Fp[]{ v[0], v[1], v[2], field.zero.sub(v[3]) });
    }

    private Fp[] otherFactor(Fp[] v)
    {
        Fp[] u = changeBasis(new Fp[]{ v[0], v[2], v[1], v[3] });
        u[3] = field.zero.sub(u[3]);
        return u;
    }

    // The first diagonal factor uses dual input coordinates, the second dual output.
    private Fp[] diagonalInput(Fp[] v, boolean first)
    {
        Fp[] t = changeBasis(v);
        return MIKETheta.dual(first ? MIKETheta.hadamard(t) : t);
    }

    private Fp[][] diagonal(Point[] points, Fp[] k1, Fp[] k2, boolean first)
    {
        Fp[] x = diagonalInput(k1, first), y = diagonalInput(k2, first);
        Fp u = x[0].mul(y[1]), v = x[1].mul(y[0]), w = y[2].mul(y[3]);
        Fp[] ratios = { x[1].mul(w), x[0].mul(w), y[3].mul(v), y[2].mul(u) };
        Fp[][] result = new Fp[points.length][];
        for (int i = 0; i < points.length; ++i)
        {
            Fp[] t = MIKETheta.mul(diagonalInput(scholten(points[i]), first), ratios);
            result[i] = first ? t : MIKETheta.hadamard(t);
        }
        return result;
    }

    // Tensor product followed by four independent changes of basis.
    private static Fp[] tensor(Fp[] u, Fp[] v)
    {
        int[] permutation = { 0, 5, 10, 15, 4, 1, 14, 11, 2, 7, 8, 13, 6, 3, 12, 9 };
        Fp[] t = new Fp[16];
        for (int i = 0; i < 16; i += 4)
        {
            Fp[] block = new Fp[4];
            for (int j = 0; j < 4; ++j)
            {
                int k = permutation[i + j];
                block[j] = u[k & 3].mul(v[k >>> 2]);
            }
            System.arraycopy(MIKETheta.hadamard(block), 0, t, i, 4);
        }
        return t;
    }

    // The dual null point has six prescribed zero coordinates. Solve for the other
    // ten along the three paths 0-4-6, 0-8-9 and 0-12-15 using the gluing kernel.
    private Fp[] glue(Fp[][] t, int steps)
    {
        Fp[][] k = new Fp[4][];
        for (int i = 0; i < 4; ++i)
        {
            k[i] = MIKETheta.dual(t[i]);
        }
        // Store reciprocal coordinates 0,1,2,3,6,9,15 with a common denominator.
        Fp[] products = { k[0][4].mul(k[0][6]), k[1][8].mul(k[1][9]), k[2][12].mul(k[2][15]) };
        Fp[] others = MIKETheta.inverse(products);
        Fp[] z = new Fp[7];
        z[0] = products[0].mul(others[0]);
        int[] mirror = { 2, 1, 3 };
        for (int i = 0; i < 3; ++i)
        {
            int r = mirror[i];
            Fp scale = k[i][0].mul(others[i]);
            z[r] = scale.mul(k[i][4 * (i + 1) + r]);
            z[4 + i] = scale.mul(k[i][r]);
        }
        Fp[] d = MIKETheta.inverse(z);
        Fp o = field.zero;
        Fp[] dual = { d[0], d[1], d[2], d[3], d[2], o, d[4], o, d[1], d[5], o, o, d[3], o, o, d[6] };

        // Recover the missing coordinate from K1 + 2K2, clearing its denominator.
        Fp[] translate = { k[0][0].mul(z[0]), k[0][1].mul(z[1]), k[0][2].mul(z[2]), k[0][3].mul(z[3]),
            k[0][8].mul(z[1]), k[0][9].mul(z[5]), null, k[0][15].mul(z[6]) };
        translate[6] = translate[0].mul(k[3][2]).mul(z[2]);
        Fp denominator = k[3][8].mul(z[1]);
        for (int i = 0; i < 8; ++i)
        {
            if (i != 6)
            {
                translate[i] = translate[i].mul(denominator);
            }
        }
        Fp[] inv = MIKETheta.inverse(translate);
        Fp[] factors = new Fp[16];
        for (int i = 0; i < 16; ++i)
        {
            factors[i] = inv[(i & 3) + ((i & 8) >>> 1)];
        }
        Fp[] p = image(t[4], t[5], factors), q = image(t[6], t[7], factors);
        return new MIKETheta(field).chain(MIKETheta.hadamard(dual), p, q, steps);
    }

    private static Fp[] image(Fp[] plus, Fp[] minus, Fp[] factors)
    {
        Fp[] t = MIKETheta.hadamard(MIKETheta.mul(plus, minus));
        return MIKETheta.hadamard(MIKETheta.mul(t, factors));
    }

    private static Point[] inputs(Point k1, Point k2, Point p, Point q)
    {
        Point sum = k1.add(k2);
        return new Point[]{ k1, k2, sum, sum.add(k2),
            p.add(k1), p.add(k1.neg()), q.add(k1), q.add(k1.neg()) };
    }

    static Fp[] compute(MIKEField work, Point[] basis, MIKEPrivateKeyParameters key)
    {
        Point[][] kernel = key.kernel(basis);
        Point[] p = kernel[0], q = kernel[1], kp = kernel[2], kq = kernel[3];
        Point p32 = basis[2], q32 = basis[3], p16 = p32.twice(), q16 = q32.twice();
        MIKEGluing g = new MIKEGluing(work, p16.twice(), q16.twice());
        Fp[] v1 = g.scholten(q16), v2 = g.scholten(p16);

        Fp[][] u = g.diagonal(inputs(kq[0], kp[0], q[0], p[0]), g.otherFactor(v2), g.otherFactor(v1), true);
        Fp[][] v = g.diagonal(inputs(kq[1], kp[1], q[1], p[1]), v1, v2, false);
        Fp[][] t = new Fp[u.length][];
        for (int i = 0; i < t.length; ++i)
        {
            t[i] = tensor(u[i], v[i]);
        }
        return g.glue(t, key.getParameters().e - 3);
    }
}
