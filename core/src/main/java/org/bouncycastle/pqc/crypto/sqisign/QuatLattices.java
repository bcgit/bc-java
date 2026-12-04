package org.bouncycastle.pqc.crypto.sqisign;

/**
 * Lattices of O0-ideals, sampling from them, and norm equations in O0: port of
 * {@code src/quaternion/ref/lvlx/stdorder.c}, {@code lll_applications.c}, {@code quat_lattice_sample_from_ball} of
 * {@code lattice.c}, and {@code quat_to_lattice} and {@code quat_ideal_product_gram_matrix} of {@code ideal.c}.
 * <p>
 * O0 is the maximal order with basis (1, i, (i+j)/2, (1+ij)/2). The response of a signature is sampled from a box
 * around the ball of a product of two ideals, the box being read off a dual-reduced basis ({@link LllDim4}); keys and
 * commitments use the reduced basis of an O0-ideal ({@link LllDim2}).
 * </p>
 */
final class QuatLattices
{
    private final Mp mp;
    private final QuatArith arith;
    private final LllDim2 lllDim2;
    private final LllDim4 lllDim4;
    /** {@code QUATALG_PINFTY.p}. */
    private final Ibz p;
    /** {@code MAXORD_O0}: read only. */
    final QuatLattice maxordO0;
    /** {@code QUAT_primality_num_iter}. */
    private final int primalityNumIter;

    QuatLattices(Mp mp, QuatArith arith, LllDim2 lllDim2, LllDim4 lllDim4, Ibz p, int primalityNumIter)
    {
        this.mp = mp;
        this.arith = arith;
        this.lllDim2 = lllDim2;
        this.lllDim4 = lllDim4;
        this.p = p;
        this.primalityNumIter = primalityNumIter;
        this.maxordO0 = new QuatLattice();
        o0Set(maxordO0);
    }

    // ---- stdorder.c --------------------------------------------------------------------------------------------

    /** {@code quat_lattice_O0_set}: O0 = (1, i, (i+j)/2, (1+ij)/2). */
    void o0Set(QuatLattice o0)
    {
        for (int i = 0; i < 4; i++)
        {
            for (int j = 0; j < 4; j++)
            {
                mp.set(o0.basis[i][j], 0, 0);
            }
        }
        mp.set(o0.denom, 2, 3);
        mp.set(o0.basis[0][0], 2, 3);
        mp.set(o0.basis[1][1], 2, 3);
        mp.set(o0.basis[2][2], 1, 2);
        mp.set(o0.basis[1][2], 1, 2);
        mp.set(o0.basis[3][3], 1, 2);
        mp.set(o0.basis[0][3], 1, 2);
    }

    /** {@code quat_mod_O0}: x reduced modulo mod O0 (x must lie in O0); red may be x. */
    void modO0(QuatAlgElem red, QuatAlgElem x, Ibz mod)
    {
        Ibz[] coords = Ibz.vec(4);
        changeToO0Basis(coords, x);
        mp.mod(coords[0], coords[0], mod);
        mp.mod(coords[1], coords[1], mod);
        mp.mod(coords[2], coords[2], mod);
        mp.mod(coords[3], coords[3], mod);
        mp.copy(red.denom, maxordO0.denom);
        arith.mat4x4Eval(red.coord, maxordO0.basis, coords);

        int lenN = mod.bitlen;
        mp.setBound(red.coord[0], lenN + 2);
        mp.setBound(red.coord[1], lenN + 2);
        mp.setBound(red.coord[2], lenN + 2);
        mp.setBound(red.coord[3], lenN + 2);
    }

    /**
     * {@code quat_represent_integer}: a primitive gamma in O0 of the odd norm n_gamma, as x + yi + zj + tij with z, t
     * drawn from domain and x^2 + y^2 = n_gamma - p (z^2 + t^2) solved by Cornacchia when that is a prime; returns
     * whether one was found within about n_gamma / p tries.
     */
    boolean representInteger(QuatAlgElem gamma, Ibz nGamma, SQIsignPrng.Domain domain)
    {
        boolean found = false;
        Ibz cornacchiaTarget = new Ibz();
        Ibz bound = new Ibz(), sqBound = new Ibz(), temp = new Ibz();
        Ibz[] coeffs = Ibz.vec(4);

        int bitBound = Mp.bitsize(p);

        Ibz counter = new Ibz();
        mp.mul(temp, p, p);
        mp.sqrtFloor(temp, temp);
        mp.div(counter, temp, nGamma, temp);
        mp.setBound(counter, bitBound);

        mp.div(sqBound, bound, nGamma, p);
        mp.sub(sqBound, sqBound, Mp.CONST_ONE);
        mp.setBound(sqBound, bitBound);
        mp.sqrtFloor(bound, sqBound);

        while (!found && Mp.cmp(counter, Mp.CONST_ZERO) != 0)
        {
            mp.sub(counter, counter, Mp.CONST_ONE);
            mp.setBound(counter, bitBound);

            mp.randInterval(coeffs[2], Mp.CONST_ONE, bound, domain);

            mp.mul(cornacchiaTarget, coeffs[2], coeffs[2]);
            mp.mul(temp, cornacchiaTarget, p);
            mp.sub(temp, nGamma, temp);
            mp.div(temp, sqBound, temp, p);
            mp.setBound(temp, bitBound);
            mp.sqrtFloor(temp, temp);

            if (Mp.cmp(temp, Mp.CONST_ZERO) == 0)
            {
                continue;
            }
            mp.randInterval(coeffs[3], Mp.CONST_ONE, temp, domain);

            mp.mul(temp, coeffs[3], coeffs[3]);
            mp.add(cornacchiaTarget, cornacchiaTarget, temp);
            mp.mul(cornacchiaTarget, cornacchiaTarget, p);
            mp.sub(cornacchiaTarget, nGamma, cornacchiaTarget);
            mp.setBound(cornacchiaTarget, nGamma.bitlen);

            if (mp.probabPrime(cornacchiaTarget, primalityNumIter, domain.def))
            {
                found = arith.cornacchiaPrime(coeffs[0], coeffs[1], cornacchiaTarget);
            }
            else
            {
                found = false;
            }

            if (found)
            {
                for (int i = 0; i < 2; i++)
                {
                    mp.setBound(coeffs[i], cornacchiaTarget.bitlen / 2 + 2);
                }
            }
        }

        if (found)
        {
            mp.copy(gamma.coord[0], coeffs[0]);
            mp.copy(gamma.coord[1], coeffs[1]);
            mp.copy(gamma.coord[2], coeffs[2]);
            mp.copy(gamma.coord[3], coeffs[3]);
            mp.set(gamma.denom, 1, 2);
        }
        return found;
    }

    /** {@code quat_change_to_O0_basis}: the coordinates of el (in O0) on (1, i, (i+j)/2, (1+ij)/2). */
    void changeToO0Basis(Ibz[] vec, QuatAlgElem el)
    {
        Ibz tmp = new Ibz();
        mp.copy(vec[2], el.coord[2]);
        mp.mul2exp(vec[2], vec[2], 1);
        mp.copy(vec[3], el.coord[3]);
        mp.mul2exp(vec[3], vec[3], 1);
        mp.sub(vec[0], el.coord[0], el.coord[3]);
        mp.sub(vec[1], el.coord[1], el.coord[2]);

        mp.div(vec[0], tmp, vec[0], el.denom);
        mp.div(vec[1], tmp, vec[1], el.denom);
        mp.div(vec[2], tmp, vec[2], el.denom);
        mp.div(vec[3], tmp, vec[3], el.denom);
    }

    // ---- ideal.c: the lattice of an ideal and the Gram matrix of a product ---------------------------------------

    /** {@code quat_to_lattice}: the inert-HNF basis (over the denominator 2) of the ideal. */
    void toLattice(QuatLattice lattice, QuatIdeal ideal)
    {
        o0Set(lattice);
        mp.mul2exp(lattice.basis[0][0], ideal.norm, 1);
        mp.setBound(lattice.basis[0][0], ideal.norm.bitlen + 1);
        mp.copy(lattice.basis[1][1], lattice.basis[0][0]);
        mp.set(lattice.basis[2][2], 1, 2);
        mp.mul2exp(lattice.basis[0][2], ideal.x, 1);
        mp.mul2exp(lattice.basis[1][2], ideal.y, 1);
        mp.setBound(lattice.basis[0][2], ideal.norm.bitlen + 1);
        mp.setBound(lattice.basis[1][2], ideal.norm.bitlen + 1);
        mp.add(lattice.basis[1][2], lattice.basis[1][2], Mp.CONST_ONE);
        mp.copy(lattice.basis[1][3], lattice.basis[0][2]);
        mp.sub(lattice.basis[0][3], lattice.basis[0][0], lattice.basis[1][2]);
        mp.setBound(lattice.basis[0][3], ideal.norm.bitlen + 1);
    }

    /**
     * {@code quat_ideal_product_gram_matrix}: the Gram matrix, divided by the norm, of a lattice exactly as
     * {@link QuatIdeals#mulO0} outputs it.
     */
    void productGramMatrix(Ibz[][] gram, QuatLattice lat)
    {
        Ibz tmp = new Ibz(), r = new Ibz(), s = new Ibz(), t = new Ibz();
        Ibz ax2 = new Ibz(), bx2 = new Ibz(), nanb = new Ibz(), ay = new Ibz(), by = new Ibz();
        arith.mat4x4Zero(gram);

        mp.sub(ax2, lat.basis[0][2], lat.basis[1][3]);
        mp.add(bx2, lat.basis[0][2], lat.basis[1][3]);
        mp.div2exp(ax2, ax2, 1);
        mp.div2exp(bx2, bx2, 1);

        mp.add(by, lat.basis[0][3], lat.basis[1][2]);
        mp.neg(by, by);
        mp.sub(ay, lat.basis[1][2], lat.basis[0][3]);
        mp.div2exp(ay, ay, 1);
        mp.div2exp(by, by, 1);

        mp.div2exp(nanb, lat.basis[0][0], 1);
        mp.copy(gram[1][1], lat.basis[0][0]);
        mp.copy(gram[0][0], gram[1][1]);

        mp.add(tmp, ax2, bx2);
        mp.mul(gram[2][2], tmp, tmp);
        mp.sub(tmp, ay, by);
        mp.mul(tmp, tmp, tmp);
        mp.add(gram[2][2], gram[2][2], tmp);
        mp.add(gram[2][2], gram[2][2], p);
        mp.div(gram[2][2], tmp, gram[2][2], gram[0][0]);

        mp.mul(r, ay, by);
        mp.mul(s, ax2, bx2);
        mp.add(tmp, ax2, by);
        mp.add(t, bx2, ay);
        mp.mul(t, t, tmp);

        mp.sub(gram[3][3], r, s);
        mp.div(gram[3][3], tmp, gram[3][3], nanb);
        mp.mul2exp(gram[3][3], gram[3][3], 1);
        mp.add(gram[3][3], gram[3][3], gram[2][2]);

        mp.add(gram[2][3], r, s);
        mp.sub(gram[2][3], gram[2][3], t);
        mp.div(gram[2][3], tmp, gram[2][3], nanb);

        mp.add(gram[0][2], ax2, bx2);
        mp.add(gram[0][3], ay, by);
        mp.neg(gram[0][3], gram[0][3]);
        mp.sub(gram[1][2], ay, by);
        mp.sub(gram[1][3], bx2, ax2);

        int upper = nanb.bitlen;
        if (Mp.bitsize(p) > upper)
        {
            upper = Mp.bitsize(p);
        }
        for (int i = 0; i < 4; i++)
        {
            for (int j = 0; j <= i; j++)
            {
                mp.setBound(gram[j][i], upper + 5);
                if (i != j)
                {
                    mp.copy(gram[i][j], gram[j][i]);
                }
            }
        }
    }

    // ---- lll_applications.c ------------------------------------------------------------------------------------

    /**
     * {@code quat_ideal_reduce_basis}: the reduced basis (v1, i v1, v2, i v2 over the denominator 2) of the ideal's
     * lattice, with the bounds the C code sets.
     */
    void idealReduceBasis(QuatLattice reduced, QuatIdeal ideal)
    {
        QuatLattice ipt = new QuatLattice();
        toLattice(ipt, ideal);

        int bound = ideal.norm.bitlen + 2;
        lllDim2.reduceO0Ideal(reduced, ipt, bound);
        mp.set(reduced.denom, 2, 3);

        int pBits = Mp.bitsize(p);
        int nBits = ideal.norm.bitlen;
        for (int i = 0; i < 4; i++)
        {
            for (int j = 0; j < 4; j++)
            {
                int b = 1 + (((i < 2) ? pBits : 0) + nBits) / 2;
                mp.setBoundCt(reduced.basis[i][j], b);
            }
        }
        for (int j = 0; j < 2; j++)
        {
            int b = 1 + ((pBits / 2 + nBits) / 2) + 1;
            mp.setBoundCt(reduced.basis[j][0], b);
        }
        for (int j = 2; j < 4; j++)
        {
            int b = 1 + (-pBits / 2 + nBits) + 1;
            if (b < 1)
            {
                b = 1;
            }
            mp.setBoundCt(reduced.basis[j][0], b);
        }
    }

    /**
     * {@code quat_lattice_bound_parallelogram}: the parallelogram x U with |x_i| &lt;= box_i around the ball of the
     * given radius of the product lattice lat (radius relative to its Gram matrix divided by 2N); returns false when
     * the box holds only the origin.
     */
    boolean boundParallelogram(Ibz[] box, Ibz[][] U, QuatLattice lat, Ibz radius)
    {
        QuatLattice reduced = new QuatLattice();
        Ibz[][] ainv = Ibz.mat(4, 4);
        Ibz[] gramDiag = Ibz.vec(4);
        Ibz num = new Ibz(), den = new Ibz(), rem = new Ibz();

        lllDim4.dualReduceIdeal(reduced, gramDiag, ainv, lat, p);

        for (int i = 0; i < 4; i++)
        {
            for (int j = 0; j < 4; j++)
            {
                mp.copy(U[i][j], ainv[j][i]);
            }
        }

        mp.mul(den, lat.basis[0][0], p);

        boolean trivial = true;
        for (int i = 0; i < 4; i++)
        {
            mp.mul(num, gramDiag[i], radius);
            mp.div(num, rem, num, den);
            mp.sqrtFloor(box[i], num);
            trivial &= Mp.isZero(box[i]);
        }

        for (int i = 0; i < 4; i++)
        {
            for (int j = 0; j < 4; j++)
            {
                mp.setBound(U[i][j], Mp.bitsize(U[i][j]) + 1);
            }
        }
        for (int i = 0; i < 4; i++)
        {
            mp.setBound(box[i], Mp.bitsize(box[i]) + 1);
        }
        return !trivial;
    }

    // ---- lattice.c: sampling -----------------------------------------------------------------------------------

    /**
     * How many candidates {@link #sampleFromBall} draws before it gives up. For a key from key generation about one
     * candidate in ten is accepted, so this is far more than it needs; a private key that did not come from key
     * generation can leave none inside the ball.
     */
    private static final int MAX_BALL_SAMPLES = 1 << 12;

    /**
     * {@code quat_lattice_sample_from_ball}: a non-zero element of the product lattice (as {@link QuatIdeals#mulO0}
     * outputs it) of norm at most radius times its norm, uniform by rejection from the bounding parallelogram, the
     * rejection also discarding elements whose norm quotient is even; res_ideal_norm (may be null) receives that
     * quotient. Returns false when the ball holds only 0, and throws an {@link IllegalStateException} when
     * {@link #MAX_BALL_SAMPLES} candidates in a row are rejected.
     */
    boolean sampleFromBall(QuatAlgElem res, Ibz resIdealNorm, QuatLattice lattice, Ibz radius,
        SQIsignPrng.Domain domain)
    {
        Ibz[] box = Ibz.vec(4);
        QuatLattice lat = new QuatLattice();
        Ibz[][] U = Ibz.mat(4, 4), G = Ibz.mat(4, 4);
        Ibz[] x = Ibz.vec(4);
        Ibz rad = new Ibz(), tmp = new Ibz(), d2 = new Ibz();

        arith.mat4x4Copy(lat.basis, lattice.basis);
        mp.copy(lat.denom, lattice.denom);
        mp.mul(d2, lat.denom, lat.denom);

        productGramMatrix(G, lat);
        mp.mul2exp(rad, radius, 1);

        boolean ok = boundParallelogram(box, U, lat, rad);
        if (!ok)
        {
            return false;
        }

        int tries = 0;
        do
        {
            if (++tries > MAX_BALL_SAMPLES)
            {
                throw new IllegalStateException("SQIsign sampling: no element found in the ball");
            }
            for (int i = 0; i < 4; i++)
            {
                if (Mp.isZero(box[i]))
                {
                    mp.copy(x[i], Mp.CONST_ZERO);
                }
                else
                {
                    mp.mul2exp(tmp, box[i], 1);
                    mp.randInterval(x[i], Mp.CONST_ZERO, tmp, domain);
                    mp.sub(x[i], x[i], box[i]);
                    mp.setBound(x[i], box[i].bitlen);
                }
            }
            arith.mat4x4EvalT(x, x, U);
            arith.qfEval(tmp, G, x);
        }
        while (Mp.get(tmp) % 4 == 0 || Mp.cmp(tmp, rad) > 0);

        if (resIdealNorm != null)
        {
            mp.div2exp(resIdealNorm, tmp, 1);
        }

        arith.mat4x4Eval(res.coord, lat.basis, x);
        mp.copy(res.denom, lat.denom);
        arith.normalize(res);
        mp.setBound(res.denom, 3);
        for (int i = 0; i < 4; i++)
        {
            mp.setBound(res.coord[i], (radius.bitlen + lat.basis[0][0].bitlen) / 2 + res.denom.bitlen + 3);
        }
        if (resIdealNorm != null)
        {
            mp.setBound(resIdealNorm, radius.bitlen);
        }
        return true;
    }
}
