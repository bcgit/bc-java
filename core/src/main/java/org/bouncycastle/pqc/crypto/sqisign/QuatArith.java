package org.bouncycastle.pqc.crypto.sqisign;

/**
 * Arithmetic on quaternions, integer vectors and matrices, and Gaussian integers: port of
 * {@code src/quaternion/ref/lvlx/algebra.c}, {@code dim2.c}, {@code dim4.c}, {@code integers.c} and of
 * {@code quat_lattice_contains} from {@code lattice.c}, as far as the protocol uses them.
 * <p>
 * The algebra is B(-1, -p) with i^2 = -1, j^2 = -p, k = ij. Vectors are {@code Ibz[]} and matrices {@code Ibz[][]}
 * (row-major); every function goes through {@link Mp} in the C order of operations, so the bounds of the results are
 * those of the C code. Outputs may alias inputs wherever the C code allows it.
 * </p>
 */
final class QuatArith
{
    private final Mp mp;
    /** {@code QUATALG_PINFTY.p}. */
    private final Ibz p;
    private final LllDim2 lllDim2;

    QuatArith(Mp mp, Ibz p, LllDim2 lllDim2)
    {
        this.mp = mp;
        this.p = p;
        this.lllDim2 = lllDim2;
    }

    // ---- algebra.c ---------------------------------------------------------------------------------------------

    /** {@code quat_alg_coord_mul}: the product of two coordinate vectors in the algebra. */
    void coordMul(Ibz[] res, Ibz[] a, Ibz[] b)
    {
        Ibz prod = new Ibz();
        Ibz[] sum = Ibz.vec(4);
        mp.set(prod, 0, 0);
        for (int i = 0; i < 4; i++)
        {
            mp.set(sum[i], 0, 0);
        }

        // 1 coordinate
        mp.mul(prod, a[2], b[2]);
        mp.sub(sum[0], sum[0], prod);
        mp.mul(prod, a[3], b[3]);
        mp.sub(sum[0], sum[0], prod);
        mp.mul(sum[0], sum[0], p);
        mp.mul(prod, a[0], b[0]);
        mp.add(sum[0], sum[0], prod);
        mp.mul(prod, a[1], b[1]);
        mp.sub(sum[0], sum[0], prod);
        // i coordinate
        mp.mul(prod, a[2], b[3]);
        mp.add(sum[1], sum[1], prod);
        mp.mul(prod, a[3], b[2]);
        mp.sub(sum[1], sum[1], prod);
        mp.mul(sum[1], sum[1], p);
        mp.mul(prod, a[0], b[1]);
        mp.add(sum[1], sum[1], prod);
        mp.mul(prod, a[1], b[0]);
        mp.add(sum[1], sum[1], prod);
        // j coordinate
        mp.mul(prod, a[0], b[2]);
        mp.add(sum[2], sum[2], prod);
        mp.mul(prod, a[2], b[0]);
        mp.add(sum[2], sum[2], prod);
        mp.mul(prod, a[1], b[3]);
        mp.sub(sum[2], sum[2], prod);
        mp.mul(prod, a[3], b[1]);
        mp.add(sum[2], sum[2], prod);
        // ij coordinate
        mp.mul(prod, a[0], b[3]);
        mp.add(sum[3], sum[3], prod);
        mp.mul(prod, a[3], b[0]);
        mp.add(sum[3], sum[3], prod);
        mp.mul(prod, a[2], b[1]);
        mp.sub(sum[3], sum[3], prod);
        mp.mul(prod, a[1], b[2]);
        mp.add(sum[3], sum[3], prod);

        for (int i = 0; i < 4; i++)
        {
            mp.copy(res[i], sum[i]);
        }
    }

    /** {@code quat_alg_equal_denom}: res_a = a and res_b = b over their common denominator. */
    void equalDenom(QuatAlgElem resA, QuatAlgElem resB, QuatAlgElem a, QuatAlgElem b)
    {
        Ibz gcd = new Ibz(), r = new Ibz();
        mp.gcd(gcd, a.denom, b.denom);
        mp.div(resA.denom, r, a.denom, gcd);
        mp.div(resB.denom, r, b.denom, gcd);
        for (int i = 0; i < 4; i++)
        {
            mp.mul(resA.coord[i], a.coord[i], resB.denom);
            mp.mul(resB.coord[i], b.coord[i], resA.denom);
        }
        mp.mul(resA.denom, resA.denom, resB.denom);
        mp.mul(resB.denom, resA.denom, gcd);
        mp.mul(resA.denom, resA.denom, gcd);
    }

    /** {@code quat_alg_add}. */
    void add(QuatAlgElem res, QuatAlgElem a, QuatAlgElem b)
    {
        QuatAlgElem resA = new QuatAlgElem(), resB = new QuatAlgElem();
        equalDenom(resA, resB, a, b);
        mp.copy(res.denom, resA.denom);
        vec4Add(res.coord, resA.coord, resB.coord);
    }

    /** {@code quat_alg_mul}: res = a b. */
    void mul(QuatAlgElem res, QuatAlgElem a, QuatAlgElem b)
    {
        mp.mul(res.denom, a.denom, b.denom);
        coordMul(res.coord, a.coord, b.coord);
    }

    /** {@code quat_alg_norm}: the reduced norm of a as a reduced fraction num / denom, both non-negative. */
    void norm(Ibz resNum, Ibz resDenom, QuatAlgElem a)
    {
        Ibz r = new Ibz(), g = new Ibz(), norm = new Ibz(), nd = new Ibz();
        mp.mul(nd, a.coord[2], a.coord[2]);
        mp.mul(norm, a.coord[3], a.coord[3]);
        mp.add(norm, norm, nd);
        mp.mul(norm, norm, p);
        mp.mul(nd, a.coord[0], a.coord[0]);
        mp.add(norm, norm, nd);
        mp.mul(nd, a.coord[1], a.coord[1]);
        mp.add(norm, norm, nd);
        mp.mul(nd, a.denom, a.denom);
        mp.gcd(g, norm, nd);
        mp.div(resNum, r, norm, g);
        mp.div(resDenom, r, nd, g);
        mp.abs(resDenom, resDenom);
        mp.abs(resNum, resNum);
    }

    /** {@code quat_alg_conj}: the standard involution. */
    void conj(QuatAlgElem conj, QuatAlgElem x)
    {
        mp.copy(conj.denom, x.denom);
        mp.copy(conj.coord[0], x.coord[0]);
        mp.neg(conj.coord[1], x.coord[1]);
        mp.neg(conj.coord[2], x.coord[2]);
        mp.neg(conj.coord[3], x.coord[3]);
    }

    /**
     * {@code quat_alg_make_primitive}: x = content * (primitiveX in the basis of order); order must have a triangular
     * basis containing x.
     */
    void makePrimitive(Ibz[] primitiveX, Ibz content, QuatAlgElem x, QuatLattice order)
    {
        latticeContains(primitiveX, order, x);
        vec4Content(content, primitiveX);
        if (!Mp.isZero(content))
        {
            Ibz r = new Ibz();
            for (int i = 0; i < 4; i++)
            {
                mp.div(primitiveX[i], r, primitiveX[i], content);
            }
        }
    }

    /** {@code quat_alg_normalize}: divide out the content and make the denominator positive. */
    void normalize(QuatAlgElem x)
    {
        Ibz gcd = new Ibz(), sign = new Ibz(), r = new Ibz();
        vec4Content(gcd, x.coord);
        mp.gcd(gcd, gcd, x.denom);
        mp.div(x.denom, r, x.denom, gcd);
        vec4ScalarDiv(x.coord, gcd, x.coord);
        mp.set(sign, Mp.cmp(Mp.CONST_ZERO, x.denom) < 0 ? 1 : -1, 2);
        vec4ScalarMul(x.coord, sign, x.coord);
        mp.mul(x.denom, sign, x.denom);
    }

    /** {@code quat_alg_elem_set}. */
    void elemSet(QuatAlgElem elem, int denom, int c0, int c1, int c2, int c3)
    {
        mp.set(elem.coord[0], c0, 32);
        mp.set(elem.coord[1], c1, 32);
        mp.set(elem.coord[2], c2, 32);
        mp.set(elem.coord[3], c3, 32);
        mp.set(elem.denom, denom, 32);
    }

    /** {@code quat_alg_elem_copy}. */
    void elemCopy(QuatAlgElem copy, QuatAlgElem copied)
    {
        mp.copy(copy.denom, copied.denom);
        for (int i = 0; i < 4; i++)
        {
            mp.copy(copy.coord[i], copied.coord[i]);
        }
    }

    /** {@code quat_alg_elem_is_zero}. */
    static boolean elemIsZero(QuatAlgElem x)
    {
        return vec4IsZero(x.coord);
    }

    /** {@code quat_alg_elem_scalar_mul}: prod = scalar * elem, without normalising. */
    void elemScalarMul(QuatAlgElem prod, Ibz scalar, QuatAlgElem elem)
    {
        for (int i = 0; i < 4; i++)
        {
            mp.mul(prod.coord[i], elem.coord[i], scalar);
        }
        mp.copy(prod.denom, elem.denom);
    }

    // ---- dim2.c ------------------------------------------------------------------------------------------------

    /** {@code ibz_vec_2_set}. */
    void vec2Set(Ibz[] vec, int a0, int a1)
    {
        mp.set(vec[0], a0, 32);
        mp.set(vec[1], a1, 32);
    }

    /** {@code ibz_mat_2x2_copy}. */
    void mat2x2Copy(Ibz[][] copy, Ibz[][] copied)
    {
        mp.copy(copy[0][0], copied[0][0]);
        mp.copy(copy[0][1], copied[0][1]);
        mp.copy(copy[1][0], copied[1][0]);
        mp.copy(copy[1][1], copied[1][1]);
    }

    /** {@code ibz_mat_2x2_eval}: res = mat * vec. */
    void mat2x2Eval(Ibz[] res, Ibz[][] mat, Ibz[] vec)
    {
        Ibz prod = new Ibz();
        Ibz[] matvec = Ibz.vec(2);
        mp.mul(prod, mat[0][0], vec[0]);
        mp.copy(matvec[0], prod);
        mp.mul(prod, mat[0][1], vec[1]);
        mp.add(matvec[0], matvec[0], prod);
        mp.mul(prod, mat[1][0], vec[0]);
        mp.copy(matvec[1], prod);
        mp.mul(prod, mat[1][1], vec[1]);
        mp.add(matvec[1], matvec[1], prod);
        mp.copy(res[0], matvec[0]);
        mp.copy(res[1], matvec[1]);
    }

    /** {@code ibz_mat_2x2_mul}: prod = a * b. */
    void mat2x2Mul(Ibz[][] prod, Ibz[][] a, Ibz[][] b)
    {
        Ibz mul = new Ibz();
        Ibz[][] sums = Ibz.mat(2, 2);
        for (int i = 0; i < 2; i++)
        {
            for (int j = 0; j < 2; j++)
            {
                mp.set(sums[i][j], 0, 0);
            }
        }
        for (int i = 0; i < 2; i++)
        {
            for (int j = 0; j < 2; j++)
            {
                for (int k = 0; k < 2; k++)
                {
                    mp.mul(mul, a[i][k], b[k][j]);
                    mp.add(sums[i][j], sums[i][j], mul);
                }
            }
        }
        for (int i = 0; i < 2; i++)
        {
            for (int j = 0; j < 2; j++)
            {
                mp.copy(prod[i][j], sums[i][j]);
            }
        }
    }

    /**
     * {@code ibz_mat_2x2_inv_with_det_as_denom}: inv = the adjugate of mat (when the determinant is not zero) and det;
     * either output may be null.
     */
    boolean mat2x2InvWithDetAsDenom(Ibz[][] inv, Ibz det, Ibz[][] mat)
    {
        Ibz deti = new Ibz(), prod = new Ibz();
        mp.mul(deti, mat[0][0], mat[1][1]);
        mp.mul(prod, mat[0][1], mat[1][0]);
        mp.sub(deti, deti, prod);
        boolean res = !Mp.isZero(deti);
        if (res && inv != null)
        {
            mp.copy(prod, mat[0][0]);
            mp.copy(inv[0][0], mat[1][1]);
            mp.copy(inv[1][1], prod);
            mp.neg(inv[1][0], mat[1][0]);
            mp.neg(inv[0][1], mat[0][1]);
        }
        if (det != null)
        {
            mp.copy(det, deti);
        }
        return res;
    }

    /** {@code ibz_mat_2x2_inv_mod}: inv = mat^-1 mod m, the zero matrix when it does not exist. */
    boolean mat2x2InvMod(Ibz[][] inv, Ibz[][] mat, Ibz m)
    {
        Ibz det = new Ibz(), prod = new Ibz();
        mp.mul(det, mat[0][0], mat[1][1]);
        mp.mod(det, det, m);
        mp.mul(prod, mat[0][1], mat[1][0]);
        mp.sub(det, det, prod);
        mp.mod(det, det, m);
        boolean res = mp.invmod(det, det, m);
        mp.set(prod, res ? 1 : 0, 2);
        mp.mul(det, det, prod);
        mp.copy(prod, mat[0][0]);
        mp.copy(inv[0][0], mat[1][1]);
        mp.copy(inv[1][1], prod);
        mp.neg(inv[1][0], mat[1][0]);
        mp.neg(inv[0][1], mat[0][1]);
        for (int i = 0; i < 2; i++)
        {
            for (int j = 0; j < 2; j++)
            {
                mp.mul(inv[i][j], inv[i][j], det);
                mp.mod(inv[i][j], inv[i][j], m);
            }
        }
        return res;
    }

    /**
     * {@code ibz_mat_2x2_normalize} (NormalizeMatrix): for entries in [0, 2^e), negate the matrix modulo 2^e when its
     * first entry that is neither 0 nor 2^(e-1) is above 2^(e-1). As in C, the negation is 2^e - m without a
     * reduction, so a zero entry becomes 2^e.
     */
    void mat2x2Normalize(Ibz[][] mat, int e)
    {
        Ibz tmp = new Ibz();
        mp.mul2exp(tmp, Mp.CONST_ONE, e - 1);
        for (int i = 0; i < 2; ++i)
        {
            for (int j = 0; j < 2; ++j)
            {
                if (Mp.isZero(mat[i][j]))
                {
                    continue;
                }
                int r = Mp.cmp(mat[i][j], tmp);
                if (r < 0)
                {
                    return;
                }
                if (r > 0)
                {
                    mp.mul2exp(tmp, tmp, 1);
                    for (int k = 0; k < 2; ++k)
                    {
                        for (int l = 0; l < 2; ++l)
                        {
                            mp.sub(mat[k][l], tmp, mat[k][l]);
                        }
                    }
                    return;
                }
            }
        }
    }

    /** {@code ibz_vec_2_sub}. */
    void vec2Sub(Ibz[] diff, Ibz[] a, Ibz[] b)
    {
        mp.sub(diff[0], a[0], b[0]);
        mp.sub(diff[1], a[1], b[1]);
    }

    /** {@code ibz_vec_2_copy}. */
    void vec2Copy(Ibz[] copy, Ibz[] copied)
    {
        mp.copy(copy[0], copied[0]);
        mp.copy(copy[1], copied[1]);
    }

    /** {@code ibz_vec_2_is_zero}. */
    static boolean vec2IsZero(Ibz[] x)
    {
        return Mp.isZero(x[0]) && Mp.isZero(x[1]);
    }

    /** {@code ibz_vec_2_gaussian_mul}: prod = a b in Z[i], with Gauss's three products. */
    void gaussianMul(Ibz[] prod, Ibz[] a, Ibz[] b)
    {
        Ibz r = new Ibz(), s = new Ibz(), t = new Ibz();
        mp.add(r, a[0], a[1]);
        mp.sub(s, a[0], a[1]);
        mp.add(t, b[0], b[1]);
        mp.mul(r, r, b[0]);
        mp.mul(s, s, b[1]);
        mp.mul(t, t, a[1]);
        mp.sub(prod[0], r, t);
        mp.add(prod[1], t, s);
    }

    /**
     * {@code ibz_vec_2_gaussian_euclidean_division}: a = q b + r in Z[i] with q = round(a conj(b) / N(b))
     * coordinatewise (halves rounded towards zero); q or r may be null.
     */
    void gaussianEuclideanDivision(Ibz[] q, Ibz[] r, Ibz[] a, Ibz[] b)
    {
        Ibz n = new Ibz();
        Ibz[] tmpQ = Ibz.vec(2), prod = Ibz.vec(2), tmpR = Ibz.vec(2);
        sumTwoSquares(n, b[0], b[1]);
        vec2Copy(tmpQ, b);
        mp.neg(tmpQ[1], tmpQ[1]);
        gaussianMul(tmpQ, tmpQ, a);
        roundedDiv(tmpQ[1], tmpQ[1], n);
        roundedDiv(tmpQ[0], tmpQ[0], n);
        gaussianMul(prod, tmpQ, b);
        vec2Sub(tmpR, a, prod);
        int maxA = a[1].bitlen;
        if (a[0].bitlen > maxA)
        {
            maxA = a[0].bitlen;
        }
        mp.setBound(tmpR[0], b[0].bitlen);
        mp.setBound(tmpR[1], b[1].bitlen);
        mp.setBound(tmpQ[0], maxA);
        mp.setBound(tmpQ[1], maxA);
        if (r != null)
        {
            vec2Copy(r, tmpR);
        }
        if (q != null)
        {
            vec2Copy(q, tmpQ);
        }
    }

    /** {@code ibz_vec_2_gaussian_gcd}: a gcd of a and b in Z[i] by Euclid's algorithm; not both may be 0. */
    void gaussianGcd(Ibz[] gcd, Ibz[] a, Ibz[] b)
    {
        Ibz[] q = Ibz.vec(2), r = Ibz.vec(2);
        vec2Copy(r, b);
        vec2Copy(q, a);
        if (vec2IsZero(a))
        {
            vec2Copy(r, a);
            vec2Copy(q, b);
        }
        while (!vec2IsZero(r))
        {
            gaussianEuclideanDivision(null, q, q, r);
            mp.swap(q[0], r[0]);
            mp.swap(q[1], r[1]);
        }
        vec2Copy(gcd, q);
    }

    // ---- dim4.c ------------------------------------------------------------------------------------------------

    /** {@code ibz_vec_4_set}. */
    void vec4Set(Ibz[] vec, int c0, int c1, int c2, int c3)
    {
        mp.set(vec[0], c0, 32);
        mp.set(vec[1], c1, 32);
        mp.set(vec[2], c2, 32);
        mp.set(vec[3], c3, 32);
    }

    /** {@code ibz_vec_4_copy}. */
    void vec4Copy(Ibz[] copy, Ibz[] copied)
    {
        for (int i = 0; i < 4; i++)
        {
            mp.copy(copy[i], copied[i]);
        }
    }

    /** {@code ibz_vec_4_copy_ibz}. */
    void vec4CopyIbz(Ibz[] res, Ibz c0, Ibz c1, Ibz c2, Ibz c3)
    {
        mp.copy(res[0], c0);
        mp.copy(res[1], c1);
        mp.copy(res[2], c2);
        mp.copy(res[3], c3);
    }

    /** {@code ibz_vec_4_content}: the gcd of the entries. */
    void vec4Content(Ibz content, Ibz[] v)
    {
        mp.gcd(content, v[0], v[1]);
        mp.gcd(content, v[2], content);
        mp.gcd(content, v[3], content);
    }

    /** {@code ibz_vec_4_add}. */
    void vec4Add(Ibz[] res, Ibz[] a, Ibz[] b)
    {
        for (int i = 0; i < 4; i++)
        {
            mp.add(res[i], a[i], b[i]);
        }
    }

    /** {@code ibz_vec_4_sub}. */
    void vec4Sub(Ibz[] res, Ibz[] a, Ibz[] b)
    {
        for (int i = 0; i < 4; i++)
        {
            mp.sub(res[i], a[i], b[i]);
        }
    }

    /** {@code ibz_vec_4_is_zero}. */
    static boolean vec4IsZero(Ibz[] x)
    {
        for (int i = 0; i < 4; i++)
        {
            if (!Mp.isZero(x[i]))
            {
                return false;
            }
        }
        return true;
    }

    /** {@code ibz_vec_4_scalar_mul}. */
    void vec4ScalarMul(Ibz[] prod, Ibz scalar, Ibz[] vec)
    {
        for (int i = 0; i < 4; i++)
        {
            mp.mul(prod[i], vec[i], scalar);
        }
    }

    /** {@code ibz_vec_4_scalar_div}: quot = vec / scalar (towards zero); returns whether every division was exact. */
    boolean vec4ScalarDiv(Ibz[] quot, Ibz scalar, Ibz[] vec)
    {
        boolean res = true;
        Ibz r = new Ibz();
        for (int i = 0; i < 4; i++)
        {
            mp.div(quot[i], r, vec[i], scalar);
            res = res && Mp.isZero(r);
        }
        return res;
    }

    /** {@code ibz_mat_4x4_copy}. */
    void mat4x4Copy(Ibz[][] copy, Ibz[][] copied)
    {
        for (int i = 0; i < 4; i++)
        {
            for (int j = 0; j < 4; j++)
            {
                mp.copy(copy[i][j], copied[i][j]);
            }
        }
    }

    /** {@code ibz_mat_4x4_zero}. */
    void mat4x4Zero(Ibz[][] zero)
    {
        for (int i = 0; i < 4; i++)
        {
            for (int j = 0; j < 4; j++)
            {
                mp.set(zero[i][j], 0, 0);
            }
        }
    }

    /** {@code ibz_mat_4x4_identity}. */
    void mat4x4Identity(Ibz[][] id)
    {
        for (int i = 0; i < 4; i++)
        {
            for (int j = 0; j < 4; j++)
            {
                mp.set(id[i][j], 0, 0);
            }
            mp.set(id[i][i], 1, 2);
        }
    }

    /** {@code ibz_mat_4x4_scalar_mul}. */
    void mat4x4ScalarMul(Ibz[][] prod, Ibz scalar, Ibz[][] mat)
    {
        for (int i = 0; i < 4; i++)
        {
            for (int j = 0; j < 4; j++)
            {
                mp.mul(prod[i][j], mat[i][j], scalar);
            }
        }
    }

    /** {@code ibz_mat_4x4_eval}: res = mat * vec. */
    void mat4x4Eval(Ibz[] res, Ibz[][] mat, Ibz[] vec)
    {
        Ibz[] sum = Ibz.vec(4);
        Ibz prod = new Ibz();
        for (int i = 0; i < 4; i++)
        {
            mp.set(sum[i], 0, 0);
        }
        for (int i = 0; i < 4; i++)
        {
            for (int j = 0; j < 4; j++)
            {
                mp.mul(prod, mat[i][j], vec[j]);
                mp.add(sum[i], sum[i], prod);
            }
        }
        vec4Copy(res, sum);
    }

    /** {@code ibz_mat_4x4_eval_t}: res = vec * mat. */
    void mat4x4EvalT(Ibz[] res, Ibz[] vec, Ibz[][] mat)
    {
        Ibz[] sum = Ibz.vec(4);
        Ibz prod = new Ibz();
        for (int i = 0; i < 4; i++)
        {
            mp.set(sum[i], 0, 0);
        }
        for (int i = 0; i < 4; i++)
        {
            for (int j = 0; j < 4; j++)
            {
                mp.mul(prod, mat[j][i], vec[j]);
                mp.add(sum[i], sum[i], prod);
            }
        }
        vec4Copy(res, sum);
    }

    /** {@code quat_qf_eval}: res = coord^T qf coord. */
    void qfEval(Ibz res, Ibz[][] qf, Ibz[] coord)
    {
        Ibz[] sum = Ibz.vec(4);
        Ibz prod = new Ibz();
        mat4x4Eval(sum, qf, coord);
        for (int i = 0; i < 4; i++)
        {
            mp.mul(prod, sum[i], coord[i]);
            if (i > 0)
            {
                mp.add(sum[0], sum[0], prod);
            }
            else
            {
                mp.copy(sum[0], prod);
            }
        }
        mp.copy(res, sum[0]);
    }

    // ---- lattice.c: membership ----------------------------------------------------------------------------------

    /**
     * {@code quat_lattice_contains}: whether x lies in lat (whose basis must be upper triangular and of full rank),
     * with its coordinates in coords when not null (computed even when x is not in lat, as in C).
     */
    boolean latticeContains(Ibz[] coords, QuatLattice lat, QuatAlgElem elem)
    {
        boolean res = true;
        Ibz r = new Ibz();
        Ibz[] replaceCoords = Ibz.vec(4), elemVec = Ibz.vec(4), tmp = Ibz.vec(4);
        Ibz[][] prod = Ibz.mat(4, 4);
        vec4ScalarMul(elemVec, lat.denom, elem.coord);
        mat4x4ScalarMul(prod, elem.denom, lat.basis);
        for (int i = 3; i > -1; i--)
        {
            mp.div(replaceCoords[i], r, elemVec[i], prod[i][i]);
            res = res && Mp.isZero(r);
            vec4CopyIbz(tmp, prod[0][i], prod[1][i], prod[2][i], prod[3][i]);
            vec4ScalarMul(tmp, replaceCoords[i], tmp);
            vec4Sub(elemVec, elemVec, tmp);
        }
        if (coords != null)
        {
            vec4Copy(coords, replaceCoords);
        }
        return res;
    }

    // ---- integers.c --------------------------------------------------------------------------------------------

    /** {@code ibz_sum_two_squares}: sum = a^2 + b^2. */
    void sumTwoSquares(Ibz sum, Ibz a, Ibz b)
    {
        Ibz prod = new Ibz();
        mp.mul(prod, b, b);
        mp.mul(sum, a, a);
        mp.add(sum, sum, prod);
    }

    /** {@code ibz_rounded_div}: q = a / b rounded to the nearest integer, halves towards zero. */
    void roundedDiv(Ibz q, Ibz a, Ibz b)
    {
        Ibz r = new Ibz(), signQ = new Ibz(), absB = new Ibz();
        mp.abs(absB, b);
        int sa = Mp.cmp(a, Mp.CONST_ZERO) >= 0 ? 1 : -1;
        int sb = Mp.cmp(b, Mp.CONST_ZERO) >= 0 ? 1 : -1;
        mp.set(signQ, sa * sb, 2);
        mp.div(q, r, a, b);
        mp.abs(r, r);
        mp.add(r, r, r);
        mp.set(signQ, (Mp.cmp(signQ, Mp.CONST_ZERO) < 0 ? -1 : 1) * (Mp.cmp(r, absB) > 0 ? 1 : 0), 2);
        mp.add(q, q, signQ);
    }

    /**
     * {@code ibz_cornacchia_prime}: x^2 + y^2 = p with 0 &lt;= x &lt;= y for a prime p (also p = 1, 2), from a verified
     * square root of -1 mod p and a rank-2 lattice reduction; returns whether the decomposition was found.
     */
    boolean cornacchiaPrime(Ibz x, Ibz y, Ibz p)
    {
        Ibz x2 = new Ibz(), y2 = new Ibz(), root = new Ibz();

        if (Mp.cmp(p, Mp.CONST_TWO) == 0)
        {
            mp.set(x, 1, 2);
            mp.set(y, 1, 2);
            return true;
        }
        if (Mp.cmp(p, Mp.CONST_ONE) == 0)
        {
            mp.set(x, 0, 0);
            mp.set(y, 1, 2);
            return true;
        }
        if ((Mp.get(p) & 3) != 1)
        {
            return false;
        }
        if (!Mp.sqrtM1ModVerified(root, p))
        {
            return false;
        }

        lllDim2.sumOfSquares(x, y, p, root);
        mp.mul(x2, x, x);
        mp.mul(y2, y, y);
        mp.add(x2, x2, y2);
        if (Mp.cmp(x, y) > 0)
        {
            mp.swap(x, y);
        }
        return Mp.cmp(x2, p) == 0;
    }
}
