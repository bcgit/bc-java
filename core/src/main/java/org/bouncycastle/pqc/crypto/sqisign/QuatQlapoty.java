package org.bouncycastle.pqc.crypto.sqisign;

/**
 * Qlapoty, the norm equation behind the ideal-to-isogeny translation: port of
 * {@code src/quaternion/ref/lvlx/qlapoty.c}.
 * <p>
 * For an ideal I it finds two equivalent ideals whose norms add up to 2^{@code QUAT_qlapoty_used_power_of_two},
 * through the shortest equivalent ideal of I and a two-step search in a rank-2 lattice: the first loop draws a
 * Gaussian integer from the "def" stream (or takes a fixed one when the bounds are tiny), the second walks the odd
 * lambda deterministically until a prime remainder admits a sum of two squares. Every bound truncation of the C code
 * is reproduced, since the second loop's search order depends on them.
 * </p>
 */
final class QuatQlapoty
{
    private final Mp mp;
    private final QuatArith arith;
    private final QuatIdeals ideals;
    private final LllDim2 lllDim2;
    /** {@code QUATALG_PINFTY.p}. */
    private final Ibz p;
    /** {@code QUAT_qlapoty_used_power_of_two}. */
    private final int usedPowerOfTwo;
    /** {@code QUAT_primality_num_iter}. */
    private final int primalityNumIter;

    QuatQlapoty(Mp mp, QuatArith arith, QuatIdeals ideals, LllDim2 lllDim2, Ibz p, int usedPowerOfTwo,
        int primalityNumIter)
    {
        this.mp = mp;
        this.arith = arith;
        this.ideals = ideals;
        this.lllDim2 = lllDim2;
        this.p = p;
        this.usedPowerOfTwo = usedPowerOfTwo;
        this.primalityNumIter = primalityNumIter;
    }

    private static Ibz[] low(QuatAlgElem q)
    {
        return new Ibz[]{ q.coord[0], q.coord[1] };
    }

    /** {@code quat_qlapoty_dim2_reduce_last_step}: size-reduce the second column against the first. */
    void dim2ReduceLastStep(Ibz[][] red, Ibz[][] ipt)
    {
        Ibz[][] mat = Ibz.mat(2, 2);
        Ibz n0 = new Ibz(), t = new Ibz(), tmp = new Ibz();
        arith.sumTwoSquares(n0, ipt[0][0], ipt[1][0]);
        mp.mul(tmp, ipt[0][0], ipt[0][1]);
        mp.mul(t, ipt[1][0], ipt[1][1]);
        mp.add(t, tmp, t);
        arith.roundedDiv(tmp, t, n0);
        mp.copy(mat[0][0], ipt[0][0]);
        mp.copy(mat[1][0], ipt[1][0]);
        mp.mul(mat[0][1], tmp, ipt[0][0]);
        mp.sub(mat[0][1], ipt[0][1], mat[0][1]);
        mp.mul(mat[1][1], tmp, ipt[1][0]);
        mp.sub(mat[1][1], ipt[1][1], mat[1][1]);
        arith.mat2x2Copy(red, mat);
    }

    /**
     * {@code quat_qlapoty_gen_to_dim2_lattice}: the rank-2 lattice (columns) of the canonical generator (x + yi + j)/2
     * modulo 4N, and the target vector when target is not null.
     */
    void genToDim2Lattice(Ibz[][] lat, Ibz[] target, QuatAlgElem gen, Ibz N)
    {
        Ibz[] uv = Ibz.vec(2), ab = Ibz.vec(2), kl = Ibz.vec(2);
        Ibz c = new Ibz(), gcd = new Ibz(), n4div = new Ibz(), n4 = new Ibz(), r = new Ibz();
        mp.copy(ab[0], gen.coord[0]);
        mp.copy(ab[1], gen.coord[1]);
        mp.mul2exp(n4, N, 2);

        mp.gcd(gcd, ab[0], n4);
        mp.div(n4div, r, n4, gcd);
        mp.div(c, r, ab[0], gcd);

        mp.invmod(c, c, n4div);
        mp.mul(c, c, ab[1]);
        mp.neg(c, c);
        mp.mod(c, c, n4div);

        mp.copy(lat[0][0], c);
        mp.copy(lat[1][0], gcd);
        mp.copy(lat[0][1], n4div);
        mp.copy(lat[1][1], Mp.CONST_ZERO);

        if (target != null)
        {
            mp.xgcd(gcd, uv[0], uv[1], ab[0], ab[1]);
            mp.xgcd(gcd, kl[0], kl[1], gcd, n4);
            mp.xgcd(gcd, uv[0], uv[1], ab[0], ab[1]);
            mp.mul(target[0], kl[0], uv[0]);
            mp.mul(target[1], kl[0], uv[1]);
            mp.mod(target[0], target[0], n4);
            mp.mod(target[1], target[1], n4);
        }
    }

    /** {@code quat_qlapoty_dim2_ct_reduce}: swap the columns, then the constant-time reduction. */
    private void dim2CtReduce(Ibz[][] li, Ibz N)
    {
        Ibz tmp = new Ibz();
        mp.copy(tmp, li[0][0]);
        mp.copy(li[0][0], li[0][1]);
        mp.copy(li[0][1], tmp);
        mp.copy(tmp, li[1][0]);
        mp.copy(li[1][0], li[1][1]);
        mp.copy(li[1][1], tmp);

        int detBits = N.bitlen + 2;
        lllDim2.shortBasis(li, li, detBits);
    }

    /** {@code quat_qlapoty_get_short_basis}: a basis of the lattice of alpha0 whose first column is st. */
    void getShortBasis(Ibz[][] basis, Ibz[] target, Ibz[] st, QuatAlgElem alpha0, Ibz N)
    {
        Ibz gcd = new Ibz(), n4 = new Ibz(), tmp = new Ibz(), r = new Ibz(), nMod = new Ibz(), c = new Ibz();
        Ibz[] omega = Ibz.vec(2);
        Ibz[][] xy = Ibz.mat(2, 2);

        mp.mul2exp(n4, N, 2);
        arith.vec2Copy(omega, st);
        genToDim2Lattice(basis, target, alpha0, N);
        mp.copy(c, basis[0][0]);
        mp.copy(gcd, basis[1][0]);
        mp.copy(nMod, basis[0][1]);
        // a1
        arith.vec2Copy(omega, st);
        mp.div(xy[0][0], r, omega[1], gcd);
        // a2
        mp.mul(xy[1][0], c, omega[1]);
        mp.mul(tmp, gcd, omega[0]);
        mp.sub(xy[1][0], tmp, xy[1][0]);
        mp.div(xy[1][0], r, xy[1][0], n4);
        // a3, a4
        mp.xgcd(r, xy[1][1], xy[0][1], xy[0][0], xy[1][0]);
        mp.neg(xy[0][1], xy[0][1]);
        arith.mat2x2Mul(basis, basis, xy);

        int nLen = N.bitlen;
        mp.setBound(basis[0][0], nLen + 10);
        mp.setBound(basis[0][1], nLen + 10);
        mp.setBound(basis[1][0], nLen + 10);
        mp.setBound(basis[1][1], nLen + 10);
        dim2ReduceLastStep(basis, basis);
    }

    /**
     * {@code quat_qlapoty_initialize_bounds}: the sampling bounds ab of the first loop, the short vector omega, and
     * fAndBigInterval = {f, big interval}, removing a power of 5 from omega (and gen) when the interval is small.
     * Returns false when the norm is too low.
     */
    boolean initializeBounds(Ibz[] ab, Ibz[] omega, QuatAlgElem gen, int[] fAndBigInterval, Ibz N, Ibz[][] li,
        Ibz twoe)
    {
        Ibz[] B = Ibz.vec(2);
        QuatAlgElem fivevec = new QuatAlgElem();
        Ibz l = new Ibz(), ba = new Ibz(), tmp = new Ibz(), gcd = new Ibz(), fivef = new Ibz(), r = new Ibz();
        Ibz cst = new Ibz(), cst2 = new Ibz();

        mp.copy(omega[0], li[0][0]);
        mp.copy(omega[1], li[1][0]);
        arith.sumTwoSquares(l, omega[0], omega[1]);
        // B2^2 = 5N/2, B1^2 = N/2
        mp.set(tmp, 5, 4);
        mp.mul(B[1], N, tmp);
        mp.div2exp(B[1], B[1], 1);
        mp.div2exp(B[0], N, 1);
        // Ba^2 = (2^(e+3) N - 16 N^2) / p
        mp.mul2exp(ba, twoe, 3);
        mp.mul2exp(tmp, N, 4);
        mp.sub(ba, ba, tmp);
        mp.mul(ba, ba, N);
        mp.div(ba, r, ba, p);
        // l <= 2 B[0] / Ba: fail
        mp.mul(r, l, ba);
        mp.mul2exp(tmp, B[0], 1);
        if (Mp.cmp(r, tmp) <= 0)
        {
            return false;
        }
        // a = B[0] / l rounded up
        mp.div(ab[0], r, B[0], l);
        if (!Mp.isZero(r))
        {
            mp.add(ab[0], ab[0], Mp.CONST_ONE);
        }
        // b = min(Ba / 2, B[1] / l)
        mp.div(ab[1], r, B[1], l);
        mp.div2exp(tmp, ba, 1);
        if (Mp.cmp(ab[1], tmp) > 0)
        {
            mp.copy(ab[1], tmp);
        }
        mp.sub(tmp, ab[1], ab[0]);
        mp.set(cst, Mp.bitsize(N), 32);
        mp.mul(cst, cst, cst);
        fAndBigInterval[1] = (Mp.cmp(tmp, cst) > 0) ? 1 : 0;
        if (fAndBigInterval[1] == 0)
        {
            mp.gcd(gcd, omega[0], omega[1]);
            fAndBigInterval[0] = 0;
            mp.set(tmp, 5, 4);
            mp.set(fivef, 1, 2);
            mp.mul(cst2, cst, cst);
            while (mp.divides(gcd, tmp) && Mp.cmp(fivef, cst2) < 0)
            {
                mp.div(gcd, r, gcd, tmp);
                mp.mul(fivef, fivef, tmp);
                fAndBigInterval[0] = fAndBigInterval[0] + 1;
            }
            if (fAndBigInterval[0] != 0)
            {
                mp.div(omega[0], r, omega[0], fivef);
                mp.div(omega[1], r, omega[1], fivef);
                mp.mul2exp(r, omega[0], 1);
                mp.sub(r, r, omega[1]);
                arith.elemSet(fivevec, 1, 2, 1, 0, 0);
                // tmp is still 5
                if (mp.divides(r, tmp))
                {
                    mp.neg(fivevec.coord[1], fivevec.coord[1]);
                }
                for (int i = 1; i < fAndBigInterval[0]; i++)
                {
                    arith.gaussianMul(low(fivevec), low(fivevec), low(fivevec));
                }
                arith.gaussianMul(omega, low(fivevec), omega);
                arith.mul(gen, fivevec, gen);
            }
            mp.mul(ab[0], fivef, ab[0]);
            mp.mul(ab[1], fivef, ab[1]);
            mp.sub(tmp, ab[1], ab[0]);
            fAndBigInterval[1] = (Mp.cmp(tmp, cst) > 0) ? 1 : 0;
        }
        else
        {
            fAndBigInterval[0] = 0;
        }
        return true;
    }

    /**
     * {@code quat_qlapoty_loop_one}: alpha0 = k gen for a Gaussian integer k with k^2 + l^2 in the bounds absq and the
     * right parity and coprimality, drawn from def (fixed when the bounds are tiny); short_solution = k omega.
     */
    void loopOne(QuatAlgElem alpha0, Ibz[] shortSolution, QuatAlgElem gen, Ibz N, Ibz[] absq, Ibz[] omega, int f,
        boolean bigInterval, SQIsignPrng.Domain def)
    {
        Ibz[] k = Ibz.vec(2), onebounds = Ibz.vec(2), twobounds = Ibz.vec(2), gamma = Ibz.vec(2);
        Ibz[] st = Ibz.vec(2);
        Ibz tmp = new Ibz(), r = new Ibz(), sum = new Ibz(), ksq = new Ibz(), ngamma = new Ibz();
        Ibz gcdomega = new Ibz();
        QuatAlgElem work = new QuatAlgElem();

        mp.gcd(gcdomega, omega[0], omega[1]);

        // sqrt(a^2 / 2), rounded up
        mp.div2exp(tmp, absq[0], 1);
        mp.sqrtFloor(onebounds[0], tmp);
        mp.mul(sum, onebounds[0], onebounds[0]);
        if (!(Mp.cmp(sum, tmp) == 0) && Mp.isEven(absq[0]))
        {
            mp.add(onebounds[0], onebounds[0], Mp.CONST_ONE);
        }
        mp.sqrtFloor(onebounds[1], absq[1]);

        boolean needRandomSampling = true;
        mp.set(tmp, 11, 5);
        if (Mp.cmp(onebounds[1], tmp) != 1)
        {
            mp.set(k[0], 4, 4);
            mp.set(k[1], 3, 4);
            needRandomSampling = false;
        }
        mp.set(tmp, 4, 4);
        if (Mp.cmp(onebounds[1], tmp) != 1)
        {
            mp.set(k[0], 2, 3);
            mp.set(k[1], 1, 3);
            needRandomSampling = false;
        }
        mp.set(tmp, 2, 3);
        if (Mp.cmp(onebounds[1], tmp) != 1)
        {
            mp.set(k[0], 1, 2);
            mp.set(k[1], 0, 2);
            needRandomSampling = false;
        }

        while (true)
        {
            if (needRandomSampling)
            {
                mp.randInterval(k[0], onebounds[0], onebounds[1], def);
                mp.mul(ksq, k[0], k[0]);
                if (Mp.cmp(absq[0], ksq) > 0)
                {
                    mp.sub(tmp, absq[0], ksq);
                    mp.sqrtFloor(twobounds[0], tmp);
                    mp.mul(sum, twobounds[0], twobounds[0]);
                    if (Mp.cmp(sum, tmp) < 0)
                    {
                        mp.add(twobounds[0], twobounds[0], Mp.CONST_ONE);
                    }
                }
                else
                {
                    mp.set(twobounds[0], 0, 0);
                }
                mp.sub(tmp, absq[1], ksq);
                mp.sqrtFloor(twobounds[1], tmp);

                if (Mp.cmp(twobounds[0], twobounds[1]) > 0)
                {
                    continue;
                }
                mp.randInterval(k[1], twobounds[0], twobounds[1], def);
            }
            if (Mp.isEven(k[0]) == Mp.isEven(k[1]))
            {
                checkProgress(needRandomSampling);
                continue;
            }
            mp.gcd(tmp, k[1], k[0]);
            if (!Mp.isOne(tmp))
            {
                checkProgress(needRandomSampling);
                continue;
            }
            mp.mul(tmp, k[1], k[1]);
            mp.mul(ksq, k[0], k[0]);
            mp.add(tmp, ksq, tmp);

            if (bigInterval)
            {
                mp.gcd(tmp, tmp, N);
            }
            else
            {
                mp.gcd(tmp, tmp, gcdomega);
            }
            if (!Mp.isOne(tmp))
            {
                checkProgress(needRandomSampling);
                continue;
            }
            if (Mp.isOdd(k[0]))
            {
                mp.swap(k[0], k[1]);
            }
            if ((f & 1) != 0)
            {
                mp.swap(k[0], k[1]);
                mp.neg(k[0], k[0]);
            }

            mp.neg(k[1], k[1]);
            arith.gaussianGcd(gamma, k, omega);
            mp.neg(k[1], k[1]);
            arith.sumTwoSquares(ngamma, gamma[0], gamma[1]);

            int sizeK = 2 * k[0].bitlen;
            if (sizeK < 2 * k[1].bitlen)
            {
                sizeK = 2 * k[1].bitlen;
            }

            while (!Mp.isOne(ngamma))
            {
                arith.gaussianMul(gamma, gamma, gamma);
                arith.gaussianMul(k, k, gamma);
                mp.div(k[0], r, k[0], ngamma);
                mp.div(k[1], r, k[1], ngamma);

                mp.setBound(k[0], sizeK);
                mp.setBound(k[1], sizeK);

                mp.neg(k[1], k[1]);
                arith.gaussianGcd(gamma, k, omega);
                mp.neg(k[1], k[1]);

                arith.sumTwoSquares(ngamma, gamma[0], gamma[1]);
            }
            arith.gaussianMul(gamma, gamma, gamma);
            arith.gaussianMul(k, k, gamma);

            mp.div(k[0], r, k[0], ngamma);
            mp.div(k[1], r, k[1], ngamma);

            int kBound = (N.bitlen + Mp.bitsize(p)) / 2;
            mp.setBound(k[0], kBound);
            mp.setBound(k[1], kBound);

            // alpha0
            arith.elemSet(work, 1, 0, 0, 0, 0);
            arith.vec2Copy(low(work), k);

            arith.mul(work, work, gen);
            mp.gcd(tmp, work.coord[0], work.coord[1]);
            mp.gcd(tmp, N, tmp);
            if (!Mp.isOne(tmp))
            {
                checkProgress(needRandomSampling);
                continue;
            }
            break;
        }
        arith.gaussianMul(st, k, omega);
        arith.elemCopy(alpha0, work);
        arith.vec2Copy(shortSolution, st);
    }

    /** With k fixed a retry would repeat the same computation, so stop there. */
    private static void checkProgress(boolean needRandomSampling)
    {
        if (!needRandomSampling)
        {
            throw new IllegalStateException("SQIsign qlapoty: no solution for the fixed small k");
        }
    }

    /**
     * {@code quat_qlapoty_loop_two}: the odd lambda, starting at 1, for which the remainder z = 2k - s^2 - t^2 of the
     * closest lattice vector (s, t) is a prime 1 mod 4 that is a sum of two squares sc^2 + tc^2.
     */
    boolean loopTwo(Ibz l, Ibz s, Ibz t, Ibz sc, Ibz tc, QuatAlgElem alpha0, Ibz r, Ibz[] st0, Ibz N, Ibz twoe,
        SQIsignPrng.Domain def)
    {
        boolean found = false;
        Ibz lambda = new Ibz(), lambdainv = new Ibz(), k = new Ibz(), tmp = new Ibz(), rtwo = new Ibz();
        Ibz twoemdN = new Ibz(), quadN = new Ibz(), sum = new Ibz(), z = new Ibz(), bound = new Ibz();
        Ibz rdet = new Ibz(), deltaN = new Ibz();
        Ibz[] target = Ibz.vec(2), target0 = Ibz.vec(2), targetl = Ibz.vec(2);
        Ibz[][] R = Ibz.mat(2, 2), rinv = Ibz.mat(2, 2);

        mp.set(deltaN, 1 + 2 * (Mp.isOdd(r) ? 0 : 1), 3);
        mp.mul(deltaN, deltaN, N);
        getShortBasis(R, target0, st0, alpha0, N);
        arith.mat2x2InvWithDetAsDenom(rinv, rdet, R);
        mp.neg(target0[0], target0[0]);
        mp.neg(target0[1], target0[1]);

        int nLen = N.bitlen;
        int e = twoe.bitlen;

        mp.setBound(target0[0], 2 * nLen + 10);
        mp.setBound(target0[1], 2 * nLen + 10);

        mp.set(lambda, 1, 2);
        mp.neg(lambda, lambda);
        mp.mul2exp(rtwo, r, 1);

        mp.sub(twoemdN, twoe, deltaN);
        mp.mul2exp(quadN, N, 2);
        mp.div(bound, z, twoe, r);
        mp.sqrtFloor(bound, bound);

        while (Mp.cmp(lambda, bound) <= 0)
        {
            mp.add(lambda, lambda, Mp.CONST_TWO);
            mp.setBound(lambda, 50);

            mp.gcd(tmp, lambda, quadN);
            if (!Mp.isOne(tmp))
            {
                continue;
            }
            // s, t
            mp.mul(tmp, rtwo, lambda);
            mp.mul(tmp, tmp, lambda);
            mp.sub(sum, twoemdN, tmp);
            mp.setBound(sum, e);

            mp.invmod(lambdainv, lambda, quadN);
            mp.mul(tmp, sum, lambdainv);
            mp.mod(tmp, tmp, quadN);
            mp.setBound(tmp, nLen + 10);
            mp.mul(targetl[0], target0[0], tmp);
            mp.mul(targetl[1], target0[1], tmp);
            mp.neg(targetl[0], targetl[0]);
            mp.neg(targetl[1], targetl[1]);
            mp.mod(targetl[0], targetl[0], quadN);
            mp.mod(targetl[1], targetl[1], quadN);

            arith.mat2x2Eval(target, rinv, targetl);
            arith.roundedDiv(target[0], target[0], rdet);
            arith.roundedDiv(target[1], target[1], rdet);
            arith.mat2x2Eval(target, R, target);
            mp.sub(target[0], targetl[0], target[0]);
            mp.sub(target[1], targetl[1], target[1]);

            mp.setBound(target[0], 2 * nLen + 10);
            mp.setBound(target[1], 2 * nLen + 10);

            // alternating parity
            if (Mp.isEven(target[0]) == Mp.isEven(target[1]))
            {
                continue;
            }
            // k = (2^e - 2 r lambda^2 - 2 (as + bt) lambda) / N
            mp.add(k, sum, deltaN);
            mp.mul(tmp, target[0], alpha0.coord[0]);
            mp.mul(sum, target[1], alpha0.coord[1]);
            mp.add(sum, tmp, sum);
            mp.mul(tmp, sum, lambda);
            mp.setBound(tmp, 2 * nLen + 20);
            mp.sub(k, k, tmp);
            mp.div(k, tmp, k, N);

            mp.setBound(k, e);

            // z
            mp.add(z, k, k);
            mp.mul(sum, target[0], target[0]);
            mp.mul(tmp, target[1], target[1]);
            mp.sub(z, z, tmp);
            mp.sub(z, z, sum);

            mp.setBound(z, 2 * nLen + 10);

            if (Mp.cmp(z, Mp.CONST_ZERO) < 0)
            {
                continue;
            }

            if (((Mp.get(z) & 3) == 1) && mp.probabPrime(z, primalityNumIter, def))
            {
                found = arith.cornacchiaPrime(sc, tc, z);
            }
            else
            {
                found = false;
            }
            if (found)
            {
                break;
            }
        }
        if (found)
        {
            mp.copy(s, target[0]);
            mp.copy(t, target[1]);
            mp.setBound(s, nLen + 10);
            mp.setBound(t, nLen + 10);
            mp.copy(l, lambda);
        }
        return found;
    }

    /**
     * {@code quat_qlapoty_normeq}: mu1, mu2 with norm(mu1) + norm(mu2) = 2^e N for the shortest equivalent of ideal
     * (N its norm, smallest the element it comes from), and theta = mu2 conj(mu1) / N.
     */
    boolean normeq(QuatAlgElem mu1, QuatAlgElem mu2, QuatAlgElem theta, QuatAlgElem smallest, QuatIdeal ideal,
        SQIsignPrng.Domain def)
    {
        Ibz s = new Ibz(), t = new Ibz(), r = new Ibz(), sc = new Ibz(), tc = new Ibz(), lambda = new Ibz();
        Ibz twoe = new Ibz();
        QuatAlgElem gen = new QuatAlgElem(), temp = new QuatAlgElem(), alpha0 = new QuatAlgElem();
        QuatIdeal small = new QuatIdeal();
        Ibz[] ab = Ibz.vec(2), omega = Ibz.vec(2), st0 = Ibz.vec(2);
        Ibz[][] li = Ibz.mat(2, 2);
        int[] fAndBigInterval = { 0, 0 };

        ideals.shortestEquivalent(null, smallest, small, ideal, def);
        mp.setBound(small.norm, Mp.bitsize(p) / 2 + 10);

        ideals.oddInertGen(gen, small);
        mp.setBound(gen.coord[0], small.norm.bitlen);
        mp.setBound(gen.coord[1], small.norm.bitlen);
        mp.setBound(gen.coord[2], 2);
        mp.setBound(gen.coord[3], 1);
        mp.setBound(gen.denom, 3);

        genToDim2Lattice(li, null, gen, small.norm);
        dim2CtReduce(li, small.norm);

        mp.mul2exp(twoe, Mp.CONST_ONE, usedPowerOfTwo);
        boolean found = initializeBounds(ab, omega, gen, fAndBigInterval, small.norm, li, twoe);
        if (!found)
        {
            return false;
        }

        loopOne(alpha0, st0, gen, small.norm, ab, omega, fAndBigInterval[0], fAndBigInterval[1] != 0, def);

        arith.norm(r, t, alpha0);
        mp.div(r, t, r, small.norm);

        found = loopTwo(lambda, s, t, sc, tc, alpha0, r, st0, small.norm, twoe, def);
        if (!found)
        {
            return false;
        }

        if (Mp.isEven(s) != Mp.isEven(sc))
        {
            mp.swap(sc, tc);
        }

        arith.elemSet(mu1, 2, 0, 0, 0, 0);
        arith.elemSet(mu2, 2, 0, 0, 0, 0);
        mp.add(mu1.coord[0], s, sc);
        mp.add(mu1.coord[1], t, tc);
        mp.sub(mu2.coord[0], s, sc);
        mp.sub(mu2.coord[1], t, tc);
        arith.elemScalarMul(temp, lambda, alpha0);
        arith.elemScalarMul(mu1, small.norm, mu1);
        arith.elemScalarMul(mu2, small.norm, mu2);
        arith.add(mu1, mu1, temp);
        arith.add(mu2, mu2, temp);

        arith.conj(temp, mu1);
        mp.mul(temp.denom, temp.denom, small.norm);
        arith.mul(theta, mu2, temp);
        return true;
    }

    /**
     * {@code quat_qlapoty}: beta1 in ideal with d1 = norm(beta1) / norm(ideal) and theta = conj(beta2 conj(beta1) /
     * norm(ideal)), norm(beta1) + norm(beta2) = norm(ideal) 2^e; false on failure (only for ideals with a very short
     * equivalent).
     */
    boolean qlapoty(QuatAlgElem beta1, Ibz d1, QuatAlgElem theta, QuatIdeal ideal, SQIsignPrng.Domain def)
    {
        QuatAlgElem mu1 = new QuatAlgElem(), mu2 = new QuatAlgElem(), small = new QuatAlgElem();
        Ibz d = new Ibz(), n = new Ibz();

        boolean found = normeq(mu1, mu2, theta, small, ideal, def);
        if (found)
        {
            arith.normalize(theta);
            arith.conj(theta, theta);

            arith.norm(n, d, small);
            mp.div(n, d, n, ideal.norm);
            mp.setBound(n, Mp.bitsize(p) / 2 + 1);

            arith.norm(d1, d, mu1);
            mp.div(d1, d, d1, n);
            mp.setBound(d1, usedPowerOfTwo + 2);

            arith.mul(beta1, mu1, small);
            mp.mul(beta1.denom, beta1.denom, n);

            arith.normalize(beta1);

            for (int i = 0; i < 4; i++)
            {
                mp.setBound(beta1.coord[i], (ideal.norm.bitlen + d1.bitlen) / 2 + 3);
            }
            mp.setBound(beta1.denom, 3);

            for (int i = 0; i < 4; i++)
            {
                mp.setBound(theta.coord[i], 2 * (beta1.coord[0].bitlen + 1));
            }
            mp.setBound(theta.denom, 4);
        }
        return found;
    }
}
