package org.bouncycastle.pqc.crypto.sqisign;

/**
 * {@code ec_curve_t}: the Montgomery curve y^2 = x^3 + (A/C) x^2 + x given projectively by (A : C), C != 0,
 * together with A24 = (A + 2C : 4C) once {@link #isA24ComputedAndNormalized} says it holds ((A + 2C) / 4C : 1).
 */
final class EcCurve
{
    final Fp2 A;
    final Fp2 C;
    final EcPoint A24;
    boolean isA24ComputedAndNormalized;

    /** {@code ec_curve_init}: (A : C) = (0 : 1), A24 = (1 : 0) and not computed, over the field {@code gf}. */
    EcCurve(Fp2Field gf)
    {
        this.A = new Fp2();
        this.C = new Fp2();
        gf.fp2SetOne(this.C);
        this.A24 = new EcPoint(gf);
        this.isA24ComputedAndNormalized = false;
    }

    /** A new curve with the values of {@code src}. */
    private EcCurve(EcCurve src)
    {
        this.A = new Fp2(src.A.re, src.A.im);
        this.C = new Fp2(src.C.re, src.C.im);
        this.A24 = EcPoint.copyOf(src.A24);
        this.isA24ComputedAndNormalized = src.isA24ComputedAndNormalized;
    }

    /** {@code ec_copy_curve}. */
    static void copy(EcCurve dst, EcCurve src)
    {
        Fp2.copy(dst.A, src.A);
        Fp2.copy(dst.C, src.C);
        dst.isA24ComputedAndNormalized = src.isA24ComputedAndNormalized;
        EcPoint.copy(dst.A24, src.A24);
    }

    /** A new curve with the values of {@code src}. */
    static EcCurve copyOf(EcCurve src)
    {
        return new EcCurve(src);
    }
}
