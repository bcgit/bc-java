/**
 * Lightweight implementation of SQIsign (Short Quaternion and Isogeny Signature), a digital signature scheme based on
 * isogenies between supersingular elliptic curves. Round 3 candidate of
 * <a href="https://csrc.nist.gov/projects/pqc-dig-sig/round-3-additional-signatures">
 * NIST&apos;s post-quantum additional signatures process</a>.
 *
 * <h2>References</h2>
 * <ul>
 *   <li>Specification: <a href="https://sqisign.org/spec/sqisign-20260901.pdf">SQIsign: Algorithm specifications and
 *       supporting documentation, Version 3.0</a> (2026-09-01), the round-3 submission.</li>
 *   <li>Reference implementation:
 *       <a href="https://github.com/SQIsign/the-sqisign/tree/nist-v3">SQIsign/the-sqisign</a>,
 *       tag {@code nist-v3} (commit {@code 6d017708db}), which this package follows step by step: given the same
 *       random input, it reproduces the key pairs and signatures of the reference implementation's NIST KAT vectors
 *       byte for byte. The C source paths cited in this package, such as {@code src/signature/ref/lvlx/sign.c}, are
 *       relative to that tag.</li>
 * </ul>
 * This is version 3 of SQIsign. It is not compatible with the SQIsign v2 of BC 1.85 to 1.87: the key and signature
 * sizes of every parameter set have changed, and a signature made under either version does not verify under the
 * other. The parameter sets use the round-3 OIDs, so a key or certificate carrying one of the v2 OIDs is not
 * recognised.
 *
 * <h2>Parameter sets</h2>
 * Three parameter sets, for NIST security levels I, III and V, identified by BC-arc OIDs declared in
 * {@link org.bouncycastle.asn1.bc.BCObjectIdentifiers}:
 * {@link org.bouncycastle.asn1.bc.BCObjectIdentifiers#sqisign_lvl1_r3 sqisign_lvl1_r3},
 * {@link org.bouncycastle.asn1.bc.BCObjectIdentifiers#sqisign_lvl3_r3 sqisign_lvl3_r3} and
 * {@link org.bouncycastle.asn1.bc.BCObjectIdentifiers#sqisign_lvl5_r3 sqisign_lvl5_r3}. The specification and the
 * reference implementation name them by their primes, p324_3, p500_27 and p664_17 (see {@link SQIsignParameters}).
 * A SQIsign signature is not a unique encoding of its key and message; see {@link SQIsignSigner}.
 *
 * <h2>Side-channel posture</h2>
 * This package runs in constant time where the reference implementation does, with one exception given below. By the
 * introduction to Chapter 7 of the specification, those parts are its finite-field, elliptic-curve, pairing and isogeny
 * arithmetic (the gf, ec and hd modules) and the lattice reductions of its quaternion module, while the rest of its
 * quaternion and integer arithmetic and its ideal-to-isogeny translation are not constant time. Here the field elements
 * are fixed-length limb arrays reduced without division, the scalars of the curve arithmetic and the integers of the
 * lattice reductions are fixed-width limb arrays sized by public bounds, and the selections, swaps and comparisons that
 * the reference implementation computes without branching are computed with masks. The rest works on
 * {@link java.math.BigInteger} values, whose arithmetic takes time that depends on their size, and branches on them,
 * where the reference implementation uses fixed-width integers, also not in constant time. The exception: converting
 * the scalars of the curve arithmetic and the integers of the lattice reductions between BigInteger values and limb
 * arrays, building the lattice of an ideal before its reduction and setting the bounds of the reduced basis after it,
 * which the reference implementation does in constant time, are done here on BigInteger values. Section 8.5 of the
 * specification adds that the ideal-to-isogeny translation, which key generation and signing both run on secret ideals,
 * has loops that can leak information about its input, and that the sampling of an element of odd or prime norm and of
 * the auxiliary ideal in signing can vary with the secret. So neither key generation nor signing is constant time as a
 * whole, in this package as in the reference implementation.
 * <p>
 * The private key takes part in every signature, so the timing of signing depends on it and can accumulate toward it
 * over many signatures. SQIsign signing should therefore not be exposed where an adversary can measure how long it
 * takes under the same key: for example a service that signs messages on request with an observable response time,
 * or a host shared with untrusted code that can observe cache or other micro-architectural timing. Verification
 * works on public values only.
 * <p>
 * Key generation and signing clear the 48-byte seed they draw from the random source, and the generator states
 * derived from it, before they return, and the key pair generator and the signer clear their working copies of the
 * encoded private key. The integers of the parts that are not constant time are {@link java.math.BigInteger} values,
 * which are immutable: they cannot be cleared, and stay in memory until it is reused.
 */
package org.bouncycastle.pqc.crypto.sqisign;
