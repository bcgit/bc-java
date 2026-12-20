/**
 * Experimental <a href="https://mike.isogeni.es/">MIKE</a> (Module Isogeny Key Exchange,
 * IACR ePrint 2026/2377). Each party publishes one key and can compute the same 32-byte
 * secret from its private key and the other party's authenticated public key.
 * <p>
 * Both parties must select the same {@link org.bouncycastle.pqc.crypto.mike.MIKEParameters}.
 * The raw little-endian encodings carry no parameter identifier. Public keys contain the
 * real and imaginary parts of the Montgomery coefficient, in that order. Private keys
 * contain the clamped scalar. Import rejects non-canonical encodings. To bound work
 * on untrusted input, the public basis search rejects a curve if no point is found
 * in the first 1024 trials.
 * </p>
 * <p>
 * Scalar ladders, field operations on secrets and isogeny chains use fixed schedules
 * and masked selection. Public basis sampling and validation are variable-time. Java
 * cannot guarantee constant-time machine code across JITs and platforms.
 * </p>
 * <p>
 * The starting bases and test vectors come from the MIKE team's Apache-2.0 reference
 * implementations, mike_rs (29052e0) and mike_py (e410fa14).
 * </p>
 */
package org.bouncycastle.pqc.crypto.mike;
