package org.bouncycastle.pqc.crypto.test;

import java.security.SecureRandom;

import junit.framework.TestCase;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.pqc.asn1.PQCObjectIdentifiers;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.util.PrivateKeyFactory;
import org.bouncycastle.crypto.util.PrivateKeyInfoFactory;
import org.bouncycastle.crypto.util.PublicKeyFactory;
import org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Properties;
import org.bouncycastle.util.Strings;
import org.bouncycastle.util.test.FixedSecureRandom;

/**
 * The XMSS / XMSS^MT implementation under org.bouncycastle.crypto is a copy of the deprecated
 * org.bouncycastle.pqc.crypto.xmss one, and this test is the guard against the copy drifting from the
 * original while both ship.
 * <p>
 * The two no longer generate the same key from the same seed. The promoted copy derives the WOTS+
 * private keys of a new key with PRFkeygen as SP 800-208 sec. 6.2 requires, and at n = 24 hashes
 * with the toByte(x, 4) prefix of SP 800-208 sec. 5.2 and 5.4; the deprecated copy goes on generating
 * keys as BC 1.85 to 1.86 did. That makes the deprecated copy a convenient source of the keys those
 * releases wrote, and what is pinned over the parameter-set matrix is the promoted copy's backward
 * compatibility with them - such a key read by the promoted key factory is recognised as legacy,
 * re-encodes byte for byte and signs exactly as the deprecated signer does - together with the
 * verification the two still share, which does not depend on how a key's one-time keys were derived:
 * each copy verifies what the other signed, except at n = 24, where the prefix differs and a legacy
 * signature verifies only under the legacy verification switch.
 * </p>
 */
public class XMSSPromotionCompatibilityTest
    extends TestCase
{
    private static final byte[] MESSAGE = Strings.toByteArray("the quick brown fox jumped over the lazy dog");

    /**
     * The same seed drives both implementations; see {@link #checkXMSS} for what has to hold of the
     * two keys that come out. The tree height is kept small: it does not change any encoding rule,
     * only how long the tree takes to build.
     */
    public void testXMSSKeysAndSignaturesMatchAcrossImplementations()
        throws Exception
    {
        for (int i = 0; i != 4; i++)
        {
            checkXMSS("h4/" + i, newXmssParams(4, i), oldXmssParams(4, i), seedFor(i));
        }

        // The matrix stops at the four RFC 8391 tree digests with their natural n. A tree height
        // outside the standard sets has no parameter-set OID, so its key is written in the legacy
        // PQCObjectIdentifiers.xmss form, whose XMSSKeyParams carries the height and the tree
        // digest OID but not n - neither implementation can express an SP 800-208 n that way, and
        // both have always failed on it. Those sets are all standard heights and are covered by
        // testStandardParameterSetEncodingMatches below, which exercises the RFC 9802 branch.
    }

    /**
     * A standard RFC 8391 parameter set, which is encoded in the RFC 9802 form (id-alg-xmss-hashsig
     * with the 4-octet parameter-set OID ahead of the raw key) rather than the legacy
     * XMSSKeyParams one - a different branch of both key factories.
     * <p>
     * It is also the only branch that carries the raw private key layout, the legacy one building
     * its ASN.1 structure out of the key's own fields instead, so this is where that layout is
     * compared byte for byte against the deprecated copy's, through a key of the deprecated copy's
     * re-encoded by the promoted one - and it therefore has to reach both families. The XMSS^MT
     * cases elsewhere in this class are non-standard heights and take the legacy branch, so before
     * XMSSMT-SHA2_20/2_256 was added here nothing in the tree compared an XMSS^MT raw encoding at
     * all: a build whose XMSS^MT index field was one byte wider than it should be passed every case
     * of this class. That set was left out as too slow, which its key is not - a height 10 tree per
     * side, the same shape as the XMSS cases above it - so what it skips is the signing and
     * cross-verification half of checkXMSSMT, whose first signature at this height costs as much
     * again as the key does and which the h=4/d=2 sets of
     * {@link #testXMSSMTKeysAndSignaturesMatchAcrossImplementations()} already cover.
     * </p>
     */
    public void testStandardParameterSetEncodingMatches()
        throws Exception
    {
        checkXMSS("XMSS-SHA2_10_256",
            new org.bouncycastle.crypto.params.XMSSParameters(10, new SHA256Digest()),
            new org.bouncycastle.pqc.crypto.xmss.XMSSParameters(10, new SHA256Digest()),
            seedFor(10));

        // XMSS_SHAKE256_10_192, an SP 800-208 set: SHAKE256 truncated to n = 24, named by
        // id-shake256-len rather than by one of the four RFC 8391 tree digests. The two copies
        // part here on purpose - see checkLegacyN24 - so what is compared is the promoted copy
        // carrying forward a key the deprecated one made.
        checkLegacyN24("XMSS-SHAKE256_10_192",
            new org.bouncycastle.crypto.params.XMSSParameters(10, NISTObjectIdentifiers.id_shake256_len, 24),
            new org.bouncycastle.pqc.crypto.xmss.XMSSParameters(10, NISTObjectIdentifiers.id_shake256_len, 24),
            seedFor(11));

        // XMSS_SHA2_10_192, the other SP 800-208 way of getting to n = 24, and the only set in
        // this class that reaches the truncating branch of KeyedHashFunctions.coreDigest - a
        // digest that is not an Xof and whose output is longer than n, so every F, H, H_msg and
        // PRF result is the first 24 bytes of a 32-byte digest. The other five sets here run at
        // their digest's natural n, and SHAKE256/192 is an Xof, which is squeezed to length
        // instead. Nothing pinned which 24 bytes those are: making that branch copy from offset 1
        // passed every case of this class, the 83 of crypto.signers.xmss.AllTests and the 54 of
        // the provider's XMSSTest and XMSSMTTest, because a round trip agrees with itself whichever
        // bytes it keeps. This case is what disagrees for the legacy prefix, and
        // crypto.signers.xmss.SP800208Tests, which writes the functions out from SP 800-208,
        // for the SP 800-208 one.
        checkLegacyN24("XMSS-SHA2_10_192",
            new org.bouncycastle.crypto.params.XMSSParameters(10, NISTObjectIdentifiers.id_sha256, 24),
            new org.bouncycastle.pqc.crypto.xmss.XMSSParameters(10, NISTObjectIdentifiers.id_sha256, 24),
            seedFor(12));

        // XMSSMT_SHA2_20/4_192, the same carrying forward for XMSS^MT, whose private key keeps its
        // record of the hashing in the state map rather than in a single BDS state. The 4-layer
        // set rather than 20/2: its trees are of height 5, so this one signs as well.
        checkLegacyN24MT("XMSSMT-SHA2_20/4_192",
            new org.bouncycastle.crypto.params.XMSSMTParameters(20, 4, NISTObjectIdentifiers.id_sha256, 24),
            new org.bouncycastle.pqc.crypto.xmss.XMSSMTParameters(20, 4, NISTObjectIdentifiers.id_sha256, 24),
            seedFor(14));

        // XMSSMT_SHA2_20/2_256, the smallest standard XMSS^MT set, and the only place the raw
        // private key encoding of an XMSS^MT key is compared between the two copies
        importLegacy("XMSSMT-SHA2_20/2_256",
            newXmssMtKey(new org.bouncycastle.crypto.params.XMSSMTParameters(20, 2, new SHA256Digest()),
                seedFor(13)),
            oldXmssMtKey(new org.bouncycastle.pqc.crypto.xmss.XMSSMTParameters(20, 2, new SHA256Digest()),
                seedFor(13)));
    }

    public void testXMSSMTKeysAndSignaturesMatchAcrossImplementations()
        throws Exception
    {
        for (int i = 0; i != 4; i++)
        {
            checkXMSSMT("h4d2/" + i, newXmssMtParams(4, 2, i), oldXmssMtParams(4, 2, i), seedFor(20 + i));
        }
    }

    /**
     * Every index a key can reach, not only its first.
     * <p>
     * The two implementations agreeing at index 0 says nothing about the idx_sig field of the
     * H_msg key - r || root || toByte(idx_sig, n) of RFC 8391 sec. 4.1.9 and 4.2.7 - because at
     * index 0 that field is all zeros whatever is done with it, and every other case above signs
     * exactly once. Where those bytes sit, and how many of them there are, shows only once the
     * index is non-zero, and a sign-then-verify round trip cannot show it either: both directions
     * of one implementation build the key the same way, so they agree with each other while
     * disagreeing with the other implementation. Comparing the two at every index is what pins it,
     * and it walks the BDS traversal state through every shape it takes on the way: a key of the
     * deprecated copy's, read by the promoted key factory, has to sign exactly as the deprecated
     * signer does at each of them, and a key the promoted copy generated has to have each of its
     * signatures verified by the deprecated verifier.
     * </p>
     */
    public void testSignaturesMatchAtEveryIndexOfAKey()
        throws Exception
    {
        AsymmetricCipherKeyPair oldKp = oldXmssKey(oldXmssParams(4, 0), seedFor(30));

        org.bouncycastle.crypto.signers.XMSSSigner newSigner = new org.bouncycastle.crypto.signers.XMSSSigner();
        newSigner.init(true, readByPromotedFactory(oldKp.getPrivate()));

        org.bouncycastle.pqc.crypto.xmss.XMSSSigner oldSigner = new org.bouncycastle.pqc.crypto.xmss.XMSSSigner();
        oldSigner.init(true, oldKp.getPrivate());

        for (int i = 0; i != 1 << 4; i++)
        {
            newSigner.update(MESSAGE, 0, MESSAGE.length);
            assertTrue("XMSS: signatures differ at index " + i,
                Arrays.areEqual(newSigner.generateSignature(), oldSigner.generateSignature(MESSAGE)));
        }

        AsymmetricCipherKeyPair newKp = newXmssKey(newXmssParams(4, 0), seedFor(30));
        newSigner.init(true, newKp.getPrivate());
        org.bouncycastle.pqc.crypto.xmss.XMSSSigner oldVerifier = new org.bouncycastle.pqc.crypto.xmss.XMSSSigner();
        oldVerifier.init(false, readByDeprecatedFactory(newKp.getPublic()));

        for (int i = 0; i != 1 << 4; i++)
        {
            newSigner.update(MESSAGE, 0, MESSAGE.length);
            assertTrue("XMSS: deprecated verifier rejected the signature at index " + i,
                oldVerifier.verifySignature(MESSAGE, newSigner.generateSignature()));
        }

        AsymmetricCipherKeyPair oldMtKp = oldXmssMtKey(oldXmssMtParams(4, 2, 0), seedFor(31));

        org.bouncycastle.crypto.signers.XMSSMTSigner newMtSigner = new org.bouncycastle.crypto.signers.XMSSMTSigner();
        newMtSigner.init(true, readByPromotedFactory(oldMtKp.getPrivate()));

        org.bouncycastle.pqc.crypto.xmss.XMSSMTSigner oldMtSigner = new org.bouncycastle.pqc.crypto.xmss.XMSSMTSigner();
        oldMtSigner.init(true, oldMtKp.getPrivate());

        for (int i = 0; i != 1 << 4; i++)
        {
            newMtSigner.update(MESSAGE, 0, MESSAGE.length);
            assertTrue("XMSS^MT: signatures differ at index " + i,
                Arrays.areEqual(newMtSigner.generateSignature(), oldMtSigner.generateSignature(MESSAGE)));
        }

        AsymmetricCipherKeyPair newMtKp = newXmssMtKey(newXmssMtParams(4, 2, 0), seedFor(31));
        newMtSigner.init(true, newMtKp.getPrivate());
        org.bouncycastle.pqc.crypto.xmss.XMSSMTSigner oldMtVerifier = new org.bouncycastle.pqc.crypto.xmss.XMSSMTSigner();
        oldMtVerifier.init(false, readByDeprecatedFactory(newMtKp.getPublic()));

        for (int i = 0; i != 1 << 4; i++)
        {
            newMtSigner.update(MESSAGE, 0, MESSAGE.length);
            assertTrue("XMSS^MT: deprecated verifier rejected the signature at index " + i,
                oldMtVerifier.verifySignature(MESSAGE, newMtSigner.generateSignature()));
        }
    }

    /**
     * A key with no traversal state stored with it - the legacy ASN.1 form for non-standard tree
     * heights may leave it out, and the key is then rebuilt from its seeds - has no record of how it
     * was generated, and a key of BC 1.85 to 1.86 still has to go on deriving its one-time keys the
     * way they did. A key of the deprecated copy's, taken some way into its life, encoded and
     * stripped of its state, must come back from the promoted factory as legacy and sign its next
     * message exactly as the deprecated signer does; a key the promoted copy generated must come
     * back as it was. The XMSS^MT keys are taken across a bottom subtree boundary.
     */
    public void testKeyRebuiltFromSeedsKeepsItsDerivation()
        throws Exception
    {
        AsymmetricCipherKeyPair oldKp = oldXmssKey(oldXmssParams(4, 0), seedFor(40));
        org.bouncycastle.crypto.params.AsymmetricKeyParameter oldPriv = oldKp.getPrivate();
        for (int i = 0; i != 3; i++)
        {
            org.bouncycastle.pqc.crypto.xmss.XMSSSigner signer = new org.bouncycastle.pqc.crypto.xmss.XMSSSigner();
            signer.init(true, oldPriv);
            signer.generateSignature(MESSAGE);
            oldPriv = signer.getUpdatedPrivateKey();
        }

        org.bouncycastle.crypto.params.AsymmetricKeyParameter rebuilt = PrivateKeyFactory.createKey(withoutState(
            org.bouncycastle.pqc.crypto.util.PrivateKeyInfoFactory.createPrivateKeyInfo(oldPriv), PQCObjectIdentifiers.xmss));
        assertTrue("XMSS: a legacy key rebuilt from its seeds was not read as legacy", hasLegacyKeyDerivation(rebuilt));

        org.bouncycastle.pqc.crypto.xmss.XMSSSigner oldSigner = new org.bouncycastle.pqc.crypto.xmss.XMSSSigner();
        oldSigner.init(true, oldPriv);
        org.bouncycastle.crypto.signers.XMSSSigner newSigner = new org.bouncycastle.crypto.signers.XMSSSigner();
        newSigner.init(true, rebuilt);
        newSigner.update(MESSAGE, 0, MESSAGE.length);
        assertTrue("XMSS: a legacy key rebuilt from its seeds signed differently",
            Arrays.areEqual(oldSigner.generateSignature(MESSAGE), newSigner.generateSignature()));

        AsymmetricCipherKeyPair newKp = newXmssKey(newXmssParams(4, 0), seedFor(40));
        org.bouncycastle.crypto.signers.XMSSSigner signer = new org.bouncycastle.crypto.signers.XMSSSigner();
        signer.init(true, newKp.getPrivate());
        for (int i = 0; i != 3; i++)
        {
            signer.update(MESSAGE, 0, MESSAGE.length);
            signer.generateSignature();
        }
        rebuilt = PrivateKeyFactory.createKey(withoutState(
            PrivateKeyInfoFactory.createPrivateKeyInfo(signer.getUpdatedPrivateKey()), PQCObjectIdentifiers.xmss));
        assertFalse("XMSS: a new key rebuilt from its seeds was read as legacy", hasLegacyKeyDerivation(rebuilt));
        newSigner.init(true, rebuilt);
        newSigner.update(MESSAGE, 0, MESSAGE.length);
        assertTrue("XMSS: a new key rebuilt from its seeds did not verify",
            verifyNew(newKp.getPublic(), newSigner.generateSignature()));

        AsymmetricCipherKeyPair oldMtKp = oldXmssMtKey(oldXmssMtParams(4, 2, 0), seedFor(41));
        oldPriv = oldMtKp.getPrivate();
        for (int i = 0; i != 5; i++)
        {
            org.bouncycastle.pqc.crypto.xmss.XMSSMTSigner mtSigner = new org.bouncycastle.pqc.crypto.xmss.XMSSMTSigner();
            mtSigner.init(true, oldPriv);
            mtSigner.generateSignature(MESSAGE);
            oldPriv = mtSigner.getUpdatedPrivateKey();
        }

        rebuilt = PrivateKeyFactory.createKey(withoutState(
            org.bouncycastle.pqc.crypto.util.PrivateKeyInfoFactory.createPrivateKeyInfo(oldPriv), PQCObjectIdentifiers.xmss_mt));
        assertTrue("XMSS^MT: a legacy key rebuilt from its seeds was not read as legacy", hasLegacyKeyDerivation(rebuilt));

        org.bouncycastle.pqc.crypto.xmss.XMSSMTSigner oldMtSigner = new org.bouncycastle.pqc.crypto.xmss.XMSSMTSigner();
        oldMtSigner.init(true, oldPriv);
        org.bouncycastle.crypto.signers.XMSSMTSigner newMtSigner = new org.bouncycastle.crypto.signers.XMSSMTSigner();
        newMtSigner.init(true, rebuilt);
        newMtSigner.update(MESSAGE, 0, MESSAGE.length);
        assertTrue("XMSS^MT: a legacy key rebuilt from its seeds signed differently",
            Arrays.areEqual(oldMtSigner.generateSignature(MESSAGE), newMtSigner.generateSignature()));

        AsymmetricCipherKeyPair newMtKp = newXmssMtKey(newXmssMtParams(4, 2, 0), seedFor(41));
        org.bouncycastle.crypto.signers.XMSSMTSigner mtSigner = new org.bouncycastle.crypto.signers.XMSSMTSigner();
        mtSigner.init(true, newMtKp.getPrivate());
        for (int i = 0; i != 5; i++)
        {
            mtSigner.update(MESSAGE, 0, MESSAGE.length);
            mtSigner.generateSignature();
        }
        rebuilt = PrivateKeyFactory.createKey(withoutState(
            PrivateKeyInfoFactory.createPrivateKeyInfo(mtSigner.getUpdatedPrivateKey()), PQCObjectIdentifiers.xmss_mt));
        assertFalse("XMSS^MT: a new key rebuilt from its seeds was read as legacy", hasLegacyKeyDerivation(rebuilt));
        newMtSigner.init(true, rebuilt);
        newMtSigner.update(MESSAGE, 0, MESSAGE.length);
        assertTrue("XMSS^MT: a new key rebuilt from its seeds did not verify",
            verifyNewMT(newMtKp.getPublic(), newMtSigner.generateSignature()));
    }

    /**
     * A PKCS#8 encoding in the legacy ASN.1 form with the traversal state left out: the version and
     * the key data, which is what the form requires.
     */
    private static byte[] withoutState(PrivateKeyInfo info, ASN1ObjectIdentifier legacyForm)
        throws Exception
    {
        assertEquals("not the legacy ASN.1 form", legacyForm, info.getPrivateKeyAlgorithm().getAlgorithm());

        ASN1Sequence seq = ASN1Sequence.getInstance(info.parsePrivateKey());

        return new PrivateKeyInfo(info.getPrivateKeyAlgorithm(),
            new DERSequence(new ASN1Encodable[]{ seq.getObjectAt(0), seq.getObjectAt(1) })).getEncoded();
    }

    /**
     * The promoted signers implement org.bouncycastle.crypto.Signer rather than the pqc
     * StateAwareMessageSigner, so a message streamed in through update() must sign and verify, and
     * the buffer must be consumed by each operation rather than carried into the next. That the
     * streamed signature is byte-identical to the deprecated signer's one-shot output is asserted
     * by checkXMSS / checkXMSSMT below.
     */
    public void testStreamingRoundTrip()
        throws Exception
    {
        org.bouncycastle.crypto.params.XMSSParameters params =
            new org.bouncycastle.crypto.params.XMSSParameters(4, new SHA256Digest());

        org.bouncycastle.crypto.generators.XMSSKeyPairGenerator gen =
            new org.bouncycastle.crypto.generators.XMSSKeyPairGenerator();
        gen.init(new org.bouncycastle.crypto.params.XMSSKeyGenerationParameters(params, fixedRandom(seedFor(7))));
        AsymmetricCipherKeyPair kp = gen.generateKeyPair();

        org.bouncycastle.crypto.signers.XMSSSigner signer = new org.bouncycastle.crypto.signers.XMSSSigner();
        signer.init(true, kp.getPrivate());
        signer.update(MESSAGE, 0, MESSAGE.length);
        byte[] streamed = signer.generateSignature();

        org.bouncycastle.crypto.signers.XMSSSigner verifier = new org.bouncycastle.crypto.signers.XMSSSigner();
        verifier.init(false, kp.getPublic());
        verifier.update(MESSAGE, 0, MESSAGE.length);
        assertTrue("streamed signature did not verify through the streaming path",
            verifier.verifySignature(streamed));

        // verifySignature() consumed the buffer, so feeding the same message again verifies the
        // message alone and not the message twice
        verifier.init(false, kp.getPublic());
        verifier.update(MESSAGE, 0, MESSAGE.length);
        assertTrue("second streamed verification failed", verifier.verifySignature(streamed));
    }

    /**
     * The JCA layer wraps the private key in a ParametersWithRandom whenever a SecureRandom is
     * supplied - XMSSSignatureSpi.engineInitSign(PrivateKey, SecureRandom) does - so all four
     * signers have to accept the wrapper. XMSS derives its randomizer from the key
     * (r = PRF(SK_PRF, toByte(idx, 32)), RFC 8391 sec. 4.1.9 / 4.2.7), so the supplied random has
     * nothing to drive: the signature must come out byte-identical to the one signed without the
     * wrapper, which is what says the random was discarded rather than mixed in. Each copy is
     * compared with itself, the two no longer generating the same key from one seed.
     */
    public void testParametersWithRandomAcceptedForSigning()
        throws Exception
    {
        // a random that would be impossible to miss had any of it reached the signature
        SecureRandom random = new FixedSecureRandom(
            new FixedSecureRandom.Source[]{ new FixedSecureRandom.Data(new byte[256]) });

        org.bouncycastle.crypto.params.XMSSParameters newParams = newXmssParams(4, 0);
        org.bouncycastle.crypto.params.XMSSMTParameters newMtParams = newXmssMtParams(4, 2, 0);
        org.bouncycastle.pqc.crypto.xmss.XMSSParameters oldParams = oldXmssParams(4, 0);
        org.bouncycastle.pqc.crypto.xmss.XMSSMTParameters oldMtParams = oldXmssMtParams(4, 2, 0);

        byte[] seed = seedFor(31);

        org.bouncycastle.crypto.signers.XMSSSigner newSigner = new org.bouncycastle.crypto.signers.XMSSSigner();
        newSigner.init(true, new ParametersWithRandom(newXmssKey(newParams, seed).getPrivate(), random));
        newSigner.update(MESSAGE, 0, MESSAGE.length);
        byte[] wrapped = newSigner.generateSignature();

        org.bouncycastle.crypto.signers.XMSSSigner plainSigner = new org.bouncycastle.crypto.signers.XMSSSigner();
        plainSigner.init(true, newXmssKey(newParams, seed).getPrivate());
        plainSigner.update(MESSAGE, 0, MESSAGE.length);
        assertTrue("XMSS: ParametersWithRandom changed the signature",
            Arrays.areEqual(wrapped, plainSigner.generateSignature()));

        org.bouncycastle.pqc.crypto.xmss.XMSSSigner oldSigner = new org.bouncycastle.pqc.crypto.xmss.XMSSSigner();
        oldSigner.init(true, new ParametersWithRandom(oldXmssKey(oldParams, seed).getPrivate(), random));
        org.bouncycastle.pqc.crypto.xmss.XMSSSigner oldPlainSigner = new org.bouncycastle.pqc.crypto.xmss.XMSSSigner();
        oldPlainSigner.init(true, oldXmssKey(oldParams, seed).getPrivate());
        assertTrue("XMSS: ParametersWithRandom changed the deprecated signer's signature",
            Arrays.areEqual(oldSigner.generateSignature(MESSAGE), oldPlainSigner.generateSignature(MESSAGE)));

        byte[] mtSeed = seedFor(32);

        org.bouncycastle.crypto.signers.XMSSMTSigner newMtSigner = new org.bouncycastle.crypto.signers.XMSSMTSigner();
        newMtSigner.init(true, new ParametersWithRandom(newXmssMtKey(newMtParams, mtSeed).getPrivate(), random));
        newMtSigner.update(MESSAGE, 0, MESSAGE.length);
        byte[] mtWrapped = newMtSigner.generateSignature();

        org.bouncycastle.crypto.signers.XMSSMTSigner plainMtSigner = new org.bouncycastle.crypto.signers.XMSSMTSigner();
        plainMtSigner.init(true, newXmssMtKey(newMtParams, mtSeed).getPrivate());
        plainMtSigner.update(MESSAGE, 0, MESSAGE.length);
        assertTrue("XMSS^MT: ParametersWithRandom changed the signature",
            Arrays.areEqual(mtWrapped, plainMtSigner.generateSignature()));

        org.bouncycastle.pqc.crypto.xmss.XMSSMTSigner oldMtSigner = new org.bouncycastle.pqc.crypto.xmss.XMSSMTSigner();
        oldMtSigner.init(true, new ParametersWithRandom(oldXmssMtKey(oldMtParams, mtSeed).getPrivate(), random));
        org.bouncycastle.pqc.crypto.xmss.XMSSMTSigner oldPlainMtSigner = new org.bouncycastle.pqc.crypto.xmss.XMSSMTSigner();
        oldPlainMtSigner.init(true, oldXmssMtKey(oldMtParams, mtSeed).getPrivate());
        assertTrue("XMSS^MT: ParametersWithRandom changed the deprecated signer's signature",
            Arrays.areEqual(oldMtSigner.generateSignature(MESSAGE), oldPlainMtSigner.generateSignature(MESSAGE)));
    }

    private static AsymmetricCipherKeyPair newXmssKey(org.bouncycastle.crypto.params.XMSSParameters params, byte[] seed)
    {
        org.bouncycastle.crypto.generators.XMSSKeyPairGenerator gen =
            new org.bouncycastle.crypto.generators.XMSSKeyPairGenerator();
        gen.init(new org.bouncycastle.crypto.params.XMSSKeyGenerationParameters(params, fixedRandom(seed)));
        return gen.generateKeyPair();
    }

    private static AsymmetricCipherKeyPair oldXmssKey(org.bouncycastle.pqc.crypto.xmss.XMSSParameters params, byte[] seed)
    {
        org.bouncycastle.pqc.crypto.xmss.XMSSKeyPairGenerator gen =
            new org.bouncycastle.pqc.crypto.xmss.XMSSKeyPairGenerator();
        gen.init(new org.bouncycastle.pqc.crypto.xmss.XMSSKeyGenerationParameters(params, fixedRandom(seed)));
        return gen.generateKeyPair();
    }

    private static AsymmetricCipherKeyPair newXmssMtKey(org.bouncycastle.crypto.params.XMSSMTParameters params, byte[] seed)
    {
        org.bouncycastle.crypto.generators.XMSSMTKeyPairGenerator gen =
            new org.bouncycastle.crypto.generators.XMSSMTKeyPairGenerator();
        gen.init(new org.bouncycastle.crypto.params.XMSSMTKeyGenerationParameters(params, fixedRandom(seed)));
        return gen.generateKeyPair();
    }

    private static AsymmetricCipherKeyPair oldXmssMtKey(org.bouncycastle.pqc.crypto.xmss.XMSSMTParameters params, byte[] seed)
    {
        org.bouncycastle.pqc.crypto.xmss.XMSSMTKeyPairGenerator gen =
            new org.bouncycastle.pqc.crypto.xmss.XMSSMTKeyPairGenerator();
        gen.init(new org.bouncycastle.pqc.crypto.xmss.XMSSMTKeyGenerationParameters(params, fixedRandom(seed)));
        return gen.generateKeyPair();
    }

    /**
     * One parameter set, both ways round. A key the deprecated copy generates is one of the kind BC
     * 1.85 to 1.86 generated, and the promoted copy has to carry it forward exactly: see
     * {@link #importLegacy}, and it then signs exactly as the deprecated signer does. A key the
     * promoted copy generates from the same seed is not that key, but verification does not depend
     * on how a key's one-time keys were derived, so each copy verifies what the other signed.
     */
    private void checkXMSS(String label,
                           org.bouncycastle.crypto.params.XMSSParameters newParams,
                           org.bouncycastle.pqc.crypto.xmss.XMSSParameters oldParams,
                           byte[] seed)
        throws Exception
    {
        AsymmetricCipherKeyPair newKp = newXmssKey(newParams, seed);
        AsymmetricCipherKeyPair oldKp = oldXmssKey(oldParams, seed);

        org.bouncycastle.crypto.params.AsymmetricKeyParameter imported = importLegacy(label, newKp, oldKp);

        org.bouncycastle.crypto.signers.XMSSSigner importedSigner = new org.bouncycastle.crypto.signers.XMSSSigner();
        importedSigner.init(true, imported);
        importedSigner.update(MESSAGE, 0, MESSAGE.length);
        byte[] importedSig = importedSigner.generateSignature();

        org.bouncycastle.pqc.crypto.xmss.XMSSSigner oldSigner = new org.bouncycastle.pqc.crypto.xmss.XMSSSigner();
        oldSigner.init(true, oldKp.getPrivate());
        byte[] oldSig = oldSigner.generateSignature(MESSAGE);

        assertTrue(label + ": the legacy key signed differently", Arrays.areEqual(importedSig, oldSig));

        org.bouncycastle.crypto.signers.XMSSSigner newSigner = new org.bouncycastle.crypto.signers.XMSSSigner();
        newSigner.init(true, newKp.getPrivate());
        newSigner.update(MESSAGE, 0, MESSAGE.length);
        byte[] newSig = newSigner.generateSignature();

        org.bouncycastle.crypto.signers.XMSSSigner newVerifier = new org.bouncycastle.crypto.signers.XMSSSigner();
        newVerifier.init(false, readByPromotedFactory(oldKp.getPublic()));
        newVerifier.update(MESSAGE, 0, MESSAGE.length);
        assertTrue(label + ": promoted verifier rejected the deprecated signature",
            newVerifier.verifySignature(oldSig));

        org.bouncycastle.pqc.crypto.xmss.XMSSSigner oldVerifier = new org.bouncycastle.pqc.crypto.xmss.XMSSSigner();
        oldVerifier.init(false, readByDeprecatedFactory(newKp.getPublic()));
        assertTrue(label + ": deprecated verifier rejected the promoted signature",
            oldVerifier.verifySignature(MESSAGE, newSig));
    }

    /**
     * The SP 800-208 n = 24 sets, where the two copies no longer agree by design. The deprecated
     * package still prefixes the keyed hash functions with toByte(x, 24), as BC 1.85 to 1.86 did;
     * the promoted one generates keys with the toByte(x, 4) SP 800-208 sec. 5.2 and 5.4 specify, so
     * the same seed now gives two different key pairs. What has to hold instead is the promoted copy's
     * backward compatibility, and the deprecated copy is a convenient source of keys hashed the old
     * way: one of its private keys, read by the promoted key factory, is recognised as legacy from its
     * encoding, re-encodes byte for byte as it was, and signs exactly as the deprecated signer does -
     * while its public key verifies those signatures only once the legacy verification switch is set,
     * since nothing in a public key says which way it was hashed.
     */
    private void checkLegacyN24(String label,
                                org.bouncycastle.crypto.params.XMSSParameters newParams,
                                org.bouncycastle.pqc.crypto.xmss.XMSSParameters oldParams,
                                byte[] seed)
        throws Exception
    {
        org.bouncycastle.crypto.generators.XMSSKeyPairGenerator newGen =
            new org.bouncycastle.crypto.generators.XMSSKeyPairGenerator();
        newGen.init(new org.bouncycastle.crypto.params.XMSSKeyGenerationParameters(newParams, fixedRandom(seed)));
        AsymmetricCipherKeyPair newKp = newGen.generateKeyPair();

        org.bouncycastle.pqc.crypto.xmss.XMSSKeyPairGenerator oldGen =
            new org.bouncycastle.pqc.crypto.xmss.XMSSKeyPairGenerator();
        oldGen.init(new org.bouncycastle.pqc.crypto.xmss.XMSSKeyGenerationParameters(oldParams, fixedRandom(seed)));
        AsymmetricCipherKeyPair oldKp = oldGen.generateKeyPair();

        byte[] newPub = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(newKp.getPublic()).getEncoded();
        byte[] oldPub = org.bouncycastle.pqc.crypto.util.SubjectPublicKeyInfoFactory
            .createSubjectPublicKeyInfo(oldKp.getPublic()).getEncoded();
        assertFalse(label + ": a new key was hashed the legacy way", Arrays.areEqual(newPub, oldPub));
        assertFalse(label + ": a new key has legacy parameters",
            ((org.bouncycastle.crypto.params.XMSSPrivateKeyParameters)newKp.getPrivate()).getParameters().hasLegacyHashPrefix());

        byte[] oldPriv = org.bouncycastle.pqc.crypto.util.PrivateKeyInfoFactory
            .createPrivateKeyInfo(oldKp.getPrivate()).getEncoded();
        org.bouncycastle.crypto.params.XMSSPrivateKeyParameters imported =
            (org.bouncycastle.crypto.params.XMSSPrivateKeyParameters)PrivateKeyFactory.createKey(oldPriv);
        assertTrue(label + ": the deprecated key was not read as legacy",
            imported.getParameters().hasLegacyHashPrefix());
        assertTrue(label + ": the legacy key did not re-encode as it was",
            Arrays.areEqual(oldPriv, PrivateKeyInfoFactory.createPrivateKeyInfo(imported).getEncoded()));

        org.bouncycastle.crypto.signers.XMSSSigner newSigner = new org.bouncycastle.crypto.signers.XMSSSigner();
        newSigner.init(true, imported);
        newSigner.update(MESSAGE, 0, MESSAGE.length);
        byte[] newSig = newSigner.generateSignature();

        org.bouncycastle.pqc.crypto.xmss.XMSSSigner oldSigner = new org.bouncycastle.pqc.crypto.xmss.XMSSSigner();
        oldSigner.init(true, oldKp.getPrivate());
        byte[] oldSig = oldSigner.generateSignature(MESSAGE);

        assertTrue(label + ": the legacy key signed differently", Arrays.areEqual(newSig, oldSig));

        org.bouncycastle.pqc.crypto.xmss.XMSSSigner oldVerifier = new org.bouncycastle.pqc.crypto.xmss.XMSSSigner();
        oldVerifier.init(false, oldKp.getPublic());
        assertTrue(label + ": deprecated verifier rejected the legacy key's signature",
            oldVerifier.verifySignature(MESSAGE, newSig));

        org.bouncycastle.crypto.params.AsymmetricKeyParameter importedPub = PublicKeyFactory.createKey(oldPub);
        assertFalse(label + ": a legacy signature verified by default", verifyNew(importedPub, newSig));

        Properties.setThreadOverride(Properties.XMSS_VERIFY_LEGACY_N24, true);
        try
        {
            assertTrue(label + ": a legacy signature did not verify with the legacy switch set",
                verifyNew(importedPub, newSig));
        }
        finally
        {
            Properties.removeThreadOverride(Properties.XMSS_VERIFY_LEGACY_N24);
        }
    }

    private static boolean verifyNew(org.bouncycastle.crypto.params.AsymmetricKeyParameter pub, byte[] sig)
    {
        org.bouncycastle.crypto.signers.XMSSSigner verifier = new org.bouncycastle.crypto.signers.XMSSSigner();
        verifier.init(false, pub);
        verifier.update(MESSAGE, 0, MESSAGE.length);
        return verifier.verifySignature(sig);
    }

    /**
     * The XMSS^MT form of {@link #checkLegacyN24}: the same has to hold of a key the deprecated
     * XMSS^MT generator made.
     */
    private void checkLegacyN24MT(String label,
                                  org.bouncycastle.crypto.params.XMSSMTParameters newParams,
                                  org.bouncycastle.pqc.crypto.xmss.XMSSMTParameters oldParams,
                                  byte[] seed)
        throws Exception
    {
        org.bouncycastle.crypto.generators.XMSSMTKeyPairGenerator newGen =
            new org.bouncycastle.crypto.generators.XMSSMTKeyPairGenerator();
        newGen.init(new org.bouncycastle.crypto.params.XMSSMTKeyGenerationParameters(newParams, fixedRandom(seed)));
        AsymmetricCipherKeyPair newKp = newGen.generateKeyPair();

        org.bouncycastle.pqc.crypto.xmss.XMSSMTKeyPairGenerator oldGen =
            new org.bouncycastle.pqc.crypto.xmss.XMSSMTKeyPairGenerator();
        oldGen.init(new org.bouncycastle.pqc.crypto.xmss.XMSSMTKeyGenerationParameters(oldParams, fixedRandom(seed)));
        AsymmetricCipherKeyPair oldKp = oldGen.generateKeyPair();

        byte[] newPub = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(newKp.getPublic()).getEncoded();
        byte[] oldPub = org.bouncycastle.pqc.crypto.util.SubjectPublicKeyInfoFactory
            .createSubjectPublicKeyInfo(oldKp.getPublic()).getEncoded();
        assertFalse(label + ": a new key was hashed the legacy way", Arrays.areEqual(newPub, oldPub));
        assertFalse(label + ": a new key has legacy parameters",
            ((org.bouncycastle.crypto.params.XMSSMTPrivateKeyParameters)newKp.getPrivate()).getParameters().hasLegacyHashPrefix());

        byte[] oldPriv = org.bouncycastle.pqc.crypto.util.PrivateKeyInfoFactory
            .createPrivateKeyInfo(oldKp.getPrivate()).getEncoded();
        org.bouncycastle.crypto.params.XMSSMTPrivateKeyParameters imported =
            (org.bouncycastle.crypto.params.XMSSMTPrivateKeyParameters)PrivateKeyFactory.createKey(oldPriv);
        assertTrue(label + ": the deprecated key was not read as legacy",
            imported.getParameters().hasLegacyHashPrefix());
        assertTrue(label + ": the legacy key did not re-encode as it was",
            Arrays.areEqual(oldPriv, PrivateKeyInfoFactory.createPrivateKeyInfo(imported).getEncoded()));

        org.bouncycastle.crypto.signers.XMSSMTSigner newSigner = new org.bouncycastle.crypto.signers.XMSSMTSigner();
        newSigner.init(true, imported);
        newSigner.update(MESSAGE, 0, MESSAGE.length);
        byte[] newSig = newSigner.generateSignature();

        org.bouncycastle.pqc.crypto.xmss.XMSSMTSigner oldSigner = new org.bouncycastle.pqc.crypto.xmss.XMSSMTSigner();
        oldSigner.init(true, oldKp.getPrivate());
        byte[] oldSig = oldSigner.generateSignature(MESSAGE);

        assertTrue(label + ": the legacy key signed differently", Arrays.areEqual(newSig, oldSig));

        org.bouncycastle.pqc.crypto.xmss.XMSSMTSigner oldVerifier = new org.bouncycastle.pqc.crypto.xmss.XMSSMTSigner();
        oldVerifier.init(false, oldKp.getPublic());
        assertTrue(label + ": deprecated verifier rejected the legacy key's signature",
            oldVerifier.verifySignature(MESSAGE, newSig));

        org.bouncycastle.crypto.params.AsymmetricKeyParameter importedPub = PublicKeyFactory.createKey(oldPub);
        assertFalse(label + ": a legacy signature verified by default", verifyNewMT(importedPub, newSig));

        Properties.setThreadOverride(Properties.XMSS_VERIFY_LEGACY_N24, true);
        try
        {
            assertTrue(label + ": a legacy signature did not verify with the legacy switch set",
                verifyNewMT(importedPub, newSig));
        }
        finally
        {
            Properties.removeThreadOverride(Properties.XMSS_VERIFY_LEGACY_N24);
        }
    }

    private static boolean verifyNewMT(org.bouncycastle.crypto.params.AsymmetricKeyParameter pub, byte[] sig)
    {
        org.bouncycastle.crypto.signers.XMSSMTSigner verifier = new org.bouncycastle.crypto.signers.XMSSMTSigner();
        verifier.init(false, pub);
        verifier.update(MESSAGE, 0, MESSAGE.length);
        return verifier.verifySignature(sig);
    }

    /**
     * The XMSS^MT form of {@link #checkXMSS}.
     */
    private void checkXMSSMT(String label,
                             org.bouncycastle.crypto.params.XMSSMTParameters newParams,
                             org.bouncycastle.pqc.crypto.xmss.XMSSMTParameters oldParams,
                             byte[] seed)
        throws Exception
    {
        AsymmetricCipherKeyPair newKp = newXmssMtKey(newParams, seed);
        AsymmetricCipherKeyPair oldKp = oldXmssMtKey(oldParams, seed);

        org.bouncycastle.crypto.params.AsymmetricKeyParameter imported = importLegacy(label, newKp, oldKp);

        org.bouncycastle.crypto.signers.XMSSMTSigner importedSigner = new org.bouncycastle.crypto.signers.XMSSMTSigner();
        importedSigner.init(true, imported);
        importedSigner.update(MESSAGE, 0, MESSAGE.length);
        byte[] importedSig = importedSigner.generateSignature();

        org.bouncycastle.pqc.crypto.xmss.XMSSMTSigner oldSigner = new org.bouncycastle.pqc.crypto.xmss.XMSSMTSigner();
        oldSigner.init(true, oldKp.getPrivate());
        byte[] oldSig = oldSigner.generateSignature(MESSAGE);

        assertTrue(label + ": the legacy key signed differently", Arrays.areEqual(importedSig, oldSig));

        org.bouncycastle.crypto.signers.XMSSMTSigner newSigner = new org.bouncycastle.crypto.signers.XMSSMTSigner();
        newSigner.init(true, newKp.getPrivate());
        newSigner.update(MESSAGE, 0, MESSAGE.length);
        byte[] newSig = newSigner.generateSignature();

        org.bouncycastle.crypto.signers.XMSSMTSigner newVerifier = new org.bouncycastle.crypto.signers.XMSSMTSigner();
        newVerifier.init(false, readByPromotedFactory(oldKp.getPublic()));
        newVerifier.update(MESSAGE, 0, MESSAGE.length);
        assertTrue(label + ": promoted verifier rejected the deprecated signature",
            newVerifier.verifySignature(oldSig));

        org.bouncycastle.pqc.crypto.xmss.XMSSMTSigner oldVerifier = new org.bouncycastle.pqc.crypto.xmss.XMSSMTSigner();
        oldVerifier.init(false, readByDeprecatedFactory(newKp.getPublic()));
        assertTrue(label + ": deprecated verifier rejected the promoted signature",
            oldVerifier.verifySignature(MESSAGE, newSig));
    }

    /**
     * What has to hold of the encodings of a pair of keys the two copies generated from one seed,
     * answering with the deprecated copy's private key as the promoted key factory reads it.
     * <p>
     * The promoted copy's key is not legacy and is not the deprecated copy's key. The deprecated
     * copy's key, read by the promoted factory, is recognised as legacy and re-encodes byte for byte
     * as it was, public half and private, so the encoding rules are still one between the copies.
     * The promoted copy's public key reads in the deprecated factory, but its private key does not:
     * its traversal state records that it was generated the SP 800-208 way, in a version the
     * deprecated copy does not know, and refusing it is what keeps that copy from signing with
     * one-time keys the key's tree was not built from.
     * </p>
     */
    private org.bouncycastle.crypto.params.AsymmetricKeyParameter importLegacy(String label,
        AsymmetricCipherKeyPair newKp, AsymmetricCipherKeyPair oldKp)
        throws Exception
    {
        byte[] newPub = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(newKp.getPublic()).getEncoded();
        byte[] oldPub = org.bouncycastle.pqc.crypto.util.SubjectPublicKeyInfoFactory
            .createSubjectPublicKeyInfo(oldKp.getPublic()).getEncoded();
        assertFalse(label + ": a new key was generated the legacy way", Arrays.areEqual(newPub, oldPub));
        assertFalse(label + ": a new key has legacy parameters", hasLegacyKeyDerivation(newKp.getPrivate()));

        assertTrue(label + ": the deprecated public key did not re-encode as it was", Arrays.areEqual(oldPub,
            SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(PublicKeyFactory.createKey(oldPub)).getEncoded()));
        assertNotNull(label + ": deprecated factory rejected the promoted public key",
            org.bouncycastle.pqc.crypto.util.PublicKeyFactory.createKey(newPub));

        byte[] oldPriv = org.bouncycastle.pqc.crypto.util.PrivateKeyInfoFactory
            .createPrivateKeyInfo(oldKp.getPrivate()).getEncoded();
        org.bouncycastle.crypto.params.AsymmetricKeyParameter imported = PrivateKeyFactory.createKey(oldPriv);
        assertTrue(label + ": the deprecated key was not read as legacy", hasLegacyKeyDerivation(imported));
        assertTrue(label + ": the legacy key did not re-encode as it was",
            Arrays.areEqual(oldPriv, PrivateKeyInfoFactory.createPrivateKeyInfo(imported).getEncoded()));

        byte[] newPriv = PrivateKeyInfoFactory.createPrivateKeyInfo(newKp.getPrivate()).getEncoded();
        try
        {
            org.bouncycastle.pqc.crypto.util.PrivateKeyFactory.createKey(newPriv);
            fail(label + ": the deprecated factory read a key generated the SP 800-208 way");
        }
        catch (Exception e)
        {
            assertTrue(label + ": refused for another reason: " + e, causedBy(e, "unsupported BDS state version"));
        }

        return imported;
    }

    private static boolean hasLegacyKeyDerivation(org.bouncycastle.crypto.params.AsymmetricKeyParameter key)
    {
        if (key instanceof org.bouncycastle.crypto.params.XMSSPrivateKeyParameters)
        {
            return ((org.bouncycastle.crypto.params.XMSSPrivateKeyParameters)key).getParameters().hasLegacyKeyDerivation();
        }
        return ((org.bouncycastle.crypto.params.XMSSMTPrivateKeyParameters)key).getParameters().hasLegacyKeyDerivation();
    }

    private static boolean causedBy(Throwable e, String message)
    {
        for (Throwable t = e; t != null; t = t.getCause())
        {
            if (t.getMessage() != null && t.getMessage().indexOf(message) >= 0)
            {
                return true;
            }
        }
        return false;
    }

    /**
     * A key of the deprecated copy's as the promoted key factory reads it.
     */
    private static org.bouncycastle.crypto.params.AsymmetricKeyParameter readByPromotedFactory(
        org.bouncycastle.crypto.params.AsymmetricKeyParameter oldKey)
        throws Exception
    {
        if (oldKey.isPrivate())
        {
            return PrivateKeyFactory.createKey(
                org.bouncycastle.pqc.crypto.util.PrivateKeyInfoFactory.createPrivateKeyInfo(oldKey));
        }
        return PublicKeyFactory.createKey(
            org.bouncycastle.pqc.crypto.util.SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(oldKey));
    }

    /**
     * A public key of the promoted copy's as the deprecated key factory reads it.
     */
    private static org.bouncycastle.crypto.params.AsymmetricKeyParameter readByDeprecatedFactory(
        org.bouncycastle.crypto.params.AsymmetricKeyParameter newKey)
        throws Exception
    {
        return org.bouncycastle.pqc.crypto.util.PublicKeyFactory.createKey(
            SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(newKey));
    }

    private static org.bouncycastle.crypto.params.XMSSParameters newXmssParams(int height, int digest)
    {
        return new org.bouncycastle.crypto.params.XMSSParameters(height, digest(digest));
    }

    private static org.bouncycastle.pqc.crypto.xmss.XMSSParameters oldXmssParams(int height, int digest)
    {
        return new org.bouncycastle.pqc.crypto.xmss.XMSSParameters(height, digest(digest));
    }

    private static org.bouncycastle.crypto.params.XMSSMTParameters newXmssMtParams(int height, int layers, int digest)
    {
        return new org.bouncycastle.crypto.params.XMSSMTParameters(height, layers, digest(digest));
    }

    private static org.bouncycastle.pqc.crypto.xmss.XMSSMTParameters oldXmssMtParams(int height, int layers, int digest)
    {
        return new org.bouncycastle.pqc.crypto.xmss.XMSSMTParameters(height, layers, digest(digest));
    }

    private static Digest digest(int n)
    {
        switch (n)
        {
        case 0:
            return new SHA256Digest();
        case 1:
            return new SHAKEDigest(128);
        case 2:
            return new SHA512Digest();
        default:
            return new SHAKEDigest(256);
        }
    }

    private static byte[] seedFor(int n)
    {
        byte[] seed = new byte[64];
        for (int i = 0; i != seed.length; i++)
        {
            seed[i] = (byte)(n * 31 + i);
        }
        return seed;
    }

    private static SecureRandom fixedRandom(byte[] seed)
    {
        // key generation reads three tree-digest-sized blocks (3 * 64 at the largest parameter set)
        byte[] material = new byte[6 * seed.length];
        for (int i = 0; i != 6; i++)
        {
            System.arraycopy(seed, 0, material, i * seed.length, seed.length);
        }

        return new FixedSecureRandom(new FixedSecureRandom.Source[]{ new FixedSecureRandom.Data(material) });
    }
}
