package org.bouncycastle.mls.test;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;

import junit.framework.TestCase;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.mls.TreeKEM.LeafNode;
import org.bouncycastle.mls.TreeKEM.LifeTime;
import org.bouncycastle.mls.codec.Capabilities;
import org.bouncycastle.mls.codec.Credential;
import org.bouncycastle.mls.codec.Extension;
import org.bouncycastle.mls.codec.ExternalSender;
import org.bouncycastle.mls.codec.KeyPackage;
import org.bouncycastle.mls.codec.MLSInputStream;
import org.bouncycastle.mls.codec.MLSMessage;
import org.bouncycastle.mls.codec.MLSOutputStream;
import org.bouncycastle.mls.codec.Proposal;
import org.bouncycastle.mls.codec.ProtocolVersion;
import org.bouncycastle.mls.crypto.MlsCipherSuite;
import org.bouncycastle.mls.crypto.Secret;
import org.bouncycastle.mls.protocol.Group;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Strings;

/**
 * A client joining a reinitialized group must check that the group_id, version, cipher_suite and
 * GroupContext extensions of the new group match the ReInit proposal its old group committed
 * (RFC 9420 sec. 12.4.3.1).
 * <p>
 * Alice and Bob agree on a ReInit to "group2"; Alice then creates the new group with other
 * parameters. Her Welcome carries the right resumption PSK, so only the comparison with the
 * ReInit proposal can catch it.
 */
public class ReInitWelcomeTest
    extends TestCase
{
    private static final byte[] REINIT_GROUP_ID = Strings.toByteArray("group2");

    /**
     * A client with a fixed identity and signature key; each KeyPackage it issues has fresh
     * init and encryption keys, as a member issues for a new group.
     */
    private static class Client
    {
        final MlsCipherSuite suite;
        final String identity;
        final AsymmetricCipherKeyPair signing;
        final byte[] signingPrivate;

        AsymmetricCipherKeyPair init;
        AsymmetricCipherKeyPair leaf;
        KeyPackage keyPackage;

        Client(MlsCipherSuite suite, String identity)
            throws Exception
        {
            this.suite = suite;
            this.identity = identity;
            signing = suite.generateSignatureKeyPair();
            signingPrivate = suite.serializeSignaturePrivateKey(signing.getPrivate());
            freshKeyPackage();
        }

        KeyPackage freshKeyPackage()
            throws Exception
        {
            init = suite.getHPKE().generatePrivateKey();
            leaf = suite.getHPKE().generatePrivateKey();
            long now = System.currentTimeMillis() / 1000;
            MLSOutputStream lifetime = new MLSOutputStream();
            lifetime.write(now - 60);
            lifetime.write(now + 3600);
            LeafNode node = new LeafNode(suite, suite.getHPKE().serializePublicKey(leaf.getPublic()),
                suite.serializeSignaturePublicKey(signing.getPublic()), Credential.forBasic(Strings.toByteArray(identity)),
                new Capabilities(), (LifeTime)MLSInputStream.decode(lifetime.toByteArray(), LifeTime.class),
                new ArrayList<Extension>(), signingPrivate);
            keyPackage = new KeyPackage(suite, suite.getHPKE().serializePublicKey(init.getPublic()),
                node, new ArrayList<Extension>(), signingPrivate);
            return keyPackage;
        }
    }

    private MlsCipherSuite suite;
    private Client alice;
    private Client bob;
    private Group a;
    private Group b;

    // state after the ReInit Commit
    private Group.Tombstone aliceTombstone;
    private Group.Tombstone bobTombstone;
    private Group bobAfterCommit;

    protected void setUp()
        throws Exception
    {
        suite = MlsCipherSuite.getSuite(MlsCipherSuite.MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519);
        alice = new Client(suite, "Alice");
        bob = new Client(suite, "Bob");

        Group initial = new Group(Strings.toByteArray("group"), suite, alice.leaf, alice.signingPrivate,
            alice.keyPackage.getLeafNode(), new ArrayList<Extension>());
        ArrayList<Proposal> adds = new ArrayList<Proposal>();
        adds.add(Proposal.add(bob.keyPackage));
        Group.GroupWithMessage created = initial.commit(leafSecret(),
            new Group.CommitOptions(adds, true, false, null), new Group.MessageOptions(),
            new Group.CommitParameters(Group.NORMAL_COMMIT_PARAMS));
        a = created.group;
        b = new Group(suite.getHPKE().serializePrivateKey(bob.init.getPrivate()), bob.leaf, bob.signingPrivate,
            bob.keyPackage, created.message.welcome, null, new HashMap<Secret, byte[]>(),
            new HashMap<Group.EpochRef, byte[]>());
        assertTrue(Arrays.areEqual(a.getEpochAuthenticator(), b.getEpochAuthenticator()));

        byte[] proposal = MLSOutputStream.encode(a.reinit(REINIT_GROUP_ID, ProtocolVersion.mls10,
            suite, new ArrayList<Extension>(), new Group.MessageOptions()));
        assertNull(a.handle(proposal, null));
        assertNull(b.handle(proposal, null));
        Group.TombstoneWithMessage aliceCommit = a.reinitCommit(leafSecret().value(), inlineTree(),
            new Group.MessageOptions());
        aliceTombstone = aliceCommit;
        byte[] commit = MLSOutputStream.encode(aliceCommit.getMessage());
        bobTombstone = b.handleReinitCommit((MLSMessage)MLSInputStream.decode(commit, MLSMessage.class));
        // the old group's final epoch, from which a Tombstone with other ReInit parameters is made
        bobAfterCommit = b.handle(commit, null, new Group.CommitParameters(Group.REINIT_COMMIT_PARAMS));
        assertTrue(Arrays.areEqual(aliceTombstone.getEpochAuthenticator(), bobTombstone.getEpochAuthenticator()));
        assertTrue(Arrays.areEqual(aliceTombstone.getEpochAuthenticator(), bobAfterCommit.getEpochAuthenticator()));
    }

    private Secret leafSecret()
    {
        byte[] entropy = new byte[suite.getKDF().getHashLength()];
        new SecureRandom().nextBytes(entropy);
        return new Secret(entropy);
    }

    private static Group.CommitOptions inlineTree()
    {
        return new Group.CommitOptions(new ArrayList<Proposal>(), true, false, null);
    }

    /**
     * A Tombstone of the old group's final epoch carrying a ReInit with the given parameters, in
     * place of the one the group committed.
     */
    private Group.Tombstone tombstone(byte[] groupID, ProtocolVersion version, List<Extension> extensions)
    {
        return bobAfterCommit.new Tombstone(bobAfterCommit, new Proposal.ReInit(groupID, version, suite, extensions));
    }

    /**
     * Alice creates the new group from {@code creator}, Bob joins it from {@code joiner}.
     */
    private Group bobJoins(Group.Tombstone creator, Group.Tombstone joiner)
        throws Exception
    {
        alice.freshKeyPackage();
        List<KeyPackage> keyPackages = new ArrayList<KeyPackage>();
        keyPackages.add(bob.freshKeyPackage());
        MLSMessage welcome = creator.createWelcome(alice.leaf, alice.signingPrivate,
            alice.keyPackage.getLeafNode(), keyPackages, leafSecret().value(), inlineTree()).message;
        return joiner.handleWelcome(bob.init, bob.leaf, bob.signing, bob.keyPackage, welcome, null);
    }

    private void assertRejected(Group.Tombstone creator, Group.Tombstone joiner, String expected)
        throws Exception
    {
        try
        {
            bobJoins(creator, joiner);
            fail("mismatched reinit accepted");
        }
        catch (Exception e)
        {
            assertEquals(expected, e.getMessage());
        }
    }

    private List<Extension> externalSenders()
        throws Exception
    {
        AsymmetricCipherKeyPair server = suite.generateSignatureKeyPair();
        List<ExternalSender> senders = new ArrayList<ExternalSender>();
        senders.add(new ExternalSender(suite.serializeSignaturePublicKey(server.getPublic()),
            Credential.forBasic(Strings.toByteArray("Server"))));
        List<Extension> extensions = new ArrayList<Extension>();
        extensions.add(Extension.externalSender(senders));
        return extensions;
    }

    public void testMatchingReinitAccepted()
        throws Exception
    {
        Group group = bobJoins(aliceTombstone, bobTombstone);
        assertEquals(1L, group.getEpoch());
        assertTrue(Arrays.areEqual(REINIT_GROUP_ID, group.getGroupID()));
    }

    /**
     * A Tombstone rebuilt with the committed parameters creates a group Bob accepts, so the
     * rejections below are down to the changed parameter alone.
     */
    public void testRebuiltTombstoneAccepted()
        throws Exception
    {
        Group.Tombstone same = tombstone(REINIT_GROUP_ID, ProtocolVersion.mls10, new ArrayList<Extension>());
        assertEquals(1L, bobJoins(same, bobTombstone).getEpoch());

        List<Extension> extensions = externalSenders();
        assertEquals(1L, bobJoins(tombstone(REINIT_GROUP_ID, ProtocolVersion.mls10, extensions),
            tombstone(REINIT_GROUP_ID, ProtocolVersion.mls10, extensions)).getEpoch());
    }

    /**
     * Alice creates the new group with another group ID than the ReInit named.
     */
    public void testWrongGroupIDRejected()
        throws Exception
    {
        Group.Tombstone other = tombstone(Strings.toByteArray("group3"), ProtocolVersion.mls10, new ArrayList<Extension>());
        assertRejected(other, bobTombstone, "Attempt to reinit with the wrong group ID");
    }

    /**
     * Alice creates the new group with GroupContext extensions the ReInit did not name.
     */
    public void testWrongExtensionsRejected()
        throws Exception
    {
        Group.Tombstone other = tombstone(REINIT_GROUP_ID, ProtocolVersion.mls10, externalSenders());
        assertRejected(other, bobTombstone, "Attempt to reinit with the wrong extensions");
    }

    /**
     * Alice leaves out the GroupContext extensions the ReInit named.
     */
    public void testMissingExtensionsRejected()
        throws Exception
    {
        Group.Tombstone named = tombstone(REINIT_GROUP_ID, ProtocolVersion.mls10, externalSenders());
        assertRejected(aliceTombstone, named, "Attempt to reinit with the wrong extensions");
    }

    /**
     * The ReInit named a version other than the one the new group runs.
     */
    public void testWrongVersionRejected()
        throws Exception
    {
        Group.Tombstone named = tombstone(REINIT_GROUP_ID, ProtocolVersion.RESERVED, new ArrayList<Extension>());
        assertRejected(aliceTombstone, named, "Attempt to reinit with the wrong version");
    }
}
