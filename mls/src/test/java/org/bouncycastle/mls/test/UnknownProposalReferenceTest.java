package org.bouncycastle.mls.test;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HashMap;

import junit.framework.TestCase;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.mls.TreeKEM.LeafIndex;
import org.bouncycastle.mls.TreeKEM.LeafNode;
import org.bouncycastle.mls.TreeKEM.LifeTime;
import org.bouncycastle.mls.codec.Capabilities;
import org.bouncycastle.mls.codec.Credential;
import org.bouncycastle.mls.codec.Extension;
import org.bouncycastle.mls.codec.KeyPackage;
import org.bouncycastle.mls.codec.MLSInputStream;
import org.bouncycastle.mls.codec.MLSMessage;
import org.bouncycastle.mls.codec.MLSOutputStream;
import org.bouncycastle.mls.codec.Proposal;
import org.bouncycastle.mls.codec.ProtocolVersion;
import org.bouncycastle.mls.codec.Welcome;
import org.bouncycastle.mls.crypto.MlsCipherSuite;
import org.bouncycastle.mls.crypto.Secret;
import org.bouncycastle.mls.protocol.Group;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Strings;

/**
 * A Commit that refers to a proposal the receiver has not cached must be rejected with a
 * distinct error, leaving the receiver's state unchanged so the Commit can be retried once the
 * proposal has been handled (github #2596).
 */
public class UnknownProposalReferenceTest
    extends TestCase
{
    private static final String UNKNOWN = "Unknown proposal reference";

    private static class Client
    {
        final MlsCipherSuite suite;
        final byte[] signingPrivate;
        final AsymmetricCipherKeyPair init;
        final AsymmetricCipherKeyPair leaf;
        final KeyPackage keyPackage;

        Client(MlsCipherSuite suite, String identity)
            throws Exception
        {
            this.suite = suite;
            AsymmetricCipherKeyPair signing = suite.generateSignatureKeyPair();
            signingPrivate = suite.serializeSignaturePrivateKey(signing.getPrivate());
            byte[] signingPublic = suite.serializeSignaturePublicKey(signing.getPublic());
            init = suite.getHPKE().generatePrivateKey();
            leaf = suite.getHPKE().generatePrivateKey();
            long now = System.currentTimeMillis() / 1000;
            MLSOutputStream lifetime = new MLSOutputStream();
            lifetime.write(now - 60);
            lifetime.write(now + 3600);
            LeafNode node = new LeafNode(suite, suite.getHPKE().serializePublicKey(leaf.getPublic()),
                signingPublic, Credential.forBasic(Strings.toByteArray(identity)), new Capabilities(),
                (LifeTime)MLSInputStream.decode(lifetime.toByteArray(), LifeTime.class),
                new ArrayList<Extension>(), signingPrivate);
            keyPackage = new KeyPackage(suite, suite.getHPKE().serializePublicKey(init.getPublic()),
                node, new ArrayList<Extension>(), signingPrivate);
        }

        Group join(Welcome welcome)
            throws Exception
        {
            return new Group(suite.getHPKE().serializePrivateKey(init.getPrivate()), leaf, signingPrivate,
                keyPackage, welcome, null, new HashMap<Secret, byte[]>(), new HashMap<Group.EpochRef, byte[]>());
        }
    }

    private MlsCipherSuite suite;
    private Group a;
    private Group b;
    private Group c;

    protected void setUp()
        throws Exception
    {
        suite = MlsCipherSuite.getSuite(MlsCipherSuite.MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519);
        Client ca = new Client(suite, "A");
        Client cb = new Client(suite, "B");
        Client cc = new Client(suite, "C");
        Group initial = new Group(Strings.toByteArray("group"), suite, ca.leaf, ca.signingPrivate,
            ca.keyPackage.getLeafNode(), new ArrayList<Extension>());
        ArrayList<Proposal> adds = new ArrayList<Proposal>();
        adds.add(Proposal.add(cb.keyPackage));
        adds.add(Proposal.add(cc.keyPackage));
        Group.GroupWithMessage created = initial.commit(leafSecret(),
            new Group.CommitOptions(adds, true, false, null), new Group.MessageOptions(),
            new Group.CommitParameters(Group.NORMAL_COMMIT_PARAMS));
        a = created.group;
        b = cb.join(created.message.welcome);
        c = cc.join(created.message.welcome);
        assertEquals(1L, c.getEpoch());
    }

    private Secret leafSecret()
    {
        byte[] entropy = new byte[suite.getKDF().getHashLength()];
        new SecureRandom().nextBytes(entropy);
        return new Secret(entropy);
    }

    private static byte[] encode(MLSMessage message)
        throws Exception
    {
        return MLSOutputStream.encode(message);
    }

    private static Group.CommitOptions noExtraProposals(boolean forcePath)
    {
        return new Group.CommitOptions(new ArrayList<Proposal>(), true, forcePath, null);
    }

    private static void assertUnknownReference(Group member, byte[] commit)
        throws Exception
    {
        long epoch = member.getEpoch();
        try
        {
            member.handle(commit, null);
            fail("commit referencing an unknown proposal accepted");
        }
        catch (Exception e)
        {
            assertEquals(UNKNOWN, e.getMessage());
        }
        assertEquals(epoch, member.getEpoch());
    }

    private static void assertSameEpoch(Group expected, Group actual)
    {
        assertEquals(expected.getEpoch(), actual.getEpoch());
        assertTrue("epoch authenticators diverged",
            Arrays.areEqual(expected.getEpochAuthenticator(), actual.getEpochAuthenticator()));
    }

    /**
     * The scenario from the issue: a ReInit leaves the tree and key schedule alone, so a member
     * that missed it used to process the Commit as an ordinary one.
     */
    public void testMissingReInit()
        throws Exception
    {
        byte[] reinit = encode(b.reinit(Strings.toByteArray("group2"), ProtocolVersion.mls10, suite,
            new ArrayList<Extension>(), new Group.MessageOptions()));
        assertNull(a.handle(reinit, null));
        assertNull(b.handle(reinit, null));

        byte[] leaf = leafSecret().value();
        MLSMessage commitMessage = b.reinitCommit(leaf, noExtraProposals(true), new Group.MessageOptions()).getMessage();
        byte[] commit = encode(commitMessage);

        assertUnknownReference(c, commit);

        // once the proposal arrives the commit is recognised as a ReInit commit
        assertNull(c.handle(reinit, null));
        try
        {
            c.handle(commit, null);
            fail("ReInit commit processed as an ordinary commit");
        }
        catch (Exception e)
        {
            assertEquals("Invalid proposal list", e.getMessage());
        }
        assertNotNull(c.handleReinitCommit((MLSMessage)MLSInputStream.decode(commit, MLSMessage.class)));
        assertNotNull(a.handleReinitCommit((MLSMessage)MLSInputStream.decode(commit, MLSMessage.class)));
    }

    public void testMissingRemove()
        throws Exception
    {
        byte[] remove = encode(b.remove(new LeafIndex(0), new Group.MessageOptions()));
        assertNull(b.handle(remove, null));

        Group.GroupWithMessage committed = b.commit(leafSecret(), noExtraProposals(false),
            new Group.MessageOptions(), new Group.CommitParameters(Group.NORMAL_COMMIT_PARAMS));
        byte[] commit = encode(committed.message);

        assertUnknownReference(c, commit);

        assertNull(c.handle(remove, null));
        assertSameEpoch(committed.group, c.handle(commit, null));
    }

    /**
     * The sender of an Update does not cache its own proposal until it handles the echo.
     */
    public void testMissingOwnUpdate()
        throws Exception
    {
        Proposal updateProposal = a.updateProposal(suite.getHPKE().generatePrivateKey(), new Group.LeafNodeOptions());
        byte[] update = encode(a.update(updateProposal, new Group.MessageOptions()));
        assertNull(b.handle(update, null));
        assertNull(c.handle(update, null));

        Group.GroupWithMessage committed = b.commit(leafSecret(), noExtraProposals(false),
            new Group.MessageOptions(), new Group.CommitParameters(Group.NORMAL_COMMIT_PARAMS));
        byte[] commit = encode(committed.message);

        assertUnknownReference(a, commit);

        assertNull(a.handle(update, null));
        assertSameEpoch(committed.group, a.handle(commit, null));
        assertSameEpoch(committed.group, c.handle(commit, null));
    }
}
