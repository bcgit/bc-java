package org.bouncycastle.mls.test;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HashMap;

import junit.framework.TestCase;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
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
import org.bouncycastle.mls.codec.Welcome;
import org.bouncycastle.mls.crypto.MlsCipherSuite;
import org.bouncycastle.mls.crypto.Secret;
import org.bouncycastle.mls.protocol.Group;
import org.bouncycastle.mls.protocol.MemberRemovedException;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Strings;

/**
 * RFC 9420 makes a Remove invalid only when it names a blank leaf (sec. 12.1.3), and a Commit
 * invalid only when it removes the committer (sec. 12.2). The member being removed must
 * therefore accept the Remove proposal and the Commit, rather than reject them as malformed
 * (github #2597).
 */
public class RemovedMemberTest
    extends TestCase
{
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
        assertEquals(2, c.getIndex().value());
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

    private static void assertSameEpoch(Group expected, Group actual)
    {
        assertEquals(expected.getEpoch(), actual.getEpoch());
        assertTrue("epoch authenticators diverged",
            Arrays.areEqual(expected.getEpochAuthenticator(), actual.getEpochAuthenticator()));
    }

    private static void assertRemoved(Group member, byte[] commit, Group committer)
        throws Exception
    {
        long epoch = member.getEpoch();
        try
        {
            member.handle(commit, null);
            fail("removed member moved to the next epoch");
        }
        catch (MemberRemovedException e)
        {
            assertEquals(epoch + 1, e.getEpoch());
            assertEquals(committer.getIndex(), e.getRemovedBy());
        }
        assertEquals(epoch, member.getEpoch());
    }

    /**
     * A commits Remove(C) by value: B moves on, C learns it was removed.
     */
    public void testCommitRemovesReceiverByValue()
        throws Exception
    {
        ArrayList<Proposal> removes = new ArrayList<Proposal>();
        removes.add(Proposal.remove(c.getIndex()));
        Group.GroupWithMessage committed = a.commit(leafSecret(),
            new Group.CommitOptions(removes, true, false, null), new Group.MessageOptions(),
            new Group.CommitParameters(Group.NORMAL_COMMIT_PARAMS));
        byte[] commit = encode(committed.message);

        assertSameEpoch(committed.group, b.handle(commit, null));
        assertRemoved(c, commit, a);
    }

    /**
     * B proposes Remove(C): C caches it like everyone else, and the Commit by reference that
     * follows tells C it was removed.
     */
    public void testRemoveProposalNamingReceiver()
        throws Exception
    {
        byte[] remove = encode(b.remove(c.getIndex(), new Group.MessageOptions()));
        assertNull(a.handle(remove, null));
        assertNull(b.handle(remove, null));
        assertNull(c.handle(remove, null));

        Group.GroupWithMessage committed = a.commit(leafSecret(),
            new Group.CommitOptions(new ArrayList<Proposal>(), true, false, null), new Group.MessageOptions(),
            new Group.CommitParameters(Group.NORMAL_COMMIT_PARAMS));
        byte[] commit = encode(committed.message);

        assertSameEpoch(committed.group, b.handle(commit, null));
        assertRemoved(c, commit, a);
    }

    /**
     * A member that has cached a Remove naming itself leaves it out of its own Commit, since a
     * Commit removing the committer is invalid (sec. 12.2); another member commits it instead.
     */
    public void testCommitterOmitsRemoveOfItself()
        throws Exception
    {
        byte[] remove = encode(b.remove(a.getIndex(), new Group.MessageOptions()));
        assertNull(a.handle(remove, null));
        assertNull(b.handle(remove, null));
        assertNull(c.handle(remove, null));

        Group.GroupWithMessage own = a.commit(leafSecret(),
            new Group.CommitOptions(new ArrayList<Proposal>(), true, false, null), new Group.MessageOptions(),
            new Group.CommitParameters(Group.NORMAL_COMMIT_PARAMS));
        assertEquals(a.getEpoch() + 1, own.group.getEpoch());
        assertTrue(own.group.getTree().hasLeaf(a.getIndex()));

        Group.GroupWithMessage committed = b.commit(leafSecret(),
            new Group.CommitOptions(new ArrayList<Proposal>(), true, false, null), new Group.MessageOptions(),
            new Group.CommitParameters(Group.NORMAL_COMMIT_PARAMS));
        byte[] commit = encode(committed.message);
        assertSameEpoch(committed.group, c.handle(commit, null));
        assertRemoved(a, commit, b);
    }

    /**
     * A Remove of the committer passed by value is still refused.
     */
    public void testCommitRemovingCommitterRejected()
        throws Exception
    {
        ArrayList<Proposal> removes = new ArrayList<Proposal>();
        removes.add(Proposal.remove(a.getIndex()));
        try
        {
            a.commit(leafSecret(), new Group.CommitOptions(removes, true, false, null), new Group.MessageOptions(),
                new Group.CommitParameters(Group.NORMAL_COMMIT_PARAMS));
            fail("committer removed itself");
        }
        catch (Exception e)
        {
            assertEquals("Invalid proposal list", e.getMessage());
        }
    }
}
