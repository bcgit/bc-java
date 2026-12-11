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
 * A client joining a branch must check that the new group's members are a subset of the old
 * group's, and a client joining a reinitialized group that every old member is in the new one
 * (RFC 9420 sec. 11.3, 12.4.3.1, github #2601).
 */
public class SubgroupMembershipTest
    extends TestCase
{
    private static final String BRANCH_ERROR = "Branch includes members that are not in the old group";
    private static final String REINIT_ERROR = "Reinit does not include all the members of the old group";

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
    private Client carol;
    private Client dave;
    private Client mallory;
    private Group a;
    private Group b;

    protected void setUp()
        throws Exception
    {
        suite = MlsCipherSuite.getSuite(MlsCipherSuite.MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519);
        alice = new Client(suite, "Alice");
        bob = new Client(suite, "Bob");
        carol = new Client(suite, "Carol");
        dave = new Client(suite, "Dave");
        mallory = new Client(suite, "Mallory");

        Group initial = new Group(Strings.toByteArray("group"), suite, alice.leaf, alice.signingPrivate,
            alice.keyPackage.getLeafNode(), new ArrayList<Extension>());
        ArrayList<Proposal> adds = new ArrayList<Proposal>();
        adds.add(Proposal.add(bob.keyPackage));
        adds.add(Proposal.add(carol.keyPackage));
        adds.add(Proposal.add(dave.keyPackage));
        Group.GroupWithMessage created = initial.commit(leafSecret(),
            new Group.CommitOptions(adds, true, false, null), new Group.MessageOptions(),
            new Group.CommitParameters(Group.NORMAL_COMMIT_PARAMS));
        a = created.group;
        b = new Group(suite.getHPKE().serializePrivateKey(bob.init.getPrivate()), bob.leaf, bob.signingPrivate,
            bob.keyPackage, created.message.welcome, null, new HashMap<Secret, byte[]>(),
            new HashMap<Group.EpochRef, byte[]>());
        assertTrue(Arrays.areEqual(a.getEpochAuthenticator(), b.getEpochAuthenticator()));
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

    private MLSMessage branch(Client[] joiners)
        throws Exception
    {
        alice.freshKeyPackage();
        List<KeyPackage> keyPackages = new ArrayList<KeyPackage>();
        for (int i = 0; i < joiners.length; i++)
        {
            keyPackages.add(joiners[i].freshKeyPackage());
        }
        return a.createBranch(Strings.toByteArray("branch"), alice.leaf, alice.signing,
            alice.keyPackage.getLeafNode(), new ArrayList<Extension>(), keyPackages, leafSecret().value(),
            inlineTree()).message;
    }

    private Group bobHandlesBranch(MLSMessage welcome)
        throws Exception
    {
        return b.handleBranch(bob.init, bob.leaf, bob.signing, bob.keyPackage, welcome, null);
    }

    public void testBranchOfMembersAccepted()
        throws Exception
    {
        Group branch = bobHandlesBranch(branch(new Client[]{bob, carol}));
        assertEquals(1L, branch.getEpoch());
    }

    /**
     * The scenario from the issue: Alice branches with Bob and Mallory, who was never in the group.
     */
    public void testBranchWithOutsiderRejected()
        throws Exception
    {
        MLSMessage welcome = branch(new Client[]{bob, mallory});
        try
        {
            bobHandlesBranch(welcome);
            fail("branch with a non-member accepted");
        }
        catch (Exception e)
        {
            assertEquals(BRANCH_ERROR, e.getMessage());
        }
    }

    /**
     * A member's new KeyPackage under a different identity is not the same member.
     */
    public void testBranchWithChangedCredentialRejected()
        throws Exception
    {
        Client impostor = new Client(suite, "Carol2");
        MLSMessage welcome = branch(new Client[]{bob, impostor});
        try
        {
            bobHandlesBranch(welcome);
            fail("branch with a non-member credential accepted");
        }
        catch (Exception e)
        {
            assertEquals(BRANCH_ERROR, e.getMessage());
        }
    }

    private Group.Tombstone[] reinit()
        throws Exception
    {
        byte[] proposal = MLSOutputStream.encode(a.reinit(Strings.toByteArray("group2"), ProtocolVersion.mls10,
            suite, new ArrayList<Extension>(), new Group.MessageOptions()));
        assertNull(a.handle(proposal, null));
        assertNull(b.handle(proposal, null));
        Group.TombstoneWithMessage aliceTombstone = a.reinitCommit(leafSecret().value(), inlineTree(),
            new Group.MessageOptions());
        byte[] commit = MLSOutputStream.encode(aliceTombstone.getMessage());
        Group.Tombstone bobTombstone = b.handleReinitCommit((MLSMessage)MLSInputStream.decode(commit, MLSMessage.class));
        return new Group.Tombstone[]{aliceTombstone, bobTombstone};
    }

    private Group bobHandlesReinit(Group.Tombstone[] tombstones, Client[] joiners)
        throws Exception
    {
        alice.freshKeyPackage();
        List<KeyPackage> keyPackages = new ArrayList<KeyPackage>();
        for (int i = 0; i < joiners.length; i++)
        {
            keyPackages.add(joiners[i].freshKeyPackage());
        }
        MLSMessage welcome = tombstones[0].createWelcome(alice.leaf, alice.signingPrivate,
            alice.keyPackage.getLeafNode(), keyPackages, leafSecret().value(), inlineTree()).message;
        return tombstones[1].handleWelcome(bob.init, bob.leaf, bob.signing, bob.keyPackage, welcome, null);
    }

    public void testReinitOfAllMembersAccepted()
        throws Exception
    {
        Group reinit = bobHandlesReinit(reinit(), new Client[]{bob, carol, dave});
        assertEquals(1L, reinit.getEpoch());
    }

    /**
     * The scenario from the issue: the reinitialized group leaves out Dave.
     */
    public void testReinitDroppingMemberRejected()
        throws Exception
    {
        try
        {
            bobHandlesReinit(reinit(), new Client[]{bob, carol});
            fail("reinit leaving out an old member accepted");
        }
        catch (Exception e)
        {
            assertEquals(REINIT_ERROR, e.getMessage());
        }
    }
}
