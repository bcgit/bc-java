package org.bouncycastle.mls.protocol;

import org.bouncycastle.mls.TreeKEM.LeafIndex;

/**
 * Thrown by {@link Group#handle} when a valid Commit removes the member handling it. The Commit
 * itself is not in error: the other members move to the new epoch, but a removed member cannot
 * derive that epoch's secrets (RFC 9420 sec. 12.4.2), so there is no successor {@link Group} to
 * return. The group state the method was called on is unchanged and is no longer usable for new
 * messages in the group.
 */
public class MemberRemovedException
    extends Exception
{
    private final long epoch;
    private final LeafIndex removedBy;

    public MemberRemovedException(long epoch, LeafIndex removedBy)
    {
        super("Member removed from group");
        this.epoch = epoch;
        this.removedBy = removedBy;
    }

    /**
     * Return the epoch the removing Commit starts, the first epoch this member is not part of.
     *
     * @return the new epoch number.
     */
    public long getEpoch()
    {
        return epoch;
    }

    /**
     * Return the leaf index of the member that sent the removing Commit.
     *
     * @return the committer's leaf index, or null if the Commit was an external commit.
     */
    public LeafIndex getRemovedBy()
    {
        return removedBy;
    }
}
