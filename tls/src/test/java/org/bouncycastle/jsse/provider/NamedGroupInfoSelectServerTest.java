package org.bouncycastle.jsse.provider;

import java.security.SecureRandom;
import java.security.Security;
import java.util.LinkedHashMap;
import java.util.Map;

import junit.framework.TestCase;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.tls.NamedGroup;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCrypto;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCryptoProvider;
import org.bouncycastle.util.Integers;

/**
 * TLS 1.2 server group selection ({@link NamedGroupInfo#selectServerECDH} and
 * {@link NamedGroupInfo#selectServerFFDHE}) and the useNamedGroupsOrder setting: with it off the
 * client's supported_groups order decides, as before; with it on the server's own order decides,
 * as it already does for TLS 1.3. In both cases only a group the client offered, that the server
 * supports, and that meets the minimum size may come out.
 */
public class NamedGroupInfoSelectServerTest
    extends TestCase
{
    protected void setUp()
    {
        if (null == Security.getProvider(BouncyCastleProvider.PROVIDER_NAME))
        {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    public void testSelectServerECDHOrder()
        throws Exception
    {
        // Server prefers secp384r1, client lists secp256r1 first
        NamedGroupInfo.PerConnection perConnection = createPerConnection(
            new int[]{ NamedGroup.secp384r1, NamedGroup.secp256r1 },
            new int[]{ NamedGroup.secp256r1, NamedGroup.secp384r1 });

        assertEquals(NamedGroup.secp256r1,
            NamedGroupInfo.selectServerECDH(perConnection, 256, false).getResult());
        assertEquals(NamedGroup.secp384r1,
            NamedGroupInfo.selectServerECDH(perConnection, 256, true).getResult());

        // The minimum size still applies in local order
        assertEquals(NamedGroup.secp384r1,
            NamedGroupInfo.selectServerECDH(perConnection, 384, true).getResult());
    }

    public void testSelectServerECDHLocalOrderStillNeedsPeerOffer()
        throws Exception
    {
        // The server's first choice was not offered by the client
        NamedGroupInfo.PerConnection perConnection = createPerConnection(
            new int[]{ NamedGroup.secp384r1, NamedGroup.secp256r1 },
            new int[]{ NamedGroup.secp256r1 });

        assertEquals(NamedGroup.secp256r1,
            NamedGroupInfo.selectServerECDH(perConnection, 256, true).getResult());
    }

    public void testSelectServerFFDHEOrder()
        throws Exception
    {
        // Server prefers ffdhe3072, client lists ffdhe2048 first
        NamedGroupInfo.PerConnection perConnection = createPerConnection(
            new int[]{ NamedGroup.ffdhe3072, NamedGroup.ffdhe2048 },
            new int[]{ NamedGroup.ffdhe2048, NamedGroup.ffdhe3072 });

        assertEquals(NamedGroup.ffdhe2048,
            NamedGroupInfo.selectServerFFDHE(perConnection, 2048, false).getResult());
        assertEquals(NamedGroup.ffdhe3072,
            NamedGroupInfo.selectServerFFDHE(perConnection, 2048, true).getResult());
    }

    public void testSelectServerNoPeerDataDefaults()
        throws Exception
    {
        // No supported_groups from the client: local order, marked defaulted, either way
        NamedGroupInfo.PerConnection perConnection = createPerConnection(
            new int[]{ NamedGroup.secp384r1, NamedGroup.secp256r1 }, null);

        NamedGroupInfo.DefaultedResult result =
            NamedGroupInfo.selectServerECDH(perConnection, 256, true);

        assertEquals(NamedGroup.secp384r1, result.getResult());
        assertTrue(result.isDefaulted());
    }

    private static NamedGroupInfo.PerConnection createPerConnection(int[] localGroups, int[] peerGroups)
        throws Exception
    {
        JcaTlsCrypto crypto = (JcaTlsCrypto)new JcaTlsCryptoProvider()
            .setProvider(BouncyCastleProvider.PROVIDER_NAME).create(new SecureRandom());

        NamedGroupInfo.PerContext perContext = NamedGroupInfo.createPerContext(false, crypto);

        Map<Integer, NamedGroupInfo> local = new LinkedHashMap<Integer, NamedGroupInfo>();
        for (int i = 0; i < localGroups.length; ++i)
        {
            NamedGroupInfo namedGroupInfo = NamedGroupInfo.getNamedGroup(perContext, localGroups[i]);
            assertNotNull(NamedGroup.getName(localGroups[i]), namedGroupInfo);
            local.put(Integers.valueOf(localGroups[i]), namedGroupInfo);
        }

        NamedGroupInfo.PerConnection perConnection = new NamedGroupInfo.PerConnection(local, null, false);
        if (null != peerGroups)
        {
            perConnection.notifyPeerData(peerGroups);
        }
        return perConnection;
    }
}
