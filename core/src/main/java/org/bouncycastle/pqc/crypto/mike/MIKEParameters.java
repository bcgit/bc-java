package org.bouncycastle.pqc.crypto.mike;

import org.bouncycastle.pqc.crypto.mike.MIKEField.Fp;
import org.bouncycastle.pqc.crypto.mike.MIKEField.Fp2;
import org.bouncycastle.util.encoders.Hex;

/** Experimental MIKE parameter sets, named by variant and target security category. */
public final class MIKEParameters
{
    // Starting curve and x-coordinates from tensor-MIKE/mike_rs, public_parameters.rs (29052e0).
    // Both basis points have the same imaginary part, zero for the fast sets.
    public static final MIKEParameters mike_fast_1 = new MIKEParameters(
        "mike_fast_1", 128, 633, 308, 228,
        "def6e76e68069827513779218a11830e5915ea48ae21816ab17e6d720e41de60a5f64591ea3daa10",
        "821354db1ea1337ae966ce69fccfc8a5d377c8869584a1fe0b3f3a3caf2f28b72806b3905941ba24",
        "e84711304605676be01e36d5fccedfa59b2446f3a00fb30fd3c17c779c4feeb21300c9635f95491f",
        "",
        "b5adb2853253cdf2e442829f7c4fd4a5374e073d1b4a2a876f80dbd9a53f0b351e033e7a5ceb0122",
        "f36b7f781a1a13e08abe97f8159b6f2f247ce055e4a1ce2e59950af377bcf6baa3670a9bd2d59f11");

    public static final MIKEParameters mike_fast_3 = new MIKEParameters(
        "mike_fast_3", 192, 593, 474, 340,
        "651718b367b85da78fce3261b932fbb1fb4d2fc70ffd99d6c774719ffd4c5633e44076407ca6c13e33daa2e36098264d"
            + "76b27f26ed47257be32f5e2e03",
        "bfe4e9507c35960654f437c45e33a958f458409610aab7f3595805c5111908d1c04e32b83f44ea3a96276e5a5e580373"
            + "f2005107d6a20f621a42804002",
        "fd605be2934f2bdff681fbfa7a55af30b91da08f8f02377dcb590426455ebe0ca730d41c18a294f09cf1cf0d61978d59"
            + "69dd5934e1d72ca1f89debcd01",
        "",
        "dea2a21988c2e07225bb99df6c44acc4563bf012505677b812d98475ab3be3eeb33f83ea2b73bf95990c1fb4df7748e6"
            + "2d6fd59d5b3d9e8109f0350702",
        "804ee84cebc5f1d615f29eb3a112ee26bdf5b9306b5133530d03c6c95c2101229316389bd5e530ac5ec9bef056535c65"
            + "217dc64a9e8c5e6a96448e3707");

    public static final MIKEParameters mike_fast_5 = new MIKEParameters(
        "mike_fast_5", 256, 317, 628, 452,
        "94332b7a252c21ff03dc67acc0886706a4a50b162e86b0a7a163ff6889dca1219c4f7b7a88399652de741d76ecf821b2"
            + "112098d1985a36be67adc3d26cde567a4114f520053982de1f5f651179ddaa00",
        "7a0cb3ba9ebb46db8d3655971a19e5fcf414a74f823e270938717f81a2e88132fe854f920bd8e852af4de84a0a0bce1a"
            + "cada4e89cc83122482daa6beaf5187922841dea402d43686d00311c5eef0ff04",
        "23d1daf3f226a37a6fe1baf564362b544827514cb41263dc06f780385784670cef445e719901b32067645966adf9c5c3"
            + "d40fa195cd3fc9078e5c815fb2c43e7156b1d3eff9051d906f67ab84c0d02801",
        "",
        "ceee46d748f1f4aafe0b88c6bf2788a81e1efc4d9b28c5721f3400dd7cb6749f76e5d681d2eccd390bd9a0d85b024a6f"
            + "4ff5770fcde1ed15881b140f310be3813ff9584afeec290ba035dea4d760fc0c",
        "f652cd43b930736b4fcfdd6c32d102dd4c787fa0a9352075a892f5b3273d251d0eaccb1d3e6f1a3f4be8d6cc0326b9df"
            + "b68704d17be646a2023b5c2019e23519cd451f831a89ab31697681c7e388e90c");

    public static final MIKEParameters mike_conservative_1 = new MIKEParameters(
        "mike_conservative_1", 128, 117, 374, 372,
        "a954e6d4a1f68216f0cd3d075dda2f86a3c92d14c251708591a39a7727f555cca75aa8f8b60faeeeb6c7ca07a36ccf16",
        "f0525e91139ad1f8cc1d84048895a81531361d7d55eaf24155b47ebb4dd19d2e3fb46eba46c512c1f6d250bd64605e03",
        "f4c9b2e0d516d7a23dae52a1e4d88c3bb798192029df6cba49896f9f428bd3f3500f21f5e9da23f539fd27e883acec00",
        "fbd90350b8b9823036aa1a9786118172570c34fcd5f984f7471e03e7ffefe48bee98e099fb8b2c915a94ea9680da9b0d",
        "728e08b97458d44d0566eb5236b79a2874679b4ebfe42f7ecf1e772d48ae3811c8e1c75718501b5b1868bc5274862502",
        "e57ce4e706c433d79a8680aa069dd59ac69b048651992d11d41ad1a270e6b483cd0c7b0ef843146a226fc0b422a2ee11");

    public static final MIKEParameters mike_conservative_3 = new MIKEParameters(
        "mike_conservative_3", 192, 77, 566, 564,
        "55246563c44fb30230fc9ee32251aeae285bc6ec50ba8c18b4403b6232326d3259561a6b5748108b3d48a26300ffe2a9"
            + "21ac243dedf3a1518e9bbd656685f15341ff429f6531f406",
        "dbca881a7a25ae961c5cd599cebb70b371e5ed1f11763e0fae383fa22a7308e1917c2150985603c436f4e78207e42ed8"
            + "48badd04ebf43e227d0a0b4af02d5f448e729aa07b06490d",
        "96c733a3adfa8467c3fb15796f63702d738838420e630e8b84f1431c091604a8329f77682d799c34a0dbab3af871e40b"
            + "f6d2097d211355a7ce8d76c72079aa839b388e4aeb2d5401",
        "865649f4d7d8d4537ecb48f1dd8c414e7f2cbcbc7cc8faa392e35e0810f46d8904060ca31c6a6ebc531e9467d81b4165"
            + "aae1443291fc446c21b83157618b427e363ba450223c0807",
        "3849dede139019ffefab75099f8f7070f23613b18f6c264d199541df99448644e28d4cdce2e74f7cebe7c9deffaa0972"
            + "9fc6f3400604cae425ccc08888d304e494559475339aee10",
        "79b2097dd53c991c0fbee70906ab3c703fdfd665b4c36f9a250970f166cba6fbe8e8004f982fa5099b57a2fe0a9a6ffb"
            + "73c89fb498e3fe1ef3fa5656267c1fab0c50cd8a1f07bb0d");

    public static final MIKEParameters mike_conservative_5 = new MIKEParameters(
        "mike_conservative_5", 256, 41, 758, 756,
        "4f37ce0bd1236b29ae70a4d8e240e70fc7c5fd6bfcb47d5d1fc4af86833246fb58b1abaed41c72dfa93b4e214dbb0ce3"
            + "13daa9938af5802a9e13f5e4f9eeadf06fef6f68492d01bc77c44f91f8cd0e76543de38e0598a6331558b00a702ef405",
        "4ce293d5c51182cfa953737c5260850d982635bf2d1add585026bb5c55234f9aa263d4a4658ad3d2f762356cd34da8b7"
            + "c0509cf852fedb71826320872edbef10bdedf4e0529a402423a2ecd63d422490c9b8c046649ee878199e8efa28888305",
        "294e8d220481366a37617448161f8b92380077a3d417cf6845accf9efdba2cbeccd063910c0d8bed96caebd2a38aa45b"
            + "87c847faa508ce71698f91358085f1a34d1d6bd926f213098d8533c871342721fec8a7049851a864d8d1fba8e158c400",
        "d7e9d894b8f9051c119e28518d44e6e0e8222e836ab3a3fe4fe2fc67f9efe16f0845800e6160d8f0a7a3389b9fa078bc"
            + "25f6108adec129153903d58cd8e11450d619e83ebab837ad747869cf669142d82ef1e8af8d53db60a08d00f4c5330603",
        "3a9810fc6449dc9c70da7362b43f0850681356310119d6e04a69c57d29ef3dac371a1c1bb94b2f60c796909f3b6ca609"
            + "a40c72797c03d5f175f9585e57b0705a850530dd3c46aa16d81390cf57bba5d8e340b425fe77c8eef837c55185f04308",
        "a1d1d5a2e78a36c30f708acaa9c6cae947d68aa119693285ebf43e8bf7b1d7ad0ebf3d51f9ff6eb340f7d57d501f4d47"
            + "925da48689ecc1f6b6500d15ee9255da0dac065a1ac69cc877047b2dd030df016021516d3b1c59a45da5924224a3f009");

    private final String name;
    final MIKEField field;
    final int strength, e;
    final Fp2 a, xp, xq, xpq;

    private MIKEParameters(String name, int strength, int c, int f, int e, String a, String p, String q,
        String im, String pqRe, String pqIm)
    {
        this.name = name;
        this.strength = strength;
        this.field = new MIKEField(c, f);
        this.e = e;
        Fp shared = im.length() == 0 ? field.zero : field.decode(Hex.decodeStrict(im), 0);
        this.a = field.new Fp2(field.decode(Hex.decodeStrict(a), 0), field.zero);
        this.xp = field.new Fp2(field.decode(Hex.decodeStrict(p), 0), shared);
        this.xq = field.new Fp2(field.decode(Hex.decodeStrict(q), 0), shared);
        this.xpq = field.decode2(Hex.decodeStrict(pqRe + pqIm), 0);
    }

    public String getName()
    {
        return name;
    }

    public int getPublicKeyLength()
    {
        return 2 * field.bytes;
    }

    public int getPrivateKeyLength()
    {
        return (e + 7) >>> 3;
    }
}
