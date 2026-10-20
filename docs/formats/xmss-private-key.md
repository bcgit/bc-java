# XMSS private key encoding

This document describes the byte encodings Bouncy Castle uses for an XMSS (RFC 8391) private
key: the raw form produced by
`org.bouncycastle.crypto.params.XMSSPrivateKeyParameters.getEncoded()`, the versioned binary
BDS traversal state embedded in it, and the two PKCS#8 wrappings.

RFC 8391 deliberately does not define a private-key format: *"we do not define any specific
format or handling for the XMSS private key SK"* (sec. 4.1.7, and equivalently sec. 4.2.2 for
XMSS^MT). RFC 9802 assigns the `id-alg-xmss-hashsig` algorithm identifier used in the PKCS#8
wrapping but is a certificate/public-key profile and does not define the private-key octets
either. Everything below is therefore a Bouncy Castle implementation format, stable across BC
releases but not an interchange format defined by any standard.

XMSS is stateful: the private key advances with every signature, and the caller must persist
the updated key each time. All of the encodings below capture a key *at a particular index*,
and their length is not constant — the traversal state grows and shrinks as the tree walk
proceeds (the example key below is 1138 raw bytes at index 0 and 1182 at index 1).

## Raw key: `XMSSPrivateKeyParameters.getEncoded()`

With `n` the tree-digest size in bytes (32 for the SHA-256 parameter sets), all integers
unsigned big-endian:

| offset | size | field | contents |
|---|---|---|---|
| 0 | 4 | `index` | Index of the next unused WOTS+ leaf; `0` for a fresh key. |
| 4 | `n` | `secretKeySeed` | `SK_1`: the seed the per-leaf WOTS+ private keys are derived from. |
| 4 + `n` | `n` | `secretKeyPRF` | `SK_2`: the PRF key used to derive per-message randomness. |
| 4 + 2`n` | `n` | `publicSeed` | `SEED`, as in the public key. |
| 4 + 3`n` | `n` | `root` | The tree root, as in the public key. |
| 4 + 4`n` | rest | `bdsState` | The binary BDS traversal state described below. |

## The binary BDS state

The BDS state is the working state of the tree-traversal algorithm ([BDS09], referenced from
RFC 8391 sec. 4.1.9) that lets each signature compute its authentication path without
regenerating the tree. Since release 1.86 it is written in a versioned binary form
(`org.bouncycastle.crypto.signers.xmss.BDSStateCodec`); earlier releases wrote a Java
`ObjectOutputStream` stream here instead, which 1.86+ still *reads* (through a restricted
class allow-list) but never generates. The conversion is one way: once a key has been
re-persisted by 1.86 or later, releases before it fail to read the state.

All integers unsigned big-endian; `bool` is one byte, `00` or `01`, anything else rejected. A
*node* is encoded as `height u32 || valueLen u32 || value`, where `valueLen` is `n` (all nodes
in one state must agree). An *optional node* is a `bool` presence flag followed, when `01`, by
a node.

```
u32   magic              0x42445300 ("BDS\0")
u32   version            2, or 1 for a key BC 1.85 to 1.86 generated; see below
u32   treeHeight         h (2..30)
u32   k                  the BDS time/memory trade-off parameter (BC uses 2);
                         2 <= k <= treeHeight, treeHeight - k even
u32   maxIndex           highest usable leaf index (2^h - 1 for a full key;
                         less for a shard from extractKeyShard())
u32   index              current leaf index (0 .. maxIndex + 1)
bool  used
opt   root               node of height treeHeight
u32   authPathCount      0, or exactly treeHeight
node  authPath[0..c-1]   node i has height i
u32   retainCount        at most k - 1 entries, heights strictly increasing
        u32  height          treeHeight - k .. treeHeight - 2
        u32  nodeCount
        node nodes[]
u32   stackCount         at most treeHeight
node  stack[]            pushed in encoded order; heights 0 .. treeHeight
u32   treeHashCount      exactly treeHeight - k
        u32  initialHeight   equal to the entry's position
        u32  height          0 .. initialHeight
        u32  nextIndex
        bool initialized
        bool finished
        opt  tailNode        height at most initialHeight
u32   keepCount          at most treeHeight entries, heights strictly increasing
        u32  height          0 .. treeHeight - 2
        node node
byte  checksum[32]       SHA-256 over the owning key's publicSeed followed by every byte
                         of this state above; see below
```

Decoding is defensive: the trailing checksum is verified before anything else is parsed, the
whole state is capped at 4 MiB, the total node count at 4096, node values at 64 bytes, every
count is validated against the bounds above before allocation, and trailing data after the
`keep` map is rejected. After decoding, the state is cross-checked against the key's XMSS
parameters (heights, `k`, digest size, hash prefix), its `index` against the enclosing key's,
and its `root` against the enclosing key's `root` field, before the key can be used.

The two versions share one layout; the version says how the key the state belongs to was
generated, which nothing in its public key or its signatures says. Releases 1.85 to 1.86 departed
from SP 800-208 in two ways. They derived the secret values of each WOTS+ one-time key as
`PRF(PRF(SK_SEED, ADRS), toByte(i, 32))`, for every parameter set, where SP 800-208 sec. 6.2
requires `PRFkeygen(S_XMSS, SEED || ADRS)` — a difference no verifier sees, since RFC 8391 leaves
the derivation to the implementation, but one the key's whole tree is built from. And for the
n = 24 parameter sets (SHA-256/192 and SHAKE256/192) they prefixed the keyed hash functions with
`toByte(x, 24)`, where SP 800-208 sec. 5.2 and 5.4 specify `toByte(x, 4)`, so those keys' signatures
did not interoperate. Version 2 is written for every key generated since, which derives with
`PRFkeygen` (for the RFC 8391 parameter sets SP 800-208 does not approve, with the same
construction, as the XMSS reference implementation does) and at n = 24 hashes with the 4-byte
prefix. A key whose state is version 1, or the Java serialized form, was generated by those
releases, and reading it gives a key that goes on deriving and hashing as they did, so that its
signatures go on matching its public key (`XMSSParameters.hasLegacyKeyDerivation()` reports it,
and `hasLegacyHashPrefix()` the n = 24 half). Releases before version 2 was introduced refuse a
version 2 state as unsupported rather than signing from one-time keys the key's tree was not built
from.

The checksum exists because a BDS node value cannot be verified any other way: an
authentication path, stack, retain or keep node does not have its children stored beside it, so
recomputing one means rebuilding a subtree — the work this state exists to avoid. The owning
key's `publicSeed` is hashed in front of the state so that a state transplanted between two
keys of the same parameter set fails the check even though it is internally consistent. **It is
an error-detecting code, not integrity protection**: anyone able to rewrite the stored key
recomputes it, so it establishes only that the state is unchanged since it was written, never
that it was correct when written — which is why the allocation bounds above still matter. Note
it is SHA-256 whatever the parameter set's tree digest is; this is a checksum over a BC
encoding, not part of any scheme.

An XMSS^MT private key stores a map of BDS states, one per populated layer, under its own
header: magic `0x42444d00` ("BDM\0"), `u32` version (1 or 2, as above, and carried by the map
itself so that a map with no populated layer still says it), `u64` maxIndex, `u32` state count,
then per entry a `u32` layer number (strictly increasing) followed by a BDS record as above,
without a magic or version of its own.

## PKCS#8 wrapping

There are two forms, chosen by whether the parameter set is one of the standard RFC 8391 /
NIST SP 800-208 sets:

**Standard parameter sets** (the normal case) use the RFC 9802 algorithm identifier
`id-alg-xmss-hashsig` (1.3.6.1.5.5.7.6.34) with absent parameters — the same OID the public
key uses. The `privateKey` OCTET STRING contains a nested OCTET STRING holding the 4-octet
numeric parameter-set identifier from the IANA "XMSS Signatures" registry (values defined in
RFC 8391 sec. 5.3 and NIST SP 800-208, e.g. `0x00000001` = XMSS-SHA2_10_256), followed by the
raw key above. The parameter-set identifier
is carried because the raw key does not otherwise name its own parameters.

**Non-standard tree heights** have no parameter-set identifier and fall back to the legacy BC
OID 1.3.6.1.4.1.22554.2.2 with `XMSSKeyParams` (height + tree-digest AlgorithmIdentifier) as
the algorithm parameters, and the ASN.1 structure `org.bouncycastle.pqc.asn1.XMSSPrivateKey`
as the key body:

```
XMSSPrivateKey ::= SEQUENCE {
    version INTEGER,                 -- 0, or 1 when maxIndex is present
    keyData SEQUENCE {
        index         INTEGER,
        secretKeySeed OCTET STRING,
        secretKeyPRF  OCTET STRING,
        publicSeed    OCTET STRING,
        root          OCTET STRING,
        maxIndex      [0] INTEGER OPTIONAL
    },
    bdsState CHOICE {
        legacyBdsState [0] OCTET STRING,   -- Java serialization; read but never written
        binaryBdsState [1] OCTET STRING    -- the binary BDS state above
    } OPTIONAL
}
```

BC always writes `bdsState`. A key read without one is rebuilt from its seeds, and then has no
version to say how it was generated: it is taken to be a key of 1.85 to 1.86 when a tree built
from its seeds with their WOTS+ key derivation arrives at the `root` the key declares and a tree
built with `PRFkeygen` does not. The same goes for a key a caller builds from its seeds through
`XMSSPrivateKeyParameters.Builder` or `XMSSMTPrivateKeyParameters.Builder` without a state.

## Worked example

Generated with `XMSSKeyPairGenerator` for XMSS-SHA2_10_256 (`h = 10`, SHA-256), using fixed,
obviously non-secret seed material so the example is reproducible: the generator draws
`secretKeySeed`, `secretKeyPRF` and `publicSeed` from its `SecureRandom`, here supplied as the
byte sequences `000102...1f`, `202122...3f` and `404142...5f`. The XMSS reference implementation
given the same three seeds generates the same public key. **This is a published example —
never use this key.**

The complete fresh PKCS#8 encoding is 1169 bytes (the raw key is 1138: the 132-byte fixed
portion plus a 1006-byte BDS state):

```
3082048d020100300a06082b060105050706220482047a0482047600000001000000000001020304
05060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c
2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f5051525354
55565758595a5b5c5d5e5f9d898033e37af48e6a116f8b15651cc26773467007ad19375d38c23c69
0c348342445300000000020000000a00000002000003ff0000000000010000000a000000209d8980
33e37af48e6a116f8b15651cc26773467007ad19375d38c23c690c34830000000a00000000000000
209221f8c38d423ba9d07078692d30d7ea3a8fd86bb7d79a8df17b1b2756c7b98400000001000000
20cefe1c92752f4bfd78cd0def71f15478f8c74388d8a430a481f4137833110f6600000002000000
20a402bbca623f6963d338a19ea4d42eb3e6c4b99a1a2993881979f8e84304e80900000003000000
2031445bb4276d1805b9aee42431509bc7d496734e306d605af485da027c9249f200000004000000
205a6280768c352e9522ae97f2b5d5f608ba67a4429010741f6697c6433eb24d1a00000005000000
201d9f00c012cd5617962e7a32983aa8b5c78915183d2fe3b9d4841aa307dd1fa800000006000000
20f798afba0ad5d11e9bed24dc3cb40a38a00a7b63ad3f3b8abe8830f1920d306500000007000000
20c2c9131eb5963d455c0daed1995401f5b3904372f813f9c433c953c04bc14c0500000008000000
20fc2052be72755274cbcaa8a7a52ed59a0a6601806efc2d83986aab2df5327fa200000009000000
20b515570a0f867c2234e3d14706c95766b095cccd9f1a2b8bc42a5b9683d89b7100000001000000
08000000010000000800000020ab1bea0f4e96e008a40d36c8a6bd049bf265f1b3df85686b53c623
b640e3175b0000000000000008000000000000000000000000000101000000000000002013176f9b
afe7d8bbb6936f59119d18d5c29f5033630d57ba8a03e775e7ad5fc1000000010000000100000000
0001010000000100000020375b4946adfffe5cf3c99d14d14c0acc4ebd51cf12082faa1fe0edfdd5
6901b80000000200000002000000000001010000000200000020af3852a81c2e71449556e08cf02e
5e62ff2d5d92374edb31514822f06047ce8400000003000000030000000000010100000003000000
20bae223bc046c324af1ab733be0154f20a635383b24bd8108ebffcb660f8e428f00000004000000
04000000000001010000000400000020ae33d989489d354c367489688314bd5513866837f2a306c0
dacd892b57d9ddaf00000005000000050000000000010100000005000000203259a3ad4be4ceef77
a95ba490f13a3a5f9f597d96a3b1b80e2c2915a427b9430000000600000006000000000001010000
000600000020d0fcb4b911d8934d17927af566908db539cf96193760c319ac05fa72b50dc2fb0000
00070000000700000000000101000000070000002041d5c6e32d8e74cda1feaed9dd60972473fcb2
f369e2e2119c319a2b66522b00000000004a20c8777a8df6eb6334da1582074e1bde964f9b10a09a
c7495a942b5b5cfe9a
```

The outer layers:

```
3082048d                            SEQUENCE, 1165 bytes (PrivateKeyInfo)
  020100                            INTEGER 0 (v1 - no public key attached)
  300a06082b06010505070622          AlgorithmIdentifier 1.3.6.1.5.5.7.6.34, absent parameters
  0482047a 04820476                 OCTET STRING within OCTET STRING, 1142 bytes:
    00000001                        parameter set XMSS-SHA2_10_256
    <1138 bytes>                    the raw key
```

The raw key:

```
00000000                            index      0 (fresh key, no signatures yet)
000102...1f                         secretKeySeed (32 bytes)
202122...3f                         secretKeyPRF  (32 bytes)
404142...5f                         publicSeed    (32 bytes)
9d898033e37af48e6a116f8b15651cc2
6773467007ad19375d38c23c690c3483    root
<1006 bytes>                        binary BDS state
```

And the head of the BDS state, offset 132 of the raw key:

```
42445300                            magic "BDS\0"
00000002                            version 2
0000000a                            treeHeight 10
00000002                            k 2
000003ff                            maxIndex 1023
00000000                            index 0
00                                  used = false
01 0000000a 00000020 9d898033...    root present, height 10, 32 bytes (= the root above)
0000000a                            authentication path: 10 nodes
00000000 00000020 9221f8c3...       authPath[0]: height 0, 32 bytes
...                                 authPath[1..9]
```

The remainder of this particular state holds one retained node at height 8, an empty stack,
eight treeHash instances (heights 0..7, each finished with a tail node), and an empty keep
map, and the trailing checksum — 1006 bytes in all, in the layout given above. After one
signature the raw key differs first at byte offset 3 (`index` becomes 1) and re-encodes at
1182 bytes, the state having grown by the nodes the traversal now keeps in flight.

The corresponding RFC 9802-style public key body (`parameter set || root || publicSeed`):

```
000000019d898033e37af48e6a116f8b15651cc26773467007ad19375d38c23c690c348340414243
4445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
```

## Where this is implemented

- `core/src/main/java/org/bouncycastle/crypto/params/XMSSPrivateKeyCodec.java` — the raw form,
  written and read in one place for both families; `XMSSPrivateKeyParameters.java` and
  `XMSSMTPrivateKeyParameters.java` beside it are the public surface (`getEncoded()`, and the
  `Builder` that reads it back) and supply the width of the index field.
- `core/src/main/java/org/bouncycastle/crypto/signers/xmss/BDSStateCodec.java` — the binary BDS
  state codec (and the XMSS^MT state-map variant).
- `core/src/main/java/org/bouncycastle/crypto/util/PrivateKeyInfoFactory.java` /
  `PrivateKeyFactory.java` — both PKCS#8 wrappings, through `XmssKeyUtil.java` beside them.
- `core/src/main/java/org/bouncycastle/pqc/asn1/XMSSPrivateKey.java` — the legacy ASN.1
  structure used for non-standard tree heights.

The deprecated `org.bouncycastle.pqc.crypto.xmss` and `org.bouncycastle.pqc.crypto.util`
packages carry a second copy of all of these. It writes and reads the same bytes, except that
it knows only version 1 of the BDS state: it generates keys as BC 1.85 to 1.86 did, and refuses
the version 2 state of every key generated by the classes above, which are the ones to work from.
