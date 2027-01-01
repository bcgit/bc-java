# Bouncy Castle Crypto Package

## 1.0 Introduction

The Bouncy Castle Crypto package is a Java implementation of cryptographic algorithms. The package is organised so that it contains a light-weight API suitable for use in any environment, with the additional infrastructure to conform the algorithms to the JCE framework.

Except where otherwise stated, this software is distributed under a license based on the MIT X Consortium license. To view the license, see [here](../LICENSE.md). The OpenPGP library also includes a modified BZIP2 library which is licensed under the [Apache Software License, Version 2.0](https://www.apache.org/licenses/).

The package is distributed as the following jar files:

- **bcprov** - the light-weight API and the BC and BCPQC providers (the light-weight API alone is also available as **bccore**).
- **bcutil** - ASN.1 support for the higher level APIs.
- **bcpkix** - X.509 certificates and CRLs, CMS, OCSP, time-stamping, CMP, CRMF, EST, PKCS#10, PKCS#12 and related PKIX support.
- **bcpg** - OpenPGP, and **bcpgsc** - OpenPGP smart card and token support.
- **bctls** - the TLS/DTLS API and the BCJSSE provider (**bctls-klog** is a variant that can log TLS secrets for debugging).
- **bcmls** - Messaging Layer Security.
- **bcmail** - S/MIME using JavaMail (javax.mail), and **bcjmail** - S/MIME using Jakarta Mail (jakarta.mail).

The formats, protocols and algorithms supported, with references to the standards that define them, are listed in [interoperability.md](interoperability.md).

To view examples, look at the misc module and the test programs in the packages:

- **org.bouncycastle.crypto.test**
- **org.bouncycastle.jce.provider.test**

To verify the packages, run the following Java programs with the appropriate classpath:

- **java org.bouncycastle.crypto.test.RegressionTest**
- **java org.bouncycastle.jce.provider.test.RegressionTest**

## 2.0 Patents

Some of the algorithms in the Bouncy Castle APIs are patented in some places. It is upon the user of the library to be aware of what the legal situation is in their own situation, however we have been asked to specifically mention the patents below, in the following terms, at the request of the patent holder.

The BC distribution contains implementations of EC MQV as described in RFC 5753, "Use of ECC Algorithms in CMS". In line with the conditions in:

    https://www.ietf.org/ietf-ftp/IPR/certicom-ipr-rfc-5753.pdf

We state, where EC MQV has not otherwise been disabled or removed: "The use of this product or service is subject to the reasonable, non-discriminatory terms in the Intellectual Property Rights (IPR) Disclosures of Certicom Corp. at the IETF for Use of Elliptic Curve Cryptography (ECC) Algorithms in Cryptographic Message Syntax (CMS) implemented in the product or service."

## 3.0 System Properties

Bouncy Castle reads its configuration from properties named **org.bouncycastle.\***. Unless noted, each can be set either as a Java security property (in the java.security file, or with Security.setProperty()) or as a system property (-D on the command line, or System.setProperty()); a security property takes precedence. A boolean setting can also be changed for the current thread alone with org.bouncycastle.util.Properties.setThreadOverride(), which is checked after the security property and before the system property. The names of most of these properties are available as constants in **org.bouncycastle.util.Properties**. A setting is normally read when the object it affects is created, so change it before creating the object.

Several properties bound the work done on parameters taken from untrusted input (iteration counts, key sizes, nesting depths); their defaults are well above any legitimate value, and need raising only for unusual data. Others re-enable legacy or non-standard behaviour that is off by default; set those only to read data you know to need them.

#### General

- **org.bouncycastle.emulate.oracle** - if set to true the provider attempts, where possible, to behave as the Oracle provider does.
- **org.bouncycastle.constraints.quantum_vulnerable** - installs a crypto services constraint on the quantum-vulnerable public-key algorithms at start-up: "nist" for the NIST IR 8547 timetable (deprecated after 2030, disallowed after 2035 except for verification and decryption), "log" to log their use, "legacy" to refuse them for anything but verification and decryption, "reject" to refuse them outright, and "none" (the default) for no constraint. Read once, when CryptoServicesRegistrar is loaded; see section 5.7.
- **org.bouncycastle.constraints.allow_override** - set to true to let CryptoServicesRegistrar.setServicesConstraints() replace a constraint installed from the property above.

#### ASN.1 and encodings

- **org.bouncycastle.asn1.max_cons_depth** - maximum nesting depth of constructed ASN.1 objects the parser will descend. Default 64.
- **org.bouncycastle.asn1.max_limit** - maximum length of a single definite-length ASN.1 object read from a stream of unknown length, as a byte count with an optional k, m or g suffix. Default: the available heap.
- **org.bouncycastle.asn1.allow_non_der_time** - default true. Set to false to make writing a UTCTime or GeneralizedTime whose contents are not valid DER (read leniently from the wire) through a DEROutputStream fail.
- **org.bouncycastle.asn1.allow_zoneless_utctime** - set to true to accept the zone-less UTCTime "YYMMDDHHMMSS", which X.680 forbids, on read.
- **org.bouncycastle.asn1.allow_unsafe_integer** - set to true to accept INTEGER encodings with redundant leading octets.
- **org.bouncycastle.asn1.allow_wrong_oid_enc** - set to true to accept OBJECT IDENTIFIER and RELATIVE-OID encodings with a redundant leading 0x80 octet in a subidentifier, or with no contents.
- **org.bouncycastle.pemreader.lax** - set to true to tolerate white space around the "-----END" line of a PEM object. Read as a system property only.
- **org.bouncycastle.pkcs8.v1_info_only** - set to true to make the provider's Ed25519, Ed448, X25519 and X448 private keys encode as version 1 PKCS#8 PrivateKeyInfo, without the public key.

#### Public keys and algorithms

- **org.bouncycastle.rsa.max_size** - largest RSA modulus, in bits, accepted. Default 16384.
- **org.bouncycastle.rsa.max_mr_tests** - number of Miller-Rabin rounds used to check that an RSA modulus is not prime. The default depends on the modulus size; 0 disables the test.
- **org.bouncycastle.rsa.allow_unsafe_mod** - set to true to skip all checks on an RSA modulus (size, small factors and primality). Not recommended: talk to whoever generated the key instead.
- **org.bouncycastle.rsa.no_lenstra_check** - set to true to let an RSA CRT private key without a public exponent use the CRT, without the check against Lenstra's fault attack that needs the exponent. By default such a key uses the slower non-CRT calculation.
- **org.bouncycastle.pkcs1.not_strict** - some other providers produce PKCS#1 encoded blocks that are not the correct length. Setting this property to true relaxes the conformance check on the block length. (org.bouncycastle.pkcs1.strict is the deprecated inverse.)
- **org.bouncycastle.pkcs1.strict_digestinfo** - set to true to make RSA PKCS#1 v1.5 signature verification reject a DigestInfo whose AlgorithmIdentifier omits the NULL parameters required by RFC 8017. By default the shorter encoding is also accepted.
- **org.bouncycastle.dh.max_size** - largest Diffie-Hellman prime p, in bits, accepted when validating an imported public key. Default 16384.
- **org.bouncycastle.dh.allow_short_private_value** - set to true to let DH and ElGamal key pair generation use a private value length l below twice the security strength of p (SP 800-56A Rev. 3 sec. 5.6.1.1).
- **org.bouncycastle.dh.allow_unsafe_p_value** - set to true to accept DH parameters whose p is no longer than the minimum private value length (160 bits by default).
- **org.bouncycastle.dsa.max_size** - largest DSA prime p, in bits, accepted when validating an imported public key. Default 16384.
- **org.bouncycastle.ec.fp_max_size** - largest prime p, in bits, accepted for an elliptic curve over F(p) given by explicit parameters. Default 1042.
- **org.bouncycastle.ec.fp_certainty** - certainty used when testing such a p for primality. Default 100.
- **org.bouncycastle.ec.max_f2m_field_size** - largest field size m accepted for a characteristic-2 elliptic curve. Default 1142.
- **org.bouncycastle.ec.disable_f2m** - set to true to disable characteristic-2 elliptic curves (org.bouncycastle.ec.disable does the same).
- **org.bouncycastle.ec.disable_mqv** - set to true to disable EC MQV, in the light-weight API and the provider.
- **org.bouncycastle.ec.enable_pc** - set to true to make the provider's EC public keys encode their point in compressed form.
- **org.bouncycastle.gcm.allow_short_tags** - set to true to let GCMParameters accept tags down to the SP 800-38D minimum of 32 bits. By default RFC 5084's 96 to 128 bits apply.
- **org.bouncycastle.lms.max_seed_length** - largest SEED, in bytes, accepted in an LMS or HSS private key encoding. Default 1024.
- **org.bouncycastle.sm9.allow_multi_use** - set to true to allow one SM9 encryption user key to be used for both the SM9 KEM and SM9 decryption. By default a key is held to the first of the two it is used for.
- **org.bouncycastle.fpe.disable** - set to true to disable the SP 800-38G format-preserving encryption engines; **org.bouncycastle.fpe.disable_ff1** disables FF1 only.

#### Password-based key derivation

- **org.bouncycastle.pbe.max_iteration_count** - largest PBE iteration count honoured when the count is taken from an untrusted encoding: PBES2 PKCS#8 and PEM keys, PKCS#12 bags, RFC 9579 PBMAC1, CMS password recipients, and the provider's PBKDF2, PBES1 and PKCS#12 PBE implementations. Default 10,000,000.
- **org.bouncycastle.pbe.max_scrypt_memory** - largest scrypt working memory, in bytes, honoured when decrypting a PBES2 PKCS#8 or PEM key. Default 1 GiB.
- **org.bouncycastle.pbkdf2.legacy_cipher_prf** - set to true to derive a password-only PBKDF2 key used with a Cipher and a PBEParameterSpec with HMAC-SHA512, whatever PRF the SecretKeyFactory was for, as releases 1.80 to 1.86 did, so that data they encrypted can be decrypted.
- **org.bouncycastle.argon2.max_memory_exp**, **org.bouncycastle.argon2.max_passes**, **org.bouncycastle.argon2.max_parallelism** - largest Argon2 memory (as a power of two, in KiB), passes and lanes accepted from untrusted cost parameters, such as an OpenPGP Argon2 S2K. Defaults 24 (16 GiB, raisable to 30), 10 and 16.
- **org.bouncycastle.pkmac.max_iteration_count** - largest RFC 4211 PKMAC (CMP password-based MAC) iteration count honoured when PKMACBuilder was given no limit. Default 10,000,000.
- **org.bouncycastle.openssh.max_rounds** - largest bcrypt round count honoured when decrypting an encrypted OpenSSH private key. Default 1,048,576.

#### Key stores

- **org.bouncycastle.pkcs12.default** - names the keystore type returned for KeyStore.getInstance("PKCS12", "BC") and "BCPKCS12", for example "PKCS12-AES256-AES128" or "PKCS12-3DES-3DES"; "PKCS12-DEF" then returns the matching PKCS12-DEF-* type where there is one. A value naming no registered type is ignored.
- **org.bouncycastle.pkcs12.max_it_count** - largest PBE iteration count accepted when loading a PKCS#12 file. Default 5,000,000.
- **org.bouncycastle.pkcs12.store_it_count** - PBE iteration count used when writing a PKCS#12 file. Default 300,000 for the key and certificate encryption and twice that for the integrity MAC. Windows refuses an encryption count of 600,000 or more.
- **org.bouncycastle.pkcs12.pbkdf2_it_count** - PBKDF2 iteration count used for an RFC 9579 PBMAC1 integrity MAC when writing a file. Default 65,536.
- **org.bouncycastle.pkcs12.ignore_useless_passwd** - set to true to ignore a password supplied for a PKCS#12 file that needs none, rather than throwing an exception.
- **org.bouncycastle.pkcs12.allow_sun_secret_keys** - set to true to read secret keys stored in SunJCE's non-standard encoding. The standard form is always written.
- **org.bouncycastle.pkcs12.allow_unauthenticated_no_mac** - set to true to load, with a password, a PKCS#12 file that has no MAC and content not protected by AES-GCM or AES-CCM, such as the JDK's MAC-less stores. Refused by default, as such content could have been added without the password.
- **org.bouncycastle.bcfks.max_it_count** - largest PBKDF2 iteration count honoured when loading a BCFKS keystore. Default 5,000,000.
- **org.bouncycastle.bcfks.max_scrypt_memory** - largest scrypt working memory, in bytes, honoured when loading a BCFKS keystore. Default 1 GiB.
- **org.bouncycastle.bcfks.store_it_count** - PBKDF2 iteration count used when writing a BCFKS keystore through KeyStore.store(OutputStream, char[]). Default 51,200.
- **org.bouncycastle.bcfks.scrypt_p_eq_r** - default true: BCFKS scrypt parameters are written with p equal to r, so that releases up to 1.86 can read the store. Set to false to write the configured p.
- **org.bouncycastle.bks.enable_v1** - set to true to read or create legacy version 0 and 1 BKS keystores, whose integrity key is weak, and to register the BKS-V1 keystore type.
- **org.bouncycastle.bks.max_it_count** - largest iteration count honoured when loading a BKS keystore. Default 1,048,576.

#### X.509 certificates, certification paths and revocation

- **org.bouncycastle.x509.enableCRLDP** - set to true to let the provider's CertPathValidator, X509RevocationChecker and the PKIXCertPathReviewer classes download CRLs from the certificate's CRL Distribution Points when no CRL store supplied by the caller has one.
- **org.bouncycastle.x509.CRLDP_protocols** - comma separated list of the protocols a CRL Distribution Point may use, for example "http,https,ldap". Default: unrestricted.
- **org.bouncycastle.x509.crl_cache_ttl** - longest time, in seconds, a downloaded CRL is cached. Default 0: until its nextUpdate.
- **org.bouncycastle.x509.max_name_constraint_ip_ranges** - largest number of iPAddress ranges the permitted name constraints of a certification path may come to hold; exceeding it fails path validation. Default 4,096.
- **org.bouncycastle.ocsp.max_response_size** - largest OCSP response, in bytes, read from a responder, by the CertPathValidator or for BCJSSE server stapling. Default 65,536.
- **org.bouncycastle.ocsp.max_response_age** - oldest, in seconds before the validation date, that an OCSP response stating no nextUpdate may be for the CertPathValidator to accept it. Default 3600.
- **org.bouncycastle.x509.max_policy_nodes** - largest number of valid-policy-tree nodes kept during certification path validation. Default 8192.
- **org.bouncycastle.x509.max_cert_path_build_nodes** - largest number of nodes the CertPathBuilder visits searching for a path. Default 262,144.
- **org.bouncycastle.x509.allow_ca_without_crl_sign** - default true: a CRL issuer certificate without a key usage extension may sign CRLs. Set to false to require the extension.
- **org.bouncycastle.x509.allow_empty_issuer_cert** - set to true to accept a certificate with an empty issuer name, as some non-PKIX profiles produce.
- **org.bouncycastle.x509.allow_absent_equiv_NULL** - set to true to treat absent and NULL signature algorithm parameters as equivalent when comparing a certificate's two signature algorithm fields.
- **org.bouncycastle.x509.ignore_repeated_extensions** - set to true to accept an extensions block (Extensions or X509Extensions) that repeats an extension, which RFC 5280 forbids.
- **org.bouncycastle.x509.allow_lenient_rfc822_name** - set to true to restore the legacy lenient parsing of rfc822Name values in name constraint checks.
- **org.bouncycastle.x509.sgp22_name_constraints** - set to true to apply the relaxed directoryName name constraint matching of GSMA SGP.22 (Remote SIM Provisioning) in place of RFC 5280's.

#### CMS, S/MIME, time-stamping and EST

- **org.bouncycastle.cms.allow_legacy_keyagree_kdf** - default true: a CMS key agreement recipient that fails with the RFC 5753 key derivation retries with the user keying material used directly as the KDF's SharedInfo, as some senders (and BC's ECMQV until 1.86) produce. Set to false to accept only the RFC 5753 form.
- **org.bouncycastle.cms.max_digest_algorithms** - largest number of distinct digest algorithms computed over the content of one SignedData. Default 0, unlimited.
- **org.bouncycastle.cms.allow_unauthenticated_cbc_mac_iv** - set to true to accept a CMS AuthenticatedData without authenticated attributes whose CBC-MAC uses a non-zero IV, as BC wrote before 1.87.
- **org.bouncycastle.mime.max_depth** - largest depth of nested multipart content the S/MIME classes will process. Default 64.
- **org.bouncycastle.tsp.allow_inconsistent_signing_time** - set to true to accept a time-stamp token whose signing-time attribute disagrees with its genTime.
- **org.bouncycastle.tsp.allowed_imprint_algorithms** - comma separated list of the digest names or OIDs TimeStampToken.validate() accepts for a message imprint. Default: TSPAlgorithms.ALLOWED.
- **org.bouncycastle.debug.est** - comma separated list of "input", "output" or "all" to print the EST traffic in that direction, for debugging.

#### OpenPGP

- **org.bouncycastle.openpgp.max_armor_header_length** - longest ASCII armor header line, in bytes, accepted. Default 4096.
- **org.bouncycastle.openpgp.max_armor_headers** - largest number of ASCII armor header lines accepted. Default 64.
- **org.bouncycastle.openpgp.strict_partial_body_length** - set to true to reject a first partial body length below 512 octets, which RFC 9580 forbids but earlier BC releases could write.
- **org.bouncycastle.openpgp.text_sig_allow_legacy_cr** - default true: a text signature over data containing a bare CR is also accepted in the form releases before 1.87 (and Sequoia 2.x) hashed. Set to false to accept only the current form.
- **org.bouncycastle.openpgp.csf_bare_cr_line_ending** - set to true to treat a bare CR as a line ending in cleartext signed messages, as releases before 1.87 did.
- **org.bouncycastle.openpgp.session_key_obfuscation** - default true: the size of an ECDH session key is obscured with padding. Set to false to disable.

#### DRBG and entropy

- **org.bouncycastle.drbg.entropysource** - class name of an EntropySourceProvider to seed the provider's DRBG from.
- **org.bouncycastle.drbg.entropy_thread** - set to true to gather entropy for the provider's DRBG on a background thread.
- **org.bouncycastle.drbg.gather_pause_secs** - pause, in seconds, between samples taken by that thread.
- **org.bouncycastle.drbg.effective_256bits_entropy** - number of bits of raw entropy taken as providing 256 bits of security when seeding. Default 282.

#### BCJSSE

BCJSSE also supports the SunJSSE jdk.tls.\* system properties, several of which are described in section 5.4. Its own properties are read as system properties only, apart from org.bouncycastle.jsse.config and org.bouncycastle.jsse.hostname_check_cn_fallback.

- **org.bouncycastle.jsse.config** - configuration string for a BouncyCastleJsseProvider created with no arguments, as for its String constructor. Default "default".
- **org.bouncycastle.jsse.hostname_check_cn_fallback** - set to true to let hostname verification fall back to the subject common name when a server certificate has no DNS subject alternative names, as SunJSSE does. By default RFC 9525 applies. Also read by the EST client's JsseDefaultHostnameAuthorizer.
- **org.bouncycastle.jsse.handshakeTimeoutMillis** - handshake timeout in milliseconds. Default 0, none.
- **org.bouncycastle.jsse.useNamedGroupsOrder** - set to true to make a TLS 1.3 server choose the key share group by its own preference order rather than the client's.
- **org.bouncycastle.jsse.client.earlyKeyShares** - the named groups a client sends key shares for in its first ClientHello; see section 5.4.
- **org.bouncycastle.jsse.client.enableDelegatedTasks**, **org.bouncycastle.jsse.server.enableDelegatedTasks** - set to true to make an SSLEngine hand out its handshake work through getDelegatedTask(). Read per SSLContext.
- **org.bouncycastle.jsse.client.enableSessionResumption**, **org.bouncycastle.jsse.server.enableSessionResumption** - default true; set to false to disable session resumption.
- **org.bouncycastle.jsse.client.acceptRenegotiation** - set to true to let a client accept a server's request to renegotiate.
- **org.bouncycastle.jsse.client.assumeOriginalHostName** - set to true to make a client socket connected by address use the address's host name as the peer host and SNI name.
- **org.bouncycastle.jsse.client.dh.minimumPrimeBits** - smallest DH prime, in bits, a client accepts from a server. Default 2048 (range 1024 to 16384).
- **org.bouncycastle.jsse.client.dh.unrestrictedGroups** - set to true to let a client accept DH groups other than the known safe ones.
- **org.bouncycastle.jsse.client.dh.disableDefaultSuites**, **org.bouncycastle.jsse.server.dh.disableDefaultSuites** - set to true to remove the finite field DH cipher suites from the defaults.
- **org.bouncycastle.jsse.client.enableTrustedCAKeysExtension**, **org.bouncycastle.jsse.server.enableTrustedCAKeysExtension** - set to true to enable the trusted_ca_keys extension.
- **org.bouncycastle.jsse.client.omitSigAlgsCertExtension**, **org.bouncycastle.jsse.server.omitSigAlgsCertExtension** - default true: the signature_algorithms_cert extension is sent only when signature schemes have been configured for it (see the next entry). Set to false to always send it.
- **org.bouncycastle.jsse.client.SignatureSchemesCert**, **org.bouncycastle.jsse.server.SignatureSchemesCert** - the signature schemes offered in signature_algorithms_cert, in the format of jdk.tls.client.SignatureSchemes.
- **org.bouncycastle.jsse.ec.disableChar2** - set to true to disable the characteristic-2 curves in TLS (also implied by org.bouncycastle.ec.disable_f2m).
- **org.bouncycastle.jsse.fips.allowRSAKeyExchange** - set to true to allow RSA key exchange in FIPS mode.
- **org.bouncycastle.jsse.keyManager.checkEKU**, **org.bouncycastle.jsse.trustManager.checkEKU** - default true: the key and trust managers check a certificate's extended key usage. Set to false to disable.
- **org.bouncycastle.jsse.server.stapling.failureLifetime** - time, in seconds, a failed OCSP fetch for server stapling is remembered before it is retried. Default 60.
- **jdk.tls.client.disableExtensions**, **jdk.tls.server.disableExtensions** - comma-separated TLS extension names (as registered by IANA, e.g. server_name) that a client leaves out of its ClientHello, or that a server ignores in a ClientHello. Unlike SunJSSE, naming supported_versions, key_share, supported_groups, signature_algorithms, cookie, pre_shared_key, psk_key_exchange_modes, early_data, extended_master_secret or renegotiation_info has no effect. Read per SSLContext.

## 4.0 Specifications

- clean room implementation of the JCE API
- light-weight cryptographic API consisting of support for
  - BlockCipher
  - BufferedBlockCipher
  - AsymmetricBlockCipher
  - BufferedAsymmetricBlockCipher
  - StreamCipher
  - BufferedStreamCipher
  - KeyAgreement
  - IESCipher
  - Digest
  - Mac
  - PBE
  - Signers
- JCE compatible framework for a Bouncy Castle provider "BC".
- JCE compatible framework for a Bouncy Castle post-quantum provider "BCPQC".

For the standards behind each format, protocol and algorithm, see [interoperability.md](interoperability.md).

### 4.1 Post-quantum transition

NIST IR 8547, *Transition to Post-Quantum Cryptography Standards* (October 2026, <https://doi.org/10.6028/NIST.IR.8547>), sets out how NIST expects the move to quantum-resistant algorithms to go, and SP 800-131A will carry the resulting approval status of each algorithm. The points that matter for a user of this library are:

- **The standardised algorithms** are ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) for signatures, and the stateful hash-based LMS/HSS and XMSS/XMSS^MT (SP 800-208). All are in the **BC** provider and under **org.bouncycastle.crypto**. HQC has been selected as a second KEM (NIST IR 8545) and FN-DSA (FIPS 206) is in development; both are provided in pre-standard form under **org.bouncycastle.pqc.crypto** and the **BCPQC** provider, and their encodings and identifiers will change when the standards are published. The other post-quantum algorithms in **BCPQC** are competition candidates and are not NIST-approved.
- **Which parameter set.** NIST recommends ML-KEM-768 as the default parameter set, and the **BC** ML-KEM and ML-DSA key pair generators use ML-KEM-768 and ML-DSA-65 when not told otherwise. Each parameter set's NIST security category (1 to 5) and classical security strength can be read from its parameters through **org.bouncycastle.crypto.params.PQCParameters**; ML-KEM-768, ML-DSA-65 and the 192-bit SLH-DSA sets are category 3. Note that ML-DSA-44 is category 2 only when the random bit generator used has at least 192 bits of security.
- **Signing randomness.** FIPS 204 (Section 3.4) and FIPS 205 (Section 9.2) make the "hedged" form of ML-DSA and SLH-DSA signing the default and recommend it wherever side-channel or fault attacks are a concern; the deterministic form is permitted for platforms without a random bit generator. In the **BC** provider `Signature.initSign(key)` signs deterministically and `Signature.initSign(key, secureRandom)` signs in the hedged form, so pass a SecureRandom to meet the NIST preference; in the light-weight API wrap the private key in a **ParametersWithRandom** when initialising **MLDSASigner** or **SLHDSASigner**.
- **Pre-hash variants.** The digest used with HASH-ML-DSA or HASH-SLH-DSA must provide at least the classical security strength of the parameter set; the pre-hash variants in this library default to SHA-512 (ML-DSA) and to SHA-256, SHA-512, SHAKE128 or SHAKE256 to match the set (SLH-DSA), and only those have object identifiers and provider support. In the light-weight API, **HashMLDSASigner** and **HashSLHDSASigner** also take any of the SHA-2, SHA-3 and SHAKE digests ACVP tests through their Digest constructors; these do not enforce the strength floor (ACVP itself pairs weaker digests with the larger parameter sets), so choosing an adequate digest is then the caller's responsibility.
- **Context strings.** FIPS 204 and FIPS 205 let a context string of up to 255 bytes be bound into a signature, for domain separation between uses of one key. In the **BC** provider it is set with `Signature.setParameter(new ContextParameterSpec(ctx))`, and in the PKIX operators by passing the **ContextParameterSpec** to **JcaContentSignerBuilder** and to `JcaContentVerifierProviderBuilder.setContext()`. The context does not appear in the signature algorithm identifier, so the two sides must agree on it out of band. The IETF profiles for certificates and CMS (RFC 9881, RFC 9882, RFC 9814) require the empty context, which is what both builders use when given none.
- **Hybrids.** NIST allows a classical scheme to be combined with a post-quantum one, with the result secure while either component is, and expects such hybrids to be a transitional measure. In TLS 1.3 and DTLS 1.3 the **BCJSSE** provider offers X25519MLKEM768 first by default and sends a key share for it, so a peer that supports it negotiates a hybrid key exchange without a round trip; the pure ML-KEM groups are available but not offered unless configured (see 5.4 for the TLS settings). Post-quantum authentication in TLS is a later step: the ML-DSA and SLH-DSA signature schemes are implemented but not enabled by default in **BCJSSE**, as the IETF code points for the stand-alone schemes are still drafts and no composite scheme has been assigned yet. For a key agreement the SP 800-56C Rev. 2 hybrid shared secret Z' = Z || T is available through **HybridValueParameterSpec** (see the Key Agreement section of 6.2), and the HPKE implementation in **org.bouncycastle.crypto.hpke** has the MLKEM768-X25519 (X-Wing), MLKEM768-P256 and MLKEM1024-P384 hybrid KEMs of draft-irtf-cfrg-concrete-hybrid-kems as well as ML-KEM alone, per draft-ietf-hpke-pq. For signatures the composite ML-DSA algorithms (RFC 10073) are in the **BC** provider, CMS and X.509 support.
- **Other protocols.** CMS (and so S/MIME) carries ML-KEM in the RFC 9629 KEMRecipientInfo and ML-DSA, SLH-DSA and the composites as signers; X.509, CRLs, OCSP, time-stamps and CMP sign with the same algorithms. MLS (RFC 9420, the bcmls jar) offers the post-quantum cipher suites of draft-ietf-mls-pq-ciphersuites - ML-KEM alone or with X25519, P-256 or P-384 for TreeKEM, and Ed25519, ECDSA or ML-DSA signatures - under placeholder code points in **MlsCipherSuite** until IANA assigns them, built on the ML-KEM and hybrid KEMs of draft-ietf-hpke-pq in **org.bouncycastle.crypto.hpke**. OpenPGP (the bcpg jar) implements RFC 9980: the ML-DSA-65+Ed25519 and ML-DSA-87+Ed448 composite signature algorithms, the SLH-DSA-SHAKE-128s, -128f and -256s signature algorithms and the ML-KEM-768+X25519 and ML-KEM-1024+X448 composite encryption algorithms, on v6 keys. SSH key exchange (mlkem768x25519-sha256) and IKEv2 are also on NIST's list of protocols to move; this library provides only key-format support for SSH and no IKE.
- **Stateful hash-based signatures** (LMS/HSS, XMSS/XMSS^MT) are approved for uses such as software and firmware signing where the one-time keys can be managed, not for general use; the private key must never sign twice with the same index, and the library's key types record and check their position.
- **Dates.** NIST deprecates the quantum-vulnerable public-key algorithms (RSA, DSA, DH, ECDSA, ECDH, EdDSA and the KEMs and key agreements built on them) after 2030 and disallows them after 2035, except for "legacy use" - verifying signatures and decrypting data protected earlier. These are NIST dates and bind the approval status of an algorithm in NIST guidance, including FIPS 140 validation; they are not a legal deadline for an application. The US federal deadlines are separate and come from Executive Order 14412 (22 June 2026, <https://www.whitehouse.gov/presidential-actions/2026/06/securing-the-nation-against-advanced-cryptographic-attacks/>), which requires federal high value assets and high impact systems (national security systems excepted) to move key establishment to post-quantum cryptography by 31 December 2030 and digital signatures by 31 December 2031, with OMB M-26-15 setting out the migration schedule; OMB M-26-15 also requires US federal systems to support TLS 1.3 by 2 January 2030. Key establishment moves first because recorded traffic can be decrypted later. **org.bouncycastle.crypto.constraints.QuantumVulnerableConstraint** applies the NIST timetable in the light-weight API and the **BC** provider, or refuses the algorithms now for new protection or altogether, and the org.bouncycastle.constraints.quantum_vulnerable property installs it without code (see 5.7); a **BitsOfSecurityConstraint** of 192 or 256 refuses the weaker parameter sets of the post-quantum algorithms along with the weaker classical ones.
- **Symmetric algorithms** are not affected by the transition. AES, the SHA-2 and SHA-3 families and Ascon (SP 800-232) remain approved; SHA-224, SHA-512/224, SHA3-224 and two-key Triple DES provide 112 bits of security and are disallowed under SP 800-131A after 2030, and SHA-1 is already deprecated.

## 5.0 Light-weight API

This API has been specifically developed for those circumstances where the rich API and integration requirements of the JCE are not required.

However as a result, the light-weight API requires more effort and understanding on the part of a developer to initialise and utilise the algorithms.

### 5.1 Example

To utilise the light-weight API in a program, the fundamentals are as follows;


        /*
         * This will use a supplied key, and encrypt the data
         * This is the equivalent of DES/CBC/PKCS5Padding
         */
        BlockCipher engine = new DESEngine();
        BufferedBlockCipher cipher = new PaddedBlockCipher(new CBCCipher(engine));

        byte[] key = keyString.getBytes();
        byte[] input = inputString.getBytes();

        cipher.init(true, new KeyParameter(key));

        byte[] cipherText = new byte[cipher.getOutputSize(input.length)];
        
        int outputLen = cipher.processBytes(input, 0, input.length, cipherText, 0);
        try
        {
            cipher.doFinal(cipherText, outputLen);
        }
        catch (CryptoException ce)
        {
            System.err.println(ce);
            System.exit(1);
        }

### 5.2 Algorithms

The light-weight API has built in support for the following:

#### Symmetric (Block)

The base interface is **BlockCipher** and has the following implementations which match the modes the block cipher can be operated in.

| Name                      | Constructor                       | Notes                                     |
|---------------------------|-----------------------------------|-------------------------------------------|
| **BufferedBlockCipher**   | BlockCipher                       |                                           |
| **CBCBlockCipher**        | BlockCipher                       |                                           |
| **CFBBlockCipher**        | BlockCipher, block size (in bits) |                                           |
| **GCFBlockCipher**        | BlockCipher                       | GOST CFB mode with CryptoPro key meshing. |
| **EAXBlockCipher**        | BlockCipher                       |                                           |
| **OCBBlockCipher**        | BlockCipher                       |                                           |
| **OFBBlockCipher**        | BlockCipher, block size (in bits) |                                           |
| **SICBlockCipher**        | BlockCipher, block size (in bits) | Also known as CTR mode                    |
| **KCTRBlockCipher**       | BlockCipher, block size (in bits) | DSTU7624 CTR mode                         |
| **OpenPGPCFBBlockCipher** | BlockCipher                       |                                           |
| **GOFBBlockCipher**       | BlockCipher                       | GOST OFB mode                             |

The base interface for AEAD (Authenticated Encryption Associated Data) modes is **AEADBlockCipher** and has the following implemenations.

| Name                  | Constructor | Notes                                               |
|-----------------------|-------------|-----------------------------------------------------|
| **CCMBlockCipher**    | BlockCipher | Packet mode - requires all data up front.           |
| **EAXBlockCipher**    | BlockCipher |                                                     |
| **CCMBlockCipher**    | BlockCipher | Packet mode - requires all data up front.           |
| **GCMBlockCipher**    | BlockCipher | Packet mode - NIST SP 800-38D.                      |
| **GCMSIVBlockCipher** | BlockCipher | Packet mode - RFC 8452.                             |
| **KCCMBlockCipher**   | BlockCipher | DSTU 7624 Packet mode - requires all data up front. |
| **OCBBlockCipher**    | BlockCipher |                                                     |
| **ChaCha20Poly1305**  | AEADCipher  |                                                     |

**BufferedBlockCipher** has a further sub-classes

| Name                          | Constructor | Notes                                                                  |
|-------------------------------|-------------|------------------------------------------------------------------------|
| **PaddedBufferedBlockCipher** | BlockCipher | a buffered block cipher that can use padding - default PKCS5/7 padding |
| **CTSBlockCipher**            | BlockCipher | Cipher Text Stealing                                                   |
| **NISTCTSBlockCipher**        | BlockCipher | Cipher Text Stealing - NIST mode set.                                  |

The following paddings can be used with the PaddedBufferedBlockCipher.

| Name              | Description                              |
|-------------------|------------------------------------------|
| PKCS7Padding      | PKCS7/PKCS5 padding                      |
| ISO10126d2Padding | ISO 10126-2 padding                      |
| X932Padding       | X9.23 padding                            |
| ISO7816d4Padding  | ISO 7816-4 padding (ISO 9797-1 scheme 2) |
| ZeroBytePadding   | Pad with Zeros (not recommended)         |

The following cipher engines are implemented that can be used with the above modes.

| Name                    | KeySizes (in bits) | Block Size                                  | Notes                                         |
|-------------------------|--------------------|---------------------------------------------|-----------------------------------------------|
| **AESEngine**           | 0 .. 256           | 128 bit                                     |                                               |
| **AESWrapEngine**       | 0 .. 256           | 128 bit                                     | Implements FIPS AES key wrapping              |
| **AESWrapPadEngine**    | 0 .. 256           | 128 bit                                     | Implements RFC 5649 key wrapping with padding |
| **AsconAEAD128**        | 128                | 128 bit                                     | AEAD cipher, SP 800-232                       |
| **AsconEngine**         | 128                | 128 bit                                     | AEAD cipher, pre-standard Ascon v1.2 (deprecated) |
| **ARIAEngine**          | 128, 192, 256      | 128 bit                                     |                                               |
| **ARIAWrapEngine**      | 128, 192, 256      | 128 bit                                     | RFC 3394 style key wrapping                   |
| **BlowfishEngine**      | 0 .. 448           | 64 bit                                      |                                               |
| **CamelliaEngine**      | 128, 192, 256      | 128 bit                                     |                                               |
| **CamelliaWrapEngine**  | 128, 192, 256      | 128 bit                                     |                                               |
| **CAST5Engine**         | 0 .. 128           | 64 bit                                      |                                               |
| **CAST6Engine**         | 0 .. 256           | 128 bit                                     |                                               |
| **DESEngine**           | 64                 | 64 bit                                      |                                               |
| **DESedeEngine**        | 128, 192           | 64 bit                                      |                                               |
| **DESedeWrapEngine**    | 128, 192           | 64 bit                                      | Implements Draft IETF DESede key wrapping     |
| **DSTU7624Engine**      | 128, 256, 512      | 128/256/512 bit                             | DSTU7624 Block Cipher                         |
| **DSTU7624WrapEngine**  | 128, 256, 512      | 128/256/512 bit                             | DSTU7624 key wrapper                          |
| **ElephantEngine**      | 128                | 128 bit                                     | AEAD Cipher                                   |
| **GiftCofbEngine**      | 128                | 128 bit                                     | AEAD Cipher                                   |
| **GOST28147Engine**     | 256                | 64 bit                                      | Has a range of S-boxes                        |
| **GOST3412_2015Engine** | 256                | 128 bit                                     |                                               |
| **IDEAEngine**          | 128                | 64 bit                                      |                                               |
| **ISAPEngine**          | 128                | 128 bit                                     | AEAD Cipher                                   |
| **LEAEngine**           | 128                | 128/192/256 bit                             |                                               |
| **NoekeonEngine**       | 128                | 128 bit                                     |                                               |
| **PhotonBeetleEngine**  | 128                | 128 bit                                     | AEAD Cipher                                   |
| **RC2Engine**           | 0 .. 1024          | 64 bit                                      |                                               |
| **RC532Engine**         | 0 .. 128           | 64 bit                                      | Uses a 32 bit word                            |
| **RC564Engine**         | 0 .. 128           | 128 bit                                     | Uses a 64 bit word                            |
| **RC6Engine**           | 0 .. 256           | 128 bit                                     |                                               |
| **RijndaelEngine**      | 0 .. 256           | 128 bit, 160 bit, 192 bit, 224 bit, 256 bit |                                               |
| **RomulusEngine**       | 128                | 128 bit                                     | AEAD Cipher                                   |
| **SEEDEngine**          | 128                | 128 bit                                     |                                               |
| **SEEDWrapEngine**      | 128                | 128 bit                                     |                                               |
| **Shacal2Engine**       | 512                | 256 bit                                     |                                               |
| **SerpentEngine**       | 128, 192, 256      | 128 bit                                     |                                               |
| **SkipjackEngine**      | 0 .. 128           | 64 bit                                      |                                               |
| **SM4Engine**           | 128                | 128 bit                                     |                                               |
| **SparkleEngine**       | 128                | 128 bit                                     | AEAD Cipher                                   |
| **TEAEngine**           | 128                | 64 bit                                      |                                               |
| **ThreefishEngine**     | 256/512/1024       | 256 bit/512 bit/1024 bit                    | Tweakable block cipher                        |
| **TwofishEngine**       | 128, 192, 256      | 128 bit                                     |                                               |
| **XoodyakEngine**       | 128                | 128 bit                                     | AEAD Cipher                                   |
| **XTEAEngine**          | 128                | 64 bit                                      |                                               |

The following additional key wrapping algorithms are also available: RFC3211WrapEngine, RFC3394WrapEngine, and RFC5649WrapEngine.

#### Symmetric (Stream)

The base interface is **StreamCipher** and has the following implementations which match the modes the stream cipher can be operated in.

| Name                  | Constructor | Notes |
|-----------------------|-------------|-------|
| **BlockStreamCipher** | BlockCipher |       |

The following cipher engines are implemented that can be used with the above modes.

| Name                 | KeySizes (in bits) | Notes                                         |
|----------------------|--------------------|-----------------------------------------------|
| **RC4Engine**        | 40 .. 2048         |                                               |
| **HC128Engine**      | 128                |                                               |
| **HC256Engine**      | 256                |                                               |
| **ChaChaEngine**     | 128/256            | 64 bit IV                                     |
| **ChaCha7539Engine** | 256                | 96 bit IV, the RFC 7539/8439 form of ChaCha20 |
| **Salsa20Engine**    | 128/256            | 64 bit IV                                     |
| **XSalsa20Engine**   | 256                | 192 bit IV                                    |
| **XChaCha20Engine**  | 256                | 192 bit IV                                    |
| **ISAACEngine**      | 32 .. 8192         |                                               |
| **VMPCEngine**       | 8 .. 6144          |                                               |
| **VMPCKSA3Engine**   | 8 .. 6144          |                                               |
| **Grainv1Engine**    | 80                 | 64 bit IV                                     |
| **Grain128Engine**   | 128                | 96 bit IV                                     |
| **Zuc128Engine**     | 128                | 128 bit IV                                    |
| **Zuc256Engine**     | 256                | 200 bit IV                                    |

#### Block Asymmetric

The base interface is **AsymmetricBlockCipher** and has the following implementations which match the modes the cipher can be operated in.

| Name                              | Constructor           | Notes     |
|-----------------------------------|-----------------------|-----------|
| **BufferedAsymmetricBlockCipher** | AsymmetricBlockCipher |           |
| **OAEPEncoding**                  | AsymmetricBlockCipher |           |
| **PKCS1Encoding**                 | AsymmetricBlockCipher |           |
| **ISO9796d1Encoding**             | AsymmetricBlockCipher | ISO9796-1 |

The following cipher engines are implemented that can be used with the above modes.

| Name              | KeySizes (in bits)                               | Notes |
|-------------------|--------------------------------------------------|-------|
| **RSAEngine**     | any multiple of 8 large enough for the encoding. |       |
| **ElGamalEngine** | any multiple of 8 large enough for the encoding. |       |
| **NTRUEngine**    | any multiple of 8 large enough for the encoding. |       |

The following asymmetric ciphers are also supported and allow variable block sizes:

- IESEngine
- SM2Engine
- SM9Engine (SM9 identity-based encryption, GM/T 0044.4-2025, clause 7)

For SM4-CBC use `new SM9Engine(SM9Engine.Mode.SM4_CBC)` at both ends. The IV is all zeroes and is omitted from C2. The raw ciphertext (`C1 || C3 || C2`) carries no mode identifier. C1 contains the 64 bytes of the two coordinates without a point prefix. The no-argument constructor and `Mode.SM4` use SM4-ECB. Both SM4 modes require at least 16 bytes of plaintext.

#### Digest

The base interface is **Digest** and has the following implementations

| Name                        | Output (in bits)                       | Notes                                                                                     |
|-----------------------------|----------------------------------------|-------------------------------------------------------------------------------------------|
| **AsconHash256**            | 256                                    | SP 800-232                                                                                |
| **AsconXof128**             | XOF                                    | SP 800-232                                                                                |
| **AsconCXof128**            | XOF                                    | SP 800-232, with a customization string                                                   |
| **AsconDigest**             | 256                                    | pre-standard Ascon v1.2 (deprecated)                                                      |
| **AsconXof**                | XOF                                    | pre-standard Ascon v1.2 (deprecated)                                                      |
| **Blake2bDigest**           | 224, 256, 384, 512                     |                                                                                           |
| **Blake2bpDigest**          | 512                                    |                                                                                           |
| **Blake2sDigest**           | 128, 160, 224, 256                     |                                                                                           |
| **Blake2spDigest**          | 256                                    |                                                                                           |
| **Blake2xsDigest**          | XOF                                    |                                                                                           |
| **Blake3Digest**            | 224, 256, 384, 512                     |                                                                                           |
| **CSHAKEDigest**            | XOF                                    | SP 800-185, based on SHAKE128/SHAKE256                                                    |
| **DSTU7564Digest**          | 256, 384, 512                          |                                                                                           |
| **ISAPDigest**              | 256                                    |                                                                                           |
| **Kangaroo**                | XOF                                    | Built on Keccak-p                                                                         |
| **KeccakDigest**            | 224, 256, 288, 384, 512                |                                                                                           |
| **MD2Digest**               | 128                                    |                                                                                           |
| **MD4Digest**               | 128                                    |                                                                                           |
| **MD5Digest**               | 128                                    |                                                                                           |
| **ParallelHash**            | XOF                                    | XOF based on cSHAKE (SP 800-185).                                                         |
| **PhotonBeetleDigest**      | 256                                    |                                                                                           |
| **RipeMD128Digest**         | 128                                    | basic RipeMD                                                                              |
| **RipeMD160Digest**         | 160                                    | enhanced version of RipeMD                                                                |
| **RipeMD256Digest**         | 256                                    | expanded version of RipeMD128                                                             |
| **RipeMD320Digest**         | 320                                    | expanded version of RipeMD160                                                             |
| **RomulusDigest**           | 256                                    |                                                                                           |
| **SHA1Digest**              | 160                                    |                                                                                           |
| **SHA224Digest**            | 224                                    | FIPS 180-2                                                                                |
| **SHA256Digest**            | 256                                    | FIPS 180-2                                                                                |
| **SHA384Digest**            | 384                                    | FIPS 180-2                                                                                |
| **SHA512Digest**            | 512                                    | FIPS 180-2                                                                                |
| **SHA512tDigest**           | SHA-512/t, any multiple of 8 up to 376 | FIPS 180-4                                                                                |
| **SHA3Digest**              | 224, 256, 384, 512                     |                                                                                           |
| **SHAKEDigest**             | 128, 256                               | cSHAKE primitive also supported.                                                          |
| **SkeinDigest**             | any byte length                        | 256 bit, 512 bit and 1024 state sizes. Additional parameterisation using SkeinParameters. |
| **SM3Digest**               | 256                                    | The SM3 Digest.                                                                           |
| **SparkleDigest**           | 256                                    |                                                                                           |
| **TigerDigest**             | 192                                    | The Tiger Digest.                                                                         |
| **TupleHash**               | XOF                                    | XOF based on cSHAKE (SP 800-185).                                                         |
| **GOST3411Digest**          | 256                                    | The GOST-3411 Digest.                                                                     |
| **GOST3411_2012_256Digest** | 256                                    | The GOST-3411-2012-256 Digest.                                                            |
| **GOST3411_2012_512Digest** | 512                                    | The GOST-3411-2012-512 Digest.                                                            |
| **WhirlpoolDigest**         | 512                                    | The Whirlpool Digest.                                                                     |
| **Haraka256Digest**         | 256                                    | Haraka V2 - 256 bit input version.                                                        |
| **Haraka512Digest**         | 256                                    | Haraka V2 - 512 bit input version.                                                        |
| **XoodyakDigest**           | 256                                    |                                                                                           |

#### MAC

The base interface is **Mac** and has the following implementations

| Name                  | Output (in bits)                                 | Notes                                                                                             |
|-----------------------|--------------------------------------------------|---------------------------------------------------------------------------------------------------|
| **Blake3Mac**         | 256 bits                                         |                                                                                                   |
| **CBCBlockCipherMac** | blocksize/2 unless specified                     |                                                                                                   |
| **CFBBlockCipherMac** | blocksize/2, in CFB 8 mode, unless specified     |                                                                                                   |
| **CMac**              | 24 to cipher block size bits                     | Usable with block ciphers, NIST SP 800-38B.                                                       |
| **GMac**              | 32 to 128 bits                                   | Usable with GCM mode ciphers, defined for AES, NIST SP 800-38D.                                   |
| **KGMac**             | 32 to 128 bits                                   | GMac variant for use with KGCM mode ciphers (DSTU 7624)                                           |
| **GOST28147Mac**      | 32 bits                                          |                                                                                                   |
| **ISO9797Alg3Mac**    | multiple of 8 bits up to underlying cipher size. |                                                                                                   |
| **KMAC**              | arbitrary                                        | NIST SP 800-185, based on SHAKE128/SHAKE256                                                       |
| **HMac**              | digest length                                    |                                                                                                   |
| **DSTU7564**          | 256, 384, 512 bits                               |                                                                                                   |
| **DSTU7624**          | 128, 256, 512 bits                               |                                                                                                   |
| **Poly1305**          | 128 bits                                         | Usable with 128 bit block ciphers. Use Poly1305KeyGenerator to generate keys.                     |
| **SkeinMac**          | any byte length                                  | 256 bit, 512 bit and 1024 state size variants. Additional parameterisation using SkeinParameters. |
| **SipHash**           | 64 bits                                          |                                                                                                   |
| **SipHash128**        | 128 bits                                         |                                                                                                   |
| **VMPCMac**           | 160 bits                                         |                                                                                                   |
| **Zuc128Mac**         | 32 bits                                          |                                                                                                   |
| **Zuc256Mac**         | 32, 64, 128 bits                                 |                                                                                                   |

#### PBE and Password Hashing

The base class is **PBEParametersGenerator** and has the following sub-classes

| Name                              | Constructor | Notes                     |
|-----------------------------------|-------------|---------------------------|
| **PKCS5S1ParametersGenerator**    | Digest      |                           |
| **PKCS5S2ParametersGenerator**    |             | Uses SHA1/Hmac as defined |
| **PKCS12ParametersGenerator**     | Digest      |                           |
| **OpenSSLPBEParametersGenerator** |             | Uses MD5 as defined       |

The following password hashing schemes are supported:

| Name              | Constructor | Notes |
|-------------------|-------------|-------|
| **Argon2**        |             |       |
| **BCrypt**        |             |       |
| **OpenBSDBcyrpt** |             |       |
| **SCrypt**        |             |       |

#### IESCipher

The IES cipher is based on the one described in IEEE P1363a (draft 10), for use with either traditional Diffie-Hellman or Elliptic Curve Diffie-Hellman.

**Note:** At the moment this is still a draft, don't use it for anything that may be subject to long term storage, the key values produced may well change as the draft is finalised.

#### Commitments

The base class is **Committer** and has the following sub-classes

| Name              | Notes                                                                 |
|-------------------|-----------------------------------------------------------------------|
| **HashCommitter** | Hash commitment algorithm described in Usenix RPC MixNet Paper (2002) |

#### Key Agreement

Two versions of Diffie-Hellman key agreement are supported, the basic version, and one for use with long term public keys. Two versions of key agreement using Elliptic Curve cryptography are also supported, standard Diffie-Hellman key agreement and standard key agreement with co-factors.

Agreement using the RFC 7748 Montgomery curve functions is provided by **X25519Agreement** and **X448Agreement**, MQV and unified-model variants are available for both Diffie-Hellman and EC, SM2 key exchange is supported by **SM2KeyExchange**, and the identity-based SM9 key exchange (GM/T 0044.3-2025) by **SM9KeyExchange**. Password-authenticated key establishment is provided by the J-PAKE, EC-J-PAKE, SRP-6a, and Owl protocols in subpackages of **org.bouncycastle.crypto.agreement**.

The agreement APIs are in the **org.bouncycastle.crypto.agreement** package. Classes for generating Diffie-Hellman parameters can be found in the **org.bouncycastle.crypto.params** and **org.bouncycastle.crypto.generators** packages.

#### Key Encapsulation Mechanisms

The first non-post-quantum set use the **EncapsulatedSecretGenerator** and **EncapsulatedSecretExtractor** interfaces.

| Name      | Notes                                                                                             |
|-----------|---------------------------------------------------------------------------------------------------|
| **RSA**   | RSA-KEM from ISO 18033-2, implemented in **RSAKEMExtractor** and **RSAKEMGenerator**              |
| **ECIES** | ECIES-KEM from ISO 18033-2, implemented in **ECIESKEMExtractor** and **ECIESKEMGenerator**        |
| **SAKKE** | Sakai-Kasahara KEM from RFC 6508, implemented in **SAKKEKEMSGenerator** and **SAKKEKEMExtractor** |
| **SM9**   | SM9 identity-based KEM from GM/T 0044.4-2025, clause 6, implemented in **SM9KEMGenerator** and **SM9KEMExtractor** |

The second, post-quantum set also use **EncapsulatedSecretGenerator** and **EncapsulatedSecretExtractor**.

|                      |                             |                                                                                                                    |                                                                 |
|----------------------|-----------------------------|--------------------------------------------------------------------------------------------------------------------|-----------------------------------------------------------------|
| Name                 | Security Strength (in bits) | Implementations                                                                                                    | Notes                                                           |
| **BIKE**             | 128-256.                    | **BIKEKEMGenerator**, **BIKEKEMExtractor**                                                                         | NIST Round 4 candidate, not selected                            |
| **Classic McEliece** | 128-256.                    | **CMCEKEMGenerator**, **CMCEKEMExtractor**                                                                         | NIST Round 4 candidate, not selected by NIST; standardised in ISO/IEC 18033-2|
| **FrodoKEM**         | 128-256.                    | **FrodoKEMGenerator**, **FrodoKEMExtractor**                                                                       |                                                                 |
| **HQC**              | 128-256.                    | **HQCKEMGenerator**, **HQCKEMExtractor**                                                                           | Selected for standardisation (NIST IR 8545); the HQC FIPS is in development|
| **ML-KEM**           | 128-256.                    | **MLKEMGenerator**, **MLKEMExtractor**                                                                             | FIPS 203 (final standard); NIST recommends ML-KEM-768 as the default parameter set|
| **NTRU**             | 128-256.                    | **NTRUKEMGenerator**, **NTRUKEMExtractor**                                                                         |                                                                 |
| **NTRU+**            | 128-256.                    | **NTRUPlusKEMGenerator**, **NTRUPlusKEMExtractor**                                                                 | KpqC competition                                                |
| **NTRU Prime**       | 128-256.                    | **NTRULPRimeKEMGenerator**, **NTRULPRimeKEMExtractor**<br>**SNTRUPrimeKEMGenerator**, **SNTRUPrimeKEMExtractor** |                                                                 |
| **SABER**            | 128-256.                    | **SABERKEMGenerator**, **SABERKEMExtractor**                                                                       |                                                                 |
| **SMAUG-T**          | 128-256.                    | **SmaugTKEMGenerator**, **SmaugTKEMExtractor**                                                                     | KpqC competition                                                |
| **X-Wing**           | 128\.                       | **XWingKEMGenerator**, **XWingKEMExtractor**                                                                       | Hybrid of X25519 and ML-KEM-768 (draft-connolly-cfrg-xwing-kem-11) |

The standardised versions of Classic McEliece, FrodoKEM, and ML-KEM are implemented under **org.bouncycastle.crypto.kems**; the Classic McEliece implementation there covers the parameter sets standardised in ISO/IEC 18033-2:2006/Amd 2 (including the pc/pcf plaintext-confirmation variants).

#### Signers

DSA, ECDSA, Ed25519 and Ed448 (RFC 8032), BIP-340 Schnorr, SM2, SM9 (identity-based, GM/T 0044.2-2025, **SM9Signer**), ISO-9796-2, GOST-3410-94, GOST-3410-2001, GOST-3410-2012, DSTU-4145-2002, RSA-PSS, and BLS12-381 signatures (draft-irtf-cfrg-bls-signature, with the scheme classes in **org.bouncycastle.crypto.bls**) are supported by the **org.bouncycastle.crypto.signers** package. Note: as these are light weight classes, if you need to use SHA1 or GOST-3411 (as defined in the relevant standards) you'll also need to make use of the appropriate digest class in conjunction with these. Classes for generating DSA and ECDSA parameters can be found in the **org.bouncycastle.crypto.params** and **org.bouncycastle.crypto.generators** packages. The standardised post-quantum signature algorithms - ML-DSA (FIPS 204), SLH-DSA (FIPS 205) and the stateful hash-based LMS/HSS and XMSS/XMSS^MT (SP 800-208) - are provided under **org.bouncycastle.crypto.signers** with their parameters under **org.bouncycastle.crypto.params**; the candidates still in NIST's processes (Falcon, and the additional-signatures round candidates FAEST, Mayo, MQOM, QR-UOV, SDitH, Snova, SQIsign and UOV) and the KpqC competition signatures AIMer and HAETAE are provided under **org.bouncycastle.pqc.crypto**. See the post-quantum transition section (4.1) for which of these NIST recommends and for what.

### 5.3 Elliptic Curve Transforms.

The org.bouncycastle.crypto.ec package contains implementations for a variety of EC cryptographic transforms such as EC ElGamal.

Hashing to elliptic curves (RFC 9380) is provided by the **org.bouncycastle.crypto.hash2curve** package: **HashToEllipticCurve** for the hash_to_curve and encode_to_curve operations, **HashToField** and the expand_message functions, and **OPRFHashToScalar** for the RFC 9497 HashToScalar. **HashToCurveProfile** names the supported suites: P256_XMD:SHA-256_SSWU, P384_XMD:SHA-384_SSWU, P521_XMD:SHA-512_SSWU, curve25519_XMD:SHA-512_ELL2 and BLS12381G1_XMD:SHA-256_SSWU (the BLS12-381 G2 suite used by the BLS signature scheme is in **org.bouncycastle.crypto.bls**).

### 5.4 TLS/DTLS

The org.bouncycastle.tls package (the bctls jar) contains implementations of TLS 1.0 to 1.3 and DTLS 1.0, 1.2 and 1.3, with the **BCJSSE** provider in org.bouncycastle.jsse offering them through the JSSE API. The ML-KEM hybrid groups of RFC 10024 (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) and the pure ML-KEM groups of draft-ietf-tls-mlkem (MLKEM512/768/1024) are supported for TLS 1.3 and DTLS 1.3 key exchange, and the ML-DSA and SLH-DSA signature schemes of draft-ietf-tls-mldsa and draft-ietf-tls-slhdsa for authentication.

Post-quantum key exchange in TLS:

- In the low-level API the client's `getSupportedGroups()` and the server's `getSupportedGroups()` return the groups offered; **DefaultTlsClient** and **DefaultTlsServer** list the classical groups only, so an application overrides them to add the ML-KEM groups. The client's `getEarlyKeyShareGroups()` names the groups a key share is sent for in the first ClientHello; by default it is X25519MLKEM768, if offered, plus one classical group.
- In **BCJSSE** the default group list is X25519MLKEM768, x25519, x448, secp256r1, secp384r1, secp521r1, ...; the client sends key shares for X25519MLKEM768 and x25519. The list is set with the `jdk.tls.namedGroups` system property or `BCSSLParameters.setNamedGroups()`, the key shares with the `org.bouncycastle.jsse.client.earlyKeyShares` property or `BCSSLParameters.setEarlyKeyShares()`, and a server selects from the client's list in the server's own order of preference when `BCSSLParameters.setUseNamedGroupsOrder(true)` or the `org.bouncycastle.jsse.useNamedGroupsOrder` property is set. The pure ML-KEM groups are not offered unless named in the list. A peer that does not support the hybrid group falls back to the classical key share without a HelloRetryRequest.
- The ML-DSA and SLH-DSA signature schemes are off by default in **BCJSSE** and enabled with the `jdk.tls.client.SignatureSchemes` / `jdk.tls.server.SignatureSchemes` properties or `BCSSLParameters.setSignatureSchemes()`.
- The **BCJSSE** `SSLEngine` can hand out handshake work as delegated tasks when the `org.bouncycastle.jsse.client.enableDelegatedTasks` (client mode) or `org.bouncycastle.jsse.server.enableDelegatedTasks` (server mode) system property is `true` when the `SSLContext` is initialised (both default to `false`, so the work runs inside `wrap()`/`unwrap()`). Each task covers one inbound handshake message - its processing, including `TrustManager` certificate validation, `KeyManager` key selection, key agreement and signatures, and the response flight it triggers - or the initial ClientHello; `wrap()`/`unwrap()` report `NEED_TASK` until the task has been run. Record protection is always done in `wrap()`/`unwrap()`.

### 5.5 Deterministic Random Bit Generators (DRBG) and SecureRandom wrappers

The org.bouncycastle.crypto.prng package contains implementations for a variety of bit generators including those from SP 800-90A and X9.31, as well as builders for SecureRandom objects based around them.

In the provider, the "DEFAULT" and "NONCEANDIV" SecureRandom implementations accept java.security.DrbgParameters on Java 9 and later: SecureRandom.getInstance() given a DrbgParameters.Instantiation creates a DRBG of its own with the requested security strength, capability and personalization string, nextBytes() and reseed() take DrbgParameters.NextBytes and DrbgParameters.Reseed for additional input and prediction resistance, and "DEFAULT" is also registered as "DRBG". An instance created without parameters uses the shared DRBG as before.

### 5.6 ASN.1 package

The light-weight API has direct interfaces into a package capable of reading and writing DER-encoded ASN.1 objects and for the generation of X.509 V3 certificate objects and PKCS12 files. BER InputStream and OutputStream classes are provided as well.

### 5.7 Crypto services constraints

The light-weight API can be told which algorithms it may use. When a cipher, digest, MAC, signer, KEM, key agreement or key pair generator is created or initialised it describes itself to **org.bouncycastle.crypto.CryptoServicesRegistrar.checkConstraints()** as a **CryptoServiceProperties**: a service name (such as "RSA", "ECDSA", "ML-KEM" or "RSAKeyGen"), the bits of security it provides, its key or parameters, and a **CryptoServicePurpose** - KEYGEN, SIGNING, VERIFYING, ENCRYPTION, DECRYPTION, AGREEMENT, AUTHENTICATION, VERIFICATION, PRF or ANY. The installed **CryptoServicesConstraints** either accepts the service or throws the unchecked **CryptoServiceConstraintsException**. The post-quantum algorithms report the classical security strength NIST assigns to their parameter set, and a hash an algorithm builds internally (the SHAKE inside ML-DSA, say) reports the purpose INTERNAL and is not checked on its own.

A constraint is installed for the whole JVM with `CryptoServicesRegistrar.setServicesConstraints(constraint)`, and `setServicesConstraints(null)` removes it; under a security manager this needs the **CryptoServicesPermission** "constraints". Because the **BC** provider is built on the light-weight API the constraint applies to it too: a service refused at initialisation surfaces from the JCA call (for example `Signature.initSign()`) as a CryptoServiceConstraintsException, and a provider instance constructed while a constraint is in force omits, or fails to instantiate, services the constraint refuses outright.

The ready-made constraints are in org.bouncycastle.crypto.constraints, and each takes an optional set of service names to leave unchecked:

- **BitsOfSecurityConstraint** refuses any service providing fewer than the given bits of security.
- **LegacyBitsOfSecurityConstraint** applies one minimum to new protection and a lower one (default 0) to verification and decryption, so older keys can still be used to check and read what they protected.
- **LoggingConstraint** refuses nothing and logs every service at level INFO, through the java.util.logging logger named for **ServicesConstraint**.
- **QuantumVulnerableConstraint** applies to the quantum-vulnerable public-key algorithms only - RSA, DSA, DH and MQV, the EC schemes (ECDSA, ECDH, EC MQV, ECIES, SM2, GOST and DSTU 4145), Ed25519/Ed448, X25519/X448, ElGamal, Cramer-Shoup, Naccache-Stern and the KEMs and key agreements built on them. Following the NIST tables, the Edwards and Montgomery curve schemes count as quantum-vulnerable. The post-quantum and symmetric algorithms are never affected. `ConstraintUtils.isQuantumVulnerable()` exposes the classification for use in a constraint of your own. The constraint has four forms:
  - `new QuantumVulnerableConstraint()` applies the NIST IR 8547 timetable. The algorithms are allowed until the end of 2030, logged from 2031, and from 2036 refused for anything but verification and decryption, the SP 800-131A "legacy use". Other dates can be passed to the constructor.
  - `QuantumVulnerableConstraint.logOnly()` logs every use and refuses nothing, which is useful for an inventory.
  - `QuantumVulnerableConstraint.legacyUseOnly()` refuses key generation, signing, encryption and key agreement, and allows verification and decryption.
  - `QuantumVulnerableConstraint.rejectAll()` refuses every use, verification and decryption included.

  A service that reports the purpose ANY (ECIESKeyEncapsulation does) cannot be told from legacy use. It is allowed where legacy use is allowed and refused by `rejectAll()`. Note also that a hybrid is not treated as a unit: the classical half of X-Wing, the composite ML-DSA signatures and similar constructions is checked as itself, so `legacyUseOnly()` and `rejectAll()` refuse them too, unless that half's service name is in the exceptions set.

Any other policy is a class implementing CryptoServicesConstraints, usually by extending ServicesConstraint to reuse its handling of the exceptions set.

A default constraint can be set without code through the **org.bouncycastle.constraints.quantum_vulnerable** system or security property (`Properties.CONSTRAINTS_QUANTUM_VULNERABLE`). It is read once, when CryptoServicesRegistrar is loaded, and takes the values "nist", "log", "legacy", "reject" or "none". "none" is the default, so out of the box no constraint is applied. An unrecognised value is logged as a warning and ignored. A constraint installed this way cannot be replaced by `setServicesConstraints()` unless **org.bouncycastle.constraints.allow_override** (`Properties.CONSTRAINTS_ALLOW_OVERRIDE`) is set to "true"; otherwise the attempt is logged and ignored.

## 6.0 Bouncy Castle Provider

The Bouncy Castle provider is a JCE compliant provider that is a wrapper built on top of the light-weight API. The main provider is referred to with the name "BC", the post quantum provider is indicated by "BCPQC".

The advantage for writing application code that uses the provider interface to cryptographic algorithms is that the actual provider used can be selected at run time. This is extremely valuable for applications that may wish to make use of a provider that has underlying hardware for cryptographic computation, or where an application may have been developed in an environment with cryptographic export controls.

### 6.1 Example

To utilise the JCE provider in a program, the fundamentals are as follows;


        /*
         * This will generate a random key, and encrypt the data
         */
        Key     key;
        KeyGenerator    keyGen;
        Cipher      encrypt;

        Security.addProvider(new BouncyCastleProvider());

        try
        {
            // "BC" is the name of the BouncyCastle provider
            keyGen = KeyGenerator.getInstance("DES", "BC");
            keyGen.init(new SecureRandom());

            key = keyGen.generateKey();

            encrypt = Cipher.getInstance("DES/CBC/PKCS5Padding", "BC");
        }
        catch (Exception e)
        {
            System.err.println(e);
            System.exit(1);
        }

        encrypt.init(Cipher.ENCRYPT_MODE, key);

        bOut = new ByteArrayOutputStream();
        cOut = new CipherOutputStream(bOut, encrypt);

        cOut.write("plaintext".getBytes());
        cOut.close();

        // bOut now contains the cipher text

The provider can also be configured as part of your environment via static registration by adding an entry to the java.security properties file (found in \$JAVA_HOME/jre/lib/security/java.security, where \$JAVA_HOME is the location of your JDK/JRE distribution). You'll find detailed instructions in the file but basically it comes down to adding a line:


        security.provider.<n>=org.bouncycastle.jce.provider.BouncyCastleProvider

Where \<n\> is the preference you want the provider at (1 being the most prefered).

Where you put the jar is up to mostly up to you, although with jdk1.3 and jdk1.4 the best (and in some cases only) place to have it is in \$JAVA_HOME/jre/lib/ext. Note: under Windows there will normally be a JRE and a JDK install of Java if you think you have installed it correctly and it still doesn't work chances are you have added the provider to the installation not being used.

**Note**: with JDK 1.4 and later you will need to have installed the unrestricted policy files to take full advantage of the provider. If you do not install the policy files you are likely to get something like the following:

            java.lang.SecurityException: Unsupported keysize or algorithm parameters
                    at javax.crypto.Cipher.init(DashoA6275)

The policy files can be found at the same place you downloaded the JDK.

### 6.2 Algorithms

#### Symmetric (Block)

Modes:

- ECB
- CBC
- OFB(n)
- CFB(n)
- SIC (also known as CTR)
- OpenPGPCFB
- CTS (equivalent to CBC/WithCTS)
- FF1
- FF3-1
- GOFB
- GCFB
- CCM (AEAD)
- EAX (AEAD)
- GCM (AEAD)
- GCM-SIV (AEAD)
- OCB (AEAD)

Where *(n)* is a multiple of 8 that gives the blocksize in bits, eg, OFB8. Note that OFB and CFB mode can be used with plain text that is not an exact multiple of the block size if NoPadding has been specified.

All *AEAD* (Authenticated Encryption Associated Data) modes support Additional Authentication Data (AAD) using the `Cipher.updateAAD()` methods added in Java SE 7.  
On Java 7 and later, AEAD modes will throw `javax.crypto.AEADBadTagException` on an authentication failure. On earlier version of Java, `javax.crypto.BadPaddingException` is thrown.

Padding Schemes:

- No padding
- PKCS5/7
- ISO10126/ISO10126-2
- ISO7816-4/ISO9797-1
- X9.23/X923
- TBC
- ZeroByte
- withCTS (if used with ECB mode)

When placed together this gives a specification for an algorithm as;

- DES/CBC/X9.23Padding
- DES/OFB8/NoPadding
- IDEA/CBC/ISO10126Padding
- IDEA/CBC/ISO7816-4Padding
- SKIPJACK/ECB/PKCS7Padding
- DES/ECB/WithCTS

Note: default key sizes are in bold.

| Name           | KeySizes (in bits)      | Block Size       | Notes                                                                   |
|----------------|-------------------------|------------------|-------------------------------------------------------------------------|
| AES            | 0 .. 256 **(192)**      | 128 bit          |                                                                         |
| AESWrap        | 0 .. 256 **(192)**      | 128 bit          | A FIPS AES key wrapper                                                  |
| ARIA           | 0 .. 256 **(192)**      | 128 bit          |                                                                         |
| ARIAWrap       | 0 .. 256 **(192)**      | 128 bit          | An ARIA key wrapper (based on RFC 5649)                                 |
| Blowfish       | 0 .. 448 **(448)**      | 64 bit           |                                                                         |
| Camellia       | 128, 192, 256           | 128 bit          |                                                                         |
| CamelliaWrap   | 128, 192, 256           | 128 bit          |                                                                         |
| CAST5          | 0 .. 128**(128)**       | 64 bit           |                                                                         |
| CAST6          | 0 .. 256**(256)**       | 128 bit          |                                                                         |
| DES            | 64                      | 64 bit           |                                                                         |
| DESede         | 128, 192                | 64 bit           |                                                                         |
| DESedeWrap     | 128, 192                | 128 bit          | A Draft IETF DESede key wrapper                                         |
| DSTU7624       | 128, 256, 512           | 128/256/512 bit  | DSTU7624 Block Cipher                                                   |
| DSTU7624Wrap   | 128, 256, 512           | 128/256/512 bit  | DSTU7624 key wrapper                                                    |
| GCM            | 128, 192, 256**(192)**  | AEAD Mode Cipher | Galois/Counter Mode, as defined in NIST Special Publication SP 800-38D. |
| GOST28147      | 256                     | 64 bit           |                                                                         |
| GOST3412-2015  | 256                     | 128 bit          |                                                                         |
| IDEA           | 128 **(128)**           | 64 bit           |                                                                         |
| LEA            | 128, 192, 256           | 128 bit          |                                                                         |
| Noekeon        | 128**(128)**            | 128 bit          |                                                                         |
| RC2            | 0 .. 1024 **(128)**     | 64 bit           |                                                                         |
| RC5            | 0 .. 128 **(128)**      | 64 bit           | Uses a 32 bit word                                                      |
| RC5-64         | 0 .. 256 **(256)**      | 128 bit          | Uses a 64 bit word                                                      |
| RC6            | 0 .. 256 **(128)**      | 128 bit          |                                                                         |
| Rijndael       | 0 .. 256 **(192)**      | 128 bit          |                                                                         |
| SEED           | 128**(128)**            | 128 bit          |                                                                         |
| SEEDWrap       | 128**(128)**            | 128 bit          |                                                                         |
| Serpent        | 128, 192, 256 **(256)** | 128 bit          |                                                                         |
| Shacal2        | 128 .. 512              | 256 bit          |                                                                         |
| Skipjack       | 0 .. 128 **(128)**      | 64 bit           |                                                                         |
| SM4            | 128**(128)**            | 128 bit          |                                                                         |
| TEA            | 128 **(128)**           | 64 bit           |                                                                         |
| Threefish-256  | 256                     | 256 bit          |                                                                         |
| Threefish-512  | 512                     | 512 bit          |                                                                         |
| Threefish-1024 | 1024                    | 1024 bit         |                                                                         |
| Twofish        | 128, 192, 256 **(256)** | 128 bit          |                                                                         |
| XTEA           | 128 **(128)**           | 64 bit           |                                                                         |

#### Symmetric (Stream)

Note: default key sizes are in bold.

| Name         | KeySizes (in bits)        | Notes                                         |
|--------------|---------------------------|-----------------------------------------------|
| RC4          | 40 .. 2048 bits **(128)** |                                               |
| HC128        | \(128\)                   |                                               |
| HC256        | \(256\)                   |                                               |
| ChaCha       | **128**/256               | 64 bit IV                                     |
| ChaCha7539   | 256                       | 96 bit IV, ChaCha20 per RFC 7539/8439; initial counter via BCChaCha20ParameterSpec, or ChaCha20ParameterSpec (Java 11) |
| ASCON-AEAD128 | 128                      | SP 800-232 AEAD, 128 bit nonce, 128 bit tag   |
| Salsa20      | **128**/256               | 64 bit IV                                     |
| XSalsa20     | 256                       | 192 bit IV                                    |
| XChaCha20    | 256                       | 192 bit IV                                    |
| VMPC         | 128/6144**(128)**         |                                               |
| VMPC-KSA3    | 128/6144**(128)**         |                                               |
| Grainv1      | 80                        | 64 bit IV                                     |
| Grain128     | 128                       | 96 bit IV                                     |
| Grain128AEAD | 128                       | 96 bit IV                                     |
| Zuc128       | 128                       | 128 bit IV                                    |
| Zuc256       | 256                       | 200 bit IV                                    |

#### Block Asymmetric

Encoding:

- OAEP - Optimal Asymmetric Encryption Padding
- PCKS1 - PKCS v1.5 Padding
- ISO9796-1 - ISO9796-1 edition 1 Padding

Note: except as indicated in PKCS 1v2 we recommend you use OAEP, as mandated in X9.44.

When placed together with RSA this gives a specification for an algorithm as;

- RSA/NONE/NoPadding
- RSA/NONE/PKCS1Padding
- RSA/NONE/OAEPWithMD5AndMGF1Padding
- RSA/NONE/OAEPWithSHA1AndMGF1Padding
- RSA/NONE/OAEPWithSHA224AndMGF1Padding
- RSA/NONE/OAEPWithSHA256AndMGF1Padding
- RSA/NONE/OAEPWithSHA384AndMGF1Padding
- RSA/NONE/OAEPWithSHA512AndMGF1Padding
- RSA/NONE/OAEPWithSHA3-224AndMGF1Padding
- RSA/NONE/OAEPWithSHA3-256AndMGF1Padding
- RSA/NONE/OAEPWithSHA3-384AndMGF1Padding
- RSA/NONE/OAEPWithSHA3-512AndMGF1Padding
- RSA/NONE/ISO9796-1Padding

| Name    | KeySizes (in bits)                                               | Notes |
|---------|------------------------------------------------------------------|-------|
| RSA     | any multiple of 8 bits large enough for the encryption**(2048)** |       |
| ElGamal | any multiple of 8 bits large enough for the encryption**(1024)** |       |
| SM9     | fixed (SM9 BN256, GM/T 0044.5-2025, clause 4)                    | Identity-based encryption (GM/T 0044.4-2025, clause 7), master keys from KeyPairGenerator "SM9-ENC" |

| SM9 transformation           | Method                   | enType | Short-message restrictions in BC   |
|------------------------------|--------------------------|--------|------------------------------------|
| `SM9/XOR/NoPadding`          | KDF stream               | 0      | Non-empty, except exactly 16 bytes |
| `SM9/CBC/NoPadding`          | SM4-CBC                  | 2      | At least 16 bytes                  |
| `SM9` or `SM9/ECB/NoPadding` | SM4-ECB (legacy default) | 1      | At least 16 bytes                  |

Both SM4 modes apply PKCS#7 padding internally. BC excludes a 16-byte C2 in all three modes. The provider encodes the ciphertext as a DER SM9Cipher (GM/T 0080-2020, 6.3) with an uncompressed C1 point (prefix `0x04`). Decryption requires the enType to match the selected mode. For CBC, the IV is all zeroes and is omitted from C2. The same enType can also denote a format with an IV prefix.

Use separate SM9 user keys for decryption, decapsulation and key exchange. To restore a user private key, pass `SM9EncUserPrivateKeySpec` to KeyFactory "SM9" with the PKCS#8 encoding and the information it omits (master public key, original identity bytes, hid and intended use).

#### Key Agreement

Diffie-Hellman key agreement is supported using the "DH", "DHU" (Diffie-Hellman Unified", "ECDH", "ECCDH" (EC Cofactor DH), "ECKAEG" (BSI EC KAEG key agreement"), "ECMQV" and "ECCDHU" (EC Cofactor DH Unified) key agreement instances and their variations. Key exchange, which also uses the KeyAgreement API is supported by "NH" (the NewHope algorithm (BCPQC)). SM2 key exchange is currently supported in the lightweight API.

Support is provided for the standard SEC algorithm set for EC. Names appear in the form of [Agreement]with[KDF PRF Digest][KDF type]. For example:

- "ECCDHwithSHA256KDF" which represents EC cofactor DH using the X9.63 KDF with SHA256 as the PRF
- "ECMQVwithSHA1CKDF" which represents EC MQV using the concetantion KDF with SHA1 as the PRF

ECDH followed by HKDF (RFC 5869) is available as "ECDHwithSHA256HKDF", "ECDHwithSHA384HKDF" and "ECDHwithSHA512HKDF", the elliptic curve counterparts of the "XDHwithSHA256HKDF" family ("X25519withSHA256HKDF", "X448withSHA512HKDF" and so on).

KeyAgreement "SM9" implements GM/T 0044.3-2025. `SM9KeyExchangeSpec` specifies the role and key length in bits (a positive multiple of eight, default 128). Use the hid published by the key generation centre (KGC) for both the exchange key and the peer's public key. `generateExchangeKeyPair(identity)` defaults to `0x02`. GM/T 0044.5-2025, B.2 uses `0x03` with a separate exchange master key. For optional key confirmation use the lightweight **SM9KeyExchange** and verify the peer's tag before accepting the key.

Note: with basic "DH" only the basic algorithm fits in with the JCE API, if you're using long-term public keys you may want to look at the light-weight API, there are also additional JCE support classes for UserKeyingMaterial and MQVParameters in the **org.bouncycastle.jcajce.spec** package.

**Hybrid (post-quantum) key agreement.** NIST IR 8547, the post-quantum transition guidance, deprecates DH and ECDH after 2030 and recommends combining them with ML-KEM in the meantime through the generic composite of SP 800-56C Rev. 2, Section 2: the shared secret handed to the KDF becomes Z' = Z || T, where Z is the key agreement's own secret and T is established by another scheme, for example the shared secret of an ML-KEM encapsulation. The **org.bouncycastle.jcajce.spec.HybridValueParameterSpec** class does this for every DH, ECDH and XDH key agreement with a KDF: pass it to `KeyAgreement.init()` with T and the spec the KDF would otherwise have been given, and `generateSecret()` derives the keying material from Z'. The spec can also be asked to use T || Z, which NIST IR 8547 states will also be permitted; the two orders give different keys, so the order is part of the protocol and must be fixed by both parties in advance. The derived keys remain secure as long as either component is, so a hybrid is the recommended way to add ML-KEM to an existing key agreement without yet depending on it alone.

```java
KeyAgreement agreement = KeyAgreement.getInstance("X25519withSHA256HKDF", "BC");

agreement.init(ourX25519Key, new HybridValueParameterSpec(mlkemSharedSecret, new UserKeyingMaterialSpec(ukm)));
agreement.doPhase(theirX25519Key, true);

SecretKey key = agreement.generateSecret("AES[256]");
```

#### Key Encapsulation Mechanisms

| Name                        | ParameterSpec Class                               | Notes                                                                                                                                |
|-----------------------------|---------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------|
| **CMCE**                    | CMCEParameterSpec                                 | Classic McEliece; the BC provider implements the ISO/IEC 18033-2:2006/Amd 2 parameter sets, the BCPQC provider the NIST round-3 sets |
| **Frodo**                   | FrodoParameterSpec                                | FrodoKEM (NIST Alternate Candidate)                                                                                                  |
| **SABER**                   | SABERParameterSpec                                | SABER (NIST Finalist, BCPQC)                                                                                                         |
| **ML-KEM**                  | MLKEMParameterSpec                                | FIPS 203 Module-Lattice KEM (BC provider)                                                                                            |
| **X-WING**                  | (none, single parameter set)                      | X25519 and ML-KEM-768 hybrid of draft-connolly-cfrg-xwing-kem-11 (BC provider); KeyPairGenerator, KeyFactory, KeyGenerator, Cipher and KEM services, OID 1.3.6.1.4.1.62253.25722 |
| **BIKE**                    | BIKEParameterSpec                                 | NIST Round 4 candidate, not selected (BCPQC)                                                                                         |
| **HQC**                     | HQCParameterSpec                                  | Selected for standardisation (NIST IR 8545), FIPS in development (BCPQC)                                                             |
| **NTRU**                    | NTRUParameterSpec                                 | (BCPQC)                                                                                                                              |
| **NTRULPRime / SNTRUPrime** | NTRULPRimeParameterSpec / SNTRUPrimeParameterSpec | NTRU Prime (BCPQC)                                                                                                                   |
| **NTRU+**                   | NTRUPlusParameterSpec                             | KpqC competition (BCPQC)                                                                                                             |
| **SMAUGT**                  | SmaugTParameterSpec                               | SMAUG-T, KpqC competition (BCPQC)                                                                                                    |
| **SM9-KEM**                 | (none, single parameter set)                      | SM9 identity-based KEM of GM/T 0044.4-2025, clause 6 (BC provider). KeyGenerator and KEM (Java 21 and later) take user keys derived from the "SM9-ENC" master key pair. |
| **Composite ML-KEM**        |                                                   | ML-KEM-768/1024 combined with RSA-OAEP, ECDH, X25519 or X448 per draft-ietf-lamps-pq-composite-kem (BC provider; KeyPairGenerator, KeyFactory, KeyGenerator, Cipher and, on Java 21 and later, KEM services by algorithm name and OID)                     |

If used for key wrapping via the Cipher class, you will also need to make use of the KEMParameterSpec class to specify a symmetric wrapping algorithm.

If access to the shared secret is required, KeyGenerator implementations can also be used in conjuction with the KEMGenerateSpec and the KEMExtractSpec which return the shared secret directly.

For "SM9-KEM", the encapsulation is the 64-byte point C (x followed by y). Key lengths in bits must be positive multiples of eight. KeyGenerator uses the SM9 KDF directly. The KEM service defaults to 256 bits from the same KDF. For other lengths, call `withNoKdf()` on the `KTSParameterSpec.Builder` to avoid applying a second KDF.

#### Key Derivation Functions (javax.crypto.KDF)

On Java 25 and later the provider registers the `javax.crypto.KDF` services below. Each takes the parameter spec named, from **org.bouncycastle.jcajce.spec**, and derives either raw bytes (`deriveData`) or a `SecretKey` (`deriveKey`).

| Name                                                                                   | ParameterSpec Class         | Notes                                                                                                      |
|----------------------------------------------------------------------------------------|-----------------------------|------------------------------------------------------------------------------------------------------------|
| HKDF-SHA256, HKDF-SHA384, HKDF-SHA512                                                  | javax.crypto.spec.HKDFParameterSpec, HKDFParameterSpec | RFC 5869; extract, expand and extract-then-expand                                              |
| PBKDF2, PBKDF2WITHHMACSHA256, ... PBKDF2WITHHMACSHA3-512, PBKDF2WITHASCII              | javax.crypto.spec.PBEKeySpec | PKCS#5 scheme 2                                                                                           |
| SCRYPT                                                                                 | ScryptParameterSpec         | RFC 7914                                                                                                   |
| ONESTEP-SHA256, ONESTEP-SHA384, ONESTEP-SHA512                                         | OneStepKDFParameterSpec     | SP 800-56C Rev. 2 Section 4.1 one-step KDF, hash option (the Concatenation KDF / X9.44 KDF3)               |
| ONESTEP-HMACSHA256, ONESTEP-HMACSHA384, ONESTEP-HMACSHA512                             | OneStepKDFParameterSpec     | SP 800-56C Rev. 2 Section 4.1 one-step KDF, HMAC option; salt optional                                     |
| ONESTEP-KMAC128, ONESTEP-KMAC256                                                       | OneStepKDFParameterSpec     | SP 800-56C Rev. 2 Section 4.1 one-step KDF, KMAC option; salt optional                                     |
| KBKDF-COUNTER-HMACSHA256/384/512, KBKDF-FEEDBACK-HMACSHA256/384/512, KBKDF-PIPELINE-HMACSHA256/384/512 | KBKDFParameterSpec | SP 800-108 Rev. 1 counter, feedback and double-pipeline iteration modes with an HMAC PRF         |
| KMAC128-KDF, KMAC256-KDF (also by the id-Kmac128 / id-Kmac256 OIDs)                    | KMACKDFParameterSpec        | The KMAC KDF of RFC 9629 / RFC 9935 KEMRecipientInfo: KMAC(secret, context, L, customization)              |

#### ECIES

An implementation of ECIES (stream mode) as described in IEEE P 1363a. This now based more formally on Victor Shoup's paper and should be compatible with the implementation in Crypto++ (version 6 onwards).

#### Digest

| Name              | Output (in bits)             | Notes                         |
|-------------------|------------------------------|-------------------------------|
| Blake2b-160       | 160                          |                               |
| Blake2b-256       | 256                          |                               |
| Blake2b-384       | 384                          |                               |
| Blake2b-512       | 512                          |                               |
| Blake2s-128       | 128                          |                               |
| Blake2s-160       | 160                          |                               |
| Blake2s-224       | 224                          |                               |
| Blake2s-256       | 256                          |                               |
| Blake3-256        | 256                          |                               |
| ASCON-HASH256     | 256                          | SP 800-232                    |
| ASCON-XOF128      | 256                          | SP 800-232 XOF, 256 bit output |
| ASCON-CXOF128     | 256                          | SP 800-232, empty customization string |
| DSTU7564-256      | 256                          |                               |
| DSTU7564-384      | 384                          |                               |
| DSTU7564-512      | 512                          |                               |
| GOST3411          | 256                          |                               |
| GOST3411-2012-256 | 256                          |                               |
| GOST3411-2012-512 | 512                          |                               |
| Haraka-256        | 256                          |                               |
| Haraka-512        | 256                          |                               |
| Keccak-224        | 224                          |                               |
| Keccak-288        | 288                          |                               |
| Keccak-256        | 256                          |                               |
| Keccak-384        | 384                          |                               |
| Keccak-512        | 512                          |                               |
| MD2               | 128                          |                               |
| MD4               | 128                          |                               |
| MD5               | 128                          |                               |
| RipeMD128         | 128                          | basic RipeMD                  |
| RipeMD160         | 160                          | enhanced version of RipeMD    |
| RipeMD256         | 256                          | expanded version of RipeMD128 |
| RipeMD320         | 320                          | expanded version of RipeMD160 |
| SHA1              | 160                          |                               |
| SHA-224           | 224                          | FIPS 180-2                    |
| SHA-256           | 256                          | FIPS 180-2                    |
| SHA-384           | 384                          | FIPS 180-2                    |
| SHA-512           | 512                          | FIPS 180-2                    |
| SHA3-224          | 224                          | FIPS 202                      |
| SHA3-256          | 256                          | FIPS 202                      |
| SHA3-384          | 384                          | FIPS 202                      |
| SHA3-512          | 512                          | FIPS 202                      |
| Skein-256-\*      | 128, 160, 224, 256           | e.g. Skein-256-160            |
| Skein-512-\*      | 128, 160, 224, 256, 384, 512 | e.g. Skein-512-256            |
| Skein-1024-\*     | 384, 512, 1024               | e.g. Skein-1024-1024          |
| SM3               | 256                          |                               |
| Tiger             | 192                          |                               |
| Whirlpool         | 512                          |                               |

#### MAC

| Name                                                              | Output (in bits)                               | Notes                                                                          |
|-------------------------------------------------------------------|------------------------------------------------|--------------------------------------------------------------------------------|
| Any MAC based on a block cipher, CBC (the default) and CFB modes. | half the cipher's block size (usually 32 bits) |                                                                                |
| \*-GMAC                                                           | 32 to 128 bits                                 | Usable with GCM mode ciphers, defined for AES, NIST SP 800-38D. e.g. AES-GMAC. |
| VMPC-MAC                                                          | 128                                            |                                                                                |
| HMac-GOST3411                                                     | 256                                            |                                                                                |
| HMac-GOST3411-2012-256                                            | 256                                            |                                                                                |
| HMac-GOST3411-2012-512                                            | 512                                            |                                                                                |
| HMac-KECCAK224                                                    | 224                                            |                                                                                |
| HMac-KECCAK256                                                    | 256                                            |                                                                                |
| HMac-KECCAK288                                                    | 288                                            |                                                                                |
| HMac-KECCAK384                                                    | 384                                            |                                                                                |
| HMac-KECCAK512                                                    | 512                                            |                                                                                |
| HMac-MD2                                                          | 128                                            |                                                                                |
| HMac-MD4                                                          | 128                                            |                                                                                |
| HMac-MD5                                                          | 128                                            |                                                                                |
| HMac-RipeMD128                                                    | 128                                            |                                                                                |
| HMac-RipeMD160                                                    | 160                                            |                                                                                |
| HMac-SHA1                                                         | 160                                            |                                                                                |
| HMac-SHA224                                                       | 224                                            |                                                                                |
| HMac-SHA256                                                       | 256                                            |                                                                                |
| HMac-SHA384                                                       | 384                                            |                                                                                |
| HMac-SHA512                                                       | 512                                            |                                                                                |
| HMac-SHA3-224                                                     | 224                                            |                                                                                |
| HMac-SHA3-256                                                     | 256                                            |                                                                                |
| HMac-SHA3-384                                                     | 384                                            |                                                                                |
| HMac-SHA3-512                                                     | 512                                            |                                                                                |
| HMAC-Skein-256-\*                                                 | 128, 160, 224, 256                             | e.g. HMAC-Skein-256-160                                                        |
| HMAC-Skein-512-\*                                                 | 128, 160, 224, 256, 384, 512                   | e.g. HMAC-Skein-512-256                                                        |
| HMAC-Skein-1024-\*                                                | 384, 512, 1024                                 | e.g. HMAC-Skein-1024-1024                                                      |
| Siphash-2-4 (SipHash)                                             | 64                                             |                                                                                |
| Siphash-4-8                                                       | 64                                             |                                                                                |
| Siphash128-2-4 (SipHash128)                                       | 128                                            |                                                                                |
| Skein-MAC-256-\*                                                  | 128, 160, 224, 256                             | e.g. Skein-MAC-256-160                                                         |
| Skein-MAC-512-\*                                                  | 128, 160, 224, 256, 384, 512                   | e.g. Skein-MAC-512-256                                                         |
| Skein-MAC-1024-\*                                                 | 384, 512, 1024                                 | e.g. Skein-MAC-1024-1024                                                       |
| HMac-Tiger                                                        | 192                                            |                                                                                |
| Poly1305-\*                                                       | 128                                            | Defined for recent 128 bit block ciphers, e.g. Poly1305-AES, Poly1305-Serpent  |
| ZUC-128                                                           | 32                                             |                                                                                |
| ZUC-256-32                                                        | 32                                             |                                                                                |
| ZUC-256-64                                                        | 64                                             |                                                                                |
| ZUC-256-128                                                       | 128                                            |                                                                                |

Examples:

- DESMac
- DESMac/CFB8
- DESedeMac
- DESedeMac/CFB8
- DESedeMac64
- SKIPJACKMac
- SKIPJACKMac/CFB8
- IDEAMac
- IDEAMac/CFB8
- RC2Mac
- RC2Mac/CFB8
- RC5Mac
- RC5Mac/CFB8
- ISO9797ALG3Mac

#### Signature Algorithms

Schemes:

- DSTU4145
- Ed25519
- Ed448
- GOST3411withGOST3410 (GOST3411withGOST3410-94)
- GOST3411withECGOST3410 (GOST3411withGOST3410-2001)
- MD2withRSA
- MD5withRSA
- SHA1withRSA
- RIPEMD128withRSA
- RIPEMD160withRSA
- RIPEMD160withDSA
- RIPEMD160withECDSA
- RIPEMD256withRSA
- SHA1withDSA
- SHA224withDSA
- SHA256withDSA
- SHA384withDSA
- SHA512withDSA
- SHA3-224withDSA
- SHA3-256withDSA
- SHA3-384withDSA
- SHA3-512withDSA
- SHA1withDDSA
- SHA224withDDSA
- SHA256withDDSA
- SHA384withDDSA
- SHA512withDDSA
- SHA3-224withDDSA
- SHA3-256withDDSA
- SHA3-384withDDSA
- SHA3-512withDDSA
- NONEwithDSA
- SHA1withDetECDSA
- SHA224withECDDSA
- SHA256withECDDSA
- SHA384withECDDSA
- SHA512withECDDSA
- SHA1withECDSA
- NONEwithECDSA
- SHA224withECDSA
- SHA256withECDSA
- SHA384withECDSA
- SHA512withECDSA
- SHA3-224withECDSA
- SHA3-256withECDSA
- SHA3-384withECDSA
- SHA3-512withECDSA
- SHAKE128withECDSA
- SHAKE256withECDSA
- SHA1withPLAIN-ECDSA
- SHA224withPLAIN-ECDSA
- SHA256withPLAIN-ECDSA
- SHA384withPLAIN-ECDSA
- SHA512withPLAIN-ECDSA
- SHA3-224withPLAIN-ECDSA
- SHA3-256withPLAIN-ECDSA
- SHA3-384withPLAIN-ECDSA
- SHA3-512withPLAIN-ECDSA
- SHA1withECNR
- SHA224withECNR
- SHA256withECNR
- SHA384withECNR
- SHA512withECNR
- SHA224withRSA
- SHA256withRSA
- SHA384withRSA
- SHA512withRSA
- SHA512(224)withRSA
- SHA512(256)withRSA
- SHA3-224withRSA
- SHA3-256withRSA
- SHA3-384withRSA
- SHA3-512withRSA
- SHA1withRSAandMGF1
- SHA256withRSAandMGF1
- SHA384withRSAandMGF1
- SHA512withRSAandMGF1
- SHA512(224)withRSAandMGF1
- SHA512(256)withRSAandMGF1
- SHA1withRSA/ISO9796-2
- RIPEMD160withRSA/ISO9796-2
- SHA1withRSA/X9.31
- SHA224withRSA/X9.31
- SHA256withRSA/X9.31
- SHA384withRSA/X9.31
- SHA512withRSA/X9.31
- SHA512(224)withRSA/X9.31
- SHA512(256)withRSA/X9.31
- RIPEMD128withRSA/X9.31
- RIPEMD160withRSA/X9.31
- WHIRLPOOLwithRSA/X9.31
- SHA512withSPHINCS256 (BCPQC)
- SHA3-512withSPHINCS256 (BCPQC)
- SHA256withSM2
- SM3withSM2
- SM9 (identity-based signatures of GM/T 0044.2-2025, master keys from KeyPairGenerator "SM9-SIGN")
- LMS
- ML-DSA
- HASH-ML-DSA (pre-hash ML-DSA, also available as SHA512withMLDSA)
- HASH-ML-DSA-EXTERNAL-HASH and ML-DSA-{44,65,87}-WITH-SHA512-EXTERNAL-HASH (pre-hash ML-DSA over a SHA-512 digest the caller passes to update())
- Falcon
- SLH-DSA
- XMSS-SHA256
- XMSS-SHA512
- XMSS-SHAKE128
- XMSS-SHAKE256
- XMSSMT-SHA256
- XMSSMT-SHA512
- XMSSMT-SHAKE128
- XMSSMT-SHAKE256
- SHA256withXMSS-SHA256
- SHA512withXMSS-SHA512
- SHAKE128withXMSS-SHAKE128
- SHAKE256withXMSS-SHAKE256
- SHA256withXMSSMT-SHA256
- SHA512withXMSSMT-SHA512
- SHAKE128withXMSSMT-SHAKE128
- SHAKE256withXMSSMT-SHAKE256
- MLDSA44
- MLDSA65
- MLDSA87
- MLDSA44-ECDSA-P256-SHA256
- MLDSA44-Ed25519-SHA512
- MLDSA44-RSA2048-PKCS15-SHA256
- MLDSA44-RSA2048-PSS-SHA256
- MLDSA65-ECDSA-P256-SHA512
- MLDSA65-ECDSA-brainpoolP256r1-SHA512
- MLDSA65-ECDSA-P384-SHA512
- MLDSA65-Ed25519-SHA512
- MLDSA65-RSA3072-PKCS15-SHA512
- MLDSA65-RSA3072-PSS-SHA512
- MLDSA65-RSA4096-PKCS15-SHA512
- MLDSA65-RSA4096-PSS-SHA512
- MLDSA87-ECDSA-P384-SHA512
- MLDSA87-ECDSA-brainpoolP384r1-SHA512
- MLDSA87-ECDSA-P521-SHA512
- MLDSA87-Ed448-SHAKE256
- MLDSA87-RSA3072-PSS-SHA512
- MLDSA87-RSA4096-PSS-SHA512
- SLH-DSA-SHA2-128F
- SLH-DSA-SHA2-128S
- SLH-DSA-SHA2-192F
- SLH-DSA-SHA2-192S
- SLH-DSA-SHA2-256F
- SLH-DSA-SHA2-256S
- SLH-DSA-SHAKE-128F
- SLH-DSA-SHAKE-128S
- SLH-DSA-SHAKE-192F
- SLH-DSA-SHAKE-192S
- SLH-DSA-SHAKE-256F
- SLH-DSA-SHAKE-256S
- SLH-DSA-SHA2-128F-WITH-SHA256
- SLH-DSA-SHA2-128S-WITH-SHA256
- SLH-DSA-SHA2-192F-WITH-SHA512
- SLH-DSA-SHA2-192S-WITH-SHA512
- SLH-DSA-SHA2-256F-WITH-SHA512
- SLH-DSA-SHA2-256S-WITH-SHA512
- SLH-DSA-SHAKE-128F-WITH-SHAKE128
- SLH-DSA-SHAKE-128S-WITH-SHAKE128
- SLH-DSA-SHAKE-192F-WITH-SHAKE256
- SLH-DSA-SHAKE-192S-WITH-SHAKE256
- SLH-DSA-SHAKE-256F-WITH-SHAKE256
- SLH-DSA-SHAKE-256S-WITH-SHAKE256
- HASH-SLH-DSA-EXTERNAL-HASH and each of the twelve SLH-DSA-...-WITH-... names above with -EXTERNAL-HASH appended (pre-hash SLH-DSA over a digest the caller computes with the named pre-hash function and passes to update(); SHAKE128 and SHAKE256 with 256 and 512 bit output)

For SM9, pass the original message to `Signature.update()`. The BC provider uses hid `0x01` and returns a DER SM9Signature. The lightweight **SM9Signer** returns h (32 bytes) followed by the uncompressed point S (65 bytes). To restore a signing key with KeyFactory "SM9", supply the PKCS#8 encoding, master public key and original identity bytes in `SM9SigUserPrivateKeySpec`.

The BCPQC provider also offers the signature candidates still in standardisation processes. Each is registered under its family name, which accepts any of its parameter sets, and under the name of each parameter set (for example "MAYO-1" or "UOV-III"); the parameter spec class in **org.bouncycastle.pqc.jcajce.spec** lists the sets:

| Name    | ParameterSpec Class  | Notes                                                    |
|---------|----------------------|----------------------------------------------------------|
| AIMer   | AIMerParameterSpec   | KpqC competition (AIMer-128f ... AIMer-256s)             |
| Faest   | FaestParameterSpec   | NIST additional signatures round                         |
| Haetae  | HaetaeParameterSpec  | KpqC competition (HAETAE-2, HAETAE-3, HAETAE-5)          |
| Mayo    | MayoParameterSpec    | NIST additional signatures round 3 (MAYO-1, -2, -3, -5), under the Open Quantum Safe round-3 OIDs 1.3.9999.8.{1,2,3,5}.5; round-2 keys and OIDs are not accepted |
| MQOM    | MQOMParameterSpec    | NIST additional signatures round                         |
| QRUOV   | QRUOVParameterSpec   | QR-UOV, NIST additional signatures round                 |
| SDitH   | SDitHParameterSpec   | NIST additional signatures round                         |
| Snova   | SnovaParameterSpec   | NIST additional signatures round                         |
| SQIsign | SQIsignParameterSpec | NIST additional signatures round 3 (SQIsign 3.0, levels 1, 3 and 5), under the OIDs 1.3.6.1.4.1.22554.2.19.{1,2,3}.3; v2 keys and OIDs are not accepted |
| UOV     | UOVParameterSpec     | NIST additional signatures round                         |

#### Password Hashing and PBE

Schemes:

- BCrypt
- OpenBSDBcyrpt
- SCrypt
- Argon2 (as SecretKeyFactory "ARGON2", RFC 9106, parameters supplied via Argon2KeySpec)
- PKCS5S1, any Digest, any symmetric Cipher, ASCII
- PKCS5S2, any HMac, any symmetric Cipher, ASCII, UTF8
- PKCS12, any Digest, any symmetric Cipher, Unicode

Defined in Bouncy Castle JCE Provider

| Name                            | Key Generation Scheme | Key Length (in bits) | Char to Byte conversion |
|---------------------------------|-----------------------|----------------------|-------------------------|
| PBEWithMD2AndDES                | PKCS5 Scheme 1        | 64                   | 8 bit chars             |
| PBEWithMD2AndRC2                | PKCS5 Scheme 1        | 128                  | 8 bit chars             |
| PBEWithMD5AndDES                | PKCS5 Scheme 1        | 64                   | 8 bit chars             |
| PBEWithMD5AndRC2                | PKCS5 Scheme 1        | 128                  | 8 bit chars             |
| PBEWithSHA1AndDES               | PKCS5 Scheme 1        | 64                   | 8 bit chars             |
| PBEWithSHA1AndRC2               | PKCS5 Scheme 1        | 128                  | 8 bit chars             |
| PBKDF2WithHmacSHA1              | PKCS5 Scheme 2        | variable             | UTF-8 chars             |
| PBKDF2WithHmacSHA1AndUTF8       | PKCS5 Scheme 2        | variable             | UTF-8 chars             |
| PBKDF2WithHmacSHA1And8bit       | PKCS5 Scheme 2        | variable             | 8 bit chars             |
| PBKDF2WithHmacSHA224            | PKCS5 Scheme 2        | variable             | UTF-8 chars             |
| PBKDF2WithHmacSHA256            | PKCS5 Scheme 2        | variable             | UTF-8 chars             |
| PBKDF2WithHmacSHA384            | PKCS5 Scheme 2        | variable             | UTF-8 chars             |
| PBKDF2WithHmacSHA512            | PKCS5 Scheme 2        | variable             | UTF-8 chars             |
| PBKDF2WithHmacSHA3-224          | PKCS5 Scheme 2        | variable             | UTF-8 chars             |
| PBKDF2WithHmacSHA3-256          | PKCS5 Scheme 2        | variable             | UTF-8 chars             |
| PBKDF2WithHmacSHA3-384          | PKCS5 Scheme 2        | variable             | UTF-8 chars             |
| PBKDF2WithHmacSHA3-512          | PKCS5 Scheme 2        | variable             | UTF-8 chars             |
| PBKDF2WithHmacGOST3411          | PKCS5 Scheme 2        | variable             | UTF-8 chars             |
| PBKDF2WithHmacSM3               | PKCS5 Scheme 2        | variable             | UTF-8 chars             |
| PBEWithSHAAnd2-KeyTripleDES-CBC | PKCS12                | 128                  | 16 bit chars            |
| PBEWithSHAAnd3-KeyTripleDES-CBC | PKCS12                | 192                  | 16 bit chars            |
| PBEWithSHAAnd128BitRC2-CBC      | PKCS12                | 128                  | 16 bit chars            |
| PBEWithSHAAnd40BitRC2-CBC       | PKCS12                | 40                   | 16 bit chars            |
| PBEWithSHAAnd128BitRC4          | PKCS12                | 128                  | 16 bit chars            |
| PBEWithSHAAnd40BitRC4           | PKCS12                | 40                   | 16 bit chars            |
| PBEWithSHAAndTwofish-CBC        | PKCS12                | 256                  | 16 bit chars            |
| PBEWithSHAAndIDEA-CBC           | PKCS12                | 128                  | 16 bit chars            |

### 6.3 Certificates

The Bouncy Castle provider will read X.509 certficates (v2 or v3) as per the examples in the java.security.cert.CertificateFactory class. They can be provided either in the normal PEM encoded format, or as DER binaries.

The CertificateFactory will also read X.509 CRLs (v2) from either PEM or DER encodings.

In addition to the classes in the org.bouncycastle.asn1.x509 package for certificate, CRLs, and OCSP, CRMF, and CMP message generation a more JCE "friendly" class is provided in the package org.bouncycastle.cert. The JCE "friendly" classes found in the jcajce subpackages support RSA, DSA, GOST, DTSU, and EC-DSA.

### 6.4 Keystore

The Bouncy Castle package has four implementation of a keystore.

The first "BKS" is a keystore that will work with the keytool in the same fashion as the Sun "JKS" keystore. The keystore is resistent to tampering but not inspection.

The second, **Keystore.BouncyCastle**, or **Keystore.UBER** will only work with the keytool if the password is provided on the command line, as the entire keystore is encrypted with a PBE based on SHA1 and Twofish. **PBEWithSHAAndTwofish-CBC**. This makes the entire keystore resistant to tampering and inspection, and forces verification. The Sun JDK provided keytool will attempt to load a keystore even if no password is given, this is impossible for this version. (One might wonder about going to all this trouble and then having the password on the command line! New keytool anyone?).

In the first case, the keys are encrypted with 3-Key-TripleDES.

The third is a PKCS12 compatible keystore. PKCS12 provides a slightly different situation from the regular key store, the keystore password is currently the only password used for storing keys. Otherwise it supports all the functionality required for it to be used with the keytool. In some situations other libraries always expect to be dealing with Sun certificates, if this is the case use PKCS12-DEF, and the certificates produced by the key store will be made using the default provider. In the default case PKCS12 uses 3DES for protecting private and secret keys and 40 bit RC2 for protecting the certificates. It is also possible to use 3DES for both by using PKCS12-3DES-3DES or PKCS12-DEF-3DES-3DES as the KeyStore type.

There is an example program that produces PKCS12 files suitable for loading into browsers. It is in the package org.bouncycastle.jce.examples.

The fourth is the BCFKS key store which is a FIPS compliant key store which is also designed for general key storage and based on ASN.1. This key store type is encrypted and supports the use of SCRYPT and the storage of some symmetric key types.

### 6.5 Additional support classes for Elliptic Curve.

There are no classes for supporting EC in the JDK prior to JDK 1.5. If you are using an earlier JDK you can find classes for using EC in the following packages:

- org.bouncycastle.jce.spec
- org.bouncycastle.jce.interfaces
- org.bouncycastle.jce

## 7.0 Bouncy Castle S/MIME

The S/MIME API comes in two forms with the same classes: **bcmail**, built on JavaMail and the JavaBeans Activation Framework (the javax.mail and javax.activation packages, for example the Maven artifacts javax.mail:mail and javax.activation:activation), and **bcjmail**, built on Jakarta Mail and Jakarta Activation (the jakarta.mail and jakarta.activation packages, for example jakarta.mail:jakarta.mail-api and jakarta.activation:jakarta.activation-api). The mail and activation jars for the chosen form must be on the class path, together with JUnit to run the tests.

### 7.1 Setting up Bouncy Castle S/MIME in JavaMail or Jakarta Mail

The Bouncy Castle S/MIME handlers may be set in JavaMail or Jakarta Mail in two ways. The handler class names are the same for bcmail and bcjmail.

- STATICALLY  
  Add the following entries to the mailcap file:

          application/pkcs7-signature;; x-java-content-handler=org.bouncycastle.mail.smime.handlers.pkcs7_signature
          application/pkcs7-mime;; x-java-content-handler=org.bouncycastle.mail.smime.handlers.pkcs7_mime
          application/x-pkcs7-signature;; x-java-content-handler=org.bouncycastle.mail.smime.handlers.x_pkcs7_signature
          application/x-pkcs7-mime;; x-java-content-handler=org.bouncycastle.mail.smime.handlers.x_pkcs7_mime
          multipart/signed;; x-java-content-handler=org.bouncycastle.mail.smime.handlers.multipart_signed
          

- DYNAMICALLY  
  The following code will add the Bouncy Castle S/MIME handlers dynamically (with bcjmail, import the same classes from jakarta.activation instead):

          import javax.activation.MailcapCommandMap;
          import javax.activation.CommandMap;

          public static void setDefaultMailcap()
          {
              MailcapCommandMap _mailcap =
                  (MailcapCommandMap)CommandMap.getDefaultCommandMap();

              _mailcap.addMailcap("application/pkcs7-signature;; x-java-content-handler=org.bouncycastle.mail.smime.handlers.pkcs7_signature");
              _mailcap.addMailcap("application/pkcs7-mime;; x-java-content-handler=org.bouncycastle.mail.smime.handlers.pkcs7_mime");
              _mailcap.addMailcap("application/x-pkcs7-signature;; x-java-content-handler=org.bouncycastle.mail.smime.handlers.x_pkcs7_signature");
              _mailcap.addMailcap("application/x-pkcs7-mime;; x-java-content-handler=org.bouncycastle.mail.smime.handlers.x_pkcs7_mime");
              _mailcap.addMailcap("multipart/signed;; x-java-content-handler=org.bouncycastle.mail.smime.handlers.multipart_signed");

              CommandMap.setDefaultCommandMap(_mailcap);
          } 
          
