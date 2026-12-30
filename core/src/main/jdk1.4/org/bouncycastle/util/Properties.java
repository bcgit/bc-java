package org.bouncycastle.util;

import java.math.BigInteger;
import java.security.AccessControlException;
import java.security.AccessController;
import java.security.PrivilegedAction;
import java.security.Security;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.StringTokenizer;

/**
 * Utility method for accessing system properties.
 */
public class Properties
{
    /**
     * If set the provider will attempt, where possible, to behave the same way as the oracle one.
     */
    public static final String EMULATE_ORACLE = "org.bouncycastle.emulate.oracle";

    // Mirrored from the base org.bouncycastle.util.Properties so the down-ported
    // classes that reference them compile in the jdk1.4 build. Keep in step with base.
    public static final String PKCS12_IGNORE_USELESS_PASSWD = "org.bouncycastle.pkcs12.ignore_useless_passwd";
    public static final String PKCS12_MAX_IT_COUNT = "org.bouncycastle.pkcs12.max_it_count";
    public static final String PKCS12_STORE_IT_COUNT = "org.bouncycastle.pkcs12.store_it_count";
    public static final String PKCS12_PBKDF2_IT_COUNT = "org.bouncycastle.pkcs12.pbkdf2_it_count";
    public static final String BKS_MAX_IT_COUNT = "org.bouncycastle.bks.max_it_count";
    public static final String OPENSSH_MAX_ROUNDS = "org.bouncycastle.openssh.max_rounds";
    public static final String X509_CRL_CACHE_TTL = "org.bouncycastle.x509.crl_cache_ttl";
    public static final String X509_ENABLE_CRLDP = "org.bouncycastle.x509.enableCRLDP";
    public static final String X509_CRLDP_PROTOCOLS = "org.bouncycastle.x509.CRLDP_protocols";
    public static final String X509_MAX_NAME_CONSTRAINT_IP_RANGES = "org.bouncycastle.x509.max_name_constraint_ip_ranges";
    public static final String OCSP_MAX_RESPONSE_SIZE = "org.bouncycastle.ocsp.max_response_size";
    public static final String OCSP_MAX_RESPONSE_AGE = "org.bouncycastle.ocsp.max_response_age";
    public static final String OPENPGP_MAX_ARMOR_HEADER_LENGTH = "org.bouncycastle.openpgp.max_armor_header_length";
    public static final String OPENPGP_MAX_ARMOR_HEADERS = "org.bouncycastle.openpgp.max_armor_headers";
    public static final String OPENPGP_STRICT_PARTIAL_BODY_LENGTH = "org.bouncycastle.openpgp.strict_partial_body_length";
    public static final String OPENPGP_TEXT_SIG_ALLOW_LEGACY_CR = "org.bouncycastle.openpgp.text_sig_allow_legacy_cr";
    public static final String OPENPGP_CSF_BARE_CR_LINE_ENDING = "org.bouncycastle.openpgp.csf_bare_cr_line_ending";
    public static final String PKCS12_ALLOW_SUN_SECRET_KEYS = "org.bouncycastle.pkcs12.allow_sun_secret_keys";
    public static final String PKCS12_ALLOW_UNAUTHENTICATED_NO_MAC = "org.bouncycastle.pkcs12.allow_unauthenticated_no_mac";
    public static final String PKCS1_STRICT_DIGESTINFO = "org.bouncycastle.pkcs1.strict_digestinfo";
    public static final String JSSE_HOSTNAME_CHECK_CN_FALLBACK = "org.bouncycastle.jsse.hostname_check_cn_fallback";
    public static final String JSSE_USE_NAMED_GROUPS_ORDER = "org.bouncycastle.jsse.useNamedGroupsOrder";
    public static final String JSSE_USE_SIGNATURE_SCHEMES_ORDER = "org.bouncycastle.jsse.useSignatureSchemesOrder";
    public static final String JSSE_CLIENT_ENABLE_DELEGATED_TASKS = "org.bouncycastle.jsse.client.enableDelegatedTasks";
    public static final String JSSE_SERVER_ENABLE_DELEGATED_TASKS = "org.bouncycastle.jsse.server.enableDelegatedTasks";
    public static final String DRBG_EFFECTIVE_256BITS_ENTROPY = "org.bouncycastle.drbg.effective_256bits_entropy";
    public static final String DRBG_ENTROPY_SOURCE = "org.bouncycastle.drbg.entropysource";
    public static final String DRBG_ENTROPY_THREAD = "org.bouncycastle.drbg.entropy_thread";
    public static final String DRBG_GATHER_PAUSE_SECS = "org.bouncycastle.drbg.gather_pause_secs";
    public static final String ASN1_ALLOW_NON_DER_TIME = "org.bouncycastle.asn1.allow_non_der_time";
    public static final String ASN1_ALLOW_ZONELESS_UTCTIME = "org.bouncycastle.asn1.allow_zoneless_utctime";
    public static final String ASN1_MAX_CONS_DEPTH = "org.bouncycastle.asn1.max_cons_depth";
    public static final String ASN1_MAX_LIMIT = "org.bouncycastle.asn1.max_limit";
    public static final String DH_MAX_SIZE = "org.bouncycastle.dh.max_size";
    public static final String DH_ALLOW_SHORT_PRIVATE_VALUE = "org.bouncycastle.dh.allow_short_private_value";
    public static final String DSA_MAX_SIZE = "org.bouncycastle.dsa.max_size";
    public static final String BCFKS_MAX_IT_COUNT = "org.bouncycastle.bcfks.max_it_count";
    public static final String BCFKS_MAX_SCRYPT_MEMORY = "org.bouncycastle.bcfks.max_scrypt_memory";
    public static final String BCFKS_STORE_IT_COUNT = "org.bouncycastle.bcfks.store_it_count";
    public static final String BCFKS_SCRYPT_P_EQ_R = "org.bouncycastle.bcfks.scrypt_p_eq_r";
    public static final String PBE_MAX_ITERATION_COUNT = "org.bouncycastle.pbe.max_iteration_count";
    public static final String PBKDF2_LEGACY_CIPHER_PRF = "org.bouncycastle.pbkdf2.legacy_cipher_prf";
    public static final String PBE_MAX_SCRYPT_MEMORY = "org.bouncycastle.pbe.max_scrypt_memory";
    public static final String PKMAC_MAX_ITERATION_COUNT = "org.bouncycastle.pkmac.max_iteration_count";
    public static final String X509_MAX_POLICY_NODES = "org.bouncycastle.x509.max_policy_nodes";
    public static final String X509_MAX_CERT_PATH_BUILD_NODES = "org.bouncycastle.x509.max_cert_path_build_nodes";
    public static final String X509_ALLOW_LENIENT_RFC822_NAME = "org.bouncycastle.x509.allow_lenient_rfc822_name";
    public static final String X509_ALLOW_EMPTY_ISSUER_CERT = "org.bouncycastle.x509.allow_empty_issuer_cert";
    public static final String GCM_ALLOW_SHORT_TAGS = "org.bouncycastle.gcm.allow_short_tags";
    public static final String BKS_ENABLE_V1 = "org.bouncycastle.bks.enable_v1";

    /**
     * Opt in to the relaxed directoryName name-constraint matching required by GSMA SGP.22 v2.5
     * (Remote SIM Provisioning). Looser than RFC 5280 7.1, so defaults to off. See github #2327.
     */
    public static final String X509_SGP22_NAME_CONSTRAINTS = "org.bouncycastle.x509.sgp22_name_constraints";

    /**
     * Upper bound on the field size m accepted when building a characteristic-2 (F2m) elliptic curve;
     * an unbounded m from explicit EC parameters is an import-time CPU-exhaustion vector
     * (CVE-2024-29857). Default 1142 (twice 571).
     */
    public static final String EC_MAX_F2M_FIELD_SIZE = "org.bouncycastle.ec.max_f2m_field_size";
    public static final String MIME_MAX_DEPTH = "org.bouncycastle.mime.max_depth";

    /**
     * Whether a CMS key agreement recipient, having failed to unwrap the content-encryption key with the
     * RFC 5753 derivation, may retry with the raw user keying material as the KDF's SharedInfo.
     * <p>
     * RFC 5753 sec. 7.2 fixes the SharedInfo of the ECDH and 1-Pass ECMQV KDF as the DER-encoded
     * ECC-CMS-SharedInfo, which carries the ukm (the addedukm for ECMQV) as its entityUInfo. Some senders
     * feed the KDF the ukm itself instead, and BC did so for ECMQV from 1.53 to 1.86. Default (unset or
     * "true") keeps that retry, so such messages remain readable; set to "false" to accept only the
     * RFC 5753 form (and, for the SHA-1 KDF schemes, the RFC 3278 form that preceded it). Read via
     * {@link #isOverrideSet(String, boolean)}.
     */
    public static final String CMS_ALLOW_LEGACY_KEYAGREE_KDF = "org.bouncycastle.cms.allow_legacy_keyagree_kdf";

    /**
     * The largest number of distinct digest algorithms BC will compute over the content of one
     * SignedData message: the content digests CMSSignedData computes while its signers are verified
     * (one per digest algorithm, shared by the signers using it) and the digest calculators
     * CMSSignedDataParser runs over the content for the message's digestAlgorithms field. Each
     * algorithm beyond the limit raises a CMSException. Unset or 0, the default, leaves the number
     * unlimited, so the work a sender can demand is the content length times the algorithms it
     * names. Read via {@link #asInteger(String, int)}.
     */
    public static final String CMS_MAX_DIGEST_ALGORITHMS = "org.bouncycastle.cms.max_digest_algorithms";

    /**
     * Whether a CMS AuthenticatedData message without authenticated attributes may carry a non-zero
     * initialisation vector for a CBC-MAC (des-ede3-cbc or rc2-cbc as its macAlgorithm). Default false.
     * <p>
     * RFC 5652 sec. 9.2 makes the eContent octets alone the MAC input when authAttrs are absent, so
     * nothing covers the IV carried in the macAlgorithm parameters: the same difference XORed into the
     * IV and the first content block leaves a CBC-MAC unchanged. BC therefore writes these MACs with a
     * zero IV and refuses a non-zero one when authenticated attributes are absent; set to "true" to read
     * such messages, as written by BC before 1.87, accepting that their first eight content bytes are
     * not protected. A message with authenticated attributes is unaffected, as those bind the content.
     */
    public static final String CMS_ALLOW_UNAUTHENTICATED_CBC_MAC_IV = "org.bouncycastle.cms.allow_unauthenticated_cbc_mac_iv";

    /**
     * The largest SEED, in bytes, accepted in an LMS or HSS private key encoding. Default 1024.
     * <p>
     * SP 800-208 sec. 6.1 makes SEED n bytes (24 or 32 for the defined parameter sets), so the default is far
     * above any legitimate value; the bound keeps what a decoder commits to on the strength of a length field
     * read from untrusted data finite. A value below the parameter set's n is ignored, since SEED may not be
     * shorter than that.
     */
    public static final String LMS_MAX_SEED_LENGTH = "org.bouncycastle.lms.max_seed_length";

    /**
     * Whether a time-stamp token whose signing-time signed attribute disagrees with the genTime of its
     * TSTInfo passes validation. Default false.
     */
    public static final String TSP_ALLOW_INCONSISTENT_SIGNING_TIME = "org.bouncycastle.tsp.allow_inconsistent_signing_time";

    /**
     * The hash algorithms (comma separated digest names or OIDs) accepted for a time-stamp token's message imprint.
     */
    public static final String TSP_ALLOWED_IMPRINT_ALGORITHMS = "org.bouncycastle.tsp.allowed_imprint_algorithms";

    /**
     * The default crypto services constraint: "nist", "log", "legacy", "reject" or "none" (the default).
     */
    public static final String CONSTRAINTS_QUANTUM_VULNERABLE = "org.bouncycastle.constraints.quantum_vulnerable";

    /**
     * Whether a constraint installed from a property at start-up may be replaced. Default false.
     */
    public static final String CONSTRAINTS_ALLOW_OVERRIDE = "org.bouncycastle.constraints.allow_override";

    /**
     * Whether one SM9 encryption user key may serve both the SM9 KEM and SM9 public-key decryption
     * within the copy of the library in use. Default false.
     */
    public static final String SM9_ALLOW_MULTI_USE = "org.bouncycastle.sm9.allow_multi_use";

    /**
     * Whether an XMSS or XMSS^MT signature under an SP 800-208 n = 24 parameter set that fails to verify
     * as SP 800-208 specifies is tried again with the toByte(x, 24) prefix BC 1.85 to 1.87 used.
     * Default false.
     */
    public static final String XMSS_VERIFY_LEGACY_N24 = "org.bouncycastle.xmss.verify_legacy_n24";

    private Properties()
    {
    }

    private static final ThreadLocal threadProperties = new ThreadLocal();

    /**
     * Return whether a particular override has been set to true.
     *
     * @param propertyName the property name for the override.
     * @return true if the property is set to "true", false otherwise.
     */
    public static boolean isOverrideSet(String propertyName)
    {
        try
        {
            String p = getPropertyValue(propertyName);

            return "true".equalsIgnoreCase(p);
        }
        catch (AccessControlException e)
        {
            return false;
        }
    }

    /**
     * Return whether a particular override has been set to true.
     *
     * @param propertyName the property name for the override.
     * @return true if the property is set to "true", false otherwise.
     */
    public static boolean isOverrideSet(String propertyName, boolean defIsTrue)
    {
        try
        {
            String value = getPropertyValue(propertyName);
            if (value == null)
            {
                return defIsTrue;
            }
            else
            {
                return "true".equalsIgnoreCase(value);
            }
        }
        catch (AccessControlException e)
        {
            return false;
        }
    }

    /**
     * Enable the specified override property for the current thread only.
     *
     * @param propertyName the property name for the override.
     * @param enable true if the override should be enabled, false if it should be disabled.
     * @return true if the override was already set true, false otherwise.
     */
    public static boolean setThreadOverride(String propertyName, boolean enable)
    {
        boolean isSet = isOverrideSet(propertyName);

        Map localProps = (Map)threadProperties.get();
        if (localProps == null)
        {
            localProps = new HashMap();

            threadProperties.set(localProps);
        }

        localProps.put(propertyName, enable ? "true" : "false");

        return isSet;
    }

    /**
     * Remove any value for the specified override property for the current thread only.
     *
     * @param propertyName the property name for the override.
     * @return true if the override was already set true in thread local, false otherwise.
     */
    public static boolean removeThreadOverride(String propertyName)
    {
        Map localProps = (Map)threadProperties.get();
        if (localProps != null)
        {
            String p = (String)localProps.remove(propertyName);
            if (p != null)
            {
                //if (localProps.isEmpty())
                //{
                    //threadProperties.remove();
                //}

                return "true".equalsIgnoreCase(p);
            }
        }

        return false;
    }

    /**
     * Return whether a particular override has been set to false.
     *
     * @param propertyName the property name for the override.
     * @param isTrue true if the override should be true, false otherwise.
     * @return true if the property is set to the value of isTrue, false otherwise.
     */
    public static boolean isOverrideSetTo(String propertyName, boolean isTrue)
    {
        try
        {
            String propertyValue = getPropertyValue(propertyName);
            if (isTrue)
            {
                return isSetTrue(propertyValue);
            }
            return isSetFalse(propertyValue);
        }
        catch (AccessControlException e)
        {
            return false;
        }
    }

    public static int asInteger(String propertyName, int defaultValue)
    {
        String p = getPropertyValue(propertyName);

        if (p != null)
        {
            return Integer.parseInt(p);
        }

        return defaultValue;
    }
    
    public static BigInteger asBigInteger(String propertyName)
    {
        String p = getPropertyValue(propertyName);

        if (p != null)
        {
            return new BigInteger(p);
        }

        return null;
    }

    public static Set<String> asKeySet(String propertyName)
    {
        Set<String> set = new HashSet<String>();

        String p = getPropertyValue(propertyName);

        if (p != null)
        {
            StringTokenizer sTok = new StringTokenizer(p, ",");
            while (sTok.hasMoreElements())
            {
                set.add(Strings.toLowerCase(sTok.nextToken()).trim());
            }
        }

        return Collections.unmodifiableSet(set);
    }

    public static String getPropertyValue(final String propertyName)
    {
        String val = (String)AccessController.doPrivileged(new PrivilegedAction()
        {
            public Object run()
            {
                return Security.getProperty(propertyName);
            }
        });
        if (val != null)
        {
            return val;
        }

        Map localProps = (Map)threadProperties.get();
        if (localProps != null)
        {
            String p = (String)localProps.get(propertyName);
            if (p != null)
            {
                return p;
            }
        }

        return (String)AccessController.doPrivileged(new PrivilegedAction()
        {
            public Object run()
            {
                return System.getProperty(propertyName);
            }
        });
    }

    public static String getPropertyValue(final String propertyName,  String defValue)
    {
        String rv = getPropertyValue(propertyName);

        if (rv == null)
        {
            return defValue;
        }

        return rv;
    }

    private static boolean isSetFalse(String p)
    {
        if (p == null || p.length() != 5)
        {
            return false;
        }

        return (p.charAt(0) == 'f' || p.charAt(0) == 'F')
            && (p.charAt(1) == 'a' || p.charAt(1) == 'A')
            && (p.charAt(2) == 'l' || p.charAt(2) == 'L')
            && (p.charAt(3) == 's' || p.charAt(3) == 'S')
            && (p.charAt(4) == 'e' || p.charAt(4) == 'E');
    }

    private static boolean isSetTrue(String p)
    {
        if (p == null || p.length() != 4)
        {
            return false;
        }

        return (p.charAt(0) == 't' || p.charAt(0) == 'T')
            && (p.charAt(1) == 'r' || p.charAt(1) == 'R')
            && (p.charAt(2) == 'u' || p.charAt(2) == 'U')
            && (p.charAt(3) == 'e' || p.charAt(3) == 'E');
    }
}
