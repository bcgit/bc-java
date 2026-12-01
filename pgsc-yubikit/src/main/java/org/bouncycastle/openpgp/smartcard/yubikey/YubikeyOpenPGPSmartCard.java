package org.bouncycastle.openpgp.smartcard.yubikey;

import com.yubico.yubikit.core.YubiKeyDevice;
import com.yubico.yubikit.core.application.ApplicationNotAvailableException;
import com.yubico.yubikit.core.application.BadResponseException;
import com.yubico.yubikit.core.application.InvalidPinException;
import com.yubico.yubikit.core.keys.PrivateKeyValues;
import com.yubico.yubikit.core.keys.PublicKeyValues;
import com.yubico.yubikit.core.smartcard.ApduException;
import com.yubico.yubikit.core.smartcard.SmartCardConnection;
import com.yubico.yubikit.management.DeviceInfo;
import com.yubico.yubikit.openpgp.AlgorithmAttributes;
import com.yubico.yubikit.openpgp.DiscretionaryDataObjects;
import com.yubico.yubikit.openpgp.KeyRef;
import com.yubico.yubikit.openpgp.KeyStatus;
import com.yubico.yubikit.openpgp.OpenPgpCurve;
import com.yubico.yubikit.openpgp.OpenPgpSession;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.cryptlib.CryptlibObjectIdentifiers;
import org.bouncycastle.asn1.edec.EdECObjectIdentifiers;
import org.bouncycastle.jcajce.provider.asymmetric.util.ECUtil;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPKeyPair;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPRuntimeOperationException;
import org.bouncycastle.openpgp.api.KeyPassphraseProvider;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.exception.KeyPassphraseException;
import org.bouncycastle.openpgp.smartcard.OpenPGPHardwareKey;
import org.bouncycastle.openpgp.smartcard.OpenPGPSmartCard;
import org.bouncycastle.openpgp.smartcard.card.CardException;
import org.bouncycastle.openpgp.smartcard.card.SupportedAlgorithms;

import java.io.IOException;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;

public class YubikeyOpenPGPSmartCard
        extends OpenPGPSmartCard
{

    private final DeviceInfo deviceInfo;
    private final YubiKeyDevice device;
    private final Map<KeyRef, OpenPGPHardwareKey> hardwareKeys = new HashMap<>();
    private final Map<KeyRef, List<AlgorithmAttributes>> supportedAlgorithms;

    public YubikeyOpenPGPSmartCard(YubikeyOpenPGPSmartCardBackend backend,
                                   DeviceInfo deviceInfo,
                                   YubiKeyDevice device)
            throws CardException
    {
        super(backend);
        this.deviceInfo = deviceInfo;
        this.device = device;

        try (YubikeySession session = open(true))
        {
            supportedAlgorithms = session.getAlgorithmInformation();
            readMetadata(session);
        }
        catch (ApduException | IOException | BadResponseException e)
        {
            throw new CardException("Cannot perform initial read from Yubikey " + getSerialNumber(), e);
        }
    }

    @Override
    public YubikeySession open(boolean exclusive)
            throws CardException
    {
        try
        {
            return new YubikeySession(this, openSession());
        }
        catch (IOException | ApduException e)
        {
            throw new CardException("Cannot open session", e);
        }
    }

    private void readMetadata(YubikeySession session)
            throws CardException
    {
        hardwareKeys.clear();
        DiscretionaryDataObjects discretionary = session.getDiscretionary();

        for (KeyRef keyRef : KeyRef.values())
        {
            KeyStatus keyStatus = discretionary.getKeyStatus(keyRef);
            if (keyStatus == null || keyStatus == KeyStatus.NONE)
            {
                continue;
            }

            byte[] fingerprint = discretionary.getFingerprint(keyRef);
            Date generationTime = new Date(discretionary.getGenerationTime(keyRef) * 1000L);
            hardwareKeys.put(keyRef, new OpenPGPHardwareKey(
                    this,
                    keyRef.getValue(),
                    keyStatus.value,
                    fingerprint,
                    generationTime));
        }
    }

    public OpenPgpSession openSession()
            throws IOException, ApduException, CardException
    {
        try
        {
            return new OpenPgpSession(device.openConnection(SmartCardConnection.class));
        }
        catch (ApplicationNotAvailableException e)
        {
            throw new CardException("Cannot open OpenPGP session on device " + getSerialNumber()
                    + " (" + getCardType() + " " + getVersion() + ")", e);
        }
    }

    @Override
    public Integer getSerialNumber()
    {
        return deviceInfo.getSerialNumber();
    }

    @Override
    public String getVersion()
    {
        return deviceInfo.getVersionName();
    }

    /**
     * Return all supported key algorithms for all key slots.
     * <p>
     * NOTE: yubikit's {@code AlgorithmAttributes.Rsa} / {@code .Ec} subclasses and their
     * {@code getAlgorithmId()} / {@code getNLen()} / {@code getCurve()} accessors are all package-private
     * in {@code com.yubico.yubikit.openpgp}, so the only way to read the attributes from outside that
     * package is to parse the {@code toString()} rendering. That rendering is not API and may change in
     * any yubikit release, so every field here is optional: an attribute that cannot be parsed is skipped
     * rather than allowed to throw, which degrades {@link #isKeySupported} to "not supported" instead of
     * failing the whole card. Replace this with the typed accessors if yubikit ever publishes them.
     *
     * @return {@link SupportedAlgorithms}
     */
    @Override
    public SupportedAlgorithms getSupportedAlgorithms()
    {
        List<SupportedAlgorithms.Algorithm> algs = new ArrayList<SupportedAlgorithms.Algorithm>();
        for (KeyRef keyRef : supportedAlgorithms.keySet())
        {
            List<AlgorithmAttributes> attributes = supportedAlgorithms.get(keyRef);
            if (attributes == null)
            {
                continue;
            }

            for (Iterator<AlgorithmAttributes> it = attributes.iterator(); it.hasNext(); )
            {
                String s = String.valueOf(it.next());

                int algId = parseIntField(s, "algorithmId=");
                if (algId < 0)
                {
                    continue;
                }

                if (s.startsWith("Rsa{"))
                {
                    int nLen = parseIntField(s, "nLen=");
                    if (nLen > 0)
                    {
                        algs.add(new SupportedAlgorithms.RSA(keyRef.getValue(), algId, nLen));
                    }
                }
                else if (s.startsWith("Ec{"))
                {
                    ASN1ObjectIdentifier curve = toCurveOid(parseField(s, "curve="));
                    if (curve != null)
                    {
                        algs.add(new SupportedAlgorithms.EC(keyRef.getValue(), algId, curve));
                    }
                }
            }
        }
        return new SupportedAlgorithms(algs);
    }

    @Override
    public OpenPGPHardwareKey getKeyByKeyRef(byte keyRef)
    {
        OpenPGPHardwareKey key = hardwareKeys.get(from(keyRef));
        if (key == null)
        {
            throw new NoSuchElementException("No key with keyRef " + keyRef);
        }
        return key;
    }

    @Override
    public List<OpenPGPHardwareKey> getKeys()
    {
        return new ArrayList<>(hardwareKeys.values());
    }

    /**
     * Extract the value of <code>key</code> from a <code>toString()</code> rendering of the shape
     * <code>Name{a=1, b=2}</code>, or null if the field is absent or unterminated.
     */
    private static String parseField(String s, String key)
    {
        int start = s.indexOf(key);
        if (start < 0)
        {
            return null;
        }
        start += key.length();

        int end = s.length();
        for (int i = start; i != s.length(); i++)
        {
            char c = s.charAt(i);
            if (c == ',' || c == '}')
            {
                end = i;
                break;
            }
        }
        return s.substring(start, end).trim();
    }

    /**
     * As {@link #parseField}, but decoded as a non-negative decimal integer; -1 if absent or unparsable.
     */
    private static int parseIntField(String s, String key)
    {
        String value = parseField(s, key);
        if (value == null)
        {
            return -1;
        }
        try
        {
            int parsed = Integer.parseInt(value);
            return parsed < 0 ? -1 : parsed;
        }
        catch (NumberFormatException e)
        {
            return -1;
        }
    }

    private static ASN1ObjectIdentifier toCurveOid(String curveName)
    {
        if (curveName == null)
        {
            return null;
        }
        if ("X25519".equals(curveName))
        {
            return CryptlibObjectIdentifiers.curvey25519;
        }
        if ("Ed25519".equals(curveName))
        {
            return EdECObjectIdentifiers.id_Ed25519;
        }
        // null for an unrecognised name; the caller skips the entry rather than building an
        // Algorithm whose curve would NPE on the first match() call.
        return ECUtil.getNamedCurveOid(curveName);
    }

    @Override
    public YubikeyOpenPGPSmartCardBackend getBackend()
    {
        return (YubikeyOpenPGPSmartCardBackend) super.getBackend();
    }

    @Override
    public String getCardType()
    {
        return "YubikeySmartCard";
    }

    private KeyRef from(byte k)
    {
        for (KeyRef ref : KeyRef.values())
        {
            if (ref.getValue() == k)
            {
                return ref;
            }
        }
        throw new IllegalArgumentException("unknown key ref: " + k);
    }

    public class YubikeySession extends Session
    {
        private final OpenPgpSession session;

        protected YubikeySession(YubikeyOpenPGPSmartCard card, OpenPgpSession session)
        {
            super(card);
            this.session = session;
        }

        @Override
        protected YubikeyOpenPGPSmartCard getCard()
        {
            return (YubikeyOpenPGPSmartCard) card;
        }

        @Override
        public boolean checkUserPIN(CardPinProvider userPinProvider)
                throws CardException
        {
            char[] pin = requirePin(userPinProvider, "user");
            try
            {
                if (session.getPinStatus().getAttemptsUser() == 0)
                {
                    throw new CardException("No user PIN attempts left.");
                }
                session.verifyUserPin(pin, false);
                return true;
            }
            catch (ApduException | IOException e)
            {
                throw new CardException("Cannot check user PIN", e);
            }
            catch (InvalidPinException e)
            {
                return false;
            }
            finally
            {
                Arrays.fill(pin, '\0');
            }
        }

        @Override
        public boolean checkAdminPIN(CardPinProvider adminPinProvider)
                throws CardException
        {
            char[] pin = requirePin(adminPinProvider, "admin");
            try
            {
                if (session.getPinStatus().getAttemptsAdmin() == 0)
                {
                    throw new CardException("No admin PIN attempts left.");
                }
                session.verifyAdminPin(pin);
                return true;
            }
            catch (ApduException | IOException e)
            {
                throw new CardException("Cannot check admin PIN", e);
            }
            catch (InvalidPinException e)
            {
                return false;
            }
            finally
            {
                Arrays.fill(pin, '\0');
            }
        }

        @Override
        public YubikeySession changeUserPIN(CardPinProvider oldPinProvider, CardPinProvider newPinProvider)
                throws CardException
        {
            char[] oldPin = requirePin(oldPinProvider, "user");
            char[] newPin = null;
            try
            {
                newPin = requirePin(newPinProvider, "user");
                session.changeUserPin(oldPin, newPin);
            }
            catch (ApduException | IOException e)
            {
                throw new CardException("Cannot change user PIN on device " + getSerialNumber(), e);
            }
            catch (InvalidPinException e)
            {
                throw new CardException("Wrong user PIN provided for device " + getSerialNumber(), e);
            }
            finally
            {
                Arrays.fill(oldPin, '\0');
                if (newPin != null)
                {
                    Arrays.fill(newPin, '\0');
                }
            }
            return this;
        }

        @Override
        public YubikeySession changeAdminPIN(CardPinProvider oldPinProvider, CardPinProvider newPinProvider)
                throws CardException
        {
            char[] oldPin = requirePin(oldPinProvider, "admin");
            char[] newPin = null;
            try
            {
                newPin = requirePin(newPinProvider, "admin");
                session.changeAdminPin(oldPin, newPin);
            }
            catch (ApduException | IOException e)
            {
                throw new CardException("Cannot change admin PIN on device " + getSerialNumber(), e);
            }
            catch (InvalidPinException e)
            {
                // TODO: Dedicated Exception for PIN errors?
                //  Cannot reuse KeyPassphraseException, as those are bound to OpenPGP keys, not cards.
                throw new CardException("Wrong admin PIN provided for device " + getSerialNumber(), e);
            }
            finally
            {
                Arrays.fill(oldPin, '\0');
                if (newPin != null)
                {
                    Arrays.fill(newPin, '\0');
                }
            }
            return this;
        }

        @Override
        public YubikeyOpenPGPSmartCard reset()
                throws CardException
        {
            try
            {
                session.reset();
                readMetadata(this);
            }
            catch (ApduException | IOException e)
            {
                throw new CardException("Cannot reset Yubikey " + getSerialNumber(), e);
            }
            return (YubikeyOpenPGPSmartCard) card;
        }

        @Override
        public YubikeySession uploadKey(byte keyRefByte,
                                                 OpenPGPKey.OpenPGPPrivateKey key,
                                                 char[] adminPin)
                throws CardException, PGPException
        {
            if (!isKeySupported(keyRefByte, key.getPublicKey()))
            {
                throw new CardException("Key type " + key.getPublicKey().getAlgorithm() + " not supported for keyRef " + keyRefByte);
            }

            return uploadKey(keyRefByte, key.getKeyPair(), adminPin);
        }

        @Override
        protected PGPPublicKey implGenerateKey(SupportedAlgorithms.Algorithm algorithm,
                                               int keyVersion,
                                               int publicKeyAlgorithmTag,
                                               boolean subkey,
                                               CardPinProvider adminPinProvider)
                throws CardException
        {
            KeyRef keyRef = from(algorithm.keyRef);
            // resolve the curve before the session, so an unknown one cannot cost the key in the slot
            OpenPgpCurve curve = null;
            if (algorithm instanceof SupportedAlgorithms.EC)
            {
                curve = getBackend().curveFromOID(((SupportedAlgorithms.EC)algorithm).curve);
            }
            else if (!(algorithm instanceof SupportedAlgorithms.RSA))
            {
                throw new IllegalArgumentException("Unknown algorithm " + algorithm);
            }

            char[] adminPin = requirePin(adminPinProvider, "admin");
            try
            {
                session.verifyAdminPin(adminPin);
                PublicKeyValues pkVals;
                if (curve != null)
                {
                    pkVals = session.generateEcKey(keyRef, curve);
                }
                else
                {
                    pkVals = session.generateRsaKey(keyRef, ((SupportedAlgorithms.RSA)algorithm).keySize);
                }

                // the creation time is part of the fingerprint, so it is held to whole seconds throughout
                int time = (int)(System.currentTimeMillis() / 1000);
                PGPPublicKey publicKey = getBackend().convertPublicKey(
                        pkVals, keyVersion, publicKeyAlgorithmTag, new Date(time * 1000L), subkey);

                // as on upload, record the fingerprint and creation time the key is later reconstructed from
                session.setFingerprint(keyRef, getBackend().toStoredFingerprint(publicKey));
                session.setGenerationTime(keyRef, time);

                readMetadata(this);

                return publicKey;
            }
            catch (ApduException | IOException e)
            {
                throw new CardException("Cannot communicate with device " + getSerialNumber(), e);
            }
            catch (InvalidPinException e)
            {
                throw new CardException("Wrong admin PIN provided for device " + getSerialNumber(), e);
            }
            catch (BadResponseException | NoSuchAlgorithmException | InvalidKeySpecException | PGPException e)
            {
                throw new CardException("Cannot generate key on device " + getSerialNumber(), e);
            }
            finally
            {
                Arrays.fill(adminPin, '\0');
            }
        }

        public YubikeySession uploadKey(byte keyRefByte,
                                                 PGPKeyPair keyPair,
                                                 char[] adminPin)
                throws CardException, PGPException
        {
            try
            {
                KeyRef keyRef = from(keyRefByte);
                session.verifyAdminPin(adminPin);

                // write private key
                PrivateKeyValues privVal = getBackend().convertPrivateKey(keyPair);
                session.putKey(keyRef, privVal);
                // write fingerprint
                session.setFingerprint(keyRef, getBackend().toStoredFingerprint(keyPair.getPublicKey()));

                // write creation time
                int time = (int) (keyPair.getPublicKey().getCreationTime().getTime() / 1000);
                session.setGenerationTime(keyRef, time);

                readMetadata(this);
            }
            catch (ApduException | IOException | BadResponseException e)
            {
                throw new CardException("Cannot upload key to Yubikey " + getSerialNumber() + ", slot " + keyRefByte, e);
            }
            catch (InvalidPinException e)
            {
                throw new CardException("Invalid Admin PIN.", e);
            }

            return this;
        }

        @Override
        public byte[] sign(byte[] digestOrMessage,
                           OpenPGPHardwareKey hardwareKey,
                           OpenPGPKey.OpenPGPSecretKey stubKey,
                           KeyPassphraseProvider userPinProvider)
                throws KeyPassphraseException, CardException
        {
            char[] pin = requireUserPin(userPinProvider, stubKey);

            try
            {
                if (hardwareKey.getKeyRef() == OpenPGPHardwareKey.KEY_REF_SIGNATURE)
                {
                    session.verifyUserPin(pin, false);
                    return session.sign(digestOrMessage);
                }
                else if (hardwareKey.getKeyRef() == OpenPGPHardwareKey.KEY_REF_AUTHENTICATION)
                {
                    // authentication requires extended verification
                    session.verifyUserPin(pin, true);
                    return session.authenticate(digestOrMessage);
                }
                else
                {
                    throw new PGPException("Cannot sign/authenticate with this key. KeyRef: " + hardwareKey.getKeyRef());
                }
            }
            catch (PGPException e)
            {
                throw new PGPRuntimeOperationException("Unable to create signature: " + e.getMessage(), e);
            }
            catch (ApduException | IOException e)
            {
                throw new CardException("Exception communicating with card. Cannot sign.", e);
            }
            catch (InvalidPinException e)
            {
                throw new KeyPassphraseException(stubKey, "Wrong PIN for card " + getSerialNumber(), e);
            }
            finally
            {
                Arrays.fill(pin, (char)0);
            }
        }

        @Override
        public byte[] decrypt(byte[] message,
                              OpenPGPHardwareKey openPGPHardwareKey,
                              OpenPGPKey.OpenPGPSecretKey stubKey,
                              KeyPassphraseProvider userPinProvider)
                throws PGPException, CardException
        {
            char[] pin = requireUserPin(userPinProvider, stubKey);

            try
            {
                session.verifyUserPin(pin, true);
                if (openPGPHardwareKey.getKeyRef() == OpenPGPHardwareKey.KEY_REF_DECRYPTION)
                {
                    return session.decrypt(message);
                }
                else
                {
                    throw new PGPException("Cannot decrypt with this key. KeyRef: " + openPGPHardwareKey.getKeyRef());
                }
            }
            catch (PGPException e)
            {
                throw new PGPRuntimeOperationException("Unable to decrypt: " + e.getMessage(), e);
            }
            catch (ApduException | IOException e)
            {
                throw new CardException("Exception communicating with card " + getSerialNumber() + ". Cannot decrypt.", e);
            }
            catch (InvalidPinException e)
            {
                throw new KeyPassphraseException(stubKey, "Wrong PIN for card " + getSerialNumber(), e);
            }
            finally
            {
                Arrays.fill(pin, (char)0);
            }
        }

        @Override
        public byte[] decrypt(PublicKey publicKey,
                              OpenPGPHardwareKey openPGPHardwareKey,
                              OpenPGPKey.OpenPGPSecretKey stubKey,
                              KeyPassphraseProvider userPinProvider)
                throws PGPException, CardException
        {
            char[] pin = requireUserPin(userPinProvider, stubKey);

            try
            {
                session.verifyUserPin(pin, true);
                if (openPGPHardwareKey.getKeyRef() == OpenPGPHardwareKey.KEY_REF_DECRYPTION)
                {
                    PublicKeyValues pkVal = PublicKeyValues.fromPublicKey(publicKey);
                    return session.decrypt(pkVal);
                }
                else
                {
                    throw new PGPException("Cannot decrypt with this key. KeyRef: " + openPGPHardwareKey.getKeyRef() + ", Card: " + getSerialNumber());
                }
            }
            catch (PGPException e)
            {
                throw new PGPRuntimeOperationException("Unable to decrypt: " + e.getMessage(), e);
            }
            catch (ApduException | IOException e)
            {
                throw new CardException("Exception communicating with card " + getSerialNumber() + ". Cannot decrypt.", e);
            }
            catch (InvalidPinException e)
            {
                throw new KeyPassphraseException(stubKey, "Wrong PIN for card " + getSerialNumber(), e);
            }
            finally
            {
                Arrays.fill(pin, (char)0);
            }
        }

        @Override
        public PGPPublicKey reconstructPGPPublicKey(byte keyRefByte)
                throws CardException, PGPException
        {
            KeyRef keyRef = from(keyRefByte);
            DiscretionaryDataObjects ddo = getDiscretionary();
            KeyStatus keyStatus = ddo.getKeyStatus(keyRef);
            if (keyStatus == null || keyStatus == KeyStatus.NONE)
            {
                return null;
            }
            byte[] fingerprint = ddo.getFingerprint(keyRef);
            // the card stores the generation time as seconds since the epoch
            Date creationTime = new Date(ddo.getGenerationTime(keyRef) * 1000L);
            PublicKeyValues pkVal = getPublicKeyValue(keyRef);

            try
            {
                return getBackend().convertPublicKey(pkVal, fingerprint, creationTime);
            }
            catch (NoSuchAlgorithmException | InvalidKeySpecException e)
            {
                throw new PGPException("Cannot convert public key", e);
            }
        }

        private PublicKeyValues getPublicKeyValue(KeyRef keyRef)
                throws CardException
        {
            try
            {
                return session.getPublicKey(keyRef);
            }
            catch (BadResponseException | IOException | ApduException e)
            {
                throw new CardException("Cannot extract public key value for " + keyRef, e);
            }
        }

        @Override
        public void close() throws IOException
        {
            session.close();
        }

        public Map<KeyRef, List<AlgorithmAttributes>> getAlgorithmInformation()
                throws BadResponseException, ApduException, IOException
        {
            return session.getAlgorithmInformation();
        }

        private DiscretionaryDataObjects getDiscretionary()
                throws CardException
        {
            try
            {
                return session
                        .getApplicationRelatedData()
                        .getDiscretionary();
            }
            catch (ApduException | IOException e)
            {
                throw new CardException("Cannot get discretionary data objects", e);
            }
        }
    }
}
