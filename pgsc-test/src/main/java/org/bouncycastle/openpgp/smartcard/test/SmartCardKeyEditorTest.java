package org.bouncycastle.openpgp.smartcard.test;

import org.bouncycastle.bcpg.sig.KeyFlags;
import org.bouncycastle.bcpg.sig.NotationData;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.api.ExternalOpenPGPKeyUtils;
import org.bouncycastle.openpgp.api.KeyPairGeneratorCallback;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.OpenPGPKeyEditor;
import org.bouncycastle.openpgp.api.OpenPGPMessageInputStream;
import org.bouncycastle.openpgp.api.OpenPGPMessageOutputStream;
import org.bouncycastle.openpgp.api.SignatureParameters;
import org.bouncycastle.openpgp.smartcard.BcOpenPGPSmartCardImplementation;
import org.bouncycastle.openpgp.smartcard.OpenPGPSmartCard;
import org.bouncycastle.openpgp.smartcard.OpenPGPSmartCardBackend;
import org.bouncycastle.openpgp.smartcard.OpenPGPSmartCardManager;
import org.bouncycastle.openpgp.smartcard.card.CardException;
import org.bouncycastle.openpgp.smartcard.simulator.SimulatorOpenPGPSmartCard;
import org.bouncycastle.openpgp.smartcard.simulator.SimulatorOpenPGPSmartCardBackend;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.io.Streams;
import org.bouncycastle.util.test.SimpleTestResult;
import org.bouncycastle.util.test.TestFailedException;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;

public class SmartCardKeyEditorTest
        extends AbstractOpenPGPSmartCardTest
{
    private final OpenPGPKey key;
    private final OpenPGPKey.OpenPGPPrivateKey primaryPrivKey;
    private final OpenPGPKey externalKey;

    public SmartCardKeyEditorTest(OpenPGPSmartCardManager manager, TestProperties properties)
    {
        super(manager, properties);

        try
        {
            key = api.generateKey(4)
                    .withPrimaryKey(
                            (KeyPairGeneratorCallback) g -> g.generateRsaKeyPair(2048),
                            SignatureParameters.Callback.Util.modifyHashedSubpackets(s ->
                            {
                                s.setKeyFlags(true, KeyFlags.CERTIFY_OTHER | KeyFlags.SIGN_DATA);
                                return s;
                            }))
                    .build();
            primaryPrivKey = key.getPrimarySecretKey().unlock();
            ExternalOpenPGPKeyUtils extKeyUtils = new ExternalOpenPGPKeyUtils(api.getImplementation());
            externalKey = extKeyUtils.toExternalKey(key);
        }
        catch (PGPException e)
        {
            throw new TestFailedException(SimpleTestResult.failed(this, e.getMessage()));
        }
    }

    @Override
    public String getName()
    {
        return "SmartCardKeyEditorTest";
    }

    @Override
    public void performTest()
            throws Exception
    {
        for (OpenPGPSmartCardBackend<?> backend : manager.getBackends())
        {
            performTestOn(backend);
        }
    }

    private void performTestOn(OpenPGPSmartCardBackend<?> backend)
            throws PGPException, CardException, IOException
    {
        // -DM System.out.println
        System.out.println("Run " + getName() + " on backend " + backend.getName());

        testAddingAndRevokingUserId(backend);
        testAddingPreferenceSignature(backend);
        testAddingSoftwareEncryptionSubkey(backend);
        testAddingSoftwareSigningSubkey(backend);
        testEditingWithoutAddingCustomPGPContentSignerBuilderProviderFactoryFails(backend);
    }

    /**
     * Add and then revoke a UserID.
     * The certification signature is created using the hardware-backed primary key,
     * the user-id will live on the software-certificate only.
     *
     * @param backend smart card backend
     */
    private void testAddingAndRevokingUserId(OpenPGPSmartCardBackend backend)
            throws PGPException, CardException, IOException
    {
        List<OpenPGPSmartCard> cards = backend.listSmartCards();
        for (OpenPGPSmartCard card : cards)
        {
            // -DM System.out.println
            System.out.println("Add and revoke user-id for key on card " + card.getCardType() + " (" + card.getSerialNumber() + ")");

            uploadTestKey(card, primaryPrivKey);

            OpenPGPKeyEditor editor = api.editKey(externalKey, c -> properties.getUserPin())
                    .addCustomPGPContentSignerBuilderProviderFactory(manager);
            editor.addUserId("Alice <alice@example.org>");
            OpenPGPKey extWithUserId = editor.done();

            isEquals("Expected 1 valid user-id.", 1, extWithUserId.getValidUserIds().size());
            isTrue("'Alice <alice@example.org>' needs to be bound now.", extWithUserId.getUserId("Alice <alice@example.org>").isBound());

            editor = api.editKey(extWithUserId, c -> properties.getUserPin())
                    .addCustomPGPContentSignerBuilderProviderFactory(manager);
            extWithUserId = editor.revokeIdentity(extWithUserId.getUserId("Alice <alice@example.org>"))
                    .done();
            isEquals("Expected 0 valid user-ids.", 0, extWithUserId.getValidUserIds().size());
        }
    }

    /**
     * Add a new direct-key signature on the keys primary key.
     * The signature will be created using the hardware-backed primary key.
     *
     * @param backend smart card backend
     */
    private void testAddingPreferenceSignature(OpenPGPSmartCardBackend backend)
            throws CardException, IOException, PGPException
    {
        List<OpenPGPSmartCard> cards = backend.listSmartCards();
        for (OpenPGPSmartCard card : cards)
        {
            // -DM System.out.println
            System.out.println("Add direct-key sig for key on " + card.getCardType() + " (" + card.getSerialNumber() + ")");

            uploadTestKey(card, primaryPrivKey);

            OpenPGPKeyEditor editor = api.editKey(externalKey, c -> properties.getUserPin())
                    .addCustomPGPContentSignerBuilderProviderFactory(manager);
            // Add some test notation within a direct-key sig
            editor.addDirectKeySignature(SignatureParameters.Callback.Util.modifyHashedSubpackets(subpackets ->
            {
                subpackets.addNotationData(false, true, "foo@example.org", "bar");
                return subpackets;
            }));
            OpenPGPKey extWithDKSig = editor.done();

            // check the direct-key sig
            OpenPGPCertificate.OpenPGPComponentSignature dkSig = extWithDKSig.getPrimaryKey().getLatestDirectKeySelfSignature();
            NotationData[] notations = dkSig.getSignature().getHashedSubPackets().getNotationDataOccurrences("foo@example.org");
            isEquals(1, notations.length);
        }
    }

    /**
     * Add a new encryption subkey to the key.
     * The subkey will be bound using the hardware-backed primary key, but the subkey itself will not be stored
     * on the smart card, but will be software-backed.
     * Intact-ness of the TSK is verified by encrypting and decrypting a message.
     *
     * @param backend smart card backend
     */
    private void testAddingSoftwareEncryptionSubkey(OpenPGPSmartCardBackend backend)
            throws CardException, IOException, PGPException
    {
        isEquals("Expect 0 encryption subkey before running the test", 0, externalKey.getEncryptionKeys().size());
        List<OpenPGPSmartCard> cards = backend.listSmartCards();
        for (OpenPGPSmartCard card : cards)
        {
            // -DM System.out.println
            System.out.println("Adding software-based encryption subkey for key on " + card.getCardType() + " (" + card.getSerialNumber() + ")");

            uploadTestKey(card, primaryPrivKey);

            OpenPGPKeyEditor editor = api.editKey(externalKey, properties.getUserPin())
                    .addCustomPGPContentSignerBuilderProviderFactory(manager);
            // add an encryption subkey, which will NOT live on the smart card itself.
            //  Instead, it will be a software key, which is bound by the hardware-backed primary key.
            editor.addEncryptionSubkey();

            // extWithSubkey has a hardware-backed primary key and software-backed encryption subkey
            OpenPGPKey extWithSubkey = editor.done();
            isEquals("Expected 1 encryption subkey after adding it.", 1, extWithSubkey.getEncryptionKeys().size());

            // Test (software-based) encryption
            ByteArrayOutputStream bOut = new ByteArrayOutputStream();
            OpenPGPMessageOutputStream mOut = api.signAndOrEncryptMessage()
                    .addEncryptionCertificate(extWithSubkey.toCertificate())
                    .open(bOut);
            mOut.write("Hello, World!\n".getBytes(StandardCharsets.UTF_8));
            mOut.close();

            ByteArrayInputStream bIn = new ByteArrayInputStream(bOut.toByteArray());
            OpenPGPMessageInputStream mIn = api.decryptAndOrVerifyMessage()
                    .addDecryptionKey(extWithSubkey)
                    .process(bIn);
            bOut = new ByteArrayOutputStream();
            Streams.pipeAll(mIn, bOut);
            mIn.close();

            isTrue("Expected decrypted plaintext to match",
                    Arrays.areEqual("Hello, World!\n".getBytes(StandardCharsets.UTF_8), bOut.toByteArray()));
        }
    }

    /**
     * Add a new signing subkey to the key.
     * The signing subkey will be software-backed and will be bound with a subkey binding signature issued by the
     * hardware-backed primary key. The binding signature will contain a primary-key-binding signature issued
     * by the software-backed subkey.
     * Intact-ness of the resulting TSK is tested by creating and verifying a message signed with the subkey.
     *
     * @param backend smart card backend
     */
    private void testAddingSoftwareSigningSubkey(OpenPGPSmartCardBackend backend)
            throws CardException, IOException, PGPException
    {
        isEquals("Expect 1 signing subkey before running the test", 1, externalKey.getSigningKeys().size());
        List<OpenPGPSmartCard> cards = backend.listSmartCards();
        for (OpenPGPSmartCard card : cards)
        {
            // -DM System.out.println
            System.out.println("Adding another software-based signing subkey for key on " + card.getCardType() + " (" + card.getSerialNumber() + ")");

            uploadTestKey(card, primaryPrivKey);

            OpenPGPKeyEditor editor = api.editKey(externalKey, properties.getUserPin())
                    .addCustomPGPContentSignerBuilderProviderFactory(manager);
            // add a signing subkey, which will NOT live on the smart card itself.
            //  Instead, it will be a software key, which is bound by the hardware-backed primary key.
            editor.addSigningSubkey();

            OpenPGPKey extWithSubkey = editor.done();
            isEquals("Expected 2 signing subkeys after adding one.", 2, extWithSubkey.getSigningKeys().size());
            OpenPGPKey.OpenPGPSecretKey newSigningKey = extWithSubkey.getSecretKey(extWithSubkey.getSigningKeys().get(1));
            isTrue("Expect new signing key to be bound properly (subkey-binding with embedded primary-key-binding)",
                    newSigningKey.isBound());

            // Test (software-based) signing
            ByteArrayOutputStream bOut = new ByteArrayOutputStream();
            OpenPGPMessageOutputStream mOut = api.signAndOrEncryptMessage()
                    .addSigningKey(newSigningKey, (char[]) null, null) // explicitly sign with new subkey
                    .open(bOut);
            mOut.write("Hello, World!\n".getBytes(StandardCharsets.UTF_8));
            mOut.close();

            ByteArrayInputStream bIn = new ByteArrayInputStream(bOut.toByteArray());
            OpenPGPMessageInputStream mIn = api.decryptAndOrVerifyMessage()
                    .addVerificationCertificate(extWithSubkey.toCertificate())
                    .process(bIn);
            bOut = new ByteArrayOutputStream();
            Streams.pipeAll(mIn, bOut);
            mIn.close();
            OpenPGPMessageInputStream.Result result = mIn.getResult();

            isEquals("Expected one signature", 1, result.getSignatures().size());
            isEquals("Expected message to be signed with the new signing subkey",
                    result.getSignatures().get(0).getKeyIdentifier(), newSigningKey.getKeyIdentifier());
        }
    }

    private void testEditingWithoutAddingCustomPGPContentSignerBuilderProviderFactoryFails(
            OpenPGPSmartCardBackend backend)
            throws CardException, IOException, PGPException
    {
        List<OpenPGPSmartCard> cards = backend.listSmartCards();
        for (OpenPGPSmartCard card : cards)
        {
            // -DM System.out.println
            System.out.println("Adding another software-based signing subkey for key on " + card.getCardType() + " (" + card.getSerialNumber() + ")");

            uploadTestKey(card, primaryPrivKey);

            OpenPGPKeyEditor editor = api.editKey(externalKey, properties.getUserPin());
            testException("Cannot initialize signature generator for external key", "PGPException",
                    () -> editor.addUserId("Alice <alice@example.org>").done());

        }
    }

    private void uploadTestKey(OpenPGPSmartCard card, OpenPGPKey.OpenPGPPrivateKey privKey)
            throws CardException
    {
        try (OpenPGPSmartCard.Session session = card.open(true))
        {
            session.reset();
            session.uploadSigningKey(privKey, c -> properties.getAdminPin());
        }
        catch (IOException | PGPException e)
        {
            throw new RuntimeException(e);
        }
    }

    public static void main(String[] args)
            throws PGPException
    {
        OpenPGPSmartCardManager m = new OpenPGPSmartCardManager();
        SimulatorOpenPGPSmartCardBackend backend = new SimulatorOpenPGPSmartCardBackend(new BcOpenPGPSmartCardImplementation());
        backend.addSmartCard(new SimulatorOpenPGPSmartCard(backend, 1234));
        m.addBackend(backend);
        runTest(new SmartCardKeyEditorTest(m, new TestProperties(1234)));
    }
}
