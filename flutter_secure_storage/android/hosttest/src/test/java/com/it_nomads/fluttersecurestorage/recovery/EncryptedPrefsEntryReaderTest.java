package com.it_nomads.fluttersecurestorage.recovery;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.google.crypto.tink.Aead;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.RegistryConfiguration;
import com.google.crypto.tink.aead.AeadKeyTemplates;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.security.GeneralSecurityException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

public class EncryptedPrefsEntryReaderTest {
    private static final String FIRST = "{\"mnemonicWords\":[\"alpha\",\"bravo\",\"charlie\"]}";
    private static final String SECOND = "{\"mnemonicWords\":[\"delta\",\"echo\",\"foxtrot\"]}";
    private static final String THIRD = "{\"mnemonicWords\":[\"golf\",\"hotel\",\"india\"]}";

    private EncryptedPrefsStoreFixture store;
    private StringBuilder log;

    @Before
    public void setUp() throws Exception {
        store = new EncryptedPrefsStoreFixture();
        log = new StringBuilder();
    }

    @After
    public void tearDown() throws Exception {
        store.delete();
    }

    private static Map<String, String> seeds() {
        Map<String, String> values = new LinkedHashMap<>();
        values.put("seed_aaaaaaaa", FIRST);
        values.put("seed_bbbbbbbb", SECOND);
        values.put("seed_cccccccc", THIRD);
        return values;
    }

    private Map<String, String> read(EncryptedPrefsEntryReader.MasterKeySource master) throws Exception {
        return EncryptedPrefsEntryReader.read(store.load(), EncryptedPrefsStoreFixture.FILE_NAME, master, log);
    }

    private Map<String, String> expected() {
        Map<String, String> expected = new LinkedHashMap<>();
        for (Map.Entry<String, String> entry : seeds().entrySet()) {
            expected.put(EncryptedPrefsStoreFixture.PREFIX + entry.getKey(), entry.getValue());
        }
        return expected;
    }

    private void assertNoValueLogged() {
        for (String word : new String[] {"alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel",
                "india", "mnemonicWords"}) {
            assertFalse("the log holds a value fragment: " + word, log.toString().contains(word));
        }
    }

    @Test
    public void readsANormalStoreWithTheMasterKey() throws Exception {
        store.addEncrypted(seeds(), false, Set.of());
        store.save();

        assertEquals(expected(), read(() -> store.master));
        assertNoValueLogged();
    }

    @Test
    public void readsCleartextKeysetsWhenTheMasterKeyIsUnavailable() throws Exception {
        store.addEncrypted(seeds(), true, Set.of());
        store.save();

        assertEquals(expected(), read(() -> {
            throw new GeneralSecurityException("Keystore cannot load the key");
        }));
    }

    @Test
    public void strayPlainPrefixedEntriesDoNotHideTheEncryptedSeeds() throws Exception {
        store.addPlain("seed_dddddddd", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        store.addEncrypted(seeds(), false, Set.of());
        store.addPlain("securityKey", "not base64 at all !!");
        store.save();

        assertEquals(expected(), read(() -> store.master));
        assertTrue(log.toString().contains("[ESP-SKIP] " + EncryptedPrefsStoreFixture.PREFIX + "seed_dddddddd"));
        assertTrue(log.toString().contains("not in this layout: 2"));
        assertNoValueLogged();
    }

    @Test
    public void aCorruptedEntryDoesNotHideItsSiblings() throws Exception {
        store.addEncrypted(seeds(), false, Set.of("seed_bbbbbbbb"));
        store.save();

        Map<String, String> expected = expected();
        expected.remove(EncryptedPrefsStoreFixture.PREFIX + "seed_bbbbbbbb");
        assertEquals(expected, read(() -> store.master));
        assertTrue(log.toString().contains("[ESP-FAIL] " + EncryptedPrefsStoreFixture.PREFIX + "seed_bbbbbbbb"));
        assertNoValueLogged();
    }

    @Test
    public void nothingOnDiskChanges() throws Exception {
        store.addPlain("seed_dddddddd", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        store.addEncrypted(seeds(), false, Set.of("seed_cccccccc"));
        store.save();
        Map<String, byte[]> before = store.snapshot();
        Aead foreign = KeysetHandle.generateNew(AeadKeyTemplates.AES256_GCM)
                .getPrimitive(RegistryConfiguration.get(), Aead.class);

        assertEquals(2, read(() -> store.master).size());
        assertTrue(read(() -> foreign).isEmpty());
        assertTrue(read(() -> {
            throw new GeneralSecurityException("Keystore cannot load the key");
        }).isEmpty());

        Map<String, byte[]> after = store.snapshot();
        assertEquals(before.keySet(), after.keySet());
        for (Map.Entry<String, byte[]> file : before.entrySet()) {
            assertArrayEquals(file.getKey(), file.getValue(), after.get(file.getKey()));
        }
    }

    @Test
    public void aStoreWithoutKeysetsReadsNothingAndDoesNotThrow() throws Exception {
        store.addPlain("seed_dddddddd", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        store.save();

        assertTrue(read(() -> store.master).isEmpty());
        assertTrue(log.toString().contains("Keysets absent"));
    }

    @Test
    public void aMasterKeyThatDoesNotOpenTheKeysetsReadsNothingAndDoesNotThrow() throws Exception {
        store.addEncrypted(seeds(), false, Set.of());
        store.save();
        Aead foreign = KeysetHandle.generateNew(AeadKeyTemplates.AES256_GCM)
                .getPrimitive(RegistryConfiguration.get(), Aead.class);

        assertTrue(read(() -> foreign).isEmpty());
        assertTrue(log.toString().contains("Keysets could not be opened"));
    }
}
