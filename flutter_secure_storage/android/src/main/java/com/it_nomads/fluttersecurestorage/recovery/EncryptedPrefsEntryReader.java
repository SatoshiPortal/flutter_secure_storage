package com.it_nomads.fluttersecurestorage.recovery;

import com.google.crypto.tink.Aead;
import com.google.crypto.tink.DeterministicAead;
import com.google.crypto.tink.InsecureSecretKeyAccess;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.RegistryConfiguration;
import com.google.crypto.tink.TinkProtoKeysetFormat;
import com.google.crypto.tink.aead.AeadConfig;
import com.google.crypto.tink.daead.DeterministicAeadConfig;
import com.google.crypto.tink.subtle.Base64;
import com.google.crypto.tink.subtle.Hex;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Reads an EncryptedSharedPreferences data file one entry at a time, from the
 * entries already loaded in memory.
 *
 * It holds no Context, SharedPreferences or file handle, so it cannot write, and
 * it never generates a keyset or a key. An entry that does not belong to the
 * encrypted layout, or whose value does not authenticate, is skipped and logged
 * by name; it never hides the entries beside it. Values are never logged.
 */
public final class EncryptedPrefsEntryReader {
    public static final String KEY_KEYSET = "__androidx_security_crypto_encrypted_prefs_key_keyset__";
    public static final String VALUE_KEYSET = "__androidx_security_crypto_encrypted_prefs_value_keyset__";

    private static final String NULL_VALUE = "__NULL__";
    private static final int TYPE_STRING = 0;

    /** Supplies the existing master key; it must fail rather than create one. */
    public interface MasterKeySource {
        Aead existing() throws GeneralSecurityException;
    }

    private EncryptedPrefsEntryReader() {
    }

    /**
     * @param stored   every raw entry of the data file, as loaded
     * @param fileName the preferences file name, which is the associated data of every entry name
     * @return decrypted entry name to decrypted string value, in file order
     */
    public static Map<String, String> read(Map<String, ?> stored, String fileName,
            MasterKeySource masterKey, StringBuilder log) {
        Map<String, String> result = new LinkedHashMap<>();
        Object nameKeyset = stored.get(KEY_KEYSET);
        Object valueKeyset = stored.get(VALUE_KEYSET);
        if (!(nameKeyset instanceof String) || !(valueKeyset instanceof String)) {
            log.append("  [ESP] Keysets absent (key keyset: ")
                    .append(nameKeyset instanceof String ? "present" : "absent")
                    .append(", value keyset: ")
                    .append(valueKeyset instanceof String ? "present" : "absent")
                    .append(") - no encrypted-preferences layout to read\n");
            return result;
        }

        DeterministicAead names;
        Aead values;
        try {
            AeadConfig.register();
            DeterministicAeadConfig.register();
            Aead master = null;
            try {
                master = masterKey.existing();
                log.append("  [ESP] Master key loaded\n");
            } catch (GeneralSecurityException | RuntimeException e) {
                log.append("  [ESP] Master key unavailable, trying cleartext keysets\n");
                appendCauses(log, e);
            }
            names = keyset("key", (String) nameKeyset, master, log)
                    .getPrimitive(RegistryConfiguration.get(), DeterministicAead.class);
            values = keyset("value", (String) valueKeyset, master, log)
                    .getPrimitive(RegistryConfiguration.get(), Aead.class);
        } catch (GeneralSecurityException | RuntimeException e) {
            log.append("  [ESP] Keysets could not be opened\n");
            appendCauses(log, e);
            return result;
        }

        byte[] associatedData = fileName.getBytes(StandardCharsets.UTF_8);
        int foreign = 0;
        int failed = 0;
        for (Map.Entry<String, ?> entry : stored.entrySet()) {
            String storedName = entry.getKey();
            if (storedName == null || KEY_KEYSET.equals(storedName) || VALUE_KEYSET.equals(storedName)) {
                continue;
            }
            String name;
            try {
                name = utf8(names.decryptDeterministically(Base64.decode(storedName, Base64.DEFAULT), associatedData));
            } catch (GeneralSecurityException | RuntimeException e) {
                foreign++;
                log.append("  [ESP-SKIP] ").append(storedName)
                        .append(": name is not in the encrypted-preferences layout\n");
                continue;
            }
            if (NULL_VALUE.equals(name)) {
                log.append("  [ESP-SKIP] entry with a null name\n");
                continue;
            }
            if (!(entry.getValue() instanceof String)) {
                failed++;
                log.append("  [ESP-FAIL] ").append(name).append(": stored value is not a string\n");
                continue;
            }
            try {
                byte[] clear = values.decrypt(Base64.decode((String) entry.getValue(), Base64.DEFAULT),
                        storedName.getBytes(StandardCharsets.UTF_8));
                String value;
                try {
                    value = unwrap(clear);
                } finally {
                    Arrays.fill(clear, (byte) 0);
                }
                if (NULL_VALUE.equals(value)) {
                    log.append("  [ESP-SKIP] ").append(name).append(": null value\n");
                    continue;
                }
                if (result.containsKey(name)) {
                    log.append("  [ESP-SKIP] ").append(name).append(": duplicate name, first kept\n");
                    continue;
                }
                result.put(name, value);
                log.append("  [ESP-OK] ").append(name).append("\n");
            } catch (GeneralSecurityException | RuntimeException e) {
                failed++;
                log.append("  [ESP-FAIL] ").append(name).append(": ")
                        .append(e.getClass().getSimpleName()).append("\n");
            }
        }
        log.append("  [ESP] Entries read: ").append(result.size())
                .append(" | failed: ").append(failed)
                .append(" | not in this layout: ").append(foreign).append("\n");
        return result;
    }

    private static KeysetHandle keyset(String label, String hex, Aead master, StringBuilder log)
            throws GeneralSecurityException {
        byte[] bytes;
        try {
            bytes = Hex.decode(hex);
        } catch (RuntimeException e) {
            throw new GeneralSecurityException("The " + label + " keyset is not hex encoded");
        }
        try {
            GeneralSecurityException failure = null;
            if (master != null) {
                try {
                    KeysetHandle handle = TinkProtoKeysetFormat.parseEncryptedKeyset(bytes, master, new byte[0]);
                    log.append("  [ESP] The ").append(label).append(" keyset opened with the master key\n");
                    return handle;
                } catch (GeneralSecurityException e) {
                    failure = e;
                }
            }
            try {
                KeysetHandle handle = TinkProtoKeysetFormat.parseKeyset(bytes, InsecureSecretKeyAccess.get());
                log.append("  [ESP] The ").append(label).append(" keyset opened as cleartext\n");
                return handle;
            } catch (GeneralSecurityException e) {
                throw failure == null ? e : failure;
            }
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    private static String unwrap(byte[] clear) throws GeneralSecurityException {
        if (clear.length < 8) {
            throw new GeneralSecurityException("Value envelope too short");
        }
        ByteBuffer buffer = ByteBuffer.wrap(clear);
        int type = buffer.getInt();
        if (type != TYPE_STRING) {
            throw new GeneralSecurityException("Value type " + type + " is not a string");
        }
        buffer.getInt();
        byte[] text = new byte[buffer.remaining()];
        buffer.get(text);
        try {
            return utf8(text);
        } finally {
            Arrays.fill(text, (byte) 0);
        }
    }

    private static String utf8(byte[] bytes) throws GeneralSecurityException {
        try {
            CharBuffer chars = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes));
            return chars.toString();
        } catch (CharacterCodingException e) {
            throw new GeneralSecurityException("Not UTF-8 text");
        }
    }

    private static void appendCauses(StringBuilder log, Throwable failure) {
        Throwable cause = failure;
        int depth = 0;
        while (cause != null && depth < 6) {
            log.append("  [ESP]   cause ").append(depth).append(": ")
                    .append(cause.getClass().getName()).append(" - ")
                    .append(cause.getMessage()).append("\n");
            cause = cause.getCause();
            depth++;
        }
    }
}
