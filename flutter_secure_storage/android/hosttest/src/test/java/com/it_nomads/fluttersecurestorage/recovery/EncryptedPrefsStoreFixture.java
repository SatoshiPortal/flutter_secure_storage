package com.it_nomads.fluttersecurestorage.recovery;

import com.google.crypto.tink.Aead;
import com.google.crypto.tink.DeterministicAead;
import com.google.crypto.tink.InsecureSecretKeyAccess;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.RegistryConfiguration;
import com.google.crypto.tink.TinkProtoKeysetFormat;
import com.google.crypto.tink.aead.AeadConfig;
import com.google.crypto.tink.aead.AeadKeyTemplates;
import com.google.crypto.tink.daead.DeterministicAeadConfig;
import com.google.crypto.tink.daead.DeterministicAeadKeyTemplates;
import com.google.crypto.tink.subtle.Base64;
import com.google.crypto.tink.subtle.Hex;

import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import java.io.ByteArrayInputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import javax.xml.parsers.DocumentBuilderFactory;

/**
 * A real EncryptedSharedPreferences data file on disk: genuine Tink keysets and
 * ciphertexts in the layout androidx.security.crypto writes, synthetic values.
 * The Android Keystore master key is replaced by an in-memory AES256-GCM key.
 */
final class EncryptedPrefsStoreFixture {
    static final String FILE_NAME = "FlutterSecureStorage";
    static final String PREFIX = "VGhpcyBpcyB0aGUgcHJlZml4IGZvciBhIHNlY3VyZSBzdG9yYWdlCg_";

    final Path directory;
    final Path dataFile;
    final Aead master;
    final Map<String, String> raw = new LinkedHashMap<>();

    EncryptedPrefsStoreFixture() throws Exception {
        AeadConfig.register();
        DeterministicAeadConfig.register();
        directory = Files.createTempDirectory("fss-recovery-test");
        dataFile = directory.resolve(FILE_NAME + ".xml");
        master = KeysetHandle.generateNew(AeadKeyTemplates.AES256_GCM)
                .getPrimitive(RegistryConfiguration.get(), Aead.class);
    }

    void addEncrypted(Map<String, String> values, boolean cleartextKeysets, Set<String> corrupt) throws Exception {
        KeysetHandle namesHandle = KeysetHandle.generateNew(DeterministicAeadKeyTemplates.AES256_SIV);
        KeysetHandle valuesHandle = KeysetHandle.generateNew(AeadKeyTemplates.AES256_GCM);
        DeterministicAead names = namesHandle.getPrimitive(RegistryConfiguration.get(), DeterministicAead.class);
        Aead aead = valuesHandle.getPrimitive(RegistryConfiguration.get(), Aead.class);
        raw.put(EncryptedPrefsEntryReader.KEY_KEYSET, Hex.encode(cleartextKeysets
                ? TinkProtoKeysetFormat.serializeKeyset(namesHandle, InsecureSecretKeyAccess.get())
                : TinkProtoKeysetFormat.serializeEncryptedKeyset(namesHandle, master, new byte[0])));
        raw.put(EncryptedPrefsEntryReader.VALUE_KEYSET, Hex.encode(cleartextKeysets
                ? TinkProtoKeysetFormat.serializeKeyset(valuesHandle, InsecureSecretKeyAccess.get())
                : TinkProtoKeysetFormat.serializeEncryptedKeyset(valuesHandle, master, new byte[0])));
        for (Map.Entry<String, String> entry : values.entrySet()) {
            String encryptedName = Base64.encode(names.encryptDeterministically(
                    (PREFIX + entry.getKey()).getBytes(StandardCharsets.UTF_8),
                    FILE_NAME.getBytes(StandardCharsets.UTF_8)));
            byte[] text = entry.getValue().getBytes(StandardCharsets.UTF_8);
            byte[] envelope = ByteBuffer.allocate(8 + text.length).putInt(0).putInt(text.length).put(text).array();
            byte[] encrypted = aead.encrypt(envelope, encryptedName.getBytes(StandardCharsets.UTF_8));
            if (corrupt.contains(entry.getKey())) {
                encrypted[encrypted.length - 1] ^= 1;
            }
            raw.put(encryptedName, Base64.encode(encrypted));
        }
    }

    void addPlain(String name, String value) {
        raw.put(PREFIX + name, value);
    }

    void save() throws Exception {
        StringBuilder xml = new StringBuilder("<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n<map>\n");
        for (Map.Entry<String, String> entry : raw.entrySet()) {
            xml.append("    <string name=\"").append(escape(entry.getKey())).append("\">")
                    .append(escape(entry.getValue())).append("</string>\n");
        }
        Files.write(dataFile, xml.append("</map>\n").toString().getBytes(StandardCharsets.UTF_8));
    }

    Map<String, Object> load() throws Exception {
        Map<String, Object> entries = new LinkedHashMap<>();
        NodeList nodes = DocumentBuilderFactory.newInstance().newDocumentBuilder()
                .parse(new ByteArrayInputStream(Files.readAllBytes(dataFile)))
                .getDocumentElement().getElementsByTagName("string");
        for (int i = 0; i < nodes.getLength(); i++) {
            Element element = (Element) nodes.item(i);
            entries.put(element.getAttribute("name"), element.getTextContent());
        }
        return entries;
    }

    Map<String, byte[]> snapshot() throws Exception {
        Map<String, byte[]> files = new LinkedHashMap<>();
        try (Stream<Path> paths = Files.walk(directory)) {
            for (Path path : paths.sorted().toList()) {
                if (Files.isRegularFile(path)) {
                    files.put(directory.relativize(path).toString(), Files.readAllBytes(path));
                }
            }
        }
        return files;
    }

    void delete() throws Exception {
        try (Stream<Path> paths = Files.walk(directory)) {
            for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) {
                Files.delete(path);
            }
        }
    }

    private static String escape(String value) {
        return value.replace("&", "&amp;").replace("<", "&lt;").replace("\"", "&quot;");
    }
}
