package com.it_nomads.fluttersecurestorage.recovery;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class RawKeyDecryptorTest {
    private static final String SEED = "{\"mnemonicWords\":[\"abandon\",\"ability\",\"able\",\"about\",\"above\","
            + "\"absent\",\"absorb\",\"abstract\",\"absurd\",\"abuse\",\"access\",\"accident\"],\"passphrase\":null}";

    private final SecureRandom random = new SecureRandom();
    private final StringBuilder errors = new StringBuilder();

    private SecretKey key() {
        byte[] bytes = new byte[16];
        random.nextBytes(bytes);
        return new SecretKeySpec(bytes, "AES");
    }

    private byte[] seal(SecretKey key, String transformation, int ivSize, boolean gcm) throws Exception {
        byte[] iv = new byte[ivSize];
        random.nextBytes(iv);
        Cipher cipher = Cipher.getInstance(transformation);
        cipher.init(Cipher.ENCRYPT_MODE, key, gcm ? new GCMParameterSpec(128, iv) : new IvParameterSpec(iv));
        byte[] payload = cipher.doFinal(SEED.getBytes(StandardCharsets.UTF_8));
        byte[] stored = new byte[iv.length + payload.length];
        System.arraycopy(iv, 0, stored, 0, iv.length);
        System.arraycopy(payload, 0, stored, iv.length, payload.length);
        return stored;
    }

    @Test
    public void readsTheCurrentGcmLayout() throws Exception {
        SecretKey key = key();

        RawKeyDecryptor.Result result = RawKeyDecryptor.authenticated(key, seal(key, "AES/GCM/NoPadding", 12, true), errors);

        assertNotNull(result);
        assertEquals(SEED, result.text);
        assertTrue(result.authenticated);
    }

    @Test
    public void readsTheLegacyCbcLayoutAsUnauthenticatedText() throws Exception {
        SecretKey key = key();
        byte[] stored = seal(key, "AES/CBC/PKCS5Padding", 16, false);

        assertNull(RawKeyDecryptor.authenticated(key, stored, errors));
        RawKeyDecryptor.Result result = RawKeyDecryptor.unauthenticated(key, stored, errors);

        assertNotNull(result);
        assertEquals(SEED, result.text);
        assertFalse(result.authenticated);
        assertTrue(result.mode.contains("CBC"));
    }

    @Test
    public void aWrongKeyRecoversNothingInAnyMode() throws Exception {
        for (int i = 0; i < 200; i++) {
            byte[] gcm = seal(key(), "AES/GCM/NoPadding", 12, true);
            byte[] cbc = seal(key(), "AES/CBC/PKCS5Padding", 16, false);
            SecretKey wrong = key();

            assertNull(RawKeyDecryptor.authenticated(wrong, gcm, errors));
            assertNull(RawKeyDecryptor.unauthenticated(wrong, gcm, errors));
            assertNull(RawKeyDecryptor.authenticated(wrong, cbc, errors));
            assertNull(RawKeyDecryptor.unauthenticated(wrong, cbc, errors));
        }
    }

    @Test
    public void aDamagedGcmTagStillYieldsTheTextMarkedUnauthenticated() throws Exception {
        SecretKey key = key();
        byte[] stored = seal(key, "AES/GCM/NoPadding", 12, true);
        stored[stored.length - 1] ^= 0x01;

        assertNull(RawKeyDecryptor.authenticated(key, stored, errors));
        RawKeyDecryptor.Result result = RawKeyDecryptor.unauthenticated(key, stored, errors);

        assertNotNull(result);
        assertEquals(SEED, result.text);
        assertFalse(result.authenticated);
        assertTrue(result.mode.contains("tag ignored"));
    }

    @Test
    public void errorsNeverCarryTheValue() throws Exception {
        SecretKey key = key();
        RawKeyDecryptor.authenticated(key(), seal(key, "AES/GCM/NoPadding", 12, true), errors);

        assertFalse(errors.toString().contains("abandon"));
    }

    @Test
    public void textChecksRejectNoise() {
        assertNull(Plaintext.strictUtf8(new byte[] {(byte) 0xff, (byte) 0xfe}));
        assertNull(Plaintext.readable(new byte[] {'a', 0x01, 'b'}));
        assertNull(Plaintext.readable(new byte[0]));
        assertEquals("a\nb", Plaintext.readable(new byte[] {'a', '\n', 'b'}));
    }
}
