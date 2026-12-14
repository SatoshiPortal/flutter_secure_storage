package com.it_nomads.fluttersecurestorage.recovery;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.BeforeClass;
import org.junit.Test;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.spec.MGF1ParameterSpec;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

public class KeyUnwrapSweepTest {
    private static final String[] DEFAULT_PROVIDER = {null};
    private static KeyPair pair;
    private static KeyPair other;

    private final StringBuilder log = new StringBuilder();
    private final byte[] aes = new byte[16];

    @BeforeClass
    public static void generate() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        pair = generator.generateKeyPair();
        other = generator.generateKeyPair();
    }

    private byte[] wrapOaep(KeyPair with, String main, String mgf) throws Exception {
        new SecureRandom().nextBytes(aes);
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPPadding");
        cipher.init(Cipher.ENCRYPT_MODE, with.getPublic(),
                new OAEPParameterSpec(main, "MGF1", new MGF1ParameterSpec(mgf), PSource.PSpecified.DEFAULT));
        return cipher.doFinal(aes);
    }

    private byte[] wrapPkcs1(KeyPair with) throws Exception {
        new SecureRandom().nextBytes(aes);
        Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        cipher.init(Cipher.ENCRYPT_MODE, with.getPublic());
        return cipher.doFinal(aes);
    }

    private List<KeyUnwrapSweep.Candidate> sweep(byte[] blob) {
        Map<String, byte[]> blobs = new LinkedHashMap<>();
        blobs.put("blob", blob);
        return KeyUnwrapSweep.unwrapAll("alias", pair.getPrivate(), blobs, DEFAULT_PROVIDER, log);
    }

    @Test
    public void findsTheKeyUnderThePluginParameters() throws Exception {
        List<KeyUnwrapSweep.Candidate> found = sweep(wrapOaep(pair, "SHA-256", "SHA-1"));

        assertEquals(1, found.size());
        assertArrayEquals(aes, found.get(0).key);
        assertTrue(found.get(0).label.contains("OAEP(SHA-256,MGF1-SHA-1)"));
    }

    @Test
    public void findsTheKeyUnderPkcs1() throws Exception {
        List<KeyUnwrapSweep.Candidate> found = sweep(wrapPkcs1(pair));

        assertEquals(1, found.size());
        assertArrayEquals(aes, found.get(0).key);
    }

    @Test
    public void findsTheKeyUnderEveryDigestPair() throws Exception {
        for (String main : RsaUnpad.DIGESTS) {
            for (String mgf : RsaUnpad.DIGESTS) {
                List<KeyUnwrapSweep.Candidate> found = sweep(wrapOaep(pair, main, mgf));

                assertEquals(main + "/" + mgf, 1, found.size());
                assertArrayEquals(main + "/" + mgf, aes, found.get(0).key);
            }
        }
    }

    @Test
    public void aBlobForAnotherKeyYieldsNothing() throws Exception {
        assertTrue(sweep(wrapOaep(other, "SHA-256", "SHA-1")).isEmpty());
        assertTrue(sweep(wrapPkcs1(other)).isEmpty());
    }

    @Test
    public void theLogNamesRoutesAndNeverTheKey() throws Exception {
        sweep(wrapOaep(pair, "SHA-256", "SHA-256"));

        String text = log.toString();
        assertTrue(text.contains("[UNWRAP] OK alias=alias mode=OAEP(SHA-256,MGF1-SHA-256)"));
        assertTrue(text.contains("[FAIL] alias=alias mode=OAEP(SHA-256,MGF1-SHA-1)"));
        StringBuilder hex = new StringBuilder();
        for (byte b : aes) {
            hex.append(String.format("%02x", b & 0xff));
        }
        assertFalse(text.contains(hex));
    }

    @Test
    public void unpadsRawBlocksInSoftware() throws Exception {
        Cipher raw = Cipher.getInstance("RSA/ECB/NoPadding");
        raw.init(Cipher.DECRYPT_MODE, pair.getPrivate());

        byte[] oaep = raw.doFinal(wrapOaep(pair, "SHA-384", "SHA-512"));
        byte[] expectedOaep = aes.clone();
        assertArrayEquals(expectedOaep, RsaUnpad.oaep(oaep, "SHA-384", "SHA-512"));
        assertNull(RsaUnpad.oaep(oaep, "SHA-384", "SHA-1"));
        assertNull(RsaUnpad.pkcs1v15(oaep));

        byte[] pkcs1 = raw.doFinal(wrapPkcs1(pair));
        assertArrayEquals(aes, RsaUnpad.pkcs1v15(pkcs1));
        assertNull(RsaUnpad.oaep(pkcs1, "SHA-256", "SHA-1"));
    }

    @Test
    public void describesTheWholeCauseChainWithCodes() {
        class Coded extends Exception {
            Coded() {
                super("Keystore operation failed");
            }

            public int getNumericErrorCode() {
                return 10;
            }

            public boolean isTransientFailure() {
                return true;
            }
        }
        Exception failure = new java.security.InvalidKeyException("Failed to unwrap key", new Coded());

        String text = Causes.describe(failure);

        assertTrue(text, text.startsWith("InvalidKeyException: Failed to unwrap key <- Coded: Keystore operation failed"));
        assertTrue(text, text.contains("getNumericErrorCode=10"));
        assertTrue(text, text.contains("isTransientFailure=true"));
        assertTrue(Causes.isTransient(failure));
        assertFalse(Causes.isTransient(new Exception("plain")));
    }
}
