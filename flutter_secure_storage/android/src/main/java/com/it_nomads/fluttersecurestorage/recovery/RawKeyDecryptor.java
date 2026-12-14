package com.it_nomads.fluttersecurestorage.recovery;

import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;

/**
 * Decrypts one stored value with one AES key, in every layout this plugin has
 * written and a few it has not.
 *
 * GCM proves the key. Every other mode accepts any key, so its output counts
 * only when it is readable text, and the result says that it was not
 * authenticated. Values are never logged.
 */
public final class RawKeyDecryptor {
    private static final int TAG_BYTES = 16;

    /** A decrypted value and how it was obtained. */
    public static final class Result {
        public final String text;
        public final String mode;
        public final boolean authenticated;

        Result(String text, String mode, boolean authenticated) {
            this.text = text;
            this.mode = mode;
            this.authenticated = authenticated;
        }
    }

    private RawKeyDecryptor() {
    }

    /** @return the value under an authenticated mode, or null */
    public static Result authenticated(SecretKey key, byte[] stored, StringBuilder errors) {
        for (int ivSize : new int[] {12, 16}) {
            if (stored.length <= ivSize + TAG_BYTES) {
                continue;
            }
            try {
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.DECRYPT_MODE, key,
                        new GCMParameterSpec(TAG_BYTES * 8, Arrays.copyOfRange(stored, 0, ivSize)));
                byte[] clear = cipher.doFinal(stored, ivSize, stored.length - ivSize);
                String text = Plaintext.strictUtf8(clear);
                Arrays.fill(clear, (byte) 0);
                if (text != null) {
                    return new Result(text, "AES/GCM/NoPadding iv=" + ivSize, true);
                }
                note(errors, "GCM iv=" + ivSize, "authenticated but not text");
            } catch (Exception e) {
                note(errors, "GCM iv=" + ivSize, Causes.describe(e));
            }
        }
        return null;
    }

    /** @return the value under a mode that cannot prove the key, when it reads as text, or null */
    public static Result unauthenticated(SecretKey key, byte[] stored, StringBuilder errors) {
        if (stored.length > 16 && (stored.length - 16) % 16 == 0) {
            try {
                Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
                cipher.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(Arrays.copyOfRange(stored, 0, 16)));
                String text = readable(cipher.doFinal(stored, 16, stored.length - 16));
                if (text != null) {
                    return new Result(text, "AES/CBC/PKCS7Padding iv=16", false);
                }
                note(errors, "CBC-PKCS7", "output is not text");
            } catch (Exception e) {
                note(errors, "CBC-PKCS7", Causes.describe(e));
            }
            try {
                Cipher cipher = Cipher.getInstance("AES/CBC/NoPadding");
                cipher.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(Arrays.copyOfRange(stored, 0, 16)));
                String text = readable(stripPadding(cipher.doFinal(stored, 16, stored.length - 16)));
                if (text != null) {
                    return new Result(text, "AES/CBC/NoPadding iv=16", false);
                }
                note(errors, "CBC-NoPadding", "output is not text");
            } catch (Exception e) {
                note(errors, "CBC-NoPadding", Causes.describe(e));
            }
        }
        if (stored.length > 12 + TAG_BYTES) {
            try {
                byte[] counter = new byte[16];
                System.arraycopy(stored, 0, counter, 0, 12);
                counter[15] = 2;
                Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding");
                cipher.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(counter));
                String text = readable(cipher.doFinal(stored, 12, stored.length - 12 - TAG_BYTES));
                if (text != null) {
                    return new Result(text, "AES/GCM/NoPadding iv=12 with the tag ignored", false);
                }
                note(errors, "GCM-tag-ignored", "output is not text");
            } catch (Exception e) {
                note(errors, "GCM-tag-ignored", Causes.describe(e));
            }
        }
        if (stored.length > 16) {
            try {
                Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding");
                cipher.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(Arrays.copyOfRange(stored, 0, 16)));
                String text = readable(cipher.doFinal(stored, 16, stored.length - 16));
                if (text != null) {
                    return new Result(text, "AES/CTR/NoPadding iv=16", false);
                }
                note(errors, "CTR", "output is not text");
            } catch (Exception e) {
                note(errors, "CTR", Causes.describe(e));
            }
        }
        return null;
    }

    private static String readable(byte[] clear) {
        String text = Plaintext.readable(clear);
        if (clear != null) {
            Arrays.fill(clear, (byte) 0);
        }
        return text;
    }

    private static byte[] stripPadding(byte[] clear) {
        if (clear == null || clear.length == 0) {
            return clear;
        }
        int pad = clear[clear.length - 1] & 0xff;
        if (pad < 1 || pad > 16 || pad > clear.length) {
            return clear;
        }
        return Arrays.copyOfRange(clear, 0, clear.length - pad);
    }

    private static void note(StringBuilder errors, String mode, String reason) {
        if (errors.length() > 0) {
            errors.append("; ");
        }
        errors.append(mode).append(": ").append(reason);
    }
}
