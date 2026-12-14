package com.it_nomads.fluttersecurestorage.recovery;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

/**
 * Removes RSA encryption padding in software from a raw private-key result.
 *
 * The keystore fixes the padding and digests a key may be used with. Where a
 * key allows a raw operation, the padding can be removed here with any digest
 * pair, including pairs the keystore itself would refuse.
 */
public final class RsaUnpad {
    public static final String[] DIGESTS = {"SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512"};

    private RsaUnpad() {
    }

    /** @return the message of a PKCS#1 v1.5 encryption block, or null */
    public static byte[] pkcs1v15(byte[] block) {
        if (block == null || block.length < 11 || block[0] != 0 || block[1] != 2) {
            return null;
        }
        int separator = -1;
        for (int i = 2; i < block.length; i++) {
            if (block[i] == 0) {
                separator = i;
                break;
            }
        }
        if (separator < 10) {
            return null;
        }
        return Arrays.copyOfRange(block, separator + 1, block.length);
    }

    /** @return the message of an OAEP block with an empty label, or null */
    public static byte[] oaep(byte[] block, String digest, String mgfDigest) {
        try {
            MessageDigest main = MessageDigest.getInstance(digest);
            int hLen = main.getDigestLength();
            if (block == null || block.length < 2 * hLen + 2 || block[0] != 0) {
                return null;
            }
            byte[] maskedSeed = Arrays.copyOfRange(block, 1, 1 + hLen);
            byte[] maskedDb = Arrays.copyOfRange(block, 1 + hLen, block.length);
            byte[] seed = xor(maskedSeed, mgf1(maskedDb, hLen, mgfDigest));
            byte[] db = xor(maskedDb, mgf1(seed, maskedDb.length, mgfDigest));
            byte[] labelHash = main.digest(new byte[0]);
            if (!MessageDigest.isEqual(labelHash, Arrays.copyOfRange(db, 0, hLen))) {
                return null;
            }
            int index = hLen;
            while (index < db.length && db[index] == 0) {
                index++;
            }
            if (index >= db.length || db[index] != 1) {
                return null;
            }
            return Arrays.copyOfRange(db, index + 1, db.length);
        } catch (NoSuchAlgorithmException e) {
            return null;
        }
    }

    private static byte[] mgf1(byte[] seed, int length, String digest) throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance(digest);
        byte[] out = new byte[length];
        int offset = 0;
        int counter = 0;
        while (offset < length) {
            md.update(seed);
            md.update(new byte[] {(byte) (counter >>> 24), (byte) (counter >>> 16), (byte) (counter >>> 8), (byte) counter});
            byte[] chunk = md.digest();
            int take = Math.min(chunk.length, length - offset);
            System.arraycopy(chunk, 0, out, offset, take);
            offset += take;
            counter++;
        }
        return out;
    }

    private static byte[] xor(byte[] a, byte[] b) {
        byte[] out = new byte[a.length];
        for (int i = 0; i < a.length; i++) {
            out[i] = (byte) (a[i] ^ b[i]);
        }
        return out;
    }
}
