package com.it_nomads.fluttersecurestorage.recovery;

import java.security.Key;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

/**
 * Tries every way an RSA private key could release a wrapped AES key.
 *
 * It only decrypts: nothing is generated, stored or deleted. Key bytes are never
 * logged. A result is kept only when it has the length of an AES key.
 */
public final class KeyUnwrapSweep {
    private static final int TRANSIENT_RETRIES = 3;
    private static final long RETRY_DELAY_MS = 300;

    /** An AES key recovered from a blob, with the route that produced it. */
    public static final class Candidate {
        public final byte[] key;
        public final String label;

        Candidate(byte[] key, String label) {
            this.key = key;
            this.label = label;
        }
    }

    static final class Variant {
        final String name;
        final String transformation;
        final AlgorithmParameterSpec spec;
        final boolean raw;
        final boolean pluginDefault;

        Variant(String name, String transformation, AlgorithmParameterSpec spec, boolean raw, boolean pluginDefault) {
            this.name = name;
            this.transformation = transformation;
            this.spec = spec;
            this.raw = raw;
            this.pluginDefault = pluginDefault;
        }
    }

    private KeyUnwrapSweep() {
    }

    static List<Variant> variants() {
        List<Variant> all = new ArrayList<>();
        all.add(new Variant("OAEP(SHA-256,MGF1-SHA-1)", "RSA/ECB/OAEPPadding",
                oaepSpec("SHA-256", "SHA-1"), false, true));
        all.add(new Variant("PKCS1", "RSA/ECB/PKCS1Padding", null, false, true));
        for (String main : RsaUnpad.DIGESTS) {
            Set<String> mgfs = new LinkedHashSet<>(Arrays.asList("SHA-1", main, "SHA-256"));
            for (String mgf : mgfs) {
                if ("SHA-256".equals(main) && "SHA-1".equals(mgf)) {
                    continue;
                }
                all.add(new Variant("OAEP(" + main + ",MGF1-" + mgf + ")", "RSA/ECB/OAEPPadding",
                        oaepSpec(main, mgf), false, false));
            }
        }
        for (String main : RsaUnpad.DIGESTS) {
            all.add(new Variant("named OAEPWith" + main + "AndMGF1Padding",
                    "RSA/ECB/OAEPWith" + main + "AndMGF1Padding", null, false, false));
        }
        all.add(new Variant("raw", "RSA/ECB/NoPadding", null, true, false));
        return all;
    }

    private static OAEPParameterSpec oaepSpec(String main, String mgf) {
        return new OAEPParameterSpec(main, "MGF1", new MGF1ParameterSpec(mgf), PSource.PSpecified.DEFAULT);
    }

    /**
     * @param providers provider names to request; a null element means the default selection.
     *                  Every variant runs on the first, the plugin's own and the raw one on the rest.
     * @param blobs     label to wrapped bytes
     */
    public static List<Candidate> unwrapAll(String alias, PrivateKey key, Map<String, byte[]> blobs,
            String[] providers, StringBuilder log) {
        Map<String, Candidate> found = new LinkedHashMap<>();
        for (Map.Entry<String, byte[]> blob : blobs.entrySet()) {
            int rejected = 0;
            for (int p = 0; p < providers.length; p++) {
                String provider = providers[p];
                for (Variant variant : variants()) {
                    if (p > 0 && !variant.pluginDefault && !variant.raw) {
                        continue;
                    }
                    String route = "alias=" + alias + " mode=" + variant.name
                            + " provider=" + (provider == null ? "default" : provider)
                            + " blob=" + blob.getKey();
                    List<byte[]> keys = attempt(key, blob.getValue(), provider, variant, route, log);
                    if (keys.isEmpty()) {
                        rejected++;
                    }
                    for (byte[] aes : keys) {
                        String fingerprint = fingerprint(aes);
                        if (!found.containsKey(fingerprint)) {
                            found.put(fingerprint, new Candidate(aes, route));
                            log.append("  [UNWRAP] OK ").append(route)
                                    .append(" keyLen=").append(aes.length).append("\n");
                        }
                    }
                }
            }
            log.append("  [UNWRAP] alias=").append(alias).append(" blob=").append(blob.getKey())
                    .append(" wrappedLen=").append(blob.getValue().length)
                    .append(": routes without a key: ").append(rejected).append("\n");
        }
        return new ArrayList<>(found.values());
    }

    private static List<byte[]> attempt(PrivateKey key, byte[] wrapped, String provider, Variant variant,
            String route, StringBuilder log) {
        List<byte[]> keys = new ArrayList<>();
        Exception failure = null;
        for (int round = 0; round <= TRANSIENT_RETRIES; round++) {
            try {
                Cipher cipher = cipher(variant.transformation, provider);
                if (variant.spec == null) {
                    cipher.init(Cipher.DECRYPT_MODE, key);
                } else {
                    cipher.init(Cipher.DECRYPT_MODE, key, variant.spec);
                }
                byte[] out = cipher.doFinal(wrapped);
                if (variant.raw) {
                    keys.addAll(unpadRaw(out, wrapped.length));
                } else if (isAesLength(out)) {
                    keys.add(out);
                } else {
                    log.append("  [UNWRAP] ").append(route).append(": decrypted to ")
                            .append(out == null ? -1 : out.length).append(" bytes, not an AES key\n");
                }
                failure = null;
                break;
            } catch (Exception e) {
                failure = e;
                if (!Causes.isTransient(e) || round == TRANSIENT_RETRIES) {
                    break;
                }
                sleep();
            }
        }
        if (failure != null) {
            log.append("  [FAIL] ").append(route).append(": ").append(Causes.describe(failure)).append("\n");
            if (variant.pluginDefault) {
                try {
                    Cipher cipher = cipher(variant.transformation, provider);
                    if (variant.spec == null) {
                        cipher.init(Cipher.UNWRAP_MODE, key);
                    } else {
                        cipher.init(Cipher.UNWRAP_MODE, key, variant.spec);
                    }
                    Key unwrapped = cipher.unwrap(wrapped, "AES", Cipher.SECRET_KEY);
                    byte[] encoded = unwrapped.getEncoded();
                    if (isAesLength(encoded)) {
                        keys.add(encoded);
                    }
                } catch (Exception e) {
                    log.append("  [FAIL] ").append(route).append(" (unwrap call): ")
                            .append(Causes.describe(e)).append("\n");
                }
            }
        }
        return keys;
    }

    private static List<byte[]> unpadRaw(byte[] out, int modulusLength) {
        List<byte[]> keys = new ArrayList<>();
        if (out == null || out.length > modulusLength) {
            return keys;
        }
        byte[] block = new byte[modulusLength];
        System.arraycopy(out, 0, block, modulusLength - out.length, out.length);
        byte[] message = RsaUnpad.pkcs1v15(block);
        if (isAesLength(message)) {
            keys.add(message);
        }
        for (String main : RsaUnpad.DIGESTS) {
            for (String mgf : RsaUnpad.DIGESTS) {
                message = RsaUnpad.oaep(block, main, mgf);
                if (isAesLength(message)) {
                    keys.add(message);
                }
            }
        }
        return keys;
    }

    private static Cipher cipher(String transformation, String provider) throws Exception {
        return provider == null ? Cipher.getInstance(transformation) : Cipher.getInstance(transformation, provider);
    }

    private static String fingerprint(byte[] key) {
        try {
            return Arrays.toString(MessageDigest.getInstance("SHA-256").digest(key));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    static boolean isAesLength(byte[] bytes) {
        return bytes != null && (bytes.length == 16 || bytes.length == 24 || bytes.length == 32);
    }

    private static void sleep() {
        try {
            Thread.sleep(RETRY_DELAY_MS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
