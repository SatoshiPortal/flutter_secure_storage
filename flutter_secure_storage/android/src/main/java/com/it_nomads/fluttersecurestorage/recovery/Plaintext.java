package com.it_nomads.fluttersecurestorage.recovery;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;

/**
 * Decides whether decrypted bytes are a stored value or noise.
 *
 * Every value this plugin stores is a Dart string, so a decryption whose output
 * is not well-formed text did not use the right key or mode.
 */
public final class Plaintext {
    private Plaintext() {
    }

    /** @return the text, or null when the bytes are not well-formed UTF-8 */
    public static String strictUtf8(byte[] bytes) {
        if (bytes == null) {
            return null;
        }
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
        } catch (CharacterCodingException e) {
            return null;
        }
    }

    /** @return the text when it is well-formed UTF-8 without control characters, else null */
    public static String readable(byte[] bytes) {
        String text = strictUtf8(bytes);
        if (text == null || text.isEmpty()) {
            return null;
        }
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '�' || (c < 0x20 && c != '\t' && c != '\n' && c != '\r') || c == 0x7F) {
                return null;
            }
        }
        return text;
    }
}
