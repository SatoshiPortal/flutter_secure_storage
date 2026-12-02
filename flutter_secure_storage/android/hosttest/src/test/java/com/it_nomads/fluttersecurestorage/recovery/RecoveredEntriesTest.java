package com.it_nomads.fluttersecurestorage.recovery;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.LinkedHashMap;
import java.util.Map;

public class RecoveredEntriesTest {
    private final StringBuilder log = new StringBuilder();

    @Test
    public void mergesEntriesFromEveryMethod() {
        RecoveredEntries recovered = new RecoveredEntries();

        assertEquals(1, recovered.merge("v6.5.2_ESP", Map.of("seed_aaaaaaaa", "first"), log));
        assertEquals(1, recovered.merge("v6.7.0_CUSTOM", Map.of("seed_bbbbbbbb", "second"), log));

        Map<String, String> expected = new LinkedHashMap<>();
        expected.put("seed_aaaaaaaa", "first");
        expected.put("seed_bbbbbbbb", "second");
        assertEquals(expected, recovered.values());
        assertEquals("v6.5.2_ESP", recovered.methods().get("seed_aaaaaaaa"));
        assertEquals("v6.7.0_CUSTOM", recovered.methods().get("seed_bbbbbbbb"));
    }

    @Test
    public void keepsTheFirstPlaintextOfAnEntry() {
        RecoveredEntries recovered = new RecoveredEntries();
        recovered.merge("v6.5.2_ESP", Map.of("seed_aaaaaaaa", "first"), log);

        assertEquals(0, recovered.merge("KEYSTORE_ENUM", Map.of("seed_aaaaaaaa", "garbage"), log));

        assertEquals("first", recovered.values().get("seed_aaaaaaaa"));
        assertEquals("v6.5.2_ESP", recovered.methods().get("seed_aaaaaaaa"));
        assertTrue(log.toString().contains("KEYSTORE_ENUM produced a different value"));
        assertFalse(log.toString().contains("garbage"));
        assertFalse(log.toString().contains("first"));
    }

    @Test
    public void aLaterEmptyMethodDiscardsNothing() {
        RecoveredEntries recovered = new RecoveredEntries();
        recovered.merge("v6.5.2_ESP", Map.of("seed_aaaaaaaa", "first"), log);

        assertEquals(0, recovered.merge("v5.3.1_CUSTOM", Map.of(), log));

        assertEquals(1, recovered.size());
        assertTrue(recovered.contains("seed_aaaaaaaa"));
        assertFalse(recovered.contains("seed_bbbbbbbb"));
    }
}
