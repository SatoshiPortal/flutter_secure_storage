package com.it_nomads.fluttersecurestorage.recovery;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The entries recovered so far, across every recovery method.
 *
 * The first plaintext recovered for an entry is kept: a later method can only
 * add entries, never replace or remove one. Values are never logged.
 */
public final class RecoveredEntries {
    private final Map<String, String> values = new LinkedHashMap<>();
    private final Map<String, String> methods = new LinkedHashMap<>();

    /** @return how many entries this method added */
    public int merge(String method, Map<String, String> recovered, StringBuilder log) {
        int added = 0;
        for (Map.Entry<String, String> entry : recovered.entrySet()) {
            String name = entry.getKey();
            String value = entry.getValue();
            if (name == null || value == null) {
                continue;
            }
            String first = values.get(name);
            if (first == null) {
                values.put(name, value);
                methods.put(name, method);
                added++;
                log.append("  [MERGE] ").append(name).append(" <- ").append(method).append("\n");
            } else if (!first.equals(value)) {
                log.append("  [MERGE] ").append(name).append(": ").append(method)
                        .append(" produced a different value, kept the one from ")
                        .append(methods.get(name)).append("\n");
            }
        }
        return added;
    }

    public boolean contains(String name) {
        return values.containsKey(name);
    }

    public boolean isEmpty() {
        return values.isEmpty();
    }

    public int size() {
        return values.size();
    }

    public Map<String, String> values() {
        return new LinkedHashMap<>(values);
    }

    public Map<String, String> methods() {
        return new LinkedHashMap<>(methods);
    }
}
