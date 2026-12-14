package com.it_nomads.fluttersecurestorage.recovery;

import java.lang.reflect.Method;

/**
 * Renders a failure with its whole cause chain on one line.
 *
 * A keystore failure surfaces as a generic wrapper; the numeric code that says
 * whether the key was refused, invalidated or simply did not decrypt sits on a
 * cause. The code accessors are looked up by name so that the same class works
 * on every API level and on a plain JVM.
 */
public final class Causes {
    private static final String[] CODE_GETTERS = {"getNumericErrorCode", "getErrorCode"};
    private static final String[] FLAG_GETTERS = {"isTransientFailure", "isSystemError", "getRetryPolicy"};

    private Causes() {
    }

    public static String describe(Throwable failure) {
        StringBuilder out = new StringBuilder();
        Throwable cause = failure;
        int depth = 0;
        while (cause != null && depth < 8) {
            if (depth > 0) {
                out.append(" <- ");
            }
            out.append(cause.getClass().getSimpleName());
            if (cause.getMessage() != null) {
                out.append(": ").append(cause.getMessage().replaceAll("\\s+", " ").trim());
            }
            StringBuilder detail = new StringBuilder();
            for (String getter : CODE_GETTERS) {
                appendValue(detail, cause, getter);
            }
            for (String getter : FLAG_GETTERS) {
                appendValue(detail, cause, getter);
            }
            if (detail.length() > 0) {
                out.append(" [").append(detail).append("]");
            }
            if (cause.getCause() == cause) {
                break;
            }
            cause = cause.getCause();
            depth++;
        }
        return out.toString();
    }

    /** @return true when any cause reports itself as a failure worth retrying */
    public static boolean isTransient(Throwable failure) {
        Throwable cause = failure;
        int depth = 0;
        while (cause != null && depth < 8) {
            Object value = invoke(cause, "isTransientFailure");
            if (Boolean.TRUE.equals(value)) {
                return true;
            }
            if (cause.getCause() == cause) {
                break;
            }
            cause = cause.getCause();
            depth++;
        }
        return false;
    }

    private static void appendValue(StringBuilder detail, Throwable cause, String getter) {
        Object value = invoke(cause, getter);
        if (value == null) {
            return;
        }
        if (detail.length() > 0) {
            detail.append(' ');
        }
        detail.append(getter).append('=').append(value);
    }

    private static Object invoke(Throwable cause, String getter) {
        try {
            Method method = cause.getClass().getMethod(getter);
            return method.invoke(cause);
        } catch (ReflectiveOperationException | RuntimeException e) {
            return null;
        }
    }
}
