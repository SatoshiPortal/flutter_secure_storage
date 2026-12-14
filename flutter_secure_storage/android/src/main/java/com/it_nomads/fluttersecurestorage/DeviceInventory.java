package com.it_nomads.fluttersecurestorage;

import android.app.KeyguardManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Build;
import android.security.keystore.KeyInfo;
import android.util.Base64;

import com.it_nomads.fluttersecurestorage.recovery.Causes;

import java.io.File;
import java.lang.reflect.Method;
import java.security.MessageDigest;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TimeZone;

/**
 * Read-only facts about the device, the install and the app's private files,
 * for the recovery log. Names, sizes and dates only: no stored value is read
 * into the log.
 */
final class DeviceInventory {
    private static final int MAX_FILES = 400;
    private static final List<String> SKIPPED_DIRECTORIES = Arrays.asList("cache", "code_cache", "lib");

    private DeviceInventory() {
    }

    static void appendDevice(Context context, StringBuilder log) {
        log.append("[DEVICE]\n");
        try {
            log.append("  sdk=").append(Build.VERSION.SDK_INT)
                    .append(" release=").append(Build.VERSION.RELEASE)
                    .append(" securityPatch=").append(Build.VERSION.SECURITY_PATCH).append("\n");
            log.append("  manufacturer=").append(Build.MANUFACTURER)
                    .append(" model=").append(Build.MODEL)
                    .append(" build=").append(Build.DISPLAY).append("\n");
            KeyguardManager keyguard = (KeyguardManager) context.getSystemService(Context.KEYGUARD_SERVICE);
            if (keyguard != null) {
                log.append("  deviceSecure=").append(keyguard.isDeviceSecure())
                        .append(" deviceLocked=").append(keyguard.isDeviceLocked()).append("\n");
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                log.append("  strongBox=").append(context.getPackageManager()
                        .hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)).append("\n");
            }
            PackageInfo info = context.getPackageManager().getPackageInfo(context.getPackageName(), 0);
            log.append("  package=").append(info.packageName)
                    .append(" versionName=").append(info.versionName)
                    .append(" firstInstall=").append(date(info.firstInstallTime))
                    .append(" lastUpdate=").append(date(info.lastUpdateTime)).append("\n");
            log.append("  now=").append(date(System.currentTimeMillis())).append("\n");
        } catch (Exception e) {
            log.append("  [ERROR] ").append(Causes.describe(e)).append("\n");
        }
        log.append("\n");
    }

    static void appendFiles(Context context, StringBuilder log) {
        log.append("[FILES] App-private files (name, bytes, modified):\n");
        try {
            File root = new File(context.getApplicationInfo().dataDir);
            int[] count = {0};
            walk(root, root, log, count);
            if (count[0] >= MAX_FILES) {
                log.append("  (list cut at ").append(MAX_FILES).append(" entries)\n");
            }
        } catch (Exception e) {
            log.append("  [ERROR] ").append(Causes.describe(e)).append("\n");
        }
        log.append("\n");
    }

    private static void walk(File root, File directory, StringBuilder log, int[] count) {
        File[] children = directory.listFiles();
        if (children == null) {
            return;
        }
        Arrays.sort(children);
        for (File child : children) {
            if (count[0] >= MAX_FILES) {
                return;
            }
            String relative = child.getAbsolutePath().substring(root.getAbsolutePath().length());
            if (child.isDirectory()) {
                if (directory.equals(root) && SKIPPED_DIRECTORIES.contains(child.getName())) {
                    log.append("  ").append(relative).append("/ (not listed)\n");
                    count[0]++;
                    continue;
                }
                walk(root, child, log, count);
            } else {
                log.append("  ").append(relative)
                        .append(" ").append(child.length())
                        .append(" ").append(date(child.lastModified())).append("\n");
                count[0]++;
            }
        }
    }

    /** @return every preferences file of the app, by the name getSharedPreferences takes */
    static List<String> prefsFiles(Context context) {
        List<String> names = new ArrayList<>();
        File[] files = new File(context.getApplicationInfo().dataDir, "shared_prefs").listFiles();
        if (files == null) {
            return names;
        }
        for (File file : files) {
            String name = file.getName();
            if (file.isFile() && name.endsWith(".xml")) {
                names.add(name.substring(0, name.length() - ".xml".length()));
            }
        }
        Collections.sort(names);
        return names;
    }

    static void appendAllPrefs(Context context, List<String> alreadyListed, StringBuilder log) {
        log.append("[INVENTORY] Other preferences files (entry names and lengths only):\n");
        boolean any = false;
        for (String name : prefsFiles(context)) {
            if (alreadyListed.contains(name)) {
                continue;
            }
            any = true;
            log.append("  ── prefs file: ").append(name).append(" ──\n");
            try {
                SharedPreferences prefs = context.getSharedPreferences(name, Context.MODE_PRIVATE);
                Map<String, ?> all = prefs.getAll();
                log.append("    (").append(all.size()).append(" total entries)\n");
                int listed = 0;
                for (Map.Entry<String, ?> entry : all.entrySet()) {
                    if (listed++ >= 200) {
                        log.append("    (list cut at 200 entries)\n");
                        break;
                    }
                    Object value = entry.getValue();
                    log.append("    ").append(entry.getKey()).append(" (")
                            .append(value == null ? "null" : value.getClass().getSimpleName());
                    if (value instanceof String) {
                        log.append(" len=").append(((String) value).length());
                        int decoded = decodedLength((String) value);
                        if (decoded >= 0) {
                            log.append(" b64decoded=").append(decoded);
                        }
                    }
                    log.append(")\n");
                }
            } catch (Exception e) {
                log.append("    [ERROR] ").append(Causes.describe(e)).append("\n");
            }
        }
        if (!any) {
            log.append("  (none)\n");
        }
        log.append("\n");
    }

    static void appendKeyDetails(Certificate certificate, KeyInfo info, StringBuilder log) {
        try {
            if (certificate instanceof X509Certificate) {
                X509Certificate x509 = (X509Certificate) certificate;
                log.append("      created(certNotBefore)=").append(date(x509.getNotBefore().getTime()))
                        .append(" certNotAfter=").append(date(x509.getNotAfter().getTime())).append("\n");
            }
            if (certificate != null) {
                byte[] digest = MessageDigest.getInstance("SHA-256").digest(certificate.getPublicKey().getEncoded());
                StringBuilder hex = new StringBuilder();
                for (int i = 0; i < 8; i++) {
                    hex.append(String.format("%02x", digest[i] & 0xff));
                }
                log.append("      publicKeyId=").append(hex).append("\n");
            }
            if (info != null) {
                log.append("      origin=").append(info.getOrigin())
                        .append(" userAuthRequired=").append(info.isUserAuthenticationRequired())
                        .append(" invalidatedByBiometricEnrollment=").append(info.isInvalidatedByBiometricEnrollment())
                        .append(" validityStart=").append(info.getKeyValidityStart())
                        .append(" validityEndForConsumption=").append(info.getKeyValidityForConsumptionEnd());
                for (String getter : new String[] {"getSecurityLevel", "getMgf1Digests", "isUnlockedDeviceRequired"}) {
                    try {
                        Method method = info.getClass().getMethod(getter);
                        Object value = method.invoke(info);
                        log.append(" ").append(getter).append("=")
                                .append(value instanceof Object[] ? Arrays.toString((Object[]) value) : value);
                    } catch (ReflectiveOperationException | RuntimeException ignored) {
                        log.append(" ").append(getter).append("=n/a");
                    }
                }
                log.append("\n");
            }
        } catch (Exception e) {
            log.append("      [key details unavailable: ").append(Causes.describe(e)).append("]\n");
        }
    }

    static int decodedLength(String value) {
        try {
            return Base64.decode(value, Base64.DEFAULT).length;
        } catch (RuntimeException e) {
            return -1;
        }
    }

    private static String date(long millis) {
        SimpleDateFormat format = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US);
        format.setTimeZone(TimeZone.getTimeZone("UTC"));
        return format.format(new Date(millis));
    }
}
