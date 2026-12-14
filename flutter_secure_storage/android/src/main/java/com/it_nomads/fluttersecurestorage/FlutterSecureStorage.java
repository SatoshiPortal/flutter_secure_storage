package com.it_nomads.fluttersecurestorage;

import android.app.KeyguardManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Build;
import android.os.CancellationSignal;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import android.util.Log;

import androidx.annotation.NonNull;

import com.it_nomads.fluttersecurestorage.ciphers.KeyCipher;
import com.it_nomads.fluttersecurestorage.ciphers.StorageCipher;
import com.it_nomads.fluttersecurestorage.ciphers.StorageCipherFactory;
import com.google.crypto.tink.Aead;
import com.google.crypto.tink.integration.android.AndroidKeystoreKmsClient;
import com.it_nomads.fluttersecurestorage.crypto.EncryptedSharedPreferences;
import com.it_nomads.fluttersecurestorage.crypto.MasterKey;
import com.it_nomads.fluttersecurestorage.recovery.Causes;
import com.it_nomads.fluttersecurestorage.recovery.EncryptedPrefsEntryReader;
import com.it_nomads.fluttersecurestorage.recovery.KeyUnwrapSweep;
import com.it_nomads.fluttersecurestorage.recovery.Plaintext;
import com.it_nomads.fluttersecurestorage.recovery.RawKeyDecryptor;
import com.it_nomads.fluttersecurestorage.recovery.RecoveredEntries;

import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.security.spec.MGF1ParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executor;
import java.util.concurrent.Executors;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;

public class FlutterSecureStorage {

    private static final String TAG = "FlutterSecureStorage";
    private static final Charset charset = StandardCharsets.UTF_8;
    private static final String SHARED_PREFERENCES_CONFIG_NAME = "FlutterSecureStorageConfiguration";

    private FlutterSecureStorageConfig config;
    @NonNull
    private final Context context;

    private SharedPreferences preferences;
    private StorageCipher storageCipher;
    private StorageCipherFactory storageCipherFactory;

    public FlutterSecureStorage(Context context) {
        this.context = context.getApplicationContext();
    }

    public String addPrefixToKey(String key) {
        return config.getSharedPreferencesKeyPrefix() + "_" + key;
    }

    public boolean containsKey(String key) {
        return preferences.contains(key);
    }

    public String read(String key) throws Exception {
        try {
            return readUnsafe(key);
        } catch (Exception e) {
            if (handleStorageError("read", key, e)) {
                return readUnsafe(key); // Retry after deleting corrupted data
            }
            throw e;
        }
    }

    private String readUnsafe(String key) throws Exception {
        String rawValue = preferences.getString(key, null);
        if (config.isUseEncryptedSharedPreferences() && !config.shouldMigrateOnAlgorithmChange()) {
            return rawValue;
        }
        return decodeRawValue(rawValue);
    }

    public Map<String, String> readAll() throws Exception {
        try {
            return readAllUnsafe();
        } catch (Exception e) {
            if (handleStorageError("readAll", null, e)) {
                return readAllUnsafe(); // Retry after deleting corrupted data
            }
            throw e;
        }
    }

    @SuppressWarnings("unchecked")
    private Map<String, String> readAllUnsafe() throws Exception {
        Map<String, String> raw = (Map<String, String>) preferences.getAll();

        Map<String, String> all = new HashMap<>();
        for (Map.Entry<String, String> entry : raw.entrySet()) {
            String keyWithPrefix = entry.getKey();
            if (keyWithPrefix.contains(config.getSharedPreferencesKeyPrefix())) {
                String key = entry.getKey().replaceFirst(config.getSharedPreferencesKeyPrefix() + '_', "");
                if (config.isUseEncryptedSharedPreferences() && !config.shouldMigrateOnAlgorithmChange()) {
                    all.put(key, entry.getValue());
                } else {
                    String rawValue = entry.getValue();
                    String value = decodeRawValue(rawValue);

                    all.put(key, value);
                }
            }
        }
        return all;
    }

    private void rejectInRecoveryMode(String operation) {
        if (config != null && config.isRecoveryMode()) {
            throw new IllegalStateException("Recovery mode is read-only: " + operation + " is disabled");
        }
    }

    public void write(String key, String value) throws Exception {
        rejectInRecoveryMode("write");
        try {
            writeUnsafe(key, value);
        } catch (Exception e) {
            if (handleStorageError("write", key, e)) {
                writeUnsafe(key, value); // Retry after deleting corrupted data
            } else {
                throw e;
            }
        }
    }

    private void writeUnsafe(String key, String value) throws Exception {
        SharedPreferences.Editor editor = preferences.edit();

        if (config.isUseEncryptedSharedPreferences() && !config.shouldMigrateOnAlgorithmChange()) {
            editor.putString(key, value);
        } else {
            byte[] result = storageCipher.encrypt(value.getBytes(charset));
            editor.putString(key, Base64.encodeToString(result, 0));
        }
        editor.apply();
    }

    public void delete(String key) {
        rejectInRecoveryMode("delete");
        SharedPreferences.Editor editor = preferences.edit();
        editor.remove(key);
        editor.apply();
    }

    public void deleteAll() {
        rejectInRecoveryMode("deleteAll");
        SharedPreferences.Editor editor = preferences.edit();
        editor.clear();
        editor.apply();
    }

    protected void initialize(FlutterSecureStorageConfig config, SecurePreferencesCallback<Void> callback) {
        this.config = config;

        // Recovery mode: ALWAYS reinitialize with plain SharedPreferences
        // This ensures recovery mode works even if initialize() was called previously
        // Recovery mode should NEVER use cached preferences or trigger migrations
        if (config.isRecoveryMode()) {
            Log.i(TAG, "=".repeat(60));
            Log.i(TAG, "*** RECOVERY MODE ENABLED ***");
            Log.i(TAG, "Systematic recovery will try all known cipher algorithms.");
            Log.i(TAG, "Skipping all migrations - recovery mode is read-only.");
            Log.i(TAG, "=".repeat(60));

            // Use plain SharedPreferences - systematic recovery handles all decryption
            preferences = context.getSharedPreferences(
                    config.getSharedPreferencesName(),
                    Context.MODE_PRIVATE
            );
            callback.onSuccess(null);
            return;
        }

        // Normal mode: Use cached preferences if available
        if (preferences != null) {
            callback.onSuccess(null);
            return;
        }

        SharedPreferences nonEncryptedPreferences = context.getSharedPreferences(
                config.getSharedPreferencesName(),
                Context.MODE_PRIVATE
        );

        SharedPreferences configSource = context.getSharedPreferences(
                SHARED_PREFERENCES_CONFIG_NAME,
                Context.MODE_PRIVATE
        );

        Boolean isAlreadyMigrated = getEncryptedPrefsMigrated(configSource);

        // Skip old ESP migration if migrateWithBackup is enabled - ESP migration is now
        // handled by step 6 of the backup-protected migration path
        if (!isAlreadyMigrated && !config.shouldMigrateWithBackup()) {
            try {
                SharedPreferences encryptedPreferences = initializeEncryptedSharedPreferencesManager(context);

                // Check if data exists in EncryptedSharedPreferences (from v9.2.4 or earlier)
                if (hasDataInEncryptedSharedPreferences(encryptedPreferences)) {
                    // EncryptedSharedPreferences (Jetpack Security library, deprecated by Google)
                    Log.w(TAG, "Found data in EncryptedSharedPreferences (deprecated)");
                    Log.w(TAG, "EncryptedSharedPreferences is DEPRECATED and will be removed in a later version");
                    Log.w(TAG, "The Jetpack Security library has been deprecated by Google.");

                    if (!config.shouldMigrateOnAlgorithmChange()) {
                        Log.w(TAG, "Data found in EncryptedSharedPreferences, but migrateOnAlgorithmChange is set to false.");
                        Log.w(TAG, "Set migrateOnAlgorithmChange=true to migrate to custom cipher storage.");

                        // User wants to keep using EncryptedSharedPreferences
                        if (config.isUseEncryptedSharedPreferences()) {
                            Log.i(TAG, "Using EncryptedSharedPreferences (migration disabled).");
                            preferences = encryptedPreferences;
                            callback.onSuccess(null);
                            return;
                        } else {
                            Log.e(TAG, "Data exists in EncryptedSharedPreferences but encryptedSharedPreferences=false and migrateOnAlgorithmChange=false.");
                            Log.e(TAG, "Either set encryptedSharedPreferences=true to use the old data, or set migrateOnAlgorithmChange=true to migrate it.");
                            callback.onError(new Exception("EncryptedSharedPreferences data found but migration is disabled. Set migrateOnAlgorithmChange=true to migrate."));
                            return;
                        }
                    }

                    // Migrate from EncryptedSharedPreferences to custom cipher storage
                    Log.i(TAG, "Migrating data from EncryptedSharedPreferences to custom cipher storage...");
                    if (config.isUseEncryptedSharedPreferences()) {
                        Log.w(TAG, "Your data will be automatically migrated. You can safely remove encryptedSharedPreferences from your config after migration.");
                    }
                    Log.i(TAG, "Migrating data from EncryptedSharedPreferences to selected custom cipher storage...");

                    // Initialize custom cipher for migration target
                    initializeStorageCipher(configSource, new SecurePreferencesCallback<>() {
                        @Override
                        public void onSuccess(Void unused) {
                            try {
                                migrateFromEncryptedSharedPreferences(encryptedPreferences, nonEncryptedPreferences);
                                preferences = nonEncryptedPreferences;
                                Log.i(TAG, "Migration completed successfully. Now using custom cipher storage.");
                                setEncryptedPrefsMigrated(configSource);
                                callback.onSuccess(null);
                            } catch (Exception e) {
                                Log.e(TAG, "Migration failed. Falling back to EncryptedSharedPreferences.", e);
                                preferences = encryptedPreferences;
                                callback.onSuccess(null);
                            }
                        }

                        @Override
                        public void onError(Exception e) {
                            Log.e(TAG, "Cipher initialization failed during migration. Using EncryptedSharedPreferences.", e);
                            preferences = encryptedPreferences;
                            callback.onSuccess(null);
                        }
                    });
                    return;
                } else {
                    // No data in EncryptedSharedPreferences
                    Log.d(TAG, "No data found in EncryptedSharedPreferences.");

                    // If user explicitly wants to use EncryptedSharedPreferences (deprecated)
                    if (config.isUseEncryptedSharedPreferences() && !config.shouldMigrateOnAlgorithmChange()) {
                        Log.w(TAG, "Using EncryptedSharedPreferences (deprecated). Consider migrating to custom ciphers.");
                        preferences = encryptedPreferences;
                        callback.onSuccess(null);
                        return;
                    }

                    // Fall through to use custom ciphers
                }
            } catch (Exception e) {
                Log.e(TAG, "EncryptedSharedPreferences initialization failed. Falling back to custom ciphers.", e);
                // Fall through to use custom ciphers
            }
        }

        // Use custom cipher storage (default path for new installs or after migration)
        if (preferences == null) {
            if (config.isUseEncryptedSharedPreferences() && isAlreadyMigrated) {
                Log.i(TAG, "Data already migrated, encryptedSharedPreferences ignored and can be safely removed.");
            }
            preferences = nonEncryptedPreferences;
            initializeStorageCipher(configSource, callback);
        }
    }

    private void initializeStorageCipher(SharedPreferences configSource, SecurePreferencesCallback<Void> callback) {
        try {
            storageCipherFactory = new StorageCipherFactory(configSource, config.getPrefOptionKeyCipherAlgorithm(), config.getPrefOptionStorageCipherAlgorithm(), config);

            if (storageCipherFactory.requiresReEncryption()) {
                Log.w(TAG, "Algorithm changed detected.");
                handleKeyMismatch(configSource, callback, null, "Algorithm changed detected");
                return;
            }

            // Check if the current algorithm requires biometric authentication
            Cipher cipher = storageCipherFactory.getCurrentKeyCipher(context).getCipher(context);
            boolean enforceRequired = config.getEnforceBiometrics();
            boolean deviceHasSecurity = isDeviceSecure();

            // Skip authentication if:
            // 1. Cipher is null (RSA algorithms), OR
            // 2. Android < P (no BiometricPrompt), OR
            // 3. Enforcement disabled AND device has no security
            if (cipher == null
                    || Build.VERSION.SDK_INT < Build.VERSION_CODES.P
                    || (!enforceRequired && !deviceHasSecurity)) {
                // No biometric authentication needed - use non-authenticated cipher
                // For AES_GCM_NoPadding_BIOMETRIC, cipher is already initialized from KeyStore
                // with setUserAuthenticationRequired(false) when device has no security
                storageCipher = storageCipherFactory.getCurrentStorageCipher(context, cipher);
                callback.onSuccess(null);
                return;
            }

            // Biometric authentication required (AES_GCM_NoPadding_BIOMETRIC)
            authenticateUser(cipher, new SecurePreferencesCallback<>() {
                @Override
                public void onSuccess(BiometricPrompt.AuthenticationResult result) {
                    try {
                        storageCipher = storageCipherFactory.getCurrentStorageCipher(context, result.getCryptoObject().getCipher());
                        Log.d(TAG, "Biometric authentication succeeded");
                    } catch (Exception e) {
                        Log.e(TAG, "Failed to initialize storage cipher after authentication", e);
                        callback.onError(e);
                    }
                    callback.onSuccess(null);
                }

                @Override
                public void onError(Exception e) {
                    callback.onError(e);
                }
            });
        } catch (javax.crypto.BadPaddingException e) {
            // Wrong key/padding for cipher, typically after algorithm change
            handleKeyMismatch(configSource, callback, e, "Bad padding, wrong key for cipher algorithm");
        } catch (java.security.InvalidKeyException e) {
            // Key type doesn't match cipher requirements, typically after algorithm change
            handleKeyMismatch(configSource, callback, e, "Invalid key, key type incompatible with cipher");
        } catch (javax.crypto.IllegalBlockSizeException e) {
            // Wrong cipher mode or block size, typically after algorithm change
            handleKeyMismatch(configSource, callback, e, "Illegal block size, wrong cipher configuration");
        } catch (java.security.NoSuchAlgorithmException e) {
            // Algorithm not available on this device, cannot recover
            Log.e(TAG, "Cryptographic algorithm not available on this device", e);
            callback.onError(new Exception("Required cryptographic algorithm not supported by device.", e));
        } catch (Exception e) {
            Log.e(TAG, "Failed to initialize storage cipher", e);
            callback.onError(e);
        }
    }

    /**
     * Migrates data from old cipher algorithm to new cipher algorithm.
     * Handles both biometric and non-biometric migration paths.
     *
     * @param configSource SharedPreferences for algorithm configuration
     * @param dataSource SharedPreferences containing encrypted data
     * @param callback Callback to notify of success/failure
     */
    private void migrateData(SharedPreferences configSource, SharedPreferences dataSource,
                            SecurePreferencesCallback<Void> callback) {
        Log.i(TAG, "Starting data migration from saved to current cipher algorithms...");

        try {
            // Determine if this is a biometric migration
            String savedStorageAlg = storageCipherFactory.getSavedKeyCipher(context).toString();
            String currentStorageAlg = config.getPrefOptionStorageCipherAlgorithm();

            boolean fromBiometric = isBiometricAlgorithm(savedStorageAlg);
            boolean toBiometric = isBiometricAlgorithm(currentStorageAlg);

            if (fromBiometric || toBiometric) {
                Log.i(TAG, "Detected biometric migration: FROM=" + savedStorageAlg + ", TO=" + currentStorageAlg);
                migrateBiometric(configSource, dataSource, fromBiometric, toBiometric, callback);
            } else {
                Log.i(TAG, "Detected non-biometric migration: FROM=" + savedStorageAlg + ", TO=" + currentStorageAlg);
                // Route to backup-protected migration if flag is enabled
                if (config.shouldMigrateWithBackup()) {
                    Log.i(TAG, "Using migration WITH BACKUP protection");
                    migrateNonBiometricWithBackup(configSource, dataSource, callback);
                } else {
                    migrateNonBiometric(configSource, dataSource, callback);
                }
            }
        } catch (Exception e) {
            Log.e(TAG, "Failed to start migration", e);
            callback.onError(new Exception("Migration initialization failed", e));
        }
    }

    /**
     * Decrypts all encrypted data using the saved (old) cipher.
     *
     * @param dataSource SharedPreferences containing encrypted data
     * @param savedStorageCipher The old storage cipher to decrypt with
     * @return Map of decrypted key-value pairs
     */
    private Map<String, String> decryptAllWithSavedCipher(SharedPreferences dataSource,
                                                          StorageCipher savedStorageCipher) throws Exception {
        Map<String, String> decryptedCache = new HashMap<>();
        int count = 0;

        for (Map.Entry<String, ?> entry : dataSource.getAll().entrySet()) {
            String key = entry.getKey();
            Object value = entry.getValue();

            if (value instanceof String && key.contains(config.getSharedPreferencesKeyPrefix())) {
                try {
                    // Decode and decrypt with old cipher
                    byte[] encryptedData = Base64.decode((String) value, 0);
                    byte[] decryptedData = savedStorageCipher.decrypt(encryptedData);
                    String plainValue = new String(decryptedData, charset);

                    decryptedCache.put(key, plainValue);
                    count++;
                } catch (Exception e) {
                    Log.e(TAG, "Failed to decrypt key: " + key, e);
                    throw new Exception("Failed to decrypt existing data with saved cipher for key: " + key, e);
                }
            }
        }

        Log.d(TAG, "Successfully decrypted " + count + " items with saved cipher");
        return decryptedCache;
    }

    /**
     * Encrypts all data using the current (new) cipher and writes to SharedPreferences.
     *
     * @param cache Map of plaintext key-value pairs to encrypt
     * @param dataTarget SharedPreferences to write encrypted data
     * @param currentStorageCipher The new storage cipher to encrypt with
     */
    private void encryptAllWithCurrentCipher(Map<String, String> cache, SharedPreferences dataTarget,
                                            StorageCipher currentStorageCipher) throws Exception {
        SharedPreferences.Editor editor = dataTarget.edit();
        int count = 0;

        for (Map.Entry<String, String> entry : cache.entrySet()) {
            try {
                byte[] encryptedData = currentStorageCipher.encrypt(entry.getValue().getBytes(charset));
                String encodedValue = Base64.encodeToString(encryptedData, 0);
                editor.putString(entry.getKey(), encodedValue);
                count++;
            } catch (Exception e) {
                Log.e(TAG, "Failed to encrypt key: " + entry.getKey(), e);
                throw new Exception("Failed to encrypt data with current cipher for key: " + entry.getKey(), e);
            }
        }

        editor.apply();
        Log.d(TAG, "Successfully encrypted and saved " + count + " items with current cipher");
    }

    /**
     * Encrypts all entries in cache with the current cipher, tracking per-key progress in configSource.
     * On retry after a crash mid-step, keys already marked <key>_MIGRATED in configSource are skipped
     * (they were already written to dataTarget). After each successful key write, a _MIGRATED marker
     * is stored in configSource so a subsequent retry knows to skip it.
     *
     * Markers are stored in configSource (not dataSource) so they don't interfere with real user data.
     * Step 7 cleans up all _MIGRATED markers after full migration completes.
     */
    private void encryptAllWithCurrentCipherTracked(Map<String, String> cache, SharedPreferences dataTarget,
                                                    SharedPreferences configSource,
                                                    StorageCipher currentStorageCipher,
                                                    String keyPrefix) throws Exception {
        int count = 0;
        int skipped = 0;

        for (Map.Entry<String, String> entry : cache.entrySet()) {
            String key = entry.getKey();
            String migratedMarker = key + "_MIGRATED";

            // Skip keys already successfully written on a previous (crashed) run
            if (configSource.contains(migratedMarker)) {
                skipped++;
                Log.d(TAG, "Skipping already-migrated key: " + key);
                continue;
            }

            try {
                byte[] encryptedData = currentStorageCipher.encrypt(entry.getValue().getBytes(charset));
                String encodedValue = Base64.encodeToString(encryptedData, 0);

                // Write encrypted value then mark as migrated — both committed atomically
                SharedPreferences.Editor dataEditor = dataTarget.edit();
                dataEditor.putString(key, encodedValue);
                if (!dataEditor.commit()) {
                    throw new Exception("Failed to commit encrypted data for key: " + key);
                }

                configSource.edit().putBoolean(migratedMarker, true).commit();
                count++;
            } catch (Exception e) {
                Log.e(TAG, "Failed to encrypt key: " + key, e);
                throw new Exception("Failed to encrypt data with current cipher for key: " + key, e);
            }
        }

        Log.d(TAG, "Encrypted " + count + " items (skipped " + skipped + " already-migrated) with current cipher");
    }

    /**
     * Checks if a storage cipher algorithm name indicates biometric authentication.
     */
    private boolean isBiometricAlgorithm(String algorithmName) {
        return algorithmName != null && algorithmName.contains("BIOMETRIC");
    }

    /**
     * Migrates data between non-biometric cipher algorithms.
     * Handles migrations like RSA_PKCS1→RSA_OAEP or AES_CBC→AES_GCM.
     * No user authentication required.
     *
     * @param configSource SharedPreferences for algorithm configuration
     * @param dataSource SharedPreferences containing encrypted data
     * @param callback Callback to notify of success/failure
     */
    private void migrateNonBiometric(SharedPreferences configSource, SharedPreferences dataSource,
                                    SecurePreferencesCallback<Void> callback) {
        Log.i(TAG, "Starting non-biometric migration (no authentication required)...");

        try {
            // Step 1: Get saved cipher (old algorithm, no auth needed)
            Log.d(TAG, "Step 1/6: Initializing saved cipher...");
            StorageCipher savedCipher = storageCipherFactory.getSavedStorageCipher(context, null);

            // Step 2: Decrypt all data with old cipher
            Log.d(TAG, "Step 2/6: Decrypting all data with saved cipher...");
            Map<String, String> decryptedCache = decryptAllWithSavedCipher(dataSource, savedCipher);

            // Step 3: Delete OLD RSA key from Android KeyStore
            // Critical: Must delete before creating new RSA key to avoid key collision
            Log.d(TAG, "Step 3/6: Deleting old RSA key from Android KeyStore...");
            if (storageCipherFactory.changedKeyAlgorithm()) {
                try {
                    KeyCipher savedKeyCipher = storageCipherFactory.getSavedKeyCipher(context);
                    savedKeyCipher.deleteKey();

                    savedCipher.deleteKey(context);
                    Log.d(TAG, "Old key deleted from KeyStore");
                } catch (Exception deleteError) {
                    Log.w(TAG, "Failed to delete old key from KeyStore (may not exist)", deleteError);
                }
            }

            // Step 4: Update algorithm markers to current
            Log.d(TAG, "Step 4/6: Updating algorithm markers to current...");
            updateAlgorithmMarkers(configSource);

            // Step 5: Get current cipher (will create fresh keys with new algorithm)
            Log.d(TAG, "Step 5/6: Initializing current cipher with fresh AES key...");
            StorageCipher currentCipher = storageCipherFactory.getCurrentStorageCipher(context, null);

            if (decryptedCache.isEmpty()) {
                Log.i(TAG, "Step 6/6: No data to migrate, continuing...");
            } else {
                // Step 6: Encrypt all data with new cipher
                Log.d(TAG, "Step 6/6: Encrypting all data with current cipher...");
                encryptAllWithCurrentCipher(decryptedCache, dataSource, currentCipher);
            }

            // Update storageCipher to current
            storageCipher = currentCipher;

            Log.i(TAG, "Non-biometric migration completed successfully! Migrated " + decryptedCache.size() + " items.");
            callback.onSuccess(null);

        } catch (Exception e) {
            Log.e(TAG, "Non-biometric migration failed", e);
            callback.onError(new Exception("Non-biometric migration failed", e));
        }
    }

    /**
     * Updates algorithm markers in config to match current cipher algorithms.
     */
    private void updateAlgorithmMarkers(SharedPreferences configSource) {
        SharedPreferences.Editor editor = configSource.edit();
        storageCipherFactory.storeCurrentAlgorithms(editor);
        editor.commit();
        Log.d(TAG, "Algorithm markers updated to current");
    }

    /**
     * Migrates data involving biometric authentication.
     * Handles three scenarios:
     *  1. FROM biometric → TO non-biometric: Auth with OLD cipher
     *  2. FROM non-biometric → TO biometric: Auth with NEW cipher
     *  3. FROM biometric → TO biometric: Auth with both ciphers
     *
     * @param configSource SharedPreferences for algorithm configuration
     * @param dataSource SharedPreferences containing encrypted data
     * @param fromBiometric True if migrating FROM a biometric algorithm
     * @param toBiometric True if migrating TO a biometric algorithm
     * @param callback Callback to notify of success/failure
     */
    private void migrateBiometric(SharedPreferences configSource, SharedPreferences dataSource,
                                 boolean fromBiometric, boolean toBiometric,
                                 SecurePreferencesCallback<Void> callback) {
        Log.i(TAG, "Starting biometric migration (authentication required)...");
        Log.i(TAG, "Migration direction: FROM biometric=" + fromBiometric + ", TO biometric=" + toBiometric);

        try {
            // Route to backup-protected biometric migrations if flag is enabled
            boolean useBackup = config.shouldMigrateWithBackup();
            if (useBackup) {
                Log.i(TAG, "Using biometric migration WITH BACKUP protection");
            }

            if (fromBiometric && !toBiometric) {
                Log.i(TAG, "You will be prompted to authenticate with your OLD biometric settings to decrypt existing data.");
                if (useBackup) {
                    migrateFromBiometricToNonBiometricWithBackup(configSource, dataSource, callback);
                } else {
                    migrateFromBiometricToNonBiometric(configSource, dataSource, callback);
                }
            } else if (!fromBiometric && toBiometric) {
                Log.i(TAG, "You will be prompted to authenticate with your NEW biometric settings to encrypt data.");
                if (useBackup) {
                    migrateFromNonBiometricToBiometricWithBackup(configSource, dataSource, callback);
                } else {
                    migrateFromNonBiometricToBiometric(configSource, dataSource, callback);
                }
            } else {
                Log.i(TAG, "You will be prompted to authenticate twice (once for decrypt, once for encrypt).");
                if (useBackup) {
                    migrateBiometricToBiometricWithBackup(configSource, dataSource, callback);
                } else {
                    migrateBiometricToBiometric(configSource, dataSource, callback);
                }
            }
        } catch (Exception e) {
            Log.e(TAG, "Biometric migration failed", e);
            callback.onError(new Exception("Biometric migration failed", e));
        }
    }

    /**
     * Migrates FROM biometric → TO non-biometric.
     * Requires authentication with OLD biometric cipher to decrypt.
     */
    private void migrateFromBiometricToNonBiometric(SharedPreferences configSource, SharedPreferences dataSource,
                                                    SecurePreferencesCallback<Void> callback) {
        try {
            // Step 1: Get OLD biometric cipher (requires authentication)
            Log.d(TAG, "Step 1/6: Getting saved biometric cipher...");
            KeyCipher savedKeyCipher = storageCipherFactory.getSavedKeyCipher(context);
            Cipher oldKeyCipher = savedKeyCipher.getCipher(context);

            if (oldKeyCipher == null) {
                throw new Exception("Failed to get saved biometric cipher");
            }

            Log.i(TAG, "Authenticating with OLD biometric cipher to decrypt data...");

            // Authenticate with OLD cipher
            authenticateUser(oldKeyCipher, new SecurePreferencesCallback<>() {
                @Override
                public void onSuccess(BiometricPrompt.AuthenticationResult unused) {
                    try {
                        // Step 2: Decrypt with OLD biometric cipher
                        Log.d(TAG, "Step 2/6: Decrypting all data with saved biometric cipher...");
                        StorageCipher savedCipher = storageCipherFactory.getSavedStorageCipher(context, oldKeyCipher);
                        Map<String, String> decryptedCache = decryptAllWithSavedCipher(dataSource, savedCipher);

                        // Step 3: Delete OLD biometric AES key from Android KeyStore
                        // Critical: Must delete before creating new RSA key to avoid key type collision
                        Log.d(TAG, "Step 3/6: Deleting old biometric AES key from Android KeyStore...");
                        if (storageCipherFactory.changedKeyAlgorithm()) {
                            try {
                                KeyCipher savedKeyCipher = storageCipherFactory.getSavedKeyCipher(context);
                                savedKeyCipher.deleteKey();

                                savedCipher.deleteKey(context);
                                Log.d(TAG, "Old key deleted from KeyStore");
                            } catch (Exception deleteError) {
                                Log.w(TAG, "Failed to delete old key from KeyStore (may not exist)", deleteError);
                            }
                        }

                        // Step 4: Update algorithm markers to current
                        Log.d(TAG, "Step 4/6: Updating algorithm markers to current...");
                        updateAlgorithmMarkers(configSource);

                        // Step 5: Get NEW non-biometric cipher (no auth)
                        // Will create fresh RSA key in KeyStore
                        Log.d(TAG, "Step 5/6: Initializing current non-biometric cipher...");
                        StorageCipher currentCipher = storageCipherFactory.getCurrentStorageCipher(context, null);

                        // Step 6: Encrypt all data with NEW cipher
                        Log.d(TAG, "Step 6/6: Encrypting all data with current cipher...");
                        encryptAllWithCurrentCipher(decryptedCache, dataSource, currentCipher);

                        storageCipher = currentCipher;

                        Log.i(TAG, "Biometric→Non-biometric migration completed! Data no longer requires biometric authentication.");
                        callback.onSuccess(null);
                    } catch (Exception e) {
                        Log.e(TAG, "Failed to complete migration after authentication", e);
                        callback.onError(e);
                    }
                }

                @Override
                public void onError(Exception e) {
                    Log.e(TAG, "Biometric authentication failed for migration", e);
                    callback.onError(new Exception("Migration cancelled: Biometric authentication failed", e));
                }
            });
        } catch (Exception e) {
            Log.e(TAG, "Failed to initialize biometric migration", e);
            callback.onError(e);
        }
    }

    /**
     * Migrates FROM non-biometric → TO biometric.
     * Requires authentication with NEW biometric cipher to encrypt.
     */
    private void migrateFromNonBiometricToBiometric(SharedPreferences configSource, SharedPreferences dataSource,
                                                    SecurePreferencesCallback<Void> callback) {
        try {
            // Step 1: Decrypt with OLD non-biometric cipher (no auth)
            Log.d(TAG, "Step 1/6: Decrypting all data with saved non-biometric cipher...");
            StorageCipher savedCipher = storageCipherFactory.getSavedStorageCipher(context, null);
            Map<String, String> decryptedCache = decryptAllWithSavedCipher(dataSource, savedCipher);

            // Step 2: Delete OLD RSA key from Android KeyStore
            // Critical: Must delete before creating new biometric AES key to avoid key type collision
            Log.d(TAG, "Step 2/6: Deleting old RSA key from Android KeyStore...");
            if (storageCipherFactory.changedKeyAlgorithm()) {
                try {
                    KeyCipher savedKeyCipher = storageCipherFactory.getSavedKeyCipher(context);
                    savedKeyCipher.deleteKey();

                    savedCipher.deleteKey(context);
                    Log.d(TAG, "Old key deleted from KeyStore");
                } catch (Exception deleteError) {
                    Log.w(TAG, "Failed to delete old key from KeyStore (may not exist)", deleteError);
                }
            }

            // Step 3: Update algorithm markers to current
            Log.d(TAG, "Step 3/6: Updating algorithm markers to current...");
            updateAlgorithmMarkers(configSource);
            
            // Step 4: Get NEW biometric cipher (requires authentication)
            // Will create fresh biometric AES key in KeyStore
            Log.d(TAG, "Step 4/6: Getting current biometric cipher...");
            KeyCipher currentKeyCipher = storageCipherFactory.getCurrentKeyCipher(context);
            Cipher newCipher = currentKeyCipher.getCipher(context);

            if (newCipher == null) {
                throw new Exception("Failed to get current biometric cipher");
            }

            Log.i(TAG, "Authenticating with NEW biometric cipher to encrypt data...");

            // Authenticate with NEW cipher
            final Map<String, String> cachedData = decryptedCache; // Make final for lambda
            authenticateUser(newCipher, new SecurePreferencesCallback<>() {
                @Override
                public void onSuccess(BiometricPrompt.AuthenticationResult unused) {
                    try {
                        // Step 5: Initialize current biometric cipher
                        Log.d(TAG, "Step 5/6: Initializing current biometric cipher...");
                        StorageCipher currentCipher = storageCipherFactory.getCurrentStorageCipher(context, newCipher);

                        // Step 6: Encrypt all data with NEW biometric cipher
                        Log.d(TAG, "Step 6/6: Encrypting all data with current biometric cipher...");
                        encryptAllWithCurrentCipher(cachedData, dataSource, currentCipher);

                        storageCipher = currentCipher;

                        Log.i(TAG, "Non-biometric→Biometric migration completed! Data now requires biometric authentication.");
                        callback.onSuccess(null);
                    } catch (Exception e) {
                        Log.e(TAG, "Failed to complete migration after authentication", e);
                        callback.onError(e);
                    }
                }

                @Override
                public void onError(Exception e) {
                    Log.e(TAG, "Biometric authentication failed for migration", e);
                    callback.onError(new Exception("Migration cancelled: Biometric authentication failed", e));
                }
            });
        } catch (Exception e) {
            Log.e(TAG, "Failed to initialize biometric migration", e);
            callback.onError(e);
        }
    }

    /**
     * Migrates FROM biometric → TO biometric (changing biometric algorithms).
     * Requires authentication with both OLD and NEW biometric ciphers.
     */
    private void migrateBiometricToBiometric(SharedPreferences configSource, SharedPreferences dataSource,
                                            SecurePreferencesCallback<Void> callback) {
        try {
            // Step 1: Get OLD biometric cipher
            Log.d(TAG, "Step 1/7: Getting saved biometric cipher...");
            KeyCipher savedKeyCipher = storageCipherFactory.getSavedKeyCipher(context);
            Cipher oldCipher = savedKeyCipher.getCipher(context);

            if (oldCipher == null) {
                throw new Exception("Failed to get saved biometric cipher");
            }

            Log.i(TAG, "Authenticating with OLD biometric cipher to decrypt data...");

            // First authentication: OLD cipher
            authenticateUser(oldCipher, new SecurePreferencesCallback<>() {
                @Override
                public void onSuccess(BiometricPrompt.AuthenticationResult unused) {
                    try {
                        // Step 2: Decrypt with OLD biometric cipher
                        Log.d(TAG, "Step 2/7: Decrypting all data with saved biometric cipher...");
                        StorageCipher savedCipher = storageCipherFactory.getSavedStorageCipher(context, oldCipher);
                        Map<String, String> decryptedCache = decryptAllWithSavedCipher(dataSource, savedCipher);

                        // Step 3: Delete OLD biometric AES key from Android KeyStore
                        // Critical: Must delete before creating new biometric AES key to avoid key collision
                        Log.d(TAG, "Step 3/7: Deleting old biometric AES key from Android KeyStore...");
                        if (storageCipherFactory.changedKeyAlgorithm()) {
                            try {
                                KeyCipher savedKeyCipher = storageCipherFactory.getSavedKeyCipher(context);
                                savedKeyCipher.deleteKey();

                                savedCipher.deleteKey(context);
                                Log.d(TAG, "Old key deleted from KeyStore");
                            } catch (Exception deleteError) {
                                Log.w(TAG, "Failed to delete old key from KeyStore (may not exist)", deleteError);
                            }
                        }

                        // Step 4: Update algorithm markers to current
                        Log.d(TAG, "Step 4/7: Updating algorithm markers to current...");
                        updateAlgorithmMarkers(configSource);

                        // Step 5: Get NEW biometric cipher
                        // Will create fresh biometric AES key in KeyStore
                        Log.d(TAG, "Step 5/7: Getting current biometric cipher...");
                        KeyCipher currentKeyCipher = storageCipherFactory.getCurrentKeyCipher(context);
                        Cipher newCipher = currentKeyCipher.getCipher(context);

                        if (newCipher == null) {
                            throw new Exception("Failed to get current biometric cipher");
                        }

                        Log.i(TAG, "Authenticating with NEW biometric cipher to encrypt data...");

                        // Second authentication: NEW cipher
                        final Map<String, String> cachedData = decryptedCache;
                        authenticateUser(newCipher, new SecurePreferencesCallback<>() {
                            @Override
                            public void onSuccess(BiometricPrompt.AuthenticationResult unused) {
                                try {
                                    // Step 6: Initialize current biometric cipher
                                    Log.d(TAG, "Step 6/7: Initializing current biometric cipher...");
                                    StorageCipher currentCipher = storageCipherFactory.getCurrentStorageCipher(context, newCipher);

                                    // Step 7: Encrypt all data with NEW biometric cipher
                                    Log.d(TAG, "Step 7/7: Encrypting all data with current biometric cipher...");
                                    encryptAllWithCurrentCipher(cachedData, dataSource, currentCipher);

                                    storageCipher = currentCipher;

                                    Log.i(TAG, "Biometric→Biometric migration completed! Data now uses new biometric cipher.");
                                    callback.onSuccess(null);
                                } catch (Exception e) {
                                    Log.e(TAG, "Failed to complete migration after second authentication", e);
                                    callback.onError(e);
                                }
                            }

                            @Override
                            public void onError(Exception e) {
                                Log.e(TAG, "Second biometric authentication failed for migration", e);
                                callback.onError(new Exception("Migration cancelled: Second biometric authentication failed", e));
                            }
                        });
                    } catch (Exception e) {
                        Log.e(TAG, "Failed after first authentication", e);
                        callback.onError(e);
                    }
                }

                @Override
                public void onError(Exception e) {
                    Log.e(TAG, "First biometric authentication failed for migration", e);
                    callback.onError(new Exception("Migration cancelled: First biometric authentication failed", e));
                }
            });
        } catch (Exception e) {
            Log.e(TAG, "Failed to initialize biometric-to-biometric migration", e);
            callback.onError(e);
        }
    }

    private void setEncryptedPrefsMigrated(SharedPreferences configSource) {
        SharedPreferences.Editor editor = configSource.edit();
        editor.putBoolean("ENCRYPTED_PREFERENCES_MIGRATED", true);
        editor.commit();
    }

    private Boolean getEncryptedPrefsMigrated(SharedPreferences configSource) {
        return configSource.getBoolean("ENCRYPTED_PREFERENCES_MIGRATED", false);
    }

    /**
     * Handles key mismatch exceptions that occur when stored encryption keys
     * cannot be decrypted/unwrapped due to algorithm changes or key corruption.
     *
     * @param configSource SharedPreferences for configuration/algorithm storage
     * @param callback Callback to notify of success/failure
     * @param exception The original exception (BadPaddingException, InvalidKeyException, etc.)
     * @param errorType Human-readable description of the error type
     */
    private void handleKeyMismatch(SharedPreferences configSource, SecurePreferencesCallback<Void> callback,
                                   Exception exception, String errorType) {
        // Algorithm change migration - enabled only with backup protection
        // Migrations are disabled unless explicitly enabled via migrateWithBackup flag
        if (!config.shouldMigrateWithBackup()) {
            Log.i(TAG, "=".repeat(60));
            Log.i(TAG, "Algorithm change migration is DISABLED (migrateWithBackup=false)");
            Log.i(TAG, "Enable migrateWithBackup=true to run migrations with backup protection");
            Log.i(TAG, "Use recovery mode to access data encrypted with different algorithms");
            Log.i(TAG, "=".repeat(60));

            // Return success - do nothing, no migration
            callback.onSuccess(null);
            return;
        }

        // MIGRATION ENABLED WITH BACKUP PROTECTION
        Log.e(TAG, "Key mismatch detected during cipher initialization: " + errorType, exception);
        Log.e(TAG, "This typically occurs after an algorithm change.");
        Log.e(TAG, "Stored key cannot be decrypted with current algorithm.");

        // Check if migration is enabled
        if (config.shouldMigrateOnAlgorithmChange()) {
            Log.i(TAG, "migrateOnAlgorithmChange is enabled. Attempting data migration WITH BACKUP...");

            SharedPreferences dataPrefs = context.getSharedPreferences(
                    config.getSharedPreferencesName(),
                    Context.MODE_PRIVATE
            );

            migrateData(configSource, dataPrefs, new SecurePreferencesCallback<>() {
                @Override
                public void onSuccess(Void unused) {
                    Log.i(TAG, "Data migration completed successfully!");
                    setEncryptedPrefsMigrated(configSource);
                    callback.onSuccess(null);
                }

                @Override
                public void onError(Exception migrationError) {
                    Log.e(TAG, "Data migration failed: " + migrationError.getMessage(), migrationError);

                    // Migration failed, check if we should delete
                    if (config.shouldDeleteOnFailure()) {
                        Log.w(TAG, "resetOnError is enabled. Deleting all data as fallback...");
                        deleteAllDataAndKeys(configSource, callback);
                        setEncryptedPrefsMigrated(configSource);
                    } else {
                        Log.e(TAG, "Set resetOnError=true to automatically delete data after migration failure.");
                        String userMessage = String.format(
                            "Migration failed after algorithm change (%s). Enable resetOnError=true or call deleteAll().",
                            errorType
                        );
                        callback.onError(new Exception(userMessage, migrationError));
                    }
                }
            });
        } else {
            // Migration disabled, go straight to delete if enabled
            Log.w(TAG, "migrateOnAlgorithmChange is disabled. Skipping data migration.");

            if (config.shouldDeleteOnFailure()) {
                Log.w(TAG, "resetOnError is enabled. Deleting all data and keys to recover.");
                deleteAllDataAndKeys(configSource, callback);
            } else {
                Log.e(TAG, "Set resetOnError=true to automatically delete data and recover.");
                Log.e(TAG, "Or set migrateOnAlgorithmChange=true to preserve data during algorithm changes.");
                String userMessage = String.format(
                    "Key mismatch after algorithm change (%s). Enable migrateOnAlgorithmChange=true to preserve data, or resetOnError=true to delete.",
                    errorType
                );
                callback.onError(new Exception(userMessage, exception));
            }
        }
    }

    /**
     * Deletes all encrypted data, keys, and algorithm markers, then reinitializes.
     * Extracted from handleKeyMismatch for reuse.
     */
    private void deleteAllDataAndKeys(SharedPreferences configSource, SecurePreferencesCallback<Void> callback) {
        try {
            // Delete keys from AndroidKeyStore
            try {
                KeyCipher cipher = storageCipherFactory.getCurrentKeyCipher(context);
                cipher.deleteKey();
                Log.i(TAG, "Deleted key from AndroidKeyStore");
            } catch (Exception keyDeleteError) {
                Log.w(TAG, "Failed to delete key from AndroidKeyStore (may not exist)", keyDeleteError);
            }

            // Delete all encrypted data
            SharedPreferences dataPrefs = context.getSharedPreferences(
                    config.getSharedPreferencesName(),
                    Context.MODE_PRIVATE
            );
            dataPrefs.edit().clear().apply();
            Log.d(TAG, "Deleted all encrypted data");

            // Delete stored wrapped keys
            SharedPreferences keyPrefs = context.getSharedPreferences(
                    "FlutterSecureKeyStorage",
                    Context.MODE_PRIVATE
            );
            keyPrefs.edit().clear().apply();

            Log.d(TAG, "Deleted wrapped keys from SharedPreferences");


            // Update algorithm markers to current algorithm
            SharedPreferences.Editor editor = configSource.edit();
            storageCipherFactory.storeCurrentAlgorithms(editor);
            editor.apply();
            Log.d(TAG, "Updated algorithm markers to current");

            Log.w(TAG, "All data deleted. Reinitializing with new algorithm...");

            // Retry initialization with clean state
            initializeStorageCipher(configSource, callback);
        } catch (Exception cleanupError) {
            Log.e(TAG, "Failed to clean up after key mismatch", cleanupError);
            callback.onError(cleanupError);
        }
    }

    /**
     * Checks if biometric authentication is available on the device.
     * Returns false if:
     * - Android version is below API 28 (Android 9.0)
     * - No biometric hardware is available
     * - No biometric credentials are enrolled
     */
    public boolean isBiometricAvailable() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            BiometricManager biometricManager = context.getSystemService(BiometricManager.class);
            if (biometricManager == null) return false;

            int result = biometricManager.canAuthenticate(
                    BiometricManager.Authenticators.BIOMETRIC_STRONG |
                            BiometricManager.Authenticators.DEVICE_CREDENTIAL
            );

            return result == BiometricManager.BIOMETRIC_SUCCESS && isDeviceSecure();
        } else {
            return isDeviceSecure();
        }
    }

    public boolean isDeviceSecure() {
        KeyguardManager keyguardManager = (KeyguardManager) context.getSystemService(Context.KEYGUARD_SERVICE);
        return keyguardManager != null && keyguardManager.isDeviceSecure();
    }

    /**
     * Returns the application context.
     * Used by RecoveryMode to access SharedPreferences and KeyStore.
     */
    @NonNull
    public Context getContext() {
        return context;
    }

    /**
     * Ensures biometric authentication is available when enforcement is enabled.
     *
     * @param enforceRequired If true, throws exception when biometric unavailable.
     *                       If false, only logs warning.
     * @throws Exception When enforcement enabled but biometric unavailable
     */
    private void ensureBiometricAvailable(boolean enforceRequired) throws Exception {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            if (enforceRequired) {
                throw new Exception("BIOMETRIC_UNAVAILABLE: Biometric authentication requires Android 9 (API 28) or higher");
            }
            return; // Graceful degradation
        }

        // Check device security first (PIN/pattern/password)
        if (!isDeviceSecure()) {
            if (enforceRequired) {
                throw new Exception("BIOMETRIC_UNAVAILABLE: Device has no PIN, pattern, password, or biometric enrolled. Please secure your device in Settings.");
            } else {
                Log.w(TAG, "Device has no security. Biometric authentication will be skipped (enforceBiometrics=false).");
            }
            return;
        }

        // For Android 11+, check BiometricManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            BiometricManager biometricManager = context.getSystemService(BiometricManager.class);

            if (biometricManager == null) {
                if (enforceRequired) {
                    throw new Exception("BIOMETRIC_UNAVAILABLE: BiometricManager not available on this device");
                }
                return;
            }

            int result = biometricManager.canAuthenticate(
                    BiometricManager.Authenticators.BIOMETRIC_STRONG |
                            BiometricManager.Authenticators.DEVICE_CREDENTIAL
            );

            // Handle specific BiometricManager status codes
            switch (result) {
                case BiometricManager.BIOMETRIC_SUCCESS:
                    return; // OK to proceed

                case BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE:
                    if (enforceRequired) {
                        throw new Exception("BIOMETRIC_UNAVAILABLE: No biometric hardware detected on this device");
                    }
                    break;

                case BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE:
                    if (enforceRequired) {
                        throw new Exception("BIOMETRIC_UNAVAILABLE: Biometric hardware temporarily unavailable");
                    }
                    break;

                case BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED:
                    if (enforceRequired) {
                        throw new Exception("BIOMETRIC_UNAVAILABLE: No fingerprint or face enrolled. Please enroll in Settings.");
                    }
                    break;

                case BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED:
                    if (enforceRequired) {
                        throw new Exception("BIOMETRIC_UNAVAILABLE: Security update required for biometric authentication");
                    }
                    break;
                default:
                    if (enforceRequired) {
                        throw new Exception("BIOMETRIC_UNAVAILABLE: Unknown biometric status (code: " + result + ")");
                    }
                    break;
            }

            Log.w(TAG, "Biometric check failed with code " + result + ", but continuing (enforceBiometrics=false)");
        }
    }

    private void authenticateUser(Cipher cipher, SecurePreferencesCallback<BiometricPrompt.AuthenticationResult> securePreferencesCallback) throws Exception {
        // Check if biometric is available based on enforcement setting
        boolean enforceRequired = config.getEnforceBiometrics();
        ensureBiometricAvailable(enforceRequired);

        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            if (enforceRequired) {
                throw new Exception("BIOMETRIC_UNAVAILABLE: Biometric authentication requires Android 9 (API 28) or higher");
            }
            return; // Skip authentication if not enforced
        }

        BiometricPrompt.CryptoObject crypto = new BiometricPrompt.CryptoObject(cipher);

        BiometricPrompt.Builder promptInfoBuilder = new BiometricPrompt.Builder(context)
                .setTitle(config.getBiometricPromptTitle())
                .setSubtitle(config.getPrefOptionBiometricPromptSubtitle());

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            promptInfoBuilder
                    .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG | BiometricManager.Authenticators.DEVICE_CREDENTIAL);
        }

        BiometricPrompt promptInfo = promptInfoBuilder
                .build();

        CancellationSignal cancellationSignal = new CancellationSignal();
        Executor executor = Executors.newSingleThreadExecutor();

        BiometricPrompt.AuthenticationCallback callback = new BiometricPrompt.AuthenticationCallback() {
            @Override
            public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                super.onAuthenticationSucceeded(result);
                securePreferencesCallback.onSuccess(result);
            }

            @Override
            public void onAuthenticationFailed() {
                super.onAuthenticationFailed();
                Log.w(TAG, "Biometric authentication failed, user not recognized");
                securePreferencesCallback.onError(new Exception("Biometric authentication failed, user not recognized"));
            }

            @Override
            public void onAuthenticationError(int errorCode, CharSequence errString) {
                super.onAuthenticationError(errorCode, errString);
                Log.e(TAG, "Biometric authentication error [" + errorCode + "]: " + errString);
                securePreferencesCallback.onError(new Exception("Biometric authentication error [" + errorCode + "]: " + errString));
            }
        };

        promptInfo.authenticate(crypto, cancellationSignal, executor, callback);
    }

    /**
     * Checks if EncryptedSharedPreferences contains any data with our prefix.
     */
    private boolean hasDataInEncryptedSharedPreferences(SharedPreferences encryptedPreferences) {
        Map<String, ?> all = encryptedPreferences.getAll();
        for (String key : all.keySet()) {
            if (key.contains(config.getSharedPreferencesKeyPrefix())) {
                return true;
            }
        }
        return false;
    }

    /**
     * Migrates data from EncryptedSharedPreferences to custom cipher storage WITH backup protection.
     * This is a simpler migration since ESP data is already encrypted by Tink.
     * We just copy ESP keys → custom cipher without creating backups (ESP encryption is the backup).
     */
    private void migrateESPWithBackup(SharedPreferences espSource, SharedPreferences target,
                                      SharedPreferences configSource, SecurePreferencesCallback<Void> callback) {
        Log.i(TAG, "Starting ESP→custom cipher migration WITH backup protection...");

        // Initialize custom cipher for migration target
        initializeStorageCipher(configSource, new SecurePreferencesCallback<>() {
            @Override
            public void onSuccess(Void unused) {
                try {
                    // Migrate ESP data to custom cipher
                    migrateFromEncryptedSharedPreferences(espSource, target);
                    preferences = target;
                    Log.i(TAG, "ESP migration completed successfully. Now using custom cipher storage.");
                    setEncryptedPrefsMigrated(configSource);
                    callback.onSuccess(null);
                } catch (Exception e) {
                    Log.e(TAG, "ESP migration failed. Falling back to ESP.", e);
                    preferences = espSource;
                    callback.onSuccess(null);
                }
            }

            @Override
            public void onError(Exception e) {
                Log.e(TAG, "Cipher initialization failed during ESP migration. Using ESP.", e);
                preferences = espSource;
                callback.onSuccess(null);
            }
        });
    }

    /**
     * Migrates data from EncryptedSharedPreferences to custom cipher storage.
     * Data is read from ESP (plaintext after ESP decryption), then encrypted with custom cipher.
     */
    private void migrateFromEncryptedSharedPreferences(SharedPreferences source, SharedPreferences target) throws Exception {
        migrateFromEncryptedSharedPreferences(source, target, storageCipher);
    }

    /**
     * Migrates data from EncryptedSharedPreferences to custom cipher storage using specified cipher.
     * Data is read from ESP (plaintext after ESP decryption), then encrypted with custom cipher.
     */
    private void migrateFromEncryptedSharedPreferences(SharedPreferences source, SharedPreferences target, StorageCipher cipher) throws Exception {
        int migratedCount = 0;

        for (Map.Entry<String, ?> entry : source.getAll().entrySet()) {
            Object v = entry.getValue();
            String key = entry.getKey();

            if (v instanceof String plainValue && key.contains(config.getSharedPreferencesKeyPrefix())) {
                byte[] encrypted = cipher.encrypt(plainValue.getBytes(charset));
                String baseEncoded = Base64.encodeToString(encrypted, 0);
                target.edit().putString(key, baseEncoded).apply();

                // Remove from EncryptedSharedPreferences
                source.edit().remove(key).apply();

                migratedCount++;
                Log.d(TAG, "Migrated key: " + key.replaceFirst(config.getSharedPreferencesKeyPrefix() + '_', ""));
            }
        }

        Log.i(TAG, "Migration complete: " + migratedCount + " items migrated from EncryptedSharedPreferences to custom cipher storage");
    }

    private SharedPreferences initializeEncryptedSharedPreferencesManager(Context context) throws GeneralSecurityException, IOException {
        MasterKey key = new MasterKey.Builder(context)
                .setKeyGenParameterSpec(
                        new KeyGenParameterSpec
                                .Builder(MasterKey.DEFAULT_MASTER_KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                                .setKeySize(256).build())
                .build();
        return EncryptedSharedPreferences.create(
                context,
                config.getSharedPreferencesName(),
                key,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        );
    }

    /**
     * Handles storage operation errors. If resetOnError is enabled, deletes corrupted data.
     *
     * @param operation The operation that failed (read, write, readAll)
     * @param key The key involved (null for readAll)
     * @param error The exception that occurred
     * @return true if data was deleted and operation should be retried, false otherwise
     */
    private boolean handleStorageError(String operation, String key, Exception error) {
        final boolean deleteOnFailure = config.shouldDeleteOnFailure() && !config.isRecoveryMode();
        final String target = (key != null) ? "key '" + key + "'" : "all data";

        Log.e(TAG, String.format(
                "Storage operation '%s' failed for %s. %s",
                operation,
                target,
                deleteOnFailure
                        ? "Attempting to delete corrupted data and retry..."
                        : "Set resetOnError=true to automatically delete corrupted data."
        ), error);

        if (!deleteOnFailure) {
            return false;
        }

        try {
            if (key != null) {
                delete(key);
            } else {
                deleteAll();
            }
            Log.w(TAG, String.format(
                    "%s completed. Retrying operation...",
                    (key != null) ? "Data for key has been deleted" : "All data has been deleted"
            ));
            return true; // Indicate that retry should be attempted
        } catch (Exception deleteError) {
            Log.e(TAG, String.format(
                    "Failed to %s during error handling.",
                    (key != null) ? "delete data for key" : "delete all data"
            ), deleteError);
            return false; // Don't retry if deletion failed
        }
    }

    private String decodeRawValue(String value) throws Exception {
        if (value == null) {
            return null;
        }
        byte[] data = Base64.decode(value, 0);
        byte[] result = storageCipher.decrypt(data);

        return new String(result, charset);
    }

    /**
     * Systematic recovery method that tries all known cipher algorithms to decrypt data.
     * Used in recovery mode when normal readAll() fails or returns empty.
     *
     * @return Map of decrypted key-value pairs merged across every algorithm, plus __DEBUG_LOG__
     * @throws Exception if all recovery attempts fail
     */
    public Map<String, String> systematicRecovery() throws Exception {
        StringBuilder debugLog = new StringBuilder();

        debugLog.append("============================================================\n");
        debugLog.append(">>> SYSTEMATIC CIPHER RECOVERY v1.5 <<<\n");
        debugLog.append("============================================================\n");

        // Up-front inventory: Keystore aliases (with attributes), config prefs, full
        // raw-storage enumeration (dataSource + keyStorage + ESP-backing prefs),
        // explicit _BACKUP/_MIGRATED marker scan, wrapped-blob sanity (length/entropy),
        // and direct Tink keyset probe. Non-invasive reads — every diagnostic matters
        // for telling "key was deleted" apart from "wrong padding" apart from "data
        // corrupt". See rollback bugs fixed in iosifpeterfi/flutter_secure_storage
        // commit 6530befd — earlier builds could leave dataSource with mixed
        // cipher generations and orphaned wrapped-key blobs; the _BACKUP scan is
        // the recovery path when rollback preserved them.
        DeviceInventory.appendDevice(context, debugLog);
        appendKeystoreInventory(debugLog);
        appendConfigPrefsInventory(debugLog);
        appendFullStorageEnumeration(debugLog);
        DeviceInventory.appendAllPrefs(context,
                Arrays.asList(config.getSharedPreferencesName(), "FlutterSecureKeyStorage", SHARED_PREFERENCES_CONFIG_NAME),
                debugLog);
        DeviceInventory.appendFiles(context, debugLog);
        appendBackupAndMigratedScan(debugLog);
        appendBlobSanity(debugLog);
        appendTinkKeysetProbe(debugLog);

        // Define all cipher algorithms to try (in priority order)
        CipherAlgorithm[] algorithms = {
            new CipherAlgorithm("v6.5.2_ESP",
                "RSA_ECB_OAEPwithSHA_256andMGF1Padding",
                "AES_GCM_NoPadding",
                true),  // Try ESP (EncryptedSharedPreferences) ONLY
            new CipherAlgorithm("v6.7.0_CUSTOM",
                "RSA_ECB_OAEPwithSHA_256andMGF1Padding",
                "AES_GCM_NoPadding",
                false),  // Try custom cipher ONLY
            new CipherAlgorithm("HYBRID_OAEP_CBC",
                "RSA_ECB_OAEPwithSHA_256andMGF1Padding",
                "AES_CBC_PKCS7Padding",
                false),  // HYBRID: v6.7.0 RSA key wrapping + v5.3.1 AES storage
            new CipherAlgorithm("HYBRID_PKCS1_GCM",
                "RSA_ECB_PKCS1Padding",
                "AES_GCM_NoPadding",
                false),  // HYBRID: v5.3.1 RSA key wrapping + v6.7.0 AES storage
            new CipherAlgorithm("v5.3.1_CUSTOM",
                "RSA_ECB_PKCS1Padding",
                "AES_CBC_PKCS7Padding",
                false),  // Legacy custom cipher ONLY
        };

        // Get all stored data (raw SharedPreferences)
        Map<String, ?> allStoredData = getAllStoredData();
        debugLog.append("[INFO] Found ").append(allStoredData.size()).append(" keys in raw storage\n");
        debugLog.append("[INFO] Initializing recovery sequence...\n\n");

        RecoveredEntries recovered = new RecoveredEntries();
        int attemptNumber = 0;

        // Try each cipher algorithm systematically
        for (CipherAlgorithm algo : algorithms) {
            attemptNumber++;
            debugLog.append("------------------------------------------------------------\n");
            debugLog.append("[ATTEMPT ").append(attemptNumber).append("] Trying algorithm: ").append(algo.name).append("\n");
            debugLog.append("------------------------------------------------------------\n");

            try {
                Map<String, ?> candidates = algo.tryESP ? allStoredData : unrecovered(allStoredData, recovered);
                Map<String, String> found = tryDecryptAllWith(algo, candidates, debugLog);
                appendAttemptStatus(debugLog, found.size(), recovered.merge(algo.name, found, debugLog));
            } catch (Exception e) {
                debugLog.append("[ERROR] ").append(e.getMessage()).append("\n");
                debugLog.append("[STATUS] *** FAILED ***\n\n");
            }
        }

        // Attempt 6: brute-force every RSA key in the Keystore against every blob.
        // Catches the channel-collision scenario where the OAEP key was created under
        // an unexpected alias (e.g. wrong channel name during migration), so none of
        // the hardcoded alias lookups above found it.
        Map<String, ?> remaining = unrecovered(allStoredData, recovered);
        if (!remaining.isEmpty()) {
            attemptNumber++;
            debugLog.append("------------------------------------------------------------\n");
            debugLog.append("[ATTEMPT ").append(attemptNumber).append("] Trying algorithm: KEYSTORE_ENUM\n");
            debugLog.append("------------------------------------------------------------\n");
            try {
                Map<String, String> found = tryKeystoreEnumeration(remaining, debugLog);
                appendAttemptStatus(debugLog, found.size(), recovered.merge("KEYSTORE_ENUM", found, debugLog));
            } catch (Exception e) {
                debugLog.append("[ERROR] ").append(e.getMessage()).append("\n");
                debugLog.append("[STATUS] *** FAILED ***\n\n");
            }
        }

        Map<String, String> recoveredData = recovered.values();
        debugLog.append("============================================================\n");
        debugLog.append(">>> RECOVERY COMPLETE <<<\n");
        if (recoveredData.isEmpty()) {
            debugLog.append(">>> No algorithm succeeded\n");
        } else {
            for (Map.Entry<String, String> entry : recovered.methods().entrySet()) {
                debugLog.append(">>> ").append(entry.getKey()).append(": ").append(entry.getValue()).append("\n");
            }
        }
        debugLog.append(">>> Keys recovered: ").append(recoveredData.size()).append("\n");
        Map<String, Object> lost = unrecovered(allStoredData, recovered);
        debugLog.append(">>> Stored entries still unrecovered: ").append(lost.size()).append("\n");
        for (String storedName : lost.keySet()) {
            debugLog.append(">>>   ").append(logicalName(storedName)).append("\n");
        }
        debugLog.append("============================================================\n");

        // Always include debug log in result
        Map<String, String> finalResult = new HashMap<>(recoveredData);
        finalResult.put("__DEBUG_LOG__", debugLog.toString());

        // Also log to Android logcat
        Log.i(TAG, debugLog.toString());

        return finalResult;
    }

    private static void appendAttemptStatus(StringBuilder debugLog, int found, int added) {
        debugLog.append("[STATUS] ").append(found > 0 ? "*** SUCCESS ***" : "*** FAILED ***")
                .append(" (decrypted: ").append(found).append(", newly recovered: ").append(added).append(")\n\n");
    }

    private String logicalName(String storedName) {
        String name = storedName.replaceFirst(config.getSharedPreferencesKeyPrefix() + '_', "");
        return name.endsWith("_BACKUP") ? name.substring(0, name.length() - "_BACKUP".length()) : name;
    }

    private Map<String, Object> unrecovered(Map<String, ?> stored, RecoveredEntries recovered) {
        Map<String, Object> remaining = new HashMap<>();
        for (Map.Entry<String, ?> entry : stored.entrySet()) {
            String storedName = entry.getKey();
            if (storedName == null || !storedName.contains(config.getSharedPreferencesKeyPrefix())) {
                continue;
            }
            if (!recovered.contains(logicalName(storedName))) {
                remaining.put(storedName, entry.getValue());
            }
        }
        return remaining;
    }

    private Aead existingEncryptedPrefsMasterKey() throws GeneralSecurityException {
        return new AndroidKeystoreKmsClient().getAead("android-keystore://" + MasterKey.DEFAULT_MASTER_KEY_ALIAS);
    }

    /**
     * Gets all data from SharedPreferences.
     */
    private Map<String, ?> getAllStoredData() {
        SharedPreferences dataPrefs = context.getSharedPreferences(
            config.getSharedPreferencesName(),
            Context.MODE_PRIVATE
        );
        Map<String, Object> all = new LinkedHashMap<>(dataPrefs.getAll());
        for (String file : otherDataFiles()) {
            try {
                Map<String, ?> entries = context.getSharedPreferences(file, Context.MODE_PRIVATE).getAll();
                for (Map.Entry<String, ?> entry : entries.entrySet()) {
                    String name = entry.getKey();
                    if (name != null && name.contains(config.getSharedPreferencesKeyPrefix())
                            && entry.getValue() instanceof String && !all.containsKey(name)) {
                        all.put(name, entry.getValue());
                    }
                }
            } catch (Exception ignored) {
            }
        }
        return all;
    }

    private List<String> otherDataFiles() {
        List<String> files = new ArrayList<>();
        for (String file : DeviceInventory.prefsFiles(context)) {
            if (!file.equals(config.getSharedPreferencesName())
                    && !file.equals(SHARED_PREFERENCES_CONFIG_NAME)
                    && !file.startsWith("FlutterSecureKeyStorage")) {
                files.add(file);
            }
        }
        return files;
    }

    private List<String> keyStorageFiles() {
        List<String> files = new ArrayList<>();
        files.add("FlutterSecureKeyStorage");
        for (String file : DeviceInventory.prefsFiles(context)) {
            if (file.startsWith("FlutterSecureKeyStorage") && !files.contains(file)) {
                files.add(file);
            }
        }
        return files;
    }

    /**
     * Tries to decrypt all stored data with a specific cipher algorithm.
     *
     * @param algo The cipher algorithm to try
     * @param storedData All data from SharedPreferences
     * @param debugLog StringBuilder to collect debug output
     * @return Map of successfully decrypted key-value pairs
     */
    private Map<String, String> tryDecryptAllWith(
        CipherAlgorithm algo,
        Map<String, ?> storedData,
        StringBuilder debugLog
    ) throws Exception {

        Map<String, String> result = new HashMap<>();

        // ESP algorithms: ONLY try ESP, no custom fallback
        if (algo.tryESP) {
            debugLog.append("  [CONFIG] Encryption: EncryptedSharedPreferences (Tink)\n");
            debugLog.append("  [SCAN] Reading encrypted-preferences entries one by one (read-only)...\n");

            Map<String, String> espData = new LinkedHashMap<>(EncryptedPrefsEntryReader.read(
                    storedData,
                    config.getSharedPreferencesName(),
                    this::existingEncryptedPrefsMasterKey,
                    debugLog));
            for (String file : otherDataFiles()) {
                try {
                    Map<String, ?> entries = context.getSharedPreferences(file, Context.MODE_PRIVATE).getAll();
                    if (!entries.containsKey(EncryptedPrefsEntryReader.KEY_KEYSET)) {
                        continue;
                    }
                    debugLog.append("  [ESP] Encrypted-preferences keysets also found in file ").append(file).append("\n");
                    Map<String, String> more = EncryptedPrefsEntryReader.read(
                            entries, file, this::existingEncryptedPrefsMasterKey, debugLog);
                    for (Map.Entry<String, String> entry : more.entrySet()) {
                        if (!espData.containsKey(entry.getKey())) {
                            espData.put(entry.getKey(), entry.getValue());
                        }
                    }
                } catch (Exception e) {
                    debugLog.append("  [ESP] File ").append(file).append(": ").append(Causes.describe(e)).append("\n");
                }
            }

            for (Map.Entry<String, String> entry : espData.entrySet()) {
                String fullKey = entry.getKey();
                if (!fullKey.contains(config.getSharedPreferencesKeyPrefix())) {
                    debugLog.append("  [SKIP] ").append(fullKey).append(": no plugin key prefix\n");
                    continue;
                }
                String actualKey = fullKey.replaceFirst(config.getSharedPreferencesKeyPrefix() + '_', "");
                result.put(actualKey, entry.getValue());
                debugLog.append("  [OK] ").append(actualKey).append(": Decrypted successfully\n");
            }

            debugLog.append("  [RESULT] Keys decrypted: ").append(result.size()).append("\n");
            return result;
        }

        // Custom cipher algorithms: ONLY try custom cipher, no ESP
        debugLog.append("  [CONFIG] KeyCipher: ").append(algo.keyCipherAlgorithm).append("\n");
        debugLog.append("  [CONFIG] StorageCipher: ").append(algo.storageCipherAlgorithm).append("\n");

        // Count data keys
        int dataKeyCount = 0;
        for (Map.Entry<String, ?> entry : storedData.entrySet()) {
            if (entry.getKey().contains(config.getSharedPreferencesKeyPrefix())) {
                dataKeyCount++;
            }
        }
        debugLog.append("  [SCAN] Attempting to decrypt ").append(dataKeyCount).append(" data keys...\n");

        SharedPreferences configSource = context.getSharedPreferences(
            SHARED_PREFERENCES_CONFIG_NAME,
            Context.MODE_PRIVATE
        );

        StorageCipherFactory factory = new StorageCipherFactory(
            configSource,
            algo.keyCipherAlgorithm,
            algo.storageCipherAlgorithm,
            config
        );

        // Get cipher instance based on algorithm
        Cipher cipher = null;
        if ("AES_GCM_NoPadding".equals(algo.storageCipherAlgorithm)) {
            cipher = Cipher.getInstance("AES/GCM/NoPadding");
        } else if ("AES_CBC_PKCS7Padding".equals(algo.storageCipherAlgorithm)) {
            cipher = Cipher.getInstance("AES/CBC/PKCS7Padding");
        }

        // Initialize storage cipher using a read-only approach: read all key blobs from
        // keyStorage upfront, then try each blob via getCurrentStorageCipherWithBlob() which
        // does NOT write to SharedPreferences. This is safe for recovery mode (read-only).
        //
        // Two passes: first try non-_BACKUP blobs (current algorithm), then _BACKUP blobs
        // (old algorithm backed up at migration step 1). This handles the case where keyStorage
        // has a new OAEP-wrapped blob but this algorithm attempt uses old PKCS1 — the _BACKUP
        // blob holds the PKCS1-wrapped key from before migration.
        SharedPreferences keyStoragePrefs = context.getSharedPreferences(
            "FlutterSecureKeyStorage", Context.MODE_PRIVATE);
        Map<String, String> keyBlobs = new HashMap<>();
        for (Map.Entry<String, ?> ksEntry : keyStoragePrefs.getAll().entrySet()) {
            if (ksEntry.getValue() instanceof String) {
                keyBlobs.put(ksEntry.getKey(), (String) ksEntry.getValue());
            }
        }

        // Log discovered key blobs
        debugLog.append("  [KEYBLOB] Found ").append(keyBlobs.size()).append(" key blob(s) in keyStorage:\n");
        for (String keyName : keyBlobs.keySet()) {
            debugLog.append("  [KEYBLOB]   - ").append(keyName).append("\n");
        }

        // Known blob names - ALWAYS try BOTH for each algorithm
        final String GCM_BLOB_NAME = "AESVGhpcyBpcyB0aGUga2V5IGZvciBhIHNlY3VyZSBzdG9yYWdlIEFFUyBLZXkK";
        final String CBC_BLOB_NAME = "VGhpcyBpcyB0aGUga2V5IGZvciBhIHNlY3VyZSBzdG9yYWdlIEFFUyBLZXkK";
        final String[] KNOWN_BLOB_NAMES = { GCM_BLOB_NAME, CBC_BLOB_NAME };

        StorageCipher storageCipher = null;

        // Pass 1: Try both known blob names (current versions)
        debugLog.append("  [KEYBLOB] Pass 1: Trying known blob names (current)...\n");
        for (String blobName : KNOWN_BLOB_NAMES) {
            String blobValue = keyBlobs.get(blobName);
            if (blobValue != null) {
                try {
                    debugLog.append("  [KEYBLOB] Trying: ").append(blobName).append("\n");
                    storageCipher = factory.getCurrentStorageCipherWithBlob(context, cipher, blobValue);
                    debugLog.append("  [KEYBLOB] ✓ Success with: ").append(blobName).append("\n");
                    break;
                } catch (Exception e) {
                    debugLog.append("  [KEYBLOB] ✗ Failed '").append(blobName).append("': ").append(Causes.describe(e)).append("\n");
                }
            }
        }

        // Pass 2: Try both known blob names (_BACKUP versions)
        if (storageCipher == null) {
            debugLog.append("  [KEYBLOB] Pass 2: Trying known blob names (_BACKUP)...\n");
            for (String blobName : KNOWN_BLOB_NAMES) {
                String backupBlobName = blobName + "_BACKUP";
                String blobValue = keyBlobs.get(backupBlobName);
                if (blobValue != null) {
                    try {
                        debugLog.append("  [KEYBLOB] Trying: ").append(backupBlobName).append("\n");
                        storageCipher = factory.getCurrentStorageCipherWithBlob(context, cipher, blobValue);
                        debugLog.append("  [KEYBLOB] ✓ Success with: ").append(backupBlobName).append("\n");
                        break;
                    } catch (Exception e) {
                        debugLog.append("  [KEYBLOB] ✗ Failed '").append(backupBlobName).append("': ").append(Causes.describe(e)).append("\n");
                    }
                }
            }
        }

        // Pass 3: Try any other unknown blobs (fallback)
        if (storageCipher == null) {
            debugLog.append("  [KEYBLOB] Pass 3: Trying other unknown blobs...\n");
            for (Map.Entry<String, String> blobEntry : keyBlobs.entrySet()) {
                String blobName = blobEntry.getKey();
                // Skip known blobs (already tried)
                boolean isKnown = false;
                for (String knownName : KNOWN_BLOB_NAMES) {
                    if (blobName.equals(knownName) || blobName.equals(knownName + "_BACKUP")) {
                        isKnown = true;
                        break;
                    }
                }
                if (isKnown) continue;

                try {
                    debugLog.append("  [KEYBLOB] Trying: ").append(blobName).append("\n");
                    storageCipher = factory.getCurrentStorageCipherWithBlob(context, cipher, blobEntry.getValue());
                    debugLog.append("  [KEYBLOB] ✓ Success with: ").append(blobName).append("\n");
                    break;
                } catch (Exception e) {
                    debugLog.append("  [KEYBLOB] ✗ Failed '").append(blobName).append("': ").append(Causes.describe(e)).append("\n");
                }
            }
        }

        if (storageCipher == null) {
            debugLog.append("  [ERROR] No key blob could be unwrapped for this algorithm\n");
            throw new Exception("No key blob in keyStorage could be unwrapped for algorithm " + algo.name);
        }

        // Try to decrypt each key with this cipher
        int attempted = 0;
        int succeeded = 0;

        for (Map.Entry<String, ?> entry : storedData.entrySet()) {
            String fullKey = entry.getKey();

            // Skip non-data keys
            if (!fullKey.contains(config.getSharedPreferencesKeyPrefix())) {
                continue;
            }

            attempted++;
            String actualKey = fullKey.replaceFirst(config.getSharedPreferencesKeyPrefix() + '_', "");
            // Strip _BACKUP suffix so backup ciphertext is recovered under the original key name.
            // If the non-_BACKUP key was already recovered successfully, skip — don't overwrite it.
            boolean isBackupKey = actualKey.endsWith("_BACKUP");
            if (isBackupKey) {
                actualKey = actualKey.substring(0, actualKey.length() - "_BACKUP".length());
                if (result.containsKey(actualKey)) {
                    continue;  // Non-_BACKUP version already recovered — skip
                }
            }

            try {
                String rawValue = (String) entry.getValue();
                if (rawValue == null) {
                    debugLog.append("  [FAIL] ").append(actualKey).append(": Null value\n");
                    continue;
                }

                // Log Base64 string before decoding
                debugLog.append("  [DEBUG] ").append(actualKey)
                         .append(": Base64 len=").append(rawValue.length())
                         .append(", first50=").append(rawValue.substring(0, Math.min(50, rawValue.length())))
                         .append("\n");

                // Decrypt with this cipher
                byte[] encryptedData = Base64.decode(rawValue, 0);

                // Log decoded bytes (IV + payload structure)
                debugLog.append("  [DEBUG] ").append(actualKey)
                         .append(": Decoded len=").append(encryptedData.length)
                         .append(", hex=").append(toHex(encryptedData, 32))
                         .append(", ivLen=16")
                         .append(", payloadLen=").append(encryptedData.length - 16)
                         .append(", isBlockAligned=").append((encryptedData.length - 16) % 16 == 0)
                         .append("\n");

                byte[] decryptedBytes = storageCipher.decrypt(encryptedData);
                String decrypted = Plaintext.strictUtf8(decryptedBytes);

                if (decrypted != null) {
                    result.put(actualKey, decrypted);
                    succeeded++;
                    debugLog.append("  [OK] ").append(actualKey).append(": Decrypted successfully\n");
                } else {
                    debugLog.append("  [FAIL] ").append(actualKey).append(": decrypted bytes are not text, wrong key\n");
                }
            } catch (Exception e) {
                // Key failed to decrypt with this cipher - continue to next key
                String errorType = e.getClass().getSimpleName();
                String errorMsg = e.getMessage() != null ? e.getMessage() : "";
                debugLog.append("  [FAIL] ").append(actualKey)
                         .append(": ").append(errorType)
                         .append(" - ").append(errorMsg)
                         .append("\n");
            }
        }

        debugLog.append("  [RESULT] Keys attempted: ").append(attempted).append(" | Keys decrypted: ").append(succeeded).append("\n");
        return result;
    }

    /**
     * Last attempt: every key in the Android Keystore against every wrapped-key
     * blob in every key-storage file, in every unwrap mode, then every recovered
     * AES key against every entry still unread.
     *
     * Read-only. Each RSA key is first checked against itself: a fresh random
     * value is wrapped with its public half and unwrapped with its private half.
     * That tells a key that no longer works on this device apart from a blob that
     * was made for a different key.
     */
    private Map<String, String> tryKeystoreEnumeration(
            Map<String, ?> storedData, StringBuilder debugLog) throws Exception {

        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);

        List<String> aliasList = new ArrayList<>();
        Enumeration<String> aliases = ks.aliases();
        while (aliases.hasMoreElements()) aliasList.add(aliases.nextElement());
        debugLog.append("  [INFO] Keystore aliases: ").append(aliasList.size()).append("\n");

        Map<String, byte[]> blobs = new LinkedHashMap<>();
        Map<String, Map<String, byte[]>> keyStorageEntries = new LinkedHashMap<>();
        for (String file : keyStorageFiles()) {
            Map<String, byte[]> decoded = new LinkedHashMap<>();
            try {
                for (Map.Entry<String, ?> e : context.getSharedPreferences(file, Context.MODE_PRIVATE).getAll().entrySet()) {
                    if (!(e.getValue() instanceof String)) continue;
                    try {
                        byte[] bytes = Base64.decode((String) e.getValue(), Base64.DEFAULT);
                        decoded.put(e.getKey(), bytes);
                        if (bytes.length >= 128) {
                            blobs.put(file + "::" + e.getKey(), bytes);
                        }
                    } catch (RuntimeException decodeError) {
                        debugLog.append("  [BLOB] ").append(file).append("::").append(e.getKey())
                                .append(": not base64\n");
                    }
                }
            } catch (Exception e) {
                debugLog.append("  [BLOB] file ").append(file).append(": ").append(Causes.describe(e)).append("\n");
            }
            keyStorageEntries.put(file, decoded);
        }
        debugLog.append("  [INFO] Wrapped-key blobs: ").append(blobs.size()).append("\n");
        for (Map.Entry<String, byte[]> blob : blobs.entrySet()) {
            debugLog.append("  [BLOB]   - ").append(blob.getKey())
                    .append(" (").append(blob.getValue().length).append(" bytes)\n");
        }

        List<SecretKey> keys = new ArrayList<>();
        List<String> labels = new ArrayList<>();

        for (String alias : aliasList) {
            Key key;
            try {
                key = ks.getKey(alias, null);
            } catch (Exception e) {
                debugLog.append("  [FAIL] alias=").append(alias).append(": ").append(Causes.describe(e)).append("\n");
                continue;
            }
            if (key instanceof PrivateKey && "RSA".equals(key.getAlgorithm())) {
                appendRsaSelfTest(alias, (PrivateKey) key, ks.getCertificate(alias), debugLog);
                for (KeyUnwrapSweep.Candidate candidate : KeyUnwrapSweep.unwrapAll(
                        alias, (PrivateKey) key, blobs,
                        new String[] {"AndroidKeyStoreBCWorkaround", null}, debugLog)) {
                    keys.add(new SecretKeySpec(candidate.key, "AES"));
                    labels.add(candidate.label);
                }
            } else if (key instanceof SecretKey && "AES".equals(key.getAlgorithm())) {
                keys.add((SecretKey) key);
                labels.add("keystore AES key alias=" + alias + " used directly");
                for (Map.Entry<String, Map<String, byte[]>> file : keyStorageEntries.entrySet()) {
                    for (Map.Entry<String, byte[]> iv : file.getValue().entrySet()) {
                        if (iv.getValue().length < 12 || iv.getValue().length > 16) continue;
                        for (Map.Entry<String, byte[]> wrapped : file.getValue().entrySet()) {
                            if (wrapped.getKey().equals(iv.getKey()) || wrapped.getValue().length < 32) continue;
                            String route = "keystore AES key alias=" + alias + " iv=" + file.getKey() + "::" + iv.getKey()
                                    + " blob=" + file.getKey() + "::" + wrapped.getKey();
                            try {
                                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                                cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv.getValue()));
                                byte[] appKey = cipher.doFinal(wrapped.getValue());
                                if (appKey.length == 16 || appKey.length == 24 || appKey.length == 32) {
                                    keys.add(new SecretKeySpec(appKey, "AES"));
                                    labels.add(route);
                                    debugLog.append("  [UNWRAP] OK ").append(route).append("\n");
                                }
                            } catch (Exception e) {
                                debugLog.append("  [FAIL] ").append(route).append(": ").append(Causes.describe(e)).append("\n");
                            }
                        }
                    }
                }
            }
        }
        debugLog.append("  [INFO] AES keys to try on the stored entries: ").append(keys.size()).append("\n");

        RecoveredEntries enumerated = new RecoveredEntries();
        for (boolean authenticatedPass : new boolean[] {true, false}) {
            for (Map.Entry<String, Object> entry : unrecovered(storedData, enumerated).entrySet()) {
                String name = logicalName(entry.getKey());
                if (!(entry.getValue() instanceof String)) continue;
                byte[] stored;
                try {
                    stored = Base64.decode((String) entry.getValue(), 0);
                } catch (RuntimeException e) {
                    if (authenticatedPass) debugLog.append("  [FAIL] ").append(name).append(": stored value is not base64\n");
                    continue;
                }
                if (authenticatedPass) {
                    String clear = Plaintext.readable(stored);
                    if (clear != null && (clear.startsWith("{") || clear.startsWith("["))) {
                        Map<String, String> one = new HashMap<>();
                        one.put(name, clear);
                        enumerated.merge("KEYSTORE_ENUM stored without encryption", one, debugLog);
                        continue;
                    }
                }
                for (int i = 0; i < keys.size() && !enumerated.contains(name); i++) {
                    StringBuilder errors = new StringBuilder();
                    RawKeyDecryptor.Result result = authenticatedPass
                            ? RawKeyDecryptor.authenticated(keys.get(i), stored, errors)
                            : RawKeyDecryptor.unauthenticated(keys.get(i), stored, errors);
                    if (result == null) {
                        debugLog.append("  [FAIL] ").append(name).append(" <- ").append(labels.get(i))
                                .append(": {").append(errors).append("}\n");
                        continue;
                    }
                    Map<String, String> one = new HashMap<>();
                    one.put(name, result.text);
                    enumerated.merge("KEYSTORE_ENUM " + labels.get(i) + " storage=" + result.mode
                            + (result.authenticated ? "" : " (NOT AUTHENTICATED, accepted because it reads as text)"),
                            one, debugLog);
                }
            }
        }

        if (enumerated.isEmpty()) {
            debugLog.append("  [INFO] No Keystore key could decrypt any stored entry\n");
        }
        return enumerated.values();
    }

    private void appendRsaSelfTest(String alias, PrivateKey privateKey, Certificate certificate, StringBuilder debugLog) {
        if (certificate == null) {
            debugLog.append("  [SELFTEST] alias=").append(alias).append(": no certificate, public key unavailable\n");
            return;
        }
        Object[][] modes = {
            {"OAEP(SHA-256,MGF1-SHA-1)", "RSA/ECB/OAEPPadding",
                new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT)},
            {"OAEP(SHA-256,MGF1-SHA-256)", "RSA/ECB/OAEPPadding",
                new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT)},
            {"PKCS1", "RSA/ECB/PKCS1Padding", null},
        };
        boolean anyWorks = false;
        for (Object[] mode : modes) {
            String name = (String) mode[0];
            String transformation = (String) mode[1];
            AlgorithmParameterSpec spec = (AlgorithmParameterSpec) mode[2];
            for (boolean pluginWrap : new boolean[] {true, false}) {
                String label = "  [SELFTEST] alias=" + alias + " mode=" + name
                        + " wrap=" + (pluginWrap ? "plugin" : "software") + ": ";
                byte[] probe = new byte[16];
                new SecureRandom().nextBytes(probe);
                byte[] wrapped;
                try {
                    Cipher wrap;
                    PublicKey publicKey;
                    if (pluginWrap) {
                        wrap = Cipher.getInstance(transformation, "AndroidKeyStoreBCWorkaround");
                        publicKey = certificate.getPublicKey();
                    } else {
                        wrap = Cipher.getInstance(transformation);
                        publicKey = KeyFactory.getInstance("RSA").generatePublic(
                                new X509EncodedKeySpec(certificate.getPublicKey().getEncoded()));
                    }
                    if (spec == null) {
                        wrap.init(Cipher.ENCRYPT_MODE, publicKey);
                    } else {
                        wrap.init(Cipher.ENCRYPT_MODE, publicKey, spec);
                    }
                    wrapped = wrap.doFinal(probe);
                } catch (Exception e) {
                    debugLog.append(label).append("could not wrap: ").append(Causes.describe(e)).append("\n");
                    continue;
                }
                try {
                    Cipher unwrap = Cipher.getInstance(transformation, "AndroidKeyStoreBCWorkaround");
                    if (spec == null) {
                        unwrap.init(Cipher.DECRYPT_MODE, privateKey);
                    } else {
                        unwrap.init(Cipher.DECRYPT_MODE, privateKey, spec);
                    }
                    byte[] back = unwrap.doFinal(wrapped);
                    if (Arrays.equals(probe, back)) {
                        anyWorks = true;
                        debugLog.append(label).append("ROUND TRIP OK\n");
                    } else {
                        debugLog.append(label).append("round trip returned different bytes\n");
                    }
                } catch (Exception e) {
                    debugLog.append(label).append("could not unwrap: ").append(Causes.describe(e)).append("\n");
                }
            }
        }
        debugLog.append("  [SELFTEST] alias=").append(alias).append(anyWorks
                ? ": the key works on this device. A blob it cannot unwrap was made for another key or other parameters.\n"
                : ": the key cannot unwrap even its own fresh output. The key or the keystore is not usable on this device.\n");
    }

    /**
     * Dumps every Android Keystore alias with its algorithm and (where reachable
     * via KeyInfo) its configured paddings/digests/block-modes. This is the
     * single most useful diagnostic when OAEP unwrap keeps failing: if the
     * OAEP-named alias was created with MGF1-SHA-1 only but the wrap was done
     * with MGF1-SHA-256 (or vice versa), the KeyInfo fields make that visible.
     */
    private void appendKeystoreInventory(StringBuilder debugLog) {
        debugLog.append("[INVENTORY] Android Keystore aliases:\n");
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            Enumeration<String> aliases = ks.aliases();
            int count = 0;
            while (aliases.hasMoreElements()) {
                count++;
                String alias = aliases.nextElement();
                debugLog.append("  - ").append(alias).append("\n");
                try {
                    Key k = ks.getKey(alias, null);
                    if (k == null) {
                        debugLog.append("      (no Key returned; certificate-only entry?)\n");
                        continue;
                    }
                    debugLog.append("      algorithm=").append(k.getAlgorithm())
                             .append(" format=").append(k.getFormat()).append("\n");
                    // RSA (asymmetric) goes through KeyFactory; AES/HMAC (symmetric) go
                    // through SecretKeyFactory. Using KeyFactory on an AES alias throws
                    // NoSuchAlgorithmException, which previously blanked the inventory.
                    try {
                        android.security.keystore.KeyInfo info;
                        if (k instanceof PrivateKey) {
                            java.security.KeyFactory kf = java.security.KeyFactory.getInstance(
                                    k.getAlgorithm(), "AndroidKeyStore");
                            info = kf.getKeySpec(k, android.security.keystore.KeyInfo.class);
                        } else if (k instanceof SecretKey) {
                            javax.crypto.SecretKeyFactory skf = javax.crypto.SecretKeyFactory.getInstance(
                                    k.getAlgorithm(), "AndroidKeyStore");
                            info = (android.security.keystore.KeyInfo) skf.getKeySpec(
                                    (SecretKey) k, android.security.keystore.KeyInfo.class);
                        } else {
                            debugLog.append("      [KeyInfo skipped: unknown key type ")
                                     .append(k.getClass().getSimpleName()).append("]\n");
                            continue;
                        }
                        debugLog.append("      keySize=").append(info.getKeySize())
                                 .append(" purposes=0x").append(Integer.toHexString(info.getPurposes()))
                                 .append(" blockModes=").append(Arrays.toString(info.getBlockModes()))
                                 .append(" paddings=").append(Arrays.toString(info.getEncryptionPaddings()))
                                 .append(" digests=").append(Arrays.toString(info.getDigests()))
                                 .append(" insideSecureHw=").append(info.isInsideSecureHardware())
                                 .append("\n");
                        DeviceInventory.appendKeyDetails(ks.getCertificate(alias), info, debugLog);
                    } catch (Exception keyInfoErr) {
                        debugLog.append("      [KeyInfo unavailable: ")
                                 .append(keyInfoErr.getClass().getSimpleName())
                                 .append(" — ").append(keyInfoErr.getMessage()).append("]\n");
                    }
                } catch (Exception keyErr) {
                    debugLog.append("      [Key load failed: ")
                             .append(keyErr.getClass().getSimpleName())
                             .append(" — ").append(keyErr.getMessage()).append("]\n");
                }
            }
            if (count == 0) debugLog.append("  (none)\n");
        } catch (Exception e) {
            debugLog.append("  [ERROR] Keystore enumeration failed: ")
                     .append(e.getClass().getSimpleName())
                     .append(" — ").append(e.getMessage()).append("\n");
        }
        debugLog.append("\n");
    }

    /**
     * Dumps the FlutterSecureStorageConfiguration prefs file. That file records
     * which key- and storage-cipher the last-run FSS version committed to —
     * useful for telling "migration completed" apart from "migration never ran"
     * when _BACKUP blobs are absent.
     */
    private void appendConfigPrefsInventory(StringBuilder debugLog) {
        debugLog.append("[INVENTORY] Config prefs (").append(SHARED_PREFERENCES_CONFIG_NAME).append("):\n");
        try {
            SharedPreferences cfg = context.getSharedPreferences(
                    SHARED_PREFERENCES_CONFIG_NAME, Context.MODE_PRIVATE);
            Map<String, ?> all = cfg.getAll();
            if (all.isEmpty()) {
                debugLog.append("  (empty — FSS has never persisted a cipher choice here)\n");
            } else {
                for (Map.Entry<String, ?> e : all.entrySet()) {
                    debugLog.append("  ").append(e.getKey())
                             .append(" = ").append(String.valueOf(e.getValue())).append("\n");
                }
            }
        } catch (Exception e) {
            debugLog.append("  [ERROR] ").append(e.getClass().getSimpleName())
                     .append(" — ").append(e.getMessage()).append("\n");
        }
        debugLog.append("\n");
    }

    /**
     * Dumps every raw key name + value length across the three SharedPreferences
     * files FSS touches: data ({@link FlutterSecureStorageConfig#getSharedPreferencesName()}),
     * key storage ("FlutterSecureKeyStorage"), and ESP-backing prefs (data file,
     * but filtered to Tink's keyset entries). Distinguishes (a) entries matching
     * the data prefix — real FSS entries and their _BACKUP siblings, (b) entries
     * ending in _BACKUP — surviving rollback copies, (c) Tink keyset entries from
     * EncryptedSharedPreferences, and (d) anything else (orphaned migration state).
     * The gap between "total raw keys" and "data keys" in prior rescue logs
     * (22 vs 10 for this user) was the unknown this dump resolves.
     */
    private void appendFullStorageEnumeration(StringBuilder debugLog) {
        debugLog.append("[INVENTORY] Full raw storage enumeration:\n");
        String dataPrefsName = config.getSharedPreferencesName();
        String keyPrefix = config.getSharedPreferencesKeyPrefix();

        // 1. Data prefs (FlutterSecureStorage by default) — contains FSS data entries,
        //    _BACKUP siblings, Tink keyset entries (if ESP was ever initialized),
        //    and any stray migration state.
        debugLog.append("  ── prefs file: ").append(dataPrefsName).append(" ──\n");
        try {
            SharedPreferences dataPrefs = context.getSharedPreferences(
                    dataPrefsName, Context.MODE_PRIVATE);
            Map<String, ?> all = dataPrefs.getAll();
            debugLog.append("    (").append(all.size()).append(" total entries)\n");
            int prefixed = 0, backup = 0, tink = 0, other = 0;
            for (Map.Entry<String, ?> e : all.entrySet()) {
                String k = e.getKey();
                int vlen = (e.getValue() instanceof String) ? ((String) e.getValue()).length() : -1;
                String tag;
                if (k.endsWith("_BACKUP")) { tag = "BACKUP"; backup++; }
                else if (k.contains("androidx_security_crypto")) { tag = "TINK"; tink++; }
                else if (k.contains(keyPrefix)) { tag = "DATA"; prefixed++; }
                else { tag = "OTHER"; other++; }
                debugLog.append("    [").append(tag).append("] ").append(k)
                         .append(" (b64len=").append(vlen).append(")\n");
            }
            debugLog.append("    counts: DATA=").append(prefixed)
                     .append(" BACKUP=").append(backup)
                     .append(" TINK=").append(tink)
                     .append(" OTHER=").append(other).append("\n");
        } catch (Exception e) {
            debugLog.append("    [ERROR] ").append(e.getClass().getSimpleName())
                     .append(": ").append(e.getMessage()).append("\n");
        }

        // 2. Key storage (FlutterSecureKeyStorage) — wrapped AES keys + _BACKUP
        //    siblings (if any survived rollback).
        debugLog.append("  ── prefs file: FlutterSecureKeyStorage ──\n");
        try {
            SharedPreferences keyStorage = context.getSharedPreferences(
                    "FlutterSecureKeyStorage", Context.MODE_PRIVATE);
            Map<String, ?> all = keyStorage.getAll();
            debugLog.append("    (").append(all.size()).append(" total entries)\n");
            for (Map.Entry<String, ?> e : all.entrySet()) {
                String k = e.getKey();
                int vlen = (e.getValue() instanceof String) ? ((String) e.getValue()).length() : -1;
                String tag = k.endsWith("_BACKUP") ? "BACKUP" : "BLOB";
                debugLog.append("    [").append(tag).append("] ").append(k)
                         .append(" (b64len=").append(vlen).append(")\n");
            }
        } catch (Exception e) {
            debugLog.append("    [ERROR] ").append(e.getClass().getSimpleName())
                     .append(": ").append(e.getMessage()).append("\n");
        }
        debugLog.append("\n");
    }

    /**
     * Explicit scan for {@code *_BACKUP} and {@code *_MIGRATED} markers across all
     * three storage files. The full-enumeration dump above shows everything; this
     * helper calls out only the migration-state entries so a human reviewing the
     * log can answer "did rollback preserve any backups?" without counting entries.
     */
    private void appendBackupAndMigratedScan(StringBuilder debugLog) {
        debugLog.append("[SCAN] _BACKUP and _MIGRATED markers:\n");
        String[][] sources = {
            {"data", config.getSharedPreferencesName()},
            {"keyStorage", "FlutterSecureKeyStorage"},
            {"config", SHARED_PREFERENCES_CONFIG_NAME},
        };
        boolean anyBackup = false, anyMigrated = false;
        for (String[] src : sources) {
            String label = src[0];
            String prefsName = src[1];
            try {
                SharedPreferences sp = context.getSharedPreferences(prefsName, Context.MODE_PRIVATE);
                for (Map.Entry<String, ?> e : sp.getAll().entrySet()) {
                    String k = e.getKey();
                    if (k.endsWith("_BACKUP")) {
                        debugLog.append("  [BACKUP] ").append(label).append("::").append(k).append("\n");
                        anyBackup = true;
                    } else if (k.endsWith("_MIGRATED") || k.contains("_MIGRATED_")) {
                        debugLog.append("  [MIGRATED] ").append(label).append("::").append(k)
                                 .append(" = ").append(String.valueOf(e.getValue())).append("\n");
                        anyMigrated = true;
                    }
                }
            } catch (Exception ex) {
                debugLog.append("  [ERROR] ").append(label).append(": ")
                         .append(ex.getClass().getSimpleName()).append("\n");
            }
        }
        if (!anyBackup) debugLog.append("  (no _BACKUP entries found — rollback either ran fix 6530befd or never created them)\n");
        if (!anyMigrated) debugLog.append("  (no _MIGRATED markers found)\n");
        debugLog.append("\n");
    }

    /**
     * For each wrapped-key blob in FlutterSecureKeyStorage: decoded length, Shannon
     * entropy (bits/byte), first-16-byte hex, last-16-byte hex. A well-formed
     * 2048-bit RSA wrap output is exactly 256 bytes with entropy ~8.0 bits/byte
     * and no structure at either end — anything else is corruption or a format
     * we haven't seen. This is the diagnostic that separates "key is orphaned
     * against a deleted RSA alias" from "blob is truncated/garbage."
     */
    private void appendBlobSanity(StringBuilder debugLog) {
        debugLog.append("[SANITY] Wrapped-key blob sanity:\n");
        try {
            SharedPreferences keyStorage = context.getSharedPreferences(
                    "FlutterSecureKeyStorage", Context.MODE_PRIVATE);
            for (Map.Entry<String, ?> e : keyStorage.getAll().entrySet()) {
                String k = e.getKey();
                Object v = e.getValue();
                if (!(v instanceof String)) continue;
                String b64 = (String) v;
                debugLog.append("  ── ").append(k).append("\n");
                try {
                    byte[] bytes = Base64.decode(b64, 0);
                    double entropy = shannonEntropy(bytes);
                    debugLog.append("    decodedLen=").append(bytes.length)
                             .append(" entropy=").append(String.format("%.3f", entropy))
                             .append(" bits/byte (expected ~8.0 for RSA output)\n");
                    debugLog.append("    first16=").append(hex(bytes, 0, Math.min(16, bytes.length))).append("\n");
                    if (bytes.length > 16) {
                        int tailStart = Math.max(0, bytes.length - 16);
                        debugLog.append("    last16=").append(hex(bytes, tailStart, bytes.length)).append("\n");
                    }
                    // Diagnostic hint on blob name convention.
                    if (k.startsWith("AES")) {
                        debugLog.append("    [HINT] 'AES' prefix => written by StorageCipherImplementationGCM\n");
                    } else {
                        debugLog.append("    [HINT] no 'AES' prefix => written by StorageCipherImplementationAES18 (CBC variant)\n");
                    }
                } catch (Exception decodeErr) {
                    debugLog.append("    [ERROR] decode failed: ").append(decodeErr.getMessage()).append("\n");
                }
            }
        } catch (Exception e) {
            debugLog.append("  [ERROR] ").append(e.getClass().getSimpleName()).append("\n");
        }
        debugLog.append("\n");
    }

    /**
     * Direct probe of Tink EncryptedSharedPreferences state. Reads the two Tink
     * keyset preferences ("__androidx_security_crypto_encrypted_prefs_key_keyset__"
     * and "__androidx_security_crypto_encrypted_prefs_value_keyset__") from the
     * data prefs file and logs their sizes and shape, then attempts to initialize
     * ESP and surfaces Tink's exact exception class and message — the generic
     * "Could not decrypt key. decryption failed" wrapper hides the real cause,
     * which is usually "master key alias is present but is not the one that
     * wrapped this keyset" (happens when Keystore was reset or after certain
     * device-backup restores).
     */
    private void appendTinkKeysetProbe(StringBuilder debugLog) {
        debugLog.append("[PROBE] Tink/EncryptedSharedPreferences:\n");
        String dataPrefsName = config.getSharedPreferencesName();
        String[] keysetNames = {
            "__androidx_security_crypto_encrypted_prefs_key_keyset__",
            "__androidx_security_crypto_encrypted_prefs_value_keyset__",
        };
        try {
            SharedPreferences dataPrefs = context.getSharedPreferences(
                    dataPrefsName, Context.MODE_PRIVATE);
            boolean any = false;
            for (String name : keysetNames) {
                String raw = dataPrefs.getString(name, null);
                if (raw == null) {
                    debugLog.append("  ").append(name).append(" → absent\n");
                } else {
                    any = true;
                    debugLog.append("  ").append(name)
                             .append(" → present (b64len=").append(raw.length()).append(")\n");
                    try {
                        byte[] bytes = Base64.decode(raw, 0);
                        debugLog.append("    decodedLen=").append(bytes.length)
                                 .append(" first16=").append(hex(bytes, 0, Math.min(16, bytes.length))).append("\n");
                    } catch (Exception ignored) { /* raw may be non-base64 text */ }
                }
            }
            if (!any) {
                debugLog.append("  (no Tink keyset entries — ESP was never initialized on this device)\n");
            }
        } catch (Exception e) {
            debugLog.append("  [ERROR] reading keysets: ").append(e.getClass().getSimpleName()).append("\n");
        }

        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            debugLog.append("  master key alias ").append(MasterKey.DEFAULT_MASTER_KEY_ALIAS).append(" → ")
                     .append(ks.containsAlias(MasterKey.DEFAULT_MASTER_KEY_ALIAS) ? "present" : "absent").append("\n");
        } catch (Exception e) {
            debugLog.append("  [ERROR] checking master key alias: ").append(e.getClass().getSimpleName()).append("\n");
        }
        debugLog.append("\n");
    }

    /**
     * Shannon entropy of a byte array (bits/byte). Max is 8.0 (uniform random).
     * Used to distinguish well-formed RSA output (entropy ~8.0) from truncated
     * or structurally-corrupted blobs (entropy noticeably lower).
     */
    private static double shannonEntropy(byte[] data) {
        if (data == null || data.length == 0) return 0.0;
        int[] counts = new int[256];
        for (byte b : data) counts[b & 0xff]++;
        double entropy = 0.0;
        double n = data.length;
        for (int c : counts) {
            if (c == 0) continue;
            double p = c / n;
            entropy -= p * (Math.log(p) / Math.log(2));
        }
        return entropy;
    }

    /**
     * Hex dump a byte range. No separators — compact for log grepping.
     */
    private static String hex(byte[] data, int from, int to) {
        StringBuilder sb = new StringBuilder((to - from) * 2);
        for (int i = from; i < to; i++) {
            sb.append(String.format("%02x", data[i] & 0xff));
        }
        return sb.toString();
    }

    /**
     * Exports all encrypted data AS-IS without decryption.
     * Used as last resort when systematic recovery fails.
     *
     * WARNING: This data is STILL ENCRYPTED and cannot be used without the original encryption keys.
     *
     * @return Map containing all encrypted data, config, and metadata
     */
    public Map<String, Object> exportRawEncryptedBackup() {
        Log.i(TAG, "=".repeat(60));
        Log.i(TAG, ">>> RAW ENCRYPTED BACKUP EXPORT <<<");
        Log.i(TAG, "WARNING: Data exported is STILL ENCRYPTED!");
        Log.i(TAG, "=".repeat(60));

        Map<String, Object> backup = new HashMap<>();

        // Export data from all possible storage locations
        try {
            // 1. Custom cipher storage (FlutterSecureKeyStorage)
            SharedPreferences dataPrefs = context.getSharedPreferences(
                config.getSharedPreferencesName(),
                Context.MODE_PRIVATE
            );
            backup.put("customCipherData", new HashMap<>(dataPrefs.getAll()));
            Log.i(TAG, "Exported " + dataPrefs.getAll().size() + " keys from custom cipher storage");

            // 2. Config storage (algorithm markers)
            SharedPreferences configPrefs = context.getSharedPreferences(
                SHARED_PREFERENCES_CONFIG_NAME,
                Context.MODE_PRIVATE
            );
            backup.put("configData", new HashMap<>(configPrefs.getAll()));
            Log.i(TAG, "Exported config data (algorithm markers)");

            backup.put("espData", new HashMap<>());

            // 4. Metadata
            backup.put("exportTimestamp", System.currentTimeMillis());
            backup.put("appPackage", context.getPackageName());
            backup.put("warning", "DATA IS ENCRYPTED - Cannot be decrypted without original keys!");
            backup.put("note", "This is a last-resort backup for forensic analysis or future recovery attempts");

            Log.i(TAG, "=".repeat(60));
            Log.i(TAG, ">>> BACKUP EXPORT COMPLETE <<<");
            Log.i(TAG, "=".repeat(60));

            return backup;

        } catch (Exception e) {
            Log.e(TAG, "Failed to export raw backup", e);
            throw new RuntimeException("Raw backup export failed", e);
        }
    }

    // ============================================================================
    // MIGRATION WITH BACKUP METHODS
    // ============================================================================

        private void migrateNonBiometricWithBackup(SharedPreferences configSource, SharedPreferences dataSource,
                                                   SecurePreferencesCallback<Void> callback) {
            Log.i(TAG, "Starting non-biometric migration WITH BACKUP (rename operation)...");

            try {
                SharedPreferences keyStorage = context.getSharedPreferences(
                    "FlutterSecureKeyStorage", Context.MODE_PRIVATE);

                // Step 1: Create backup - copies data + wrapped keys to _BACKUP, keeps originals.
                // createBackup() is idempotent: skips internally if status is already "complete".
                // On retry after crash, backup is already complete so this is a no-op.
                Log.d(TAG, "Step 1/7: Creating backup (copy originals to _BACKUP, keep originals)...");
                if (storageCipherFactory.changedKeyAlgorithm()) {
                    MigrationBackup.createBackup(
                        dataSource,
                        keyStorage,
                        configSource,
                        config,
                        config.getSharedPreferencesKeyPrefix()
                    );
                    Log.i(TAG, "Backup step complete - originals preserved alongside _BACKUP copies");
                } else {
                    Log.i(TAG, "No algorithm change detected, skipping backup");
                }

                // Step 2: Restore wrapped keys from _BACKUP, then initialize old cipher.
                // On first run: originals still exist, restore is a no-op (same value).
                // On retry after crash at step 3.5 or earlier: originals were deleted, restore brings them back.
                // IMPORTANT: If _MIGRATED markers exist, step 5 already ran (at least partially) in a prior
                // crashed run. The new OAEP-wrapped AES key is already in keyStorage. We still need to
                // temporarily restore the old _BACKUP key so getSavedStorageCipher can initialize (it reads
                // from keyStorage using the old RSA key). After savedCipher is initialized, we put the new
                // key back so step 5's preserved data remains readable with the new cipher.
                Log.d(TAG, "Step 2/7: Restoring wrapped keys from _BACKUP and initializing saved cipher...");
                boolean alreadyPartiallyMigrated = MigrationBackup.hasMigratedMarkers(
                        configSource, config.getSharedPreferencesKeyPrefix());
                // If step 5 ran previously, save the current (new) keyStorage entries so we can
                // restore them after initializing savedCipher from the _BACKUP blobs.
                Map<String, String> newKeyStorageEntries = new HashMap<>();
                if (alreadyPartiallyMigrated) {
                    for (Map.Entry<String, ?> entry : keyStorage.getAll().entrySet()) {
                        String k = entry.getKey();
                        if (!k.endsWith("_BACKUP") && entry.getValue() instanceof String) {
                            newKeyStorageEntries.put(k, (String) entry.getValue());
                        }
                    }
                    Log.d(TAG, "Step 2/7: _MIGRATED markers found — saved " + newKeyStorageEntries.size()
                            + " new key entries; temporarily restoring _BACKUP blobs for savedCipher init");
                }
                // Restore _BACKUP key blobs (so savedCipher can unwrap with old RSA key)
                SharedPreferences.Editor keyRestoreEditor = keyStorage.edit();
                for (Map.Entry<String, ?> entry : keyStorage.getAll().entrySet()) {
                    String k = entry.getKey();
                    if (k.endsWith("_BACKUP") && entry.getValue() instanceof String) {
                        String originalKey = k.substring(0, k.length() - "_BACKUP".length());
                        keyRestoreEditor.putString(originalKey, (String) entry.getValue());
                    }
                }
                keyRestoreEditor.commit();
                StorageCipher savedCipher = storageCipherFactory.getSavedStorageCipher(context, null);
                // After savedCipher init: if step 5 already ran, put the new wrapped key back
                // so subsequent reads (and step 5 for any remaining keys) use the correct cipher.
                if (alreadyPartiallyMigrated && !newKeyStorageEntries.isEmpty()) {
                    SharedPreferences.Editor keyRevertEditor = keyStorage.edit();
                    for (Map.Entry<String, String> entry : newKeyStorageEntries.entrySet()) {
                        keyRevertEditor.putString(entry.getKey(), entry.getValue());
                    }
                    keyRevertEditor.commit();
                    Log.d(TAG, "Step 2/7: New wrapped key restored to keyStorage after savedCipher init");
                }

                // Step 3: Decrypt all data FROM _BACKUP keys (in memory only)
                // _BACKUP keys always contain the original old ciphertext, regardless of how many
                // times migration has been retried. Even if step 5 already re-encrypted the
                // Step 2 restored the wrapped AES key blob to its original name so savedCipher
                // is initialized correctly. Data is read from _BACKUP keys (not originals) because
                // originals may already be re-encrypted with the new cipher from a prior partial run.
                Log.d(TAG, "Step 3/7: Decrypting all data from _BACKUP keys...");
                Map<String, String> decryptedCache = decryptAllWithSavedCipherFromBackup(dataSource, null, savedCipher);
                Log.d(TAG, "Successfully decrypted " + decryptedCache.size() + " items from _BACKUP keys");

                // Step 3.5: Delete originals from dataSource and keyStorage.
                // Keys already marked _MIGRATED in configSource are preserved — they were
                // successfully re-encrypted on a prior (crashed) run and must not be deleted,
                // as step 5 will skip them (they're already in dataSource with new cipher).
                Log.d(TAG, "Step 3.5/7: Deleting original encrypted entries (preserving already-migrated)...");
                MigrationBackup.deleteOriginalData(dataSource, keyStorage, configSource, config.getSharedPreferencesKeyPrefix());

                if (decryptedCache.isEmpty()) {
                    Log.i(TAG, "No data found to migrate");
                } else {
                    Log.i(TAG, "Found " + decryptedCache.size() + " items to migrate");
                }

                // Step 4: Create new cipher (NEW algorithm)
                Log.d(TAG, "Step 4/7: Initializing current cipher with new algorithm...");
                StorageCipher currentCipher = storageCipherFactory.getCurrentStorageCipher(context, null);

                if (decryptedCache.isEmpty()) {
                    Log.i(TAG, "Step 5/7: No data to encrypt, skipping...");
                } else {
                    // Step 5: Encrypt all data with NEW cipher, tracking per-key progress.
                    // On retry after a crash mid-step-5, keys already marked _MIGRATED are skipped.
                    Log.d(TAG, "Step 5/7: Encrypting all data with current cipher (per-key tracking)...");
                    encryptAllWithCurrentCipherTracked(decryptedCache, dataSource, configSource, currentCipher,
                                                       config.getSharedPreferencesKeyPrefix());
                }

                // Step 6: Migrate ESP data if present (after algorithm migration complete)
                Log.d(TAG, "Step 6/7: Checking for ESP data to migrate...");

                // Check if ESP migration is needed
                Boolean isESPMigrated = getEncryptedPrefsMigrated(configSource);
                if (!isESPMigrated) {
                    try {
                        SharedPreferences encryptedPreferences = initializeEncryptedSharedPreferencesManager(context);
                        if (hasDataInEncryptedSharedPreferences(encryptedPreferences)) {
                            Log.i(TAG, "Found ESP data - migrating to custom cipher storage...");
                            migrateFromEncryptedSharedPreferences(encryptedPreferences, dataSource, currentCipher);
                            setEncryptedPrefsMigrated(configSource);
                            Log.i(TAG, "ESP migration completed successfully");
                        } else {
                            Log.d(TAG, "No ESP data found");
                        }
                    } catch (Exception espError) {
                        Log.w(TAG, "ESP migration failed or ESP not available: " + espError.getMessage());
                    }
                }

                // Step 7: Cleanup
                Log.d(TAG, "Step 7/7: Cleaning up - deleting _BACKUP, _MIGRATED markers, updating markers, deleting old keys...");

                // Delete all _BACKUP entries and _MIGRATED markers
                MigrationBackup.deleteBackup(dataSource, keyStorage, configSource, config,
                                            config.getSharedPreferencesKeyPrefix());
                MigrationBackup.deleteMigratedMarkers(configSource, config.getSharedPreferencesKeyPrefix());
    
                // Update algorithm markers to NEW algorithms
                updateAlgorithmMarkers(configSource);
    
                // Delete OLD RSA keys from Android KeyStore
                if (storageCipherFactory.changedKeyAlgorithm()) {
                    try {
                        KeyCipher savedKeyCipher = storageCipherFactory.getSavedKeyCipher(context);
                        savedKeyCipher.deleteKey();
                        savedCipher.deleteKey(context);
                        Log.d(TAG, "Old RSA keys deleted from KeyStore");
                    } catch (Exception deleteError) {
                        Log.w(TAG, "Failed to delete old key from KeyStore (may not exist)", deleteError);
                    }
                }
    
                // Update storageCipher to current
                storageCipher = currentCipher;

                Log.i(TAG, "Non-biometric migration WITH BACKUP completed successfully!");
                Log.i(TAG, "Migrated " + decryptedCache.size() + " data items with new algorithm.");

                callback.onSuccess(null);

            } catch (Exception e) {
                Log.e(TAG, "Non-biometric migration with backup failed", e);
                callback.onError(new Exception("Non-biometric migration with backup failed", e));
            }
        }
        private Map<String, String> decryptAllWithSavedCipherFromBackup(SharedPreferences dataSource,
                                                                         SharedPreferences espSource,
                                                                         StorageCipher savedStorageCipher) throws Exception {
            Map<String, String> decryptedCache = new HashMap<>();
            int encryptedCount = 0;
            int espCount = 0;

            // Decrypt ESP _BACKUP keys if ESP source provided
            if (espSource != null) {
                try {
                    for (Map.Entry<String, ?> entry : espSource.getAll().entrySet()) {
                        String key = entry.getKey();
                        Object value = entry.getValue();

                        // Only process _BACKUP keys
                        if (value instanceof String && key.contains(config.getSharedPreferencesKeyPrefix())
                            && key.endsWith("_BACKUP")) {
                            String stringValue = (String) value;
                            String originalKey = key.substring(0, key.length() - "_BACKUP".length());

                            // ESP data is already decrypted by ESP (Tink library)
                            // No need to decrypt again - just use the value directly
                            decryptedCache.put(originalKey, stringValue);
                            espCount++;
                        }
                    }
                } catch (Exception e) {
                    Log.w(TAG, "Failed to read ESP _BACKUP keys: " + e.getMessage());
                    // Continue with regular backup keys
                }
            }

            // Decrypt regular _BACKUP keys from dataSource
            for (Map.Entry<String, ?> entry : dataSource.getAll().entrySet()) {
                String key = entry.getKey();
                Object value = entry.getValue();

                // Only process _BACKUP keys
                if (value instanceof String && key.contains(config.getSharedPreferencesKeyPrefix())
                    && key.endsWith("_BACKUP")) {
                    String stringValue = (String) value;
                    String originalKey = key.substring(0, key.length() - "_BACKUP".length());

                    try {
                        // Decode Base64 and decrypt with saved cipher
                        byte[] encryptedData = Base64.decode(stringValue, 0);
                        byte[] decryptedData = savedStorageCipher.decrypt(encryptedData);
                        String plainValue = new String(decryptedData, charset);

                        decryptedCache.put(originalKey, plainValue);
                        encryptedCount++;
                    } catch (Exception decryptError) {
                        Log.e(TAG, "Failed to decrypt _BACKUP key (skipping): " + key, decryptError);
                    }
                }
            }

            Log.d(TAG, "Successfully processed " + (encryptedCount + espCount) + " items from _BACKUP keys (" +
                  encryptedCount + " encrypted, " + espCount + " ESP)");
            return decryptedCache;
        }
        private void migrateFromBiometricToNonBiometricWithBackup(SharedPreferences configSource, SharedPreferences dataSource,
                                                                   SecurePreferencesCallback<Void> callback) {
            try {
                SharedPreferences keyStorage = context.getSharedPreferences(
                    "FlutterSecureKeyStorage", Context.MODE_PRIVATE);
    
                // Step 0: Create backup BEFORE any destructive operations
                String backupStatus = MigrationBackup.getBackupStatus(configSource, config);
                if (!MigrationBackup.STATUS_COMPLETE.equals(backupStatus)) {
                    Log.i(TAG, "Creating backup before biometric→non-biometric migration...");
                    MigrationBackup.createBackup(
                        dataSource,
                        keyStorage,
                        configSource,
                        config,
                        config.getSharedPreferencesKeyPrefix()
                    );
                    Log.i(TAG, "Backup created successfully");
                }
    
                // Step 1: Get OLD biometric cipher (requires authentication)
                Log.d(TAG, "Step 1/7: Getting saved biometric cipher...");
                KeyCipher savedKeyCipher = storageCipherFactory.getSavedKeyCipher(context);
                Cipher oldKeyCipher = savedKeyCipher.getCipher(context);
    
                if (oldKeyCipher == null) {
                    throw new Exception("Failed to get saved biometric cipher");
                }
    
                Log.i(TAG, "Authenticating with OLD biometric cipher to decrypt data...");
    
                // Authenticate with OLD cipher
                authenticateUser(oldKeyCipher, new SecurePreferencesCallback<>() {
                    @Override
                    public void onSuccess(BiometricPrompt.AuthenticationResult unused) {
                        try {
                            // Step 2: Decrypt with OLD biometric cipher FROM BACKUP
                            Log.d(TAG, "Step 2/7: Decrypting all data from _BACKUP with saved biometric cipher...");
                            StorageCipher savedCipher = storageCipherFactory.getSavedStorageCipher(context, oldKeyCipher);
                            Map<String, String> decryptedCache = decryptAllWithSavedCipherFromBackup(dataSource, null, savedCipher);
    
                            // Step 3: Get NEW non-biometric cipher (no auth)
                            Log.d(TAG, "Step 3/7: Initializing current non-biometric cipher...");
                            StorageCipher currentCipher = storageCipherFactory.getCurrentStorageCipher(context, null);
    
                            // Step 4: Encrypt all data with NEW cipher
                            Log.d(TAG, "Step 4/7: Encrypting all data with current cipher...");
                            encryptAllWithCurrentCipher(decryptedCache, dataSource, currentCipher);
    
                            // Step 5: Delete backup - data successfully re-encrypted
                            Log.d(TAG, "Step 5/7: Deleting backup after successful re-encryption...");
                            MigrationBackup.deleteBackup(dataSource, keyStorage, configSource, config,
                                                        config.getSharedPreferencesKeyPrefix());
    
                            // Step 6: Update algorithm markers AFTER successful re-encryption
                            Log.d(TAG, "Step 6/7: Updating algorithm markers to current...");
                            updateAlgorithmMarkers(configSource);
    
                            // Step 7: Delete OLD biometric AES key from Android KeyStore
                            Log.d(TAG, "Step 7/7: Deleting old biometric AES key from Android KeyStore...");
                            if (storageCipherFactory.changedKeyAlgorithm()) {
                                try {
                                    KeyCipher oldKeyCipher = storageCipherFactory.getSavedKeyCipher(context);
                                    oldKeyCipher.deleteKey();
                                    savedCipher.deleteKey(context);
                                    Log.d(TAG, "Old key deleted from KeyStore");
                                } catch (Exception deleteError) {
                                    Log.w(TAG, "Failed to delete old key from KeyStore (may not exist)", deleteError);
                                }
                            }
    
                            storageCipher = currentCipher;
    
                            Log.i(TAG, "Biometric→Non-biometric migration WITH BACKUP completed! Data no longer requires biometric authentication.");
                            callback.onSuccess(null);
                        } catch (Exception e) {
                            Log.e(TAG, "Failed to complete migration after authentication", e);
                            callback.onError(e);
                        }
                    }
    
                    @Override
                    public void onError(Exception e) {
                        Log.e(TAG, "Biometric authentication failed for migration", e);
                        callback.onError(new Exception("Migration cancelled: Biometric authentication failed", e));
                    }
                });
            } catch (Exception e) {
                Log.e(TAG, "Failed to initialize biometric migration with backup", e);
                callback.onError(e);
            }
        }
        private void migrateFromNonBiometricToBiometricWithBackup(SharedPreferences configSource, SharedPreferences dataSource,
                                                                   SecurePreferencesCallback<Void> callback) {
            try {
                SharedPreferences keyStorage = context.getSharedPreferences(
                    "FlutterSecureKeyStorage", Context.MODE_PRIVATE);
    
                // Step 0: Create backup BEFORE any destructive operations
                String backupStatus = MigrationBackup.getBackupStatus(configSource, config);
                if (!MigrationBackup.STATUS_COMPLETE.equals(backupStatus)) {
                    Log.i(TAG, "Creating backup before non-biometric→biometric migration...");
                    MigrationBackup.createBackup(
                        dataSource,
                        keyStorage,
                        configSource,
                        config,
                        config.getSharedPreferencesKeyPrefix()
                    );
                    Log.i(TAG, "Backup created successfully");
                }
    
                // Step 1: Decrypt with OLD non-biometric cipher FROM BACKUP (no auth)
                Log.d(TAG, "Step 1/7: Decrypting all data from _BACKUP with saved non-biometric cipher...");
                StorageCipher savedCipher = storageCipherFactory.getSavedStorageCipher(context, null);
                Map<String, String> decryptedCache = decryptAllWithSavedCipherFromBackup(dataSource, null, savedCipher);
    
                // Step 2: Get NEW biometric cipher (requires authentication)
                Log.d(TAG, "Step 2/7: Getting current biometric cipher...");
                KeyCipher currentKeyCipher = storageCipherFactory.getCurrentKeyCipher(context);
                Cipher newCipher = currentKeyCipher.getCipher(context);
    
                if (newCipher == null) {
                    throw new Exception("Failed to get current biometric cipher");
                }
    
                Log.i(TAG, "Authenticating with NEW biometric cipher to encrypt data...");
    
                // Authenticate with NEW cipher
                final Map<String, String> cachedData = decryptedCache; // Make final for lambda
                authenticateUser(newCipher, new SecurePreferencesCallback<>() {
                    @Override
                    public void onSuccess(BiometricPrompt.AuthenticationResult unused) {
                        try {
                            // Step 3: Initialize current biometric cipher
                            Log.d(TAG, "Step 3/7: Initializing current biometric cipher...");
                            StorageCipher currentCipher = storageCipherFactory.getCurrentStorageCipher(context, newCipher);
    
                            // Step 4: Encrypt all data with NEW biometric cipher
                            Log.d(TAG, "Step 4/7: Encrypting all data with current biometric cipher...");
                            encryptAllWithCurrentCipher(cachedData, dataSource, currentCipher);
    
                            // Step 5: Delete backup - data successfully re-encrypted
                            Log.d(TAG, "Step 5/7: Deleting backup after successful re-encryption...");
                            MigrationBackup.deleteBackup(dataSource, keyStorage, configSource, config,
                                                        config.getSharedPreferencesKeyPrefix());
    
                            // Step 6: Update algorithm markers AFTER successful re-encryption
                            Log.d(TAG, "Step 6/7: Updating algorithm markers to current...");
                            updateAlgorithmMarkers(configSource);
    
                            // Step 7: Delete OLD RSA key from Android KeyStore
                            Log.d(TAG, "Step 7/7: Deleting old RSA key from Android KeyStore...");
                            if (storageCipherFactory.changedKeyAlgorithm()) {
                                try {
                                    KeyCipher oldKeyCipher = storageCipherFactory.getSavedKeyCipher(context);
                                    oldKeyCipher.deleteKey();
                                    savedCipher.deleteKey(context);
                                    Log.d(TAG, "Old key deleted from KeyStore");
                                } catch (Exception deleteError) {
                                    Log.w(TAG, "Failed to delete old key from KeyStore (may not exist)", deleteError);
                                }
                            }
    
                            storageCipher = currentCipher;
    
                            Log.i(TAG, "Non-biometric→Biometric migration WITH BACKUP completed! Data now requires biometric authentication.");
                            callback.onSuccess(null);
                        } catch (Exception e) {
                            Log.e(TAG, "Failed to complete migration after authentication", e);
                            callback.onError(e);
                        }
                    }
    
                    @Override
                    public void onError(Exception e) {
                        Log.e(TAG, "Biometric authentication failed for migration", e);
                        callback.onError(new Exception("Migration cancelled: Biometric authentication failed", e));
                    }
                });
            } catch (Exception e) {
                Log.e(TAG, "Failed to initialize biometric migration with backup", e);
                callback.onError(e);
            }
        }
        private void migrateBiometricToBiometricWithBackup(SharedPreferences configSource, SharedPreferences dataSource,
                                                            SecurePreferencesCallback<Void> callback) {
            try {
                SharedPreferences keyStorage = context.getSharedPreferences(
                    "FlutterSecureKeyStorage", Context.MODE_PRIVATE);
    
                // Step 0: Create backup BEFORE any destructive operations
                String backupStatus = MigrationBackup.getBackupStatus(configSource, config);
                if (!MigrationBackup.STATUS_COMPLETE.equals(backupStatus)) {
                    Log.i(TAG, "Creating backup before biometric→biometric migration...");
                    MigrationBackup.createBackup(
                        dataSource,
                        keyStorage,
                        configSource,
                        config,
                        config.getSharedPreferencesKeyPrefix()
                    );
                    Log.i(TAG, "Backup created successfully");
                }
    
                // Step 1: Get OLD biometric cipher
                Log.d(TAG, "Step 1/8: Getting saved biometric cipher...");
                KeyCipher savedKeyCipher = storageCipherFactory.getSavedKeyCipher(context);
                Cipher oldCipher = savedKeyCipher.getCipher(context);
    
                if (oldCipher == null) {
                    throw new Exception("Failed to get saved biometric cipher");
                }
    
                Log.i(TAG, "Authenticating with OLD biometric cipher to decrypt data...");
    
                // First authentication: OLD cipher
                authenticateUser(oldCipher, new SecurePreferencesCallback<>() {
                    @Override
                    public void onSuccess(BiometricPrompt.AuthenticationResult unused) {
                        try {
                            // Step 2: Decrypt with OLD biometric cipher FROM BACKUP
                            Log.d(TAG, "Step 2/8: Decrypting all data from _BACKUP with saved biometric cipher...");
                            StorageCipher savedCipher = storageCipherFactory.getSavedStorageCipher(context, oldCipher);
                            Map<String, String> decryptedCache = decryptAllWithSavedCipherFromBackup(dataSource, null, savedCipher);
    
                            if (decryptedCache.isEmpty()) {
                                Log.i(TAG, "No data found in _BACKUP keys to migrate");
                            } else {
                                Log.i(TAG, "Found " + decryptedCache.size() + " items to migrate from _BACKUP keys");
                            }
    
                            // Step 3: Get NEW biometric cipher (CONTINUES REGARDLESS)
                            Log.d(TAG, "Step 3/8: Getting current biometric cipher...");
                            KeyCipher currentKeyCipher = storageCipherFactory.getCurrentKeyCipher(context);
                            Cipher newCipher = currentKeyCipher.getCipher(context);
    
                            if (newCipher == null) {
                                throw new Exception("Failed to get current biometric cipher");
                            }
    
                            Log.i(TAG, "Authenticating with NEW biometric cipher to encrypt data...");
    
                            // Second authentication: NEW cipher
                            final Map<String, String> cachedData = decryptedCache;
                            authenticateUser(newCipher, new SecurePreferencesCallback<>() {
                                @Override
                                public void onSuccess(BiometricPrompt.AuthenticationResult unused) {
                                    try {
                                        // Step 4: Initialize current biometric cipher
                                        Log.d(TAG, "Step 4/8: Initializing current biometric cipher...");
                                        StorageCipher currentCipher = storageCipherFactory.getCurrentStorageCipher(context, newCipher);
    
                                        // Step 5: Encrypt all data with NEW biometric cipher
                                        if (cachedData.isEmpty()) {
                                            Log.i(TAG, "Step 5/8: No data to encrypt, skipping...");
                                        } else {
                                            Log.d(TAG, "Step 5/8: Encrypting all data with current biometric cipher...");
                                            encryptAllWithCurrentCipher(cachedData, dataSource, currentCipher);
                                        }
    
                                        // Step 6: Delete backup - data successfully re-encrypted
                                        Log.d(TAG, "Step 6/8: Deleting backup after successful re-encryption...");
                                        MigrationBackup.deleteBackup(dataSource, keyStorage, configSource, config,
                                                                    config.getSharedPreferencesKeyPrefix());
    
                                        // Step 7: Update algorithm markers AFTER successful re-encryption
                                        Log.d(TAG, "Step 7/8: Updating algorithm markers to current...");
                                        updateAlgorithmMarkers(configSource);
    
                                        // Step 8: Delete OLD biometric AES key from Android KeyStore
                                        Log.d(TAG, "Step 8/8: Deleting old biometric AES key from Android KeyStore...");
                                        if (storageCipherFactory.changedKeyAlgorithm()) {
                                            try {
                                                KeyCipher oldKeyCipher = storageCipherFactory.getSavedKeyCipher(context);
                                                oldKeyCipher.deleteKey();
                                                savedCipher.deleteKey(context);
                                                Log.d(TAG, "Old key deleted from KeyStore");
                                            } catch (Exception deleteError) {
                                                Log.w(TAG, "Failed to delete old key from KeyStore (may not exist)", deleteError);
                                            }
                                        }
    
                                        storageCipher = currentCipher;
    
                                        Log.i(TAG, "Biometric→Biometric migration WITH BACKUP completed! Data now uses new biometric cipher.");
                                        Log.i(TAG, "Migrated " + cachedData.size() + " data items with new biometric algorithm.");
                                        callback.onSuccess(null);
                                    } catch (Exception e) {
                                        Log.e(TAG, "Failed to complete migration after second authentication", e);
                                        callback.onError(e);
                                    }
                                }
    
                                @Override
                                public void onError(Exception e) {
                                    Log.e(TAG, "Second biometric authentication failed for migration", e);
                                    callback.onError(new Exception("Migration cancelled: Second biometric authentication failed", e));
                                }
                            });
                        } catch (Exception e) {
                            Log.e(TAG, "Failed after first authentication", e);
                            callback.onError(e);
                        }
                    }
    
                    @Override
                    public void onError(Exception e) {
                        Log.e(TAG, "First biometric authentication failed for migration", e);
                        callback.onError(new Exception("Migration cancelled: First biometric authentication failed", e));
                    }
                });
            } catch (Exception e) {
                Log.e(TAG, "Failed to initialize biometric-to-biometric migration with backup", e);
                callback.onError(e);
            }
        }

    /**
     * Converts byte array to hexadecimal string for debugging.
     */
    private static String toHex(byte[] bytes, int limit) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < Math.min(bytes.length, limit); i++) {
            sb.append(String.format("%02x", bytes[i]));
        }
        return sb.toString();
    }

    /**
     * Helper class to represent a cipher algorithm configuration.
     */
    private static class CipherAlgorithm {
        String name;
        String keyCipherAlgorithm;
        String storageCipherAlgorithm;
        boolean tryESP;  // Whether to try ESP (EncryptedSharedPreferences) first

        CipherAlgorithm(String name,
                       String keyCipherAlgorithm,
                       String storageCipherAlgorithm,
                       boolean tryESP) {
            this.name = name;
            this.keyCipherAlgorithm = keyCipherAlgorithm;
            this.storageCipherAlgorithm = storageCipherAlgorithm;
            this.tryESP = tryESP;
        }
    }
}
