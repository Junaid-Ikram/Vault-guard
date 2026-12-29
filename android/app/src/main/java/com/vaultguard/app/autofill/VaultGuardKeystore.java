package com.vaultguard.app.autofill;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Hardware-backed Android Keystore utility for AES-256-GCM encryption/decryption.
 * Used to secure cached AutoFill credentials and pending AutoSaves in SQLite.
 * Plaintext passwords NEVER touch disk unencrypted.
 */
public class VaultGuardKeystore {

    private static final String ANDROID_KEYSTORE = "AndroidKeyStore";
    private static final String KEY_ALIAS = "VaultGuardAutofillMasterKey";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int GCM_TAG_LENGTH_BITS = 128;
    private static final int GCM_IV_LENGTH_BYTES = 12;

    private static synchronized SecretKey getOrCreateKey() throws Exception {
        KeyStore keyStore = KeyStore.getInstance(ANDROID_KEYSTORE);
        keyStore.load(null);

        if (!keyStore.containsAlias(KEY_ALIAS)) {
            KeyGenerator keyGenerator = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_AES,
                ANDROID_KEYSTORE
            );
            KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .build();
            keyGenerator.init(spec);
            return keyGenerator.generateKey();
        }

        return ((KeyStore.SecretKeyEntry) keyStore.getEntry(KEY_ALIAS, null)).getSecretKey();
    }

    /**
     * Encrypts plaintext string using hardware-backed AES-256-GCM.
     * Returns "base64(iv):base64(ciphertext)".
     */
    public static String encrypt(String plaintext) {
        if (plaintext == null) return null;
        try {
            SecretKey secretKey = getOrCreateKey();
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, secretKey);
            byte[] iv = cipher.getIV();
            byte[] cipherText = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));

            String encodedIv = Base64.encodeToString(iv, Base64.NO_WRAP);
            String encodedCipher = Base64.encodeToString(cipherText, Base64.NO_WRAP);
            return encodedIv + ":" + encodedCipher;
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Decrypts combined IV + Ciphertext string back to plaintext.
     */
    public static String decrypt(String encryptedData) {
        if (encryptedData == null || !encryptedData.contains(":")) return null;
        try {
            String[] parts = encryptedData.split(":", 2);
            byte[] iv = Base64.decode(parts[0], Base64.NO_WRAP);
            byte[] cipherText = Base64.decode(parts[1], Base64.NO_WRAP);

            SecretKey secretKey = getOrCreateKey();
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv);
            cipher.init(Cipher.DECRYPT_MODE, secretKey, spec);

            byte[] plainBytes = cipher.doFinal(cipherText);
            return new String(plainBytes, StandardCharsets.UTF_8);
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Clears and deletes the Keystore key alias.
     */
    public static synchronized void deleteKey() {
        try {
            KeyStore keyStore = KeyStore.getInstance(ANDROID_KEYSTORE);
            keyStore.load(null);
            if (keyStore.containsAlias(KEY_ALIAS)) {
                keyStore.deleteEntry(KEY_ALIAS);
            }
        } catch (Exception ignored) {
        }
    }

    // ── Phase 1B: Persistent Device Identity Key (ECDSA P-256) ──

    private static final String DEVICE_IDENTITY_ALIAS = "VaultGuardDeviceIdentityKey";

    /**
     * Gets or generates the hardware-backed ECDSA P-256 Device Identity KeyPair.
     * The private key is non-extractable and never leaves the Android Keystore enclave.
     */
    public static synchronized KeyPair getOrCreateDeviceIdentityKeyPair() throws Exception {
        KeyStore keyStore = KeyStore.getInstance(ANDROID_KEYSTORE);
        keyStore.load(null);

        if (!keyStore.containsAlias(DEVICE_IDENTITY_ALIAS)) {
            KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_EC,
                ANDROID_KEYSTORE
            );
            KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(
                DEVICE_IDENTITY_ALIAS,
                KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY
            )
                .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .build();
            keyPairGenerator.initialize(spec);
            return keyPairGenerator.generateKeyPair();
        }

        Certificate cert = keyStore.getCertificate(DEVICE_IDENTITY_ALIAS);
        PublicKey publicKey = cert != null ? cert.getPublicKey() : null;
        PrivateKey privateKey = (PrivateKey) keyStore.getKey(DEVICE_IDENTITY_ALIAS, null);
        return new KeyPair(publicKey, privateKey);
    }

    /**
     * Checks if the device identity key exists in Keystore.
     */
    public static synchronized boolean hasDeviceIdentityKey() {
        try {
            KeyStore keyStore = KeyStore.getInstance(ANDROID_KEYSTORE);
            keyStore.load(null);
            return keyStore.containsAlias(DEVICE_IDENTITY_ALIAS);
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Returns the Base64-encoded X.509/SPKI public key for device identity.
     */
    public static synchronized String getDeviceIdentityPublicKey() throws Exception {
        KeyPair keyPair = getOrCreateDeviceIdentityKeyPair();
        if (keyPair == null || keyPair.getPublic() == null) {
            throw new IllegalStateException("Device identity public key is not available");
        }
        byte[] encoded = keyPair.getPublic().getEncoded();
        return Base64.encodeToString(encoded, Base64.NO_WRAP);
    }

    /**
     * Signs payload bytes using the hardware-backed private key (SHA256withECDSA).
     * @param payloadBase64 Base64-encoded payload data to sign
     * @returns Base64-encoded signature
     */
    public static synchronized String signDevicePayload(String payloadBase64) throws Exception {
        if (payloadBase64 == null) {
            throw new IllegalArgumentException("Payload cannot be null");
        }
        KeyPair keyPair = getOrCreateDeviceIdentityKeyPair();
        Signature signature;
        try {
            // Android API 26+ supports IEEE P1363 (raw 64-byte r||s) directly
            signature = Signature.getInstance("SHA256withECDSAinP1363Format");
        } catch (Exception fallback) {
            signature = Signature.getInstance("SHA256withECDSA");
        }
        signature.initSign(keyPair.getPrivate());
        byte[] data = Base64.decode(payloadBase64, Base64.NO_WRAP);
        signature.update(data);
        byte[] sigBytes = signature.sign();
        return Base64.encodeToString(sigBytes, Base64.NO_WRAP);
    }

    /**
     * Deletes the device identity key from Android Keystore.
     */
    public static synchronized void deleteDeviceIdentityKey() {
        try {
            KeyStore keyStore = KeyStore.getInstance(ANDROID_KEYSTORE);
            keyStore.load(null);
            if (keyStore.containsAlias(DEVICE_IDENTITY_ALIAS)) {
                keyStore.deleteEntry(DEVICE_IDENTITY_ALIAS);
            }
        } catch (Exception ignored) {
        }
    }
}
