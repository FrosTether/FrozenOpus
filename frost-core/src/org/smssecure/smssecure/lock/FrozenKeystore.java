/*
 * FrozenOpus — GPL-3.0-or-later.
 * Android Keystore AES-256-GCM for app-owned secrets.
 * Separate aliases protect the gate canary and local wave records. Private messages are not
 * stored here, and the shared SMS provider is outside this key's reach.
 * Device-credential fallback cannot be bound to a BiometricPrompt CryptoObject,
 * so the prompt is UI-only and a successful seal/open after it is required.
 */
package org.smssecure.smssecure.lock;

import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import java.security.GeneralSecurityException;
import java.security.KeyStore;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

public final class FrozenKeystore {
  static final String ALIAS = "frozenopus.gate.v1";
  private static final String VAULT = "frozenopus.wave.v1";
  private static final int GCM_TAG_BITS = 128;
  private static final int AUTH_WINDOW_SECONDS = 60;

  private FrozenKeystore() {}

  public static byte[] seal(byte[] plaintext) throws GeneralSecurityException {
    return seal(plaintext, null);
  }

  public static byte[] seal(byte[] plaintext, byte[] context) throws GeneralSecurityException {
    return sealWith(context == null ? ALIAS : VAULT, plaintext, context);
  }

  public static byte[] sealWith(String alias, byte[] plaintext, byte[] context) throws GeneralSecurityException {
    Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
    cipher.init(Cipher.ENCRYPT_MODE, key(alias));
    if (context != null) cipher.updateAAD(context);
    byte[] iv = cipher.getIV();
    byte[] ct = cipher.doFinal(plaintext);
    byte[] out = new byte[iv.length + ct.length];
    System.arraycopy(iv, 0, out, 0, iv.length);
    System.arraycopy(ct, 0, out, iv.length, ct.length);
    return out;
  }

  public static byte[] open(byte[] sealed) throws GeneralSecurityException {
    return open(sealed, null);
  }

  public static byte[] open(byte[] sealed, byte[] context) throws GeneralSecurityException {
    return openWith(context == null ? ALIAS : VAULT, sealed, context);
  }

  public static synchronized void forget(String alias) throws Exception {
    KeyStore store = KeyStore.getInstance("AndroidKeyStore");
    store.load(null);
    if (store.containsAlias(alias)) store.deleteEntry(alias);
  }

  public static byte[] openWith(String alias, byte[] sealed, byte[] context) throws GeneralSecurityException {
    if (sealed == null || sealed.length < 13) {
      throw new GeneralSecurityException("Short sealed blob");
    }
    Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
    cipher.init(Cipher.DECRYPT_MODE, key(alias), new GCMParameterSpec(GCM_TAG_BITS, sealed, 0, 12));
    if (context != null) cipher.updateAAD(context);
    return cipher.doFinal(sealed, 12, sealed.length - 12);
  }

  private static synchronized SecretKey key(String alias) throws GeneralSecurityException {
    KeyStore store = KeyStore.getInstance("AndroidKeyStore");
    try {
      store.load(null);
      if (!store.containsAlias(alias)) {
        create(alias);
        store.load(null);
      }
    } catch (java.io.IOException e) {
      throw new GeneralSecurityException("Could not load Android Keystore", e);
    }
    return (SecretKey) store.getKey(alias, null);
  }

  private static void create(String alias) throws GeneralSecurityException {
    KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
    KeyGenParameterSpec.Builder spec = new KeyGenParameterSpec.Builder(
        alias, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
        .setKeySize(256)
        .setUserAuthenticationRequired(true)
        .setInvalidatedByBiometricEnrollment(true);
    if (Build.VERSION.SDK_INT >= 28) {
      spec.setUnlockedDeviceRequired(true);
    }
    if (Build.VERSION.SDK_INT >= 30) {
      spec.setUserAuthenticationParameters(
          AUTH_WINDOW_SECONDS,
          KeyProperties.AUTH_BIOMETRIC_STRONG | KeyProperties.AUTH_DEVICE_CREDENTIAL);
    } else {
      spec.setUserAuthenticationValidityDurationSeconds(AUTH_WINDOW_SECONDS);
    }
    generator.init(spec.build());
    generator.generateKey();
  }
}
