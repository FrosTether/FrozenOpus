package org.smssecure.smssecure.rooms;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import org.smssecure.smssecure.relay.RoomBook;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Rooms' keys and messages, encrypted on the phone and left out of backups. A keystore key seals a random file key.
 *
 * Unlike the Wave key, the keystore key doesn't ask for the screen lock itself: rooms save whenever a message comes in,
 * long after the last unlock, and adding a fingerprint must not destroy them. The app's unlock screen still comes first.
 */
final class RoomsStore implements RoomBook.Files {
  private static final String ALIAS = "frozenopus.rooms.store.v1", KEY_FILE = "key";
  private static final int NONCE = 12, TAG_BITS = 128;

  private final File folder;
  private final SecretKey key;

  RoomsStore(Context context) throws Exception {
    folder = new File(context.getNoBackupFilesDir(), "rooms");
    if (!folder.isDirectory() && !folder.mkdirs()) throw new IOException("No folder for rooms");
    byte[] sealed = load(KEY_FILE);
    byte[] raw;
    if (sealed == null) {
      // With files but no key, starting over would lose the rooms for good.
      if (new File(folder, "state").exists()) throw new IOException("The key for rooms is missing");
      raw = new byte[32];
      new SecureRandom().nextBytes(raw);
      Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
      cipher.init(Cipher.ENCRYPT_MODE, keystore(true)); // the keystore picks the nonce
      save(KEY_FILE, join(cipher.getIV(), cipher.doFinal(raw)));
    } else {
      raw = open(keystore(false), sealed, null);
    }
    key = new SecretKeySpec(raw, "AES");
    Arrays.fill(raw, (byte) 0);
  }

  @Override public byte[] read(String name) {
    try {
      byte[] sealed = load(name);
      return sealed == null ? null : open(key, sealed, name);
    } catch (Exception e) {
      // Starting over would lose the rooms' keys for good, so stop instead.
      throw new IllegalStateException("Can't read the saved rooms", e);
    }
  }

  @Override public void write(String name, byte[] data) {
    try {
      byte[] nonce = new byte[NONCE];
      new SecureRandom().nextBytes(nonce);
      Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
      cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, nonce));
      cipher.updateAAD(name.getBytes("UTF-8"));
      save(name, join(nonce, cipher.doFinal(data)));
    } catch (Exception e) {
      throw new IllegalStateException("Can't save the rooms", e);
    }
  }

  @Override public void delete(String name) { new File(folder, name).delete(); }

  private byte[] load(String name) throws IOException {
    File file = new File(folder, name);
    if (!file.exists()) return null;
    try (FileInputStream in = new FileInputStream(file)) {
      ByteArrayOutputStream all = new ByteArrayOutputStream();
      byte[] part = new byte[16384];
      for (int n; (n = in.read(part)) > 0; ) all.write(part, 0, n);
      return all.toByteArray();
    }
  }

  /** A crash halfway leaves the old file in place. */
  private void save(String name, byte[] data) throws IOException {
    File next = new File(folder, name + ".new");
    try (FileOutputStream out = new FileOutputStream(next)) {
      out.write(data);
      out.getFD().sync();
    }
    if (!next.renameTo(new File(folder, name))) throw new IOException("Can't replace the file");
  }

  private static byte[] open(SecretKey key, byte[] sealed, String name) throws GeneralSecurityException, IOException {
    if (sealed.length < NONCE + TAG_BITS / 8) throw new GeneralSecurityException("Cut short");
    Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
    cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, sealed, 0, NONCE));
    if (name != null) cipher.updateAAD(name.getBytes("UTF-8"));
    return cipher.doFinal(sealed, NONCE, sealed.length - NONCE);
  }

  private static byte[] join(byte[] nonce, byte[] rest) {
    byte[] all = Arrays.copyOf(nonce, nonce.length + rest.length);
    System.arraycopy(rest, 0, all, nonce.length, rest.length);
    return all;
  }

  private static SecretKey keystore(boolean create) throws Exception {
    KeyStore store = KeyStore.getInstance("AndroidKeyStore");
    store.load(null);
    if (!store.containsAlias(ALIAS)) {
      if (!create) throw new GeneralSecurityException("The keystore key for rooms is missing");
      KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
      generator.init(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
          .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
          .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
          .setKeySize(256)
          .build());
      generator.generateKey();
    }
    return (SecretKey) store.getKey(ALIAS, null);
  }
}
