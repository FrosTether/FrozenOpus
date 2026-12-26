// FrozenOpus — GPL-3.0-or-later
package org.smssecure.smssecure.drop;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.AtomicFile;
import android.util.Base64;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import org.smssecure.smssecure.crypto.*;
import org.smssecure.smssecure.lock.*;

/** Called from the single background worker. Keep only an encrypted identity, pins and replay IDs. */
final class DropStore implements FrostDrop.Receipt {
  private final Context app;
  private final String pin;
  private static final String MASTER = "wave-master-v1";

  DropStore(Context context, String participant) throws Exception {
    app = context.getApplicationContext();
    pin = "wave-peer-" + id(MessageDigest.getInstance("SHA-256").digest(participant.getBytes(StandardCharsets.UTF_8)));
  }

  private static String id(byte[] bytes) {
    return Base64.encodeToString(bytes, Base64.NO_WRAP | Base64.URL_SAFE | Base64.NO_PADDING);
  }

  private AtomicFile record(String name) {
    if (FrozenGate.needsUnlock()) throw new SecurityException();
    return new AtomicFile(new File(app.getNoBackupFilesDir(), name));
  }

  private byte[] read(String name) throws Exception {
    AtomicFile f = record(name);
    if (!f.getBaseFile().exists() && !new File(f.getBaseFile() + ".bak").exists()) return null;
    return FrozenKeystore.open(f.readFully(), name.getBytes(StandardCharsets.UTF_8));
  }

  private void write(String name, byte[] value) throws Exception {
    AtomicFile f = record(name);
    byte[] sealed = FrozenKeystore.seal(value, name.getBytes(StandardCharsets.UTF_8));
    FileOutputStream stream = f.startWrite();
    try {
      stream.write(sealed);
      f.finishWrite(stream);
    } catch (IOException e) { f.failWrite(stream); throw e; }
    if (!Arrays.equals(f.readFully(), sealed)) throw new IOException("Failed to save");
  }

  FrostDrop unlock() throws Exception {
    byte[] master = read(MASTER);
    boolean fresh = master == null;
    if (fresh) master = FrostedPqIdentity.newSeed();
    try {
      if (fresh) write(MASTER, master);
      return new FrostDrop(master);
    } finally { Arrays.fill(master, (byte) 0); }
  }

  FrostAudio.Address peer() throws Exception {
    byte[] data = read(pin);
    return data == null ? null : FrostAudio.Address.parse(data);
  }

  void verify(FrostAudio.Address expectedOld, FrostAudio.Address approved) throws Exception {
    if (!same(expectedOld, peer())) throw new SecurityException();
    write(pin, approved.encode());
  }

  static boolean same(FrostAudio.Address a, FrostAudio.Address b) {
    return a == b || (a != null && b != null && MessageDigest.isEqual(a.hash(), b.hash()));
  }

  @Override public boolean claim(byte[] fingerprint, long expires, long now) {
    SharedPreferences prefs = app.getSharedPreferences("wave-receipts", Context.MODE_PRIVATE);
    String key = id(fingerprint);
    if (prefs.contains(key) || FrozenGate.needsUnlock()) return false;
    SharedPreferences.Editor edit = prefs.edit();
    int live = 0;
    for (Map.Entry<String, ?> e : prefs.getAll().entrySet()) {
      if ((Long) e.getValue() <= now) edit.remove(e.getKey());
      else live++;
    }
    return live < 2048 && edit.putLong(key, expires).commit();
  }
}
