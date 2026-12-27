// FrozenOpus — GPL-3.0-or-later
package org.smssecure.smssecure.drop;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.AtomicFile;
import android.util.Base64;
import java.io.*;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import org.smssecure.smssecure.crypto.*;
import org.smssecure.smssecure.lock.*;

/** Called from the single background worker. Keep only an encrypted identity, pins and replay IDs. */
final class DropStore implements FrostDrop.Receipt {
  private final Context app;
  final String pin;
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
    save(f, FrozenKeystore.seal(value, name.getBytes(StandardCharsets.UTF_8)));
  }

  private void save(AtomicFile f, byte[] sealed) throws IOException {
    FileOutputStream stream = f.startWrite();
    try {
      stream.write(sealed);
      f.finishWrite(stream);
    } catch (IOException e) { f.failWrite(stream); throw e; }
    if (!Arrays.equals(f.readFully(), sealed)) throw new IOException("Failed to save");
  }

  boolean hasIdentity() throws Exception {
    byte[] master = read(MASTER);
    if (master == null) return false;
    try {
      if (master.length != 32) throw new SecurityException("Invalid saved identity");
      return true;
    } finally { Arrays.fill(master,(byte)0); }
  }

  byte[] backupIdentity(char[] pass) throws Exception {
    byte[] master = read(MASTER);
    if (master == null) throw new SecurityException("No local identity");
    try { return IdentityBackup.seal(master,pass); }
    finally { Arrays.fill(master,(byte)0); }
  }

  void restoreIdentity(byte[] backup, char[] pass) throws Exception {
    byte[] master = IdentityBackup.open(backup,pass);
    byte[] existing = null;
    try {
      existing = read(MASTER);
      if (existing != null && !MessageDigest.isEqual(existing,master))
        throw new SecurityException("Existing identity differs; never overwrite it");
      if (existing == null) {
        // A missing master with remaining authenticated peer/session records is
        // not a clean install. Keep those records untouched for recovery.
        String[] records=app.getNoBackupFilesDir().list();
        if(records==null)throw new IOException("Could not inspect identity storage");
        for(String name:records) if(name.startsWith("wave-peer-") || name.startsWith("frozenopus.session."))
          throw new SecurityException("Existing records need independent recovery");
        write(MASTER,master);
      }
      byte[] reread = read(MASTER);
      try {
        if (!MessageDigest.isEqual(master,reread)) throw new SecurityException("Restored identity mismatch");
      } finally { if (reread != null) Arrays.fill(reread,(byte)0); }
    } finally {
      Arrays.fill(master,(byte)0);
      if(existing != null) Arrays.fill(existing,(byte)0);
    }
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

  private String alias() { return "frozenopus.session." + pin; }

  boolean protectedThread() {
    // Keep blocking ordinary SMS after expiry until the user explicitly chooses it.
    File dir = app.getNoBackupFilesDir();
    for (String name : new String[]{pin,alias(),pin + "-protected"}) {
      if (new File(dir,name).exists() || new File(dir,name+".bak").exists()) return true;
    }
    return false;
  }

  void end() throws Exception {
    WaveQuiet.forget(app,pin);
    SecureChat.forget(pin);
    FrozenKeystore.forget(alias());
    new AtomicFile(new File(app.getNoBackupFilesDir(), alias())).delete();
  }

  private static final int FORMAT = 0x46535232;

  final class Session implements AutoCloseable {
    final long end;
    final byte[] state, pending;
    final FrostAudio.Address remote;
    Session(long end, byte[] state, byte[] pending, FrostAudio.Address remote) {
      this.end = end;
      this.state = state;
      this.pending = pending;
      this.remote = remote;
    }
    SecureChat chat() throws Exception {
      if (remote == null) throw new SecurityException();
      return new SecureChat(state,pin,end);
    }
    void commit(SecureChat chat) throws Exception {
      try {
        snapshot(chat.snapshot(),end,null,remote);
      } catch (Exception failed) {
        SecureChat.forget(pin);
        throw failed;
      }
    }
    byte[] encrypt(String text, int minutes) throws Exception {
      SecureChat chat = chat();
      byte[] envelope = chat.send(text,minutes);
      commit(chat);
      return envelope;
    }
    public void close() { Arrays.fill(state, (byte)0); }
  }

  Session session() throws Exception {
    AtomicFile f = record(alias());
    if (!f.getBaseFile().exists() && !new File(f.getBaseFile()+".bak").exists()) return null;
    byte[] data = f.readFully();
    long until = ByteBuffer.wrap(data).getLong();
    if (until <= System.currentTimeMillis()) { end(); return null; }
    byte[] plain = FrozenKeystore.openWith(alias(), Arrays.copyOfRange(data,8,data.length), Arrays.copyOf(data,8));
    try {
      ByteBuffer in = ByteBuffer.wrap(plain);
      if (in.getInt() != FORMAT) return null; // old sessions must renew
      int size = in.getInt();
      if (size <= 0 || size > in.remaining()) throw new SecurityException();
      byte[] state = new byte[size];
      in.get(state);
      if (in.remaining() == 40) return new Session(until,state,Arrays.copyOfRange(plain,in.position(),plain.length),null);
      byte[] identity = new byte[32];
      in.get(identity);
      if (!MessageDigest.isEqual(identity, peer().hash())) throw new SecurityException();
      return new Session(until,state,null,FrostAudio.Address.parse(Arrays.copyOfRange(plain,in.position(),plain.length)));
    } finally { Arrays.fill(plain,(byte)0); }
  }

  void saveSession(byte[] state, WaveHandshake wave, boolean outgoing) throws Exception {
    if (!protectedThread()) write(pin + "-protected",new byte[]{1});
    snapshot(state,wave.expires,outgoing ? wave.pending() : null,outgoing ? null : wave.session);
  }

  private void snapshot(byte[] state, long until, byte[] pending, FrostAudio.Address remote) throws Exception {
    byte[] plain = null;
    try {
      if (until <= System.currentTimeMillis()) throw new SecurityException();
      byte[] aad = ByteBuffer.allocate(8).putLong(until).array();
      int tail = pending != null ? 40 : 32 + FrostAudio.ADDRESS_LENGTH;
      ByteBuffer record = ByteBuffer.allocate(8+state.length+tail).putInt(FORMAT).putInt(state.length).put(state);
      plain = record.array();
      if (pending != null) record.put(pending);
      else record.put(peer().hash()).put(remote.encode());
      byte[] encrypted = FrozenKeystore.sealWith(alias(),plain,aad);
      save(record(alias()),ByteBuffer.allocate(8+encrypted.length).put(aad).put(encrypted).array());
    } finally {
      Arrays.fill(state,(byte)0);
      if (plain != null) Arrays.fill(plain,(byte)0);
    }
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
