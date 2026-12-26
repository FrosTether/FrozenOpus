// FrozenOpus — GPL-3.0-or-later
package org.smssecure.smssecure.crypto;

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.SecureRandom;

/** The right channel bits are covered by the existing full-file Wave signature.
 * A reply signs the digest of the exact incoming request, including its address. */
public final class WaveHandshake {
  private static final int MAGIC = 0x46534831; // FSH1
  private static final int SIZE = 4 + 1 + 8 + 8 + 32 + FrostAudio.ADDRESS_LENGTH;
  public final FrostAudio.Address sender, session;
  public final boolean reply;
  public final long expires;
  private final byte[] digest, reference;

  private WaveHandshake(FrostAudio.Address sender, FrostAudio.Address session, boolean reply, long expires,
                        byte[] digest, byte[] reference) {
    this.sender = sender;
    this.session = session;
    this.reply = reply;
    this.expires = expires;
    this.digest = digest;
    this.reference = reference;
  }

  static byte[] fields(WaveHandshake request, long now, FrostAudio.Address session, int minutes) {
    if (minutes < 5 || minutes > 1440 || minutes % 5 != 0) throw new SecurityException();
    long end = request == null ? now + minutes * 60000L : request.expires;
    byte[] ref = new byte[32];
    if (request == null) new SecureRandom().nextBytes(ref);
    else {
      if (request.reply || request.expires <= now) throw new SecurityException();
      ref = request.digest;
    }
    return ByteBuffer.allocate(SIZE).putInt(MAGIC).put((byte)(request == null ? 1 : 2))
        .putLong(now).putLong(end).put(ref).put(session.encode()).array();
  }

  static void embed(byte[] wave, byte[] fields) {
    for (int i = 0; i < SIZE * 8; i++) {
      int offset = 46 + 4 * i;
      wave[offset] = (byte)((wave[offset] & 254) | ((fields[i/8] >>> (7-i%8)) & 1));
    }
  }

  public static WaveHandshake parse(byte[] wave, long now) throws Exception {
    if (wave.length != 44 + 4 * FrostWave.RATE * 4) throw new SecurityException();
    FrostAudio.Address sender = FrostWave.verify(wave);
    byte[] fields = new byte[SIZE];
    for (int i = 0; i < SIZE * 8; i++)
      fields[i/8] |= (wave[46 + 4*i] & 1) << (7-i%8);
    ByteBuffer in = ByteBuffer.wrap(fields);
    if (in.getInt() != MAGIC) throw new SecurityException();
    int kind = in.get();
    long time = in.getLong(), end = in.getLong();
    if ((kind != 1 && kind != 2) || time <= now - FrostDrop.DAY || time > now + 60000L
        || end <= now || end <= time || end > time + FrostDrop.DAY
        || (kind == 1 && (end - time) % 300000L != 0))
      throw new SecurityException();
    byte[] ref = new byte[32];
    in.get(ref);
    byte[] address = new byte[FrostAudio.ADDRESS_LENGTH];
    in.get(address);
    FrostAudio.Address session = FrostAudio.Address.parse(address);
    if (MessageDigest.isEqual(sender.hash(), session.hash())) throw new SecurityException();
    return new WaveHandshake(sender, session, kind == 2, end,
        MessageDigest.getInstance("SHA-256").digest(wave), ref);
  }

  public byte[] pending() {
    if (reply) throw new SecurityException();
    return ByteBuffer.allocate(40).putLong(expires).put(digest).array();
  }

  public void validate(byte[] pending, long now) {
    if (expires <= now) throw new SecurityException();
    if (!reply) return;
    if (pending == null || pending.length != 40) throw new SecurityException();
    ByteBuffer in = ByteBuffer.wrap(pending);
    byte[] hash = new byte[32];
    if (in.getLong() != expires) throw new SecurityException();
    in.get(hash);
    if (!MessageDigest.isEqual(reference, hash)) throw new SecurityException();
  }

  public void consume(byte[] pending, long now, FrostDrop.Receipt ledger) throws Exception {
    validate(pending, now);
    if (!ledger.claim((reply ? reference : digest).clone(), reply ? ByteBuffer.wrap(pending).getLong() : expires, now))
      throw new SecurityException();
  }
}
