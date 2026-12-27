// FrozenOpus — GPL-3.0-or-later
package org.smssecure.smssecure.crypto;

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.SecureRandom;

/** The right channel bits are covered by the existing full-file Wave signature.
 * A reply signs the digest of the exact incoming request, including its address. */
public final class WaveHandshake {
  private static final int MAGIC = 0x46534832; // FSH2
  private static final int SIZE = 4 + 1 + 8 + 8 + 32 + FrostAudio.ADDRESS_LENGTH;
  private static final int CLOSE = 3;
  public final FrostAudio.Address sender, session;
  public final boolean reply;
  public final long expires;
  private final byte[] digest, reference, protocol;

  private WaveHandshake(FrostAudio.Address sender, FrostAudio.Address session, boolean reply, long expires,
                        byte[] digest, byte[] reference, byte[] protocol) {
    this.sender = sender;
    this.session = session;
    this.reply = reply;
    this.expires = expires;
    this.digest = digest;
    this.reference = reference;
    this.protocol = protocol;
  }

  public byte[] protocol() { return protocol.clone(); }

  static byte[] fields(WaveHandshake request, long now, FrostAudio.Address session, int minutes, byte[] protocol) {
    if (protocol.length > 8192) throw new SecurityException();
    if (minutes < 5 || minutes > 1440 || minutes % 5 != 0) throw new SecurityException();
    long end = request == null ? now + minutes * 60000L : request.expires;
    byte[] ref = new byte[32];
    if (request == null) new SecureRandom().nextBytes(ref);
    else {
      if (request.reply || request.expires <= now) throw new SecurityException();
      ref = request.digest;
    }
    return pack(request == null ? 1 : 2, now, end, ref, session, protocol);
  }

  /** Ends exactly the session that this exchange made. It is no use for any other. */
  byte[] closing(long now, FrostAudio.Address session) {
    if (expires <= now) throw new SecurityException();
    return pack(CLOSE, now, expires, exchange(), session, new byte[0]);
  }

  private static byte[] pack(int kind, long now, long end, byte[] ref, FrostAudio.Address session, byte[] protocol) {
    return ByteBuffer.allocate(SIZE+4+protocol.length).putInt(MAGIC).put((byte)kind)
        .putLong(now).putLong(end).put(ref).put(session.encode()).putInt(protocol.length).put(protocol).array();
  }

  static void embed(byte[] wave, byte[] fields) {
    if (fields.length > (wave.length-44)/32) throw new SecurityException();
    for (int i = 0; i < fields.length * 8; i++) {
      int offset = 46 + 4 * i;
      wave[offset] = (byte)((wave[offset] & 254) | ((fields[i/8] >>> (7-i%8)) & 1));
    }
  }

  private static byte[] bits(byte[] wave, int from, int length) {
    byte[] out = new byte[length];
    for (int i = 0; i < length * 8; i++)
      out[i/8] |= (wave[46 + 4*(from*8+i)] & 1) << (7-i%8);
    return out;
  }

  /** The embedded fields, unverified, exactly as long as they declare. */
  static byte[] extract(byte[] wave) {
    if (wave.length != 44 + 4 * FrostWave.RATE * 4) throw new SecurityException();
    int length = ByteBuffer.wrap(bits(wave,SIZE,4)).getInt();
    if (length < 0 || length > 8192 || SIZE+4+length > (wave.length-44)/32) throw new SecurityException();
    return bits(wave,0,SIZE+4+length);
  }

  /** The request's digest, which both phones know once a session exists. */
  public byte[] exchange() { return (reply ? reference : digest).clone(); }

  public static WaveHandshake parse(byte[] wave, long now) throws Exception { return parse(wave, now, false); }

  /** Returns who signed the end of this exchange's session. The caller must compare it with the contact. */
  public static FrostAudio.Address verifyClose(byte[] wave, byte[] exchange, long now) throws Exception {
    WaveHandshake close = parse(wave, now, true);
    if (exchange.length != 32 || !MessageDigest.isEqual(close.reference, exchange)) throw new SecurityException();
    return close.sender;
  }

  private static WaveHandshake parse(byte[] wave, long now, boolean close) throws Exception {
    if (wave.length != 44 + 4 * FrostWave.RATE * 4) throw new SecurityException();
    FrostAudio.Address sender = FrostWave.verify(wave);
    ByteBuffer in = ByteBuffer.wrap(extract(wave));
    if (in.getInt() != MAGIC) throw new SecurityException();
    int kind = in.get();
    long time = in.getLong(), end = in.getLong();
    if ((close ? kind != CLOSE : kind != 1 && kind != 2) || time <= now - FrostDrop.DAY || time > now + 60000L
        || end <= now || end <= time || end > time + FrostDrop.DAY
        || (kind == 1 && (end - time) % 300000L != 0))
      throw new SecurityException();
    byte[] ref = new byte[32];
    in.get(ref);
    byte[] address = new byte[FrostAudio.ADDRESS_LENGTH];
    in.get(address);
    byte[] protocol = new byte[in.getInt()];
    in.get(protocol);
    FrostAudio.Address session = FrostAudio.Address.parse(address);
    if (MessageDigest.isEqual(sender.hash(), session.hash())) throw new SecurityException();
    return new WaveHandshake(sender, session, kind == 2, end,
        MessageDigest.getInstance("SHA-256").digest(wave), ref, protocol);
  }

  public byte[] pending() {
    if (reply) throw new SecurityException();
    return ByteBuffer.allocate(40).putLong(expires).put(digest).array();
  }

  /** Both phones may ask at the same moment. They compare the two digests and keep the lower one,
   * so exactly one request is answered. An own request older than 15 minutes counts as lost. */
  public boolean yieldsTo(byte[] pending, long now) {
    if (reply || pending == null || pending.length != 40) return false;
    ByteBuffer in = ByteBuffer.wrap(pending);
    if (in.getLong() - FrostDrop.DAY <= now - 900000L) return false;
    byte[] mine = new byte[32];
    in.get(mine);
    for (int i = 0; i < 32; i++)
      if (mine[i] != digest[i]) return (mine[i] & 255) < (digest[i] & 255);
    return false;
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
