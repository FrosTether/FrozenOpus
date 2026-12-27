// FrozenOpus — GPL-3.0-or-later
package org.smssecure.smssecure.crypto;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

/** A stereo PCM public invite. No metadata or private key material. */
public final class FrostWave {
  public static final int RATE = 48000, MIN = 4, MAX = 120;
  public static final int FULL = (int) Math.ceil(FrostAudioModem.seconds(FrostAudio.ADDRESS_LENGTH));
  public static final int MAX_FILE = 44 + MAX * RATE * 4;
  private static final int MAGIC = 0x46575631; // FWV1
  private static final int COMPACT = 0x46574331; // FWC1
  private static final int SIG = FrostedPqIdentity.SIGNATURE_LENGTH;
  private static final int RECORD = 8 + FrostAudio.ADDRESS_LENGTH + SIG;
  private static final int[] TONES = {174, 285, 396, 417, 528, 639, 741, 852, 963};
  private FrostWave() {}
  public static int[] tones() { return TONES.clone(); }

  private static void check(int beat, int tone, int seconds) {
    if ((beat != 2 && beat != 6 && beat != 10) || Arrays.binarySearch(TONES, tone) < 0
        || seconds < MIN || seconds > MAX) throw new IllegalArgumentException("Wave settings");
  }

  private static ByteBuffer header(int length) {
    ByteBuffer b = ByteBuffer.allocate(44).order(ByteOrder.LITTLE_ENDIAN);
    b.putInt(0x46464952).putInt(length - 8).putInt(0x45564157);
    b.putInt(0x20746d66).putInt(16).putShort((short) 1).putShort((short) 2);
    b.putInt(RATE).putInt(4 * RATE).putShort((short) 4).putShort((short) 16);
    return b.putInt(0x61746164).putInt(length - 44);
  }

  // One bit per left sample. Hash the canonical recording with these bit positions cleared.
  private static byte[] signed(byte[] wave, byte[] record) {
    try {
      MessageDigest h = MessageDigest.getInstance("SHA-256");
      h.update(record, 0, RECORD - SIG);
      byte[] first = Arrays.copyOf(wave, 44 + 32 * RECORD);
      for (int i = 44; i < first.length; i += 4) first[i] &= 0xfe;
      h.update(first);
      h.update(wave, first.length, wave.length - first.length);
      return ByteBuffer.allocate(36).putInt(MAGIC).put(h.digest()).array();
    } catch (NoSuchAlgorithmException e) { throw new AssertionError(e); }
  }

  static byte[] invite(FrostAudio.Address self, byte[] seed, int beat, int tone, int seconds) {
    return invite(self, seed, beat, tone, seconds, null);
  }

  static byte[] invite(FrostAudio.Address self, byte[] seed, int beat, int tone, int seconds, byte[] fields) {
    byte[] file = sound(self, beat, tone, seconds);
    if (fields != null) WaveHandshake.embed(file, fields);
    ByteBuffer record = ByteBuffer.allocate(RECORD).putInt(MAGIC).put((byte) beat)
        .putShort((short) tone).put((byte) seconds).put(self.encode());
    record.put(FrostedPqIdentity.sign(seed, signed(file, record.array())));
    stamp(file, record.array());
    return file;
  }

  /** The recording before any record bits. Every phone must build the same bytes, hence StrictMath. */
  private static byte[] sound(FrostAudio.Address self, int beat, int tone, int seconds) {
    check(beat, tone, seconds);
    int frames = seconds * RATE;
    byte[] file = new byte[44 + frames * 4];
    ByteBuffer b = ByteBuffer.wrap(file).order(ByteOrder.LITTLE_ENDIAN);
    b.put(header(file.length).array());
    boolean full = seconds >= FULL;
    short[] modem = FrostAudioModem.modulate(full ? Ice.PUBLIC : 0x46, full ? self.encode() : self.hash());
    // One second tiles exactly for these integer channel frequencies.
    short[] left = channel(tone - beat / 2), right = channel(tone + beat / 2);
    for (int i = 0; i < frames; i++) {
      int signal = i < modem.length ? modem[i] / 2 : 0;
      double fade = Math.min(1.0, Math.min(i, frames - 1 - i) / 1200.0);
      b.putShort((short) (signal + left[i % RATE] * fade));
      b.putShort((short) (signal + right[i % RATE] * fade));
    }
    return file;
  }

  private static void stamp(byte[] file, byte[] record) {
    for (int i = 0; i < RECORD * 8; i++) {
      int offset = 44 + 4 * i;
      int bit = (record[i / 8] >>> (7 - i % 8)) & 1;
      file[offset] = (byte) ((file[offset] & 0xfe) | bit);
    }
  }

  private static byte[] record(byte[] file) {
    byte[] bytes = new byte[RECORD];
    for (int i = 0; i < RECORD * 8; i++)
      bytes[i / 8] |= (file[44 + 4 * i] & 1) << (7 - i % 8);
    return bytes;
  }

  /** Everything in a handshake Wave that another phone can't work out for itself. */
  static byte[] compact(byte[] file) {
    byte[] record = record(file), fields = WaveHandshake.extract(file);
    byte[] packet = ByteBuffer.allocate(4 + RECORD + fields.length)
        .putInt(COMPACT).put(record).put(fields).array();
    if (!Arrays.equals(expand(packet), file)) throw new IllegalArgumentException("Wave can't be rebuilt");
    return packet;
  }

  /** Rebuilds the exact WAV. This proves nothing: the caller must still verify its signature. */
  static byte[] expand(byte[] packet) {
    ByteBuffer b = ByteBuffer.wrap(packet);
    if (packet.length <= 4 + RECORD || b.getInt() != COMPACT || b.getInt() != MAGIC)
      throw new IllegalArgumentException("Missing wave");
    int beat = b.get(), tone = b.getShort(), seconds = b.get();
    if (seconds != MIN) throw new IllegalArgumentException("Length mismatch");
    byte[] record = Arrays.copyOfRange(packet, 4, 4 + RECORD);
    byte[] file = sound(FrostAudio.Address.parse(Arrays.copyOfRange(record, 8, RECORD - SIG)), beat, tone, seconds);
    WaveHandshake.embed(file, Arrays.copyOfRange(packet, 4 + RECORD, packet.length));
    stamp(file, record);
    return file;
  }

  private static short[] channel(int frequency) {
    short[] out = new short[RATE];
    for (int i = 0; i < RATE; i++)
      out[i] = (short) Math.round(2400 * StrictMath.sin(2 * Math.PI * frequency * i / RATE));
    return out;
  }

  public static FrostAudio.Address verify(byte[] file) {
    if (file.length < 44 + MIN * RATE * 4 || file.length > MAX_FILE
        || !Arrays.equals(header(file.length).array(), Arrays.copyOf(file, 44)))
      throw new IllegalArgumentException("Original stereo WAV required");
    byte[] bytes = record(file);
    ByteBuffer b = ByteBuffer.wrap(bytes);
    if (b.getInt() != MAGIC) throw new IllegalArgumentException("Missing wave");
    int beat = b.get(), tone = b.getShort(), seconds = b.get();
    check(beat, tone, seconds);
    if (file.length != 44 + seconds * RATE * 4) throw new IllegalArgumentException("Length mismatch");
    FrostAudio.Address address = FrostAudio.Address.parse(Arrays.copyOfRange(bytes, 8, RECORD - SIG));
    if (!FrostedPqIdentity.verify(address.signingKey(), signed(file, bytes),
        Arrays.copyOfRange(bytes, RECORD - SIG, RECORD)))
      throw new IllegalArgumentException("Invalid wave signature");
    return address;
  }
}
