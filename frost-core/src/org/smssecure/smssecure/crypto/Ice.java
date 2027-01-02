// FrozenOpus — GPL-3.0-or-later
package org.smssecure.smssecure.crypto;

import java.nio.ByteBuffer;
import java.util.zip.CRC32;

/** Length-delimited ICE v1. The CRC detects damage only. Verify the inner record separately. */
public final class Ice {
  public static final int PUBLIC = 1, MESSAGE = 2, CONTROL = 3;
  public static final int MAX = 32768;
  private static final int MAGIC = 0x49434501;
  public final int kind;
  public final byte[] payload;

  private Ice(int kind, byte[] payload) {
    this.kind = kind;
    this.payload = payload;
  }

  private static void check(int kind, int length) {
    if (kind < PUBLIC || kind > CONTROL || length < 1 || length > MAX)
      throw new IllegalArgumentException("Invalid ICE record");
  }

  private static int checksum(byte[] bytes) {
    CRC32 crc = new CRC32();
    crc.update(bytes, 0, bytes.length - 4);
    return (int) crc.getValue();
  }

  // FrostOpus has a larger carrier than MAX. The flag describes the outer transport.
  public static byte[] encode(int kind, byte[] payload, boolean inOpus) {
    check(kind, payload.length);
    ByteBuffer b = ByteBuffer.allocate(16 + payload.length);
    b.putInt(MAGIC).put((byte) 1).put((byte) kind).put((byte) (inOpus ? 1 : 0)).put((byte) 0);
    b.putInt(payload.length).put(payload);
    b.putInt(checksum(b.array()));
    return b.array();
  }

  public static Ice parse(byte[] file, boolean inOpus) {
    if (file == null || file.length < 17 || file.length > MAX + 16)
      throw new IllegalArgumentException("Invalid ICE size");
    if (WireProfile.identify(file) != WireProfile.FROZEN_ICE1)
      throw new IllegalArgumentException("Unsupported ICE");
    ByteBuffer b = ByteBuffer.wrap(file);
    if (b.getInt() != MAGIC || b.get() != 1) throw new IllegalArgumentException("Unsupported ICE");
    int kind = b.get();
    if (b.get() != (inOpus ? 1 : 0) || b.get() != 0) throw new IllegalArgumentException("ICE flags");
    int n = b.getInt();
    check(kind, n);
    if (n != file.length - 16 || b.getInt(file.length - 4) != checksum(file))
      throw new IllegalArgumentException("Damaged ICE");
    byte[] payload = new byte[n];
    b.get(payload);
    return new Ice(kind, payload);
  }
}
