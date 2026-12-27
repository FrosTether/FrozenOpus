// FrozenOpus — GPL-3.0-or-later
package org.smssecure.smssecure.crypto;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Collections;
import java.util.Locale;

/** Offline file exchange. Only an independently verified peer can send readable text. */
public final class FrostDrop implements AutoCloseable {
  public static final long DAY = 86_400_000L;
  private static final int MAX_TEXT = 8192;
  public final FrostAudio.Address self;
  private final byte[] seed;
  private boolean closed;

  public FrostDrop(byte[] master) {
    if (master.length != 32) throw new IllegalArgumentException();
    byte[][] identity = FrostedMaster.identity(master);
    Arrays.fill(identity[0], (byte) 0);
    seed = FrostedPqIdentity.seedFromMaster(master);
    self = FrostAudio.own(seed, ByteBuffer.allocate(33).put((byte) 5).put(identity[1]).array());
  }

  public static String safety(FrostAudio.Address address) {
    byte[] hash = address.hash();
    StringBuilder out = new StringBuilder();
    for (int i = 0; i < 16; i++) {
      if (i != 0 && i % 2 == 0) out.append(' ');
      out.append(String.format(Locale.US, "%02X", hash[i] & 255));
    }
    return out.toString();
  }

  public byte[] invite(int beat, int tone, int seconds) {
    if (closed) throw new IllegalStateException();
    return FrostWave.invite(self, seed, beat, tone, seconds);
  }

  public byte[] handshake(FrostDrop session, int minutes, WaveHandshake request, long now) throws GeneralSecurityException {
    return handshake(session,minutes,request,now,new byte[0]);
  }

  public byte[] handshake(FrostDrop session, int minutes, WaveHandshake request, long now,
                          byte[] protocol) throws GeneralSecurityException {
    if (closed) throw new IllegalStateException();
    if (request != null) checkPeer(request.sender);
    checkPeer(session.self);
    return FrostWave.invite(self, seed, 10, 528, 4, WaveHandshake.fields(request, now, session.self, minutes, protocol));
  }

  /** Signed now, while the identity is unlocked, so that a locked phone can still end this session later. */
  public byte[] closing(FrostDrop session, WaveHandshake wave, long now) throws GeneralSecurityException {
    if (closed) throw new IllegalStateException();
    checkPeer(session.self);
    return FrostWave.invite(self, seed, 10, 528, 4, wave.closing(now, session.self));
  }

  public void checkPeer(FrostAudio.Address peer) throws GeneralSecurityException {
    if (closed || peer == null || MessageDigest.isEqual(self.hash(), peer.hash()))
      throw new GeneralSecurityException("Choose another identity");
  }

  public byte[] seal(FrostAudio.Address verified, String text, long now) throws GeneralSecurityException {
    checkPeer(verified);
    byte[] body = text.getBytes(StandardCharsets.UTF_8);
    try {
      if (body.length < 1 || body.length > MAX_TEXT) throw new IllegalArgumentException("Text size");
      return FrostAudio.seal(seed, self, verified, FrostAudio.KIND_TEXT, now, body);
    } finally {
      Arrays.fill(body, (byte) 0);
    }
  }

  public interface Receipt {
    /** Atomically claim this verified packet once until expiry, across restarts. */
    boolean claim(byte[] fingerprint, long expires, long now) throws Exception;
  }

  public String open(FrostAudio.Address verified, byte[] packet, long now, Receipt receipt) throws Exception {
    checkPeer(verified);
    if (packet.length > Ice.MAX) throw new GeneralSecurityException();
    FrostAudio.Message m = FrostAudio.open(seed, self, Collections.singletonList(verified), packet);
    try {
      if (m.sender == null || m.kind != FrostAudio.KIND_TEXT || m.body.length > MAX_TEXT
          || m.time <= now - DAY || m.time > now + 300_000L)
        throw new GeneralSecurityException("Unverified sender, wrong type or stale message");
      String text = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(m.body)).toString();
      byte[] id = MessageDigest.getInstance("SHA-256").digest(packet);
      if (!receipt.claim(id, m.time + DAY, now)) throw new GeneralSecurityException("Duplicate or full inbox");
      return text;
    } finally {
      Arrays.fill(m.body, (byte) 0);
    }
  }

  @Override public void close() {
    closed = true;
    Arrays.fill(seed, (byte) 0);
  }
}
