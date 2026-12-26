// SPDX-License-Identifier: AGPL-3.0-only
package org.smssecure.smssecure.crypto;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Serialized by WaveActivity.WORK. Each operation uses a private libsignal snapshot.
 * Commit the updated snapshot before sending or displaying any result. */
public final class SecureChat {
  private static final byte TEXT = 1, SETUP = 2, OTR = 3;
  private static final Map<String,Active> live = new HashMap<>();
  private final SignalChannel signal;
  private final String scope;
  private final long expires;

  private static final class Active {
    final LiveOtr otr;
    final String id;
    final long end;
    Active(SignalChannel signal, long until) {
      id = signal.sessionId();
      end = until;
      otr = new LiveOtr(signal);
    }
  }

  public SecureChat(byte[] state, String scope, long expires) throws Exception {
    this.scope = scope;
    this.expires = expires;
    long now = System.currentTimeMillis();
    live.values().removeIf(s -> s.end <= now);
    if (expires <= now) throw new SecurityException();
    signal = SignalChannel.restore(state);
  }

  public static void forget(String scope) { live.remove(scope); }
  public byte[] snapshot() throws Exception { return signal.save(); }
  public boolean requiresOtr() { return signal.requiresOtr(); }

  private LiveOtr current() {
    Active a = live.get(scope);
    return a != null && a.end == expires && a.id.equals(signal.sessionId()) ? a.otr : null;
  }

  public String status() {
    if (!requiresOtr()) return "Signal ratchet";
    LiveOtr otr = current();
    if (otr == null) return "OTR interrupted · renew Wave";
    return otr.ready() ? "Signal ratchet + OTRv3" : "OTR setup · open next step";
  }

  private LiveOtr requireLive() {
    if (current() == null || !requiresOtr()) throw new SecurityException("Renew Wave");
    return current();
  }

  private LiveOtr create() {
    if (requiresOtr() || live.size() >= 32) throw new SecurityException();
    Active a = new Active(signal,expires);
    live.put(scope,a);
    signal.requireOtr();
    return a.otr;
  }

  private byte[] wrap(byte type, String content) throws Exception {
    byte[] body = content.getBytes(StandardCharsets.UTF_8);
    byte[] clear = ByteBuffer.allocate(1+body.length).put(type).put(body).array();
    try {
      return Ice.encode(type == SETUP ? Ice.CONTROL : Ice.MESSAGE,signal.encrypt(clear),false);
    } finally { Arrays.fill(clear,(byte)0); Arrays.fill(body,(byte)0); }
  }

  private String unwrap(Ice packet, byte type) throws Exception {
    if (packet.kind != (type == SETUP ? Ice.CONTROL : Ice.MESSAGE)) throw new SecurityException();
    byte[] clear = signal.decrypt(packet.payload);
    try {
      if (clear.length < 2 || clear[0] != type) throw new SecurityException("Wrong mode");
      return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(clear,1,clear.length-1)).toString();
    } finally { Arrays.fill(clear,(byte)0); }
  }

  public byte[] beginOtr() throws Exception { return wrap(SETUP,create().start()); }

  public byte[] continueOtr(Ice control) throws Exception {
    String input = unwrap(control,SETUP);
    if (!requiresOtr() && !input.equals("?OTRv3?")) throw new SecurityException();
    String next = (requiresOtr() ? requireLive() : create()).step(input);
    return next == null ? null : wrap(SETUP,next);
  }

  public byte[] send(String text, int minutes) throws Exception {
    String body = ViewTimer.pack(text,minutes);
    return requiresOtr() ? wrap(OTR,requireLive().send(body)) : wrap(TEXT,body);
  }

  public ViewTimer receive(Ice packet) throws Exception {
    return new ViewTimer(requiresOtr() ? requireLive().open(unwrap(packet,OTR)) : unwrap(packet,TEXT));
  }
}
