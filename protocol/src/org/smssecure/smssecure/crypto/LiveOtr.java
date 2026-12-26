// SPDX-License-Identifier: AGPL-3.0-only
package org.smssecure.smssecure.crypto;

import java.security.KeyPair;
import java.util.Base64;
import net.java.otr4j.*;
import net.java.otr4j.crypto.OtrCryptoEngineImpl;
import net.java.otr4j.session.*;

/** OTRv3 is opt-in inside the authenticated Signal channel. No plaintext, SMP or v2.
 * Handshake state and DSA keys live only in this process and belong to one Wave. */
final class LiveOtr implements OtrEngineHost {
  private final OtrCryptoEngineImpl engine = new OtrCryptoEngineImpl();
  private final KeyPair key = engine.generateDSAKeyPair();
  private final Session session;
  private String pending;
  private int next;

  LiveOtr(SignalChannel channel) {
    session = new OtrSessionManagerImpl(this).getSession(
        new SessionID(channel.sessionId(), channel.remoteId(), "FrozenOpus"));
  }

  boolean ready() {
    return session.getProtocolVersion() == 3 && session.getSessionStatus() == SessionStatus.ENCRYPTED;
  }

  private static void require(boolean ok) {
    if (!ok) throw new SecurityException("OTR session unavailable");
  }

  private static void check(String packet, int type) {
    require(packet != null && packet.length() <= 24000);
    if (type == 0) { require(packet.equals("?OTRv3?")); return; }
    require(packet.startsWith("?OTR:") && packet.endsWith("."));
    byte[] data = Base64.getDecoder().decode(packet.substring(5,packet.length()-1));
    require(data.length >= 11 && data[0]==0 && data[1]==3 && data[2]==type);
  }

  private String take(int type) {
    String output = pending;
    pending = null;
    check(output,type);
    return output;
  }

  String start() throws Exception {
    require(next == 0 && !ready());
    session.startSession();
    next = 2;
    if ("?OTRv23?".equals(pending)) pending="?OTRv3?";
    return take(0);
  }

  String step(String input) throws Exception {
    require(next >= 0 && !ready() && pending == null);
    check(input,next);
    String result = session.transformReceiving(input);
    require(result == null || result.isEmpty());
    // Query, DH-Commit, DH-Key, Reveal-Signature, Signature.
    switch (next) {
      case 0: next=10; return take(2);
      case 2: next=17; return take(10);
      case 10: next=18; return take(17);
      case 17: next=-1; require(ready()); return take(18);
      case 18: next=-1; require(ready() && pending == null); return null;
      default: throw new SecurityException();
    }
  }

  String send(String text) throws Exception {
    require(ready() && pending == null && text.indexOf(0)<0);
    String[] messages = session.transformSending(text);
    require(messages.length==1 && pending == null && ready());
    check(messages[0],3);
    return messages[0];
  }

  String open(String packet) throws Exception {
    require(ready() && pending == null);
    check(packet,3);
    String text = session.transformReceiving(packet);
    require(text != null && !text.isEmpty() && ready() && pending == null);
    return text;
  }

  public void injectMessage(SessionID id,String message) {
    require(pending == null);
    pending = message;
  }
  public KeyPair getLocalKeyPair(SessionID id) { return key; }
  public byte[] getLocalFingerprintRaw(SessionID id) {
    try { return engine.getFingerprintRaw(key.getPublic()); }
    catch (Exception e) { throw new SecurityException(); }
  }
  public OtrPolicy getSessionPolicy(SessionID id) {
    return new OtrPolicyImpl(OtrPolicy.ALLOW_V3 | OtrPolicy.REQUIRE_ENCRYPTION);
  }
  public FragmenterInstructions getFragmenterInstructions(SessionID id) {
    return new FragmenterInstructions(-1,-1);
  }
  public String getFallbackMessage(SessionID id) { return ""; }
  public String getReplyForUnreadableMessage(SessionID id) { return ""; }
  public void unreadableMessageReceived(SessionID id) { throw new SecurityException(); }
  public void unencryptedMessageReceived(SessionID id,String s) { throw new SecurityException(); }
  public void showError(SessionID id,String s) { throw new SecurityException(); }
  public void smpError(SessionID id,int n,boolean b) { throw new SecurityException(); }
  public void smpAborted(SessionID id) { throw new SecurityException(); }
  public void finishedSessionMessage(SessionID id,String s) { throw new SecurityException(); }
  public void requireEncryptedMessage(SessionID id,String s) { throw new SecurityException(); }
  public void askForSecret(SessionID id,InstanceTag tag,String s) { throw new SecurityException(); }
  public void verify(SessionID id,String s,boolean b) { throw new SecurityException(); }
  public void unverify(SessionID id,String s) { throw new SecurityException(); }
  public void messageFromAnotherInstanceReceived(SessionID id) { throw new SecurityException(); }
  public void multipleInstancesDetected(SessionID id) { throw new SecurityException(); }
}
