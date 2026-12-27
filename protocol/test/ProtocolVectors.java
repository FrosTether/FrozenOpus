// SPDX-License-Identifier: AGPL-3.0-only
package org.smssecure.smssecure.crypto;

import java.util.Arrays;

/** Two independent device snapshots. Also run against the classes and JNI inside the signed APK. */
public final class ProtocolVectors {
  interface Action { void run() throws Exception; }
  static void reject(Action test) throws Exception {
    try { test.run(); } catch (Exception expected) { return; }
    throw new AssertionError("Invalid frame or state accepted");
  }
  static void check(boolean pass) { if (!pass) throw new AssertionError(); }
  static final class Phone {
    byte[] state;
    final String name;
    final long end;
    Phone(String name, long end, SignalChannel channel) throws Exception {
      this.name = name;
      this.end = end;
      state = channel.save();
    }
    SecureChat open() throws Exception { return new SecureChat(state,name,end); }
    byte[] send(String text) throws Exception {
      SecureChat c = open();
      byte[] packet = c.send(text,15);
      state = c.snapshot();
      return packet;
    }
    void read(byte[] frame,String text) throws Exception {
      SecureChat c = open();
      ViewTimer t = c.receive(Ice.parse(frame,false));
      check(t.text.equals(text) && t.minutes == 15);
      state = c.snapshot();
    }
    byte[] step(byte[] frame) throws Exception {
      SecureChat c = open();
      byte[] reply = frame == null ? c.beginOtr() : c.continueOtr(Ice.parse(frame,false));
      state = c.snapshot();
      return reply;
    }
  }

  public static void main(String[] args) throws Exception {
    long now = System.currentTimeMillis();
    SignalChannel a = SignalChannel.create(), b = SignalChannel.create();
    try (FrostDrop alice = new FrostDrop(FrostedPqIdentity.newSeed());
         FrostDrop bob = new FrostDrop(FrostedPqIdentity.newSeed());
         FrostDrop left = new FrostDrop(FrostedPqIdentity.newSeed());
         FrostDrop right = new FrostDrop(FrostedPqIdentity.newSeed())) {
      byte[] offer = a.offer();
      byte[] request = alice.handshake(left,1440,null,now,offer);
      WaveHandshake h = WaveHandshake.parse(request,now);
      check(!h.reply && Arrays.equals(offer,h.protocol()) && request.length==768044);
      request[46 + 32*(FrostAudio.ADDRESS_LENGTH+64)] ^= 1;
      reject(() -> WaveHandshake.parse(request,now));
      byte[] reply = b.accept(h.protocol());
      byte[] signed = bob.handshake(right,1440,h,now,reply);
      WaveHandshake r = WaveHandshake.parse(signed,now);
      r.validate(h.pending(),now);
      check(r.reply && Arrays.equals(reply,r.protocol()));
      byte[] pending = a.save();
      byte[] corrupt = reply.clone();
      corrupt[corrupt.length-1] ^= 1;
      reject(() -> SignalChannel.restore(pending).finish(corrupt));
      a = SignalChannel.restore(pending);
      a.finish(r.protocol());
      reject(() -> SignalChannel.restore(b.save()).finish(reply));
    }

    Phone alice = new Phone("alice",now+86400000L,a), bob = new Phone("bob",now+86400000L,b);
    reject(() -> new SecureChat(alice.state,"alice",now-1));
    alice.read(bob.send("before receipt"),"before receipt");
    byte[] first = alice.send("first"), next = alice.send("second");
    check(!Arrays.equals(first,next));
    Ice inner = Ice.parse(next,false);
    inner.payload[inner.payload.length-1] ^= 1;
    reject(() -> bob.read(Ice.encode(Ice.MESSAGE,inner.payload,false),"second"));
    bob.read(next,"second");
    bob.read(first,"first");
    reject(() -> bob.read(next,"second"));
    for (int i=0;i<6;i++) {
      alice.read(bob.send("❄"+i),"❄"+i);
      bob.read(alice.send("reply"+i),"reply"+i);
    }
    System.out.println("PASS signed 4s Wave, Signal PQXDH, bidirectional ratchet, restore, reorder and rejection");
    // A worker can open a snapshot and then be delayed past expiration.
    // This object must not encrypt, decrypt, start/continue OTR or save.
    long[] time = {now};
    SecureChat expiring = new SecureChat(alice.state,"expired-vector",now+1,() -> time[0]);
    byte[] incoming = bob.send("delayed for expiration test");
    time[0] = now+1;
    reject(() -> expiring.send("expired outgoing",15));
    reject(() -> expiring.receive(Ice.parse(incoming,false)));
    reject(() -> expiring.beginOtr());
    reject(() -> expiring.continueOtr(Ice.parse(incoming,false)));
    reject(() -> expiring.snapshot());
    check(expiring.status().equals("Session expired"));
    // Force the clock to expire between the first and final check.
    int[] calls = {0};
    SecureChat lateSend = new SecureChat(alice.state,"late-send-vector",now+1,
        () -> calls[0]++ < 2 ? now : now+1);
    reject(() -> lateSend.send("do not publish a late ciphertext",15));
    calls[0] = 0;
    SecureChat lateCommit = new SecureChat(alice.state,"late-commit-vector",now+1,
        () -> calls[0]++ < 2 ? now : now+1);
    reject(() -> lateCommit.snapshot());
    calls[0] = 0;
    SecureChat lateRead = new SecureChat(alice.state,"late-read-vector",now+1,
        () -> calls[0]++ < 2 ? now : now+1);
    reject(() -> lateRead.receive(Ice.parse(incoming,false)));

    // Existing valid snapshot was not changed by expired operations.
    alice.read(incoming,"delayed for expiration test");
    System.out.println("PASS expiry at operation and commit boundary");

    byte[] delayed = bob.send("before upgrade");
    byte[] query = alice.step(null);
    reject(() -> alice.send("no fallback"));
    reject(() -> bob.read(query,"setup"));
    byte[] commit = bob.step(query);
    reject(() -> bob.step(query));
    byte[] key = alice.step(commit);
    byte[] reveal = bob.step(key);
    byte[] signature = alice.step(reveal);
    check(bob.step(signature)==null);
    reject(() -> alice.read(delayed,"before upgrade"));
    check(alice.open().status().contains("OTRv3") && bob.open().status().contains("OTRv3"));
    byte[] combo = alice.send("test 🧊");
    bob.read(combo,"test 🧊");
    alice.read(bob.send("reply"),"reply");
    reject(() -> bob.read(combo,"test 🧊"));
    SecureChat.forget("alice");
    check(alice.open().requiresOtr());
    reject(() -> alice.send("no downgrade on restart"));
    SecureChat.forget("bob");
    System.out.println("PASS OTRv3 inside Signal, two-way messages, replay, mode and restart guards");
  }
}
