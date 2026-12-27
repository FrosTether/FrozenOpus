package org.smssecure.smssecure.crypto;

import java.nio.file.*;
import java.util.*;

public final class WaveVectors {
  interface Task { void run() throws Exception; }
  static void reject(Task t) {
    try { t.run(); } catch (Exception expected) { return; }
    throw new AssertionError("Accepted invalid input");
  }
  static void require(boolean ok) { if (!ok) throw new AssertionError(); }
  public static void main(String[] args) throws Exception {
    try (FrostDrop a = new FrostDrop(new byte[32]);
         FrostDrop b = new FrostDrop(FrostedPqIdentity.newSeed());
         FrostDrop sa = new FrostDrop(FrostedPqIdentity.newSeed());
         FrostDrop sb = new FrostDrop(FrostedPqIdentity.newSeed());
         FrostDrop c = new FrostDrop(FrostedPqIdentity.newSeed())) {
      for (int beat : new int[]{2, 6, 10}) for (int tone : FrostWave.tones()) {
        byte[] wav = a.invite(beat, tone, 4);
        require(wav.length == 44 + 4 * 4 * 48000);
        require(Arrays.equals(FrostWave.verify(wav).hash(), a.self.hash()));
        require(Arrays.equals(FrostAudioModem.fromWav(wav).payload, a.self.hash()));
        if (tone == 528 && beat == 10) Files.write(Paths.get("build/invite.wav"), wav);
        for (int index : new int[]{4,44,44000,390000,wav.length-1}) {
          wav[index] ^= 1;
          reject(() -> FrostWave.verify(wav));
          wav[index] ^= 1;
        }
      }
      reject(() -> a.invite(10, 528, 3));
      reject(() -> a.invite(10, 528, 121));
      reject(() -> a.invite(42, 528, 4));
      reject(() -> a.invite(2, 99, 4));
      for (int seconds : new int[]{FrostWave.FULL, FrostWave.MAX}) {
        byte[] full = a.invite(6, 963, seconds);
        require(Arrays.equals(FrostWave.verify(full).hash(), a.self.hash()));
        require(Arrays.equals(FrostAudioModem.fromWav(full).payload, a.self.encode()));
      }
      require(!WaveRoute.allowPlain(true,false));
      require(WaveRoute.allowPlain(true,true) && WaveRoute.allowPlain(false,false));
      for (String label : new String[]{WaveRoute.REQUEST,WaveRoute.REPLY,WaveRoute.MESSAGE}) {
        require(WaveRoute.incoming(label,true,true,true,1));
        require(!WaveRoute.incoming(label,false,true,true,1));
        require(!WaveRoute.incoming(label,true,false,true,1));
        require(!WaveRoute.incoming(label,true,true,false,1));
        require(!WaveRoute.incoming(label,true,true,true,2));
      }
      require(!WaveRoute.incoming("Hello",true,true,true,1));
      reject(() -> WaveRoute.requireKind(WaveRoute.REQUEST,true,true));
      reject(() -> WaveRoute.requireKind(WaveRoute.REPLY,true,false));
      reject(() -> WaveRoute.requireKind(WaveRoute.MESSAGE,true,false));
      reject(() -> WaveRoute.requireKind(WaveRoute.REQUEST,false,false));
      WaveRoute.requireKind(WaveRoute.REPLY,true,true);
      WaveRoute.requireKind(WaveRoute.REQUEST,true,false);
      WaveRoute.requireKind(WaveRoute.MESSAGE,false,false);
      System.out.println("Wave MMS routing and plaintext guard passed");
      long now = 1800000000000L;
      for (int n = 5; n <= 2040; n += 5) {
        ViewTimer msg = new ViewTimer(ViewTimer.pack("hello/❄",n));
        require(msg.minutes == n && msg.text.equals("hello/❄") && ViewTimer.duration(n) == 60000L*n);
      }
      for (int n : new int[]{0, -5, 6, 2045}) reject(() -> ViewTimer.duration(n));
      reject(() -> new ViewTimer("FVT1/1/hello"));
      byte[] request = a.handshake(sa, 15, null, now);
      WaveHandshake first = WaveHandshake.parse(request, now);
      require(!first.reply && Arrays.equals(first.sender.hash(), a.self.hash()));
      reject(() -> a.handshake(sa, 15, first, now));
      byte[] answer = b.handshake(sb, 15, first, now);
      FrostOpus codec = new FrostOpus(Files.readAllBytes(Paths.get("frost-core/assets/frostopus/carrier.opus")),
          Files.readAllBytes(Paths.get("frost-core/assets/frostopus/carrier.wav")));
      byte[] offer = new byte[8192];
      new Random(7).nextBytes(offer);
      for (byte[] wave : new byte[][]{request, answer, a.handshake(sa, 1440, null, now, offer)}) {
        byte[] small = codec.pack(wave);
        require(small.length < 71000 && Arrays.equals(codec.unpack(small), wave));
        Files.write(Paths.get("build/wave.opus"), small);
        for (int i = 0; i < small.length; i += 997) {
          int at = i;
          small[at] ^= 1;
          reject(() -> WaveHandshake.parse(codec.unpack(small), now));
          small[at] ^= 1;
        }
        // A forged record with a correct file checksum must still fail its signature.
        byte[] packet = codec.unwrap(small);
        for (int i = 4; i < packet.length; i += 1499) {
          byte[] forged = packet.clone();
          forged[i] ^= 1;
          reject(() -> WaveHandshake.parse(codec.unpack(codec.wrap(forged)), now));
        }
      }
      // Simultaneous requests: exactly one side keeps its own.
      byte[] otherRequest = b.handshake(sb, 1440, null, now);
      WaveHandshake left = WaveHandshake.parse(a.handshake(sa, 1440, null, now), now);
      WaveHandshake right = WaveHandshake.parse(otherRequest, now);
      require(right.yieldsTo(left.pending(), now) != left.yieldsTo(right.pending(), now));
      require(!right.yieldsTo(left.pending(), now + 900000L) && !left.yieldsTo(right.pending(), now + 900000L));
      require(!right.yieldsTo(null, now) && !left.yieldsTo(left.pending(), now));
      System.out.println("Small Opus Wave rebuild, forgery and simultaneous request checks passed");
      WaveHandshake second = WaveHandshake.parse(answer, now);
      require(second.reply && Arrays.equals(second.sender.hash(), b.self.hash()));
      // A signed end closes only its own session, and never passes for a handshake.
      byte[] close = codec.unpack(codec.pack(b.closing(sb, first, now)));
      require(Arrays.equals(second.exchange(), first.exchange()));
      require(Arrays.equals(WaveHandshake.verifyClose(close, first.exchange(), now).hash(), b.self.hash()));
      reject(() -> WaveHandshake.parse(close, now));
      reject(() -> WaveHandshake.verifyClose(close, new byte[32], now));
      reject(() -> WaveHandshake.verifyClose(close, first.exchange(), now + 900000L));
      reject(() -> WaveHandshake.verifyClose(request, first.exchange(), now));
      reject(() -> WaveHandshake.verifyClose(answer, first.exchange(), now));
      reject(() -> b.closing(sb, first, now + 900000L));
      close[46 + 32 * 20] ^= 1;
      reject(() -> WaveHandshake.verifyClose(close, first.exchange(), now));
      long end = now + FrostDrop.DAY;
      require(QuietTimer.due(now, 15, true, 0, end) == now + 900000L);
      require(QuietTimer.due(now, 15, false, 0, end) == now + 1020000L);
      require(QuietTimer.due(now, 15, true, 2, end) == end);
      require(QuietTimer.due(now, 1440, false, 0, end) == end);
      for (int n : new int[]{0, 7, 1445}) reject(() -> QuietTimer.due(now, n, true, 0, end));
      System.out.println("Signed session end and quiet timer checks passed");
      reject(() -> a.handshake(sa, 15, second, now));
      reject(() -> second.validate(null, now));
      reject(() -> second.validate(WaveHandshake.parse(a.handshake(sa, 15, null,now), now).pending(),now));
      reject(() -> second.validate(first.pending(), now + FrostDrop.DAY));
      reject(() -> WaveHandshake.parse(request, now + FrostDrop.DAY));
      reject(() -> WaveHandshake.parse(request, now - 300001));
      reject(() -> WaveHandshake.parse(a.invite(10,528,4), now));
      Set<String> used = new HashSet<>();
      FrostDrop.Receipt once = (id, until, t) -> used.add(Arrays.toString(id));
      second.consume(first.pending(), now, once);
      reject(() -> second.consume(first.pending(), now, once));
      reject(() -> WaveHandshake.parse(c.handshake(sa, 15, first,now), now).consume(first.pending(),now,once));
      require(first.expires == now + 900000L && first.expires == second.expires);
      reject(() -> a.handshake(sa, 12, null, now));
      reject(() -> a.handshake(a, 15, null, now));
      reject(() -> WaveHandshake.parse(answer, now + 900000L));
      byte[] privatePacket = sa.seal(second.session, ViewTimer.pack("temporary",2040), now);
      reject(() -> b.open(first.session, privatePacket, now, once));
      reject(() -> c.open(first.session, privatePacket, now, once));
      ViewTimer opened = new ViewTimer(sb.open(first.session, privatePacket, now, once));
      require(opened.minutes == 2040 && opened.text.equals("temporary"));
      request[46] ^= 1;
      reject(() -> WaveHandshake.parse(request, now));
      System.out.println("Signed Wave handshake, binding, expiry and replay checks passed");
      byte[] packet = a.seal(b.self, " ❄ ", now);
      byte[] ice = Ice.encode(Ice.MESSAGE, packet, false);
      require(Arrays.equals(Ice.parse(ice, false).payload, packet));
      for (int i : new int[]{0,3,4,5,6,7,8,11,12,ice.length-1}) {
        ice[i] ^= 1; reject(() -> Ice.parse(ice,false)); ice[i] ^= 1;
      }
      reject(() -> Ice.parse(ice, true));
      reject(() -> Ice.encode(2,new byte[0],false));
      reject(() -> Ice.encode(2,new byte[32769],false));
      reject(() -> Ice.parse(Arrays.copyOf(ice,ice.length+1),false));
      Set<String> seen = new HashSet<>();
      FrostDrop.Receipt ledger = (id, until, time) -> seen.add(Arrays.toString(id));
      reject(() -> b.open(c.self, packet, now, ledger));
      reject(() -> c.open(a.self, packet, now, ledger));
      reject(() -> b.open(a.self, packet, now+FrostDrop.DAY, ledger));
      reject(() -> b.open(a.self, packet, now-300001, ledger));
      reject(() -> a.seal(a.self, "self", now));
      require(seen.isEmpty());
      require(b.open(a.self, packet, now, ledger).equals(" ❄ "));
      reject(() -> b.open(a.self, packet, now, ledger));
      System.out.println("Wave, ICE, sender verification, age and replay vectors passed");
    }
  }
}
