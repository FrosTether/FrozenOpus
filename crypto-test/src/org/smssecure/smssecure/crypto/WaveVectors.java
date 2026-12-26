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
      long now = 1800000000000L;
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
