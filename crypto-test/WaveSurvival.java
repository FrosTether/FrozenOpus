// FrozenOpus — GPL-3.0-or-later
package org.smssecure.smssecure.crypto;

import java.nio.file.*;
import java.util.*;

/** What a recompressed Wave still carries. Run by tools/wave-survival.sh; needs ffmpeg. */
public final class WaveSurvival {
  private static final String[][] CODECS = {
    {"AAC 128k", "m4a", "aac", "128k"}, {"AAC 64k", "m4a", "aac", "64k"}, {"AAC 32k", "m4a", "aac", "32k"},
    {"Opus 64k", "ogg", "libopus", "64k"}, {"Opus 32k", "ogg", "libopus", "32k"}, {"Opus 16k", "ogg", "libopus", "16k"},
  };

  /** Codecs the sound itself must survive. Opus at 16k is measured and reported, not promised. */
  private static boolean promised(String[] codec) { return !codec[0].equals("Opus 16k"); }

  /** FLAC keeps every sample, so a Wave comes back bit for bit and still verifies. Damage to the FLAC doesn't. */
  private static void lossless(byte[] request, Path dir, long now) throws Exception {
    Path in = dir.resolve("in.wav"), flac = dir.resolve("mid.flac"), out = dir.resolve("out.wav");
    Files.write(in, request);
    run("ffmpeg", "-y", "-v", "error", "-i", in.toString(), "-c:a", "flac", "-metadata", "title=renamed", flac.toString());
    String[] unpack = {"ffmpeg", "-y", "-v", "quiet", "-xerror", "-i", flac.toString(), "-map_metadata", "-1", "-fflags", "+bitexact", "-flags:a", "+bitexact", "-c:a", "pcm_s16le", out.toString()};
    run(unpack);
    if (!Arrays.equals(Files.readAllBytes(out), request) || !accepted(Files.readAllBytes(out), now)) throw new AssertionError("FLAC changed the Wave");
    byte[] packed = Files.readAllBytes(flac);
    for (int at : new int[] {packed.length / 3, packed.length / 2, packed.length - 9}) {
      byte[] damaged = packed.clone();
      damaged[at] ^= 1;
      Files.write(flac, damaged);
      Files.deleteIfExists(out);
      int code = new ProcessBuilder(unpack).start().waitFor();
      if (code == 0 && Files.exists(out) && accepted(Files.readAllBytes(out), now)) throw new AssertionError("Damaged FLAC accepted");
    }
    System.out.printf("FLAC: 4-second handshake accepted bit for bit, %d bytes packed; damaged copies rejected%n", packed.length);
  }

  /** Size of SignalChannel.offer(): X25519 and Kyber-1024 prekeys with their signatures. */
  private static final int OFFER = 8 + 6 * 4 + 3 * 33 + 2 * 64 + 1569;

  private static byte[] recompress(byte[] wav, String[] codec, Path dir) throws Exception {
    Path in = dir.resolve("in.wav"), packed = dir.resolve("mid." + codec[1]), out = dir.resolve("out.wav");
    Files.write(in, wav);
    run("ffmpeg", "-y", "-v", "error", "-i", in.toString(), "-c:a", codec[2], "-b:a", codec[3], packed.toString());
    run("ffmpeg", "-y", "-v", "error", "-i", packed.toString(), "-c:a", "pcm_s16le", out.toString());
    return Files.readAllBytes(out);
  }

  private static void run(String... command) throws Exception {
    if (new ProcessBuilder(command).inheritIO().start().waitFor() != 0) throw new AssertionError(command[0]);
  }

  private static boolean accepted(byte[] wave, long now) {
    try { WaveHandshake.parse(wave, now); return true; } catch (Exception rejected) { return false; }
  }

  private static boolean decodes(byte[] wav, byte[] payload) {
    try { return Arrays.equals(FrostAudioModem.fromWav(wav).payload, payload); }
    catch (FrostAudioModem.UnreadableException e) { return false; }
  }

  public static void main(String[] args) throws Exception {
    Path dir = Files.createTempDirectory("wave");
    long now = System.currentTimeMillis();
    byte[] request, offer = new byte[OFFER];
    try (FrostDrop me = new FrostDrop(FrostedPqIdentity.newSeed()); FrostDrop temp = new FrostDrop(FrostedPqIdentity.newSeed())) {
      request = me.handshake(temp, 1440, null, now, offer);
    }
    if (!accepted(request, now)) throw new AssertionError("Original Wave rejected");
    byte[] damaged = request.clone();
    damaged[request.length / 2] ^= 1;
    if (accepted(damaged, now)) throw new AssertionError("Damaged Wave accepted");

    lossless(request, dir, now);

    int fits = 1;
    while (FrostAudioModem.seconds(fits + 1) <= 4) fits++;
    // One post-quantum prekey offer, plus the ML-DSA-87 signature that authenticates it.
    int needed = offer.length + 4627;
    System.out.printf("Handshake Wave: %d bytes, 4 seconds. Original accepted, one changed bit rejected.%n", request.length);
    System.out.printf("Data in the sound itself: %d bytes fit in 4 seconds; signed key offer needs %d bytes, %.0f seconds.%n",
        fits, needed, FrostAudioModem.seconds(needed));
    byte[] small = new byte[fits], full = new byte[needed];
    new Random(1).nextBytes(small);
    new Random(2).nextBytes(full);
    byte[] smallWav = FrostAudioModem.toWav(1, small), fullWav = FrostAudioModem.toWav(1, full);
    List<String> lost = new ArrayList<>();
    for (String[] codec : CODECS) {
      if (accepted(recompress(request, codec, dir), now)) throw new AssertionError("A recompressed Wave changed bytes and must not verify");
      boolean first = decodes(recompress(smallWav, codec, dir), small), second = decodes(recompress(fullWav, codec, dir), full);
      int more = 0;
      for (int seed = 3; seed < 6; seed++) {
        byte[] other = new byte[fits];
        new Random(seed).nextBytes(other);
        if (decodes(recompress(FrostAudioModem.toWav(1, other), codec, dir), other)) more++;
      }
      System.out.printf("%s: 4-second handshake rejected; %d bytes in the sound %s, %d of 3 others decoded; %d bytes in the sound %s%n", codec[0],
          fits, first ? "decoded" : "lost", more, needed, second ? "decoded" : "lost");
      if (promised(codec) && !(first && second && more == 3)) lost.add(codec[0]);
    }
    if (!lost.isEmpty()) throw new AssertionError("Lost after " + lost);
  }
}
