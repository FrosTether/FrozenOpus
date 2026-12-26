package org.smssecure.smssecure.crypto;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Collections;

/**
 * JVM vectors for staged Frost crypto. Bouncy Castle bcprov-jdk15to18 1.80.
 * Long-lived FrostAudio keys do not provide forward secrecy. A replay of the
 * same packet opens again; that is asserted, not hidden.
 */
public final class FrostCryptoVectors {
  private static final byte[] SEED = seed();

  public static void main(String[] args) throws Exception {
    derivedMatchesRfc();
    identityRoundTrip();
    kemRoundTrip();
    kemRejectsBadLengths();
    signatureRoundTrip();
    signatureRejectsTamperAndWrongKey();
    audioRoundTripTamperWrongKeyAndReplay();
    System.out.println("Frost crypto vectors passed");
  }

  private static void derivedMatchesRfc() {
    byte[] got = FrostedMaster.derive(SEED, FrostedMaster.IDENTITY_LABEL, 32);
    expectEq(got, hex("beb19fad9524a48e6f2face40538f0ff7dd817a8e24ee352f3f47df4d7a776e0"),
        "HKDF identity label");
    byte[] audio = FrostedMaster.derive(SEED, "frosted.audio.x25519", 32);
    expectEq(audio, hex("20f9a8a694198d5ca76b540910cfd34f4bdce974427732f7dcde6664e77ba392"),
        "HKDF audio label");
  }

  private static void identityRoundTrip() {
    byte[][] id = FrostedMaster.identity(SEED);
    if (id[0].length != 32 || id[1].length != 32) throw new AssertionError("identity size");
    if ((id[0][0] & 7) != 0 || (id[0][31] & 128) != 0 || (id[0][31] & 64) == 0) {
      throw new AssertionError("X25519 clamp");
    }
    expectEq(id[1], hex("af3b0df4f73f367d7fa132188a9dd4416fc7edde5d3db84516a9bc7080608d66"),
        "identity public");
  }

  private static void kemRoundTrip() {
    byte[][] keys = FrostedPq.generateKeyPair();
    if (keys[0].length != FrostedPq.PUBLIC_KEY_LENGTH) throw new AssertionError("kem pk");
    byte[][] enc = FrostedPq.encapsulate(keys[0]);
    byte[] opened = FrostedPq.decapsulate(keys[1], enc[1]);
    expectEq(opened, enc[0], "kem shared secret");

    byte[][] other = FrostedPq.generateKeyPair();
    byte[] wrong = FrostedPq.decapsulate(other[1], enc[1]);
    if (Arrays.equals(wrong, enc[0])) throw new AssertionError("wrong key opened kem");

    byte[] flipped = enc[1].clone();
    flipped[10] ^= 1;
    byte[] tampered = FrostedPq.decapsulate(keys[1], flipped);
    if (Arrays.equals(tampered, enc[0])) throw new AssertionError("tampered kem matched");
  }

  private static void kemRejectsBadLengths() {
    boolean threw = false;
    try { FrostedPq.encapsulate(new byte[8]); }
    catch (IllegalArgumentException e) { threw = true; }
    if (!threw) throw new AssertionError("short kem key accepted");
    threw = false;
    try { FrostedPq.decapsulate(new byte[32], new byte[8]); }
    catch (IllegalArgumentException e) { threw = true; }
    if (!threw) throw new AssertionError("short kem ciphertext accepted");
  }

  private static void signatureRoundTrip() {
    byte[] pk = FrostedPqIdentity.publicKey(SEED);
    if (pk.length != FrostedPqIdentity.PUBLIC_KEY_LENGTH) throw new AssertionError("mldsa pk");
    byte[] message = "frozenopus-vector".getBytes();
    byte[] sig = FrostedPqIdentity.sign(SEED, message);
    if (!FrostedPqIdentity.verify(pk, message, sig)) throw new AssertionError("verify own sig");
    if (!sha256(pk).equals("91dc389cfaa01470b7f66eee45a4ae9026d154817c754dfe22298b3fa241ffcd")) {
      throw new AssertionError("mldsa pk hash");
    }
    byte[] curve = curve33(SEED);
    if (!FrostedPqIdentity.fotrId(curve, pk).equals("FR-XCMR-2C7T-JQ8B-EGED")) {
      throw new AssertionError("fotr id");
    }
  }

  private static void signatureRejectsTamperAndWrongKey() {
    byte[] pk = FrostedPqIdentity.publicKey(SEED);
    byte[] message = "frozenopus-vector".getBytes();
    byte[] sig = FrostedPqIdentity.sign(SEED, message);
    byte[] other = new byte[32];
    other[0] = 7;
    if (FrostedPqIdentity.verify(FrostedPqIdentity.publicKey(other), message, sig)) {
      throw new AssertionError("wrong key accepted signature");
    }
    byte[] tampered = message.clone();
    tampered[0] ^= 1;
    if (FrostedPqIdentity.verify(pk, tampered, sig)) throw new AssertionError("tampered message verified");
    byte[] badSig = sig.clone();
    badSig[20] ^= 1;
    if (FrostedPqIdentity.verify(pk, message, badSig)) throw new AssertionError("tampered signature verified");
    if (FrostedPqIdentity.verify(new byte[4], message, sig)) throw new AssertionError("short key verified");
  }

  private static void audioRoundTripTamperWrongKeyAndReplay() throws Exception {
    byte[] curveA = curve33(SEED);
    byte[] otherSeed = new byte[32];
    otherSeed[0] = 9;
    byte[] curveB = curve33(otherSeed);
    FrostAudio.Address self = FrostAudio.own(SEED, curveA);
    FrostAudio.Address peer = FrostAudio.own(otherSeed, curveB);
    if (self.encode().length != FrostAudio.ADDRESS_LENGTH) throw new AssertionError("address length");
    byte[] body = "hello-frozen".getBytes();
    byte[] packet = FrostAudio.seal(SEED, self, peer, FrostAudio.KIND_TEXT, 1_700_000_000_000L, body);
    FrostAudio.Message opened = FrostAudio.open(otherSeed, peer, Collections.singletonList(self), packet);
    if (opened.kind != FrostAudio.KIND_TEXT || !Arrays.equals(opened.body, body)) {
      throw new AssertionError("audio open");
    }
    if (opened.sender == null) throw new AssertionError("sender not bound");

    FrostAudio.Message replay = FrostAudio.open(otherSeed, peer, Collections.singletonList(self), packet);
    if (!Arrays.equals(replay.body, body)) throw new AssertionError("replay did not open");

    byte[] flipped = packet.clone();
    flipped[flipped.length - 1] ^= 1;
    boolean rejected = false;
    try {
      FrostAudio.open(otherSeed, peer, Collections.singletonList(self), flipped);
    } catch (FrostAudio.NotForYouException e) {
      rejected = true;
    } catch (GeneralSecurityException e) {
      rejected = true;
    }
    if (!rejected) throw new AssertionError("tampered audio opened");

    boolean wrong = false;
    try {
      FrostAudio.open(SEED, self, Collections.singletonList(peer), packet);
    } catch (FrostAudio.NotForYouException e) {
      wrong = true;
    }
    if (!wrong) throw new AssertionError("wrong recipient opened audio");
    if (!self.fotrId().equals("FR-XCMR-2C7T-JQ8B-EGED")) throw new AssertionError("audio fotr id");
  }

  private static byte[] curve33(byte[] seed) {
    byte[] pub = FrostedMaster.identity(seed)[1];
    byte[] out = new byte[33];
    out[0] = 5;
    System.arraycopy(pub, 0, out, 1, 32);
    return out;
  }

  private static byte[] seed() {
    byte[] s = new byte[32];
    for (int i = 0; i < s.length; i++) s[i] = (byte) i;
    return s;
  }

  private static void expectEq(byte[] got, byte[] want, String why) {
    if (!Arrays.equals(got, want)) {
      throw new AssertionError(why + " got " + toHex(got));
    }
  }

  private static byte[] hex(String s) {
    byte[] out = new byte[s.length() / 2];
    for (int i = 0; i < out.length; i++) {
      out[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  private static String toHex(byte[] b) {
    StringBuilder sb = new StringBuilder();
    for (byte v : b) sb.append(String.format("%02x", v & 255));
    return sb.toString();
  }

  private static String sha256(byte[] data) {
    try { return toHex(MessageDigest.getInstance("SHA-256").digest(data)); }
    catch (GeneralSecurityException e) { throw new AssertionError(e); }
  }
}
