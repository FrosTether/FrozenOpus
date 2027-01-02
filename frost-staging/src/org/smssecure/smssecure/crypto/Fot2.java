// FrozenOpus — GPL-3.0-or-later
package org.smssecure.smssecure.crypto;

import java.io.Closeable;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.Charset;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.digests.SHA3Digest;
import org.bouncycastle.crypto.engines.ChaCha7539Engine;
import org.bouncycastle.crypto.engines.ChaChaEngine;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithIV;
import org.bouncycastle.math.ec.rfc7748.X25519;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters;

/**
 * fOTR v2 sessions, byte for byte as frost-qore's crates/qoin-fotr speaks them: ML-KEM and X25519 handshake,
 * a hash chain with one key per message, a fresh KEM step whenever the talk changes direction, revealed MAC
 * keys and 256-byte padding. Two suites with their own frame magic and hash domain; a fingerprint belongs to
 * one of them. This is not the Signal session phones use over SMS, and it has had no outside review.
 */
public final class Fot2 implements Closeable {

  public enum Suite {
    KEM1024("FOT2", "FOTR2/", MLKEMParameters.ml_kem_1024, 1568, 1568, 3168),
    KEM768("FOT7", "FOTR2-768/", MLKEMParameters.ml_kem_768, 1184, 1088, 2400);

    final byte[] magic, domain;
    final MLKEMParameters kem;
    final int ek, ct, dk;

    Suite(String magic, String domain, MLKEMParameters kem, int ek, int ct, int dk) {
      this.magic = magic.getBytes(ASCII); this.domain = domain.getBytes(ASCII);
      this.kem = kem; this.ek = ek; this.ct = ct; this.dk = dk;
    }
  }

  private static final Charset ASCII = Charset.forName("US-ASCII");
  private static final int MAX_FRAME = 1 << 20, PAD = 256;
  private static final SecureRandom RANDOM = new SecureRandom();

  /** A long-term key. {@link #secret} is the same bytes the Rust side stores. */
  public static final class Identity {
    final Suite suite;
    private final Keys keys;

    private Identity(Suite suite, Keys keys) { this.suite = suite; this.keys = keys; }

    public static Identity create(Suite suite) { return new Identity(suite, new Keys(suite)); }

    public static Identity restore(Suite suite, byte[] secret) throws GeneralSecurityException {
      if (secret.length != suite.dk + 32) throw new GeneralSecurityException("Identity length");
      byte[] dk = Arrays.copyOf(secret, suite.dk), x = Arrays.copyOfRange(secret, suite.dk, secret.length);
      return new Identity(suite, new Keys(dk, Arrays.copyOfRange(dk, suite.ek - 32, 2 * suite.ek - 32), x));
    }

    public byte[] secret()      { return join(keys.dk, keys.x); }
    public byte[] address()     { return keys.address(); }
    public String fingerprint() { return Fot2.fingerprint(suite, address()); }
  }

  /** An ML-KEM pair and an X25519 key. */
  private static final class Keys {
    final byte[] dk, ek, x, xPublic = new byte[32];

    Keys(Suite suite) {
      MLKEMKeyPairGenerator generator = new MLKEMKeyPairGenerator();
      generator.init(new MLKEMKeyGenerationParameters(RANDOM, suite.kem));
      AsymmetricCipherKeyPair pair = generator.generateKeyPair();
      dk = ((MLKEMPrivateKeyParameters) pair.getPrivate()).getEncoded();
      ek = ((MLKEMPublicKeyParameters) pair.getPublic()).getEncoded();
      x  = new byte[32];
      RANDOM.nextBytes(x);
      X25519.scalarMultBase(x, 0, xPublic, 0);
    }

    Keys(byte[] dk, byte[] ek, byte[] x) {
      this.dk = dk; this.ek = ek; this.x = x;
      X25519.scalarMultBase(x, 0, xPublic, 0);
    }

    byte[] address() { return join(ek, xPublic); }
    void wipe() { Arrays.fill(dk, (byte) 0); Arrays.fill(x, (byte) 0); }
  }

  // ---- Handshake ----

  /** Dials a peer whose fingerprint we already know. {@code me} names us to them; null stays anonymous. */
  public static Fot2 connect(Suite suite, InputStream in, OutputStream out, String pin, Identity me)
      throws IOException, GeneralSecurityException {
    if (me != null && me.suite != suite) throw new GeneralSecurityException("Identity of another suite");
    byte[] hello = read(suite, in);
    checkAddress(suite, hello);
    if (!MessageDigest.isEqual(fingerprint(suite, hello).getBytes(ASCII), pin.toLowerCase(java.util.Locale.ROOT).getBytes(ASCII))) {
      throw new GeneralSecurityException("This is not the peer you pinned");
    }
    Keys mine = new Keys(suite);
    byte[][] toServer = encapsulate(suite, cut(hello, 0, suite.ek));
    byte[] x1 = agree(mine.x, cut(hello, suite.ek, 32));
    byte[] m1 = join(new byte[] {(byte) (me == null ? 0 : 1)}, mine.ek, mine.xPublic, toServer[1]);
    byte[] hide = kdf(suite, "hide-id", hello, toServer[0], x1, m1);
    if (me != null) {
      byte[] hidden = xor(hide, me.address());
      m1 = join(m1, hidden, kdf(suite, "hide-tag", hide, hidden));
    }
    write(suite, out, m1);

    byte[] m2 = read(suite, in);
    int base = suite.ek + 32 + suite.ct, body = base + (me == null ? 0 : suite.ct);
    if (m2.length != body + 32) throw new GeneralSecurityException("Bad handshake reply");
    byte[] peerEk = cut(m2, 0, suite.ek), peerX = cut(m2, suite.ek, 32);
    byte[] e = decapsulate(suite, mine.dk, cut(m2, suite.ek + 32, suite.ct)), x2 = agree(mine.x, peerX);
    byte[] c = new byte[32], x3 = new byte[32];
    if (me != null) {
      c  = decapsulate(suite, me.keys.dk, cut(m2, base, suite.ct));
      x3 = agree(me.keys.x, peerX);
    }
    byte[] root = kdf(suite, "root", kdf(suite, "transcript", hello, m1, cut(m2, 0, body)), toServer[0], e, c, x1, x2, x3);
    if (!MessageDigest.isEqual(kdf(suite, "confirm", root), cut(m2, body, 32))) {
      throw new GeneralSecurityException("The peer could not prove its key");
    }
    checkKem(suite, peerEk);
    return new Fot2(suite, root, true, mine, peerEk, peerX, hello);
  }

  /** Answers one caller. {@link #peer} is what the caller claims until its first message opens. */
  public static Fot2 accept(Suite suite, InputStream in, OutputStream out, Identity me)
      throws IOException, GeneralSecurityException {
    if (me.suite != suite) throw new GeneralSecurityException("Identity of another suite");
    byte[] hello = me.address();
    write(suite, out, hello);
    byte[] m1 = read(suite, in);
    int base = 1 + suite.ek + 32 + suite.ct, address = suite.ek + 32;
    boolean named = m1.length == base + address + 32 && m1[0] == 1;
    if (!named && !(m1.length == base && m1[0] == 0)) throw new GeneralSecurityException("Bad handshake");
    byte[] peerEk = cut(m1, 1, suite.ek), peerX = cut(m1, 1 + suite.ek, 32);
    byte[] s = decapsulate(suite, me.keys.dk, cut(m1, 1 + suite.ek + 32, suite.ct)), x1 = agree(me.keys.x, peerX);
    byte[] client = null;
    if (named) {
      byte[] hide = kdf(suite, "hide-id", hello, s, x1, cut(m1, 0, base)), hidden = cut(m1, base, address);
      if (!MessageDigest.isEqual(kdf(suite, "hide-tag", hide, hidden), cut(m1, base + address, 32))) {
        throw new GeneralSecurityException("Bad handshake");
      }
      client = xor(hide, hidden);
      checkAddress(suite, client);
    }
    checkKem(suite, peerEk);
    Keys mine = new Keys(suite);
    byte[][] toPeer = encapsulate(suite, peerEk);
    byte[] x2 = agree(mine.x, peerX), m2 = join(mine.ek, mine.xPublic, toPeer[1]), c = new byte[32], x3 = new byte[32];
    if (client != null) {
      byte[][] toClient = encapsulate(suite, cut(client, 0, suite.ek));
      m2 = join(m2, toClient[1]);
      c  = toClient[0];
      x3 = agree(mine.x, cut(client, suite.ek, 32));
    }
    byte[] root = kdf(suite, "root", kdf(suite, "transcript", hello, m1, m2), s, toPeer[0], c, x1, x2, x3);
    write(suite, out, join(m2, kdf(suite, "confirm", root)));
    return new Fot2(suite, root, false, mine, peerEk, peerX, client);
  }

  // ---- Session ----

  private final Suite suite;
  /** The peer's long-term address (ML-KEM key, X25519 key), or null for an anonymous caller. */
  public final byte[] peer;
  private byte[] sendRoot, recvRoot, sendChain, recvChain, peerEk, peerX;
  private Keys mine, before;
  private int sent, received;
  private boolean heard, closed;
  private List<byte[]> reveal = new ArrayList<>();

  Fot2(Suite suite, byte[] root, boolean client, Keys mine, byte[] peerEk, byte[] peerX, byte[] peer) {
    this.suite = suite; this.mine = mine; this.peerEk = peerEk; this.peerX = peerX; this.peer = peer;
    sendRoot  = kdf(suite, client ? "c2s" : "s2c", root);
    recvRoot  = kdf(suite, client ? "s2c" : "c2s", root);
    sendChain = kdf(suite, "chain", sendRoot);
    recvChain = kdf(suite, "chain", recvRoot);
  }

  /** A session from a fixed root key, for the shared test vectors only. */
  static Fot2 fromRoot(Suite suite, byte[] root, boolean client) {
    return new Fot2(suite, root, client, new Keys(suite), new byte[suite.ek], new byte[32], null);
  }

  /** The longest message that fits one frame whatever else the frame has to carry. */
  int maxPlain() {
    return (MAX_FRAME - 42 - (4 + suite.ek + 32 + suite.ct) - 255 * 32) / PAD * PAD - 4;
  }

  public synchronized byte[] seal(byte[] plain) throws GeneralSecurityException {
    open();
    if (plain.length > maxPlain()) throw new GeneralSecurityException("Message too long");
    if (sent == -1) throw new GeneralSecurityException("Too many messages; start a new session");
    boolean turn = heard && sent != 0;
    byte[] head = join(number(sent), new byte[] {(byte) (turn ? 1 : 0)});
    if (turn) {
      byte[][] sealed = encapsulate(suite, peerEk);
      Keys next = new Keys(suite);
      byte[] x = agree(next.x, peerX);
      head = join(head, cut(kdf(suite, "ek-id", peerEk), 0, 4), next.ek, next.xPublic, sealed[1]);
      sendRoot  = kdf(suite, "ratchet", sendRoot, sealed[0], x);
      sendChain = kdf(suite, "chain", sendRoot);
      if (before != null) before.wipe();
      before = mine;
      mine   = next;
    }
    heard = false;
    int count = Math.min(255, reveal.size());
    byte[] tail = new byte[1 + 32 * count];
    tail[0] = (byte) count;
    for (int i = 0; i < count; i++) System.arraycopy(reveal.get(i), 0, tail, 1 + 32 * i, 32);
    reveal = new ArrayList<>();
    head = join(head, tail);

    byte[] key = kdf(suite, "message", sendChain);
    sendChain = kdf(suite, "chain", sendChain);
    sent++;
    byte[] body = Arrays.copyOf(join(number(plain.length), plain), (4 + plain.length + PAD - 1) / PAD * PAD);
    body = xor(kdf(suite, "enc", key), body);
    return join(number(head.length), head, body, kdf(suite, "tag", kdf(suite, "mac", key), head, body));
  }

  /** Opens the next message in order. A forged or replayed one leaves the session as it was. */
  public synchronized byte[] open(byte[] frame) throws GeneralSecurityException {
    open();
    GeneralSecurityException bad = new GeneralSecurityException("Bad fOTR message");
    if (frame.length < 42 || frame.length > MAX_FRAME) throw bad;
    int size = ByteBuffer.wrap(frame).getInt();
    if (size < 6 || size > frame.length - 36) throw bad;
    byte[] head = cut(frame, 4, size), body = cut(frame, 4 + size, frame.length - 36 - size), tag = cut(frame, frame.length - 32, 32);
    if (ByteBuffer.wrap(head).getInt() != received || body.length == 0 || body.length % PAD != 0) {
      throw new GeneralSecurityException("Message out of order or replayed");
    }
    byte[] root = recvRoot, chain = recvChain, nextEk = null, nextX = null;
    int at = 5;
    if (head[4] == 1) {
      int need = 4 + suite.ek + 32 + suite.ct;
      if (head.length < at + need) throw bad;
      byte[] id = cut(head, at, 4);
      Keys used = Arrays.equals(id, cut(kdf(suite, "ek-id", mine.ek), 0, 4)) ? mine
          : before != null && Arrays.equals(id, cut(kdf(suite, "ek-id", before.ek), 0, 4)) ? before : null;
      if (used == null) throw bad;
      nextEk = cut(head, at + 4, suite.ek);
      nextX  = cut(head, at + 4 + suite.ek, 32);
      byte[] secret = decapsulate(suite, used.dk, cut(head, at + 36 + suite.ek, suite.ct));
      root  = kdf(suite, "ratchet", root, secret, agree(used.x, nextX));
      chain = kdf(suite, "chain", root);
      at += need;
    } else if (head[4] != 0) {
      throw bad;
    }
    if (at >= head.length || head.length != at + 1 + 32 * (head[at] & 255)) throw bad;
    byte[] key = kdf(suite, "message", chain), mac = kdf(suite, "mac", key);
    if (!MessageDigest.isEqual(kdf(suite, "tag", mac, head, body), tag)) throw bad;
    if (nextEk != null) checkKem(suite, nextEk);
    byte[] plain = xor(kdf(suite, "enc", key), body);
    int length = ByteBuffer.wrap(plain).getInt();
    if (length < 0 || length > plain.length - 4) throw bad;
    for (int i = 4 + length; i < plain.length; i++) if (plain[i] != 0) throw bad;

    recvRoot  = root;
    recvChain = kdf(suite, "chain", chain);
    if (nextEk != null) { peerEk = nextEk; peerX = nextX; }
    received++;
    heard = true;
    reveal.add(mac);
    return cut(plain, 4, length);
  }

  public void send(OutputStream out, byte[] plain) throws IOException, GeneralSecurityException { write(suite, out, seal(plain)); }
  public byte[] receive(InputStream in) throws IOException, GeneralSecurityException { return open(read(suite, in)); }

  /** Forgets the keys. Neither side can open or write anything in this session again from here. */
  @Override public synchronized void close() {
    closed = true;
    for (byte[] secret : new byte[][] {sendRoot, recvRoot, sendChain, recvChain}) Arrays.fill(secret, (byte) 0);
    mine.wipe();
    if (before != null) before.wipe();
    reveal.clear();
  }

  private void open() throws GeneralSecurityException {
    if (closed) throw new GeneralSecurityException("This session has ended");
  }

  // ---- Frames and primitives ----

  static void write(Suite suite, OutputStream out, byte[] body) throws IOException {
    if (body.length == 0 || body.length > MAX_FRAME) throw new IOException("Frame size");
    out.write(join(suite.magic, number(body.length), body));
    out.flush();
  }

  static byte[] read(Suite suite, InputStream in) throws IOException {
    DataInputStream data = new DataInputStream(in);
    byte[] head = new byte[8];
    data.readFully(head);
    int size = ByteBuffer.wrap(head).getInt(4);
    if (!Arrays.equals(cut(head, 0, 4), suite.magic) || size < 1 || size > MAX_FRAME) throw new IOException("Not a frame of this suite");
    // Grow with what arrives, so a false length costs the sender and not us.
    byte[] body = new byte[Math.min(size, 1 << 16)];
    for (int have = 0; have < size; ) {
      if (have == body.length) body = Arrays.copyOf(body, Math.min(size, body.length * 2));
      int n = data.read(body, have, body.length - have);
      if (n < 0) throw new EOFException();
      have += n;
    }
    return body;
  }

  static String fingerprint(Suite suite, byte[] address) {
    StringBuilder hex = new StringBuilder();
    byte[] hash = kdf(suite, "fingerprint", cut(address, 0, suite.ek), cut(address, suite.ek, 32));
    for (int i = 0; i < 16; i++) hex.append(String.format("%02x", hash[i] & 255));
    return hex.toString();
  }

  static byte[] kdf(Suite suite, String label, byte[]... parts) {
    SHA3Digest hash = new SHA3Digest(256);
    hash.update(suite.domain, 0, suite.domain.length);
    byte[] name = label.getBytes(ASCII), out = new byte[32];
    hash.update(name, 0, name.length);
    for (byte[] part : parts) {
      hash.update(number(part.length), 0, 4);
      hash.update(part, 0, part.length);
    }
    hash.doFinal(out, 0);
    return out;
  }

  /** XChaCha20 with a zero nonce: each key encrypts one message only. */
  private static byte[] xor(byte[] key, byte[] data) {
    int[] state = new int[16], mixed = new int[16];
    byte[] sigma = "expand 32-byte k".getBytes(ASCII);
    ByteBuffer words = ByteBuffer.wrap(join(sigma, key, new byte[16])).order(java.nio.ByteOrder.LITTLE_ENDIAN);
    for (int i = 0; i < 16; i++) state[i] = words.getInt();
    ChaChaEngine.chachaCore(20, state, mixed);
    ByteBuffer sub = ByteBuffer.allocate(32).order(java.nio.ByteOrder.LITTLE_ENDIAN);
    // chachaCore adds its input back at the end; HChaCha20 doesn't.
    for (int i : new int[] {0, 1, 2, 3, 12, 13, 14, 15}) sub.putInt(mixed[i] - state[i]);
    ChaCha7539Engine cipher = new ChaCha7539Engine();
    cipher.init(true, new ParametersWithIV(new KeyParameter(sub.array()), new byte[12]));
    byte[] out = new byte[data.length];
    cipher.processBytes(data, 0, data.length, out, 0);
    return out;
  }

  /** {shared secret, ciphertext} */
  private static byte[][] encapsulate(Suite suite, byte[] ek) throws GeneralSecurityException {
    checkKem(suite, ek);
    SecretWithEncapsulation result = new MLKEMGenerator(RANDOM).generateEncapsulated(new MLKEMPublicKeyParameters(suite.kem, ek));
    return new byte[][] {result.getSecret(), result.getEncapsulation()};
  }

  private static byte[] decapsulate(Suite suite, byte[] dk, byte[] ct) {
    return new MLKEMExtractor(new MLKEMPrivateKeyParameters(suite.kem, dk)).extractSecret(ct);
  }

  private static byte[] agree(byte[] secret, byte[] other) throws GeneralSecurityException {
    byte[] out = new byte[32];
    if (!X25519.calculateAgreement(secret, 0, other, 0, out, 0)) throw new GeneralSecurityException("Weak X25519 key");
    return out;
  }

  /** FIPS 203 input check: every 12-bit coefficient is below 3329. */
  private static void checkKem(Suite suite, byte[] ek) throws GeneralSecurityException {
    if (ek.length != suite.ek) throw new GeneralSecurityException("Key length");
    for (int i = 0; i < suite.ek - 32; i += 3) {
      int a = ek[i] & 255, b = ek[i + 1] & 255, c = ek[i + 2] & 255;
      if ((a | (b & 15) << 8) >= 3329 || (b >> 4 | c << 4) >= 3329) throw new GeneralSecurityException("Malformed ML-KEM key");
    }
  }

  private static void checkAddress(Suite suite, byte[] address) throws GeneralSecurityException {
    if (address.length != suite.ek + 32) throw new GeneralSecurityException("Address length");
    checkKem(suite, cut(address, 0, suite.ek));
  }

  private static byte[] cut(byte[] data, int from, int length) { return Arrays.copyOfRange(data, from, from + length); }
  private static byte[] number(int n) { return ByteBuffer.allocate(4).putInt(n).array(); }

  private static byte[] join(byte[]... parts) {
    int size = 0;
    for (byte[] part : parts) size += part.length;
    ByteBuffer out = ByteBuffer.allocate(size);
    for (byte[] part : parts) out.put(part);
    return out.array();
  }
}
