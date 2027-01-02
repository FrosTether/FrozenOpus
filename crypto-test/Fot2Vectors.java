// FrozenOpus — GPL-3.0-or-later
package org.smssecure.smssecure.crypto;

import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.regex.*;

/** Shared session vectors, attacks on a session, and live talks with the Rust side when its program is given. */
public final class Fot2Vectors {
  interface Work { void run() throws Exception; }

  static void check(boolean ok, String what) { if (!ok) throw new AssertionError(what); }
  static void fails(String what, Work work) {
    try { work.run(); } catch (Exception expected) { return; }
    throw new AssertionError("Accepted: " + what);
  }
  static String hex(byte[] b) { StringBuilder s = new StringBuilder(); for (byte x : b) s.append(String.format("%02x", x & 255)); return s.toString(); }

  static Fot2[] pair(Fot2.Suite suite, Fot2.Identity client) throws Exception {
    Fot2.Identity server = Fot2.Identity.create(suite);
    try (ServerSocket listen = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
      FutureTask<Fot2> answer = new FutureTask<>(() -> { try (Socket s = listen.accept()) { return Fot2.accept(suite, s.getInputStream(), s.getOutputStream(), server); } });
      new Thread(answer).start();
      try (Socket s = new Socket(listen.getInetAddress(), listen.getLocalPort())) {
        Fot2 dialled = Fot2.connect(suite, s.getInputStream(), s.getOutputStream(), server.fingerprint(), client);
        return new Fot2[] {dialled, answer.get(20, TimeUnit.SECONDS)};
      }
    }
  }

  public static void main(String[] args) throws Exception {
    String file = new String(Files.readAllBytes(Paths.get("test-vectors/fot2-session.json")), "UTF-8");
    for (Fot2.Suite suite : Fot2.Suite.values()) {
      String name = suite == Fot2.Suite.KEM768 ? "mlkem768." : "mlkem1024.";
      Map<String, String> want = new HashMap<>();
      for (Matcher m = Pattern.compile('"' + Pattern.quote(name) + "(\\w+)\": \"([0-9a-f]+)\"").matcher(file); m.find(); ) want.put(m.group(1), m.group(2));
      check(want.size() == 6, "Vector file");
      check(hex(Fot2.kdf(suite, "label", "a".getBytes(), new byte[0], "bc".getBytes())).equals(want.get("kdf")), "kdf");
      byte[] address = new byte[suite.ek + 32], root = new byte[32], long300 = new byte[300];
      Arrays.fill(address, 0, suite.ek, (byte) 3);
      Arrays.fill(address, suite.ek, address.length, (byte) 9);
      Arrays.fill(root, (byte) 7);
      Arrays.fill(long300, (byte) 0xab);
      check(Fot2.fingerprint(suite, address).equals(want.get("fingerprint")), "fingerprint");
      Fot2 c = Fot2.fromRoot(suite, root, true), s = Fot2.fromRoot(suite, root, false);
      byte[][] plain = {"hello".getBytes(), {}, long300};
      for (int i = 0; i < 3; i++) {
        byte[] frame = c.seal(plain[i]);
        check(hex(Fot2.kdf(suite, "frame", frame)).equals(want.get("client" + i)), "client frame " + i);
        check(Arrays.equals(s.open(frame), plain[i]), "open " + i);
      }
      check(hex(Fot2.fromRoot(suite, root, false).seal("hello".getBytes())).equals(want.get("server0")), "server frame");

      Fot2.Identity me = Fot2.Identity.create(suite);
      check(Fot2.Identity.restore(suite, me.secret()).fingerprint().equals(me.fingerprint()), "restored identity");
      Fot2[] two = pair(suite, me);
      check(Arrays.equals(two[1].peer, me.address()), "named caller");
      Fot2 a = two[0], b = two[1];
      for (int round = 0; round < 4; round++) {
        byte[] first = a.seal(new byte[] {1}), second = a.seal(new byte[] {2});
        fails("second before first", () -> b.open(second));
        for (int at : new int[] {0, 5, first.length / 2, first.length - 1}) {
          byte[] forged = first.clone();
          forged[at] ^= 1;
          fails("changed byte " + at, () -> b.open(forged));
        }
        check(b.open(first)[0] == 1 && b.open(second)[0] == 2, "in order");
        fails("replay", () -> b.open(first));
        check(Arrays.equals(a.open(b.seal(long300)), long300), "answer");
      }
      // Both write at once; the older keys still open what crossed.
      byte[] x = a.seal(new byte[] {3}), y = b.seal(new byte[] {4});
      check(b.open(x)[0] == 3 && a.open(y)[0] == 4, "crossed");
      a.seal(new byte[0]); // takes the KEM step, so the next two differ in their text only
      check(a.seal(new byte[1]).length == a.seal(new byte[200]).length, "padding");
      fails("too long", () -> a.seal(new byte[a.maxPlain() + 1]));
      a.close();
      fails("closed session writes", () -> a.seal(new byte[1]));
      check(pair(suite, null)[1].peer == null, "anonymous caller");
      fails("another suite's identity", () -> pair(suite == Fot2.Suite.KEM768 ? Fot2.Suite.KEM1024 : Fot2.Suite.KEM768, me));
      if (args.length > 0) rust(args[0], suite);
    }
    System.out.println("PASS FOT2 shared vectors, forgery, replay, order, crossing and close" + (args.length > 0 ? "; live with Rust both ways" : ""));
  }

  private static void rust(String program, Fot2.Suite suite) throws Exception {
    String bits = suite == Fot2.Suite.KEM768 ? "768" : "1024";
    int port;
    try (ServerSocket free = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) { port = free.getLocalPort(); }
    Process serve = new ProcessBuilder(program, bits, "serve", "" + port, "2").redirectError(ProcessBuilder.Redirect.INHERIT).start();
    try (BufferedReader out = new BufferedReader(new InputStreamReader(serve.getInputStream()))) {
      String pin = out.readLine();
      for (Fot2.Identity me : new Fot2.Identity[] {null, Fot2.Identity.create(suite)}) {
        try (Socket s = new Socket(InetAddress.getLoopbackAddress(), port)) {
          s.setSoTimeout(20000);
          Fot2 session = Fot2.connect(suite, s.getInputStream(), s.getOutputStream(), pin, me);
          for (int n = 0; n < 12; n++) {
            byte[] m = new byte[n * 131], got;
            Arrays.fill(m, (byte) n);
            session.send(s.getOutputStream(), m);
            got = session.receive(s.getInputStream());
            check(got.length == m.length + 3 && Arrays.equals(Arrays.copyOfRange(got, 3, got.length), m), "Rust echo " + n);
          }
        }
        check(out.readLine().equals("session turns=12 named=" + (me != null)), "Rust server's view");
      }
      check(serve.waitFor(20, TimeUnit.SECONDS) && serve.exitValue() == 0, "Rust server");
    } finally { serve.destroy(); }

    Fot2.Identity server = Fot2.Identity.create(suite);
    try (ServerSocket listen = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
      listen.setSoTimeout(20000);
      Process dial = new ProcessBuilder(program, bits, "dial", "" + listen.getLocalPort(), server.fingerprint()).redirectError(ProcessBuilder.Redirect.INHERIT).start();
      try (Socket s = listen.accept(); BufferedReader out = new BufferedReader(new InputStreamReader(dial.getInputStream()))) {
        s.setSoTimeout(20000);
        Fot2 session = Fot2.accept(suite, s.getInputStream(), s.getOutputStream(), server);
        for (int n = 0; n < 12; n++) {
          ByteArrayOutputStream reply = new ByteArrayOutputStream();
          reply.write("re:".getBytes());
          reply.write(session.receive(s.getInputStream()));
          session.send(s.getOutputStream(), reply.toByteArray());
        }
        check(out.readLine().equals("dialled turns=12 me=" + Fot2.fingerprint(suite, session.peer)), "Rust client's view");
      } finally { dial.destroy(); }
    }
  }
}
