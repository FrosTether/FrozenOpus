// SPDX-License-Identifier: AGPL-3.0-only
package org.smssecure.smssecure.crypto;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HexFormat;

/** Uses the same canonical fixture bytes as frost-qore and FrostAIGPT.
 * ICE positives only validate envelope CRC/framing; every fixture is
 * deliberately unauthenticated and must fail the Signal parser. */
public final class WireProfileVectors {
  interface Action { void run() throws Exception; }
  private static boolean accepts(Action action) {
    try { action.run(); return true; }
    catch (Exception expected) { return false; }
  }
  private static void check(boolean pass, String label) {
    if (!pass) throw new AssertionError(label);
  }

  public static void main(String[] args) throws Exception {
    int n = 0;
    for (String line : Files.readAllLines(Path.of("test-vectors/fotr-wire-v2.tsv"))) {
      if (line.isBlank() || line.startsWith("#")) continue;
      String[] row = line.split("\t", -1);
      check(row.length == 6, "fixture columns");
      byte[] bytes = row[5].equals("-") ? new byte[0] : HexFormat.of().parseHex(row[5]);
      check(WireProfile.identify(bytes).id.equals(row[1]), row[0] + " profile");
      check(accepts(() -> Ice.parse(bytes, false)) == row[3].equals("ok"), row[0] + " ICE raw");
      check(accepts(() -> Ice.parse(bytes, true)) == row[4].equals("ok"), row[0] + " ICE Opus");
      // Set up a fresh SignalChannel each time. Known magic is not enough.
      SignalChannel responder = SignalChannel.create();
      check(!accepts(() -> responder.accept(bytes)), row[0] + " Signal offer");
      check(!accepts(() -> SignalChannel.restore(bytes)), row[0] + " Signal snapshot");
      n++;
    }
    check(n == 33, "fixture count");

    // Positive native Signal exchange still works with explicit profile gate.
    SignalChannel a = SignalChannel.create(), b = SignalChannel.create();
    byte[] offer = a.offer();
    check(WireProfile.identify(new byte[]{'F','O','T','7'}).id.equals("fotr2-session-768"), "ML-KEM-768 session profile");
    check(WireProfile.identify(offer) == WireProfile.FROZEN_LSG1, "native signal offer");
    check(!accepts(() -> a.finish(new byte[]{'F','O','T','2',0,0,0,1,7})), "FOT2 wrong finish profile");
    a.finish(b.accept(offer));
    byte[] sent = a.encrypt(new byte[]{42});
    check(WireProfile.identify(sent) == WireProfile.FROZEN_LSG1, "native signal message");
    check(b.decrypt(sent)[0] == 42, "native signal message plaintext");
    System.out.println("PASS " + n + " shared wire profile vectors, ICE raw/Opus framing and Signal foreign/malformed rejection; native Signal exchange");
  }
}
