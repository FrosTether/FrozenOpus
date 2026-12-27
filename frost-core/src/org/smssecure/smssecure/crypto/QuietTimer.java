// FrozenOpus — GPL-3.0-or-later
package org.smssecure.smssecure.crypto;

/** When a quiet conversation's keys are destroyed. */
public final class QuietTimer {
  public static final int DEFAULT = 15, MAX = 1440;
  /** The phone that spoke last closes first. The other waits this much longer, so one closing file is enough. */
  static final long TURN = 120_000L;
  private QuietTimer() {}

  public static boolean valid(int minutes) { return minutes >= 5 && minutes <= MAX && minutes % 5 == 0; }

  /** Unopened messages keep the keys, because nothing else can open them, but never past the session's own end. */
  public static long due(long last, int minutes, boolean spokeLast, int unopened, long end) {
    if (!valid(minutes)) throw new IllegalArgumentException("Quiet time");
    return unopened > 0 ? end : Math.min(end, last + minutes * 60_000L + (spokeLast ? 0 : TURN));
  }
}
