/*
 * FrozenOpus — GPL-3.0-or-later. In-memory app gate. Not a message key.
 * Cold start is locked. A background stay of BACKGROUND_LOCK_MS re-locks.
 */
package org.smssecure.smssecure.lock;

public final class FrozenGate {
  /** Re-lock after the process has been in the background this long. */
  public static final long BACKGROUND_LOCK_MS = 60_000L;

  private static volatile boolean locked = true;
  private static volatile long backgroundAt = 0L;

  private FrozenGate() {}

  public static boolean needsUnlock() { return locked; }

  public static void lock() { locked = true; }

  public static void onAuthenticated() { locked = false; }

  public static void onBackground(long nowMs) { backgroundAt = nowMs; }

  public static void onForeground(long nowMs) {
    if (backgroundAt != 0L && nowMs - backgroundAt >= BACKGROUND_LOCK_MS) {
      locked = true;
    }
    backgroundAt = 0L;
  }

  /** JVM tests only. Production starts locked and never calls this. */
  public static void resetForTest() {
    locked = true;
    backgroundAt = 0L;
  }
}
