package org.smssecure.smssecure.lock;

public final class FrozenGateVectors {
  public static void main(String[] args) {
    FrozenGate.resetForTest();
    expect(FrozenGate.needsUnlock(), "cold start is locked");

    FrozenGate.onAuthenticated();
    expect(!FrozenGate.needsUnlock(), "auth clears the lock");

    FrozenGate.onBackground(1_000L);
    FrozenGate.onForeground(1_000L + FrozenGate.BACKGROUND_LOCK_MS - 1);
    expect(!FrozenGate.needsUnlock(), "return inside the window stays open");

    FrozenGate.onBackground(10_000L);
    FrozenGate.onForeground(10_000L + FrozenGate.BACKGROUND_LOCK_MS);
    expect(FrozenGate.needsUnlock(), "return at the window re-locks");

    FrozenGate.onAuthenticated();
    FrozenGate.onForeground(99_000L);
    expect(!FrozenGate.needsUnlock(), "foreground with no background does not lock");
    System.out.println("FrozenGate vectors passed");
  }

  private static void expect(boolean value, String why) {
    if (!value) throw new AssertionError(why);
  }
}
