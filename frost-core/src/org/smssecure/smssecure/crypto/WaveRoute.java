// FrozenOpus — GPL-3.0-or-later
package org.smssecure.smssecure.crypto;

/** MMS captions only select a parser. They cannot establish trust or trigger a send. */
public final class WaveRoute {
  public static final String REQUEST = "FrozenOpus - secure request";
  public static final String REPLY = "FrozenOpus - secure reply";
  public static final String MESSAGE = "FrozenOpus - encrypted message";
  public static final String OTR = "FrozenOpus - OTR setup";
  public static final String CLOSE = "FrozenOpus - session closed";
  private WaveRoute() {}

  public static boolean control(String caption) {
    return REQUEST.equals(caption) || REPLY.equals(caption);
  }

  public static boolean incoming(String caption, boolean inboxMms, boolean oneRecipient,
                                 boolean matchingSender, int parts) {
    return inboxMms && oneRecipient && matchingSender && parts == 1
        && (control(caption) || OTR.equals(caption) || MESSAGE.equals(caption));
  }

  public static void requireKind(String caption, boolean wave, boolean reply) {
    if (caption != null && !(wave ? (reply ? REPLY : REQUEST) : MESSAGE).equals(caption))
      throw new SecurityException("Unexpected attachment");
  }

  public static boolean allowPlain(boolean protectedThread, boolean explicitlyPlain) {
    return !protectedThread || explicitlyPlain;
  }
}
