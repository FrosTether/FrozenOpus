// FrozenOpus — GPL-3.0-or-later
package org.smssecure.smssecure.crypto;

/** Header candidate only. Neither this recognizer nor a carrier identifies
 * an authenticated peer or authorizes a profile upgrade/downgrade. */
public enum WireProfile {
  FOTR2_SESSION("fotr2-session"),
  FOTR2_SESSION_768("fotr2-session-768"),
  FROZEN_LSG1("frozen-lsg1"),
  FROZEN_ICE1("frozen-ice1"),
  FOTR1_KEY_CONTAINER("fotr1-key-container"),
  UNKNOWN("unknown");

  public final String id;
  WireProfile(String id) { this.id = id; }

  private static boolean starts(byte[] value, int... prefix) {
    if (value == null || value.length < prefix.length) return false;
    for (int i = 0; i < prefix.length; i++) {
      if ((value[i] & 0xff) != prefix[i]) return false;
    }
    return true;
  }

  /** RIFF/WAVE, Ogg and FLAC require an explicitly selected carrier decoder. */
  public static WireProfile identify(byte[] bytes) {
    if (starts(bytes, 'F','O','T','2')) return FOTR2_SESSION;
    if (starts(bytes, 'F','O','T','7')) return FOTR2_SESSION_768;
    if (starts(bytes, 'L','S','G','1')) return FROZEN_LSG1;
    if (starts(bytes, 'I','C','E',1,1)) return FROZEN_ICE1;
    if (starts(bytes, 'F','O','T','R',1,1,1)) return FOTR1_KEY_CONTAINER;
    return UNKNOWN;
  }
}
