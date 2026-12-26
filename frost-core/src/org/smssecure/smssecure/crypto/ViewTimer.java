package org.smssecure.smssecure.crypto;

/** A signed message lifetime in five-minute steps. Clock starts on local display. */
public final class ViewTimer {
  public static final int DEFAULT = 15, STEP = 5, MAX = 34 * 60;
  public static long duration(int minutes) {
    if (minutes < STEP || minutes > MAX || minutes % STEP != 0) throw new IllegalArgumentException();
    return minutes * 60000L;
  }
  public static String pack(String text, int minutes) {
    duration(minutes);
    if (text.trim().isEmpty()) throw new IllegalArgumentException();
    return "FVT1/" + minutes + "/" + text;
  }
  public final String text;
  public final int minutes;
  public ViewTimer(String body) {
    int end = body.indexOf('/',5);
    if (!body.startsWith("FVT1/") || end < 6 || end > 9 || end == body.length()-1)
      throw new IllegalArgumentException();
    minutes = Integer.parseInt(body.substring(5,end));
    duration(minutes);
    text = body.substring(end+1);
    if (!pack(text, minutes).equals(body)) throw new IllegalArgumentException();
  }
}
