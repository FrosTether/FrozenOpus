// FrozenOpus — GPL-3.0-or-later
package org.smssecure.smssecure.drop;

import android.content.Context;
import android.provider.Telephony;
import android.telephony.PhoneNumberUtils;
import android.telephony.TelephonyManager;
import android.telephony.SubscriptionManager;
import java.util.Locale;
import java.util.function.Consumer;
import org.smssecure.smssecure.crypto.*;
import org.smssecure.smssecure.lock.FrozenGate;

/** No SMS fallback. Only original signed Wave bytes or already sealed ICE enter the MMS stack. */
public final class WaveTransport {
  private WaveTransport() {}

  public static String number(Context context, String raw) {
    if (raw == null || !raw.matches("[+0-9() .-]+")) return "";
    String normalized = PhoneNumberUtils.normalizeNumber(raw);
    if (!normalized.matches("[+]?[0-9]{7,15}")) return "";
    if (normalized.startsWith("+")) return normalized;
    try {
      String country = context.getSystemService(TelephonyManager.class).getNetworkCountryIso();
      String full = PhoneNumberUtils.formatNumberToE164(normalized, country.toUpperCase(Locale.US));
      if (full != null) return full;
    } catch (RuntimeException ignored) {}
    return normalized;
  }

  public static boolean protectedThread(Context ctx, String who) {
    try {
      return new DropStore(ctx, "sms:" + who).protectedThread();
    } catch (Exception unavailable) { return true; }
  }

  static void queue(Context ctx, String who, int sim, String caption, byte[] payload) throws Exception {
    if (FrozenGate.needsUnlock() || who.isEmpty() || !who.equals(number(ctx, who))
        || !ctx.getPackageName().equals(Telephony.Sms.getDefaultSmsPackage(ctx)))
      throw new SecurityException();
    boolean control = WaveRoute.control(caption);
    if (control) {
      WaveHandshake h = WaveHandshake.parse(payload,System.currentTimeMillis());
      WaveRoute.requireKind(caption,true,h.reply);
    } else if (!WaveRoute.MESSAGE.equals(caption) || Ice.parse(payload,false).kind != Ice.MESSAGE) {
      throw new SecurityException();
    }
    int id = sim >= 0 ? sim : SubscriptionManager.getDefaultSmsSubscriptionId();
    WaveMms.submit(ctx.getApplicationContext(),who,id,caption,payload,control);
  }

  public static void encrypt(Context context, String who, int sim, String text, Consumer<Boolean> callback) {
    Context app = context.getApplicationContext();
    WaveActivity.WORK.execute(() -> {
      boolean ok = false;
      try {
        DropStore store = new DropStore(app,"sms:" + who);
        try (DropStore.Session session = store.session()) {
          if (session == null || session.remote == null) throw new SecurityException();
          int minutes = app.getSharedPreferences("wave-style",Context.MODE_PRIVATE)
              .getInt("view-minutes",ViewTimer.DEFAULT);
          try (FrostDrop local = new FrostDrop(session.seed)) {
            byte[] packet = local.seal(session.remote,ViewTimer.pack(text,minutes),System.currentTimeMillis());
            if (session.end <= System.currentTimeMillis()) throw new SecurityException();
            queue(app,who,sim,WaveRoute.MESSAGE,Ice.encode(Ice.MESSAGE,packet,false));
            ok = true;
          }
        }
      } catch (Exception ignored) { /* Leave the private draft intact and never call SMS. */ }
      boolean queued = ok;
      new android.os.Handler(app.getMainLooper()).post(() -> callback.accept(queued));
    });
  }
}
