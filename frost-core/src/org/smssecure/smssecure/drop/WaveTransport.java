// FrozenOpus — GPL-3.0-or-later
package org.smssecure.smssecure.drop;

import android.content.Context;
import android.telephony.PhoneNumberUtils;
import android.telephony.TelephonyManager;
import android.telephony.SubscriptionManager;
import java.io.*;
import java.util.Arrays;
import java.util.Locale;
import java.util.function.Consumer;
import org.smssecure.smssecure.crypto.*;
import org.smssecure.smssecure.lock.FrozenGate;

/** No SMS fallback. Only original signed Wave bytes or already sealed ICE enter the MMS stack. */
public final class WaveTransport {
  public static final int FAILED = 0, SENT = 1, REQUESTED = 2, WAITING = 3, OPEN_FIRST = 4;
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

  private static byte[] asset(Context ctx, String type) throws IOException {
    try (InputStream in = ctx.getAssets().open("frostopus/carrier." + type);
         ByteArrayOutputStream out = new ByteArrayOutputStream()) {
      byte[] chunk = new byte[8192];
      int n;
      while ((n = in.read(chunk)) != -1) out.write(chunk,0,n);
      return out.toByteArray();
    }
  }

  static FrostOpus codec(Context ctx) throws IOException {
    return new FrostOpus(asset(ctx,"opus"),asset(ctx,"wav"));
  }

  /** Creates fresh keys, saves them as waiting for a reply and returns the signed WAV. */
  static byte[] request(DropStore store) throws Exception {
    byte[] seed = FrostedPqIdentity.newSeed();
    try (FrostDrop me = store.unlock(); FrostDrop temp = new FrostDrop(seed)) {
      long now = System.currentTimeMillis();
      SignalChannel signal = SignalChannel.create();
      byte[] wave = me.handshake(temp,1440,null,now,signal.offer());
      WaveHandshake parsed = WaveHandshake.parse(wave,now);
      store.end();
      store.saveSession(signal.save(),parsed,true);
      return wave;
    } finally { Arrays.fill(seed,(byte)0); }
  }

  static void queue(Context ctx, String who, int sim, String caption, byte[] payload) throws Exception {
    queue(ctx,who,sim,caption,payload,false);
  }

  /** original sends the full WAV, for a phone whose app can't read the small Opus form. */
  static void queue(Context ctx, String who, int sim, String caption, byte[] payload,
                    boolean original) throws Exception {
    if (FrozenGate.needsUnlock() || who.isEmpty() || !who.equals(number(ctx, who))
        || !SmsStartActivity.isDefault(ctx))
      throw new SecurityException();
    boolean control = WaveRoute.control(caption);
    if (control) {
      WaveHandshake h = WaveHandshake.parse(payload,System.currentTimeMillis());
      WaveRoute.requireKind(caption,true,h.reply);
    } else if (WaveRoute.OTR.equals(caption)) {
      if (Ice.parse(payload,false).kind != Ice.CONTROL) throw new SecurityException();
    } else if (!WaveRoute.MESSAGE.equals(caption) || Ice.parse(payload,false).kind != Ice.MESSAGE) {
      throw new SecurityException();
    }
    int id = sim >= 0 ? sim : SubscriptionManager.getDefaultSmsSubscriptionId();
    if (!control) WaveMms.submit(ctx.getApplicationContext(),who,id,caption,payload,"Frozen.ice","application/octet-stream");
    else if (original) WaveMms.submit(ctx.getApplicationContext(),who,id,caption,payload,"FrozenWave.wav","audio/wav");
    else WaveMms.submit(ctx.getApplicationContext(),who,id,caption,codec(ctx).pack(payload),"FrozenWave.opus","audio/ogg");
  }

  /** Sends the signed end of a session whose keys are already gone. It says nothing private, so no unlock is needed. */
  static void close(Context ctx, String who, int sim, byte[] closing) throws Exception {
    if (who.isEmpty() || !who.equals(number(ctx,who)) || !SmsStartActivity.isDefault(ctx)) throw new SecurityException();
    codec(ctx).unpack(closing);
    int id = sim >= 0 ? sim : SubscriptionManager.getDefaultSmsSubscriptionId();
    WaveMms.submit(ctx.getApplicationContext(),who,id,WaveRoute.CLOSE,closing,"destroy.wav.opus","audio/ogg");
  }

  public static void encrypt(Context context, String who, int sim, String text, Consumer<Integer> callback) {
    Context app = context.getApplicationContext();
    WaveActivity.WORK.execute(() -> {
      int outcome = FAILED;
      try {
        DropStore store = new DropStore(app,"sms:" + who);
        WaveQuiet.sweep(app);
        try (DropStore.Session session = store.session()) {
          if (session != null && session.remote == null) outcome = WAITING;
          else if (session != null && WaveQuiet.closed(app,store.pin)) outcome = OPEN_FIRST;
          else if (session == null) {
            // Known contact without keys: ask for new ones. The draft stays put and is never sent as SMS.
            if (store.peer() == null || !store.hasIdentity()) throw new SecurityException();
            byte[] wave = request(store);
            try { queue(app,who,sim,WaveRoute.REQUEST,wave); }
            catch (Exception failed) { store.end(); throw failed; }
            outcome = REQUESTED;
          } else {
          int minutes = app.getSharedPreferences("wave-style",Context.MODE_PRIVATE)
              .getInt("view-minutes",ViewTimer.DEFAULT);
          byte[] envelope = session.encrypt(text,minutes);
          if (session.end <= System.currentTimeMillis()) throw new SecurityException();
          queue(app,who,sim,WaveRoute.MESSAGE,envelope);
          WaveQuiet.sent(app,store.pin);
          outcome = SENT;
          }
        }
      } catch (Exception | LinkageError ignored) { /* Leave the private draft intact and never call SMS. */ }
      int result = outcome;
      new android.os.Handler(app.getMainLooper()).post(() -> callback.accept(result));
    });
  }
}
