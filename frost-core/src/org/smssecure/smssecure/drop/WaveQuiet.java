// FrozenOpus — GPL-3.0-or-later
package org.smssecure.smssecure.drop;

import android.app.AlarmManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.Uri;
import android.util.AtomicFile;
import android.util.Base64;
import java.io.*;
import java.util.*;
import java.util.concurrent.TimeUnit;
import org.json.JSONException;
import org.json.JSONObject;
import org.smssecure.smssecure.crypto.*;

/**
 * Destroys a quiet conversation's keys, also while the app is closed or locked. Destroying needs no unlock.
 * The closing file is signed when the session starts, while the identity is unlocked, and can only end that session.
 * What is kept here holds no key and no message. All changes run on WaveActivity.WORK.
 */
public final class WaveQuiet extends BroadcastReceiver {
  private static final String PREFS = "wave-quiet", SETTING = "quiet-minutes", CLOSING = "quiet-";

  @Override public void onReceive(Context context, Intent intent) {
    PendingResult result = goAsync();
    Context app = context.getApplicationContext();
    WaveActivity.WORK.execute(() -> {
      try { sweep(app); } finally { result.finish(); }
    });
  }

  private static SharedPreferences prefs(Context app) { return app.getSharedPreferences(PREFS,Context.MODE_PRIVATE); }

  static int minutes(Context app) {
    int saved = app.getSharedPreferences("wave-style",Context.MODE_PRIVATE).getInt(SETTING,QuietTimer.DEFAULT);
    return QuietTimer.valid(saved) ? saved : QuietTimer.DEFAULT;
  }

  static void setMinutes(Context app, int minutes) {
    if (!QuietTimer.valid(minutes)) throw new IllegalArgumentException();
    app.getSharedPreferences("wave-style",Context.MODE_PRIVATE).edit().putInt(SETTING,minutes).apply();
    check(app);
  }

  private static JSONObject load(Context app, String pin) {
    String saved = prefs(app).getString(pin,null);
    if (saved == null) return null;
    try { return new JSONObject(saved); } catch (JSONException damaged) { return null; }
  }

  private static void save(Context app, String pin, JSONObject entry) throws IOException {
    if (!prefs(app).edit().putString(pin,entry.toString()).commit()) throw new IOException();
  }

  private static AtomicFile file(Context app, String pin) {
    return new AtomicFile(new File(app.getNoBackupFilesDir(),CLOSING + pin));
  }

  /** A session is ready. closing is the signed file that ends it. */
  static void start(Context app, String pin, String who, int sim, WaveHandshake wave, byte[] closing) throws Exception {
    AtomicFile f = file(app,pin);
    FileOutputStream out = f.startWrite();
    try { out.write(closing); f.finishWrite(out); }
    catch (IOException e) { f.failWrite(out); throw e; }
    save(app,pin,new JSONObject().put("who",who).put("sim",sim).put("end",wave.expires)
        .put("peer",text(wave.sender.hash())).put("ref",text(wave.exchange()))
        .put("last",System.currentTimeMillis()).put("mine",!wave.reply).put("unopened",0).put("closed",false));
    schedule(app);
  }

  private static String text(byte[] bytes) { return Base64.encodeToString(bytes,Base64.NO_WRAP); }

  static void forget(Context app, String pin) {
    prefs(app).edit().remove(pin).commit();
    file(app,pin).delete();
  }

  static void sent(Context app, String pin) throws Exception {
    JSONObject entry = load(app,pin);
    if (entry == null) return;
    save(app,pin,entry.put("last",System.currentTimeMillis()).put("mine",true));
    schedule(app);
  }

  static void opened(Context app, String pin, DropStore store) throws Exception {
    JSONObject entry = load(app,pin);
    if (entry == null) return;
    int left = Math.max(0,entry.getInt("unopened") - 1);
    if (left == 0 && entry.getBoolean("closed")) { store.end(); return; }
    save(app,pin,entry.put("last",System.currentTimeMillis()).put("mine",false).put("unopened",left));
    schedule(app);
  }

  static int unopened(Context app, String pin) {
    JSONObject entry = load(app,pin);
    return entry == null ? 0 : entry.optInt("unopened");
  }

  /** The other phone ended this session. The keys only remain for messages that arrived before that. */
  static boolean closed(Context app, String pin) {
    JSONObject entry = load(app,pin);
    return entry != null && entry.optBoolean("closed");
  }

  public static int waiting(Context context, String who) {
    try { return unopened(context.getApplicationContext(),new DropStore(context,"sms:" + who).pin); }
    catch (Exception e) { return 0; }
  }

  /** Called on a background thread for each received MMS, also while the app is locked. Shows and opens nothing. */
  public static void incoming(Context context, String address, String caption, int people, Uri part) {
    boolean message = WaveRoute.MESSAGE.equals(caption), close = WaveRoute.CLOSE.equals(caption);
    if ((!message && !close) || people != 1 || part == null) return;
    Context app = context.getApplicationContext();
    try {
      WaveActivity.WORK.submit(() -> {
        String who = WaveTransport.number(app,address);
        if (who.isEmpty()) return null;
        DropStore store = new DropStore(app,"sms:" + who);
        JSONObject entry = load(app,store.pin);
        if (entry == null) return null;
        if (message) {
          save(app,store.pin,entry.put("last",System.currentTimeMillis()).put("mine",false)
              .put("unopened",entry.getInt("unopened") + 1));
        } else {
          FrostAudio.Address signer = WaveHandshake.verifyClose(WaveTransport.codec(app).unpack(read(app,part)),
              Base64.decode(entry.getString("ref"),Base64.NO_WRAP),System.currentTimeMillis());
          if (!text(signer.hash()).equals(entry.getString("peer"))) throw new SecurityException();
          if (entry.getInt("unopened") == 0) store.end();
          else save(app,store.pin,entry.put("closed",true));
        }
        schedule(app);
        return null;
      }).get(30,TimeUnit.SECONDS);
    } catch (Exception | LinkageError ignored) { /* Not from this session. The own timer still runs. */ }
  }

  private static byte[] read(Context app, Uri part) throws IOException {
    try (InputStream in = app.getContentResolver().openInputStream(part);
         ByteArrayOutputStream out = new ByteArrayOutputStream()) {
      if (in == null) throw new IOException();
      byte[] chunk = new byte[8192];
      int n;
      while ((n = in.read(chunk)) != -1) {
        if (n == 0 || out.size() + n > FrostOpus.MAX_FILE) throw new IOException();
        out.write(chunk,0,n);
      }
      return out.toByteArray();
    }
  }

  /** Runs overdue closings, for when Android held the alarm back. */
  public static void check(Context context) {
    Context app = context.getApplicationContext();
    WaveActivity.WORK.execute(() -> sweep(app));
  }

  static void sweep(Context app) {
    long now = System.currentTimeMillis();
    for (String pin : new ArrayList<>(prefs(app).getAll().keySet())) {
      JSONObject entry = load(app,pin);
      try {
        if (entry == null) { forget(app,pin); continue; }
        if (now >= due(app,entry)) end(app,pin,new DropStore(app,"sms:" + entry.getString("who")));
      } catch (Exception ignored) { /* Try the others. The session's own end still applies. */ }
    }
    schedule(app);
  }

  private static long due(Context app, JSONObject entry) throws JSONException {
    return QuietTimer.due(entry.getLong("last"),minutes(app),entry.getBoolean("mine"),entry.getInt("unopened"),entry.getLong("end"));
  }

  /** Destroys the keys here first, then tells the other phone if it hasn't already closed or expired. */
  static void end(Context app, String pin, DropStore store) throws Exception {
    JSONObject entry = load(app,pin);
    byte[] closing = null;
    if (entry != null && !entry.getBoolean("closed") && entry.getLong("end") > System.currentTimeMillis()) {
      try { closing = file(app,pin).readFully(); } catch (IOException missing) { /* Destroy without telling. */ }
    }
    store.end();
    if (closing == null) return;
    try { WaveTransport.close(app,entry.getString("who"),entry.getInt("sim"),closing); }
    catch (Exception | LinkageError unsent) { /* The other phone's own timer closes it. */ }
  }

  private static void schedule(Context app) {
    long next = Long.MAX_VALUE;
    for (String pin : prefs(app).getAll().keySet()) {
      JSONObject entry = load(app,pin);
      try { if (entry != null) next = Math.min(next,due(app,entry)); } catch (JSONException ignored) {}
    }
    AlarmManager alarms = app.getSystemService(AlarmManager.class);
    PendingIntent wake = PendingIntent.getBroadcast(app,0,new Intent(app,WaveQuiet.class),
        PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
    if (next == Long.MAX_VALUE) alarms.cancel(wake);
    else alarms.setAndAllowWhileIdle(AlarmManager.RTC_WAKEUP,Math.max(next,System.currentTimeMillis() + 1000),wake);
  }
}
