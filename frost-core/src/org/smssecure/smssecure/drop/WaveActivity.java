// FrozenOpus — GPL-3.0-or-later
package org.smssecure.smssecure.drop;

import android.app.*;
import android.content.*;
import android.graphics.*;
import android.media.MediaPlayer;
import android.net.Uri;
import android.os.Bundle;
import android.security.keystore.UserNotAuthenticatedException;
import android.text.*;
import android.view.*;
import android.widget.*;
import androidx.core.content.FileProvider;

import java.io.*;
import java.util.*;
import java.util.concurrent.*;
import org.smssecure.smssecure.crypto.*;
import org.smssecure.smssecure.lock.*;

/** Separate from Fossify's SMS draft, recipient and send paths. */
public final class WaveActivity extends Activity {
  private static final ExecutorService WORK = Executors.newSingleThreadExecutor();
  private static final int PICK = 41, SMS_ROLE = 42, ORANGE = 0xffff8730;
  private final int[] beats = {10, 6, 2};
  private final int[] tones = FrostWave.tones();
  private LinearLayout body;
  private TextView status, mine, contact, duration, result;
  private EditText draft;
  private Spinner beat, tone;
  private SeekBar length;
  private Button play, send, sms;
  private boolean openInbox;
  private MediaPlayer player;
  private DropStore store;
  private FrostAudio.Address peer;
  private Uri picked;
  private boolean busy, active, loaded;
  private Runnable waiting;
  private SharedPreferences prefs;
  private String who;
  private boolean standalone;

  @Override protected void onCreate(Bundle state) {
    super.onCreate(state);
    who = getIntent().getStringExtra("participant");
    standalone = who == null;
    if (standalone) who = "Offline contact";
    if (who.trim().isEmpty()) { finish(); return; }
    getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
    prefs = getSharedPreferences("wave-style", MODE_PRIVATE);
    ScrollView scroll = new ScrollView(this);
    scroll.setBackgroundColor(Color.BLACK);
    body = new LinearLayout(this);
    body.setOrientation(LinearLayout.VERTICAL);
    body.setPadding(dp(20), dp(48), dp(20), dp(42));
    body.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
    scroll.addView(body);
    setContentView(scroll);
    if (standalone) {
      sms = button(hasSmsRole() ? "Open SMS/MMS inbox" : "Set as default SMS app", v -> requestSmsRole());
      label("Private wave exchange works without the SMS role.", 13, Color.LTGRAY);
    }
    label("Your public wave", 25, ORANGE);
    mine = label("Unlocking…", 15, Color.WHITE);
    label("Stereo headphones · start at low volume", 14, Color.LTGRAY);
    beat = choice(new String[]{"Alpha · 10 Hz", "Theta · 6 Hz", "Delta · 2 Hz"}, "beat", 0);
    String[] names = new String[tones.length];
    for (int i = 0; i < tones.length; i++) names[i] = "Solfeggio · " + tones[i] + " Hz";
    tone = choice(names, "tone", 4);
    duration = label("", 15, Color.WHITE);
    length = new SeekBar(this);
    length.setContentDescription("Wave length in seconds");
    length.setMax(FrostWave.MAX - FrostWave.MIN);
    length.setProgress(prefs.getInt("length", 0));
    length.setOnSeekBarChangeListener(new SeekBar.OnSeekBarChangeListener() {
      public void onStartTrackingTouch(SeekBar v) { stop(); }
      public void onStopTrackingTouch(SeekBar v) {}
      public void onProgressChanged(SeekBar v, int i, boolean user) { describe(); }
    });
    body.addView(length);
    describe();
    LinearLayout actions = new LinearLayout(this);
    actions.setOrientation(LinearLayout.HORIZONTAL);
    body.addView(actions, -1, dp(48));
    play = compact(actions, "Preview", v -> { if (player == null) wave(true); else stop(); });
    compact(actions, "Share wave", v -> wave(false));
    label("Share as a file. Compare safety codes.", 13, Color.LTGRAY);
    label("Frozen exchange", 23, ORANGE);
    contact = label(who, 16, Color.WHITE);
    button("Import wave or encrypted file", v -> {
      if (busy) return;
      if (!loaded) { resumeWork(); return; }
      try {
        startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT)
            .addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"), PICK);
      } catch (ActivityNotFoundException e) { note("No file picker available."); }
    });
    status = label("Compare safety codes before messaging.", 15, ORANGE);
    result = label("", 19, Color.WHITE);
    result.setSaveEnabled(false);
    draft = new EditText(this);
    draft.setHint("Private message");
    draft.setTextColor(Color.WHITE);
    draft.setHintTextColor(Color.LTGRAY);
    draft.setSaveEnabled(false);
    draft.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE |
        InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
    draft.setImeOptions(android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
    draft.setFilters(new InputFilter[]{new InputFilter.LengthFilter(2000)});
    body.addView(draft);
    send = button("Share encrypted .ice", v -> encrypt());
    updatePeer(null);
    label("Experimental · Opens once within 24 hours. No saved private chat history. Ordinary SMS/MMS stays unencrypted.", 14, Color.LTGRAY);
    button(standalone ? "Close" : "Back to SMS/MMS", v -> finish());
  }

  private void describe() {
    int seconds = length.getProgress() + FrostWave.MIN;
    duration.setText(seconds + " seconds · " + (seconds >= FrostWave.FULL
        ? "Full key in sound" : "Fingerprint in sound") + "\nEvery WAV includes your signed public key.");
  }

  private void wave(boolean preview) {
    int i = beat.getSelectedItemPosition(), j = tone.getSelectedItemPosition(), n = length.getProgress();
    if (!loaded) { resumeWork(); return; }
    prefs.edit().putInt("beat", i).putInt("tone", j).putInt("length", n).apply();
    work(() -> {
      try (FrostDrop me = store.unlock()) {
        File file = cache("FrozenWave.wav", me.invite(beats[i], tones[j], n + FrostWave.MIN));
        return () -> { if (preview) listen(file); else share(file, "audio/wav"); };
      }
    });
  }

  private void listen(File f) {
    stop();
    try {
      player = new MediaPlayer();
      player.setDataSource(f.getPath());
      player.setOnCompletionListener(p -> stop());
      player.setOnErrorListener((p, what, extra) -> { stop(); return true; });
      player.setOnPreparedListener(p -> { if (player == p && active) p.start(); });
      player.prepareAsync();
      play.setText("Stop preview");
    } catch (Exception e) { stop(); note("Playback unavailable."); }
  }

  private void stop() {
    if (player != null) { player.release(); player = null; play.setText("Preview"); }
  }

  private void encrypt() {
    String text = draft.getText().toString();
    FrostAudio.Address target = peer;
    if (target == null || text.trim().isEmpty()) { note("Enter a message first."); return; }
    work(() -> {
      try (FrostDrop me = store.unlock()) {
        if (!DropStore.same(target, store.peer())) throw new SecurityException();
        byte[] packet = me.seal(target, text, System.currentTimeMillis());
        File file = cache("Frozen.ice", Ice.encode(Ice.MESSAGE, packet, false));
        return () -> {
          if (share(file, "application/octet-stream") && draft.getText().toString().equals(text))
            draft.setText("");
        };
      }
    });
  }

  private File cache(String name, byte[] bytes) throws IOException {
    File root = new File(getCacheDir(), "waves");
    File dir = new File(root, UUID.randomUUID().toString());
    if (!dir.mkdirs()) throw new IOException();
    File[] old = root.listFiles();
    if (old != null) for (File child : old) {
      if (child.lastModified() < System.currentTimeMillis() - FrostDrop.DAY) {
        new File(child, "FrozenWave.wav").delete();
        new File(child, "Frozen.ice").delete();
        child.delete();
      }
    }
    File file = new File(dir, name);
    try (FileOutputStream out = new FileOutputStream(file)) { out.write(bytes); }
    return file;
  }

  private boolean share(File file, String mime) {
    try {
      Uri uri = FileProvider.getUriForFile(this, getPackageName() + ".provider", file);
      Intent send = new Intent(Intent.ACTION_SEND).setType(mime).putExtra(Intent.EXTRA_STREAM, uri)
          .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
      if ("audio/wav".equals(mime)) {
        send.putExtra(Intent.EXTRA_TEXT, "My public FrozenOpus wave ❄ Save the original WAV, open FrozenOpus → Import wave or encrypted file, then compare safety codes. Get it at https://frosted.finux.tech/");
        send.putExtra(Intent.EXTRA_SUBJECT, "FrozenOpus public wave");
      }
      send.setClipData(ClipData.newRawUri("FrozenOpus", uri));
      startActivity(Intent.createChooser(send, "Share original file"));
      return true;
    } catch (RuntimeException e) { note("Unable to share this file."); return false; }
  }

  @Override protected void onActivityResult(int request, int code, Intent data) {
    super.onActivityResult(request, code, data);
    if (request == SMS_ROLE) {
      openInbox = hasSmsRole();
      if (!openInbox) note("SMS unchanged. Select FrozenOpus under Android Settings → Apps → Default apps → SMS app.");
    }
    if (request == PICK && code == RESULT_OK && data != null && data.getData() != null
        && "content".equals(data.getData().getScheme())) picked = data.getData();
  }

  private boolean hasSmsRole() {
    return getPackageName().equals(android.provider.Telephony.Sms.getDefaultSmsPackage(this));
  }

  private void requestSmsRole() {
    if (FrozenGate.needsUnlock() || !active) return;
    if (hasSmsRole()) { openInbox = true; resumeWork(); return; }
    try {
      if (android.os.Build.VERSION.SDK_INT >= 29) {
        android.app.role.RoleManager roles = getSystemService(android.app.role.RoleManager.class);
        if (roles == null || !roles.isRoleAvailable(android.app.role.RoleManager.ROLE_SMS)) {
          note("This device does not offer the SMS role.");
          return;
        }
        startActivityForResult(roles.createRequestRoleIntent(android.app.role.RoleManager.ROLE_SMS), SMS_ROLE);
      } else {
        startActivityForResult(new Intent(android.provider.Telephony.Sms.Intents.ACTION_CHANGE_DEFAULT)
            .putExtra(android.provider.Telephony.Sms.Intents.EXTRA_PACKAGE_NAME, getPackageName()), SMS_ROLE);
      }
    } catch (RuntimeException e) {
      note("Open Android Settings → Apps → Default apps → SMS app.");
    }
  }

  private Runnable receive(Uri uri) throws Exception {
    byte[] file;
    try (InputStream in = getContentResolver().openInputStream(uri);
         ByteArrayOutputStream buf = new ByteArrayOutputStream()) {
      byte[] chunk = new byte[8192];
      int n;
      while ((n = in.read(chunk)) != -1) {
        if (n == 0 || buf.size() + n > FrostWave.MAX_FILE) throw new IOException();
        buf.write(chunk, 0, n);
      }
      file = buf.toByteArray();
    }
    try (FrostDrop me = store.unlock()) {
      FrostAudio.Address old = store.peer();
      if (file.length > 0 && file[0] == 'R') {
        FrostAudio.Address candidate = FrostWave.verify(file);
        me.checkPeer(candidate);
        return () -> confirm(old, candidate);
      }
      Ice ice = Ice.parse(file, false);
      if (ice.kind != Ice.MESSAGE || old == null || !DropStore.same(old, peer))
        throw new SecurityException();
      String plain = me.open(old, ice.payload, System.currentTimeMillis(), store);
      return () -> {
        result.setText(plain);
        status.setText("Verified · " + old.fotrId() + " · clears when you leave");
        result.post(() -> result.requestRectangleOnScreen(new Rect(0, 0, result.getWidth(), result.getHeight())));
      };
    }
  }

  private void confirm(FrostAudio.Address old, FrostAudio.Address candidate) {
    boolean changed = old != null && !DropStore.same(old, candidate);
    AlertDialog dialog = new AlertDialog.Builder(this)
        .setTitle(changed ? "Key changed for " + who : "Verify " + who)
        .setMessage("Compare all eight groups in person or on a trusted call.\n\n"
            + candidate.fotrId() + "\n" + FrostDrop.safety(candidate)
            + (changed ? "\n\nThis will replace your verified key." : ""))
        .setNegativeButton("Cancel", null)
        .setPositiveButton(changed ? "Codes match · replace" : "Codes match", (d, w) -> work(() -> {
          store.verify(old, candidate);
          return () -> { updatePeer(candidate); status.setText("Verified for encrypted files"); };
        })).create();
    dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
    dialog.show();
  }

  private void updatePeer(FrostAudio.Address next) {
    if (!DropStore.same(peer, next)) { draft.setText(""); result.setText(""); }
    peer = next;
    contact.setText(who + (peer == null ? " · import their wave first" :
        "\nVerified · " + peer.fotrId() + "\n" + FrostDrop.safety(peer)));
    draft.setVisibility(peer == null ? View.GONE : View.VISIBLE);
    send.setVisibility(draft.getVisibility());
  }

  @Override protected void onResume() {
    super.onResume();
    active = true;
    body.post(this::resumeWork);
  }

  private void resumeWork() {
    if (!active || isFinishing() || FrozenGate.needsUnlock()) return;
    if (sms != null) sms.setText(hasSmsRole() ? "Open SMS/MMS inbox" : "Set as default SMS app");
    if (openInbox && hasSmsRole()) {
      openInbox = false;
      startActivity(new Intent().setClassName(this, "org.fossify.messages.activities.MainActivity"));
      return;
    }
    if (waiting != null) { Runnable r = waiting; waiting = null; r.run(); }
    if (busy || !active || isFinishing()) return;
    if (!loaded) {
      work(() -> {
        store = new DropStore(this, standalone ? "offline" : "sms:" + who);
        try (FrostDrop me = store.unlock()) {
          FrostAudio.Address saved = store.peer();
          String code = me.self.fotrId() + "\n" + FrostDrop.safety(me.self);
          return () -> { mine.setText(code); updatePeer(saved); loaded = true; resumeWork(); };
        }
      });
    } else if (picked != null) {
      Uri uri = picked;
      picked = null;
      work(() -> receive(uri));
    }
  }

  @Override protected void onPause() {
    active = false;
    stop();
    if (result != null) { result.setText(""); status.setText("Compare safety codes before messaging."); }
    super.onPause();
  }

  private void work(Callable<Runnable> task) {
    if (busy || !active || FrozenGate.needsUnlock()) return;
    stop();
    busy = true;
    WORK.execute(() -> {
      Runnable callback;
      try { callback = task.call(); }
      catch (UserNotAuthenticatedException e) {
        callback = () -> {
          FrozenGate.lock();
          startActivity(new Intent(this, FrozenGateActivity.class));
          note("Unlock and repeat the action.");
        };
      } catch (Exception e) {
        callback = () -> note(loaded ? "Cannot open or share. Check the file, verified contact, expiry and previous opens."
            : "Could not unlock local keys. Close this screen and try again.");
      }
      Runnable done = callback;
      runOnUiThread(() -> {
        if (isDestroyed() || isFinishing()) return;
        busy = false;
        if (!active || FrozenGate.needsUnlock()) waiting = done;
        else done.run();
      });
    });
  }

  private int dp(int n) { return Math.round(n * getResources().getDisplayMetrics().density); }
  private TextView label(String title, int size, int color) {
    TextView v = new TextView(this);
    v.setText(title); v.setTextSize(size); v.setTextColor(color);
    v.setPadding(0, dp(10), 0, dp(6));
    body.addView(v);
    return v;
  }
  private Spinner choice(String[] items, String name, int fallback) {
    Spinner s = new Spinner(this);
    ArrayAdapter<String> adapter = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item, items);
    adapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
    s.setAdapter(adapter);
    s.setSelection(prefs.getInt(name, fallback));
    body.addView(s, -1, dp(50));
    return s;
  }
  private Button compact(LinearLayout row, String name, View.OnClickListener listener) {
    Button b = new Button(this);
    b.setText(name);
    b.setAllCaps(false);
    b.setTextColor(Color.BLACK);
    b.setBackgroundTintList(android.content.res.ColorStateList.valueOf(ORANGE));
    b.setOnClickListener(listener);
    LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(0, -1, 1);
    params.setMargins(dp(2), 0, dp(2), 0);
    row.addView(b, params);
    return b;
  }

  private Button button(String title, View.OnClickListener click) {
    Button b = new Button(this);
    b.setAllCaps(false); b.setText(title); b.setTextColor(Color.BLACK);
    b.setBackgroundTintList(android.content.res.ColorStateList.valueOf(ORANGE));
    b.setOnClickListener(click);
    body.addView(b, -1, dp(52));
    return b;
  }
  private void note(String text) { Toast.makeText(this, text, Toast.LENGTH_LONG).show(); }
}
