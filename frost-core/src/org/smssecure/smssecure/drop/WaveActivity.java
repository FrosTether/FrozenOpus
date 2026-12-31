// FrozenOpus — GPL-3.0-or-later
package org.smssecure.smssecure.drop;

import android.app.*;
import android.content.*;
import android.graphics.*;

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
  static final ExecutorService WORK = Executors.newSingleThreadExecutor();
  private static final int PICK = 41, SMS_ROLE = 42, PICK_IDENTITY = 43, SAVE_IDENTITY = 44, ORANGE = FrostUi.ACCENT;
  private Button request, timer, end, otr, quiet;
  private TextView mode;
  private int minutes;
  private long deadline, sessionEnd;
  private FrostAudio.Address remote;
  private final Runnable tick = new Runnable() {
    public void run() {
      if (deadline == 0) return;
      long left = deadline - android.os.SystemClock.elapsedRealtime();
      if (left <= 0) { clearMessage(); status.setText("Message expired"); return; }
      long seconds = (left + 999) / 1000;
      status.setText(String.format(Locale.US, "Clears in %02d:%02d:%02d", seconds / 3600, seconds / 60 % 60, seconds % 60));
      result.postDelayed(this, Math.min(left,1000));
    }
  };
  private LinearLayout body, section, session;
  private TextView title, subtitle, publicLabel;
  private TextView status, mine, contact, result;
  private EditText draft;
  private Button send, sms;
  private boolean openInbox;

  private DropStore store;
  private FrostAudio.Address peer;
  private Uri picked;
  private String caption;
  private int sim;
  private Button retry, shareOriginal;
  private File lastWave;
  private String lastWaveKind;
  private boolean lastWaveOriginal;
  private boolean busy, active, loaded;
  private Runnable waiting;
  private SharedPreferences prefs;
  private String who;
  private boolean standalone;
  private boolean createRequested, identityChecked;
  private Button createIdentity, restoreIdentity, backupIdentity;
  private Uri backupInput, backupOutput;
  private byte[] pendingBackup;


  @Override protected void onCreate(Bundle state) {
    super.onCreate(state);
    who = getIntent().getStringExtra("participant");
    standalone = who == null;
    if (standalone) who = "Offline contact";
    else {
      sim = getIntent().getIntExtra("sim",-1);
      if (state == null && getIntent().getData() != null) {
        picked = getIntent().getData();
        caption = getIntent().getStringExtra("caption");
        if (!"content".equals(picked.getScheme()) || !"mms".equals(picked.getAuthority())
            || caption == null) { finish(); return; }
      }
    }
    if (who.trim().isEmpty()) { finish(); return; }
    getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
    prefs = getSharedPreferences("wave-style", MODE_PRIVATE);
    ScrollView scroll = new ScrollView(this);
    scroll.setBackgroundColor(FrostUi.BG);
    body = new LinearLayout(this);
    body.setOrientation(LinearLayout.VERTICAL);
    body.setPadding(dp(24), dp(54), dp(24), dp(54));
    section = body;
    body.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
    scroll.addView(body);
    setContentView(scroll);
    FrostUi.mark(body);
    label(standalone ? "FROZSINE   /   PRIVATE WAVE" : "FROZSINE   /   "+who, 12, ORANGE).setLetterSpacing(.09f);
    title = label(standalone ? "Your identity" : "Private conversation", 29, FrostUi.TEXT);
    title.setTypeface(Typeface.DEFAULT_BOLD);
    subtitle = label(standalone ? "Create a key on this phone or restore your .frostchain backup. You can use SMS without a key."
        : "Create or restore your identity first. Send a signed 4-second Wave by MMS to start a private session. Carrier rates apply.",16,FrostUi.MUTED);
    publicLabel = label("PUBLIC ADDRESS",12,ORANGE);
    publicLabel.setLetterSpacing(.09f);
    publicLabel.setVisibility(View.GONE);
    mine = label("",15,FrostUi.TEXT);
    mine.setTypeface(Typeface.MONOSPACE);
    mine.setBackground(FrostUi.panel(this,FrostUi.PANEL,18));
    mine.setPadding(dp(16),dp(16),dp(16),dp(16));
    mine.setVisibility(View.GONE);
    createIdentity = button("Create local identity", v -> {
      if (!active || busy || FrozenGate.needsUnlock()) return;
      createRequested = true; identityChecked = false; resumeWork();
    });
    createIdentity.setVisibility(View.GONE);
    restoreIdentity = button("Restore encrypted identity backup", v -> selectIdentity());
    backupIdentity = button("Back up local identity", v -> backupIdentity());
    FrostUi.button(createIdentity,true);
    restoreIdentity.setVisibility(View.GONE);
    backupIdentity.setVisibility(View.GONE);
    backupIdentity.setEnabled(false);
    label("Your screen lock protects this device. A separate passphrase protects your backup.",14,FrostUi.MUTED);
    session = new LinearLayout(this);
    session.setOrientation(LinearLayout.VERTICAL);
    session.setVisibility(View.GONE);
    body.addView(session,-1,-2);
    section = session;

    contact = label(who, 16, Color.WHITE);
    request = button("Request secure session", v -> startRequest());
    label(standalone ? "Share the original 4-second WAV, then import the signed reply."
        : "Send a signed 4-second Wave by MMS. Open the thread to review the reply. Carrier rates apply.", 14, Color.LTGRAY);
    retry = button("Retry same Wave via MMS", v -> submitLastWave());
    shareOriginal = button("Share original Wave instead", v -> {
      if (!busy && lastWave != null && !FrozenGate.needsUnlock() && sessionEnd > System.currentTimeMillis())
        share(lastWave,"audio/wav");
    });
    retry.setVisibility(View.GONE);
    shareOriginal.setVisibility(View.GONE);
    button("Import wave or encrypted file", v -> {
      if (busy) return;
      if (!loaded) { resumeWork(); return; }
      try {
        startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT)
            .addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"), PICK);
      } catch (ActivityNotFoundException e) { note("No file picker available."); }
    });
    status = label("Compare safety codes before messaging.", 15, ORANGE);
    mode = label("", 15, Color.WHITE);
    otr = button("Add OTRv3", v -> confirmOtr(null));
    end = button("End session", v -> endSession());
    result = label("", 19, Color.WHITE);
    result.setSaveEnabled(false);
    draft = new EditText(this);
    FrostUi.field(draft);
    draft.setHint("Private message");
    draft.setTextColor(Color.WHITE);
    draft.setHintTextColor(Color.LTGRAY);
    draft.setSaveEnabled(false);
    draft.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE |
        InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
    draft.setImeOptions(android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
    draft.setFilters(new InputFilter[]{new InputFilter.LengthFilter(2000)});
    section.addView(draft);
    minutes = prefs.getInt("view-minutes", ViewTimer.DEFAULT);
    timer = button(timerText(), v -> chooseTime());
    if (!standalone) {
      quiet = button(quietText(), v -> chooseTime("Destroy keys when quiet for",WaveQuiet.minutes(this),24,n -> {
        WaveQuiet.setMinutes(this,n);
        quiet.setText(quietText());
      }));
      label("When nobody writes for this long, both phones destroy this chat's keys, even with the app closed. One closing Wave goes out by MMS. The next message waits for new keys. Unopened messages keep their keys for up to 24 hours.",14,Color.LTGRAY);
    }
    send = button(standalone ? "Share encrypted .ice" : "Send encrypted MMS", v -> encrypt());
    FrostUi.button(request,true);
    FrostUi.button(send,true);
    end.setTextColor(0xffffa299);
    showState(null,null,0);
    label("Opens once. Leaving clears the message early. Session keys expire 24 hours after the request. Ordinary SMS/MMS stays unencrypted.", 14, Color.LTGRAY);
    section = body;
    if (standalone) {
      sms = button(hasSmsRole() ? "Open SMS/MMS inbox" : "Set as default SMS app", v -> requestSmsRole());
    }
    button(standalone ? "Close" : "Back to SMS/MMS", v -> finish());
  }

  private void selectIdentity() {
    if (!active || busy || FrozenGate.needsUnlock()) return;
    try {
      startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT)
          .addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"), PICK_IDENTITY);
    } catch (ActivityNotFoundException e) { note("No file picker available."); }
  }

  private interface PassAction { void accept(char[] pass); }

  private void askRecovery(boolean restoring, PassAction action) {
    if (!active || busy || FrozenGate.needsUnlock()) return;
    LinearLayout input = new LinearLayout(this);
    input.setOrientation(LinearLayout.VERTICAL);
    input.setPadding(dp(20),0,dp(20),0);
    EditText pass = new EditText(this);
    pass.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
    pass.setImeOptions(android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
    pass.setSaveEnabled(false);
    pass.setHint("Recovery passphrase");
    FrostUi.field(pass);
    input.addView(pass);
    EditText repeat = new EditText(this);
    repeat.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
    repeat.setImeOptions(android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
    repeat.setSaveEnabled(false);
    FrostUi.field(repeat);
    if (!restoring) { repeat.setHint("Confirm recovery passphrase"); input.addView(repeat); }
    AlertDialog dialog = new AlertDialog.Builder(this)
        .setTitle(restoring ? "Restore FroZSine identity" : "Encrypt identity backup")
        .setMessage(restoring ? "Enter the passphrase for this .frostchain file. Your existing identity stays protected."
            : "Use 15–256 characters. Keep the passphrase separate from the file. Only your identity is backed up.")
        .setView(input).setNegativeButton("Cancel",null).setPositiveButton(restoring?"Restore":"Encrypt",null).create();
    dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
    dialog.setOnDismissListener(d -> { pass.getText().clear(); repeat.getText().clear(); });
    dialog.show();
    dialog.getWindow().setBackgroundDrawable(FrostUi.panel(this,FrostUi.BG,24));
    dialog.getButton(AlertDialog.BUTTON_POSITIVE).setTextColor(ORANGE);
    dialog.getButton(AlertDialog.BUTTON_NEGATIVE).setTextColor(FrostUi.MUTED);
    dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
      if (!active || busy || FrozenGate.needsUnlock()) { dialog.dismiss(); return; }
      if (pass.length()<15 || pass.length()>256) { pass.setError("Use 15–256 characters"); return; }
      char[] value = new char[pass.length()];
      pass.getText().getChars(0,pass.length(),value,0);
      if (!restoring) {
        char[] confirmation=new char[repeat.length()];
        repeat.getText().getChars(0,repeat.length(),confirmation,0);
        boolean match=Arrays.equals(value,confirmation);
        Arrays.fill(confirmation,'\0');
        if(!match){ Arrays.fill(value,'\0'); repeat.setError("Passphrases differ"); return; }
      }
      dialog.dismiss(); action.accept(value);
    });
  }

  private void backupIdentity() {
    if(!loaded || busy || !active || FrozenGate.needsUnlock()) return;
    askRecovery(false, pass -> work(() -> {
      byte[] encrypted;
      try { encrypted=store.backupIdentity(pass); }
      finally { Arrays.fill(pass,'\0'); }
      return () -> {
        if (pendingBackup != null) Arrays.fill(pendingBackup,(byte)0);
        pendingBackup=encrypted;
        try {
          startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT)
              .addCategory(Intent.CATEGORY_OPENABLE).setType("application/octet-stream")
              .putExtra(Intent.EXTRA_TITLE,"FrozenOpus-identity.frostchain"),SAVE_IDENTITY);
        } catch (ActivityNotFoundException e) {
          Arrays.fill(pendingBackup,(byte)0);pendingBackup=null;note("No backup file picker available.");
        }
      };
    }));
  }

  private void restoreFrom(Uri uri) {
    askRecovery(true,pass -> work(() -> {
      try {
        byte[] blob;
        try(InputStream in=getContentResolver().openInputStream(uri)) {
          if(in==null)throw new IOException();
          ByteArrayOutputStream out=new ByteArrayOutputStream(); byte[] chunk=new byte[256];int n;
          while((n=in.read(chunk))!=-1) {
            if(n==0 || out.size()+n>IdentityBackup.SIZE)throw new IOException();
            out.write(chunk,0,n);
          }
          blob=out.toByteArray();
        }
        try {
          if (store == null) store = new DropStore(this,standalone?"offline":"sms:"+who);
          store.restoreIdentity(blob,pass);
        } finally { Arrays.fill(blob,(byte)0); }
        return () -> {
          loaded=false;identityChecked=false;createRequested=false;
          note("Identity restored. Compare the public address.");
          resumeWork();
        };
      } catch (UserNotAuthenticatedException e) {
        throw e;
      } catch (Exception e) {
        return () -> note("Restore refused. Check the recovery passphrase and backup. Existing identity was preserved.");
      } finally { Arrays.fill(pass,'\0'); }
    }));
  }

  private void saveBackup(Uri uri,byte[] encrypted) {
    work(() -> {
      try {
        try(OutputStream out=getContentResolver().openOutputStream(uri,"wt")) {
          if(out==null)throw new IOException();out.write(encrypted);out.flush();
        }
        ByteArrayOutputStream check=new ByteArrayOutputStream();
        try(InputStream in=getContentResolver().openInputStream(uri)){
          if(in==null)throw new IOException();byte[] chunk=new byte[256];int n;
          while((n=in.read(chunk))!=-1){if(n==0||check.size()+n>IdentityBackup.SIZE)throw new IOException();check.write(chunk,0,n);}
        }
        if(!Arrays.equals(encrypted,check.toByteArray()))throw new IOException("readback mismatch");
        return () -> note("Encrypted identity backup saved and read back successfully.");
      } catch(Exception e) {return () -> note("Could not verify the saved backup. Try another location.");}
      finally {Arrays.fill(encrypted,(byte)0);}
    });
  }

  private void clearMessage() {
    deadline = 0;
    result.removeCallbacks(tick);
    result.setText("");
  }

  private String quietText() {
    int n = WaveQuiet.minutes(this);
    return "Destroy keys when quiet for · " + n/60 + " h " + n%60 + " min";
  }

  private String timerText() { return "After opening · " + minutes/60 + " h " + minutes%60 + " min"; }

  private void chooseTime() {
    chooseTime("Clear after opening",minutes,34,n -> {
      minutes = n;
      prefs.edit().putInt("view-minutes",minutes).apply();
      timer.setText(timerText());
    });
  }

  private void chooseTime(String title, int start, int maxHours, java.util.function.IntConsumer save) {
    LinearLayout row = new LinearLayout(this);
    row.setGravity(Gravity.CENTER);
    NumberPicker hours = new NumberPicker(this), part = new NumberPicker(this);
    hours.setMaxValue(maxHours);
    hours.setValue(start / 60);
    hours.setFormatter(i -> i + " h");
    part.setFormatter(i -> i*5 + " min");
    Runnable adjust = () -> {
      part.setMinValue(hours.getValue() == 0 ? 1 : 0);
      part.setMaxValue(hours.getValue() == maxHours ? 0 : 11);
      part.setWrapSelectorWheel(false);
    };
    adjust.run();
    part.setValue(start % 60 / 5);
    hours.setOnValueChangedListener((v,old,next) -> adjust.run());
    for (NumberPicker picker : new NumberPicker[]{hours,part}) {
      picker.setWrapSelectorWheel(false);
      picker.setDescendantFocusability(ViewGroup.FOCUS_BLOCK_DESCENDANTS);
      row.addView(picker,dp(110),dp(160));
    }
    new AlertDialog.Builder(this).setTitle(title).setView(row)
      .setPositiveButton("Set", (d,w) -> {
        save.accept(hours.getValue()*60 + part.getValue()*5);
      }).setNegativeButton("Cancel",null).show();
  }

  private void startRequest() {
    if (!loaded || busy) return;
    if (sessionEnd != 0) {
      new AlertDialog.Builder(this).setTitle("Replace current keys?")
        .setMessage("Earlier encrypted files will no longer open. Send a fresh request to continue.")
        .setPositiveButton("Replace", (d,w) -> issue()).setNegativeButton("Cancel",null).show();
    } else issue();
  }

  private void deliverWave(File file, String kind, boolean original) {
    if (standalone) { share(file,"audio/wav"); return; }
    lastWave = file;
    lastWaveKind = kind;
    lastWaveOriginal = original;
    retry.setVisibility(View.VISIBLE);
    shareOriginal.setVisibility(View.VISIBLE);
    submitLastWave();
  }

  /** Retry the same signed bytes, not a fresh exchange. No automatic resend or plaintext fallback. */
  private void submitLastWave() {
    if (standalone || busy || !active || FrozenGate.needsUnlock() || lastWave == null ||
        !WaveRoute.control(lastWaveKind) || sessionEnd <= System.currentTimeMillis()) return;
    if (!hasSmsRole()) {
      note("FroZSine must be the default SMS app to send this Wave. The request is kept here.");
      return;
    }
    final File file = lastWave;
    final String kind = lastWaveKind;
    final boolean original = lastWaveOriginal;
    work(() -> {
      final byte[] signed;
      try {
        signed = java.nio.file.Files.readAllBytes(file.toPath());
        WaveHandshake handshake = WaveHandshake.parse(signed,System.currentTimeMillis());
        WaveRoute.requireKind(kind,true,handshake.reply);
      } catch (Exception invalid) {
        return () -> note("The saved Wave is missing, expired or invalid. Renew the session before sending.");
      }
      try {
        WaveTransport.queue(this,who,sim,kind,signed,original);
      } catch (Exception failed) {
        return () -> {
          if (lastWave != file) return;
          if (remote == null) status.setText("Wave not confirmed submitted");
          note("Could not submit Wave to MMS. Check SIM, mobile data and SMS app settings. Retry the same Wave or share the original. No plaintext fallback.");
        };
      }
      return () -> {
        if (lastWave != file) return;
        if (remote == null) status.setText("Wave submitted · waiting for signed reply");
        note("Wave submitted to MMS, not confirmed delivered. Check the carrier send status in the thread before retrying.");
      };
    });
  }

  private void issue() {
    work(() -> {
      byte[] bytes = WaveTransport.request(store);
      long until = WaveHandshake.parse(bytes,System.currentTimeMillis()).expires;
      File file = cache("FrozenWave.wav",bytes);
      FrostAudio.Address old = store.peer();
      return () -> { showState(old,null,until); deliverWave(file,WaveRoute.REQUEST,false); };
    });
  }

  private void endSession() {
    new AlertDialog.Builder(this).setTitle("End secure session?")
      .setMessage("This deletes the temporary keys on this device" + (standalone ? "." : " and tells the other phone by MMS.") + " Unopened files will become unreadable.")
      .setPositiveButton("End", (d,w) -> work(() -> {
        if (standalone) store.end(); else WaveQuiet.end(getApplicationContext(),store.pin,store);
        return () -> showState(peer,null,0);
      })).setNegativeButton("Cancel",null).show();
  }

  private void encrypt() {
    String text = draft.getText().toString();
    FrostAudio.Address target = remote;
    int lifetime = minutes;
    if (target == null || text.trim().isEmpty()) { note("Enter a message first."); return; }
    work(() -> {
      try (DropStore.Session session = store.session()) {
        if (session == null || !DropStore.same(target,session.remote)) throw new SecurityException();
        if (!standalone && WaveQuiet.closed(this,store.pin))
          return () -> note("This session was closed. Open the messages waiting in the thread, then renew.");
        byte[] envelope = session.encrypt(text,lifetime);
        if (!standalone) {
          if (session.end <= System.currentTimeMillis()) throw new SecurityException();
          WaveTransport.queue(this,who,sim,WaveRoute.MESSAGE,envelope);
          WaveQuiet.sent(getApplicationContext(),store.pin);
          return () -> {
            if (draft.getText().toString().equals(text)) draft.setText("");
            note("Encrypted MMS submitted");
          };
        }
        File file = cache("Frozen.ice", envelope);
        return () -> {
          if (share(file, "application/octet-stream") && draft.getText().toString().equals(text))
            draft.setText("");
        };
      }
    });
  }

  private void confirmOtr(Ice input) {
    FrostAudio.Address target = remote;
    if (busy || target == null || !loaded) return;
    new AlertDialog.Builder(this)
        .setTitle(input == null ? "Add OTRv3 inside Signal?" : "Continue OTRv3 setup?")
        .setMessage("Finish reading any older messages first. OTR takes five setup files in order. "
            + (standalone ? "Share each reply and import the next file. " :
                "Each step may send one MMS. Carrier charges may apply. Tap the next OTR setup message. ")
            + "If setup fails or the app restarts, renew the Wave to message again.")
        .setNegativeButton("Cancel",null)
        .setPositiveButton(standalone ? "Continue" : "Continue via MMS",(d,w) -> work(() -> {
          try (DropStore.Session s = store.session()) {
            if (s == null || !DropStore.same(target,s.remote)) throw new SecurityException();
            SecureChat chat = s.chat();
            byte[] packet = input == null ? chat.beginOtr() : chat.continueOtr(input);
            s.commit(chat);
            String label = chat.status();
            File file = null;
            if (packet != null) {
              if (standalone) file = cache("Frozen.ice",packet);
              else {
                if (s.end <= System.currentTimeMillis()) throw new SecurityException();
                WaveTransport.queue(this,who,sim,WaveRoute.OTR,packet);
                WaveQuiet.sent(getApplicationContext(),store.pin);
              }
            }
            File reply = file;
            return () -> {
              setMode(label,true);
              if (reply != null) share(reply,"application/octet-stream");
              else note(packet == null ? "OTR connected" : "OTR step submitted to MMS");
            };
          }
        })).show();
  }

  private void setMode(String label, boolean required) {
    mode.setText(label);
    otr.setVisibility(remote != null && !required ? View.VISIBLE : View.GONE);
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
        send.putExtra(Intent.EXTRA_TEXT, "FroZSine Messenger secure session ❄ Save the original WAV, open FroZSine Messenger → Import wave or encrypted file, then compare safety codes. Get it at https://frosted.finux.tech/");
        send.putExtra(Intent.EXTRA_SUBJECT, "FroZSine Messenger public wave");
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
      if (!openInbox) note("SMS unchanged. Select FroZSine Messenger under Android Settings → Apps → Default apps → SMS app.");
    }
    if (request == PICK_IDENTITY && code == RESULT_OK && data != null && data.getData()!=null
        && "content".equals(data.getData().getScheme())) backupInput=data.getData();
    if (request == SAVE_IDENTITY) {
      if(code==RESULT_OK && data!=null && data.getData()!=null && "content".equals(data.getData().getScheme()))
        backupOutput=data.getData();
      else if(pendingBackup!=null) {Arrays.fill(pendingBackup,(byte)0);pendingBackup=null;}
    }
    if (request == PICK && code == RESULT_OK && data != null && data.getData() != null
        && "content".equals(data.getData().getScheme())) picked = data.getData();
  }

  private boolean hasSmsRole() {
    return SmsStartActivity.isDefault(this);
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

  private Runnable receive(Uri uri, String expected) throws Exception {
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
    try (FrostDrop me = store.unlock(); DropStore.Session session = store.session()) {
      FrostAudio.Address old = store.peer();
      long now = System.currentTimeMillis();
      boolean original = file.length > 0 && file[0] == 'R';
      if (original || (file.length > 0 && file[0] == 'O')) {
        WaveHandshake wave = WaveHandshake.parse(original ? file : WaveTransport.codec(this).unpack(file),now);
        WaveRoute.requireKind(expected,true,wave.reply);
        if (wave.protocol().length == 0) throw new SecurityException();
        me.checkPeer(wave.sender);
        wave.validate(session == null ? null : session.pending,now);
        if (!standalone && DropStore.same(old,wave.sender)
            && wave.yieldsTo(session == null ? null : session.pending,now))
          return () -> note("You both asked at once. Your request is being used. Waiting for the reply.");
        int unopened = standalone || wave.reply ? 0 : WaveQuiet.unopened(this,store.pin);
        return () -> {
          if (unopened == 0) { confirm(old,wave,original); return; }
          new AlertDialog.Builder(this).setTitle("Unopened private messages")
              .setMessage("New keys make the messages you haven't opened unreadable. Open them first?")
              .setPositiveButton("Open them first",(d,w) -> finish())
              .setNegativeButton("Use new keys",(d,w) -> confirm(old,wave,original)).show();
        };
      }
      Ice ice = Ice.parse(file,false);
      if (session == null && old != null && ice.kind == Ice.MESSAGE)
        return () -> note("The keys for this message were already destroyed. Ask them to send it again.");
      if (session == null || remote == null ||
          !DropStore.same(remote,session.remote) || !DropStore.same(old,peer)) throw new SecurityException();
      if (ice.kind == Ice.CONTROL) {
        if (expected != null && !WaveRoute.OTR.equals(expected)) throw new SecurityException();
        return () -> confirmOtr(ice);
      }
      WaveRoute.requireKind(expected,false,false);
      if (ice.kind != Ice.MESSAGE) throw new SecurityException();
      {
        SecureChat chat = session.chat();
        ViewTimer message = chat.receive(ice);
        session.commit(chat);
        if (!standalone) WaveQuiet.opened(getApplicationContext(),store.pin,store);
        return () -> {
          clearMessage();
          result.setText(message.text);
          result.post(() -> {
            if (!active || FrozenGate.needsUnlock() || result.length() == 0) { clearMessage(); return; }
            result.requestRectangleOnScreen(new Rect(0,0,result.getWidth(),result.getHeight()),true);
            deadline = android.os.SystemClock.elapsedRealtime() + ViewTimer.duration(message.minutes);
            tick.run();
          });
        };
      }
    }
  }

  private void confirm(FrostAudio.Address old, WaveHandshake wave, boolean original) {
    boolean changed = old != null && !DropStore.same(old,wave.sender);
    // The codes were compared before and this signature is from the same identity. A reply must also
    // match our pending request. A new or changed identity always needs the person.
    if (old != null && !changed && (wave.reply || !standalone)) { accept(old,wave,original); return; }
    AlertDialog dialog = new AlertDialog.Builder(this)
        .setTitle(changed ? "Identity changed" : wave.reply ? "Verify reply" : "Secure session request")
        .setMessage(who + "\n" + wave.sender.fotrId() + "\n" + FrostDrop.safety(wave.sender)
            + "\n\nCompare all eight groups on a trusted call or in person."
            + (changed ? " This replaces the saved identity." : "")
            + (!wave.reply && sessionEnd != 0 ? " Accepting deletes the previous session keys." : ""))
        .setNegativeButton("Decline",null)
        .setPositiveButton(wave.reply ? "Codes match · connect" : (standalone ? "Accept & reply" : "Accept & send MMS"), (d,w) -> accept(old,wave,original)).create();
    dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
    dialog.show();
  }

  private void accept(FrostAudio.Address old, WaveHandshake wave, boolean original) {
    work(() -> {
          try (DropStore.Session current = store.session(); FrostDrop me = store.unlock()) {
            byte[] pending = current == null ? null : current.pending;
            long now = System.currentTimeMillis();
            wave.validate(pending,now);
            if (!DropStore.same(old,store.peer())) throw new SecurityException();
            SignalChannel signal = wave.reply ? SignalChannel.restore(current.state) : SignalChannel.create();
            if (wave.reply) signal.finish(wave.protocol());
            byte[] seed = FrostedPqIdentity.newSeed();
            try (FrostDrop temp = new FrostDrop(seed)) {
              File reply = wave.reply ? null : cache("FrozenWave.wav",me.handshake(temp,1440,wave,now,signal.accept(wave.protocol())));
              wave.consume(pending,System.currentTimeMillis(),store);
              if (!wave.reply) store.end();
              store.verify(old,wave.sender);
              byte[] closing = standalone ? null : WaveTransport.codec(this).pack(me.closing(temp,wave,now));
              store.saveSession(signal.save(),wave,false);
              if (closing != null) WaveQuiet.start(getApplicationContext(),store.pin,who,sim,wave,closing);
              return () -> {
                showState(wave.sender,wave.session,wave.expires);
                if (reply != null) deliverWave(reply,WaveRoute.REPLY,original);
              };
            } finally { Arrays.fill(seed,(byte)0); }
          }
    });
  }

  private final Runnable expiry = () -> {
    if (sessionEnd != 0 && System.currentTimeMillis() >= sessionEnd) {
      sessionEnd = 0;
      lastWave = null;
      lastWaveKind = null;
      retry.setVisibility(View.GONE);
      shareOriginal.setVisibility(View.GONE);
      remote = null;
      setMode("",false);
      draft.setText("");
      for (View v : new View[]{draft,timer,send,end}) v.setVisibility(View.GONE);
      request.setText("Request secure session");
      if (deadline == 0) status.setText("Session expired");
      WORK.execute(() -> { try (DropStore.Session ignored = store.session()) {} catch (Exception ignored) {} });
    }
  };

  private void showState(FrostAudio.Address identity, FrostAudio.Address key, long until) {
    clearMessage();
    draft.setText("");
    lastWave = null;
    lastWaveKind = null;
    retry.setVisibility(View.GONE);
    shareOriginal.setVisibility(View.GONE);
    peer = identity;
    remote = key;
    setMode(key == null ? "" : "Signal ratchet",false);
    sessionEnd = until;
    contact.setText(who + (identity == null ? "" : "\n" + identity.fotrId()));
    status.setText(key != null ? (standalone ? "Verified · Encrypted files" : "Verified · Auto-encryption on") : until != 0 ? "Waiting for a signed reply" : "No active session");
    request.setText(until == 0 ? (standalone ? "Request secure session" : "Send Wave request via MMS") : "Renew with a new Wave");
    end.setVisibility(until == 0 ? View.GONE : View.VISIBLE);
    for (View v : new View[]{draft,timer,send}) v.setVisibility(key == null ? View.GONE : View.VISIBLE);
    body.removeCallbacks(expiry);
    if (until != 0) body.postDelayed(expiry, Math.max(0,until-System.currentTimeMillis()));
  }

  @Override protected void onResume() {
    super.onResume();
    active = true;
    body.post(expiry);
    body.post(this::resumeWork);
  }

  private void resumeWork() {
    if (!active || isFinishing() || FrozenGate.needsUnlock()) return;
    if (sms != null) sms.setText(hasSmsRole() ? "Open SMS/MMS inbox" : "Set as default SMS app");
    if (openInbox && hasSmsRole()) {
      openInbox = false;
      startActivity(new Intent(this, org.fossify.messages.activities.MainActivity.class)
          .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP));
      finish();
      return;
    }
    if (waiting != null) { Runnable r = waiting; waiting = null; r.run(); }
    if (busy || !active || isFinishing()) return;
    if(backupInput!=null){Uri uri=backupInput;backupInput=null;restoreFrom(uri);return;}
    if(backupOutput!=null && pendingBackup!=null){
      Uri uri=backupOutput; byte[] bytes=pendingBackup;backupOutput=null;pendingBackup=null;saveBackup(uri,bytes);return;
    }
    if (!loaded && (!identityChecked || createRequested)) {
      work(() -> {
        store = new DropStore(this, standalone ? "offline" : "sms:" + who);
        if (!store.hasIdentity() && !createRequested) {
          return () -> {
            identityChecked=true;
            createIdentity.setVisibility(View.VISIBLE);
            restoreIdentity.setVisibility(View.VISIBLE);
            request.setEnabled(false);
            // SAF result may have arrived while the initial identity check ran.
            // Process it now; do not silently leave the chosen file queued.
            resumeWork();
          };
        }
        try (FrostDrop me = store.unlock()) {
          FrostAudio.Address saved = store.peer();
          String code = me.self.fotrId() + "\n" + FrostDrop.safety(me.self);
          try (DropStore.Session current = store.session()) {
            FrostAudio.Address key = current == null ? null : current.remote;
            long until = current == null ? 0 : current.end;
            SecureChat chat = key == null ? null : current.chat();
            String label = chat == null ? "" : chat.status();
            boolean required = chat != null && chat.requiresOtr();
            return () -> {
              mine.setText(code);
              mine.setVisibility(View.VISIBLE);
              publicLabel.setVisibility(View.VISIBLE);
              title.setText(standalone ? "Your identity" : "Private conversation");
              subtitle.setText("Compare the full safety code with your contact before accepting a session.");
              restoreIdentity.setVisibility(View.GONE);
              backupIdentity.setVisibility(View.VISIBLE);
              session.setVisibility(View.VISIBLE);
              showState(saved,key,until);
              setMode(label,required);
              loaded = true;
              identityChecked=true;
              createRequested=false;
              createIdentity.setVisibility(View.GONE);
              backupIdentity.setEnabled(true);
              request.setEnabled(true);
              resumeWork();
            };
          }
        }
      });
    } else if (loaded && picked != null) {
      Uri uri = picked;
      picked = null;
      String expected = caption;
      caption = null;
      work(() -> receive(uri,expected));
    }
  }

  @Override protected void onPause() {
    active = false;
    if (result != null && result.length() > 0) { clearMessage(); status.setText("Message cleared"); }
    super.onPause();
  }

  private void work(Callable<Runnable> task) {
    if (busy || !active || FrozenGate.needsUnlock()) return;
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
      } catch (LinkageError e) {
        callback = () -> note("Protocol library unavailable. Private send blocked.");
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
    v.setLineSpacing(dp(2),1f);
    section.addView(v);
    return v;
  }
  @Override protected void onDestroy() {
    if (body != null) body.removeCallbacks(expiry);
    if (pendingBackup != null) { Arrays.fill(pendingBackup,(byte)0); pendingBackup=null; }
    super.onDestroy();
  }

  private Button button(String title, View.OnClickListener click) {
    Button b = new Button(this);
    b.setText(title);
    FrostUi.button(b,false);
    b.setOnClickListener(click);
    section.addView(b);
    return b;
  }
  private void note(String text) { Toast.makeText(this, text, Toast.LENGTH_LONG).show(); }
}
