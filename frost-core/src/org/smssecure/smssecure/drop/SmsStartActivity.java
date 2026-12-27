// FroZSine Messenger — GPL-3.0-or-later
package org.smssecure.smssecure.drop;

import android.app.Activity;
import android.app.role.RoleManager;
import android.content.Intent;
import android.graphics.Color;
import android.os.Build;
import android.os.Bundle;
import android.provider.Telephony;
import android.view.Gravity;
import android.view.View;
import android.widget.*;
import org.smssecure.smssecure.lock.FrozenGate;
import android.content.Context;

/** SMS onboarding is independent of the optional Wave key store. */
public final class SmsStartActivity extends Activity {
    private static final int PICK_SMS = 71;
    private TextView status;
    private boolean opening;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setBackgroundColor(FrostUi.BG);
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setGravity(Gravity.CENTER_VERTICAL);
        box.setPadding(dp(26), dp(64), dp(26), dp(52));
        scroll.addView(box);
        setContentView(scroll);
        FrostUi.mark(box);
        text(box, "FroZSine Messenger", 15, FrostUi.ACCENT);
        text(box, "Messages", 34, Color.WHITE).setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
        text(box, "Bring your texts into one inbox. Choose FroZSine as your default SMS app to get started.", 17, Color.LTGRAY);
        action(box, "Set as default SMS app", true, v -> chooseSms());
        status = text(box, "", 15, Color.LTGRAY);
        text(box, "Private conversations", 21, Color.WHITE);
        text(box, "Open a one-to-one text and choose Start encrypted session from the SMS/MMS menu to exchange Waves. Ordinary SMS and MMS are unencrypted.", 16, Color.LTGRAY);
        action(box, "Private Wave and backups", false, v -> {
            if (!FrozenGate.needsUnlock()) startActivity(new Intent(this, WaveActivity.class));
        });
        text(box, "Independent fork of Fossify Messages", 14, Color.LTGRAY);
    }

    private void chooseSms() {
        if (FrozenGate.needsUnlock() || opening) return;
        if (openIfDefault()) return;
        try {
            if (Build.VERSION.SDK_INT >= 29) {
                RoleManager roles = getSystemService(RoleManager.class);
                if (roles == null || !roles.isRoleAvailable(RoleManager.ROLE_SMS)) {
                    status.setText("SMS is unavailable on this device. Private Wave is still available.");
                    return;
                }
                startActivityForResult(roles.createRequestRoleIntent(RoleManager.ROLE_SMS), PICK_SMS);
            } else {
                startActivityForResult(new Intent(Telephony.Sms.Intents.ACTION_CHANGE_DEFAULT)
                        .putExtra(Telephony.Sms.Intents.EXTRA_PACKAGE_NAME, getPackageName()), PICK_SMS);
            }
        } catch (RuntimeException unavailable) {
            status.setText("Choose FroZSine Messenger in Settings → Apps → Default apps → SMS app.");
        }
    }

    public static boolean isDefault(Context c) {
        if (Build.VERSION.SDK_INT >= 29) {
            RoleManager roles = c.getSystemService(RoleManager.class);
            return roles != null && roles.isRoleAvailable(RoleManager.ROLE_SMS)
                    && roles.isRoleHeld(RoleManager.ROLE_SMS);
        }
        return c.getPackageName().equals(Telephony.Sms.getDefaultSmsPackage(c));
    }

    private boolean openIfDefault() {
        if (opening || isFinishing() || FrozenGate.needsUnlock()) return false;
        if (!isDefault(this)) return false;
        opening = true;
        startActivity(new Intent(this, org.fossify.messages.activities.MainActivity.class));
        finish();
        return true;
    }

    @Override protected void onResume() {
        super.onResume();
        if (!openIfDefault()) status.postDelayed(() -> {
            if (!isDestroyed() && hasWindowFocus()) openIfDefault();
        }, 350);
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == PICK_SMS && result != RESULT_OK)
            status.setText("Your SMS app is unchanged. You can try again or use Private Wave.");
    }

    private int dp(int x) { return Math.round(x * getResources().getDisplayMetrics().density); }
    private TextView text(LinearLayout box, String value, int size, int color) {
        TextView t = new TextView(this);
        t.setText(value);
        t.setTextColor(color);
        t.setTextSize(size);
        t.setPadding(0, dp(6), 0, dp(10));
        box.addView(t);
        return t;
    }
    private void action(LinearLayout box, String title, boolean primary, View.OnClickListener listener) {
        Button b = new Button(this);
        b.setText(title);
        FrostUi.button(b,primary);
        b.setOnClickListener(listener);
        box.addView(b);
    }
}
