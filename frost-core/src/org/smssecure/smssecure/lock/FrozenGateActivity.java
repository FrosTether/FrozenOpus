/*
 * FrozenOpus — GPL-3.0-or-later.
 * Blocks content until BiometricPrompt succeeds with device-credential fallback,
 * and a Keystore seal/open confirms the app key is usable.
 */
package org.smssecure.smssecure.lock;

import org.smssecure.smssecure.drop.FrostUi;
import android.app.KeyguardManager;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Bundle;
import android.provider.Settings;
import android.view.Gravity;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.biometric.BiometricManager;
import androidx.biometric.BiometricPrompt;
import androidx.core.content.ContextCompat;
import androidx.fragment.app.FragmentActivity;

import org.fossify.messages.R;

import java.security.GeneralSecurityException;
import java.util.Arrays;

public final class FrozenGateActivity extends FragmentActivity {
  private boolean prompting;
  private TextView status;

  @Override
  protected void onCreate(Bundle savedInstanceState) {
    super.onCreate(savedInstanceState);
    getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
    getWindow().setStatusBarColor(Color.BLACK);
    getWindow().setNavigationBarColor(Color.BLACK);

    LinearLayout root = new LinearLayout(this);
    root.setOrientation(LinearLayout.VERTICAL);
    root.setBackgroundColor(FrostUi.BG);
    root.setGravity(Gravity.CENTER);
    root.setPadding(dp(28), dp(40), dp(28), dp(40));
    FrostUi.mark(root);

    TextView title = label(getString(R.string.frozen_gate_title), 26, FrostUi.TEXT, true);
    status = label(getString(R.string.frozen_gate_body), 16, FrostUi.MUTED, false);
    status.setPadding(0, dp(16), 0, dp(24));

    Button action = new Button(this);
    FrostUi.button(action, true);

    root.addView(title);
    root.addView(status);
    root.addView(action);
    android.widget.ScrollView frame = new android.widget.ScrollView(this);
    frame.setFillViewport(true);
    frame.addView(root);
    setContentView(frame);

    KeyguardManager keyguard = (KeyguardManager) getSystemService(KEYGUARD_SERVICE);
    if (keyguard == null || !keyguard.isDeviceSecure()) {
      status.setText(getString(R.string.frozen_gate_enroll));
      action.setText(getString(R.string.frozen_gate_enroll_action));
      action.setOnClickListener(new View.OnClickListener() {
        @Override public void onClick(View v) {
          startActivity(new Intent(Settings.ACTION_SECURITY_SETTINGS));
        }
      });
      return;
    }

    action.setText(getString(R.string.frozen_gate_retry));
    action.setOnClickListener(new View.OnClickListener() {
      @Override public void onClick(View v) { prompt(); }
    });
  }

  @Override
  protected void onResume() {
    super.onResume();
    KeyguardManager keyguard = (KeyguardManager) getSystemService(KEYGUARD_SERVICE);
    if (keyguard != null && keyguard.isDeviceSecure() && FrozenGate.needsUnlock()) {
      prompt();
    }
  }

  @Override
  public void onBackPressed() {
    moveTaskToBack(true);
  }

  private void prompt() {
    if (prompting || isFinishing()) return;
    prompting = true;
    if (android.os.Build.VERSION.SDK_INT < 30) {
      KeyguardManager km = (KeyguardManager) getSystemService(KEYGUARD_SERVICE);
      Intent confirm = km.createConfirmDeviceCredentialIntent(getString(R.string.frozen_gate_title), null);
      if (confirm != null) startActivityForResult(confirm, 7);
      else prompting = false;
      return;
    }
    BiometricPrompt.PromptInfo info = new BiometricPrompt.PromptInfo.Builder()
        .setTitle(getString(R.string.frozen_gate_title))
        .setSubtitle(getString(R.string.frozen_gate_body))
        .setAllowedAuthenticators(
            BiometricManager.Authenticators.BIOMETRIC_STRONG
                | BiometricManager.Authenticators.DEVICE_CREDENTIAL)
        .build();
    BiometricPrompt prompt = new BiometricPrompt(
        this,
        ContextCompat.getMainExecutor(this),
        new BiometricPrompt.AuthenticationCallback() {
          @Override
          public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
            authorized();
          }

          @Override
          public void onAuthenticationError(int errorCode, CharSequence errString) {
            prompting = false;
            if (status != null) status.setText(getString(R.string.frozen_gate_failed));
          }

          @Override
          public void onAuthenticationFailed() {
            if (status != null) status.setText(getString(R.string.frozen_gate_failed));
          }
        });
    prompt.authenticate(info);
  }

  @Override protected void onActivityResult(int request, int result, Intent data) {
    super.onActivityResult(request, result, data);
    if (request != 7) return;
    if (result == RESULT_OK) authorized();
    else { prompting = false; moveTaskToBack(true); }
  }

  private void authorized() {
    prompting = false;
    if (keystoreAgrees()) {
      FrozenGate.onAuthenticated();
      finish();
    } else if (status != null) {
      status.setText(getString(R.string.frozen_gate_keystore));
    }
  }

  /** Fail closed: the UI prompt is not enough without a Keystore round trip. */
  private boolean keystoreAgrees() {
    byte[] canary = new byte[] {1};
    try {
      byte[] opened = FrozenKeystore.open(FrozenKeystore.seal(canary));
      return Arrays.equals(canary, opened);
    } catch (GeneralSecurityException e) {
      return false;
    }
  }

  private TextView label(String text, int sp, int color, boolean bold) {
    TextView view = new TextView(this);
    view.setText(text);
    view.setTextSize(sp);
    view.setTextColor(color);
    view.setGravity(Gravity.CENTER);
    if (bold) view.setTypeface(Typeface.DEFAULT_BOLD);
    return view;
  }

  private int dp(int value) {
    return (int) (value * getResources().getDisplayMetrics().density);
  }
}
