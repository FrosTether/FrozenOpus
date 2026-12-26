/*
 * FrozenOpus — GPL-3.0-or-later.
 * Mandatory device-credential gate and Deacon Edition theme.
 * Installed from App.onCreate. Does not touch the shared SMS provider.
 */
package org.smssecure.smssecure.lock;

import android.app.Activity;
import android.app.Application;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.view.View;
import android.view.WindowManager;

public final class FrozenLock {
  public static final int DEACON_ORANGE = 0xFFFF8730;
  public static final int OLED_BLACK = 0xFF000000;
  public static final int TEXT_WHITE = 0xFFFFFFFF;

  private static final String THEME_PREFS = "frozenopus";
  private static final String THEME_FLAG = "deacon_theme_v1";
  private static final String FOSSIFY_PREFS = "Prefs";

  private static volatile boolean installed;

  private FrozenLock() {}

  public static void install(Application app) {
    applyDeaconTheme(app);
    if (installed) return;
    installed = true;
    app.registerActivityLifecycleCallbacks(new Application.ActivityLifecycleCallbacks() {
      private int started;

      @Override public void onActivityCreated(Activity activity, Bundle savedInstanceState) {
        activity.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        if (!(activity instanceof FrozenGateActivity) && FrozenGate.needsUnlock()) {
          activity.getWindow().getDecorView().setVisibility(View.INVISIBLE);
        }
      }

      @Override public void onActivityStarted(Activity activity) {
        if (started == 0) FrozenGate.onForeground(android.os.SystemClock.elapsedRealtime());
        started++;
      }

      @Override public void onActivityResumed(Activity activity) {
        if (activity instanceof FrozenGateActivity) return;
        if (FrozenGate.needsUnlock()) {
          activity.getWindow().getDecorView().setVisibility(View.INVISIBLE);
          Intent gate = new Intent(activity, FrozenGateActivity.class);
          gate.addFlags(Intent.FLAG_ACTIVITY_REORDER_TO_FRONT);
          activity.startActivity(gate);
        } else {
          activity.getWindow().getDecorView().setVisibility(View.VISIBLE);
        }
      }

      @Override public void onActivityPaused(Activity activity) {}

      @Override public void onActivityStopped(Activity activity) {
        started--;
        if (started <= 0) {
          started = 0;
          FrozenGate.onBackground(android.os.SystemClock.elapsedRealtime());
        }
      }

      @Override public void onActivitySaveInstanceState(Activity activity, Bundle outState) {}

      @Override public void onActivityDestroyed(Activity activity) {}
    });
  }

  /** One-shot Deacon orange / OLED black. Later user color changes are kept. */
  public static void applyDeaconTheme(Context context) {
    SharedPreferences own = context.getSharedPreferences(THEME_PREFS, Context.MODE_PRIVATE);
    if (own.getBoolean(THEME_FLAG, false)) return;
    context.getSharedPreferences(FOSSIFY_PREFS, Context.MODE_PRIVATE).edit()
        .putInt("text_color", TEXT_WHITE)
        .putInt("background_color", OLED_BLACK)
        .putInt("primary_color_2", DEACON_ORANGE)
        .putInt("accent_color", DEACON_ORANGE)
        .putInt("app_icon_color", DEACON_ORANGE)
        .putInt("last_icon_color", DEACON_ORANGE)
        .putInt("custom_text_color", TEXT_WHITE)
        .putInt("custom_background_color", OLED_BLACK)
        .putInt("custom_primary_color", DEACON_ORANGE)
        .putInt("custom_accent_color", DEACON_ORANGE)
        .putInt("custom_app_icon_color", DEACON_ORANGE)
        .putInt("widget_bg_color", OLED_BLACK)
        .putInt("widget_text_color", DEACON_ORANGE)
        .putBoolean("is_using_system_theme", false)
        .putBoolean("is_global_theme_enabled", false)
        .apply();
    own.edit().putBoolean(THEME_FLAG, true).apply();
  }
}
