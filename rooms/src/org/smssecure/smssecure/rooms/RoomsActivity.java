package org.smssecure.smssecure.rooms;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.graphics.Color;
import android.net.Uri;
import android.os.Bundle;
import android.view.WindowManager;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.FrameLayout;
import android.widget.Toast;

import androidx.activity.OnBackPressedCallback;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.fragment.app.FragmentActivity;

import org.smssecure.smssecure.lock.FrozenGate;

import java.io.ByteArrayInputStream;
import java.io.IOException;

/** PIN rooms, people and Spots. The screens are the app's own files, shown in a WebView that can reach nothing else. */
public final class RoomsActivity extends FragmentActivity {
  private static final String HOST = "rooms.invalid";
  private static final int INK = 0xFF0A0A0C, PICTURE = 1;

  private FrameLayout root;
  private FrozenRooms rooms;
  private WebView web;
  private ValueCallback<Uri[]> pendingPicture;

  /** Whether to offer rooms at all. */
  public static boolean ready() { return FrozenRooms.ready(); }

  @Override protected void onCreate(Bundle saved) {
    super.onCreate(saved);
    if (!ready()) { finish(); return; }
    getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
    getWindow().setStatusBarColor(Color.TRANSPARENT);
    root = new FrameLayout(this);
    root.setBackgroundColor(INK);
    setContentView(root);
    // Newer Android draws behind the bars and the keyboard, so make room for them.
    ViewCompat.setOnApplyWindowInsetsListener(root, (v, insets) -> {
      Insets in = insets.getInsets(WindowInsetsCompat.Type.systemBars() | WindowInsetsCompat.Type.displayCutout() | WindowInsetsCompat.Type.ime());
      v.setPadding(in.left, in.top, in.right, in.bottom);
      return WindowInsetsCompat.CONSUMED;
    });
    getOnBackPressedDispatcher().addCallback(this, new OnBackPressedCallback(true) {
      @Override public void handleOnBackPressed() {
        if (web == null) { finish(); return; }
        web.evaluateJavascript("window.frozenBack?window.frozenBack():false", went -> { if (!"true".equals(went)) finish(); });
      }
    });
  }

  /** Nothing is read or connected before the app is unlocked. */
  @Override protected void onResume() {
    super.onResume();
    if (rooms != null || FrozenGate.needsUnlock() || isFinishing()) return;
    rooms = new FrozenRooms(this);
    rooms.whenReady(this::showRooms);
  }

  @Override protected void onDestroy() {
    if (rooms != null) rooms.close();
    if (pendingPicture != null) { pendingPicture.onReceiveValue(null); pendingPicture = null; }
    if (web != null) { root.removeView(web); web.destroy(); web = null; }
    super.onDestroy();
  }

  private void showRooms() {
    if (isFinishing() || isDestroyed() || web != null) return;
    web = new WebView(this);
    web.setBackgroundColor(INK);
    WebSettings settings = web.getSettings();
    settings.setAllowFileAccess(false);
    settings.setAllowContentAccess(false);
    settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
    settings.setDomStorageEnabled(true);
    settings.setJavaScriptEnabled(true);
    settings.setGeolocationEnabled(false);
    // The page can ask for what the screens show and pass on what is tapped. It never gets a private key or an SMS.
    web.addJavascriptInterface(rooms.bridge(), "FrozenRooms");
    web.setWebChromeClient(new WebChromeClient() {
      @Override public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> callback, FileChooserParams params) {
        if (pendingPicture != null) pendingPicture.onReceiveValue(null);
        pendingPicture = callback;
        try {
          startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("image/*"), PICTURE);
        } catch (Exception e) {
          pendingPicture = null;
          callback.onReceiveValue(null);
          note("No file picker available.");
        }
        return true;
      }
    });
    web.setWebViewClient(new WebViewClient() {
      @Override public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) { return resource(request.getUrl()); }
      @Override public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
        // The page itself never navigates. A tapped web link may open outside the app.
        if (request.isForMainFrame() && request.hasGesture()) confirmLink(request.getUrl());
        return true;
      }
    });
    rooms.show(web);
    root.addView(web, new FrameLayout.LayoutParams(-1, -1));
    web.loadUrl("https://" + HOST + "/index.html");
  }

  @Override protected void onActivityResult(int request, int result, Intent data) {
    super.onActivityResult(request, result, data);
    if (request != PICTURE || pendingPicture == null) return;
    Uri picture = result == Activity.RESULT_OK && data != null ? data.getData() : null;
    // Only what the system's picker gives, never a file path.
    pendingPicture.onReceiveValue(picture != null && "content".equals(picture.getScheme()) ? new Uri[]{ picture } : null);
    pendingPicture = null;
  }

  private WebResourceResponse resource(Uri uri) {
    String path = uri.getPath();
    if (!"https".equals(uri.getScheme()) || !HOST.equals(uri.getHost()) || path == null || !path.matches("/[a-z]+\\.(html|js|css)")) return empty();
    String type = path.endsWith(".js") ? "application/javascript" : path.endsWith(".css") ? "text/css" : "text/html";
    try {
      return new WebResourceResponse(type, "UTF-8", getAssets().open("rooms" + path));
    } catch (IOException e) {
      return empty();
    }
  }

  private static WebResourceResponse empty() { return new WebResourceResponse("text/plain", "UTF-8", new ByteArrayInputStream(new byte[0])); }

  /** Links come from other people, so show where one leads before leaving the app. */
  private void confirmLink(Uri link) {
    if (isFinishing() || FrozenGate.needsUnlock() || link.getHost() == null || HOST.equals(link.getHost()) || !"https".equals(link.getScheme())) return;
    new AlertDialog.Builder(this).setTitle("Open " + link.getHost() + "?").setMessage(link.toString())
        .setNegativeButton(android.R.string.cancel, null)
        .setPositiveButton("Open", (d, w) -> {
          try {
            startActivity(new Intent(Intent.ACTION_VIEW, link).addCategory(Intent.CATEGORY_BROWSABLE));
          } catch (Exception e) {
            note("No app can open this link.");
          }
        }).show();
  }

  private void note(String text) { Toast.makeText(this, text, Toast.LENGTH_LONG).show(); }
}
