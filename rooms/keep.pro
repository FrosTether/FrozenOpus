# The rooms screens call these by name from JavaScript.
-keepclassmembers class org.smssecure.smssecure.rooms.** {
    @android.webkit.JavascriptInterface <methods>;
}
