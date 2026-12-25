# Keep Android framework entrypoints; strip everything else aggressively for tiny APK size
-keep class com.reconforge.safeguard.MainActivity { *; }
-keep class com.reconforge.safeguard.LinkGuardActivity { *; }

# Strip debug logs in release builds
-assumenosideeffects class android.util.Log {
    public static int d(...);
    public static int v(...);
    public static int i(...);
}
